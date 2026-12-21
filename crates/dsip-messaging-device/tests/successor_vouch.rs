//! A successor's creator and the members it re-adds: the sealed introduction that names the dead group, and the grant
//! a member's device gives of its own accord, on real MLS between devices of several identities at one mailbox.
//!
//! Spec: M§7.5 "The member's device vouches" (2.0, spec-gap 226) — a device that receives a sealed introduction whose
//! plaintext names a group it holds, from an identity of the last roster it holds for it, answers with a `grant`
//! (scope `dsip.message`, valid at most 7 days) without asking its user, once per identity and predecessor; otherwise
//! the introduction is treated as any other. M§14.1 — `successor_of` travels in the sealed plaintext only.

use serde_json::{json, Value};

use dsip_core::delegation::delegation_payload;
use dsip_core::envelope::{sign, Envelope};
use dsip_core::keys::KeyPair;
use dsip_messaging::wire;
use dsip_messaging_device::messenger::Messenger;

const NOW: i64 = 1_790_000_000;
const CAPS: &[&str] = &["dsip.signaling", "dsip.messaging"];

fn key(name: &str) -> KeyPair {
    KeyPair::from_fixture_name(name)
}

/// A delegation of `device` by `subject`, signed by `signer`, live until `NOW + lives`.
fn delegation(subject: &KeyPair, device: &KeyPair, signer: &KeyPair, lives: i64) -> Envelope {
    sign(&delegation_payload(&subject.did(), &device.did(), NOW - 3600, NOW + lives, CAPS, Some(&device.mls_public())), signer, &signer.kid())
}

fn events(out: impl serde::Serialize) -> Vec<Value> {
    serde_json::from_value(serde_json::to_value(out).unwrap()).unwrap()
}

fn ui<'a>(events: &'a [Value], kind: &str) -> Vec<&'a Value> {
    events.iter().filter(|e| e["ui"] == kind).collect()
}

/// A device.
struct Dev {
    m: Messenger,
    did: String,
}

/// The mailbox of every device here and the hub of every group: it accepts each deposit under the next seq and hands
/// it on to the other devices.
struct Net {
    key: KeyPair,
    /// The last seq given in each group.
    seqs: std::collections::BTreeMap<String, i64>,
    cursor: u64,
    /// Every deposit, as its payload.
    log: Vec<Value>,
}

impl Net {
    fn new() -> Net {
        Net { key: key("mailbox"), seqs: Default::default(), cursor: 0, log: vec![] }
    }

    fn did(&self) -> String {
        self.key.did()
    }

    fn device(&self, identity: &KeyPair, name: &str) -> Dev {
        let device = key(name);
        let id = json!({"identity": identity.did(), "display_name": name, "device_seed_hex": device.secret_hex(),
                        "controller_seed_hex": identity.secret_hex(), "delegation": delegation(identity, &device, identity, 7 * 86400).frame()});
        Dev { m: Messenger::new(&id.to_string(), &self.did(), "wss://mbx.example/dsip", None, NOW as f64).unwrap(), did: device.did() }
    }

    /// The next seq of `group`.
    fn next(&mut self, group: &str) -> i64 {
        let seq = self.seqs.entry(group.to_string()).or_default();
        *seq += 1;
        *seq
    }

    /// An item for delivery, under the next cursor.
    fn item(&mut self, class: &str, group: &str, mls: &str, seq: Option<i64>) -> Value {
        self.cursor += 1;
        let mut item = json!({"cursor": format!("c{:08}", self.cursor), "stored_at": NOW, "class": class, "group": group, "mls": mls});
        if let Some(seq) = seq {
            item["seq"] = json!(seq);
        }
        item
    }

    /// Hand `item` to `d`: what the device returned.
    fn deliver(&mut self, d: &mut Dev, item: Value) -> Vec<Value> {
        let frame = wire::items(&self.key, &d.did, NOW, None, vec![item], Value::Null).frame();
        events(d.m.inbound(&frame, NOW as f64))
    }

    /// Send what device `from` returned, answer it, hand it on, and go on until nothing more is sent: what each
    /// device was told, sends left out.
    fn run(&mut self, devs: &mut [&mut Dev], from: usize, out: impl serde::Serialize) -> Vec<Vec<Value>> {
        let mut told: Vec<Vec<Value>> = devs.iter().map(|_| vec![]).collect();
        let mut queue: Vec<(usize, Value)> = events(out).into_iter().map(|e| (from, e)).collect();
        while let Some((i, e)) = (!queue.is_empty()).then(|| queue.remove(0)) {
            let frame = match (&e, e.get("send")) {
                (Value::String(f), _) => f.clone(),
                (_, Some(Value::String(f))) if !f.is_empty() => f.clone(),
                _ => {
                    told[i].push(e);
                    continue;
                }
            };
            let p = wire::payload_of(&Envelope::from_frame(&frame).unwrap()).unwrap();
            self.log.push(p.clone());
            let (class, group) = (p["class"].as_str().unwrap_or(""), p["group"].as_str().unwrap_or("").to_string());
            let mut extra = json!({});
            let mut items = vec![];
            if p["type"] == "deposit" && class == "group-info" {
                items.push(self.item("group-info", &group, p["mls"].as_str().unwrap(), None));
            } else if p["type"] == "deposit" && matches!(class, "handshake" | "application") {
                let seq = self.next(&group);
                extra = json!({"seq": seq});
                items.push(self.item(class, &group, p["mls"].as_str().unwrap(), Some(seq)));
                if let Some(w) = p["welcome"].as_str() {
                    items.push(self.item("welcome", &group, w, Some(seq)));
                }
            }
            let reply = wire::accepted(&self.key, p["from"].as_str().unwrap(), NOW, p["id"].as_str().unwrap(), extra);
            queue.extend(events(devs[i].m.inbound(&reply.frame(), NOW as f64)).into_iter().map(|e| (i, e)));
            for item in items {
                for (j, d) in devs.iter_mut().enumerate().filter(|(j, _)| *j != i) {
                    let out = self.deliver(d, item.clone());
                    queue.extend(out.into_iter().map(|e| (j, e)));
                }
            }
        }
        told
    }
}

fn payload(compact: &str) -> Value {
    serde_json::from_slice(&dsip_core::b64::decode(compact.split('.').nth(1).unwrap()).unwrap()).unwrap()
}

/// The `key-packages` answer a mailbox would give for `d`, from what it uploads.
fn key_packages(d: &mut Dev) -> Value {
    let upload = wire::payload_of(&Envelope::from_frame(&d.m.key_packages_frame(1, NOW as f64).unwrap()).unwrap()).unwrap();
    json!({"type": "key-packages", "key_packages": upload["key_packages"]})
}

#[test]
fn a_members_device_grants_the_creator_of_a_successor_of_its_own_accord() {
    let (alice, bob, carol, mallory) = (key("alice"), key("bob"), key("carol"), key("mallory"));
    let mut net = Net::new();
    let (mut a, mut b, mut c, mut m) = (net.device(&alice, "alice-phone"), net.device(&bob, "bob-phone"), net.device(&carol, "carol-phone"), net.device(&mallory, "mallory-phone"));
    for d in [&mut a, &mut b, &mut c, &mut m] {
        for k in [&alice, &bob, &carol, &mallory] {
            assert!(d.m.hold_key_record(&k.record_b64()));
        }
    }
    // Alice's group with Bob and Carol; Mallory is in nothing
    let targets = [(bob.did(), key_packages(&mut b)), (carol.did(), key_packages(&mut c))].into();
    let out = a.m.create_group(&targets, None, NOW as f64).unwrap();
    net.run(&mut [&mut a, &mut b, &mut c], 0, out);
    let gid = net.log.iter().find(|p| p["class"] == "handshake").expect("the commit")["group"].as_str().unwrap().to_string();
    assert!(b.m.state()["convs"].get(&gid).is_some() && c.m.state()["convs"].get(&gid).is_some(), "both joined");

    // Bob re-forms it: he holds a grant from neither member, so each is to be sent an introduction
    let mut ask = b.m.successor_grants(&gid, NOW as f64);
    ask.ask.sort();
    let mut both = vec![alice.did(), carol.did()];
    both.sort();
    assert_eq!((ask.ask, ask.waiting), (both, vec![]));
    let intro = b.m.introduce_successor(&alice.did(), &gid, "re-forming", NOW as f64).unwrap();
    let asked = b.m.successor_grants(&gid, NOW as f64);
    assert_eq!((asked.ask, asked.waiting), (vec![carol.did()], vec![alice.did()]));
    // the dead group is named in the sealed plaintext only (M§14.1)
    let p = payload(&intro.envelope);
    assert!(p["sealed"].is_object() && p.get("purpose").is_none() && p.get("successor_of").is_none(), "{p}");
    assert!(!intro.envelope.contains(&gid));

    // Alice's device answers with a grant, and shows no request
    let mut cursor = 900;
    let mut introduction = |envelope: &str| {
        cursor += 1;
        json!({"cursor": format!("c{cursor:08}"), "stored_at": NOW, "class": "introduction", "envelope": envelope})
    };
    let told = net.deliver(&mut a, introduction(&intro.envelope));
    let vouched = ui(&told, "successor_vouched");
    assert_eq!(vouched.len(), 1, "{told:?}");
    assert_eq!((&vouched[0]["to"], &vouched[0]["of"], &vouched[0]["request"]), (&json!(bob.did()), &json!(gid), &json!(intro.id)));
    assert!(ui(&told, "request").is_empty() && a.m.requests().is_empty());
    let grant = payload(vouched[0]["envelope"].as_str().unwrap());
    assert_eq!((&grant["type"], &grant["to"], &grant["session"], &grant["scope"]), (&json!("grant"), &json!(bob.did()), &json!(intro.id), &json!(["dsip.message"])));
    let valid = grant["valid_until"].as_i64().unwrap() - grant["issued_at"].as_i64().unwrap();
    assert!(valid > 0 && valid <= 7 * 86_400, "valid for {valid} s");
    assert_eq!(a.m.state()["vouched"][&gid], json!([bob.did()]), "kept with the device's state");

    // once per identity and predecessor: Bob's next one naming the group is a request like any other
    let again = b.m.introduce_successor(&alice.did(), &gid, "once more", NOW as f64 + 1.0).unwrap();
    let told = net.deliver(&mut a, introduction(&again.envelope));
    assert!(ui(&told, "successor_vouched").is_empty(), "{told:?}");
    assert_eq!((ui(&told, "request").len(), told[0]["purpose"].as_str()), (1, Some("once more")), "{told:?}");
    // a grant the host could not deposit is not counted
    a.m.vouch_failed(&gid, &bob.did());
    let third = b.m.introduce_successor(&alice.did(), &gid, "a third", NOW as f64 + 2.0).unwrap();
    assert_eq!(ui(&net.deliver(&mut a, introduction(&third.envelope)), "successor_vouched").len(), 1);

    // an identity that is not in the roster held, a group the device does not hold, and a blocked member: requests
    let outsider = m.m.introduce_successor(&alice.did(), &gid, "let me in", NOW as f64).unwrap();
    let unknown = c.m.introduce_successor(&alice.did(), &dsip_core::b64::encode(b"01JZZZZZZZZZZZZZZZZZZZZZZZ"), "another group", NOW as f64).unwrap();
    for (envelope, from) in [(&outsider.envelope, &mallory), (&unknown.envelope, &carol)] {
        let told = net.deliver(&mut a, introduction(envelope));
        assert!(ui(&told, "successor_vouched").is_empty(), "{told:?}");
        assert_eq!((ui(&told, "request").len(), &told[0]["from"]), (1, &json!(from.did())), "{told:?}");
    }
    a.m.set_blocked(&[carol.did()]);
    let blocked = c.m.introduce_successor(&alice.did(), &gid, "re-forming", NOW as f64).unwrap();
    let told = net.deliver(&mut a, introduction(&blocked.envelope));
    assert!(ui(&told, "successor_vouched").is_empty() && ui(&told, "request").len() == 1, "{told:?}");
    a.m.set_blocked(&[]);
    let unblocked = c.m.introduce_successor(&alice.did(), &gid, "re-forming", NOW as f64 + 1.0).unwrap();
    assert_eq!(ui(&net.deliver(&mut a, introduction(&unblocked.envelope)), "successor_vouched").len(), 1);

    // the grant reaches Bob: Alice is no longer waited for, and his fetch of her KeyPackages presents it
    assert_eq!(b.m.successors_waiting_on(&alice.did()), vec![gid.clone()]);
    let told = net.deliver(&mut b, json!({"cursor": "c00000990", "stored_at": NOW, "class": "grant", "envelope": vouched[0]["envelope"]}));
    assert_eq!(ui(&told, "granted").len(), 1, "{told:?}");
    let left = b.m.successor_grants(&gid, NOW as f64);
    assert_eq!((left.ask, left.waiting), (vec![carol.did()], vec![]));
    let fetch = wire::payload_of(&Envelope::from_frame(&b.m.fetch_frame("did:key:alices-mailbox", &alice.did(), NOW as f64, Some(gid.clone()))).unwrap()).unwrap();
    assert_eq!((&fetch["grant"], &fetch["successor_of"]), (&vouched[0]["envelope"], &json!(gid)));
}
