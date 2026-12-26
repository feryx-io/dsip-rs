//! A successor's creator and the members it re-adds: the sealed introduction that names the dead group, and the grant
//! a member's device gives of its own accord, on real MLS between devices of several identities at one mailbox.
//!
//! Spec: M§7.5 "The member's device vouches" (2.0, spec-gap 226) — a device that receives a sealed introduction whose
//! plaintext names a group it holds, from an identity of the last roster it holds for it, answers with a `grant`
//! (scope `dsip.message`, valid at most 7 days) without asking its user, once per identity and predecessor; otherwise
//! the introduction is treated as any other. M§14.1 — `successor_of` travels in the sealed plaintext only.
//! M§7.5 — "a successor may omit members, never add them"; "a member whose devices are all away is re-added when
//! one returns": the successor created with the members that granted, and the rest added as they grant.

use std::collections::BTreeMap;

use serde_json::{json, Value};

use dsip_core::delegation::delegation_payload;
use dsip_core::envelope::{sign, Envelope};
use dsip_core::keys::KeyPair;
use dsip_messaging::wire;
use dsip_messaging_device::messenger::{Messenger, SUCCESSOR_WAIT_S};

/// The time these tests start at, one for all of them: MLS judges a KeyPackage's lifetime, which ends with the delegation in
/// it (M§6.7), by the system's clock.
fn today() -> i64 {
    static AT: std::sync::LazyLock<i64> = std::sync::LazyLock::new(|| {
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() as i64
    });
    *AT
}
const CAPS: &[&str] = &["dsip.signaling", "dsip.messaging"];

fn key(name: &str) -> KeyPair {
    KeyPair::from_fixture_name(name)
}

/// A delegation of `device` by `subject`, signed by `signer`, live until `today() + lives`.
fn delegation(subject: &KeyPair, device: &KeyPair, signer: &KeyPair, lives: i64) -> Envelope {
    sign(&delegation_payload(&subject.did(), &device.did(), today() - 3600, today() + lives, CAPS, Some(&device.mls_public())), signer, &signer.kid())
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
    /// The identity record the device was made from.
    id: String,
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
        Dev { m: Messenger::new(&id.to_string(), &self.did(), "wss://mbx.example/dsip", None, today() as f64).unwrap(), did: device.did(), id: id.to_string() }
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
        let mut item = json!({"cursor": format!("c{:08}", self.cursor), "stored_at": today(), "class": class, "group": group, "mls": mls});
        if let Some(seq) = seq {
            item["seq"] = json!(seq);
        }
        item
    }

    /// Hand `item` to `d`: what the device returned.
    fn deliver(&mut self, d: &mut Dev, item: Value) -> Vec<Value> {
        let frame = wire::items(&self.key, &d.did, today(), None, vec![item], Value::Null).frame();
        events(d.m.inbound(&frame, today() as f64))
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
            let reply = wire::accepted(&self.key, p["from"].as_str().unwrap(), today(), p["id"].as_str().unwrap(), extra);
            queue.extend(events(devs[i].m.inbound(&reply.frame(), today() as f64)).into_iter().map(|e| (i, e)));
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
    let upload = wire::payload_of(&Envelope::from_frame(&d.m.key_packages_frame(1, today() as f64).unwrap()).unwrap()).unwrap();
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
    let out = a.m.create_group(&targets, None, today() as f64).unwrap();
    net.run(&mut [&mut a, &mut b, &mut c], 0, out);
    let gid = net.log.iter().find(|p| p["class"] == "handshake").expect("the commit")["group"].as_str().unwrap().to_string();
    assert!(b.m.state()["convs"].get(&gid).is_some() && c.m.state()["convs"].get(&gid).is_some(), "both joined");

    // Bob re-forms it: he holds a grant from neither member, so each is to be sent an introduction
    let mut ask = b.m.successor_grants(&gid, today() as f64);
    ask.ask.sort();
    let mut both = vec![alice.did(), carol.did()];
    both.sort();
    assert_eq!((ask.ask, ask.waiting), (both, vec![]));
    let intro = b.m.introduce_successor(&alice.did(), &gid, "re-forming", today() as f64).unwrap();
    let asked = b.m.successor_grants(&gid, today() as f64);
    assert_eq!((asked.ask, asked.waiting), (vec![carol.did()], vec![alice.did()]));
    // the dead group is named in the sealed plaintext only (M§14.1)
    let p = payload(&intro.envelope);
    assert!(p["sealed"].is_object() && p.get("purpose").is_none() && p.get("successor_of").is_none(), "{p}");
    assert!(!intro.envelope.contains(&gid));

    // Alice's device answers with a grant, and shows no request
    let mut cursor = 900;
    let mut introduction = |envelope: &str| {
        cursor += 1;
        json!({"cursor": format!("c{cursor:08}"), "stored_at": today(), "class": "introduction", "envelope": envelope})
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
    let again = b.m.introduce_successor(&alice.did(), &gid, "once more", today() as f64 + 1.0).unwrap();
    let told = net.deliver(&mut a, introduction(&again.envelope));
    assert!(ui(&told, "successor_vouched").is_empty(), "{told:?}");
    assert_eq!((ui(&told, "request").len(), told[0]["purpose"].as_str()), (1, Some("once more")), "{told:?}");
    // a grant the host could not deposit is not counted
    a.m.vouch_failed(&gid, &bob.did());
    let third = b.m.introduce_successor(&alice.did(), &gid, "a third", today() as f64 + 2.0).unwrap();
    assert_eq!(ui(&net.deliver(&mut a, introduction(&third.envelope)), "successor_vouched").len(), 1);

    // an identity that is not in the roster held, a group the device does not hold, and a blocked member: requests
    let outsider = m.m.introduce_successor(&alice.did(), &gid, "let me in", today() as f64).unwrap();
    let unknown = c.m.introduce_successor(&alice.did(), &dsip_core::b64::encode(b"01JZZZZZZZZZZZZZZZZZZZZZZZ"), "another group", today() as f64).unwrap();
    for (envelope, from) in [(&outsider.envelope, &mallory), (&unknown.envelope, &carol)] {
        let told = net.deliver(&mut a, introduction(envelope));
        assert!(ui(&told, "successor_vouched").is_empty(), "{told:?}");
        assert_eq!((ui(&told, "request").len(), &told[0]["from"]), (1, &json!(from.did())), "{told:?}");
    }
    a.m.set_blocked(&[carol.did()]);
    let blocked = c.m.introduce_successor(&alice.did(), &gid, "re-forming", today() as f64).unwrap();
    let told = net.deliver(&mut a, introduction(&blocked.envelope));
    assert!(ui(&told, "successor_vouched").is_empty() && ui(&told, "request").len() == 1, "{told:?}");
    a.m.set_blocked(&[]);
    let unblocked = c.m.introduce_successor(&alice.did(), &gid, "re-forming", today() as f64 + 1.0).unwrap();
    assert_eq!(ui(&net.deliver(&mut a, introduction(&unblocked.envelope)), "successor_vouched").len(), 1);

    // the grant reaches Bob: Alice is no longer waited for, and his fetch of her KeyPackages presents it
    assert_eq!(b.m.successors_waiting_on(&alice.did()), vec![gid.clone()]);
    let told = net.deliver(&mut b, json!({"cursor": "c00000990", "stored_at": today(), "class": "grant", "envelope": vouched[0]["envelope"]}));
    assert_eq!(ui(&told, "granted").len(), 1, "{told:?}");
    let left = b.m.successor_grants(&gid, today() as f64);
    assert_eq!((left.ask, left.waiting), (vec![carol.did()], vec![]));
    let fetch = wire::payload_of(&Envelope::from_frame(&b.m.fetch_frame("did:key:alices-mailbox", &alice.did(), today() as f64, Some(gid.clone()))).unwrap()).unwrap();
    assert_eq!((&fetch["grant"], &fetch["successor_of"]), (&vouched[0]["envelope"], &json!(gid)));
}

/// An introduction as a mailbox hands it to its owner's device.
fn introduction(cursor: u64, envelope: &str) -> Value {
    json!({"cursor": format!("c{cursor:08}"), "stored_at": today(), "class": "introduction", "envelope": envelope})
}

/// Alice, Bob and Carol in one group, hubbed at the mailbox of all three; every device holds every key record.
fn three(net: &mut Net) -> ([KeyPair; 3], Dev, Dev, Dev, String) {
    let (alice, bob, carol) = (key("alice"), key("bob"), key("carol"));
    let (mut a, mut b, mut c) = (net.device(&alice, "alice-phone"), net.device(&bob, "bob-phone"), net.device(&carol, "carol-phone"));
    for d in [&mut a, &mut b, &mut c] {
        for k in [&alice, &bob, &carol] {
            assert!(d.m.hold_key_record(&k.record_b64()));
        }
    }
    let targets = [(bob.did(), key_packages(&mut b)), (carol.did(), key_packages(&mut c))].into();
    let out = a.m.create_group(&targets, None, today() as f64).unwrap();
    net.run(&mut [&mut a, &mut b, &mut c], 0, out);
    let gid = net.log.iter().find(|p| p["class"] == "handshake").expect("the commit")["group"].as_str().unwrap().to_string();
    assert!(b.m.state()["convs"].get(&gid).is_some() && c.m.state()["convs"].get(&gid).is_some(), "both joined");
    ([alice, bob, carol], a, b, c, gid)
}

/// `to`'s device answers `from`'s sealed introduction naming `dead` of its own accord, and the grant reaches `from`:
/// what `from`'s device was told.
fn vouch(net: &mut Net, from: &mut Dev, to: &mut Dev, envelope: &str, cursor: u64) -> Vec<Value> {
    let told = net.deliver(to, introduction(cursor, envelope));
    let vouched = ui(&told, "successor_vouched");
    assert_eq!(vouched.len(), 1, "{told:?}");
    net.deliver(from, json!({"cursor": format!("c{:08}", cursor + 1), "stored_at": today(), "class": "grant", "envelope": vouched[0]["envelope"]}))
}

fn texts(d: &Dev, gid: &str) -> Vec<String> {
    d.m.thread(gid).iter().filter_map(|m| m["object"]["text"].as_str().map(String::from)).collect()
}

#[test]
fn a_successor_is_created_without_a_member_that_has_not_granted_and_adds_it_when_it_does() {
    let mut net = Net::new();
    let ([alice, bob, carol], mut a, mut b, mut c, gid) = three(&mut net);
    let t0 = today() as f64;

    // Alice re-forms the group: she holds a grant from neither member, asks both, and only Bob's device answers
    let first = a.m.successor_grants(&gid, t0);
    assert!(!first.create && first.granted.is_empty() && first.ask.len() == 2, "{first:?}");
    let to_bob = a.m.introduce_successor(&bob.did(), &gid, "re-forming", t0).unwrap();
    let to_carol = a.m.introduce_successor(&carol.did(), &gid, "re-forming", t0).unwrap();
    assert_eq!(ui(&vouch(&mut net, &mut a, &mut b, &to_bob.envelope, 900), "granted").len(), 1);

    // with one grant held she still waits for the other, until 30 s after her first ask
    let early = a.m.successor_grants(&gid, t0 + (SUCCESSOR_WAIT_S - 1) as f64);
    assert_eq!((early.create, &early.granted, &early.waiting, &early.ask), (false, &vec![bob.did()], &vec![carol.did()], &vec![]));
    let due = a.m.successor_grants(&gid, t0 + SUCCESSOR_WAIT_S as f64);
    assert_eq!((due.create, &due.granted, &due.waiting), (true, &vec![bob.did()], &vec![carol.did()]));
    assert!(due.left_out.is_empty(), "nothing is created yet: {due:?}");

    // the successor, with Bob only; Carol is remembered as left out, with the state
    let t1 = t0 + SUCCESSOR_WAIT_S as f64;
    let frames = a.m.create_successor(&gid, &[(bob.did(), key_packages(&mut b))].into(), t1).unwrap();
    let told = net.run(&mut [&mut a, &mut b], 0, frames);
    let w = a.m.successor(&gid).expect("Alice is in the successor she created");
    let joined = ui(&told[1], "successor");
    assert_eq!((joined.len(), &joined[0]["group"], &joined[0]["of"], &joined[0]["creator"]), (1, &json!(w), &json!(gid), &json!(alice.did())), "{told:?}");
    let mut members = a.m.conversations(t1).into_iter().find(|c| c.group == w).expect("the successor").members;
    members.sort();
    let mut two = vec![alice.did(), bob.did()];
    two.sort();
    assert_eq!(members, two);
    assert_eq!(a.m.state()["successor_left_out"][&gid], json!({"group": w, "members": [carol.did()]}));
    let rest = a.m.successor_grants(&gid, t1);
    assert_eq!((rest.create, &rest.left_out, &rest.waiting, &rest.granted, &rest.ask), (false, &vec![carol.did()], &vec![carol.did()], &vec![], &vec![]));
    assert_eq!(a.m.successors_waiting_on(&carol.did()), vec![gid.clone()]);
    assert!(a.m.successors_waiting_on(&bob.did()).is_empty());
    // nobody is added without its KeyPackages, and a member in the successor is not added again
    assert!(a.m.successor_add(&gid, &BTreeMap::new(), t1).is_err());
    assert!(a.m.successor_add(&gid, &[(bob.did(), key_packages(&mut b))].into(), t1).is_err());

    // the list survives a restart
    let saved = a.m.save();
    a.m = Messenger::new(&a.id, &net.did(), "wss://mbx.example/dsip", Some(saved), t1).unwrap();
    for k in [&alice, &bob, &carol] {
        assert!(a.m.hold_key_record(&k.record_b64()));
    }
    assert_eq!(a.m.successor_grants(&gid, t1).left_out, vec![carol.did()]);

    // the conversation carries on between the two
    let before = a.m.send_text(&gid, "before Carol is back", t1).unwrap();
    net.run(&mut [&mut a, &mut b], 0, vec![before]);
    assert_eq!(texts(&b, &w), vec!["before Carol is back".to_string()]);

    // Carol's device returns and answers the introduction that waited for it: Alice adds her with that grant
    let t2 = t1 + 3600.0;
    assert_eq!(ui(&vouch(&mut net, &mut a, &mut c, &to_carol.envelope, 910), "granted").len(), 1);
    let now = a.m.successor_grants(&gid, t2);
    assert_eq!((now.create, &now.granted, &now.left_out, &now.waiting), (false, &vec![carol.did()], &vec![carol.did()], &vec![]));
    let add = a.m.successor_add(&gid, &[(carol.did(), key_packages(&mut c))].into(), t2).unwrap();
    // while that commit is on its way nothing more is asked of the host, and no second commit is made
    let busy = a.m.successor_grants(&gid, t2);
    assert_eq!((&busy.granted, &busy.left_out), (&vec![], &vec![carol.did()]));
    assert!(a.m.successor_add(&gid, &[(carol.did(), key_packages(&mut c))].into(), t2).is_err());
    let told = net.run(&mut [&mut a, &mut b, &mut c], 0, vec![add]);

    // Carol's own check of the successor passes: its creator was a member, and so was everyone in it (M§7.5)
    let joined = ui(&told[2], "successor");
    assert_eq!((joined.len(), &joined[0]["group"], &joined[0]["of"], &joined[0]["creator"]), (1, &json!(w), &json!(gid), &json!(alice.did())), "{:?}", told[2]);
    assert!(ui(&told[2], "successor_declined").is_empty() && ui(&told[2], "successor_left").is_empty(), "{:?}", told[2]);
    assert_eq!(c.m.successor(&gid), Some(w.clone()));
    let mut members = c.m.conversations(t2).into_iter().find(|c| c.group == w).expect("Carol is in the successor").members;
    members.sort();
    let mut all = vec![alice.did(), bob.did(), carol.did()];
    all.sort();
    assert_eq!(members, all);
    // the add is an ordinary commit with its welcome: one deposit, carrying Carol's grant (M§14.2)
    let commit = net.log.iter().rev().find(|p| p["class"] == "handshake" && p["group"] == json!(w)).expect("the add");
    assert!(commit["welcome"].is_string(), "{commit}");

    // nobody is left out any more, and the list is gone from the state
    let done = a.m.successor_grants(&gid, t2);
    assert_eq!(done, Default::default());
    assert!(a.m.state()["successor_left_out"].get(&gid).is_none());
    assert!(a.m.successors_waiting_on(&carol.did()).is_empty());
    assert!(a.m.successor_add(&gid, &[(carol.did(), key_packages(&mut c))].into(), t2).is_err());

    // Carol reads what is sent after her add, from either member, and not what was sent before it
    let after = a.m.send_text(&gid, "welcome back, Carol", t2).unwrap();
    net.run(&mut [&mut a, &mut b, &mut c], 0, vec![after]);
    let reply = b.m.send_text(&w, "good to see you", t2).unwrap();
    net.run(&mut [&mut a, &mut b, &mut c], 1, vec![reply]);
    assert_eq!(texts(&c, &w), vec!["welcome back, Carol".to_string(), "good to see you".to_string()]);
    let hers = c.m.send_text(&gid, "thank you both", t2).unwrap();
    net.run(&mut [&mut a, &mut b, &mut c], 2, vec![hers]);
    assert_eq!(texts(&a, &w).last().map(String::as_str), Some("thank you both"));
    assert_eq!(texts(&b, &w).last().map(String::as_str), Some("thank you both"));
}

#[test]
fn a_successor_waits_while_nobody_has_granted_and_is_whole_when_everyone_has() {
    let mut net = Net::new();
    let ([_alice, bob, carol], mut a, mut b, mut c, gid) = three(&mut net);
    let t0 = today() as f64;
    let to_bob = a.m.introduce_successor(&bob.did(), &gid, "re-forming", t0).unwrap();
    let to_carol = a.m.introduce_successor(&carol.did(), &gid, "re-forming", t0).unwrap();

    // no grant from anyone: it keeps waiting, however long
    let late = a.m.successor_grants(&gid, t0 + 86_400.0);
    assert!(!late.create && late.granted.is_empty() && late.waiting.len() == 2, "{late:?}");

    // every member has granted: created at once, with nobody left out
    vouch(&mut net, &mut a, &mut b, &to_bob.envelope, 900);
    vouch(&mut net, &mut a, &mut c, &to_carol.envelope, 910);
    let all = a.m.successor_grants(&gid, t0 + 1.0);
    assert!(all.create && all.granted.len() == 2 && all.waiting.is_empty() && all.ask.is_empty(), "{all:?}");
    let frames = a.m.create_successor(&gid, &[(bob.did(), key_packages(&mut b)), (carol.did(), key_packages(&mut c))].into(), t0 + 1.0).unwrap();
    net.run(&mut [&mut a, &mut b, &mut c], 0, frames);
    let w = a.m.successor(&gid).expect("created");
    assert_eq!((b.m.successor(&gid), c.m.successor(&gid)), (Some(w.clone()), Some(w)));
    assert!(a.m.state()["successor_left_out"].get(&gid).is_none());
    assert_eq!(a.m.successor_grants(&gid, t0 + 2.0), Default::default());
}

#[test]
fn a_creator_that_converges_on_a_lower_successor_adds_no_one_and_forgets_who_it_left_out() {
    let mut net = Net::new();
    let ([alice, bob, carol], mut a, mut b, mut c, gid) = three(&mut net);
    let t0 = today() as f64;
    let to_bob = a.m.introduce_successor(&bob.did(), &gid, "re-forming", t0).unwrap();
    let to_carol = a.m.introduce_successor(&carol.did(), &gid, "re-forming", t0).unwrap();
    vouch(&mut net, &mut a, &mut b, &to_bob.envelope, 900);

    // Alice's successor, made later than Bob's: Bob made his own first, with Alice in it, and it has the lower id
    let lower = b.m.create_successor(&gid, &[(alice.did(), key_packages(&mut a))].into(), t0 + 5.0).unwrap();
    let t1 = t0 + SUCCESSOR_WAIT_S as f64;
    let frames = a.m.create_successor(&gid, &[(bob.did(), key_packages(&mut b))].into(), t1).unwrap();
    net.run(&mut [&mut a], 0, frames);
    let hers = a.m.successor(&gid).expect("her own");
    assert_eq!(a.m.successor_grants(&gid, t1).left_out, vec![carol.did()]);

    // Bob's reaches her: she joins it and leaves her own
    let told = net.run(&mut [&mut b, &mut a], 0, lower);
    let his = b.m.successor(&gid).expect("his own");
    assert_ne!(his, hers);
    assert_eq!(ui(&told[1], "successor").len(), 1, "{:?}", told[1]);
    assert_eq!(a.m.successor(&gid), Some(his));

    // Carol's grant arrives after all: nothing waits for it, nobody is added, the list is gone
    assert_eq!(ui(&vouch(&mut net, &mut a, &mut c, &to_carol.envelope, 910), "granted").len(), 1);
    assert_eq!(a.m.successor_grants(&gid, t1 + 1.0), Default::default());
    assert!(a.m.state()["successor_left_out"].get(&gid).is_none());
    assert!(a.m.successors_waiting_on(&carol.did()).is_empty());
    assert!(a.m.successor_add(&gid, &[(carol.did(), key_packages(&mut c))].into(), t1 + 1.0).is_err());
}
