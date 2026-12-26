//! The GroupInfo a device joins from, and the group record: several devices of one identity on real MLS, a mailbox
//! that orders what they deposit, and a member of another identity driven by hand.
//!
//! Spec: M§6.8 (2.0, spec-gap 220) — before it builds an external commit a device checks the GroupInfo against what
//! it knows of the group (the state it holds, or the newest `group-record` a device of its identity wrote); a refusal
//! is surfaced and nothing is joined; the state it holds is kept until the hub the reference names answers
//! `accepted`; every leaf is shown. M§12.3 — with no record only the personal group is joined.

use openmls::prelude::tls_codec::{Deserialize as _, Serialize as _};
use openmls::prelude::*;
use serde_json::{json, Value};

use dsip_core::delegation::delegation_payload;
use dsip_core::envelope::{sign, Envelope};
use dsip_core::keys::KeyPair;
use dsip_messaging::wire;
use dsip_messaging_device::messenger::Messenger;
use dsip_mls::Device;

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

fn compact(e: &Envelope) -> String {
    format!("{}.{}.{}", e.protected, e.payload, e.signature)
}

/// A delegation of `device` by `subject`, signed by `signer`, live until `today() + lives`.
fn delegation(subject: &KeyPair, device: &KeyPair, signer: &KeyPair, lives: i64) -> Envelope {
    sign(&delegation_payload(&subject.did(), &device.did(), today() - 3600, today() + lives, CAPS, Some(&device.mls_public())), signer, &signer.kid())
}

/// A device driven by hand, on real MLS: `device` of `identity`.
fn raw(identity: &KeyPair, device: &KeyPair, lives: i64) -> Device {
    Device::new(device.clone(), compact(&delegation(identity, device, identity, lives)))
}

fn key_packages_of(d: &Device) -> Value {
    json!({"type": "key-packages", "key_packages": [dsip_core::b64::encode(&d.key_package().unwrap())]})
}

fn b64(bytes: &[u8]) -> String {
    dsip_core::b64::encode(bytes)
}

fn events(out: impl serde::Serialize) -> Vec<Value> {
    serde_json::from_value(serde_json::to_value(out).unwrap()).unwrap()
}

fn ui<'a>(events: &'a [Value], kind: &str) -> Vec<&'a Value> {
    events.iter().filter(|e| e["ui"] == kind).collect()
}

/// One of Alice's devices.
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
        Dev { m: Messenger::new(&id.to_string(), &self.did(), "wss://mbx.example/dsip", None, today() as f64).unwrap(), did: device.did() }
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

    /// The last deposit of `class` for `group`.
    fn last(&self, class: &str, group: &str) -> &Value {
        self.log.iter().rev().find(|p| p["class"] == class && p["group"] == group).unwrap_or_else(|| panic!("no {class} deposit for {group}"))
    }
}

/// Bob's device in a group, driven by hand.
struct Bob {
    device: Device,
    group: MlsGroup,
}

impl Bob {
    fn bytes(m: &MlsMessageOut) -> Vec<u8> {
        m.tls_serialize_detached().unwrap()
    }

    /// A text of Bob's, as the application message he would deposit.
    fn text(&mut self, conversation: &str, text: &str) -> String {
        let obj = json!({"object": "content", "id": dsip_core::ulid::Ulid::generate_at(today() as u64 * 1000).as_str(), "conversation": conversation,
                         "sender": key("bob").did(), "sent_at": today(), "kind": "text", "purpose": "message", "content_type": "text/plain", "text": text});
        b64(&Self::bytes(&self.group.create_message(self.device.provider(), &self.device.signer(), &serde_json::to_vec(&obj).unwrap()).unwrap()))
    }

    /// Bob refreshes his leaf: the commit, merged on his side.
    fn update(&mut self) -> String {
        let bundle = self.group.self_update(self.device.provider(), &self.device.signer(), LeafNodeParameters::default()).unwrap();
        let commit = b64(&Self::bytes(bundle.commit()));
        self.group.merge_pending_commit(self.device.provider()).unwrap();
        commit
    }

    /// Bob adds the device `kp` belongs to, whatever its leaf says: the commit is merged on his side.
    fn add(&mut self, kp: &[u8]) {
        let kp = KeyPackageIn::tls_deserialize(&mut &kp[..]).unwrap().validate(self.device.provider().crypto(), ProtocolVersion::Mls10).unwrap();
        self.group.add_members(self.device.provider(), &self.device.signer(), &[kp]).unwrap();
        self.group.merge_pending_commit(self.device.provider()).unwrap();
    }

    /// The GroupInfo of Bob's state, with its tree.
    fn group_info(&self) -> String {
        b64(&Self::bytes(&self.group.export_group_info(self.device.provider().crypto(), &self.device.signer(), true).unwrap()))
    }
}

/// Alice's phone, laptop and tablet at one mailbox. The phone made the personal group, a direct conversation with Bob
/// (whose device joined from its welcome) and added the laptop to the personal group. The tablet is in nothing.
struct World {
    net: Net,
    phone: Dev,
    laptop: Dev,
    tablet: Dev,
    bob: Bob,
    personal: String,
    direct: String,
    conversation: String,
    /// What the laptop was told while the phone set things up.
    laptop_told: Vec<Value>,
}

fn world() -> World {
    let (alice, bob) = (key("alice"), key("bob"));
    let mut net = Net::new();
    let (mut phone, mut laptop, mut tablet) = (net.device(&alice, "alice-phone"), net.device(&alice, "alice-laptop"), net.device(&alice, "alice-tablet"));
    let bob_device = raw(&bob, &key("bob-phone"), 7 * 86400);
    let mut laptop_told = vec![];

    let out = phone.m.create_personal(today() as f64).unwrap();
    net.run(&mut [&mut phone, &mut laptop, &mut tablet], 0, out);
    let personal = phone.m.personal().unwrap();

    let out = phone.m.create_direct(&bob.did(), &key_packages_of(&bob_device), None, today() as f64).unwrap();
    let told = net.run(&mut [&mut phone, &mut laptop, &mut tablet], 0, out);
    let direct = ui(&told[0], "committed")[0]["group"].as_str().unwrap().to_string();
    let welcome = dsip_core::b64::decode(net.last("handshake", &direct)["welcome"].as_str().unwrap()).unwrap();
    let group = bob_device.join(&welcome).unwrap();
    let conversation = phone.m.state()["convs"][&direct]["conversation"].as_str().unwrap().to_string();

    // the laptop uploads a KeyPackage, and the phone adds it to the personal group from it (M§12.3 step 3)
    let frame = laptop.m.key_packages_frame(1, today() as f64).unwrap();
    let uploaded = wire::payload_of(&Envelope::from_frame(&frame).unwrap()).unwrap();
    net.run(&mut [&mut phone, &mut laptop, &mut tablet], 1, json!([frame]));
    let answer = json!({"type": "key-packages", "key_packages": uploaded["key_packages"]});
    let out = json!([phone.m.add_device(&personal, &laptop.did, &answer, today() as f64).unwrap()]);
    let told = net.run(&mut [&mut phone, &mut laptop, &mut tablet], 0, out);
    laptop_told.extend(told[1].clone());
    assert_eq!(laptop.m.personal(), Some(personal.clone()), "the laptop joined the personal group: {:?}", told[1]);

    World { net, phone, laptop, tablet, bob: Bob { device: bob_device, group }, personal, direct, conversation, laptop_told }
}

fn in_group(d: &Dev, group: &str) -> bool {
    d.m.conversations(today() as f64).iter().any(|c| c.group == group)
}

fn refused<'a>(events: &'a [Value], group: &str) -> Option<&'a str> {
    ui(events, "join_refused").into_iter().find(|e| e["group"] == group).and_then(|e| e["code"].as_str())
}

#[test]
fn a_device_is_told_of_a_group_when_it_enters_the_personal_group() {
    let w = world();
    // the phone told its siblings of the conversation in the first epoch after it added the laptop (M§6.8)
    let records = ui(&w.laptop_told, "group_record");
    assert!(records.iter().any(|r| r["group"] == json!(w.direct) && r["kind"] == "direct" && r["newest"] == true), "{:?}", w.laptop_told);
    let record = &w.laptop.m.state()["group_records"][&w.direct];
    let mut both = vec![key("alice").did(), key("bob").did()];
    both.sort();
    assert_eq!(record["roster"], json!(both));
    assert_eq!((record["hub"].as_str(), record["conversation"].as_str()), (Some(w.net.did().as_str()), Some(w.conversation.as_str())));
    // and the laptop lists the conversation as one it knows of, the tablet as one it does not
    assert!(w.laptop.m.available().iter().any(|a| a.group == w.direct && a.known));
    assert!(w.tablet.m.available().iter().any(|a| a.group == w.direct && !a.known));
    // no record is written of the personal group itself
    assert!(w.laptop.m.state()["group_records"].get(&w.personal).is_none());
}

#[test]
fn with_a_record_a_device_joins_and_without_one_only_its_personal_group() {
    let mut w = world();

    // the tablet knows nothing of the conversation: it is not joined, and the application is told why (M§12.3)
    let out = events(w.tablet.m.external_join(&w.direct, today() as f64).unwrap());
    assert_eq!(refused(&out, &w.direct), Some("external-join-from-unknown-group"), "{out:?}");
    assert!(!out.iter().any(|e| e.get("send").is_some()), "nothing is deposited: {out:?}");
    assert!(w.tablet.m.state()["joining"].as_object().unwrap().is_empty());

    // its identity's personal group needs no record
    let out = w.tablet.m.external_join(&w.personal, today() as f64).unwrap();
    let told = w.net.run(&mut [&mut w.phone, &mut w.laptop, &mut w.tablet], 2, out);
    let joined = ui(&told[2], "joined");
    assert!(joined.iter().any(|j| j["group"] == json!(w.personal) && j["external"] == true), "{:?}", told[2]);
    assert_eq!(w.tablet.m.personal(), Some(w.personal.clone()));

    // its siblings saw it join and told it of the conversation; now it joins that too
    assert!(ui(&told[2], "group_record").iter().any(|r| r["group"] == json!(w.direct)), "{:?}", told[2]);
    let out = w.tablet.m.external_join(&w.direct, today() as f64).unwrap();
    let told = w.net.run(&mut [&mut w.phone, &mut w.laptop, &mut w.tablet], 2, out);
    assert!(ui(&told[2], "joined").iter().any(|j| j["group"] == json!(w.direct) && j["external"] == true), "{:?}", told[2]);
    assert!(in_group(&w.tablet, &w.direct));
    assert!(ui(&told[2], "roster").is_empty(), "nobody came or went since the record: {:?}", told[2]);
    // the phone follows the join, and is told of the group by the device that joined it (M§6.8: sent on joining)
    assert!(ui(&told[0], "epoch").iter().any(|e| e["group"] == json!(w.direct)), "{:?}", told[0]);
    assert!(ui(&told[0], "group_record").iter().any(|r| r["group"] == json!(w.direct) && r["from_device"] == json!(w.tablet.did)), "{:?}", told[0]);
}

#[test]
fn a_group_info_with_a_leaf_that_does_not_authenticate_is_refused() {
    let mut w = world();
    // a leaf whose delegation its subject did not sign
    let (carol, stray) = (key("carol"), key("carol-phone"));
    let unsigned = Device::new(stray.clone(), compact(&delegation(&carol, &stray, &stray, 7 * 86400)));
    w.bob.add(&unsigned.key_package().unwrap());
    let item = w.net.item("group-info", &w.direct, &w.bob.group_info(), None);
    w.net.deliver(&mut w.laptop, item);

    let out = events(w.laptop.m.external_join(&w.direct, today() as f64).unwrap());
    assert_eq!(refused(&out, &w.direct), Some("external-join-from-unauthenticated-leaf"), "{out:?}");
    assert!(!out.iter().any(|e| e.get("send").is_some()) && !in_group(&w.laptop, &w.direct));
    assert!(w.laptop.m.state()["joining"].as_object().unwrap().is_empty() && w.laptop.m.state()["pending"].as_object().unwrap().is_empty());
}

#[test]
fn whose_a_group_info_is_is_read_from_the_object_and_bytes_after_it_are_refused() {
    let mut w = world();
    // a group made under the same name and conversation by somebody who is not in it, with Bob and at a later epoch
    let carol = raw(&key("carol"), &key("carol-phone"), 7 * 86400);
    let conversation = dsip_mls::conversation_extension(&w.bob.group).unwrap();
    let mut g = carol.create_group(w.bob.group.group_id().as_slice(), &conversation).unwrap();
    let kp = KeyPackageIn::tls_deserialize(&mut &w.bob.device.key_package().unwrap()[..]).unwrap()
        .validate(carol.provider().crypto(), ProtocolVersion::Mls10).unwrap();
    g.add_members(carol.provider(), &carol.signer(), &[kp]).unwrap();
    g.merge_pending_commit(carol.provider()).unwrap();
    for _ in 0..3 {
        g.self_update(carol.provider(), &carol.signer(), LeafNodeParameters::default()).unwrap();
        g.merge_pending_commit(carol.provider()).unwrap();
    }
    let info = Bob::bytes(&g.export_group_info(carol.provider().crypto(), &carol.signer(), true).unwrap());
    let bobs = g.members().find(|m| BasicCredential::try_from(m.credential.clone()).unwrap().identity() == key("bob-phone").did().as_bytes()).unwrap().index;
    // as it is, and with what reads from the end as Bob's leaf and a signature
    let after = [info.clone(), bobs.u32().to_be_bytes().to_vec(), vec![0; 2422]].concat();
    for (bytes, why) in [(info, "external-join-from-unknown-signer"), (after, "")] {
        let item = w.net.item("group-info", &w.direct, &b64(&bytes), None);
        w.net.deliver(&mut w.laptop, item);
        let out = w.laptop.m.external_join(&w.direct, today() as f64).map(events).unwrap_or_default();
        assert_eq!(refused(&out, &w.direct).unwrap_or(""), why, "{out:?}");
        assert!(!out.iter().any(|e| e.get("send").is_some()), "nothing is deposited: {out:?}");
        assert!(w.laptop.m.state()["joining"].as_object().unwrap().is_empty() && !in_group(&w.laptop, &w.direct));
    }
}

#[test]
fn an_identity_that_came_while_the_device_was_away_is_rendered_at_the_join() {
    let mut w = world();
    let carol = raw(&key("carol"), &key("carol-phone"), 7 * 86400);
    w.bob.add(&carol.key_package().unwrap());
    let item = w.net.item("group-info", &w.direct, &w.bob.group_info(), None);
    w.net.deliver(&mut w.laptop, item);

    let out = w.laptop.m.external_join(&w.direct, today() as f64).unwrap();
    let told = w.net.run(&mut [&mut w.laptop], 0, out);
    assert!(in_group(&w.laptop, &w.direct), "{:?}", told[0]);
    let roster = ui(&told[0], "roster");
    assert_eq!(roster.len(), 1, "{:?}", told[0]);
    assert_eq!((&roster[0]["added"], &roster[0]["removed"], &roster[0]["at_join"]), (&json!([key("carol").did()]), &json!([]), &json!(true)));
    assert_eq!(w.laptop.m.roster_log(&w.direct).len(), 1);
}

/// The phone misses a commit of Bob's: the handshake after it waits behind the gap, and when the gap has stayed open
/// the phone re-joins by external commit (M§6.5). `text` is what Bob said in the epoch the phone holds, not delivered.
fn phone_falls_behind(w: &mut World) -> (String, Vec<Value>) {
    // the phone has read the conversation up to here
    let first = w.bob.text(&w.conversation, "hello");
    let seq = w.net.next(&w.direct);
    let item = w.net.item("application", &w.direct, &first, Some(seq));
    let out = w.net.deliver(&mut w.phone, item);
    assert!(ui(&out, "message").iter().any(|m| m["text"] == "hello"), "{out:?}");
    w.net.run(&mut [&mut w.phone], 0, out); // its receipt is deposited and answered
    let text = w.bob.text(&w.conversation, "still here");
    let _missed = w.bob.update();
    let behind = w.bob.update();
    let seq = w.net.next(&w.direct) + 1; // the commit the phone missed took one
    w.net.seqs.insert(w.direct.clone(), seq);
    let item = w.net.item("handshake", &w.direct, &behind, Some(seq));
    let out = w.net.deliver(&mut w.phone, item);
    assert_eq!(ui(&out, "hold").len(), 1, "{out:?}");
    (text, events(w.phone.m.tick(today() as f64 + 301.0)))
}

#[test]
fn a_group_info_of_another_group_is_not_joined_from_and_the_held_group_is_kept() {
    let mut w = world();
    // another group of the phone's, and its GroupInfo handed over under the conversation's id
    let other = raw(&key("carol"), &key("carol-phone"), 7 * 86400);
    let out = w.phone.m.create_direct(&key("carol").did(), &key_packages_of(&other), None, today() as f64).unwrap();
    let told = w.net.run(&mut [&mut w.phone], 0, out);
    let second = ui(&told[0], "committed")[0]["group"].as_str().unwrap().to_string();
    let of_second = w.net.last("group-info", &second)["mls"].as_str().unwrap().to_string();
    let item = w.net.item("group-info", &w.direct, &of_second, None);
    w.net.deliver(&mut w.phone, item);
    let epoch = w.phone.m.conversations(today() as f64).into_iter().find(|c| c.group == w.direct).unwrap().epoch;

    let (text, out) = phone_falls_behind(&mut w);
    assert_eq!(ui(&out, "gap_timeout").len(), 1, "{out:?}");
    assert_eq!(refused(&out, &w.direct), Some("external-join-from-other-group"), "{out:?}");
    assert!(!out.iter().any(|e| e.get("send").is_some()), "no commit is deposited: {out:?}");

    // the group it held is still held, at its epoch, in memory and in the store
    let held = w.phone.m.conversations(today() as f64).into_iter().find(|c| c.group == w.direct).expect("still in the conversation");
    assert_eq!((held.epoch, held.members.len()), (epoch, 2));
    let again = Messenger::new(&json!({"identity": key("alice").did(), "display_name": "p", "device_seed_hex": key("alice-phone").secret_hex(),
        "controller_seed_hex": key("alice").secret_hex(),
        "delegation": delegation(&key("alice"), &key("alice-phone"), &key("alice"), 7 * 86400).frame()}).to_string(),
        &w.net.did(), "wss://mbx.example/dsip", Some(w.phone.m.save()), today() as f64).unwrap();
    assert_eq!(again.conversations(today() as f64).into_iter().find(|c| c.group == w.direct).map(|c| c.epoch), Some(epoch));
    // and it still reads what was said in that epoch
    let seq = w.net.next(&w.direct);
    let item = w.net.item("application", &w.direct, &text, Some(seq));
    let out = w.net.deliver(&mut w.phone, item);
    assert!(ui(&out, "message").iter().any(|m| m["text"] == "still here"), "{out:?}");
}

#[test]
fn the_held_group_is_kept_until_the_groups_hub_accepts_the_join() {
    let mut w = world();
    let epoch = w.phone.m.conversations(today() as f64).into_iter().find(|c| c.group == w.direct).unwrap().epoch;
    // its mailbox hands the phone the conversation's GroupInfo, as it stood before Bob's commits
    let stood = w.net.last("group-info", &w.direct)["mls"].as_str().unwrap().to_string();
    let item = w.net.item("group-info", &w.direct, &stood, None);
    w.net.deliver(&mut w.phone, item);
    let (text, out) = phone_falls_behind(&mut w);
    // the GroupInfo the phone holds is the conversation's: the external commit goes to its hub
    let frame = out.iter().find_map(|e| e["send"].as_str()).unwrap_or_else(|| panic!("an external commit: {out:?}")).to_string();
    let deposit = wire::payload_of(&Envelope::from_frame(&frame).unwrap()).unwrap();
    assert_eq!((deposit["class"].as_str(), deposit["group"].as_str(), deposit["to"].as_str()), (Some("handshake"), Some(w.direct.as_str()), Some(w.net.did().as_str())));
    let epoch_of = |d: &Dev| d.m.conversations(today() as f64).into_iter().find(|c| c.group == w.direct).map(|c| c.epoch);
    assert_eq!(epoch_of(&w.phone), Some(epoch), "the state it held is the state it has while the join is not complete");

    // an `accepted` that is not the hub's completes nothing
    let elsewhere = wire::accepted(&key("carol-mailbox"), &w.phone.did, today(), deposit["id"].as_str().unwrap(), json!({"seq": 99}));
    let out = events(w.phone.m.inbound(&elsewhere.frame(), today() as f64));
    assert!(ui(&out, "joined").is_empty() && out.iter().any(|e| e.get("drop").is_some()), "{out:?}");
    assert_eq!(epoch_of(&w.phone), Some(epoch));
    assert!(w.phone.m.state()["joining"].get(&w.direct).is_some(), "the join is still under way");
    // what was said in the epoch it holds is still read
    let seq = w.net.next(&w.direct);
    let item = w.net.item("application", &w.direct, &text, Some(seq));
    let out = w.net.deliver(&mut w.phone, item);
    assert!(ui(&out, "message").iter().any(|m| m["text"] == "still here"), "{out:?}");

    // the hub refuses the commit for its epoch: the joined state is discarded, the held state stays, and a sync is asked
    let stale = wire::error(&w.net.key, &w.phone.did, today(), Some(deposit["id"].as_str().unwrap()), "mailbox.stale-epoch", None);
    let out = events(w.phone.m.inbound(&stale.frame(), today() as f64));
    assert!(out.iter().any(|e| e["sync"] == true) && ui(&out, "conflict").len() == 1, "{out:?}");
    assert_eq!(epoch_of(&w.phone), Some(epoch));
    assert!(w.phone.m.state()["joining"].as_object().unwrap().is_empty());

    // from the GroupInfo of the group as it is now, the join is made again and the hub's `accepted` completes it
    let item = w.net.item("group-info", &w.direct, &w.bob.group_info(), None);
    w.net.deliver(&mut w.phone, item);
    let caught_up = wire::items(&w.net.key, &w.phone.did, today(), Some("01J0000000000000000000SYNC"), vec![], Value::Null).frame();
    let out = events(w.phone.m.inbound(&caught_up, today() as f64));
    assert_eq!(ui(&out, "repropose").len(), 1, "{out:?}");
    let told = w.net.run(&mut [&mut w.phone], 0, out);
    assert!(ui(&told[0], "joined").iter().any(|j| j["group"] == json!(w.direct) && j["external"] == true), "{:?}", told[0]);
    assert_eq!(epoch_of(&w.phone), Some(w.bob.group.epoch().as_u64() + 1));
    assert!(w.phone.m.state()["joining"].as_object().unwrap().is_empty() && w.phone.m.state()["rejoin_held"].as_array().unwrap().is_empty());
}

#[test]
fn an_accepted_from_elsewhere_does_not_complete_a_new_devices_join() {
    let mut w = world();
    let out = events(w.laptop.m.external_join(&w.direct, today() as f64).unwrap());
    let frame = out.iter().find_map(|e| e["send"].as_str()).unwrap_or_else(|| panic!("an external commit: {out:?}")).to_string();
    let deposit = wire::payload_of(&Envelope::from_frame(&frame).unwrap()).unwrap();

    let elsewhere = wire::accepted(&key("carol-mailbox"), &w.laptop.did, today(), deposit["id"].as_str().unwrap(), json!({"seq": 99}));
    let out = events(w.laptop.m.inbound(&elsewhere.frame(), today() as f64));
    assert!(ui(&out, "joined").is_empty() && !in_group(&w.laptop, &w.direct), "{out:?}");

    // the device restarts with the join under way, and the hub's answer completes it
    let saved = w.laptop.m.save();
    let id = json!({"identity": key("alice").did(), "display_name": "l", "device_seed_hex": key("alice-laptop").secret_hex(),
        "controller_seed_hex": key("alice").secret_hex(),
        "delegation": delegation(&key("alice"), &key("alice-laptop"), &key("alice"), 7 * 86400).frame()}).to_string();
    w.laptop.m = Messenger::new(&id, &w.net.did(), "wss://mbx.example/dsip", Some(saved), today() as f64).unwrap();
    // §12.9 (2.0, spec-gap 235): what it had before the restart it does not take again after it
    let again = events(w.laptop.m.inbound(&elsewhere.frame(), today() as f64));
    assert_eq!(again[0]["rejected"]["code"], "duplicate-id", "{again:?}");
    let seq = w.net.next(&w.direct);
    let hub = wire::accepted(&w.net.key, &w.laptop.did, today(), deposit["id"].as_str().unwrap(), json!({"seq": seq}));
    let out = events(w.laptop.m.inbound(&hub.frame(), today() as f64));
    assert!(ui(&out, "joined").iter().any(|j| j["group"] == json!(w.direct) && j["external"] == true), "{out:?}");
    assert!(in_group(&w.laptop, &w.direct));
    // joined, it reads the group: Bob follows the commit and says something in the new epoch
    let commit = MlsMessageIn::tls_deserialize(&mut &dsip_core::b64::decode(deposit["mls"].as_str().unwrap()).unwrap()[..]).unwrap();
    let ProcessedMessageContent::StagedCommitMessage(staged) =
        w.bob.group.process_message(w.bob.device.provider(), commit.try_into_protocol_message().unwrap()).unwrap().into_content() else { panic!("a commit") };
    w.bob.group.merge_staged_commit(w.bob.device.provider(), *staged).unwrap();
    let text = w.bob.text(&w.conversation, "hello, laptop");
    let seq = w.net.next(&w.direct);
    let item = w.net.item("application", &w.direct, &text, Some(seq));
    let out = w.net.deliver(&mut w.laptop, item);
    assert!(ui(&out, "message").iter().any(|m| m["text"] == "hello, laptop"), "{out:?}");
}

#[test]
fn a_record_is_sent_when_a_group_is_made_and_when_its_roster_changes() {
    let mut w = world();
    let (bob2, carol) = (raw(&key("bob"), &key("bob-laptop"), 7 * 86400), raw(&key("carol"), &key("carol-phone"), 7 * 86400));
    let targets = std::collections::BTreeMap::from([(key("bob").did(), key_packages_of(&bob2))]);
    let out = w.phone.m.create_group(&targets, None, today() as f64).unwrap();
    let told = w.net.run(&mut [&mut w.phone, &mut w.laptop], 0, out);
    let group = ui(&told[0], "committed")[0]["group"].as_str().unwrap().to_string();
    let records: Vec<(u64, bool)> = ui(&told[1], "group_record").iter().filter(|r| r["group"] == json!(group))
        .map(|r| (r["epoch"].as_u64().unwrap(), r["newest"].as_bool().unwrap())).collect();
    assert_eq!(records, [(0, true), (1, true)], "one when its hub held the group, one when Bob was added: {:?}", told[1]);
    let sorted = |mut v: Vec<String>| { v.sort(); json!(v) };
    assert_eq!(w.laptop.m.state()["group_records"][&group]["roster"], sorted(vec![key("alice").did(), key("bob").did()]));

    // a commit that changes the roster: a record; one that does not: none
    let out = json!([w.phone.m.add_member(&group, &key("carol").did(), &key_packages_of(&carol), today() as f64).unwrap()]);
    let told = w.net.run(&mut [&mut w.phone, &mut w.laptop], 0, out);
    assert_eq!(ui(&told[1], "group_record").len(), 1, "{:?}", told[1]);
    assert_eq!(w.laptop.m.state()["group_records"][&group]["roster"], sorted(vec![key("alice").did(), key("bob").did(), key("carol").did()]));
    assert_eq!(w.laptop.m.state()["group_records"][&group]["epoch"], 2);
    let out = json!([w.phone.m.rekey(&group, today() as f64).unwrap()]);
    let told = w.net.run(&mut [&mut w.phone, &mut w.laptop], 0, out);
    assert!(ui(&told[1], "group_record").is_empty(), "{:?}", told[1]);

    // the record is archived as state, like a call event (M§12.2)
    assert!(w.net.log.iter().any(|p| p["class"] == "archive"), "the laptop archives what it was told");
    assert!(ui(&told[1], "message").is_empty());
}

#[test]
fn a_leaf_that_does_not_authenticate_is_listed_and_flagged() {
    let net = Net::new();
    let mut phone = net.device(&key("alice"), "alice-phone");
    let mut net = net;
    // Bob's delegation lapses in a hundred seconds
    let bob = raw(&key("bob"), &key("bob-phone"), 100);
    let out = phone.m.create_direct(&key("bob").did(), &key_packages_of(&bob), None, today() as f64).unwrap();
    let told = net.run(&mut [&mut phone], 0, out);
    let group = ui(&told[0], "committed")[0]["group"].as_str().unwrap().to_string();

    let conv = phone.m.conversations(today() as f64).into_iter().find(|c| c.group == group).unwrap();
    assert_eq!(conv.leaves.len(), 2);
    assert!(conv.leaves.iter().all(|l| l.authenticated));

    let conv = phone.m.conversations(today() as f64 + 200.0).into_iter().find(|c| c.group == group).unwrap();
    assert_eq!(conv.members, vec![key("alice").did()], "the identities whose leaves authenticate");
    assert_eq!(conv.leaves.len(), 2, "every leaf is listed");
    let lapsed = conv.leaves.iter().find(|l| l.device == key("bob-phone").did()).expect("Bob's leaf is not left out");
    assert_eq!((lapsed.authenticated, lapsed.identity.clone()), (false, Some(key("bob").did())));
    assert!(conv.leaves.iter().any(|l| l.device == key("alice-phone").did() && l.authenticated));
}
