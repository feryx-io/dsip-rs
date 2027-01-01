//! The leaves a commit brings and the leaf it comes from, at a member's device, and the removal of leaves that are no
//! longer live: devices on real MLS, a mailbox that orders whatever they deposit, and a member of another identity
//! driven by hand.
//!
//! Spec: M§6.2 "Leaves a commit brings, and the leaf it comes from" (2.0, spec-gap 222) — a member does not merge a
//! commit that brings a leaf whose delegation its subject did not sign; it merges one whose delegation has run out,
//! and that leaf is unauthenticated; it removes a leaf of a revoked device at once and one that expired 7 days ago.
//! M§6.2 "Renewal"; M§6.5 and spec-gap 58 (a removal another member made first is not proposed again).
//! M§6.2 "How a delegation stands" (2.0, spec-gap 228) — a delegation under a key its subject retired is lapsed at a
//! device that kept the key and not its subject's at one that never held it; its leaf is removed at once after a
//! `compromised` rotation, and otherwise 7 days after the rotation.
//! §7.4 "Lifetime" (2.0, spec-gap 231) — a delegation that lasts longer than 30 days is none, unless the device is in
//! transition (`Messenger::set_delegation_lifetime`).

use openmls::prelude::tls_codec::{Deserialize as _, Serialize as _};
use openmls::prelude::*;
use serde_json::{json, Value};

use dsip_core::delegation::{delegation_payload, DelegationLifetime};
use dsip_core::did::{DidDocument, StaticResolver};
use dsip_core::envelope::{sign, Context, Envelope};
use dsip_core::keys::KeyPair;
use dsip_messaging::mls_wire::EXT_DSIP_DELEGATION;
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
const DAY: i64 = 86_400;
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

/// The parameters of a new leaf carrying `delegation`.
fn leaf_with(delegation: &Envelope) -> LeafNodeParameters {
    let ext = Extension::Unknown(EXT_DSIP_DELEGATION, UnknownExtension(compact(delegation).into_bytes()));
    LeafNodeParameters::builder().with_extensions(Extensions::single(ext).unwrap()).build()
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

/// The deposits among what a device returned, as payloads.
fn deposits(events: &[Value]) -> Vec<Value> {
    events.iter().filter_map(|e| e.as_str().or(e["send"].as_str())).filter_map(|f| wire::payload_of(&Envelope::from_frame(f).ok()?))
        .filter(|p| p["type"] == "deposit").collect()
}

/// The identity a device of Alice's starts from, its delegation live until `today() + lives`.
fn identity_json(name: &str, lives: i64) -> String {
    let (alice, device) = (key("alice"), key(name));
    json!({"identity": alice.did(), "display_name": name, "device_seed_hex": device.secret_hex(), "controller_seed_hex": alice.secret_hex(),
           "delegation": delegation(&alice, &device, &alice, lives).frame()}).to_string()
}

/// One of Alice's devices.
struct Dev {
    m: Messenger,
    did: String,
}

/// The mailbox of every device here and the hub of every group: it accepts each deposit under the next seq and hands
/// it on to the other devices, at the time `now`.
struct Net {
    key: KeyPair,
    now: i64,
    seqs: std::collections::BTreeMap<String, i64>,
    cursor: u64,
    /// Every deposit, as its payload.
    log: Vec<Value>,
}

impl Net {
    fn new() -> Net {
        Net { key: key("mailbox"), now: today(), seqs: Default::default(), cursor: 0, log: vec![] }
    }

    fn did(&self) -> String {
        self.key.did()
    }

    fn device(&self, name: &str, lives: i64) -> Dev {
        Dev { m: Messenger::new(&identity_json(name, lives), &self.did(), "wss://mbx.example/dsip", None, today() as f64).unwrap(), did: key(name).did() }
    }

    fn next(&mut self, group: &str) -> i64 {
        let seq = self.seqs.entry(group.to_string()).or_default();
        *seq += 1;
        *seq
    }

    fn item(&mut self, class: &str, group: &str, mls: &str, seq: Option<i64>) -> Value {
        self.cursor += 1;
        let mut item = json!({"cursor": format!("c{:08}", self.cursor), "stored_at": self.now, "class": class, "group": group, "mls": mls});
        if let Some(seq) = seq {
            item["seq"] = json!(seq);
        }
        item
    }

    /// Hand `item` to `d`: what the device returned.
    fn deliver(&mut self, d: &mut Dev, item: Value) -> Vec<Value> {
        let frame = wire::items(&self.key, &d.did, self.now, None, vec![item], Value::Null).frame();
        events(d.m.inbound(&frame, self.now as f64))
    }

    /// A sync of `d` is answered through to its end: the device has caught up with its mailbox.
    fn caught_up(&mut self, d: &mut Dev) -> Vec<Value> {
        let frame = wire::items(&self.key, &d.did, self.now, Some("01J0000000000000000000SYNC"), vec![], Value::Null).frame();
        events(d.m.inbound(&frame, self.now as f64))
    }

    /// A handshake message of the member driven by hand, ordered under the next seq and handed to `d`.
    fn handshake(&mut self, d: &mut Dev, group: &str, mls: &str) -> Vec<Value> {
        let seq = self.next(group);
        let item = self.item("handshake", group, mls, Some(seq));
        self.deliver(d, item)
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
            let reply = wire::accepted(&self.key, p["from"].as_str().unwrap(), self.now, p["id"].as_str().unwrap(), extra);
            queue.extend(events(devs[i].m.inbound(&reply.frame(), self.now as f64)).into_iter().map(|e| (i, e)));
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

    /// A text of Bob's sent at `now`, as the application message he would deposit.
    fn text(&mut self, conversation: &str, text: &str, now: i64) -> String {
        let obj = json!({"object": "content", "id": dsip_core::ulid::Ulid::generate_at(now as u64 * 1000).as_str(), "conversation": conversation,
                         "sender": key("bob").did(), "sent_at": now, "kind": "text", "purpose": "message", "content_type": "text/plain", "text": text});
        b64(&Self::bytes(&self.group.create_message(self.device.provider(), &self.device.signer(), &serde_json::to_vec(&obj).unwrap()).unwrap()))
    }

    /// A commit of Bob's that replaces his leaf with one of `params`, staged on his side.
    fn update(&mut self, params: LeafNodeParameters) -> String {
        b64(&Self::bytes(self.group.self_update(self.device.provider(), &self.device.signer(), params).unwrap().commit()))
    }

    /// The commit Bob staged was ordered: he merges it.
    fn merge(&mut self) {
        self.group.merge_pending_commit(self.device.provider()).unwrap();
    }

    /// The commit Bob staged was not ordered: he drops it.
    fn discard(&mut self) {
        self.group.clear_pending_commit(self.device.provider().storage()).unwrap();
    }

    /// Bob follows a commit another member deposited: how its leaves stand at `now`, as the hub is asked.
    fn follow(&mut self, deposit: &Value, now: i64) -> Value {
        let commit = MlsMessageIn::tls_deserialize(&mut &dsip_core::b64::decode(deposit["mls"].as_str().unwrap()).unwrap()[..]).unwrap();
        let processed = self.group.process_message(self.device.provider(), commit.try_into_protocol_message().unwrap()).unwrap();
        let Sender::Member(sender) = *processed.sender() else { panic!("a member's commit") };
        let ProcessedMessageContent::StagedCommitMessage(staged) = processed.into_content() else { panic!("a commit") };
        let resolver = StaticResolver::default();
        let described = dsip_mls::commit_leaves(self.group.public_group(), &staged, sender, &Context::new(now, &resolver), &dsip_mls::KeptKeys::new(), "hub");
        self.group.merge_staged_commit(self.device.provider(), *staged).unwrap();
        described
    }
}

/// Alice's phone in a direct conversation with Bob, whose device joined from its welcome. The phone's delegation
/// runs `phone_lives` seconds from `today()`, Bob's `bob_lives`.
struct World {
    net: Net,
    phone: Dev,
    bob: Bob,
    group: String,
    conversation: String,
}

fn world(phone_lives: i64, bob_lives: i64) -> World {
    world_under(phone_lives, bob_lives, DelegationLifetime::Required)
}

/// [`world`], with the phone applying the lifetime rule of §7.4 as `lifetime` says.
fn world_under(phone_lives: i64, bob_lives: i64, lifetime: DelegationLifetime) -> World {
    let mut net = Net::new();
    let mut phone = net.device("alice-phone", phone_lives);
    phone.m.set_delegation_lifetime(lifetime);
    let (bob, bob_phone) = (key("bob"), key("bob-phone"));
    let device = Device::new(bob_phone.clone(), compact(&delegation(&bob, &bob_phone, &bob, bob_lives)));
    let out = phone.m.create_direct(&bob.did(), &key_packages_of(&device), None, today() as f64).unwrap();
    let told = net.run(&mut [&mut phone], 0, out);
    let group = ui(&told[0], "committed")[0]["group"].as_str().unwrap().to_string();
    let welcome = dsip_core::b64::decode(net.last("handshake", &group)["welcome"].as_str().unwrap()).unwrap();
    let joined = device.join(&welcome).unwrap();
    let conversation = phone.m.state()["convs"][&group]["conversation"].as_str().unwrap().to_string();
    World { net, phone, bob: Bob { device, group: joined }, group, conversation }
}

impl World {
    fn conv(&self) -> dsip_messaging_device::types::Conversation {
        self.phone.m.conversations(self.net.now as f64).into_iter().find(|c| c.group == self.group).expect("in the conversation")
    }

    fn bobs_leaf(&self) -> Option<dsip_messaging_device::types::Leaf> {
        self.conv().leaves.into_iter().find(|l| l.device == key("bob-phone").did())
    }
}

/// A revocation of Bob's device, as Bob's document publishes it.
fn bobs_document_revoking_his_device() -> DidDocument {
    let bob = key("bob");
    let dsip = json!({"core": "2.0", "min_core": "2.0", "profiles": [], "extensions": [], "critical": []});
    let id = dsip_core::ulid::Ulid::generate_at(today() as u64 * 1000).as_str().to_string();
    let p = dsip_core::delegation::revocation_payload(dsip, &id, &bob.did(), &key("bob-phone").did(), today(), "lost", today());
    DidDocument { id: bob.did(), delegation_revocations: vec![json!(compact(&sign(&p, &bob, &bob.kid())))], ..Default::default() }
}

#[test]
fn a_commit_with_a_leaf_its_subject_did_not_sign_is_not_merged_and_the_commits_after_it_are_followed() {
    let mut w = world(29 * DAY, 29 * DAY);
    let epoch = w.conv().epoch;

    // Bob's commit replaces his leaf with one whose delegation his device signed for itself; the hub here orders it
    let (bob, bob_phone) = (key("bob"), key("bob-phone"));
    let unsigned = w.bob.update(leaf_with(&delegation(&bob, &bob_phone, &bob_phone, 29 * DAY)));
    let out = w.net.handshake(&mut w.phone, &w.group, &unsigned);
    let dropped = ui(&out, "dropped");
    assert!(dropped.len() == 1 && dropped[0]["why"].as_str().unwrap().contains("commit-leaf-unauthenticated"), "{out:?}");
    assert!(ui(&out, "epoch").is_empty(), "{out:?}");
    assert_eq!(w.conv().epoch, epoch, "the group is as it was");
    assert!(w.conv().leaves.iter().all(|l| l.authenticated));
    w.bob.discard();

    // the commit that was truly ordered for that epoch is followed, and what Bob says after it is read
    let honest = w.bob.update(LeafNodeParameters::default());
    let out = w.net.handshake(&mut w.phone, &w.group, &honest);
    assert_eq!(ui(&out, "epoch").len(), 1, "{out:?}");
    w.bob.merge();
    assert_eq!(w.conv().epoch, epoch + 1);
    let text = w.bob.text(&w.conversation, "still here", today());
    let seq = w.net.next(&w.group);
    let item = w.net.item("application", &w.group, &text, Some(seq));
    let out = w.net.deliver(&mut w.phone, item);
    assert!(ui(&out, "message").iter().any(|m| m["text"] == "still here"), "{out:?}");
}

#[test]
fn a_commit_with_a_leaf_whose_delegation_ran_out_is_merged_and_the_leaf_is_flagged() {
    // Bob's delegation runs out in a hundred seconds
    let mut w = world(29 * DAY, 100);
    let epoch = w.conv().epoch;
    w.net.now = today() + 200;
    assert_eq!(w.bobs_leaf().map(|l| l.authenticated), Some(false));

    // a commit from that leaf, bringing a leaf with the same delegation, which a hub ordered: merged, as it is by a
    // member that processed it while the delegation was live
    let commit = w.bob.update(LeafNodeParameters::default());
    let out = w.net.handshake(&mut w.phone, &w.group, &commit);
    let epochs = ui(&out, "epoch");
    assert_eq!(epochs.len(), 1, "{out:?}");
    assert_eq!(epochs[0]["by"], json!(key("bob").did()), "the commit is its identity's: {out:?}");
    assert!(ui(&out, "dropped").is_empty(), "{out:?}");
    w.bob.merge();
    assert_eq!(w.conv().epoch, epoch + 1);

    // the leaf is in the group, shown as one that does not authenticate
    let leaf = w.bobs_leaf().expect("Bob's leaf is listed");
    assert_eq!((leaf.authenticated, leaf.identity), (false, Some(key("bob").did())));
    assert_eq!(w.conv().members, vec![key("alice").did()]);
    // and what it says is not shown
    let text = w.bob.text(&w.conversation, "can you read this", today() + 200);
    let seq = w.net.next(&w.group);
    let item = w.net.item("application", &w.group, &text, Some(seq));
    let out = w.net.deliver(&mut w.phone, item);
    assert!(ui(&out, "message").is_empty() && ui(&out, "unauthenticated").len() == 1, "{out:?}");
    // an expiry of minutes is no reason to remove it
    assert!(deposits(&out).is_empty() && deposits(&w.net.caught_up(&mut w.phone)).is_empty());
}

#[test]
fn a_device_renews_the_delegation_in_its_leaf_after_it_ran_out() {
    // the phone's delegation runs out in a hundred seconds
    let mut w = world(100, 29 * DAY);
    w.net.now = today() + 200;
    let own = |w: &World| w.conv().leaves.into_iter().find(|l| l.device == key("alice-phone").did()).unwrap().authenticated;
    assert!(!own(&w));

    // it starts again under a renewed delegation and commits an Update
    w.phone.m = Messenger::new(&identity_json("alice-phone", 29 * DAY), &w.net.did(), "wss://mbx.example/dsip", Some(w.phone.m.save()), w.net.now as f64).unwrap();
    assert!(!own(&w), "the leaf still carries the delegation that ran out");
    let out = json!([w.phone.m.rekey(&w.group, w.net.now as f64).unwrap()]);
    let told = w.net.run(&mut [&mut w.phone], 0, out);
    assert_eq!(ui(&told[0], "committed").len(), 1, "{:?}", told[0]);
    assert!(own(&w), "the new leaf carries the renewed delegation");

    // the commit is the late renewal a hub orders: from a leaf that ran out, nothing but that leaf replaced, live
    let deposit = w.net.last("handshake", &w.group).clone();
    let described = w.bob.follow(&deposit, w.net.now);
    assert_eq!((&described["sender"]["delegation"], &described["path"]["delegation"]), (&json!("lapsed"), &json!("valid")));
    assert!(["adds", "removes", "updates"].iter().all(|k| described[*k] == json!([])), "{described}");
    assert_eq!(dsip_messaging::checks::check_commit_leaves(&described)["verdict"], "accept");
}

#[test]
fn a_renewed_delegation_goes_into_the_devices_key_packages_and_leaves() {
    // §7.4 "Lifetime" (2.0, spec-gap 231): renewed at half its lifetime; M§6.2 "Renewal": an Update carries it
    let mut w = world(29 * DAY, 29 * DAY);
    assert!(deposits(&w.net.caught_up(&mut w.phone)).is_empty());
    assert!(w.phone.m.leaves_to_renew().is_empty(), "the leaf carries the delegation held");
    let (issued, expires) = w.phone.m.delegation_times().unwrap();
    assert_eq!((issued, expires), (today() - 3600, today() + 29 * DAY));

    // half its lifetime on, its host issues the next one, for D-Delegation, and hands it over
    w.net.now = dsip_core::delegation::renewal_due_at(issued, expires);
    let (alice, phone) = (key("alice"), key("alice-phone"));
    let at = w.net.now - 60;
    let renewed = sign(&delegation_payload(&alice.did(), &phone.did(), at, dsip_core::delegation::longest_expiry(at), CAPS, Some(&phone.mls_public())), &alice, &alice.kid());
    assert!(w.phone.m.set_delegation(&delegation(&alice, &key("alice-laptop"), &alice, DAY).frame()).is_err(), "another device's is refused");
    let no_messaging = sign(&delegation_payload(&alice.did(), &phone.did(), at, at + DAY, &["dsip.signaling"], None), &alice, &alice.kid());
    assert!(w.phone.m.set_delegation(&no_messaging.frame()).is_err(), "one without dsip.messaging is refused");
    w.phone.m.set_delegation(&renewed.frame()).unwrap();
    assert_eq!(w.phone.m.delegation_times(), Some((at, at + 30 * DAY)));
    assert_eq!(w.phone.m.leaves_to_renew(), vec![w.group.clone()], "its leaf still carries the one before");

    // what it signs from now on presents the renewed delegation
    let hello = Envelope::from_frame(&w.phone.m.hello_frame("wss://mbx.example/dsip", w.net.now as f64)).unwrap();
    let header: Value = serde_json::from_slice(&dsip_core::b64::decode(&hello.protected).unwrap()).unwrap();
    assert_eq!(header["delegations"], json!([serde_json::to_value(&renewed).unwrap()]));

    // on its next tick: fresh KeyPackages, and an Update in the group
    let out = events(w.phone.m.tick(w.net.now as f64));
    let sent: Vec<Value> = out.iter().filter_map(|e| e["send"].as_str()).filter_map(|f| wire::payload_of(&Envelope::from_frame(f).ok()?)).collect();
    let uploads: Vec<&Value> = sent.iter().filter(|p| p["type"] == "key-packages").collect();
    assert_eq!(uploads.len(), 1, "{out:?}");
    let resolver = StaticResolver::default();
    let ctx = Context::new(w.net.now, &resolver);
    for kp in uploads[0]["key_packages"].as_array().unwrap().iter().chain([&uploads[0]["last_resort"]]) {
        let bytes = dsip_core::b64::decode(kp.as_str().unwrap()).unwrap();
        let (kp, who) = dsip_mls::authenticate_key_package(&bytes, w.bob.device.provider(), &ctx).expect("it authenticates");
        assert_eq!(who.device, phone.did());
        assert_eq!(carried(kp.leaf_node()), compact(&renewed), "a KeyPackage's leaf carries the renewed delegation");
        assert_eq!(kp.last_resort(), json!(dsip_core::b64::encode(&bytes)) == uploads[0]["last_resort"], "only the last-resort one is used again");
    }
    assert_eq!(deposits(&out).len(), 1, "one Update: {out:?}");
    let told = w.net.run(&mut [&mut w.phone], 0, out);
    assert_eq!(ui(&told[0], "committed").len(), 1, "{:?}", told[0]);
    assert!(w.phone.m.leaves_to_renew().is_empty(), "its leaf carries the renewed delegation");

    // the other member follows the commit: nothing but that leaf replaced, and the leaf carries the renewed delegation
    let deposit = w.net.last("handshake", &w.group).clone();
    let described = w.bob.follow(&deposit, w.net.now);
    assert_eq!((&described["sender"]["delegation"], &described["path"]["delegation"]), (&json!("valid"), &json!("valid")));
    assert!(["adds", "removes", "updates"].iter().all(|k| described[*k] == json!([])), "{described}");
    assert_eq!(dsip_messaging::checks::check_commit_leaves(&described)["verdict"], "accept");
    let member = w.bob.group.members().find(|m| BasicCredential::try_from(m.credential.clone()).unwrap().identity() == phone.did().as_bytes()).unwrap();
    assert_eq!(carried(w.bob.group.public_group().leaf(member.index).unwrap()), compact(&renewed));

    // and nothing more is committed, on later ticks or when the same delegation is handed over again
    w.phone.m.set_delegation(&renewed.frame()).unwrap();
    let out = events(w.phone.m.tick(w.net.now as f64 + 5.0));
    assert!(out.iter().all(|e| e["send"].as_str().is_none_or(str::is_empty)), "{out:?}");
}

/// The compact delegation a leaf node carries.
fn carried(leaf: &LeafNode) -> String {
    leaf.extensions()
        .iter()
        .find_map(|e| match e {
            Extension::Unknown(t, UnknownExtension(d)) if *t == EXT_DSIP_DELEGATION => Some(String::from_utf8(d.clone()).unwrap()),
            _ => None,
        })
        .expect("a leaf carries its delegation")
}

#[test]
fn a_device_whose_delegation_is_not_renewed_says_so_once_a_day() {
    // §7.4 "Lifetime" (2.0, spec-gap 231): a device that does not hold its identity's key needs a renewal from one
    // that does; until it has one it says so
    let mut w = world(29 * DAY, 29 * DAY);
    let (issued, expires) = w.phone.m.delegation_times().unwrap();
    let half = dsip_core::delegation::renewal_due_at(issued, expires);
    let said = |w: &mut World, at: i64| {
        w.net.now = at;
        let out = events(w.phone.m.tick(at as f64));
        ui(&out, "delegation_expiring").into_iter().cloned().collect::<Vec<_>>()
    };
    assert!(said(&mut w, half).is_empty(), "at half its lifetime a host that can renew does");
    assert!(said(&mut w, half + DAY - 1).is_empty());
    let late = said(&mut w, half + DAY);
    assert_eq!(late.len(), 1);
    assert_eq!(late[0]["expires_at"], json!(expires));
    assert!(said(&mut w, half + DAY + 3600).is_empty(), "once a day");
    assert_eq!(said(&mut w, half + 2 * DAY).len(), 1);
    assert_eq!(said(&mut w, expires + DAY)[0]["expires_at"], json!(expires), "and after it has run out");
}

#[test]
fn the_leaf_of_a_revoked_device_is_removed_by_another_members_device() {
    let mut w = world(29 * DAY, 29 * DAY);
    w.phone.m.add_document(bobs_document_revoking_his_device());
    // Bob revoked his device, and Alice's phone holds his document. Before it has caught up with its mailbox it
    // proposes nothing: what it holds of the group may be behind
    w.net.now = today() + 5;
    assert_eq!(w.bobs_leaf().map(|l| l.authenticated), Some(false));
    assert!(deposits(&events(w.phone.m.tick(w.net.now as f64))).is_empty());
    // caught up, it proposes the removal at once
    let out = w.net.caught_up(&mut w.phone);
    let sent = deposits(&out);
    assert_eq!(sent.len(), 1, "{out:?}");
    assert_eq!((sent[0]["class"].as_str(), sent[0]["group"].as_str()), (Some("handshake"), Some(w.group.as_str())));
    // once: the commit is with the hub
    assert!(deposits(&events(w.phone.m.tick(w.net.now as f64 + 1.0))).is_empty());

    let told = w.net.run(&mut [&mut w.phone], 0, out);
    let committed = ui(&told[0], "committed");
    assert_eq!(committed.len(), 1, "{:?}", told[0]);
    assert_eq!(committed[0]["op"]["device"], json!(key("bob-phone").did()), "{:?}", committed[0]);
    assert!(w.bobs_leaf().is_none(), "the leaf is gone");
    assert_eq!(w.conv().leaves.len(), 1);
    // Bob's device, were it to follow the group, is out of it
    let deposit = w.net.last("handshake", &w.group).clone();
    w.bob.follow(&deposit, w.net.now);
    assert!(!w.bob.group.is_active());
    assert!(deposits(&events(w.phone.m.tick(w.net.now as f64 + 2.0))).is_empty());
}

#[test]
fn a_member_is_removed_with_the_devices_whose_delegation_ran_out() {
    // Bob has two devices in the conversation; the delegation of one runs out in a hundred seconds
    let mut net = Net::new();
    let mut phone = net.device("alice-phone", 29 * DAY);
    let bob = key("bob");
    let of = |name: &str, lives: i64| Device::new(key(name), compact(&delegation(&bob, &key(name), &bob, lives)));
    let (short, long) = (of("bob-phone", 100), of("bob-laptop", 29 * DAY));
    let answer = json!({"type": "key-packages", "key_packages": [b64(&short.key_package().unwrap()), b64(&long.key_package().unwrap())]});
    let out = phone.m.create_direct(&bob.did(), &answer, None, today() as f64).unwrap();
    let told = net.run(&mut [&mut phone], 0, out);
    let group = ui(&told[0], "committed")[0]["group"].as_str().unwrap().to_string();
    let joined = short.join(&dsip_core::b64::decode(net.last("handshake", &group)["welcome"].as_str().unwrap()).unwrap()).unwrap();
    let mut gone = Bob { device: short, group: joined };
    net.now = today() + 200;
    let leaves = |d: &Dev| d.m.conversations(today() as f64 + 200.0).into_iter().find(|c| c.group == group).unwrap().leaves;
    assert_eq!(leaves(&phone).iter().filter(|l| !l.authenticated).count(), 1);

    let out = json!([phone.m.remove_member(&group, &bob.did(), net.now as f64).unwrap()]);
    let told = net.run(&mut [&mut phone], 0, out);
    assert_eq!(ui(&told[0], "roster").iter().map(|r| r["removed"].clone()).collect::<Vec<_>>(), [json!([bob.did()])], "{:?}", told[0]);
    assert_eq!(leaves(&phone).len(), 1, "every leaf of his is gone");
    let deposit = net.last("handshake", &group).clone();
    gone.follow(&deposit, net.now);
    assert!(!gone.group.is_active(), "the device whose delegation ran out is out of the group too");

    // and one all of whose devices ran out is a member still, to be removed
    let mut w = world(29 * DAY, 100);
    w.net.now = today() + 200;
    let out = json!([w.phone.m.remove_member(&w.group, &bob.did(), w.net.now as f64).unwrap()]);
    let told = w.net.run(&mut [&mut w.phone], 0, out);
    assert_eq!(ui(&told[0], "roster").iter().map(|r| r["removed"].clone()).collect::<Vec<_>>(), [json!([bob.did()])], "{:?}", told[0]);
    assert!(w.bobs_leaf().is_none());
}

#[test]
fn a_removal_another_device_made_first_is_not_proposed_again() {
    // Alice's phone and laptop in a group with Bob
    let mut net = Net::new();
    let (mut phone, mut laptop) = (net.device("alice-phone", 29 * DAY), net.device("alice-laptop", 29 * DAY));
    let (bob, bob_phone) = (key("bob"), key("bob-phone"));
    let device = Device::new(bob_phone.clone(), compact(&delegation(&bob, &bob_phone, &bob, 29 * DAY)));
    let frame = laptop.m.key_packages_frame(1, today() as f64).unwrap();
    let uploaded = wire::payload_of(&Envelope::from_frame(&frame).unwrap()).unwrap();
    net.run(&mut [&mut phone, &mut laptop], 1, json!([frame]));
    let own = json!({"type": "key-packages", "key_packages": uploaded["key_packages"]});
    let targets = std::collections::BTreeMap::from([(bob.did(), key_packages_of(&device))]);
    let out = phone.m.create_group(&targets, Some(&own), today() as f64).unwrap();
    let told = net.run(&mut [&mut phone, &mut laptop], 0, out);
    let group = ui(&told[0], "committed")[0]["group"].as_str().unwrap().to_string();
    let in_group = |d: &Dev| d.m.conversations(today() as f64 + 5.0).into_iter().find(|c| c.group == group);
    assert_eq!(in_group(&laptop).map(|c| c.leaves.len()), Some(3), "the laptop joined: {:?}", told[1]);

    // both come to hold Bob's revocation, and both propose the removal of his device's leaf
    phone.m.add_document(bobs_document_revoking_his_device());
    laptop.m.add_document(bobs_document_revoking_his_device());
    net.now = today() + 5;
    let (from_phone, from_laptop) = (net.caught_up(&mut phone), net.caught_up(&mut laptop));
    let (sent_phone, sent_laptop) = (deposits(&from_phone), deposits(&from_laptop));
    assert_eq!((sent_phone.len(), sent_laptop.len()), (1, 1), "{from_phone:?} {from_laptop:?}");

    // the hub orders the phone's, and answers the laptop's with a conflict
    let conflict = wire::error(&net.key, &laptop.did, net.now, Some(sent_laptop[0]["id"].as_str().unwrap()), "mailbox.commit-conflict", None);
    let out = events(laptop.m.inbound(&conflict.frame(), net.now as f64));
    assert!(out.iter().any(|e| e["sync"] == true) && ui(&out, "conflict").len() == 1 && deposits(&out).is_empty(), "{out:?}");
    let told = net.run(&mut [&mut phone, &mut laptop], 0, from_phone);
    assert_eq!(ui(&told[0], "committed").len(), 1, "{:?}", told[0]);
    assert!(ui(&told[1], "epoch").iter().any(|e| e["group"] == json!(group)), "{:?}", told[1]);

    // synced, the laptop finds the leaf gone and proposes nothing more
    let caught_up = wire::items(&net.key, &laptop.did, net.now, Some("01J0000000000000000000SYNC"), vec![], Value::Null).frame();
    let out = events(laptop.m.inbound(&caught_up, net.now as f64));
    assert_eq!(ui(&out, "no_longer_needed").len(), 1, "{out:?}");
    assert!(ui(&out, "repropose").is_empty() && deposits(&out).iter().all(|p| p["class"] != "handshake"), "{out:?}");
    assert_eq!(in_group(&laptop).map(|c| c.leaves.len()), Some(2));
    assert!(deposits(&events(laptop.m.tick(net.now as f64 + 1.0))).is_empty());
}

#[test]
fn a_leaf_whose_delegation_ran_out_is_removed_after_seven_days_and_not_before() {
    // Bob's delegation runs out a hundred seconds from now
    let mut w = world(29 * DAY, 100);
    let expired = today() + 100;
    assert!(deposits(&w.net.caught_up(&mut w.phone)).is_empty(), "nothing to remove while every leaf is live");

    w.net.now = expired + 7 * DAY - 1;
    let out = events(w.phone.m.tick(w.net.now as f64));
    assert!(deposits(&out).is_empty(), "six days and more, not yet seven: {out:?}");
    assert!(w.bobs_leaf().is_some_and(|l| !l.authenticated));

    w.net.now = expired + 7 * DAY;
    let out = events(w.phone.m.tick(w.net.now as f64));
    assert_eq!(deposits(&out).len(), 1, "{out:?}");
    let told = w.net.run(&mut [&mut w.phone], 0, out);
    assert_eq!(ui(&told[0], "committed")[0]["op"]["device"], json!(key("bob-phone").did()), "{:?}", told[0]);
    assert!(w.bobs_leaf().is_none());
}

#[test]
fn a_device_does_not_remove_its_own_leaf_nor_any_leaf_while_its_own_is_not_live() {
    // both delegations run out in a hundred seconds; two weeks on, the phone's own leaf is as lapsed as Bob's
    let mut w = world(100, 100);
    w.net.now = today() + 14 * DAY;
    let out = w.net.caught_up(&mut w.phone);
    assert!(deposits(&out).is_empty(), "{out:?}");
    assert_eq!(w.conv().leaves.len(), 2);
}

/// Bob as an identity with a mutable document (§7.5): `did:dsip` identities do not rotate.
const BOB_WEB: &str = "did:web:example.com:users:bob";

/// Bob's document naming `keys`, each under its fragment.
fn bobs_document(keys: &[(&str, &KeyPair)]) -> DidDocument {
    let methods: Vec<Value> = keys
        .iter()
        .map(|(frag, k)| {
            json!({"id": format!("{BOB_WEB}#{frag}"), "type": "JsonWebKey", "controller": BOB_WEB,
                   "publicKeyJwk": {"kty": "AKP", "alg": "ML-DSA-65-Ed25519", "pub": b64(k.public())}})
        })
        .collect();
    serde_json::from_value(json!({"id": BOB_WEB, "verificationMethod": methods})).unwrap()
}

/// A delegation of `device` by Bob's `did:web`, signed by `signer` as the method `frag`, live until `today() + lives`.
fn bobs_delegation(device: &KeyPair, signer: &KeyPair, frag: &str, lives: i64) -> Envelope {
    sign(&delegation_payload(BOB_WEB, &device.did(), today() - 3600, today() + lives, CAPS, Some(&device.mls_public())), signer, &format!("{BOB_WEB}#{frag}"))
}

/// Bob's `key-rotation` record from `key-1` to `key-2` (§7.5), signed by `signer`.
fn bobs_rotation(signer: &KeyPair, reason: &str, issued_at: i64) -> String {
    let id = dsip_core::ulid::Ulid::generate_at(issued_at as u64 * 1000).as_str().to_string();
    let p = json!({"dsip": {"core": "2.0", "min_core": "2.0", "profiles": [], "extensions": [], "critical": []}, "type": "key-rotation", "id": id,
                   "from": BOB_WEB, "subject": BOB_WEB, "previous": format!("{BOB_WEB}#key-1"), "next": format!("{BOB_WEB}#key-2"),
                   "next_public_key_multibase": format!("u{}", b64(key("bob-next").public())), "reason": reason, "devices": [key("bob-phone").did()],
                   "issued_at": issued_at, "expires_at": issued_at + DAY});
    sign(&p, signer, &format!("{BOB_WEB}#key-1")).frame()
}

/// Alice's phone in a direct conversation with Bob's `did:web` identity, whose document names `key-1` and whose
/// device joined under a delegation that key signed.
fn web_world() -> World {
    let mut net = Net::new();
    let mut phone = net.device("alice-phone", 29 * DAY);
    phone.m.add_document(bobs_document(&[("key-1", &key("bob"))]));
    let bob_phone = key("bob-phone");
    let device = Device::new(bob_phone.clone(), compact(&bobs_delegation(&bob_phone, &key("bob"), "key-1", 29 * DAY)));
    let out = phone.m.create_direct(BOB_WEB, &key_packages_of(&device), None, today() as f64).unwrap();
    let told = net.run(&mut [&mut phone], 0, out);
    let group = ui(&told[0], "committed")[0]["group"].as_str().unwrap().to_string();
    let welcome = dsip_core::b64::decode(net.last("handshake", &group)["welcome"].as_str().unwrap()).unwrap();
    let joined = device.join(&welcome).unwrap();
    let conversation = phone.m.state()["convs"][&group]["conversation"].as_str().unwrap().to_string();
    World { net, phone, bob: Bob { device, group: joined }, group, conversation }
}

#[test]
fn a_commit_with_a_leaf_under_a_key_its_subject_retired_is_merged_where_the_key_was_kept() {
    let mut w = web_world();
    let epoch = w.conv().epoch;
    assert_eq!(w.bobs_leaf().map(|l| l.authenticated), Some(true));

    // Bob rotates his key, for no pressing reason, and Alice's phone resolves his document again
    w.phone.m.add_document(bobs_document(&[("key-2", &key("bob-next"))]));
    w.net.now = today() + 60;
    assert_eq!(w.bobs_leaf().map(|l| l.authenticated), Some(false), "a delegation under the retired key no longer verifies");
    assert_eq!(w.phone.m.state()["verified_keys"]["retired"][BOB_WEB][0]["kid"], json!(format!("{BOB_WEB}#key-1")));

    // a commit of Bob's that a hub ordered before the rotation, bringing a leaf under the same delegation: the phone
    // kept the key it verified as Bob's, so the leaf is his and lapsed, and the commit is merged — also after a restart
    w.phone.m = Messenger::new(&identity_json("alice-phone", 29 * DAY), &w.net.did(), "wss://mbx.example/dsip", Some(w.phone.m.save()), w.net.now as f64).unwrap();
    w.phone.m.add_document(bobs_document(&[("key-2", &key("bob-next"))]));
    let commit = w.bob.update(LeafNodeParameters::default());
    let out = w.net.handshake(&mut w.phone, &w.group, &commit);
    let epochs = ui(&out, "epoch");
    assert_eq!(epochs.len(), 1, "{out:?}");
    assert_eq!(epochs[0]["by"], json!(BOB_WEB), "the commit is its identity's: {out:?}");
    assert!(ui(&out, "dropped").is_empty(), "{out:?}");
    w.bob.merge();
    assert_eq!(w.conv().epoch, epoch + 1);

    // the leaf is in the group, Bob's, and unauthenticated: what it says is not shown
    let leaf = w.bobs_leaf().expect("Bob's leaf is listed");
    assert_eq!((leaf.authenticated, leaf.identity), (false, Some(BOB_WEB.to_string())));
    let obj = json!({"object": "content", "id": dsip_core::ulid::Ulid::generate_at(w.net.now as u64 * 1000).as_str(), "conversation": w.conversation,
                     "sender": BOB_WEB, "sent_at": w.net.now, "kind": "text", "purpose": "message", "content_type": "text/plain", "text": "hello"});
    let text = b64(&Bob::bytes(&w.bob.group.create_message(w.bob.device.provider(), &w.bob.device.signer(), &serde_json::to_vec(&obj).unwrap()).unwrap()));
    let seq = w.net.next(&w.group);
    let item = w.net.item("application", &w.group, &text, Some(seq));
    let out = w.net.deliver(&mut w.phone, item);
    assert!(ui(&out, "message").is_empty() && ui(&out, "unauthenticated").len() == 1, "{out:?}");

    // a rotation of minutes ago, with no reason known, is no reason to remove the leaf; one of 7 days ago is
    assert!(deposits(&out).is_empty() && deposits(&w.net.caught_up(&mut w.phone)).is_empty());
    w.net.now = today() + 7 * DAY - 60;
    assert!(deposits(&w.net.caught_up(&mut w.phone)).is_empty(), "not yet 7 days after the phone found the key gone");
    w.net.now = today() + 7 * DAY + 120;
    let out = w.net.caught_up(&mut w.phone);
    assert_eq!(deposits(&out).len(), 1, "{out:?}");
    let told = w.net.run(&mut [&mut w.phone], 0, out);
    assert_eq!(ui(&told[0], "committed")[0]["op"]["device"], json!(key("bob-phone").did()), "{:?}", told[0]);
    assert!(w.bobs_leaf().is_none(), "the leaf is gone");
    // and with Bob in no group of the phone's any more, his retired key is let go
    w.phone.m.tick(w.net.now as f64 + 1.0);
    assert_eq!(w.phone.m.state()["verified_keys"]["retired"], json!({}));
}

#[test]
fn a_commit_with_a_leaf_under_a_retired_key_is_not_merged_where_the_key_was_never_held() {
    let mut w = web_world();
    let epoch = w.conv().epoch;

    // the phone starts again from a state that kept no keys, and resolves Bob's document after he rotated: it holds
    // `key-2`, and never held `key-1`
    let mut saved: Value = serde_json::from_str(&w.phone.m.save()).unwrap();
    saved["state"].as_object_mut().unwrap().remove("verified_keys");
    w.net.now = today() + 60;
    w.phone.m = Messenger::new(&identity_json("alice-phone", 29 * DAY), &w.net.did(), "wss://mbx.example/dsip", Some(saved.to_string()), w.net.now as f64).unwrap();
    w.phone.m.add_document(bobs_document(&[("key-2", &key("bob-next"))]));
    assert_eq!(w.phone.m.state()["verified_keys"]["retired"], json!({}));

    // the same commit: the phone cannot tell the leaf's delegation from one Bob never signed, and does not merge it
    let commit = w.bob.update(LeafNodeParameters::default());
    let out = w.net.handshake(&mut w.phone, &w.group, &commit);
    let dropped = ui(&out, "dropped");
    assert!(dropped.len() == 1 && dropped[0]["why"].as_str().unwrap().contains("commit-leaf-unauthenticated"), "{out:?}");
    assert!(ui(&out, "epoch").is_empty(), "{out:?}");
    assert_eq!(w.conv().epoch, epoch, "the group is as it was");
    // nor does it remove the leaf it holds: it has no rotation to count from
    w.net.now = today() + 8 * DAY;
    assert!(deposits(&w.net.caught_up(&mut w.phone)).is_empty());
}

#[test]
fn a_key_nobody_resolved_is_not_kept_from_what_a_peer_presents() {
    let mut w = web_world();
    let epoch = w.conv().epoch;
    // a leaf whose delegation is signed as `key-0`, a method Bob's document never named to the phone: no key the
    // phone holds for Bob signed it, whatever the commit carries
    let stranger = key("bob-old");
    let commit = w.bob.update(leaf_with(&bobs_delegation(&key("bob-phone"), &stranger, "key-0", 29 * DAY)));
    let out = w.net.handshake(&mut w.phone, &w.group, &commit);
    let dropped = ui(&out, "dropped");
    assert!(dropped.len() == 1 && dropped[0]["why"].as_str().unwrap().contains("commit-leaf-unauthenticated"), "{out:?}");
    assert_eq!(w.conv().epoch, epoch);
    // a rotation record signed by a key the phone never verified as Bob's is not taken
    assert!(!w.phone.m.hold_key_rotation(&bobs_rotation(&stranger, "compromised", today())));
    assert_eq!(w.phone.m.state()["verified_keys"]["retired"], json!({}));
}

#[test]
fn the_leaf_under_a_key_retired_as_compromised_is_removed_at_once() {
    let mut w = web_world();
    // Bob's record says his key was compromised; then his document names the new one
    assert!(w.phone.m.hold_key_rotation(&bobs_rotation(&key("bob"), "compromised", today() + 2)));
    w.phone.m.add_document(bobs_document(&[("key-2", &key("bob-next"))]));
    w.net.now = today() + 5;
    assert_eq!(w.bobs_leaf().map(|l| l.authenticated), Some(false));
    let kept = w.phone.m.state()["verified_keys"]["retired"][BOB_WEB][0].clone();
    assert_eq!((&kept["reason"], &kept["since"]), (&json!("compromised"), &json!(today() + 2)), "{kept}");

    // caught up, the phone proposes the removal at once
    let out = w.net.caught_up(&mut w.phone);
    let sent = deposits(&out);
    assert_eq!(sent.len(), 1, "{out:?}");
    assert_eq!((sent[0]["class"].as_str(), sent[0]["group"].as_str()), (Some("handshake"), Some(w.group.as_str())));
    let told = w.net.run(&mut [&mut w.phone], 0, out);
    let committed = ui(&told[0], "committed");
    assert_eq!(committed.len(), 1, "{:?}", told[0]);
    assert_eq!(committed[0]["op"]["device"], json!(key("bob-phone").did()), "{:?}", committed[0]);
    assert!(w.bobs_leaf().is_none(), "the leaf is gone");
}

#[test]
fn a_rotation_record_that_arrives_after_the_document_says_why_and_when() {
    let mut w = web_world();
    w.phone.m.add_document(bobs_document(&[("key-2", &key("bob-next"))]));
    w.net.now = today() + 5;
    assert!(deposits(&w.net.caught_up(&mut w.phone)).is_empty(), "a rotation just found, its reason unknown");
    // the record, signed by the key the phone kept: the key was lost
    assert!(w.phone.m.hold_key_rotation(&bobs_rotation(&key("bob"), "lost", today() + 1)));
    let out = w.net.caught_up(&mut w.phone);
    assert_eq!(deposits(&out).len(), 1, "{out:?}");
}

/// A revocation the host made goes to the mailbox in a `mailbox-config`, again at the next binding while it is not answered,
/// and every `hello` presents it. Spec: §7.4 "Presented alongside", M§12.4.
#[test]
fn a_revocation_of_a_sibling_goes_to_the_mailbox_and_with_every_hello() {
    let mut w = world(29 * DAY, 29 * DAY);
    let (alice, lost) = (key("alice"), key("alice-laptop"));
    let now = w.net.now;
    let dsip = dsip_core::version::version_block(&dsip_core::version::Supported::all_known(), &[]);
    let id = dsip_core::ulid::Ulid::generate_at(now as u64 * 1000).to_string();
    let rev = sign(&dsip_core::delegation::revocation_payload(dsip, &id, &alice.did(), &lost.did(), now, "lost", now), &alice, &alice.kid());
    let carries = |frame: &str| {
        let p = wire::payload_of(&Envelope::from_frame(frame).unwrap()).unwrap();
        p["type"] == "mailbox-config" && p["subject"] == json!(alice.did()) && p["revoked_delegations"] == json!([compact(&rev)])
    };
    let out = events(vec![w.phone.m.revoke_device(rev.clone(), now as f64)]);
    assert!(out[0]["send"].as_str().is_some_and(carries), "{out:?}");
    let again = w.phone.m.on_bound(now as f64);
    assert_eq!(again.iter().filter(|f| carries(f)).count(), 1, "not answered: sent again");
    let hello = Envelope::from_frame(&w.phone.m.hello_frame("wss://mbx.example/dsip", now as f64)).unwrap();
    let header: Value = serde_json::from_slice(&dsip_core::b64::decode(&hello.protected).unwrap()).unwrap();
    assert_eq!(header["revocations"], json!([serde_json::to_value(&rev).unwrap()]));
}

/// Bob's client is from before the 30-day bound: his device's delegation lasts a year. Alice's phone was updated.
#[test]
fn a_member_whose_delegation_lasts_a_year_is_followed_in_transition_and_not_without() {
    for (lifetime, followed) in [(DelegationLifetime::Optional, true), (DelegationLifetime::Required, false)] {
        // the conversation is from before the phone was updated
        let mut w = world_under(29 * DAY, 364 * DAY, DelegationLifetime::Optional);
        let saved = w.phone.m.save();
        w.phone.m = Messenger::new(&identity_json("alice-phone", 29 * DAY), &w.net.did(), "wss://mbx.example/dsip", Some(saved), today() as f64).unwrap();
        w.phone.m.set_delegation_lifetime(lifetime);
        assert_eq!(w.bobs_leaf().map(|l| l.authenticated), Some(followed), "{lifetime}");

        let says = |w: &mut World, text: &str| {
            let mls = w.bob.text(&w.conversation, text, today());
            let seq = w.net.next(&w.group);
            let item = w.net.item("application", &w.group, &mls, Some(seq));
            let out = w.net.deliver(&mut w.phone, item);
            ui(&out, "message").iter().any(|m| m["text"] == text)
        };
        assert_eq!(says(&mut w, "from the old client"), followed, "{lifetime}");

        // Bob updates too: his client renews the delegation within the bound, and commits it to the group
        let (bob, bob_phone) = (key("bob"), key("bob-phone"));
        let renewal = w.bob.update(leaf_with(&delegation(&bob, &bob_phone, &bob, 29 * DAY)));
        let out = w.net.handshake(&mut w.phone, &w.group, &renewal);
        w.bob.merge();
        assert_eq!(ui(&out, "epoch").len(), usize::from(followed), "{lifetime}: {out:?}");
        assert_eq!(says(&mut w, "from the new client"), followed, "{lifetime}");

        if followed {
            // from here on the phone needs the setting no more
            w.phone.m.set_delegation_lifetime(DelegationLifetime::Required);
            assert_eq!(w.bobs_leaf().map(|l| l.authenticated), Some(true));
            assert!(says(&mut w, "after the transition"));
        }
    }
}

// ---- M§6.2 "A leaf whose document is not held" (2.0, spec-gap 269)

impl World {
    /// The phone starts again from what it saved, holding no document.
    fn restart(&mut self) {
        self.phone.m = Messenger::new(&identity_json("alice-phone", 29 * DAY), &self.net.did(), "wss://mbx.example/dsip", Some(self.phone.m.save()), self.net.now as f64).unwrap();
    }

    /// The clock moves to `now`, and the phone is told.
    fn tick(&mut self, now: i64) -> Vec<Value> {
        self.net.now = now;
        events(self.phone.m.tick(now as f64))
    }

    /// Bob's text `text`, ordered by the hub and handed to the phone.
    fn bob_says(&mut self, text: &str) -> Vec<Value> {
        let mut obj = json!({"object": "content", "id": "", "conversation": self.conversation, "sender": BOB_WEB, "sent_at": self.net.now, "kind": "text",
                             "purpose": "message", "content_type": "text/plain", "text": text});
        let seq = self.net.next(&self.group);
        obj["id"] = json!(dsip_core::ulid::Ulid::from_parts(self.net.now as u64 * 1000 + seq as u64, [seq as u8; 10]).as_str());
        let m = self.bob.group.create_message(self.bob.device.provider(), &self.bob.device.signer(), &serde_json::to_vec(&obj).unwrap()).unwrap();
        let item = self.net.item("application", &self.group, &b64(&Bob::bytes(&m)), Some(seq));
        self.net.deliver(&mut self.phone, item)
    }
}

fn texts(events: &[Value]) -> Vec<&str> {
    ui(events, "message").iter().filter_map(|m| m["text"].as_str()).collect()
}

#[test]
fn what_a_member_whose_document_is_not_held_sends_waits_for_it_and_is_shown_in_order() {
    let mut w = web_world();
    let epoch = w.conv().epoch;
    w.restart();
    assert!(w.phone.m.documents_wanted().is_empty(), "nothing needs one yet");

    let out = w.bob_says("one");
    assert!(texts(&out).is_empty() && ui(&out, "unauthenticated").is_empty(), "{out:?}");
    assert_eq!(ui(&out, "documents_wanted")[0]["identities"], json!([BOB_WEB]), "{out:?}");
    assert_eq!(w.phone.m.documents_wanted(), [BOB_WEB]);
    // his commit and what he says in the epoch after it come behind, also over another restart
    let commit = w.bob.update(LeafNodeParameters::default());
    let out = w.net.handshake(&mut w.phone, &w.group.clone(), &commit);
    assert!(ui(&out, "epoch").is_empty() && ui(&out, "hold").len() == 1, "{out:?}");
    w.bob.merge();
    w.restart();
    assert!(texts(&w.bob_says("two")).is_empty());
    assert_eq!(w.phone.m.documents_wanted(), [BOB_WEB], "asked for again after a restart");
    // longer than a gap may stay open: what waits is no gap, and the phone does not join anew
    let out = w.tick(today() + 3600);
    assert!(out.is_empty(), "{out:?}");

    w.phone.m.add_document(bobs_document(&[("key-1", &key("bob"))]));
    let out = w.tick(today() + 3601);
    assert_eq!(texts(&out), ["one", "two"], "{out:?}");
    assert_eq!(ui(&out, "epoch").len(), 1, "{out:?}");
    assert_eq!(w.conv().epoch, epoch + 1);
    assert!(w.phone.m.documents_wanted().is_empty());
    assert_eq!(texts(&w.bob_says("three")), ["three"]);
}

#[test]
fn a_document_that_cannot_be_had_is_waited_for_a_day_and_once() {
    let mut w = web_world();
    w.restart();
    w.bob_says("one");
    assert!(w.tick(today() + DAY - 1).is_empty(), "not yet a day");
    let out = w.tick(today() + DAY);
    assert_eq!(ui(&out, "unauthenticated").len(), 1, "{out:?}");
    // the group goes on: the next is not waited for, and the document still asked for
    let out = w.bob_says("two");
    assert!(ui(&out, "unauthenticated").len() == 1 && ui(&out, "documents_wanted").is_empty(), "{out:?}");
    w.restart();
    assert_eq!(ui(&w.bob_says("three"), "unauthenticated").len(), 1, "nor after a restart");
    assert_eq!(w.phone.m.documents_wanted(), [BOB_WEB]);
    w.phone.m.add_document(bobs_document(&[("key-1", &key("bob"))]));
    assert_eq!(texts(&w.bob_says("four")), ["four"]);
}

/// A group Carol made with Bob's `did:web` device and Alice's phone, `leaf` being the delegation in Bob's leaf: the
/// phone, the network, and the Welcome that waits to be delivered.
fn invited(leaf: Envelope) -> (Net, Dev, Device, MlsGroup, Value) {
    let mut net = Net::new();
    let mut phone = net.device("alice-phone", 29 * DAY);
    let (carol, carol_phone, bob_phone) = (key("carol"), key("carol-phone"), key("bob-phone"));
    let by = Device::new(carol_phone.clone(), compact(&delegation(&carol, &carol_phone, &carol, 29 * DAY)));
    let bob = Device::new(bob_phone, compact(&leaf));
    let upload = phone.m.key_packages_frame(1, today() as f64).unwrap();
    let kp = wire::payload_of(&Envelope::from_frame(&upload).unwrap()).unwrap()["key_packages"][0].as_str().and_then(dsip_core::b64::decode);
    let conv = json!({"conversation": dsip_core::ulid::Ulid::generate_at(today() as u64 * 1000).as_str(), "kind": "group",
                      "hub": {"did": net.did(), "uri": "wss://mbx.example/dsip"}, "successor_of": null});
    let mut group = by.create_group(b"a group of three", &serde_json::to_vec(&conv).unwrap()).unwrap();
    let read = |bytes: &[u8]| KeyPackageIn::tls_deserialize_exact(bytes).unwrap().validate(by.provider().crypto(), ProtocolVersion::Mls10).unwrap();
    let kps = [read(&bob.key_package().unwrap()), read(&kp.expect("the phone's KeyPackage"))];
    let (_, welcome, _) = group.add_members(by.provider(), &by.signer(), &kps).unwrap();
    group.merge_pending_commit(by.provider()).unwrap();
    let gid = b64(group.group_id().as_slice());
    let seq = net.next(&gid);
    let item = net.item("welcome", &gid, &b64(&Bob::bytes(&welcome)), Some(seq));
    (net, phone, by, group, item)
}

#[test]
fn a_welcome_with_a_member_whose_document_is_not_held_waits_for_it() {
    let (mut net, mut phone, _by, _group, item) = invited(bobs_delegation(&key("bob-phone"), &key("bob"), "key-1", 29 * DAY));
    let out = net.deliver(&mut phone, item);
    assert!(ui(&out, "joined").is_empty() && ui(&out, "dropped").is_empty(), "{out:?}");
    assert_eq!(ui(&out, "documents_wanted").len(), 1, "{out:?}");
    phone.m.add_document(bobs_document(&[("key-1", &key("bob"))]));
    let out = events(phone.m.tick(net.now as f64 + 1.0));
    let joined = ui(&out, "joined");
    assert_eq!(joined.len(), 1, "its KeyPackage was not used up: {out:?}");
    assert!(joined[0]["members"].as_array().unwrap().contains(&json!(BOB_WEB)));
}

#[test]
fn a_welcome_is_refused_at_once_for_a_forged_leaf_and_after_a_day_for_one_never_resolved() {
    // a leaf that carries another device's delegation needs no document to be refused
    let (mut net, mut phone, _by, _group, item) = invited(bobs_delegation(&key("bob-old"), &key("bob"), "key-1", 29 * DAY));
    let out = net.deliver(&mut phone, item);
    assert!(ui(&out, "dropped")[0]["why"].as_str().unwrap().contains("welcome-unauthenticated-leaf"), "{out:?}");
    // the document came and does not name the key that signed: refused then
    let (mut net, mut phone, _by, _group, item) = invited(bobs_delegation(&key("bob-phone"), &key("bob-old"), "key-1", 29 * DAY));
    net.deliver(&mut phone, item);
    phone.m.add_document(bobs_document(&[("key-1", &key("bob"))]));
    let out = events(phone.m.tick(net.now as f64 + 1.0));
    assert!(ui(&out, "dropped")[0]["why"].as_str().unwrap().contains("welcome-unauthenticated-leaf"), "{out:?}");
    // it never came
    let (mut net, mut phone, _by, _group, item) = invited(bobs_delegation(&key("bob-phone"), &key("bob"), "key-1", 29 * DAY));
    net.deliver(&mut phone, item);
    let out = events(phone.m.tick((net.now + DAY) as f64));
    assert!(ui(&out, "dropped")[0]["why"].as_str().unwrap().contains("welcome-unauthenticated-leaf"), "{out:?}");
    assert!(phone.m.documents_wanted().is_empty(), "nobody of a group it is not in is asked for");
}

#[test]
fn a_device_left_behind_joins_anew_once_the_members_documents_are_held() {
    let mut w = web_world();
    w.restart();
    // Bob's commit never comes, and the one after it does: a gap, which ends in a join from the hub's GroupInfo
    w.bob.update(LeafNodeParameters::default());
    w.bob.merge();
    w.net.next(&w.group);
    let commit = w.bob.update(LeafNodeParameters::default());
    w.net.handshake(&mut w.phone, &w.group.clone(), &commit);
    w.bob.merge();
    let info = w.bob.group.export_group_info(w.bob.device.provider().crypto(), &w.bob.device.signer(), true).unwrap();
    let item = w.net.item("group-info", &w.group, &b64(&Bob::bytes(&info)), None);
    w.net.deliver(&mut w.phone, item);
    let out = w.tick(today() + 301);
    assert!(deposits(&out).is_empty() && ui(&out, "join_refused").is_empty(), "{out:?}");
    assert_eq!(ui(&out, "documents_wanted").len(), 1, "{out:?}");
    w.phone.m.add_document(bobs_document(&[("key-1", &key("bob"))]));
    let out = w.tick(today() + 302);
    assert_eq!(deposits(&out).iter().filter(|p| p["class"] == "handshake").count(), 1, "{out:?}");
}

#[test]
fn the_hub_names_the_documents_a_commit_needs_and_orders_it_with_them() {
    let mut w = web_world();
    let info = w.bob.group.export_group_info(w.bob.device.provider().crypto(), &w.bob.device.signer(), true).unwrap();
    let mut view = dsip_mls::HubView::from_group_info(&Bob::bytes(&info)).unwrap();
    let commit = dsip_core::b64::decode(&w.bob.update(LeafNodeParameters::default())).unwrap();
    let (none, mut held) = (StaticResolver::default(), StaticResolver::default());
    held.insert(bobs_document(&[("key-1", &key("bob"))]));
    let (without, with) = (Context::new(today(), &none), Context::new(today(), &held));
    assert_eq!(view.documents_wanted(&commit, &without), [BOB_WEB]);
    assert_eq!(view.unresolved(&without), [BOB_WEB]);
    let epoch = view.epoch();
    let seen = view.observe_commit(&commit, &without).unwrap();
    assert_eq!((&seen["valid"], &seen["code"], view.epoch()), (&json!(false), &json!("commit-leaf-unresolved"), epoch));
    assert!(view.documents_wanted(&commit, &with).is_empty() && view.unresolved(&with).is_empty());
    assert_eq!(view.observe_commit(&commit, &with).unwrap()["valid"], true, "the same bytes, tried again");
    assert_eq!(view.epoch(), epoch + 1);
}
