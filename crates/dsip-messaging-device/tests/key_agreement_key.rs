//! The identity's key agreement key after a device is revoked: made by the device that revoked, given to the others in
//! the personal group once the revoked device has no leaf there, on real MLS with a mailbox that hands every deposit on.
//!
//! Spec: core §7.3 "After a device is revoked" (2.0, spec-gap 236), M§12.4 "The `key-agreement-key` object" (2.0,
//! spec-gap 251) — over no channel the revoked device can read; the remaining devices keep the keys it replaced.

use serde_json::{json, Value};

use dsip_core::delegation::delegation_payload;
use dsip_core::envelope::{sign, Envelope};
use dsip_core::keys::KeyPair;
use dsip_messaging::wire;
use dsip_messaging_device::messenger::Messenger;
use dsip_schema::own_key_agreement::{issue, replace, KeyAgreement};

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

fn delegation(subject: &KeyPair, device: &KeyPair) -> Envelope {
    sign(&delegation_payload(&subject.did(), &device.did(), today() - 3600, today() + 7 * 86400, CAPS, Some(&device.mls_public())), subject, &subject.kid())
}

fn events(out: impl serde::Serialize) -> Vec<Value> {
    serde_json::from_value(serde_json::to_value(out).unwrap()).unwrap()
}

fn ui<'a>(events: &'a [Value], kind: &str) -> Vec<&'a Value> {
    events.iter().filter(|e| e["ui"] == kind).collect()
}

/// The key of `[n; 32]`, made by Alice in place of `held` when `revoked` was revoked.
fn made(held: &KeyAgreement, n: u8, revoked: &str) -> KeyAgreement {
    let a = key("alice");
    replace(Some(held), &a.did(), &a, &a.kid(), [n; 32], &[(revoked.to_string(), today())], today()).unwrap()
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
}

impl Net {
    fn new() -> Net {
        Net { key: key("mailbox"), seqs: Default::default(), cursor: 0 }
    }

    fn did(&self) -> String {
        self.key.did()
    }

    fn device(&self, identity: &KeyPair, name: &str, ka: &KeyAgreement) -> Dev {
        let device = key(name);
        let id = json!({"identity": identity.did(), "display_name": name, "device_seed_hex": device.secret_hex(),
                        "controller_seed_hex": identity.secret_hex(), "delegation": delegation(identity, &device).frame(), "key_agreement": ka});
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

/// Alice's phone, laptop and tablet, all in her personal group, holding the key agreement key of `[7; 32]`.
struct World {
    net: Net,
    devs: [Dev; 3],
    personal: String,
    first: KeyAgreement,
}

impl World {
    fn run(&mut self, from: usize, out: impl serde::Serialize) -> Vec<Vec<Value>> {
        let [a, b, c] = &mut self.devs;
        self.net.run(&mut [a, b, c], from, out)
    }

    fn secret(&self, i: usize) -> [u8; 32] {
        self.devs[i].m.key_agreement().unwrap().secret
    }
}

fn world() -> World {
    let alice = key("alice");
    let first = issue(None, &alice.did(), &alice, &alice.kid(), [7; 32], today() - 1000).unwrap();
    let net = Net::new();
    let devs = ["alice-phone", "alice-laptop", "alice-tablet"].map(|n| net.device(&alice, n, &first));
    let mut w = World { net, devs, personal: String::new(), first };
    let out = w.devs[0].m.create_personal(today() as f64).unwrap();
    w.run(0, out);
    w.personal = w.devs[0].m.personal().unwrap();
    for i in 1..3 {
        let frame = w.devs[i].m.key_packages_frame(1, today() as f64).unwrap();
        let uploaded = wire::payload_of(&Envelope::from_frame(&frame).unwrap()).unwrap();
        w.run(i, json!([frame]));
        let answer = json!({"type": "key-packages", "key_packages": uploaded["key_packages"]});
        let (did, personal) = (w.devs[i].did.clone(), w.personal.clone());
        let add = w.devs[0].m.add_device(&personal, &did, &answer, today() as f64).unwrap();
        w.run(0, json!([add]));
        assert_eq!(w.devs[i].m.personal(), Some(personal));
    }
    w
}

#[test]
fn the_new_key_reaches_the_devices_that_stay_and_not_the_one_removed() {
    let mut w = world();
    let lost = w.devs[2].did.clone();
    let second = made(&w.first, 8, &lost);

    // while the revoked device has a leaf there, nothing is sent
    let out = events(w.devs[0].m.set_key_agreement(second, today() as f64));
    assert!(out.is_empty(), "{out:?}");
    assert!(events(w.devs[0].m.tick(today() as f64)).iter().all(|e| e["ui"] != "key_agreement_key_sent"));
    assert_eq!(w.secret(1), [7; 32]);

    // its leaf goes; then the key follows, in the epoch it is not in
    let out = w.devs[0].m.remove_device(&lost, today() as f64).unwrap();
    let told = w.run(0, out);
    let at = |k: &str| told[0].iter().position(|e| e["ui"] == k).unwrap_or_else(|| panic!("no {k}: {:?}", told[0]));
    assert!(at("committed") < at("key_agreement_key_sent"));
    let got = ui(&told[1], "key_agreement_key");
    assert_eq!(got.len(), 1, "{:?}", told[1]);
    assert_eq!((got[0]["current"].as_bool(), got[0]["due"].as_bool(), got[0]["from_device"].as_str()), (Some(true), Some(false), Some(w.devs[0].did.as_str())));
    assert!(!told[1].iter().any(|e| e.to_string().contains(&dsip_core::b64::encode(&[8; 32]))), "the event does not carry the secret");
    let ka = w.devs[1].m.key_agreement().unwrap();
    assert_eq!(ka.secrets().collect::<Vec<_>>(), vec![[8; 32], [7; 32]], "what was sealed before still opens");
    assert!(ka.withheld.contains_key(&lost));

    assert!(ui(&told[2], "key_agreement_key").is_empty(), "{:?}", told[2]);
    assert_eq!(w.secret(2), [7; 32], "the removed device has the key it had");

    // sent once
    assert!(events(w.devs[0].m.tick(today() as f64 + 60.0)).iter().all(|e| e["ui"] != "key_agreement_key_sent"));
}

#[test]
fn a_restart_between_the_revocation_and_the_removal_loses_nothing() {
    let mut w = world();
    let lost = w.devs[2].did.clone();
    let second = made(&w.first, 8, &lost);
    // the host stored the new key and stopped before it told this device: it is in the identity the device opens with
    let saved = w.devs[0].m.save();
    w.devs[0] = {
        let device = key("alice-phone");
        let id = json!({"identity": key("alice").did(), "display_name": "Alice", "device_seed_hex": device.secret_hex(),
                        "delegation": delegation(&key("alice"), &device).frame(), "key_agreement": second});
        Dev { m: Messenger::new(&id.to_string(), &w.net.did(), "wss://mbx.example/dsip", Some(saved), today() as f64).unwrap(), did: device.did() }
    };
    let out = w.devs[0].m.remove_device(&lost, today() as f64).unwrap();
    let told = w.run(0, out);
    assert_eq!(ui(&told[1], "key_agreement_key").len(), 1, "{:?}", told[1]);

    // the laptop's host stopped before it stored what came: the laptop kept it
    let saved = w.devs[1].m.save();
    let again = w.net.device(&key("alice"), "alice-laptop", &w.first);
    assert_eq!(again.m.key_agreement().unwrap().secret, [7; 32]);
    let device = key("alice-laptop");
    let id = json!({"identity": key("alice").did(), "display_name": "Alice", "device_seed_hex": device.secret_hex(),
                    "delegation": delegation(&key("alice"), &device).frame(), "key_agreement": w.first});
    let m = Messenger::new(&id.to_string(), &w.net.did(), "wss://mbx.example/dsip", Some(saved), today() as f64).unwrap();
    assert_eq!(m.key_agreement().unwrap().secrets().collect::<Vec<_>>(), vec![[8; 32], [7; 32]]);
}

#[test]
fn two_devices_that_made_a_key_at_once_are_told_to_replace_it_once_more() {
    let mut w = world();
    let lost = w.devs[2].did.clone();
    let out = w.devs[0].m.remove_device(&lost, today() as f64).unwrap();
    w.run(0, out);
    // each revoked another device at the same moment
    let (x, y) = (key("x").did(), key("y").did());
    let (a, b) = (made(&w.first, 8, &x), made(&w.first, 9, &y));
    let out_b = events(w.devs[1].m.set_key_agreement(b, today() as f64));
    let out_a = events(w.devs[0].m.set_key_agreement(a, today() as f64));
    let mut told = w.run(0, out_a);
    for (i, t) in w.run(1, out_b).into_iter().enumerate() {
        told[i].extend(t);
    }
    assert_eq!(w.secret(0), w.secret(1), "both come to the same one");
    for t in &told[..2] {
        assert_eq!(ui(t, "key_agreement_key")[0]["due"], true, "{t:?}");
    }
    // the phone's host, which holds the identity key, replaces it once more
    let (held, a) = (w.devs[0].m.key_agreement().unwrap().clone(), key("alice"));
    let last = replace(Some(&held), &a.did(), &a, &a.kid(), [10; 32], &[], today() + 1).unwrap();
    let out = events(w.devs[0].m.set_key_agreement(last, today() as f64 + 1.0));
    let told = w.run(0, out);
    assert_eq!(ui(&told[1], "key_agreement_key")[0]["due"], false);
    assert_eq!(w.secret(1), [10; 32]);
    let ka = w.devs[1].m.key_agreement().unwrap();
    assert!([x, y].iter().all(|d| ka.withheld.contains_key(d)));
}

/// Spec-gap 251: the host's state and the device's are two copies of one: neither drops what the other excludes.
#[test]
fn a_host_s_copy_of_the_state_is_joined_with_the_device_s() {
    let mut w = world();
    let (x, y) = (key("x").did(), key("y").did());
    let one = made(&w.first, 8, &x);
    let mut host = one.clone();
    host.withheld = [(x.clone(), today() - 50), (y.clone(), today())].into();
    events(w.devs[0].m.set_key_agreement(one, today() as f64));
    events(w.devs[0].m.set_key_agreement(host, today() as f64));
    let held = w.devs[0].m.key_agreement().unwrap();
    assert_eq!(held.withheld, [(x, today()), (y, today())].into());
    assert!(held.due.is_empty());
}

#[test]
fn the_expired_delegation_of_someone_dealt_with_is_kept_and_a_stranger_s_is_not() {
    let net = Net::new();
    let (alice, bob, carol) = (key("alice"), key("bob"), key("carol"));
    let open = |saved: Option<String>, now: i64| {
        let device = key("alice-phone");
        let id = json!({"identity": alice.did(), "display_name": "Alice", "device_seed_hex": device.secret_hex(), "delegation": delegation(&alice, &device).frame()});
        Messenger::new(&id.to_string(), &net.did(), "wss://mbx.example/dsip", saved, now as f64).unwrap()
    };
    let mut m = open(None, today());
    for who in [&bob, &carol] {
        assert!(m.hold_key_record(&who.record_b64()));
        let ka = issue(None, &who.did(), who, &who.kid(), [5; 32], today()).unwrap();
        assert!(m.hold_key_agreement(&serde_json::to_value(&ka.delegation).unwrap(), today()));
    }
    // the user has dealt with Bob on the calling side: nothing else is known of him here (M§5.7, spec-gap 240)
    m.dealt_with(&[bob.did()]);
    let year = today() + 366 * 86_400;
    let held = |m: &Messenger| m.state()["key_agreements"].as_array().unwrap().iter().filter_map(dsip_schema::key_agreement::subject_of).collect::<Vec<_>>();
    let m = open(Some(m.save()), today() + 60);
    assert_eq!(held(&m).len(), 2, "both, until they expire");
    let m = open(Some(m.save()), year);
    assert_eq!(held(&m), [bob.did()], "core §7.3: kept for as long as anything else is");
}
