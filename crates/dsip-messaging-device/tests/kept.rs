//! What a device made of a frame is in its database before anything of it is answered: a stop right after loses nothing,
//! and a database that fails leaves the frame to come again.
//!
//! Spec: M§5.4 (an item is acknowledged once it is durably handled), M§6.5 (spec-gap 69), M§10.2.

use std::path::PathBuf;

use openmls::prelude::tls_codec::Serialize as _;
use openmls::prelude::*;
use serde_json::{json, Value};

use dsip_core::delegation::delegation_payload;
use dsip_core::envelope::{sign, Envelope};
use dsip_core::keys::KeyPair;
use dsip_messaging::wire;
use dsip_messaging_device::messenger::Messenger;
use dsip_mls::sqlite::SqliteProvider;
use dsip_mls::Device;

const CAPS: &[&str] = &["dsip.signaling", "dsip.messaging"];

/// The time these tests start at, by the system's clock, as MLS judges a KeyPackage's lifetime.
fn today() -> i64 {
    static AT: std::sync::LazyLock<i64> = std::sync::LazyLock::new(|| {
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() as i64
    });
    *AT
}

fn key(name: &str) -> KeyPair {
    KeyPair::from_fixture_name(name)
}

fn delegation(identity: &str, device: &str) -> Envelope {
    let (i, d) = (key(identity), key(device));
    sign(&delegation_payload(&i.did(), &d.did(), today() - 3600, today() + 7 * 86_400, CAPS, Some(&d.mls_public())), &i, &i.kid())
}

fn events(out: impl serde::Serialize) -> Vec<Value> {
    serde_json::from_value(serde_json::to_value(out).unwrap()).unwrap()
}

fn ui<'a>(events: &'a [Value], kind: &str) -> Vec<&'a Value> {
    events.iter().filter(|e| e["ui"] == kind).collect()
}

/// Alice's phone, its state in a database, in a conversation with Bob, whose device is driven by hand.
struct World {
    path: PathBuf,
    phone: Messenger<SqliteProvider>,
    bob: Device,
    theirs: MlsGroup,
    group: String,
    conversation: String,
    cursor: u64,
}

fn open(path: &std::path::Path) -> Messenger<SqliteProvider> {
    let store = SqliteProvider::open(path).unwrap();
    let state = store.get_state("messenger").unwrap().unwrap_or_default();
    let (alice, phone) = (key("alice"), key("alice-phone"));
    let id = json!({"identity": alice.did(), "display_name": "Alice", "device_seed_hex": phone.secret_hex(), "controller_seed_hex": alice.secret_hex(),
                    "delegation": delegation("alice", "alice-phone").frame()});
    Messenger::open(&id.to_string(), &key("mailbox").did(), "wss://mbx.example/dsip", store, &state, today() as f64).unwrap()
}

impl World {
    fn new(name: &str) -> World {
        let path = std::env::temp_dir().join(format!("dsip-kept-{name}-{}.sqlite", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let mut phone = open(&path);
        let d = delegation("bob", "bob-phone");
        let bob = Device::new(key("bob-phone"), format!("{}.{}.{}", d.protected, d.payload, d.signature));
        let answer = json!({"type": "key-packages", "key_packages": [dsip_core::b64::encode(&bob.key_package().unwrap())]});
        let mut queue = events(phone.create_direct(&key("bob").did(), &answer, None, today() as f64).unwrap());
        let (mut seq, mut welcome) = (0, None);
        while let Some(e) = (!queue.is_empty()).then(|| queue.remove(0)) {
            let Some(frame) = e.as_str().or(e["send"].as_str()).filter(|f| !f.is_empty()) else { continue };
            let p = wire::payload_of(&Envelope::from_frame(frame).unwrap()).unwrap();
            let mut extra = json!({});
            if p["class"] == "handshake" {
                seq += 1;
                extra = json!({"seq": seq});
                welcome = p["welcome"].as_str().and_then(dsip_core::b64::decode).map(|w| (p["group"].as_str().unwrap().to_string(), w));
            }
            let reply = wire::accepted(&key("mailbox"), &key("alice-phone").did(), today(), p["id"].as_str().unwrap(), extra);
            queue.extend(events(phone.inbound_kept(&reply.frame(), today() as f64).unwrap()));
        }
        assert_eq!(seq, 1);
        let (group, welcome) = welcome.unwrap();
        let theirs = bob.join(&welcome).unwrap();
        let conversation = phone.state()["convs"][&group]["conversation"].as_str().unwrap().to_string();
        phone.keep_state().unwrap();
        World { path, phone, bob, theirs, group, conversation, cursor: 0 }
    }

    /// A text of Bob's under `seq`, as the item the mailbox delivers.
    fn text(&mut self, seq: i64, text: &str) -> Value {
        let object = json!({"object": "content", "id": dsip_core::ulid::Ulid::generate_at(today() as u64 * 1000).as_str(), "conversation": self.conversation,
                            "sender": key("bob").did(), "sent_at": today(), "kind": "text", "purpose": "message", "content_type": "text/plain", "text": text});
        let m = self.theirs.create_message(self.bob.provider(), &self.bob.signer(), &serde_json::to_vec(&object).unwrap()).unwrap();
        self.item("application", seq, &m)
    }

    /// Bob's leaf refreshed under `seq`.
    fn update(&mut self, seq: i64) -> Value {
        let bundle = self.theirs.self_update(self.bob.provider(), &self.bob.signer(), LeafNodeParameters::default()).unwrap();
        let item = self.item("handshake", seq, bundle.commit());
        self.theirs.merge_pending_commit(self.bob.provider()).unwrap();
        item
    }

    fn item(&mut self, class: &str, seq: i64, m: &MlsMessageOut) -> Value {
        self.cursor += 1;
        json!({"cursor": format!("c{:08}", self.cursor), "stored_at": today(), "class": class, "group": self.group, "seq": seq,
               "mls": dsip_core::b64::encode(&m.tls_serialize_detached().unwrap())})
    }

    fn deliver(&mut self, items: &[&Value]) -> Result<Vec<Value>, dsip_mls::MlsError> {
        let items = items.iter().map(|i| (*i).clone()).collect();
        let frame = wire::items(&key("mailbox"), &key("alice-phone").did(), today(), None, items, Value::Null).frame();
        self.phone.inbound_kept(&frame, today() as f64).map(events)
    }

    fn acknowledged(&self) -> Value {
        self.phone.state()["resume"]["cursor"].clone()
    }

    fn epoch(&self) -> u64 {
        self.phone.conversations(today() as f64).into_iter().find(|c| c.group == self.group).unwrap().epoch
    }
}

impl Drop for World {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

fn texts(m: &Messenger<SqliteProvider>) -> Vec<String> {
    m.state()["messages"].as_array().unwrap().iter().filter_map(|m| m["object"]["text"].as_str().map(String::from)).collect()
}

#[test]
fn a_stop_right_after_a_frame_loses_nothing_of_it() {
    let mut w = World::new("stop");
    let (one, commit, two) = (w.text(2, "one"), w.update(3), w.text(4, "two"));
    let out = w.deliver(&[&one, &commit, &two]).unwrap();
    assert_eq!(ui(&out, "message").len(), 2, "{out:?}");
    // the host stops before it saves anything
    let again = open(&w.path);
    assert_eq!(texts(&again), ["one", "two"]);
    assert_eq!(again.state()["resume"]["cursor"], two["cursor"]);
    w.phone = again;
    let out = w.deliver(&[&two]).unwrap();
    assert_eq!(ui(&out, "duplicate").len(), 1, "{out:?}");
}

#[test]
fn a_database_that_is_locked_leaves_the_frame_to_come_again() {
    let mut w = World::new("locked");
    let (one, commit, two) = (w.text(2, "one"), w.update(3), w.text(4, "two"));
    w.deliver(&[&one]).unwrap();
    let epoch = w.epoch();
    let other = rusqlite::Connection::open(&w.path).unwrap();
    // it cannot begin; then it can, and cannot be ended while another reads
    for lock in ["BEGIN IMMEDIATE", "BEGIN; SELECT * FROM dsip_device_state"] {
        other.execute_batch(lock).unwrap();
        let e = w.deliver(&[&commit, &two]).unwrap_err();
        assert!(e.0.contains("locked"), "{e}");
        other.execute_batch("ROLLBACK").unwrap();
        w.phone.reopen(today() as f64).unwrap();
        assert_eq!((w.acknowledged(), w.epoch()), (one["cursor"].clone(), epoch), "nothing of it is acknowledged");
        assert_eq!(texts(&w.phone), ["one"]);
    }
    let out = w.deliver(&[&commit, &two]).unwrap();
    assert!(ui(&out, "unprocessable").is_empty(), "{out:?}");
    assert_eq!((w.epoch(), texts(&w.phone)), (epoch + 1, vec!["one".to_string(), "two".into()]));
}

#[test]
fn an_item_that_cannot_be_processed_is_handled_and_the_rest_of_its_frame_with_it() {
    let mut w = World::new("bad");
    let (mut bad, two) = (w.text(2, "one"), w.text(3, "two"));
    let mut bytes = dsip_core::b64::decode(bad["mls"].as_str().unwrap()).unwrap();
    *bytes.last_mut().unwrap() ^= 1;
    bad["mls"] = json!(dsip_core::b64::encode(&bytes));
    let out = w.deliver(&[&bad, &two]).unwrap();
    assert_eq!(ui(&out, "unprocessable").len(), 1, "{out:?}");
    assert_eq!((texts(&w.phone), w.acknowledged()), (vec!["two".to_string()], two["cursor"].clone()));
}

#[test]
fn a_gap_is_still_open_after_a_restart() {
    for filled in [true, false] {
        let mut w = World::new(if filled { "filled" } else { "open" });
        let one = w.text(2, "one");
        w.deliver(&[&one]).unwrap();
        let epoch = w.epoch();
        let (first, second, text) = (w.update(3), w.update(4), w.text(5, "after both"));
        let out = w.deliver(&[&second, &text]).unwrap();
        assert_eq!(ui(&out, "hold").len(), 2, "{out:?}");
        w.phone = open(&w.path);
        if filled {
            let out = w.deliver(&[&first]).unwrap();
            assert_eq!(ui(&out, "released").len(), 2, "{out:?}");
            assert_eq!((w.epoch(), texts(&w.phone)), (epoch + 2, vec!["one".to_string(), "after both".into()]));
        } else {
            // counted from when the first was held, not from the restart
            assert!(ui(&events(w.phone.tick(today() as f64 + 299.0)), "gap_timeout").is_empty());
            let out = events(w.phone.tick(today() as f64 + 301.0));
            assert_eq!(ui(&out, "gap_timeout").len(), 1, "{out:?}");
        }
    }
}
