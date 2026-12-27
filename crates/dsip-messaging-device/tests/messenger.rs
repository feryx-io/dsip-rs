//! The messaging device as a library: opened over any store, its state taken back (a browser's old message keys made
//! again), the
//! Recording Profile's rule for a recorder sibling, and the events a host renders from.
//!
//! Spec: M§5.4 (state kept with the MLS state, spec-gap 44), M§7.1 (the personal group), M§12.3 (a new device joins
//! the personal group first), C§5 (a recorder device joins conversations only; a recorded conversation is rendered),
//! M§6.5 (a commit that lost a conflict is re-proposed), M§9.4 (an outage), M§13.3 (call events), M§5.3 and M§9.3 (a host
//! that waits for every deposit's answer, and deposits them again on a new binding without syncing).

use serde_json::{json, Value};

use dsip_core::delegation::delegation_payload;
use dsip_core::envelope::{sign, Envelope};
use dsip_core::keys::KeyPair;
use dsip_messaging::wire;
use dsip_messaging_device::messenger::Messenger;
use dsip_messaging_device::{MemoryStore, ReceiptPolicy};
use dsip_mls::Device;

/// The time these tests start at, one for all of them: MLS judges a KeyPackage's lifetime, which ends with the delegation in
/// it (M§6.7), by the system's clock.
fn today() -> i64 {
    static AT: std::sync::LazyLock<i64> = std::sync::LazyLock::new(|| {
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() as i64
    });
    *AT
}
const PLAIN: &[&str] = &["dsip.signaling", "dsip.messaging"];
const RECORDER: &[&str] = &["dsip.signaling", "dsip.messaging", "dsip.record"];

fn delegation(identity: &KeyPair, device: &KeyPair, caps: &[&str]) -> dsip_core::envelope::Envelope {
    sign(&delegation_payload(&identity.did(), &device.did(), today() - 3600, today() + 7 * 86400, caps, Some(&device.mls_public())), identity, &identity.kid())
}

fn identity_json(identity: &KeyPair, device: &KeyPair) -> String {
    json!({"identity": identity.did(), "display_name": "Alice", "device_seed_hex": device.secret_hex(),
           "controller_seed_hex": identity.secret_hex(), "delegation": delegation(identity, device, PLAIN).frame()}).to_string()
}

/// One KeyPackage of `device`, a device of `identity` with `caps`, base64url.
fn kp(identity: &KeyPair, device: &KeyPair, caps: &[&str]) -> String {
    let e = delegation(identity, device, caps);
    let d = Device::new(device.clone(), format!("{}.{}.{}", e.protected, e.payload, e.signature));
    dsip_core::b64::encode(&d.key_package().unwrap())
}

/// A `key-packages` answer holding one KeyPackage of `device`, a device of `identity` with `caps`.
fn key_packages(identity: &KeyPair, device: &KeyPair, caps: &[&str]) -> Value {
    json!({"type": "key-packages", "key_packages": [kp(identity, device, caps)]})
}

#[test]
fn opened_over_any_store() {
    let (alice, phone) = (KeyPair::from_fixture_name("alice"), KeyPair::from_fixture_name("alice-phone"));
    let id = identity_json(&alice, &phone);
    let mut m = Messenger::open(&id, "did:key:mbx", "wss://mbx.example/dsip", MemoryStore::default(), &Value::Null,
                                today() as f64).unwrap();
    m.create_personal(today() as f64).unwrap();
    let personal = m.personal().unwrap();

    // what it keeps comes back: the personal group, and the MLS group under it from the same store
    let state = m.state();
    assert_eq!(state["personal"], json!(personal));
    assert_eq!(state["convs"][&personal]["kind"], "personal");

    // the browser's record is that state with its MLS storage, and opens as the same device
    let mut browser = Messenger::new(&id, "did:key:mbx", "wss://mbx.example/dsip", None, today() as f64).unwrap();
    browser.create_personal(today() as f64).unwrap();
    let record = browser.save();
    let saved: Value = serde_json::from_str(&record).unwrap();
    assert_eq!(saved["state"], browser.state());
    let reopened = Messenger::new(&id, "did:key:mbx", "wss://mbx.example/dsip", Some(record), today() as f64).unwrap();
    assert_eq!(reopened.personal(), browser.personal());
    assert_eq!(reopened.state()["convs"], browser.state()["convs"], "the group reloads from the saved MLS storage");

    // a message the browser saved keyed without its sender (`conversation:id`) is keyed with it (M§8.5)
    let mut saved: Value = serde_json::from_str(&reopened.save()).unwrap();
    let obj = json!({"object": "content", "conversation": "c", "sender": alice.did(), "id": "x", "text": "hi"});
    saved["state"]["messages"] = json!([{"group": personal, "key": "c:x", "sender": alice.did(), "object": obj, "seq": 1, "mine": true}]);
    let old = Messenger::new(&id, "did:key:mbx", "wss://mbx.example/dsip", Some(saved.to_string()), today() as f64).unwrap();
    assert_eq!(old.state()["messages"][0]["key"], json!(format!("c|{}|x", alice.did())));
}

#[test]
fn a_recorder_sibling_never_joins_the_personal_group() {
    let (alice, phone) = (KeyPair::from_fixture_name("alice"), KeyPair::from_fixture_name("alice-phone"));
    let mut m = Messenger::new(&identity_json(&alice, &phone), "did:key:mbx", "wss://mbx.example/dsip", None, today() as f64).unwrap();
    m.create_personal(today() as f64).unwrap();
    let personal = m.personal().unwrap();

    let recorder = KeyPair::from_fixture_name("alice-recorder");
    let err = m.add_device(&personal, &recorder.did(), &key_packages(&alice, &recorder, RECORDER), today() as f64).unwrap_err();
    assert!(err.0.contains("is a recorder device"), "{err}");

    // a plain sibling is proposed (M§12.3)
    let laptop = KeyPair::from_fixture_name("alice-laptop");
    assert!(m.add_device(&personal, &laptop.did(), &key_packages(&alice, &laptop, PLAIN), today() as f64).is_ok());
}

/// A mailbox that hosts every group and accepts everything: each deposit gets the next seq (M§5.3).
struct Hub {
    key: KeyPair,
    seq: i64,
}

impl Hub {
    fn new() -> Hub {
        Hub { key: KeyPair::from_fixture_name("mailbox"), seq: 0 }
    }

    fn did(&self) -> String {
        self.key.did()
    }

    /// Send what the device returned, answer it, and feed the answers back until nothing more is sent: the events.
    fn drive(&mut self, m: &mut Messenger, out: impl serde::Serialize) -> Vec<Value> {
        let mut events = vec![];
        let mut queue: Vec<Value> = self::events(out);
        while let Some(e) = (!queue.is_empty()).then(|| queue.remove(0)) {
            let frame = match (&e, e.get("send")) {
                (Value::String(f), _) => f.clone(),
                (_, Some(Value::String(f))) if !f.is_empty() => f.clone(),
                _ => {
                    events.push(e);
                    continue;
                }
            };
            let env = Envelope::from_frame(&frame).unwrap();
            let p = wire::read_payload(&env).expect("a payload every receiver takes (§10.3)");
            let extra = if p["type"] == "deposit" && p["class"] != "archive" {
                self.seq += 1;
                json!({"seq": self.seq})
            } else {
                json!({})
            };
            let reply = wire::accepted(&self.key, p["from"].as_str().unwrap(), today(), p["id"].as_str().unwrap(), extra);
            queue.extend(self::events(m.inbound(&reply.frame(), today() as f64)));
        }
        events
    }
}

fn ui<'a>(events: &'a [Value], kind: &str) -> Vec<&'a Value> {
    events.iter().filter(|e| e["ui"] == kind).collect()
}

#[test]
fn rekey_remove_device_and_rotate_the_archive_key() {
    let (alice, phone, laptop) = (KeyPair::from_fixture_name("alice"), KeyPair::from_fixture_name("alice-phone"),
                                  KeyPair::from_fixture_name("alice-laptop"));
    let mut hub = Hub::new();
    let mut m = Messenger::open(&identity_json(&alice, &phone), &hub.did(), "wss://mbx.example/dsip", MemoryStore::default(), &Value::Null,
                                today() as f64).unwrap();
    let out = m.create_personal(today() as f64).unwrap();
    let ev = hub.drive(&mut m, &out);
    assert_eq!(ui(&ev, "archive_key_created").len(), 1, "{ev:?}");
    let personal = m.personal().unwrap();

    // a sibling joins the personal group (M§12.3)
    let out = json!([{"send": m.add_device(&personal, &laptop.did(), &key_packages(&alice, &laptop, PLAIN), today() as f64).unwrap()}]);
    let ev = hub.drive(&mut m, &out);
    assert_eq!(ui(&ev, "committed")[0]["device"], json!(laptop.did()));
    let epoch = ui(&ev, "committed")[0]["epoch"].as_u64().unwrap();

    // its leaf still verifies: only its own identity may remove it as lapsed (M§7.3)
    assert!(m.remove_lapsed_leaf(&personal, &laptop.did(), today() as f64).unwrap_err().0.contains("still verifies"));

    // a rekey moves the epoch
    let out = json!([{"send": m.rekey(&personal, today() as f64).unwrap()}]);
    let ev = hub.drive(&mut m, &out);
    assert_eq!(ui(&ev, "committed")[0]["epoch"], json!(epoch + 1));

    // removed by credential, then a new archive key, sent after the merge: in the epoch the laptop is not in (M§12.4)
    let out = m.remove_device(&laptop.did(), today() as f64).unwrap();
    let ev = hub.drive(&mut m, &out);
    let committed = ev.iter().position(|e| e["ui"] == "committed").expect("committed");
    let created = ev.iter().position(|e| e["ui"] == "archive_key_created").expect("a new archive key");
    assert!(committed < created, "{ev:?}");
    assert_eq!(m.state()["archive_keys"].as_object().unwrap().len(), 2);
    assert!(m.remove_device(&laptop.did(), today() as f64).unwrap_err().0.contains("no group holds"));
}

#[test]
fn activity_sealed_opened_and_attributed() {
    let (alice, phone, bob, bob_phone) = (KeyPair::from_fixture_name("alice"), KeyPair::from_fixture_name("alice-phone"),
                                          KeyPair::from_fixture_name("bob"), KeyPair::from_fixture_name("bob-phone"));
    let mut hub = Hub::new();
    let mut m = Messenger::open(&identity_json(&alice, &phone), &hub.did(), "wss://mbx.example/dsip", MemoryStore::default(), &Value::Null,
                                today() as f64).unwrap();
    let out = m.create_direct(&bob.did(), &key_packages(&bob, &bob_phone, PLAIN), None, today() as f64).unwrap();
    let ev = hub.drive(&mut m, &out);
    let gid = ui(&ev, "committed")[0]["group"].as_str().unwrap().to_string();

    // not disclosed: nothing goes out (M§10.5)
    let ev = events(m.activity(&gid, "typing", "active", today() as f64));
    assert_eq!(ev[0]["ui"], "activity_not_sent", "{ev:?}");

    // disclosed: a sealed ephemeral deposit (M§11.1)
    m.set_receipt_policy(ReceiptPolicy { activity: true, ..ReceiptPolicy::default() }, today() as f64);
    let ev = events(m.activity(&gid, "typing", "active", today() as f64 + 6.0));
    let frame = ev.iter().find_map(|e| e["send"].as_str()).expect("a deposit");
    let dep = wire::payload_of(&Envelope::from_frame(frame).unwrap()).unwrap();
    assert_eq!((dep["class"].as_str(), dep["group"].as_str()), (Some("ephemeral"), Some(gid.as_str())));
    assert!(dep["sealed"].is_string() && dep.get("mls").is_none());

    // pushed back, it opens under the epoch's key and is attributed to a member's device (M§11.1)
    // a pushed ephemeral item: never stored, so no cursor (M§11.2, spec-gap 49)
    let item = json!({"class": "ephemeral", "group": gid, "sealed": dep["sealed"], "expires_at": today() + 16});
    let push = wire::items(&hub.key, &phone.did(), today(), None, vec![item.clone()], Value::Null);
    let ev = events(m.inbound(&push.frame(), today() as f64 + 6.0));
    let shown = ui(&ev, "activity");
    assert!(!shown.is_empty(), "{ev:?}");
    assert_eq!((shown[0]["from"].as_str(), shown[0]["activity"].as_str()), (Some(alice.did().as_str()), Some("typing")), "{ev:?}");

    // tampered: dropped
    let mut bad = item;
    bad["sealed"] = json!(dsip_core::b64::encode(b"not sealed for this epoch at all"));
    let push = wire::items(&hub.key, &phone.did(), today(), None, vec![bad], Value::Null);
    let ev = events(m.inbound(&push.frame(), today() as f64 + 7.0));
    assert_eq!(ui(&ev, "dropped").len(), 1, "{ev:?}");
}

#[test]
fn first_contact_and_any_object_sent() {
    let (alice, phone, bob, bob_phone) = (KeyPair::from_fixture_name("alice"), KeyPair::from_fixture_name("alice-phone"),
                                          KeyPair::from_fixture_name("bob"), KeyPair::from_fixture_name("bob-phone"));
    let mut hub = Hub::new();
    let mut m = Messenger::open(&identity_json(&alice, &phone), &hub.did(), "wss://mbx.example/dsip", MemoryStore::default(), &Value::Null,
                                today() as f64).unwrap();

    // an introduction sealed to bob's key agreement key (the `#ka` of his did:dsip's key record, core §7.2, M§6.9),
    // announced to our own mailbox first; until alice holds his record there is no key to seal to
    assert!(m.introduce(&bob.did(), "lunch?", false, today() as f64).is_err());
    assert!(m.hold_key_record(&bob.record_b64()));
    let intro: Value = serde_json::to_value(m.introduce(&bob.did(), "lunch?", false, today() as f64).unwrap()).unwrap();
    let notice = wire::payload_of(&Envelope::from_frame(intro["send"].as_str().unwrap()).unwrap()).unwrap();
    assert_eq!(notice["introductions"], json!([{"id": intro["id"], "to": bob.did()}]), "M§5.7: with the identity it goes to");
    assert!(notice.get("introductions_sent").is_none());
    let deposit = m.first_contact_frame("did:key:bobs-mailbox", "introduction", &bob.did(), intro["envelope"].as_str().unwrap(), today() as f64);
    let item = json!({"cursor": "c1", "class": "introduction", "envelope": wire::payload_of(&Envelope::from_frame(&deposit).unwrap()).unwrap()["envelope"]});
    // bob's side reads it as a request, its purpose opened with his identity key
    let resolver = dsip_core::did::StaticResolver::default();
    let got = dsip_messaging_device::first_contact::received(&item, &bob.did(), &dsip_core::envelope::Context::new(today(), &resolver), today(), Some(&bob.ka_seed()));
    assert!(matches!(got, dsip_messaging_device::first_contact::Received::Request(ref r) if r.purpose.as_deref() == Some("lunch?")), "{got:?}");

    // §19.4 (profile-card/1.0): a sealed introduction lists the extension, card or not; this one carried none
    assert!(matches!(got, dsip_messaging_device::first_contact::Received::Request(ref r) if r.profile.is_none() && r.profile_cards), "{got:?}");
    // with a card, bob reads it beside the purpose, as alice's own claim
    let card = json!({"display_name": "Alice", "picture": {"content_type": "image/png", "data": "iVBORw0KGgo"}});
    let carded = m.introduce_with_card(&bob.did(), "lunch?", false, Some(&card), today() as f64 + 1.0).unwrap();
    let item = json!({"cursor": "c2", "class": "introduction", "envelope": carded.envelope});
    let got = dsip_messaging_device::first_contact::received(&item, &bob.did(), &dsip_core::envelope::Context::new(today(), &resolver), today(), Some(&bob.ka_seed()));
    assert!(matches!(got, dsip_messaging_device::first_contact::Received::Request(ref r)
        if r.purpose.as_deref() == Some("lunch?") && r.profile.as_ref() == Some(&card) && r.profile_cards), "{got:?}");
    // a device that cannot open the seal sees no card
    let got = dsip_messaging_device::first_contact::received(&item, &bob.did(), &dsip_core::envelope::Context::new(today(), &resolver), today(), None);
    assert!(matches!(got, dsip_messaging_device::first_contact::Received::Request(ref r) if r.profile.is_none() && r.purpose.is_none()), "{got:?}");
    // a card is sealed or not sent: never on a plain introduction, and never one a receiver would not take
    assert!(m.introduce_with_card(&bob.did(), "lunch?", true, Some(&card), today() as f64).is_err());
    assert!(m.introduce_with_card(&bob.did(), "lunch?", false, Some(&json!({"display_name": ""})), today() as f64).is_err());

    // a grant, and the release, not kept pending (the next binding would ask for it again)
    let grant = m.grant(&bob.did(), None, today() as f64);
    assert_eq!(grant.split('.').count(), 3);
    assert!(m.accept_request("nope", today() as f64).is_err());
    let release = wire::payload_of(&Envelope::from_frame(&m.release(today() as f64)).unwrap()).unwrap();
    assert_eq!(release["release"], true);

    // any object goes out under an item id the hub's `sent` names
    let out = m.create_direct(&bob.did(), &key_packages(&bob, &bob_phone, PLAIN), None, today() as f64).unwrap();
    let ev = hub.drive(&mut m, &out);
    let gid = ui(&ev, "committed")[0]["group"].as_str().unwrap().to_string();
    let conversation = m.state()["convs"][&gid]["conversation"].clone();
    let obj = json!({"object": "content", "id": "01J0000000000000000000EVNT", "conversation": conversation, "sender": alice.did(),
                     "sent_at": today(), "kind": "event", "event": {"source": "ups-1"}});
    let sent: Value = serde_json::to_value(m.send(&gid, &obj, today() as f64).unwrap()).unwrap();
    let item = sent["item"].as_str().unwrap().to_string();
    let ev = hub.drive(&mut m, json!([{"send": sent["send"]}]));
    assert_eq!(ui(&ev, "sent")[0]["item"], json!(item));

    // M§8.6 (spec-gap 193): a changed card goes in the direct conversation, as an application message like any other
    let frame = m.send_card(&bob.did(), &card, today() as f64 + 2.0).unwrap().expect("there is a direct conversation with bob");
    let deposit = wire::payload_of(&Envelope::from_frame(&frame).unwrap()).unwrap();
    assert_eq!((deposit["class"].as_str(), deposit["group"].as_str()), (Some("application"), Some(gid.as_str())));
    let ev = hub.drive(&mut m, json!([{"send": frame}]));
    assert_eq!(ui(&ev, "sent").len(), 1, "{ev:?}");
    assert!(ui(&ev, "message").is_empty() && ui(&ev, "card").is_empty(), "our own card is no message and no card of another: {ev:?}");
    // with nobody to send it to in a conversation, the caller is told so (it then follows the grant, §19.4)
    assert_eq!(m.send_card("did:key:z6MkStranger", &card, today() as f64 + 2.0).unwrap(), None);
    // and a card a receiver would ignore is not sent
    assert!(m.send_card(&bob.did(), &json!({"display_name": ""}), today() as f64 + 2.0).is_err());
}

/// §10.3 (2.0, spec-gap 247): a host's clock and sizes are JavaScript numbers here; nothing sent holds a fraction for it,
/// and an object with a number no member takes is refused before it is sent.
#[test]
fn a_clock_with_a_fraction_leaves_none_in_what_is_sent() {
    let now = today() as f64 + 0.734;
    let (alice, phone, bob, bob_phone) = (KeyPair::from_fixture_name("alice"), KeyPair::from_fixture_name("alice-phone"),
                                          KeyPair::from_fixture_name("bob"), KeyPair::from_fixture_name("bob-phone"));
    let mut hub = Hub::new();
    let mut m = Messenger::open(&identity_json(&alice, &phone), &hub.did(), "wss://mbx.example/dsip", MemoryStore::default(), &Value::Null, now).unwrap();
    m.hold_key_record(&bob.record_b64());
    // `Hub::drive` reads every frame as a receiver does
    let out = m.create_personal(now).unwrap();
    hub.drive(&mut m, &out);
    let out = m.create_direct(&bob.did(), &key_packages(&bob, &bob_phone, PLAIN), None, now).unwrap();
    let ev = hub.drive(&mut m, &out);
    let gid = ui(&ev, "committed")[0]["group"].as_str().unwrap().to_string();
    let conversation = m.state()["convs"][&gid]["conversation"].clone();
    m.set_receipt_policy(ReceiptPolicy { activity: true, ..ReceiptPolicy::default() }, now);
    let out = events(m.activity(&gid, "typing", "active", now + 6.5));
    hub.drive(&mut m, &out);
    let blob = dsip_messaging_device::BlobRef { uri: "https://mbx.example/b".into(), sha256: "0".repeat(64), size: 1234, key: "A".repeat(43),
                                                content_type: "audio/ogg; codecs=opus".into() };
    let sent = m.send_audio(&gid, &blob, 1500.0, "voice-message", None, now).unwrap();
    hub.drive(&mut m, json!([{"send": sent}]));
    let intro = m.introduce(&bob.did(), "lunch?", false, now).unwrap();
    let compact = |text: &str| Envelope::from_compact(text).unwrap();
    let frame = |text: &str| Envelope::from_frame(text).unwrap();
    for env in [compact(&m.blob_put(&"0".repeat(64), 1234.0, now)), compact(&m.grant(&bob.did(), None, now)), compact(&intro.envelope),
                frame(&m.release(now)), frame(&m.key_packages_frame(1, now).unwrap())] {
        assert!(wire::read_payload(&env).is_some());
    }

    for n in [json!(1.5), json!(9_007_199_254_740_992_i64), json!(1e3)] {
        let obj = json!({"object": "content", "id": "01J0000000000000000000EVNT", "conversation": conversation, "sender": alice.did(),
                         "sent_at": today(), "kind": "event", "event": {"reading": n}});
        assert!(m.send(&gid, &obj, now).unwrap_err().0.starts_with("payload-float"), "{n}");
    }
    assert!(m.thread(&gid).iter().all(|e| e["object"]["kind"] != "event"), "what was refused is not shown as sent");
}

#[test]
fn messages_deleted_on_this_device_stay_deleted() {
    let (alice, phone, bob, bob_phone) = (KeyPair::from_fixture_name("alice"), KeyPair::from_fixture_name("alice-phone"),
                                          KeyPair::from_fixture_name("bob"), KeyPair::from_fixture_name("bob-phone"));
    let mut hub = Hub::new();
    let id = identity_json(&alice, &phone);
    let mut m = Messenger::open(&id, &hub.did(), "wss://mbx.example/dsip", MemoryStore::default(), &Value::Null, today() as f64).unwrap();
    let out = m.create_direct(&bob.did(), &key_packages(&bob, &bob_phone, PLAIN), None, today() as f64).unwrap();
    let ev = hub.drive(&mut m, &out);
    let gid = ui(&ev, "committed")[0]["group"].as_str().unwrap().to_string();
    for text in ["one", "two", "three"] {
        m.send_text(&gid, text, today() as f64).unwrap();
    }
    let texts = |m: &Messenger| m.thread(&gid).iter().map(|x| x["object"]["text"].as_str().unwrap().to_string()).collect::<Vec<_>>();
    assert_eq!(texts(&m), ["one", "two", "three"]);

    let two = m.thread(&gid)[1]["object"]["id"].as_str().unwrap().to_string();
    assert!(m.forget_message(&gid, &two));
    assert!(!m.forget_message(&gid, &two), "already gone");
    assert!(!m.forget_message("no-such-group", "x"));
    assert_eq!(texts(&m), ["one", "three"]);

    // kept deleted across a restart: the state says so, and the shown set it rebuilds holds the key
    let state = m.state();
    assert_eq!(state["forgotten"].as_array().map(Vec::len), Some(1));
    let mut browser = Messenger::new(&id, &hub.did(), "wss://mbx.example/dsip", None, today() as f64).unwrap();
    let mut saved: Value = serde_json::from_str(&browser.save()).unwrap();
    saved["state"]["forgotten"] = state["forgotten"].clone();
    browser = Messenger::new(&id, &hub.did(), "wss://mbx.example/dsip", Some(saved.to_string()), today() as f64).unwrap();
    assert_eq!(browser.state()["forgotten"], state["forgotten"]);

    // the whole thread; the conversation stays
    assert_eq!(m.forget_thread(&gid), 2);
    assert!(m.thread(&gid).is_empty());
    assert_eq!(m.state()["forgotten"].as_array().map(Vec::len), Some(3));
    assert!(m.conversations(today() as f64).iter().any(|c| c.group == gid));
    m.send_text(&gid, "four", today() as f64).unwrap();
    assert_eq!(texts(&m), ["four"]);
}

#[test]
fn how_far_each_member_has_read_survives_a_restart() {
    let (alice, phone, bob, bob_phone) = (KeyPair::from_fixture_name("alice"), KeyPair::from_fixture_name("alice-phone"),
                                          KeyPair::from_fixture_name("bob"), KeyPair::from_fixture_name("bob-phone"));
    let mut hub = Hub::new();
    let id = identity_json(&alice, &phone);
    let hub_did = hub.did();
    let open = |saved: Option<String>| Messenger::new(&id, &hub_did, "wss://mbx.example/dsip", saved, today() as f64).unwrap();
    let mut m = open(None);
    let out = m.create_personal(today() as f64).unwrap();
    hub.drive(&mut m, &out);
    let out = m.create_direct(&bob.did(), &key_packages(&bob, &bob_phone, PLAIN), None, today() as f64).unwrap();
    let ev = hub.drive(&mut m, &out);
    let gid = ui(&ev, "committed")[0]["group"].as_str().unwrap().to_string();
    for text in ["one", "two", "three"] {
        let frame = m.send_text(&gid, text, today() as f64).unwrap();
        hub.drive(&mut m, &[frame]);
    }
    let ids: Vec<String> = m.thread(&gid).iter().map(|x| x["object"]["id"].as_str().unwrap().to_string()).collect();
    let sent = |ev: Vec<Value>| ui(&ev, "receipt_sent").len();
    // M§10.5: not disclosed, so it goes to the personal group
    assert_eq!(sent(events(m.read_through(&gid, &ids[1], today() as f64))), 1);
    assert_eq!(m.read_marks(&gid), json!({ alice.did(): ids[1] }));

    let mut again = open(Some(m.save()));
    assert_eq!(again.read_marks(&gid), json!({ alice.did(): ids[1] }), "kept");
    // M§10.3: what was read is not read again, and what was not still is
    assert_eq!(sent(events(again.read_through(&gid, &ids[0], today() as f64))), 0);
    assert_eq!(sent(events(again.read_through(&gid, &ids[2], today() as f64))), 1);
    // the message read last, deleted here: what came before it stays read
    assert!(again.forget_message(&gid, &ids[2]));
    let mut again = open(Some(again.save()));
    assert_eq!(again.read_marks(&gid), json!({ alice.did(): ids[2] }));
    // and disclosing from now on sends nothing about what was read before
    again.set_read_disclosed(true, today() as f64);
    assert_eq!(again.read_marks(&gid), json!({ alice.did(): ids[2] }));
    assert_eq!(sent(events(again.read_through(&gid, &ids[2], today() as f64))), 0);
}

/// The deposit id of the frame `send`.
fn deposit_id(send: &str) -> String {
    wire::payload_of(&Envelope::from_frame(send).unwrap()).unwrap()["id"].as_str().unwrap().to_string()
}

/// What a step returned, as the JSON a host reads.
fn events(out: impl serde::Serialize) -> Vec<Value> {
    serde_json::from_value(serde_json::to_value(out).unwrap()).unwrap()
}

#[test]
fn events_carry_what_a_host_prints() {
    let (alice, phone, bob, bob_phone, bob_rec) = (KeyPair::from_fixture_name("alice"), KeyPair::from_fixture_name("alice-phone"),
        KeyPair::from_fixture_name("bob"), KeyPair::from_fixture_name("bob-phone"), KeyPair::from_fixture_name("bob-recorder"));
    let mut hub = Hub::new();
    let mut m = Messenger::open(&identity_json(&alice, &phone), &hub.did(), "wss://mbx.example/dsip", MemoryStore::default(), &Value::Null,
                                today() as f64).unwrap();
    let out = m.create_personal(today() as f64).unwrap();
    hub.drive(&mut m, &out);

    // the commit says what it did; the conversation is recorded by Bob's recorder, which Alice has to accept (C§5)
    let kps = json!({"type": "key-packages", "key_packages": [kp(&bob, &bob_phone, PLAIN), kp(&bob, &bob_rec, RECORDER)]});
    let out = m.create_direct(&bob.did(), &kps, None, today() as f64).unwrap();
    let ev = hub.drive(&mut m, &out);
    let committed = ui(&ev, "committed")[0].clone();
    assert_eq!((committed["op"]["op"].as_str(), committed["op"]["peer"].as_str()), (Some("add"), Some(bob.did().as_str())));
    let gid = committed["group"].as_str().unwrap().to_string();
    let rec = ui(&ev, "recording");
    assert_eq!(rec.len(), 1, "{ev:?}");
    assert_eq!(rec[0]["new"], json!([{"device": bob_rec.did(), "subject": bob.did(), "own": false}]));
    assert_eq!((rec[0]["ended"].as_bool(), rec[0]["may_send"].as_bool()), (Some(false), Some(false)));
    assert!(m.send_text(&gid, "hi", today() as f64).is_err());
    let accepted: Value = serde_json::to_value(m.accept_recording(&gid, today() as f64).unwrap()).unwrap();
    let ev = hub.drive(&mut m, &accepted["frames"]);
    assert!(ui(&ev, "recording").is_empty(), "the same recorders: nothing new to render {ev:?}");

    // a rekey that lost a conflict: which commit, at which epoch; re-proposed after the sync while still needed (M§6.5)
    let frame = m.rekey(&gid, today() as f64).unwrap();
    let refusal = wire::error(&hub.key, &phone.did(), today(), Some(&deposit_id(&frame)), "mailbox.commit-conflict", None);
    let ev = events(m.inbound(&refusal.frame(), today() as f64));
    let conflict = ui(&ev, "conflict")[0].clone();
    assert_eq!((conflict["op"]["op"].as_str(), conflict["epoch"].as_u64()), (Some("update"), committed["epoch"].as_u64()), "{ev:?}");
    let caught_up = wire::items(&hub.key, &phone.did(), today(), Some("01J0000000000000000000SYNC"), vec![], Value::Null);
    let ev = events(m.inbound(&caught_up.frame(), today() as f64));
    let again = ui(&ev, "repropose")[0].clone();
    assert_eq!((again["op"]["op"].as_str(), again["epoch"].as_u64()), (Some("update"), committed["epoch"].as_u64()), "{ev:?}");
    assert!(again["attempt"].as_u64().is_some());
    let ev = hub.drive(&mut m, &ev);
    assert_eq!(ui(&ev, "committed")[0]["op"]["op"], "update");

    // a missed call: the event sent, its item, and whether this identity had it already (M§13.3, spec-gap 63)
    let leg = json!({"session": "01K742SG00XZRF7H1Z8WN9CGAD", "peer": bob.did(), "alerted": true, "answered_here": false, "ended_by": "remote", "reason": ""});
    let r: Value = serde_json::to_value(m.call_ended_item(&serde_json::from_value(leg.clone()).unwrap(), today() as f64).unwrap()).unwrap();
    assert_eq!((r["event"]["outcome"].as_str(), r["event"]["direction"].as_str(), r["fresh"].as_bool()), (Some("missed"), Some("inbound"), Some(true)));
    let ev = hub.drive(&mut m, json!([{"send": r["send"]}]));
    assert_eq!(ui(&ev, "sent")[0]["item"], r["item"]);
    let r: Value = serde_json::to_value(m.call_ended_item(&serde_json::from_value(leg.clone()).unwrap(), today() as f64).unwrap()).unwrap();
    assert_eq!(r["fresh"], false, "already recorded");
    let unalerted = json!({"session": "01K742SG00XZRF7H1Z8WN9CGAE", "peer": bob.did(), "alerted": false, "ended_by": "remote"});
    let r: Value = serde_json::to_value(m.call_ended_item(&serde_json::from_value(unalerted.clone()).unwrap(), today() as f64).unwrap()).unwrap();
    assert!(r["event"].is_null() && r["send"] == "");
    assert!(m.call_ended(&serde_json::from_value(unalerted.clone()).unwrap(), today() as f64).unwrap().is_empty());

    // the hub is down: the retry names the item waiting, and its accepted says it went out after the outage (M§9.4)
    let sent: Value = serde_json::to_value(m.send(&gid, &json!({"object": "content", "id": "01J0000000000000000000DOWN",
        "conversation": m.state()["convs"][&gid]["conversation"], "sender": alice.did(), "sent_at": today(), "kind": "text", "text": "down?"}),
        today() as f64).unwrap()).unwrap();
    let down = wire::error(&hub.key, &phone.did(), today(), Some(&deposit_id(sent["send"].as_str().unwrap())), "mailbox.hub-unreachable", None);
    let ev = events(m.inbound(&down.frame(), today() as f64));
    let retry = ui(&ev, "hub_retry")[0].clone();
    assert_eq!(retry["item"], sent["item"], "{ev:?}");
    let later = today() as f64 + retry["in"].as_f64().unwrap();
    let out = m.tick(later);
    let ev = hub.drive(&mut m, &out);
    let back = ui(&ev, "sent")[0].clone();
    assert_eq!((back["item"].clone(), back["after_outage"].as_bool()), (sent["item"].clone(), Some(true)), "{ev:?}");
}

#[test]
fn a_host_that_waits_for_its_commands_and_syncs_when_asked() {
    let (alice, phone, bob, bob_phone, bob_rec) = (KeyPair::from_fixture_name("alice"), KeyPair::from_fixture_name("alice-phone"),
        KeyPair::from_fixture_name("bob"), KeyPair::from_fixture_name("bob-phone"), KeyPair::from_fixture_name("bob-recorder"));
    let mut hub = Hub::new();
    let mut m = Messenger::open(&identity_json(&alice, &phone), &hub.did(), "wss://mbx.example/dsip", MemoryStore::default(), &Value::Null,
                                today() as f64).unwrap();
    assert!(m.settled(), "nothing done yet");
    let out = m.create_personal(today() as f64).unwrap();
    assert!(!m.settled(), "the GroupInfo awaits its answer (M§5.3)");
    hub.drive(&mut m, &out);
    assert!(m.settled(), "answered, and the archive key that followed too");

    // the devices an answer would add, as the pinned rule picks them (C§5); the commit counts them
    let kps = json!({"type": "key-packages", "key_packages": [kp(&bob, &bob_phone, PLAIN), kp(&bob, &bob_rec, RECORDER)]});
    let devices: Value = serde_json::to_value(m.key_package_devices(&bob.did(), &kps, today() as f64).unwrap()).unwrap();
    assert_eq!(devices, json!([{"device": bob_phone.did(), "recorder": false}, {"device": bob_rec.did(), "recorder": true}]));
    let refused = json!({"type": "error", "reason": "mailbox.first-contact-required"});
    assert!(m.key_package_devices(&bob.did(), &refused, today() as f64).unwrap_err().0.contains("first-contact-required"));
    let out = m.create_direct(&bob.did(), &kps, None, today() as f64).unwrap();
    let ev = hub.drive(&mut m, &out);
    let committed = ui(&ev, "committed")[0].clone();
    assert_eq!(committed["op"]["devices"], 2, "{committed}");
    let gid = committed["group"].as_str().unwrap().to_string();
    let receipts: Value = m.receipt_state(&gid);
    assert!(receipts["read_through"].is_object(), "{receipts}");
    assert_eq!(m.receipt_state("no-such-group"), Value::Null);
    assert_eq!(m.successor(&gid), None);

    // a commit in flight is unsettled; a new binding deposits it again without a sync, unless the host asks for one
    m.rekey(&gid, today() as f64).unwrap();
    assert!(!m.settled());
    let types = |frames: Vec<String>| -> Vec<String> {
        frames.iter()
            .map(|f| wire::payload_of(&Envelope::from_frame(f).unwrap()).unwrap()["type"].as_str().unwrap().to_string()).collect()
    };
    assert_eq!(types(m.rebind(today() as f64)), ["deposit"], "the same commit again (M§9.3), no sync");
    assert_eq!(types(m.on_bound(today() as f64)), ["deposit", "sync"]);

    // refused for a conflict: unsettled until the sync shows the commit is still needed and it is proposed again
    let pending = m.rebind(today() as f64);
    let refusal = wire::error(&hub.key, &phone.did(), today(), Some(&deposit_id(&pending[0])), "mailbox.commit-conflict", None);
    let ev = events(m.inbound(&refusal.frame(), today() as f64));
    assert!(!ui(&ev, "conflict").is_empty() && !m.settled(), "{ev:?}");
    let caught_up = wire::items(&hub.key, &phone.did(), today(), Some("01J0000000000000000000SYNC"), vec![], Value::Null);
    let ev = events(m.inbound(&caught_up.frame(), today() as f64));
    assert!(!ui(&ev, "repropose").is_empty(), "{ev:?}");
    let ev = hub.drive(&mut m, &ev);
    assert_eq!(ui(&ev, "committed")[0]["op"]["op"], "update");
    assert!(m.settled(), "{ev:?}");
}

/// One member of a large group: its device, opened at the test mailbox, and the `key-packages` answer made from the
/// KeyPackages it uploaded (it holds their private parts, so it can join).
fn member(hub: &Hub, name: &str) -> (Messenger, String, Value) {
    let (identity, device) = (KeyPair::from_fixture_name(name), KeyPair::from_fixture_name(&format!("{name}-phone")));
    let mut m = Messenger::open(&identity_json(&identity, &device), &hub.did(), "wss://mbx.example/dsip", MemoryStore::default(), &Value::Null,
                                today() as f64).unwrap();
    let upload = wire::payload_of(&Envelope::from_frame(&m.key_packages_frame(1, today() as f64).unwrap()).unwrap()).unwrap();
    (m, identity.did(), json!({"type": "key-packages", "key_packages": upload["key_packages"]}))
}

/// An `items` push from the mailbox to `m`'s device holding `items`.
fn items(hub: &Hub, name: &str, items: Value) -> String {
    let device = KeyPair::from_fixture_name(&format!("{name}-phone")).did();
    wire::message(&hub.key, "items", &device, today(), wire::TTL_S, json!({"items": items, "next": null})).frame()
}

/// Send what the device returned to the test mailbox as a host does — uploading the ratchet trees the deposits name
/// before they go (M§6.4) — and feed the answers back until nothing more is sent: the deposits, and the uploads.
fn drive_uploading(hub: &mut Hub, m: &mut Messenger, out: impl serde::Serialize) -> (Vec<Value>, Vec<dsip_messaging_device::TreeUpload>) {
    let (mut deposits, mut uploads) = (vec![], vec![]);
    let mut queue = events(out);
    while let Some(e) = (!queue.is_empty()).then(|| queue.remove(0)) {
        let Some(frame) = e.as_str().or(e["send"].as_str()).filter(|f| !f.is_empty()) else { continue };
        assert!(frame.len() <= dsip_core::WS_MAX_ENVELOPE_BYTES, "a deposit fits a ws/2.0 frame (§13.2): {}", frame.len());
        let p = wire::payload_of(&Envelope::from_frame(frame).unwrap()).unwrap();
        for u in m.tree_uploads() {
            assert!(u.deposits.contains(&p["id"].as_str().unwrap().to_string()), "the upload names the deposit it is for");
            m.tree_uploaded(&u.sha256);
            uploads.push(u);
        }
        // a hub sequences handshake and application deposits; a GroupInfo is the latest of its class (M§6.5)
        let extra = if p["type"] == "deposit" && matches!(p["class"].as_str(), Some("handshake" | "application")) {
            hub.seq += 1;
            json!({"seq": hub.seq})
        } else {
            json!({})
        };
        let reply = wire::accepted(&hub.key, p["from"].as_str().unwrap(), today(), p["id"].as_str().unwrap(), extra.clone());
        if p["type"] == "deposit" {
            let sizes: Vec<(&str, usize)> = ["mls", "welcome"].iter().filter_map(|k| Some((*k, dsip_core::b64::decode(p[*k].as_str()?)?.len()))).collect();
            assert_eq!(dsip_messaging::checks::check_message(&p)["verdict"], "accept", "{} {sizes:?}: {}", p["class"], dsip_messaging::checks::check_message(&p));
            let mut p = p;
            p["seq"] = extra["seq"].clone();
            deposits.push(p);
        }
        queue.extend(events(m.inbound(&reply.frame(), today() as f64)));
    }
    (deposits, uploads)
}

/// The ratchet tree by blob, through the device library alone: a commit whose Welcome would pass `MAX_MLS_BYTES`
/// names the tree for the host to upload; the GroupInfo that follows names the same blob; a welcome that names one
/// waits, with what arrives behind it, until the host hands the tree in; bytes that are not the reference's are
/// refused; and what waits survives a restart.
///
/// Spec: M§6.4 (2.0, spec-gap 209), M§5.4.
#[test]
fn a_ratchet_tree_goes_and_comes_by_blob() {
    let (alice, phone) = (KeyPair::from_fixture_name("alice"), KeyPair::from_fixture_name("alice-phone"));
    let mut hub = Hub::new();
    let mut a = Messenger::open(&identity_json(&alice, &phone), &hub.did(), "wss://mbx.example/dsip", MemoryStore::default(), &Value::Null,
                                today() as f64).unwrap();
    a.set_blob_endpoint(Some("https://mbx.example/blobs".into()));

    // a small group: its Welcome and its GroupInfo carry the tree, and nothing is uploaded
    let (_, small_id, small_kps) = member(&hub, "small");
    let out = a.create_group(&[(small_id, small_kps)].into(), None, today() as f64).unwrap();
    let (deposits, uploads) = drive_uploading(&mut hub, &mut a, out);
    assert!(uploads.is_empty() && deposits.iter().all(|d| d.get("ratchet_tree_blob").is_none()), "two leaves fit");
    assert!(deposits.iter().any(|d| d["welcome"].is_string()));

    // four identities at once, five leaves (the commit carries each KeyPackage: five of them pass MAX_MLS_BYTES by itself)
    let base: Vec<(Messenger, String, Value)> = (0..4).map(|i| member(&hub, &format!("member-{i}"))).collect();
    let targets: std::collections::BTreeMap<String, Value> = base.iter().map(|(_, id, kps)| (id.clone(), kps.clone())).collect();
    let out = a.create_group(&targets, None, today() as f64).unwrap();
    let (deposits, _) = drive_uploading(&mut hub, &mut a, out);
    let gid = deposits.iter().find(|d| d["class"] == "handshake").expect("the commit")["group"].as_str().unwrap().to_string();
    // then one at a time: seven
    for name in ["sixth", "seventh"] {
        let (_, id, kps) = member(&hub, name);
        let out = json!([a.add_member(&gid, &id, &kps, today() as f64).unwrap()]);
        drive_uploading(&mut hub, &mut a, out);
    }

    // from eight leaves on the Welcome leaves its tree out; with no blob endpoint known the commit is not made
    let names: Vec<String> = (0..4).map(|i| format!("late-{i}")).collect();
    let mut late: Vec<(Messenger, String, Value)> = names.iter().map(|n| member(&hub, n)).collect();
    a.set_blob_endpoint(None);
    let refused = a.add_member(&gid, &late[0].1, &late[0].2, today() as f64).unwrap_err();
    assert!(refused.0.contains("blob_endpoint"), "{refused}");
    assert!(a.tree_uploads().is_empty() && a.settled(), "nothing is left staged");
    a.set_blob_endpoint(Some("https://mbx.example/blobs".into()));

    // each add: a commit with a Welcome and the tree's reference, one upload, and a GroupInfo naming the same blob
    let mut adds = vec![];
    for (_, id, kps) in &late {
        let out = json!([a.add_member(&gid, id, kps, today() as f64).unwrap()]);
        let (deposits, uploads) = drive_uploading(&mut hub, &mut a, out);
        let commit = deposits.iter().find(|d| d["class"] == "handshake").expect("the commit").clone();
        let group_info = deposits.iter().find(|d| d["class"] == "group-info").expect("the GroupInfo after it").clone();
        assert_eq!(uploads.len(), 1, "one upload: the GroupInfo that follows the commit names the same tree");
        let tree = dsip_core::b64::decode(&uploads[0].tree).unwrap();
        let blob = commit["ratchet_tree_blob"].clone();
        assert_eq!(blob, json!({"uri": format!("https://mbx.example/blobs/{}", uploads[0].sha256), "sha256": dsip_mls::digest(&tree), "size": tree.len()}));
        assert_eq!((json!(uploads[0].uri), uploads[0].size), (blob["uri"].clone(), tree.len()));
        assert_eq!(group_info["ratchet_tree_blob"], blob, "the same blob");
        assert_eq!(dsip_mls::group_info_has_tree(&dsip_core::b64::decode(group_info["mls"].as_str().unwrap()).unwrap()), Some(false));
        let welcome = dsip_core::b64::decode(commit["welcome"].as_str().unwrap()).unwrap();
        assert!(welcome.len() <= dsip_messaging::checks::MAX_MLS_BYTES && welcome.len() + tree.len() > dsip_messaging::checks::MAX_MLS_BYTES);
        // M§14.2: the origin proves the Welcome that was deposited
        let resolver = dsip_core::did::StaticResolver::default();
        let ctx = dsip_core::envelope::Context::new(today(), &resolver);
        assert!(dsip_messaging::welcome_origin::verify(commit["origin"].as_str().unwrap(), &gid, commit["welcome"].as_str().unwrap(), &ctx).is_ok());
        adds.push((commit, uploads[0].clone(), tree));
    }

    // the welcome as the member's mailbox hands it over (M§5.4): the blob reference unchanged
    let welcome_item = |i: usize| {
        let commit = &adds[i].0;
        json!({"cursor": format!("c:000000000000000{}", 2 * i + 1), "stored_at": today(), "class": "welcome", "source": hub.did(), "group": gid,
               "seq": commit["seq"], "mls": commit["welcome"], "hub": {"did": hub.did(), "uri": "wss://mbx.example/dsip"},
               "ratchet_tree_blob": commit["ratchet_tree_blob"]})
    };
    // the commit that added the next member, as fanned out to the one before
    let next_item = |i: usize| {
        let commit = &adds[i + 1].0;
        json!({"cursor": format!("c:000000000000000{}", 2 * i + 2), "stored_at": today(), "class": "handshake", "source": hub.did(), "group": gid,
               "seq": commit["seq"], "mls": commit["mls"]})
    };

    // a member is told the tree is wanted, and joins nothing yet; what follows is kept behind the welcome
    let (commit, upload, _) = &adds[0];
    let blob = &commit["ratchet_tree_blob"];
    let m0 = &mut late[0].0;
    let ev = events(m0.inbound(&items(&hub, &names[0], json!([welcome_item(0)])), today() as f64));
    assert_eq!(ui(&ev, "tree_wanted").len(), 1, "{ev:?}");
    assert!(ui(&ev, "joined").is_empty());
    let wanted = m0.tree_fetches();
    assert_eq!(wanted.len(), 1);
    assert_eq!((wanted[0].group.as_str(), json!(wanted[0].uri), json!(wanted[0].sha256), json!(wanted[0].size)),
               (gid.as_str(), blob["uri"].clone(), blob["sha256"].clone(), blob["size"].clone()));
    let ev = events(m0.inbound(&items(&hub, &names[0], json!([next_item(0)])), today() as f64));
    assert_eq!(ui(&ev, "hold").len(), 1, "{ev:?}");
    assert_eq!(m0.state()["resume"]["cursor"], "c:0000000000000002", "both are acknowledged: they are kept with the state");

    // a restart: the welcome still waits, and the host is asked again
    let (identity, device) = (KeyPair::from_fixture_name(&names[0]), KeyPair::from_fixture_name(&format!("{}-phone", names[0])));
    let mut m0 = Messenger::new(&identity_json(&identity, &device), &hub.did(), "wss://mbx.example/dsip", Some(m0.save()), today() as f64).unwrap();
    assert_eq!(m0.tree_fetches(), wanted);

    // the tree arrives: the welcome is joined, and the commit behind it merged
    let ev = events(m0.tree_fetched(&upload.sha256, &upload.tree, today() as f64));
    let joined = ui(&ev, "joined");
    assert_eq!(joined.len(), 1, "{ev:?}");
    assert_eq!(joined[0]["members"].as_array().unwrap().len(), 8);
    assert_eq!(ui(&ev, "epoch").len(), 1, "the held commit follows the join: {:?}", ev.iter().filter(|e| e.get("send").is_none()).collect::<Vec<_>>());
    assert!(m0.tree_fetches().is_empty());
    assert_eq!(m0.state()["resume"]["cursor"], "c:0000000000000002", "the cursor stays where delivery reached");
    assert_eq!(m0.conversations(today() as f64)[0].members.len(), 9);

    // bytes that are not the reference's are never given to MLS: tampered, then of another size
    for i in [1usize, 2] {
        let (_, upload, tree) = &adds[i];
        let m = &mut late[i].0;
        let ev = events(m.inbound(&items(&hub, &names[i], json!([welcome_item(i)])), today() as f64));
        assert_eq!(ui(&ev, "tree_wanted").len(), 1, "{ev:?}");
        let mut other = tree.clone();
        if i == 1 {
            other[tree.len() / 2] ^= 1;
        } else {
            other.truncate(tree.len() - 1);
        }
        let ev = events(m.tree_fetched(&upload.sha256, &dsip_core::b64::encode(&other), today() as f64));
        assert_eq!(ui(&ev, "unprocessable").len(), 1, "{ev:?}");
        assert!(ev.iter().any(|e| e["why"].as_str().is_some_and(|w| w.contains("mismatch"))), "{ev:?}");
        assert!(ui(&ev, "joined").is_empty() && m.tree_fetches().is_empty() && m.conversations(today() as f64).is_empty());
    }

    // nobody serves it: given up as a content blob is (spec-gap 106)
    let m3 = &mut late[3].0;
    m3.inbound(&items(&hub, &names[3], json!([welcome_item(3)])), today() as f64);
    let ev = events(m3.tree_unavailable(&adds[3].1.sha256, "unavailable", today() as f64));
    assert_eq!(ui(&ev, "unprocessable").len(), 1, "{ev:?}");
    assert!(m3.tree_fetches().is_empty());

    // a welcome for a sibling's KeyPackage asks for no tree (M§12.3 step 5)
    let (mut stranger, _, _) = member(&hub, "stranger");
    let ev = events(stranger.inbound(&items(&hub, "stranger", json!([welcome_item(3)])), today() as f64));
    assert!(ui(&ev, "tree_wanted").is_empty() && stranger.tree_fetches().is_empty(), "{ev:?}");
    assert_eq!(ui(&ev, "sibling_welcome").len(), 1, "{ev:?}");

    // an upload that fails: the commit that named the tree is discarded, and the group stays where it was
    let (_, late_id, late_kps) = member(&hub, "latecomer");
    let epoch = a.conversations(today() as f64).into_iter().find(|c| c.group == gid).unwrap().epoch;
    let frame = a.add_member(&gid, &late_id, &late_kps, today() as f64).unwrap();
    let id = wire::payload_of(&Envelope::from_frame(&frame).unwrap()).unwrap()["id"].as_str().unwrap().to_string();
    let pending = a.tree_uploads();
    assert_eq!((pending.len(), pending[0].deposits.clone()), (1, vec![id]));
    assert!(!a.settled());
    let ev = events(a.tree_upload_failed(&pending[0].sha256, "507 mailbox.quota-exceeded", today() as f64));
    assert!(ev.iter().any(|e| e["refused"].as_str().is_some_and(|r| r.contains("could not be uploaded"))), "{ev:?}");
    assert!(a.tree_uploads().is_empty() && a.settled());
    assert_eq!(a.conversations(today() as f64).into_iter().find(|c| c.group == gid).unwrap().epoch, epoch);
    // and it can be proposed again
    assert!(a.add_member(&gid, &late_id, &late_kps, today() as f64).is_ok());
}

/// More than one commit can carry is added over several, and of one identity with too many devices the first that
/// fit are added, the others being left to that identity.
///
/// Spec: M§7.2 "What one commit can add" (2.0, spec-gap 212).
#[test]
fn an_add_too_large_for_one_commit_is_made_over_several() {
    let (alice, phone) = (KeyPair::from_fixture_name("alice"), KeyPair::from_fixture_name("alice-phone"));
    let mut hub = Hub::new();
    let mut a = Messenger::open(&identity_json(&alice, &phone), &hub.did(), "wss://mbx.example/dsip", MemoryStore::default(), &Value::Null,
                                today() as f64).unwrap();
    a.set_blob_endpoint(Some("https://mbx.example/blobs".into()));

    // eight identities at once: every deposit fits (drive_uploading checks each), and all eight are members at the end
    let many: Vec<(Messenger, String, Value)> = (0..8).map(|i| member(&hub, &format!("many-{i}"))).collect();
    let targets: std::collections::BTreeMap<String, Value> = many.iter().map(|(_, id, kps)| (id.clone(), kps.clone())).collect();
    let out = a.create_group(&targets, None, today() as f64).unwrap();
    let (deposits, _) = drive_uploading(&mut hub, &mut a, out);
    let commits: Vec<&Value> = deposits.iter().filter(|d| d["class"] == "handshake").collect();
    assert!(commits.len() > 1 && commits.iter().all(|d| d["welcome"].is_string() && d["origin"].is_string()), "{} commits, each with its welcome", commits.len());
    // M§5.1 (2.0, spec-gap 227): each commit is sized with its Welcome, its origin and its grants to the deposit budget
    let bulk: Vec<usize> = commits.iter().map(|d| dsip_messaging::checks::deposit_bulk(d)).collect();
    assert!(bulk.iter().all(|b| *b <= dsip_messaging::checks::MAX_DEPOSIT_BYTES), "{bulk:?}");
    let gid = commits[0]["group"].as_str().unwrap().to_string();
    let conv = a.conversations(today() as f64).into_iter().find(|c| c.group == gid).unwrap();
    assert_eq!(conv.members.len(), 9, "{:?}", conv.members);
    assert!(a.state()["adds_waiting"].as_object().is_some_and(|w| w.is_empty()) && a.settled());

    // one identity with seven devices: seven KeyPackages pass MAX_MLS_BYTES by themselves, so one commit adds the
    // first that fit and nothing waits (the identity's own devices bring the others in, M§6.8)
    let big = KeyPair::from_fixture_name("big");
    let devices: Vec<String> = (0..7).map(|i| kp(&big, &KeyPair::from_fixture_name(&format!("big-device-{i}")), PLAIN)).collect();
    let answer = json!({"type": "key-packages", "key_packages": devices});
    let offered = a.key_package_devices(&big.did(), &answer, today() as f64).unwrap().len();
    assert_eq!(offered, 7);
    let out = json!([a.add_member(&gid, &big.did(), &answer, today() as f64).unwrap()]);
    let (deposits, _) = drive_uploading(&mut hub, &mut a, out);
    assert_eq!(deposits.iter().filter(|d| d["class"] == "handshake").count(), 1, "one commit: the rest is the identity's to add");
    assert!(a.state()["adds_waiting"].as_object().is_some_and(|w| w.is_empty()) && a.settled());
    assert!(a.conversations(today() as f64).into_iter().find(|c| c.group == gid).unwrap().members.contains(&big.did()));
}

/// The grants `m` may list at its mailbox, of those it holds.
fn listable(m: &Messenger) -> Vec<bool> {
    m.state()["held_grants"]["grants"].as_object().unwrap().values().map(|g| g["solicited"] == json!(true)).collect()
}

/// Being added to a conversation is not the user's dealing; sending in it is. A state that does not say whom the user
/// has dealt with says it by what was sent.
///
/// Spec: M§5.7 (2.0, spec-gap 240).
#[test]
fn a_grant_nobody_asked_for_is_listed_once_the_conversation_is_accepted() {
    let mut hub = Hub::new();
    let (mut alice, _, _) = member(&hub, "alice");
    let (mut bob, bob_id, kps) = member(&hub, "bob");
    let grant = alice.grant(&bob_id, None, today() as f64);
    let out = alice.create_direct(&bob_id, &kps, None, today() as f64).unwrap();
    let (deposits, _) = drive_uploading(&mut hub, &mut alice, out);
    let commit = deposits.iter().find(|d| d["welcome"].is_string()).expect("the add");
    let gid = commit["group"].as_str().unwrap().to_string();
    let push = items(&hub, "bob", json!([{"cursor": "c1", "stored_at": today(), "class": "grant", "envelope": grant},
        {"cursor": "c2", "stored_at": today(), "class": "welcome", "group": gid, "mls": commit["welcome"], "seq": commit["seq"]}]));
    let ev = events(bob.inbound(&push, today() as f64));
    assert_eq!((ui(&ev, "granted").len(), ui(&ev, "joined").len()), (1, 1), "{ev:?}");
    assert_eq!(listable(&bob), [false]);

    bob.send_text(&gid, "hello", today() as f64).unwrap();
    assert_eq!(listable(&bob), [true]);

    let mut saved: Value = serde_json::from_str(&bob.save()).unwrap();
    saved["state"].as_object_mut().unwrap().remove("held_grants");
    let id = identity_json(&KeyPair::from_fixture_name("bob"), &KeyPair::from_fixture_name("bob-phone"));
    let old = Messenger::new(&id, &hub.did(), "wss://mbx.example/dsip", Some(saved.to_string()), today() as f64).unwrap();
    assert_eq!(listable(&old), [true]);
    saved["state"]["messages"] = json!([]);
    let old = Messenger::new(&id, &hub.did(), "wss://mbx.example/dsip", Some(saved.to_string()), today() as f64).unwrap();
    assert_eq!(listable(&old), [false]);
}

#[test]
fn a_release_that_waits_is_told_once_kept_and_over_when_the_mailbox_says_so() {
    // M§4.3, M§5.7 (2.0, spec-gap 237): only the mailbox's hello says whether a release waits, and until when
    let ident = identity_json(&KeyPair::from_fixture_name("alice"), &KeyPair::from_fixture_name("alice-phone"));
    let open = |saved: Option<String>, mailbox: &str| Messenger::new(&ident, mailbox, "wss://m.example/dsip", saved, today() as f64).unwrap();
    let hello = |at: Option<i64>| json!({"mailbox": at.map_or(json!({"hub": true}), |at| json!({"hub": true, "release_at": at}))});
    let said = |ev: Vec<dsip_messaging_device::Event>| serde_json::to_value(ev).unwrap();
    let at = today() + 604_800;
    let mut m = open(None, "did:web:m.example");
    assert_eq!(said(m.mailbox_hello(&hello(None), today() as f64)), json!([]));
    // another device asked; the same hello again says nothing new, and a restart keeps it
    assert_eq!(said(m.mailbox_hello(&hello(Some(at)), today() as f64)), json!([{"ui": "release_waiting", "at": at, "asked_here": false}]));
    let mut m = open(Some(m.save()), "did:web:m.example");
    assert_eq!(m.release_at(), Some(at));
    assert_eq!(said(m.mailbox_hello(&hello(Some(at)), today() as f64)), json!([]));
    assert!(!m.release_due(today() as f64) && m.release_due(at as f64));
    // cancelled
    let cancel = wire::payload_of(&Envelope::from_frame(&m.cancel_release(today() as f64)).unwrap()).unwrap();
    assert_eq!((&cancel["type"], &cancel["release"]), (&json!("mailbox-config"), &json!(false)));
    assert_eq!(m.release_at(), Some(at), "until the mailbox says so");
    assert_eq!(said(m.mailbox_hello(&hello(None), today() as f64)), json!([{"ui": "release_over", "at": at, "due": false}]));
    // asked here, and due
    m.release(today() as f64);
    assert_eq!(said(m.mailbox_hello(&hello(Some(at)), today() as f64)), json!([{"ui": "release_waiting", "at": at, "asked_here": true}]));
    // a mailbox the identity moved to has none of it
    assert_eq!(open(Some(m.save()), "did:web:other.example").release_at(), None);
    assert_eq!(said(m.mailbox_hello(&hello(None), at as f64)), json!([{"ui": "release_over", "at": at, "due": true}]));
    // no time is not a time
    assert_eq!(said(m.mailbox_hello(&json!({"mailbox": {"release_at": "soon"}}), today() as f64)), json!([]));
}
