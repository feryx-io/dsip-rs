//! An introduction or a grant from an identity whose keys are in a DID document this device does not hold: it is kept, the
//! document is asked for, and it is judged once the document is there.
//!
//! Spec: M§14.1 (a delivered introduction and grant are verified), §8.1 (a `did:web`'s keys are in its document);
//! spec-gap 274, after M§6.2 "A leaf whose document is not held" (2.0, spec-gap 269).

use serde_json::{json, Value};

use dsip_core::b64::encode as b64;
use dsip_core::delegation::delegation_payload;
use dsip_core::did::DidDocument;
use dsip_core::envelope::{encode_payload, sign, sign_bytes, Envelope};
use dsip_core::keys::KeyPair;
use dsip_messaging::wire;
use dsip_messaging_device::messenger::Messenger;

const DAY: i64 = 86_400;
const CAPS: &[&str] = &["dsip.signaling", "dsip.messaging"];
const BOB_WEB: &str = "did:web:example.com:users:bob";

/// The time these tests start at, one for all of them.
fn today() -> i64 {
    static AT: std::sync::LazyLock<i64> =
        std::sync::LazyLock::new(|| std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() as i64);
    *AT
}

fn key(name: &str) -> KeyPair {
    KeyPair::from_fixture_name(name)
}

/// Alice's phone, from `saved` when given.
fn phone(saved: Option<String>) -> Messenger {
    let (alice, phone) = (key("alice"), key("alice-phone"));
    let delegation =
        sign(&delegation_payload(&alice.did(), &phone.did(), today() - 3600, today() + 29 * DAY, CAPS, Some(&phone.mls_public())), &alice, &alice.kid());
    let id = json!({"identity": alice.did(), "display_name": "alice-phone", "device_seed_hex": phone.secret_hex(), "controller_seed_hex": alice.secret_hex(),
                    "delegation": delegation.frame()}).to_string();
    Messenger::new(&id, &key("mailbox").did(), "wss://mbx.example/dsip", saved, today() as f64).unwrap()
}

/// Bob's document: his identity key.
fn bobs_document() -> DidDocument {
    serde_json::from_value(json!({"id": BOB_WEB, "verificationMethod": [{"id": format!("{BOB_WEB}#key-1"), "type": "JsonWebKey", "controller": BOB_WEB,
        "publicKeyJwk": {"kty": "AKP", "alg": "ML-DSA-65-Ed25519", "pub": b64(key("bob").public())}}]}))
    .unwrap()
}

/// `p` signed by Bob's phone, its delegation signed by `signer` as his identity key: what the mailbox delivers.
fn from_bob(class: &str, p: &Value, signer: &KeyPair) -> Value {
    let phone = key("bob-phone");
    let delegation = sign(&delegation_payload(BOB_WEB, &phone.did(), today() - 3600, today() + 29 * DAY, CAPS, Some(&phone.mls_public())),
                          signer, &format!("{BOB_WEB}#key-1"));
    let e = sign_bytes(&encode_payload(p), &phone, &phone.kid(), vec![delegation]);
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
    let cursor = format!("c{:08}", NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed));
    json!({"cursor": cursor, "stored_at": today(), "class": class, "envelope": compact(&e)})
}

fn compact(e: &Envelope) -> String {
    format!("{}.{}.{}", e.protected, e.payload, e.signature)
}

fn introduction(purpose: &str, lives: i64) -> Value {
    json!({"dsip": wire::version_block(), "type": "introduction", "id": wire::new_id(today()), "from": BOB_WEB, "to": key("alice").did(),
           "identity": {"display_name": "Bob"}, "purpose": purpose, "issued_at": today(), "expires_at": today() + lives})
}

fn grant() -> Value {
    json!({"dsip": wire::version_block(), "type": "grant", "id": wire::new_id(today()), "from": BOB_WEB, "to": key("alice").did(), "session": "S1",
           "scope": ["dsip.message"], "valid_until": today() + 30 * DAY, "issued_at": today(), "expires_at": today() + 30})
}

fn events(out: impl serde::Serialize) -> Vec<Value> {
    let all: Vec<Value> = serde_json::from_value(serde_json::to_value(out).unwrap()).unwrap();
    all.into_iter().filter(|e| ["request", "granted", "dropped"].iter().any(|k| e["ui"] == *k)).collect()
}

fn deliver(m: &mut Messenger, item: Value) -> Vec<Value> {
    let frame = wire::items(&key("mailbox"), &key("alice-phone").did(), today(), None, vec![item], Value::Null).frame();
    events(m.inbound(&frame, today() as f64))
}

#[test]
fn an_introduction_and_a_grant_wait_for_the_senders_document_over_a_restart() {
    let mut m = phone(None);
    assert!(deliver(&mut m, from_bob("introduction", &introduction("lunch?", 7 * DAY), &key("bob"))).is_empty());
    let granted = from_bob("grant", &grant(), &key("bob"));
    assert!(deliver(&mut m, granted.clone()).is_empty());
    assert!(deliver(&mut m, granted).is_empty(), "delivered twice");
    assert_eq!(m.documents_wanted(), [BOB_WEB]);
    let mut m = phone(Some(m.save()));
    assert_eq!(m.documents_wanted(), [BOB_WEB], "asked for again after a restart");
    assert!(events(m.tick(today() as f64 + 3600.0)).is_empty());

    m.add_document(bobs_document());
    let out = events(m.tick(today() as f64 + 3601.0));
    assert_eq!(out.len(), 2, "{out:?}");
    assert_eq!((&out[0]["ui"], &out[0]["from"], &out[0]["purpose"]), (&json!("request"), &json!(BOB_WEB), &json!("lunch?")), "{out:?}");
    assert_eq!((&out[1]["ui"], &out[1]["by"]), (&json!("granted"), &json!(BOB_WEB)), "{out:?}");
    assert!(m.documents_wanted().is_empty());
    // with the document held nothing waits
    assert_eq!(deliver(&mut m, from_bob("introduction", &introduction("and dinner?", 7 * DAY), &key("bob"))).len(), 1);
}

#[test]
fn what_no_document_makes_right_is_dropped() {
    // the envelope's own signature is wrong: nothing is asked of anybody
    let mut m = phone(None);
    let mut item = from_bob("introduction", &introduction("lunch?", 7 * DAY), &key("bob"));
    let mut parts: Vec<String> = item["envelope"].as_str().unwrap().split('.').map(String::from).collect();
    parts[2] = format!("{}{}", if parts[2].starts_with('A') { "B" } else { "A" }, &parts[2][1..]);
    item["envelope"] = json!(parts.join("."));
    assert_eq!(deliver(&mut m, item)[0]["ui"], "dropped");
    assert!(m.documents_wanted().is_empty());

    // a delegation the document's key did not sign, seen once the document is there
    assert!(deliver(&mut m, from_bob("introduction", &introduction("lunch?", 7 * DAY), &key("mallory"))).is_empty());
    m.add_document(bobs_document());
    let out = events(m.tick(today() as f64 + 1.0));
    assert_eq!((out.len(), &out[0]["ui"]), (1, &json!("dropped")), "{out:?}");
}

#[test]
fn a_document_that_never_comes_is_waited_for_a_day() {
    let mut m = phone(None);
    assert!(deliver(&mut m, from_bob("introduction", &introduction("lunch?", 7 * DAY), &key("bob"))).is_empty());
    assert!(events(m.tick((today() + DAY - 1) as f64)).is_empty());
    let out = events(m.tick((today() + DAY) as f64));
    assert_eq!((out.len(), &out[0]["ui"]), (1, &json!("dropped")), "{out:?}");
    assert!(m.documents_wanted().is_empty());

    // and no more than 64 wait: the oldest gives way
    for n in 0..70 {
        assert!(deliver(&mut m, from_bob("introduction", &introduction(&format!("no {n}"), 7 * DAY), &key("bob"))).is_empty());
    }
    m.add_document(bobs_document());
    let out = events(m.tick(today() as f64 + 2.0));
    assert_eq!((out.len(), &out[0]["purpose"]), (64, &json!("no 6")));
}
