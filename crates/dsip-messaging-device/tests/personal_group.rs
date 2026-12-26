//! What makes a group the personal group, on real MLS: a Welcome of a group of kind personal with a leaf of another
//! identity is refused and leaves no group behind; a device that holds its personal group takes no other but its
//! successor; a commit that would add another identity's leaf to the personal group is not merged; and an object in a
//! personal group from another identity's leaf is dropped.
//!
//! Spec: M§7.1 "What makes a group the personal group" (2.0, spec-gap 225).

use openmls::prelude::tls_codec::Serialize as _;
use openmls::prelude::*;
use serde_json::{json, Value};

use dsip_core::delegation::delegation_payload;
use dsip_core::did::StaticResolver;
use dsip_core::envelope::{sign, Context};
use dsip_core::keys::KeyPair;
use dsip_core::ulid::Ulid;
use dsip_messaging_device::{process, process_in_epoch, Held, Outcome};
use dsip_mls::{authenticate_key_package, Device};

/// The time these tests start at, one for all of them: MLS judges a KeyPackage's lifetime, which ends with the delegation in
/// it (M§6.7), by the system's clock.
fn today() -> i64 {
    static AT: std::sync::LazyLock<i64> = std::sync::LazyLock::new(|| {
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() as i64
    });
    *AT
}

fn ulid(n: u8) -> String {
    Ulid::from_parts((today() as u64) * 1000 + u64::from(n), [n; 10]).as_str().to_string()
}

fn device(identity: &str, dev: &str) -> (String, Device) {
    let (i, d) = (KeyPair::from_fixture_name(identity), KeyPair::from_fixture_name(dev));
    let p = delegation_payload(&i.did(), &d.did(), today() - 3600, today() + 7 * 86400, &["dsip.signaling", "dsip.messaging"], Some(&d.mls_public()));
    let e = sign(&p, &i, &i.kid());
    (i.did(), Device::new(d, format!("{}.{}.{}", e.protected, e.payload, e.signature)))
}

fn bytes(m: &MlsMessageOut) -> Vec<u8> {
    m.tls_serialize_detached().expect("serialize")
}

fn b64(g: &MlsGroup) -> String {
    dsip_core::b64::encode(g.group_id().as_slice())
}

fn dropped_with(out: &Outcome, code: &str) -> bool {
    matches!(out, Outcome::Dropped(why) if why.contains(code))
}

/// A group of kind personal made by `by`, with `others` added: the group and the Welcome.
fn personal(by: &Device, id: u8, successor_of: Option<&str>, others: &[&Device], ctx: &Context) -> (MlsGroup, Vec<u8>, String) {
    let conversation = ulid(id);
    let conv = json!({"conversation": conversation, "kind": "personal", "hub": {"did": "did:web:mbx.example", "uri": "wss://mbx.example/dsip"},
                      "successor_of": successor_of});
    let mut g = by.create_group(ulid(id + 100).as_bytes(), &serde_json::to_vec(&conv).unwrap()).unwrap();
    let kps: Vec<KeyPackage> = others.iter().map(|d| authenticate_key_package(&d.key_package().unwrap(), by.provider(), ctx).unwrap().0).collect();
    let (_, welcome, _) = g.add_members(by.provider(), &by.signer(), &kps).unwrap();
    g.merge_pending_commit(by.provider()).unwrap();
    (g, bytes(&welcome), conversation)
}

fn welcome(d: &Device, me: &str, w: &[u8], held: Option<&str>, ctx: &Context) -> Outcome {
    process_in_epoch(d, None, "welcome", w, None, Held { previous: None, personal: held, kept: None }, ctx, me).unwrap()
}

#[test]
fn a_welcome_of_a_personal_group_with_another_identitys_leaf_is_refused() {
    let resolver = StaticResolver::default();
    let ctx = Context::new(today(), &resolver);
    let (_, alice) = device("alice", "alice-phone");
    let (bob, phone) = device("bob", "bob-phone");
    // Alice makes a group that says it is personal and adds Bob's phone
    let (g, w, _) = personal(&alice, 1, None, &[&phone], &ctx);
    let out = welcome(&phone, &bob, &w, None, &ctx);
    assert!(dropped_with(&out, "personal-foreign-leaf"), "{out:?}");
    assert!(phone.load_group(g.group_id().as_slice()).unwrap().is_none(), "no group is kept of a refused Welcome");
}

#[test]
fn a_device_takes_no_second_personal_group_but_the_successor_of_the_one_it_holds() {
    let resolver = StaticResolver::default();
    let ctx = Context::new(today(), &resolver);
    let (bob, phone) = device("bob", "bob-phone");
    let (_, laptop) = device("bob", "bob-laptop");
    // the laptop joins Bob's personal group
    let (first, w, _) = personal(&phone, 1, None, &[&laptop], &ctx);
    let out = welcome(&laptop, &bob, &w, None, &ctx);
    assert!(matches!(&out, Outcome::Joined { members, .. } if members.iter().all(|m| *m == bob)), "{out:?}");
    let held = b64(&first);

    // another group of kind personal, all leaves Bob's: refused while the first is held
    let (second, w, _) = personal(&phone, 2, None, &[&laptop], &ctx);
    let out = welcome(&laptop, &bob, &w, Some(&held), &ctx);
    assert!(dropped_with(&out, "personal-second-group"), "{out:?}");
    assert!(laptop.load_group(second.group_id().as_slice()).unwrap().is_none());
    // the successor of another group than the held one: refused too
    let (other, w, _) = personal(&phone, 3, Some(&b64(&second)), &[&laptop], &ctx);
    let out = welcome(&laptop, &bob, &w, Some(&held), &ctx);
    assert!(dropped_with(&out, "personal-second-group"), "{out:?}");
    assert!(laptop.load_group(other.group_id().as_slice()).unwrap().is_none());

    // the held group's successor is joined
    let (successor, w, _) = personal(&phone, 4, Some(&held), &[&laptop], &ctx);
    let out = welcome(&laptop, &bob, &w, Some(&held), &ctx);
    assert!(matches!(&out, Outcome::Joined { group, .. } if *group == b64(&successor)), "{out:?}");
}

#[test]
fn a_commit_that_adds_another_identitys_leaf_to_the_personal_group_is_not_merged() {
    let resolver = StaticResolver::default();
    let ctx = Context::new(today(), &resolver);
    let (bob, phone) = device("bob", "bob-phone");
    let (_, laptop) = device("bob", "bob-laptop");
    let (_, tablet) = device("bob", "bob-tablet");
    let (_, alice) = device("alice", "alice-phone");
    let (mut pg, w, conversation) = personal(&phone, 1, None, &[&laptop], &ctx);
    let mut lg = laptop.join(&w).unwrap();
    let held = b64(&pg);
    let epoch = lg.epoch();

    let kp = authenticate_key_package(&alice.key_package().unwrap(), phone.provider(), &ctx).unwrap().0;
    let (commit, _, _) = pg.add_members(phone.provider(), &phone.signer(), &[kp]).unwrap();
    let h = Held { previous: None, personal: Some(&held), kept: None };
    let out = process_in_epoch(&laptop, Some((&mut lg, &conversation, "personal")), "handshake", &bytes(&commit), None, h, &ctx, &bob).unwrap();
    assert!(dropped_with(&out, "personal-foreign-leaf"), "{out:?}");
    assert_eq!(lg.epoch(), epoch, "the commit is not merged");
    pg.clear_pending_commit(phone.provider().storage()).unwrap();

    // a commit that adds one of Bob's own devices is merged
    let kp = authenticate_key_package(&tablet.key_package().unwrap(), phone.provider(), &ctx).unwrap().0;
    let (commit, _, _) = pg.add_members(phone.provider(), &phone.signer(), &[kp]).unwrap();
    let out = process_in_epoch(&laptop, Some((&mut lg, &conversation, "personal")), "handshake", &bytes(&commit), None, h, &ctx, &bob).unwrap();
    assert!(matches!(&out, Outcome::Epoch { added, .. } if added.len() == 1), "{out:?}");
}

#[test]
fn an_object_in_a_personal_group_from_another_identitys_leaf_is_dropped() {
    let resolver = StaticResolver::default();
    let ctx = Context::new(today(), &resolver);
    let (alice_id, alice) = device("alice", "alice-phone");
    let (bob, phone) = device("bob", "bob-phone");
    // a group of kind personal that holds a leaf of Alice's, as a device that joined it before the rule holds it
    let (mut ag, w, conversation) = personal(&alice, 1, None, &[&phone], &ctx);
    let mut pg = phone.join(&w).unwrap();
    let send = |g: &mut MlsGroup, o: &Value| bytes(&g.create_message(alice.provider(), &alice.signer(), &serde_json::to_vec(o).unwrap()).unwrap());

    // an archive key, which travels only in a personal group
    let key = json!({"object": "archive-key", "akid": ulid(7), "key": dsip_core::b64::encode(&[7u8; 32]), "created_at": today()});
    let out = process(&phone, Some((&mut pg, &conversation, "personal")), "application", &send(&mut ag, &key), &ctx, &bob).unwrap();
    assert!(dropped_with(&out, "personal-foreign-sender"), "{out:?}");
    // content, and an object the device does not know
    let text = json!({"object": "content", "id": ulid(8), "conversation": conversation, "sender": alice_id, "sent_at": today(),
                      "kind": "text", "purpose": "message", "content_type": "text/plain", "text": "hello"});
    let out = process(&phone, Some((&mut pg, &conversation, "personal")), "application", &send(&mut ag, &text), &ctx, &bob).unwrap();
    assert!(dropped_with(&out, "personal-foreign-sender"), "{out:?}");
    let unknown = json!({"object": "something-new", "id": ulid(9)});
    let out = process(&phone, Some((&mut pg, &conversation, "personal")), "application", &send(&mut ag, &unknown), &ctx, &bob).unwrap();
    assert!(dropped_with(&out, "personal-foreign-sender"), "{out:?}");

    // the same key from the identity's own device is taken
    let key = json!({"object": "archive-key", "akid": ulid(10), "key": dsip_core::b64::encode(&[7u8; 32]), "created_at": today()});
    let m = bytes(&pg.create_message(phone.provider(), &phone.signer(), &serde_json::to_vec(&key).unwrap()).unwrap());
    let out = process(&alice, Some((&mut ag, &conversation, "personal")), "application", &m, &ctx, &bob).unwrap();
    assert!(matches!(&out, Outcome::Object { sender, .. } if *sender == bob), "{out:?}");
}
