//! An item is held to its class, and an application message of the epoch before is its sender's in that epoch's tree,
//! on real MLS: a handshake item that is not a PublicMessage holding a proposal or a commit, and an application item
//! that is not a PrivateMessage holding application content, is dropped before anything of it is processed; a message
//! of the epoch before is read against the leaves kept of that epoch, dropped when they are not held, and dropped when
//! its sender's device has no leaf now.
//!
//! Spec: M§6.4, M§6.5 rule 3 (2.0, spec-gap 223).

use openmls::prelude::tls_codec::{Deserialize as _, Serialize as _};
use openmls::prelude::*;
use serde_json::{json, Value};

use dsip_core::delegation::delegation_payload;
use dsip_core::did::StaticResolver;
use dsip_core::envelope::{sign, Context};
use dsip_core::keys::KeyPair;
use dsip_core::ulid::Ulid;
use dsip_messaging_device::{epoch_leaves, process, process_in_epoch, Held, Outcome};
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

fn text(n: u8, conversation: &str, sender: &str) -> Vec<u8> {
    serde_json::to_vec(&json!({"object": "content", "id": ulid(n), "conversation": conversation, "sender": sender, "sent_at": today(),
        "kind": "text", "purpose": "message", "content_type": "text/plain", "text": format!("message {n}")}))
    .unwrap()
}

fn dropped_with(out: &Outcome, code: &str) -> bool {
    matches!(out, Outcome::Dropped(why) if why.contains(code))
}

struct World {
    conversation: String,
    alice: (String, Device),
    phone: (String, Device),
    laptop: Device,
    ag: MlsGroup,
    pg: MlsGroup,
    lg: MlsGroup,
}

/// Alice, Bob's phone and Bob's laptop in a group, at leaves 0, 1 and 2.
fn world(ctx: &Context) -> World {
    let alice = device("alice", "alice-phone");
    let phone = device("bob", "bob-phone");
    let (_, laptop) = device("bob", "bob-laptop");
    let conversation = ulid(1);
    let conv = json!({"conversation": conversation, "kind": "group", "hub": {"did": "did:web:mbx.example", "uri": "wss://mbx.example/dsip"},
                      "successor_of": null});
    let mut ag = alice.1.create_group(ulid(2).as_bytes(), &serde_json::to_vec(&conv).unwrap()).unwrap();
    let kps: Vec<KeyPackage> =
        [&phone.1, &laptop].iter().map(|d| authenticate_key_package(&d.key_package().unwrap(), alice.1.provider(), ctx).unwrap().0).collect();
    let (_, welcome, _) = ag.add_members(alice.1.provider(), &alice.1.signer(), &kps).unwrap();
    ag.merge_pending_commit(alice.1.provider()).unwrap();
    let pg = phone.1.join(&bytes(&welcome)).unwrap();
    let lg = laptop.join(&bytes(&welcome)).unwrap();
    World { conversation, alice, phone, laptop, ag, pg, lg }
}

/// The group sends its handshake messages as PrivateMessage from now on.
fn send_handshake_privately(d: &Device, g: &mut MlsGroup) {
    let cfg = MlsGroupJoinConfig::builder().wire_format_policy(PURE_CIPHERTEXT_WIRE_FORMAT_POLICY).use_ratchet_tree_extension(true).build();
    g.set_configuration(d.provider().storage(), &cfg).unwrap();
}

#[test]
fn an_item_that_is_not_of_the_form_of_its_class_is_dropped_unprocessed() {
    let resolver = StaticResolver::default();
    let ctx = Context::new(today(), &resolver);
    let mut w = world(&ctx);
    let (alice, bob) = (w.alice.0.clone(), w.phone.0.clone());
    let conv = w.conversation.clone();
    let epoch = w.ag.epoch();

    // an application message handed over as a handshake item
    let m = bytes(&w.pg.create_message(w.phone.1.provider(), &w.phone.1.signer(), &text(3, &conv, &bob)).unwrap());
    let out = process(&w.alice.1, Some((&mut w.ag, &conv, "group")), "handshake", &m, &ctx, &alice).unwrap();
    assert!(dropped_with(&out, "item-wire-form"), "{out:?}");
    // it was not processed: as the application item it is, it still opens
    let out = process(&w.alice.1, Some((&mut w.ag, &conv, "group")), "application", &m, &ctx, &alice).unwrap();
    assert!(matches!(&out, Outcome::Object { sender, .. } if *sender == bob), "{out:?}");

    // a proposal handed over as an application item: a PublicMessage
    let leave = bytes(&w.lg.leave_group(w.laptop.provider(), &w.laptop.signer()).unwrap());
    let out = process(&w.alice.1, Some((&mut w.ag, &conv, "group")), "application", &leave, &ctx, &alice).unwrap();
    assert!(dropped_with(&out, "item-wire-form"), "{out:?}");
    assert_eq!(w.ag.pending_proposals().count(), 0, "nothing of it is kept");

    // a proposal and a commit inside a PrivateMessage, as an application item and as a handshake item
    send_handshake_privately(&w.phone.1, &mut w.pg);
    let (private, _) = w.pg.propose_remove_member(w.phone.1.provider(), &w.phone.1.signer(), LeafNodeIndex::new(2)).unwrap();
    let private = bytes(&private);
    assert_eq!(dsip_mls::item_form(&private), Some(("private", "proposal")));
    let out = process(&w.alice.1, Some((&mut w.ag, &conv, "group")), "application", &private, &ctx, &alice).unwrap();
    assert!(dropped_with(&out, "item-content"), "{out:?}");
    let out = process(&w.alice.1, Some((&mut w.ag, &conv, "group")), "handshake", &private, &ctx, &alice).unwrap();
    assert!(dropped_with(&out, "item-wire-form"), "{out:?}");
    assert_eq!(w.ag.pending_proposals().count(), 0, "nothing of it is kept");
    let (commit, _, _) = w.pg.self_update(w.phone.1.provider(), &w.phone.1.signer(), LeafNodeParameters::default()).unwrap().into_messages();
    let commit = bytes(&commit);
    assert_eq!(dsip_mls::item_form(&commit), Some(("private", "commit")));
    let out = process(&w.alice.1, Some((&mut w.ag, &conv, "group")), "application", &commit, &ctx, &alice).unwrap();
    assert!(dropped_with(&out, "item-content"), "{out:?}");
    assert_eq!(w.ag.epoch(), epoch, "the epoch did not move");

    // bytes that are no MLS message of either form
    let out = process(&w.alice.1, Some((&mut w.ag, &conv, "group")), "handshake", b"not mls", &ctx, &alice).unwrap();
    assert!(dropped_with(&out, "item-wire-form"), "{out:?}");

    // the forms the classes have: a public proposal as a handshake item is stored
    let out = process(&w.alice.1, Some((&mut w.ag, &conv, "group")), "handshake", &leave, &ctx, &alice).unwrap();
    assert!(matches!(out, Outcome::Proposal { .. }), "{out:?}");
}

#[test]
fn a_group_refuses_a_handshake_message_sent_as_a_private_message() {
    let resolver = StaticResolver::default();
    let ctx = Context::new(today(), &resolver);
    let mut w = world(&ctx);
    assert_eq!(w.ag.configuration().wire_format_policy(), PURE_PLAINTEXT_WIRE_FORMAT_POLICY, "a created group");
    assert_eq!(w.pg.configuration().wire_format_policy(), PURE_PLAINTEXT_WIRE_FORMAT_POLICY, "a joined group");
    send_handshake_privately(&w.phone.1, &mut w.pg);
    let (commit, _, _) = w.pg.self_update(w.phone.1.provider(), &w.phone.1.signer(), LeafNodeParameters::default()).unwrap().into_messages();
    let pm = MlsMessageIn::tls_deserialize_exact(bytes(&commit)).unwrap().try_into_protocol_message().unwrap();
    assert!(w.ag.process_message(w.alice.1.provider(), pm).is_err(), "MLS itself does not process it");
}

#[test]
fn a_message_of_the_epoch_before_is_its_senders_in_that_epochs_tree() {
    let resolver = StaticResolver::default();
    let ctx = Context::new(today(), &resolver);
    let mut w = world(&ctx);
    let (alice, bob) = (w.alice.0.clone(), w.phone.0.clone());
    let conv = w.conversation.clone();
    let (carol, carol_dev) = device("carol", "carol-phone");

    // in epoch e: two messages from the laptop (leaf 2) and two from the phone (leaf 1)
    let mut from_laptop: Vec<Vec<u8>> =
        (3..5).map(|n| bytes(&w.lg.create_message(w.laptop.provider(), &w.laptop.signer(), &text(n, &conv, &bob)).unwrap())).collect();
    let mut from_phone: Vec<Vec<u8>> =
        (5..7).map(|n| bytes(&w.pg.create_message(w.phone.1.provider(), &w.phone.1.signer(), &text(n, &conv, &bob)).unwrap())).collect();

    // the phone's commit removes the laptop and adds Carol's device, which takes leaf 2
    let kp = authenticate_key_package(&carol_dev.key_package().unwrap(), w.phone.1.provider(), &ctx).unwrap().0;
    let commit = w.pg.commit_builder().propose_removals([LeafNodeIndex::new(2)]).propose_adds([kp])
        .load_psks(w.phone.1.provider().storage()).unwrap()
        .build(w.phone.1.provider().rand(), w.phone.1.provider().crypto(), &w.phone.1.signer(), |_| true).unwrap()
        .stage_commit(w.phone.1.provider()).unwrap();
    let commit = bytes(&commit.into_commit());

    // Alice keeps the leaves of epoch e as she merges the commit
    let previous = epoch_leaves(&w.ag);
    assert_eq!(previous["leaves"][2]["device"], w.laptop.did().as_str());
    let out = process_in_epoch(&w.alice.1, Some((&mut w.ag, &conv, "group")), "handshake", &commit, None, Held::default(), &ctx, &alice).unwrap();
    assert!(matches!(out, Outcome::Epoch { .. }), "{out:?}");
    let now = epoch_leaves(&w.ag);
    assert_eq!(now["leaves"][2], json!({"identity": carol, "device": carol_dev.did()}), "leaf 2 names another device now");

    // a message of epoch e from the phone, which has a leaf in both epochs: the phone's
    let m = from_phone.remove(0);
    let out = process_in_epoch(&w.alice.1, Some((&mut w.ag, &conv, "group")), "application", &m, None, Held { previous: Some(&previous), personal: None, kept: None }, &ctx, &alice).unwrap();
    assert!(matches!(&out, Outcome::Object { sender, sender_device, .. } if *sender == bob && *sender_device == w.phone.1.did()), "{out:?}");

    // one from the laptop, whose leaf the commit removed: dropped, and never read as from the device at leaf 2 now
    let m = from_laptop.remove(0);
    let out = process_in_epoch(&w.alice.1, Some((&mut w.ag, &conv, "group")), "application", &m, None, Held { previous: Some(&previous), personal: None, kept: None }, &ctx, &alice).unwrap();
    assert!(dropped_with(&out, "epoch-sender-removed"), "{out:?}");

    // the leaves of the epoch before not held, or those of another epoch: dropped, whoever sent it
    let m = from_phone.remove(0);
    let out = process_in_epoch(&w.alice.1, Some((&mut w.ag, &conv, "group")), "application", &m, None, Held::default(), &ctx, &alice).unwrap();
    assert!(dropped_with(&out, "epoch-sender-tree-not-held"), "{out:?}");
    let m = from_laptop.remove(0);
    let stale: Value = json!({"epoch": previous["epoch"].as_u64().unwrap() - 1, "leaves": previous["leaves"]});
    let out = process_in_epoch(&w.alice.1, Some((&mut w.ag, &conv, "group")), "application", &m, None, Held { previous: Some(&stale), personal: None, kept: None }, &ctx, &alice).unwrap();
    assert!(dropped_with(&out, "epoch-sender-tree-not-held"), "{out:?}");
}
