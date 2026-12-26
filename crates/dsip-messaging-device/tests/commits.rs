//! Commits both messaging clients make, on real MLS: an Add with its welcome and grants, a whole identity's leaves
//! removed, a device's leaves found by credential, a move of the hub, `CommitRetry`'s decisions read as types, and
//! what a lapsed member's leaf still counts for: an Add of its device, and the roster recorded for successors.
//!
//! Spec: M§6.5 (spec-gap 58), M§7.2, M§7.3 (spec-gap 126), M§7.4 (spec-gap 60), M§7.5 (spec-gap 139), M§14.2.

use openmls::prelude::*;
use serde_json::json;

use dsip_core::delegation::delegation_payload;
use dsip_core::did::StaticResolver;
use dsip_core::envelope::{sign, Context};
use dsip_core::keys::KeyPair;
use dsip_messaging_device::commits::{self, Answer, Change, Synced};
use dsip_messaging_device::Retry;
use dsip_mls::{authenticate_key_package, Device};

/// The time these tests start at, one for all of them: MLS judges a KeyPackage's lifetime, which ends with the delegation in
/// it (M§6.7), by the system's clock.
fn today() -> i64 {
    static AT: std::sync::LazyLock<i64> = std::sync::LazyLock::new(|| {
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() as i64
    });
    *AT
}

fn device(identity: &str, dev: &str) -> (String, String, Device) {
    device_for(identity, dev, 7)
}

/// A device whose delegation lapses `days` from `today()`.
fn device_for(identity: &str, dev: &str, days: i64) -> (String, String, Device) {
    let (i, d) = (KeyPair::from_fixture_name(identity), KeyPair::from_fixture_name(dev));
    let p = delegation_payload(&i.did(), &d.did(), today() - 3600, today() + days * 86400, &["dsip.signaling", "dsip.messaging"], Some(&d.mls_public()));
    let e = sign(&p, &i, &i.kid());
    let did = d.did();
    (i.did(), did, Device::new(d, format!("{}.{}.{}", e.protected, e.payload, e.signature)))
}

#[test]
fn built_merged_and_found() {
    let resolver = StaticResolver::default();
    let ctx = Context::new(today(), &resolver);
    let (alice, _, alice_dev) = device("alice", "alice-phone");
    let (bob, bob_phone_did, bob_phone) = device("bob", "bob-phone");
    let (_, bob_laptop_did, bob_laptop) = device("bob", "bob-laptop");
    let conv = json!({"conversation": "01K742SG00XZRF7H1Z8WN9CGAD", "kind": "group",
                      "hub": {"did": "did:web:mbx.example", "uri": "wss://mbx.example/dsip"}, "successor_of": null});
    let mut g = alice_dev.create_group(b"group-1", &serde_json::to_vec(&conv).unwrap()).unwrap();
    let kps: Vec<KeyPackage> = [&bob_phone, &bob_laptop]
        .iter()
        .map(|d| authenticate_key_package(&d.key_package().unwrap(), alice_dev.provider(), &ctx).unwrap().0)
        .collect();

    // an Add: both of Bob's devices in one commit, with a welcome and the grant that admitted them (M§7.2, M§14.2)
    let built = commits::build(&alice_dev, &mut g, Change::Add(&kps)).unwrap();
    assert!(built.welcome.is_some());
    let fields = built.fields(&["grant-1".to_string()]);
    assert!(fields["mls"].is_string() && fields["welcome"].is_string());
    assert_eq!(fields["grants"], json!(["grant-1"]));
    // staged, not applied, until the hub accepts it (M§6.5)
    assert!(!commits::has_member(&g, &ctx, &bob, None));
    g.merge_pending_commit(alice_dev.provider()).unwrap();
    assert!(commits::has_member(&g, &ctx, &bob, None));
    assert!(commits::has_member(&g, &ctx, &bob, Some(&bob_laptop_did)));
    assert!(!commits::has_member(&g, &ctx, &bob, Some("did:key:z6MkNotBobsDevice")));
    assert!(commits::has_member(&g, &ctx, &alice, None));

    // Bob's leaves: every device of him by identity, one by credential
    assert_eq!(commits::identity_leaves(&g, &ctx, &bob).len(), 2);
    assert_eq!(commits::device_leaves(&g, &bob_phone_did).len(), 1);
    assert!(commits::identity_leaves(&g, &ctx, "did:web:carol.example").is_empty());

    // a Remove of the whole identity: no welcome, no grants field (M§7.3, spec-gap 126)
    let leaves = commits::identity_leaves(&g, &ctx, &bob);
    let built = commits::build(&alice_dev, &mut g, Change::Remove(&leaves)).unwrap();
    assert_eq!(built.fields(&[]).as_object().unwrap().keys().collect::<Vec<_>>(), vec!["mls"]);
    g.merge_pending_commit(alice_dev.provider()).unwrap();
    assert!(!commits::has_member(&g, &ctx, &bob, None));

    // a move of the hub, then a self-update: each a commit of its own
    let hub = json!({"did": "did:web:hub2.example", "uri": "wss://hub2.example/dsip"});
    let built = commits::build(&alice_dev, &mut g, Change::MoveHub(&hub)).unwrap();
    assert!(built.welcome.is_none() && !built.commit.is_empty());
    g.merge_pending_commit(alice_dev.provider()).unwrap();
    let epoch = g.epoch().as_u64();
    commits::build(&alice_dev, &mut g, Change::Update).unwrap();
    g.merge_pending_commit(alice_dev.provider()).unwrap();
    assert_eq!(g.epoch().as_u64(), epoch + 1);
}

#[test]
fn retry_decisions_as_types() {
    // accepted: merged
    assert_eq!(Retry::default().answer(None), Answer::Merge);

    // a conflict: discarded, synced, proposed again while needed, at most three proposals in all (spec-gap 58)
    let mut r = Retry::default();
    assert_eq!(r.answer(Some("mailbox.commit-conflict")), Answer::Discard { surface: None });
    assert_eq!(r.synced(true, false), Synced::Repropose(2));
    assert_eq!(r.answer(Some("mailbox.stale-epoch")), Answer::Discard { surface: None });
    assert_eq!(r.synced(true, false), Synced::Repropose(3));
    assert_eq!(r.answer(Some("mailbox.commit-conflict")), Answer::Discard { surface: Some("mailbox.commit-conflict".into()) });

    // a winning commit made the change: done
    let mut r = Retry::default();
    r.answer(Some("mailbox.commit-conflict"));
    assert_eq!(r.synced(false, false), Synced::Done);

    // unknown-group: retried only if the sync shows the group moved (spec-gap 60)
    let mut r = Retry::default();
    assert_eq!(r.answer(Some("mailbox.unknown-group")), Answer::Discard { surface: None });
    assert_eq!(r.synced(true, false), Synced::Surface("mailbox.unknown-group".into()));
    let mut r = Retry::default();
    r.answer(Some("mailbox.unknown-group"));
    assert_eq!(r.synced(true, true), Synced::Repropose(2));

    // any other refusal: given up at once
    assert_eq!(Retry::default().answer(Some("auth.forbidden")), Answer::Discard { surface: Some("auth.forbidden".into()) });
}

#[test]
fn a_lapsed_leaf_is_still_a_member() {
    let resolver = StaticResolver::default();
    let ctx = Context::new(today(), &resolver);
    let (alice, _, alice_dev) = device("alice", "alice-phone");
    let (bob, bob_phone, bob_dev) = device_for("bob", "bob-phone", 2); // Bob's phone's delegation lapses in two days
    let conv = json!({"conversation": "01K742SG00XZRF7H1Z8WN9CGAD", "kind": "direct",
                      "hub": {"did": "did:web:mbx.example", "uri": "wss://mbx.example/dsip"}, "successor_of": null});
    let mut g = alice_dev.create_group(b"group-3", &serde_json::to_vec(&conv).unwrap()).unwrap();
    let kp = authenticate_key_package(&bob_dev.key_package().unwrap(), alice_dev.provider(), &ctx).unwrap().0;
    commits::build(&alice_dev, &mut g, Change::Add(&[kp])).unwrap();
    g.merge_pending_commit(alice_dev.provider()).unwrap();
    let mut both = vec![alice.clone(), bob.clone()];
    both.sort();

    // today: Bob and his phone are there, and both identities are the roster
    assert!(!commits::add_needed(&g, &ctx, &bob, Some(&bob_phone)));
    assert!(!commits::add_needed(&g, &ctx, &bob, None));
    assert_eq!(commits::roster(&g), Some(both.clone()));

    // a week on, Bob's phone no longer authenticates, but its leaf is there until a commit removes it
    let later = Context::new(today() + 7 * 86400, &resolver);
    assert!(!commits::has_member(&g, &later, &bob, None));
    // M§6.5: an Add of the phone is not needed; one beside its lapsed leaf would repeat its signature key, refused
    assert!(!commits::add_needed(&g, &later, &bob, Some(&bob_phone)));
    let (_, _, renewed) = device_for("bob", "bob-phone", 29);
    let kp = authenticate_key_package(&renewed.key_package().unwrap(), alice_dev.provider(), &later).unwrap().0;
    assert!(commits::build(&alice_dev, &mut g, Change::Add(&[kp])).is_err(), "MLS refuses a second leaf with one signature key");
    // M§7.5 (spec-gap 139): Bob stays in the roster recorded for successor checks
    assert_eq!(commits::roster(&g), Some(both));
}

/// A group grown past the size at which a Welcome carries its ratchet tree: the commit that adds the ninth leaf is
/// made with a Welcome that leaves the tree out, and the tree is the blob a joiner, a hub and an external joiner take
/// beside the Welcome or the GroupInfo.
///
/// Spec: M§6.4 (2.0, spec-gap 209), M§6.5 rule 6, M§6.8.
#[test]
fn a_welcome_past_the_limit_leaves_its_ratchet_tree_to_a_blob() {
    use dsip_messaging::checks::MAX_MLS_BYTES;
    use openmls::prelude::tls_codec::Serialize as _;
    let resolver = StaticResolver::default();
    let ctx = Context::new(today(), &resolver);
    let (_, _, alice_dev) = device("alice", "alice-phone");
    let conv = json!({"conversation": "01K742SG00XZRF7H1Z8WN9CGAD", "kind": "group",
                      "hub": {"did": "did:web:mbx.example", "uri": "wss://mbx.example/dsip"}, "successor_of": null});
    let mut g = alice_dev.create_group(b"group-big", &serde_json::to_vec(&conv).unwrap()).unwrap();
    let kp = |d: &Device| authenticate_key_package(&d.key_package().unwrap(), alice_dev.provider(), &ctx).unwrap().0;

    // a small group: one build, the tree inline, as before
    let (_, _, bob) = device("bob", "bob-phone");
    let built = commits::build(&alice_dev, &mut g, Change::Add(&[kp(&bob)])).unwrap();
    assert!(built.tree.is_none(), "two leaves fit");
    assert!(built.fields(&[]).get("ratchet_tree_blob").is_none());
    let small = bob.join_from(built.welcome.as_ref().unwrap()).unwrap().0;
    assert_eq!(small.members().count(), 2);
    g.merge_pending_commit(alice_dev.provider()).unwrap();

    // six more: eight leaves
    let others: Vec<Device> = (0..6).map(|i| device(&format!("member-{i}"), &format!("member-{i}-phone")).2).collect();
    let kps: Vec<KeyPackage> = others.iter().map(kp).collect();
    let _ = commits::build(&alice_dev, &mut g, Change::Add(&kps)).unwrap();
    g.merge_pending_commit(alice_dev.provider()).unwrap();
    assert_eq!(g.members().count(), 8);

    // the ninth: with its tree inline the Welcome passes MAX_MLS_BYTES, so it is made without, and the tree is apart
    let (_, _, ninth) = device("ninth", "ninth-phone");
    let package = ninth.key_package().unwrap();
    let built = commits::build(&alice_dev, &mut g, Change::Add(&[authenticate_key_package(&package, alice_dev.provider(), &ctx).unwrap().0])).unwrap();
    let (welcome, tree) = (built.welcome.clone().unwrap(), built.tree.clone().expect("the tree goes as a blob"));
    assert!(welcome.len() <= MAX_MLS_BYTES, "the Welcome fits now: {} bytes", welcome.len());
    assert!(welcome.len() + tree.len() > MAX_MLS_BYTES, "and would not with its tree: {} + {}", welcome.len(), tree.len());
    assert_eq!(Some(tree.clone()), dsip_mls::pending_ratchet_tree(&g, alice_dev.provider()).unwrap());
    g.merge_pending_commit(alice_dev.provider()).unwrap();
    assert_eq!(tree, dsip_mls::ratchet_tree(&g).unwrap(), "the blob is the tree the group has once the commit is merged");

    // the Welcome alone cannot be joined; with other bytes for a tree MLS refuses it (the GroupInfo signs the tree hash)
    assert!(ninth.welcome_is_for_device(&welcome).unwrap() && !bob.welcome_is_for_device(&welcome).unwrap());
    let mut other = tree.clone();
    let at = other.len() / 2;
    other[at] ^= 1;
    assert!(ninth.join_from_with_tree(&welcome, Some(&other)).is_err(), "a tree that is not the group's");
    // (a KeyPackage is consumed by the attempt: the join that follows is another device's, added the same way)
    let (_, _, tenth) = device("tenth", "tenth-phone");
    let built = commits::build(&alice_dev, &mut g, Change::Add(&[kp(&tenth)])).unwrap();
    let (welcome, tree) = (built.welcome.clone().unwrap(), built.tree.clone().expect("by blob again"));
    g.merge_pending_commit(alice_dev.provider()).unwrap();
    assert!(tenth.join_from(&welcome).is_err(), "no tree, no join");
    assert_eq!(tree.len(), dsip_mls::ratchet_tree(&g).unwrap().len());
    let (_, _, eleventh) = device("eleventh", "eleventh-phone");
    let built = commits::build(&alice_dev, &mut g, Change::Add(&[kp(&eleventh)])).unwrap();
    let (welcome, tree2) = (built.welcome.clone().unwrap(), built.tree.clone().unwrap());
    g.merge_pending_commit(alice_dev.provider()).unwrap();
    assert_ne!(tree, tree2);
    let (joined, _) = eleventh.join_from_with_tree(&welcome, Some(&tree2)).unwrap();
    assert_eq!(joined.members().count(), g.members().count());
    assert_eq!(joined.epoch(), g.epoch());

    // the GroupInfo: over the limit with its tree, so exported without; the hub and an external joiner take the blob
    let export = |with: bool| g.export_group_info(alice_dev.provider().crypto(), &alice_dev.signer(), with).unwrap().tls_serialize_detached().unwrap();
    let (inline, bare) = (export(true), export(false));
    assert!(inline.len() > MAX_MLS_BYTES && bare.len() <= MAX_MLS_BYTES, "{} / {}", inline.len(), bare.len());
    assert_eq!((dsip_mls::group_info_has_tree(&inline), dsip_mls::group_info_has_tree(&bare)), (Some(true), Some(false)));
    assert_eq!(dsip_mls::group_info_conversation(&bare).unwrap()["kind"], "group", "the conversation is read without the tree");
    assert!(dsip_mls::HubView::from_group_info(&bare).is_err());
    assert!(dsip_mls::HubView::from_group_info_with_tree(&bare, Some(&other)).is_err(), "not this group's tree");
    let view = dsip_mls::HubView::from_group_info_with_tree(&bare, Some(&tree2)).unwrap();
    assert_eq!(view.epoch(), g.epoch().as_u64());
    assert_eq!(view.ratchet_tree().unwrap(), tree2, "a hub that follows the group holds the same bytes");
    assert_eq!(dsip_mls::HubView::from_group_info(&inline).unwrap().ratchet_tree().unwrap(), tree2);

    // an external join (M§6.8) from the bare GroupInfo and the blob; the hub's view takes the commit
    let (_, _, bob_laptop) = device("bob", "bob-laptop");
    assert!(bob_laptop.external_join(&bare).is_err());
    let (joined, commit) = bob_laptop.external_join_with_tree(&bare, Some(&tree2)).unwrap();
    let mut view = view;
    let seen = view.observe_commit(&commit.tls_serialize_detached().unwrap(), &ctx).unwrap();
    assert_eq!((seen["valid"].as_bool(), seen["external"].as_bool()), (Some(true), Some(true)), "{seen}");
    assert_eq!(joined.members().count(), g.members().count() + 1);
}
