//! The one standalone proposal is a leave, at a member's device, on real MLS: a Remove of a leaf of the proposer's own
//! identity is stored for the commit that covers it; an Update, an Add and a Remove of another identity's leaf are
//! dropped, and nothing of them is kept.
//!
//! Spec: M§6.5 rule 2, M§7.3 (2.0, spec-gap 224).

use openmls::prelude::tls_codec::Serialize as _;
use openmls::prelude::*;
use serde_json::json;

use dsip_core::delegation::delegation_payload;
use dsip_core::did::StaticResolver;
use dsip_core::envelope::{sign, Context};
use dsip_core::keys::KeyPair;
use dsip_core::ulid::Ulid;
use dsip_messaging_device::{process, Outcome};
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

#[test]
fn a_member_keeps_a_leave_and_drops_every_other_standalone_proposal() {
    let resolver = StaticResolver::default();
    let ctx = Context::new(today(), &resolver);
    let (alice, alice_dev) = device("alice", "alice-phone");
    let (bob, phone) = device("bob", "bob-phone");
    let (_, laptop) = device("bob", "bob-laptop");
    let (_, carol) = device("carol", "carol-phone");
    let conversation = ulid(1);
    let conv = json!({"conversation": conversation, "kind": "group", "hub": {"did": "did:web:mbx.example", "uri": "wss://mbx.example/dsip"},
                      "successor_of": null});
    let mut ag = alice_dev.create_group(ulid(2).as_bytes(), &serde_json::to_vec(&conv).unwrap()).unwrap();
    let kps: Vec<KeyPackage> =
        [&phone, &laptop].iter().map(|d| authenticate_key_package(&d.key_package().unwrap(), alice_dev.provider(), &ctx).unwrap().0).collect();
    let (_, welcome, _) = ag.add_members(alice_dev.provider(), &alice_dev.signer(), &kps).unwrap();
    ag.merge_pending_commit(alice_dev.provider()).unwrap();
    let mut pg = phone.join(&bytes(&welcome)).unwrap();
    let (provider, signer) = (phone.provider(), phone.signer());

    let (update, _) = pg.propose_self_update(provider, &signer, LeafNodeParameters::default()).unwrap();
    let kp = authenticate_key_package(&carol.key_package().unwrap(), provider, &ctx).unwrap().0;
    let (add, _) = pg.propose_add_member(provider, &signer, &kp).unwrap();
    let (remove, _) = pg.propose_remove_member(provider, &signer, ag.own_leaf_index()).unwrap();
    for (what, proposal) in [("update", update), ("add", add), ("remove of another identity", remove)] {
        let out = process(&alice_dev, Some((&mut ag, &conversation, "group")), "handshake", &bytes(&proposal), &ctx, &alice).unwrap();
        assert!(matches!(&out, Outcome::Dropped(why) if why.contains("proposal-not-a-leave")), "{what}: {out:?}");
        assert_eq!(ag.pending_proposals().count(), 0, "{what}: nothing of it is kept");
    }

    // a Remove of the proposer's sibling leaf, and of its own: the leave
    let laptop_idx = ag.members().find(|m| m.credential.serialized_content() == laptop.did().as_bytes()).unwrap().index;
    let (sibling, _) = pg.propose_remove_member(provider, &signer, laptop_idx).unwrap();
    let out = process(&alice_dev, Some((&mut ag, &conversation, "group")), "handshake", &bytes(&sibling), &ctx, &alice).unwrap();
    assert!(matches!(&out, Outcome::Proposal { removes, .. } if removes.len() == 1), "{out:?}");
    let own = bytes(&pg.leave_group(provider, &signer).unwrap());
    let out = process(&alice_dev, Some((&mut ag, &conversation, "group")), "handshake", &own, &ctx, &alice).unwrap();
    assert!(matches!(&out, Outcome::Proposal { proposer, removes, .. } if proposer["identity"] == bob.as_str() && removes.len() == 2), "{out:?}");
    assert_eq!(ag.pending_proposals().count(), 2);
}
