//! The leaves a member's commit brings and the leaf it comes from, at the hub, on a real mailbox and real MLS: the hub
//! orders a commit only when every leaf it installs validates, a leaf is replaced by one of the same device and
//! identity, and the committing leaf's delegation is live; a commit from a leaf whose delegation has run out is
//! ordered only when it does nothing but replace that leaf with a live one. A refused commit changes nothing.
//!
//! Spec: M§6.2 "Leaves a commit brings, and the leaf it comes from" (2.0, spec-gap 222), M§6.5 rule 2.

use std::time::Duration;

use openmls::prelude::tls_codec::{Deserialize as _, Serialize as _};
use openmls::prelude::*;
use serde_json::{json, Value};

use dsip_core::did::StaticResolver;
use dsip_core::envelope::{sign, Context, Envelope};
use dsip_core::keys::KeyPair;
use dsip_core::version::Supported;
use dsip_mailbox::service::HubFor;
use dsip_mailbox::{wire, MailboxConfig, MailboxServer};
use dsip_messaging::mls_wire::EXT_DSIP_DELEGATION;
use dsip_messaging_device::commits::{self, Change};
use dsip_mls::{authenticate_key_package, Device};
use dsip_transport::conn::{ConnectParams, Connection};
use dsip_transport::now_s;
use dsip_transport::verify::SeenIds;

const CAPS: &[&str] = &["dsip.signaling", "dsip.messaging"];

/// One device, bound to the mailbox.
struct Dev {
    key: KeyPair,
    /// The delegation its deposits carry.
    delegation: Envelope,
    mls: Device,
    conn: Connection,
}

fn b64(bytes: &[u8]) -> String {
    dsip_core::b64::encode(bytes)
}

fn compact(e: &Envelope) -> String {
    format!("{}.{}.{}", e.protected, e.payload, e.signature)
}

/// A delegation of the device `key` (and its MLS key) as `named`, by `subject`, signed by `signer`, until `expires_at`.
fn delegation(subject: &KeyPair, named: &str, key: &KeyPair, signer: &KeyPair, expires_at: i64) -> Envelope {
    let p = dsip_core::delegation::delegation_payload(&subject.did(), named, now_s() - 60, expires_at, CAPS, Some(&key.mls_public()));
    sign(&p, signer, &signer.kid())
}

/// The leaf extensions carrying `delegation`.
fn carrying(delegation: &Envelope) -> Extensions<LeafNode> {
    Extensions::single(Extension::Unknown(EXT_DSIP_DELEGATION, UnknownExtension(compact(delegation).into_bytes()))).unwrap()
}

/// A device of `identity` bound to the mailbox; the delegation its MLS leaves carry runs out at `leaf_expires_at`.
async fn dev(server: &MailboxServer, identity: &KeyPair, leaf_expires_at: i64) -> Dev {
    let key = KeyPair::generate();
    let bound = delegation(identity, &key.did(), &key, identity, now_s() + 86_400);
    let (ours, theirs) = tokio::io::duplex(1 << 20);
    let s = server.clone();
    tokio::spawn(async move {
        let _ = s.accept(theirs).await;
    });
    let params = ConnectParams { url: "wss://mailbox.invalid/dsip".into(), tls: None, device: &key, on_behalf_of: Some(identity.did()),
        delegations: vec![bound.clone()], revocations: vec![], supported: Supported::all_known() };
    let conn = Connection::over(ours, &params, &StaticResolver::default(), &mut SeenIds::default()).await.expect("bound");
    let mls = Device::new(key.clone(), compact(&delegation(identity, &key.did(), &key, identity, leaf_expires_at)));
    Dev { key, delegation: bound, mls, conn }
}

/// Send `env` and wait for its answer.
async fn answer(d: &mut Dev, env: Envelope) -> Value {
    let id = wire::payload_of(&env).unwrap()["id"].as_str().unwrap().to_string();
    d.conn.send(&env).await.unwrap();
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            let p = wire::payload_of(&Envelope::from_frame(&d.conn.recv().await.unwrap().expect("open")).unwrap()).unwrap();
            if p["in_reply_to"] == id {
                return p;
            }
        }
    })
    .await
    .expect("answered")
}

/// Deposit a handshake message for `group` at the hub: `accepted`, or the reason of the `error`.
async fn handshake(d: &mut Dev, hub: &str, group: &str, mls: &[u8]) -> String {
    let env = wire::deposit_delegated(&d.key, vec![d.delegation.clone()], hub, now_s(), group, "handshake", json!({"mls": b64(mls)}));
    let a = answer(d, env).await;
    if a["type"] == "error" { a["reason"].as_str().unwrap_or("").to_string() } else { a["type"].as_str().unwrap_or("").to_string() }
}

fn bytes(m: &MlsMessageOut) -> Vec<u8> {
    m.tls_serialize_detached().unwrap()
}

/// `d` applies a handshake message another member made: a commit is merged, a proposal stored.
fn follow(d: &Dev, group: &mut MlsGroup, message: &[u8]) {
    let msg = MlsMessageIn::tls_deserialize_exact(message).unwrap().try_into_protocol_message().unwrap();
    match group.process_message(d.mls.provider(), msg).unwrap().into_content() {
        ProcessedMessageContent::StagedCommitMessage(staged) => group.merge_staged_commit(d.mls.provider(), *staged).unwrap(),
        ProcessedMessageContent::ProposalMessage(qp) => group.store_pending_proposal(d.mls.provider().storage(), *qp).unwrap(),
        _ => panic!("a handshake message"),
    }
}

/// A commit `d` staged is dropped again.
fn discard(d: &Dev, group: &mut MlsGroup) {
    group.clear_pending_commit(d.mls.provider().storage()).unwrap();
}

struct World {
    server: MailboxServer,
    hub: String,
    gid: String,
    alice: Dev,
    phone: Dev,
    bob: KeyPair,
    a: MlsGroup,
    p: MlsGroup,
    dir: std::path::PathBuf,
}

/// Alice's device and Bob's phone at one mailbox, in a group it hubs: created by Alice, the phone added by a commit
/// the hub ordered. The delegation in the phone's leaf runs out `phone_lives` seconds from now.
async fn world(name: &str, phone_lives: i64) -> World {
    let dir = std::env::temp_dir().join(format!("dsip-commit-leaves-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let mut cfg = MailboxConfig::new(dir.clone(), "https://mailbox.invalid/blobs".into());
    cfg.serve_any = Some(8);
    cfg.hub_for = HubFor::Any; // the devices deposit before any owner operation enrols them (M§4.1)
    let server = MailboxServer::open(cfg).unwrap();
    let hub = server.did().to_string();
    let (alice_id, bob) = (KeyPair::generate(), KeyPair::generate());
    let mut alice = dev(&server, &alice_id, now_s() + 86_400).await;
    let phone = dev(&server, &bob, now_s() + phone_lives).await;

    let id = format!("group-{name}");
    let gid = b64(id.as_bytes());
    let conv = json!({"conversation": dsip_core::ulid::Ulid::generate_at(now_s() as u64 * 1000).as_str(), "kind": "group",
                      "hub": {"did": hub, "uri": "wss://mailbox.invalid/dsip"}, "successor_of": null});
    let mut a = alice.mls.create_group(id.as_bytes(), &serde_json::to_vec(&conv).unwrap()).unwrap();
    let first = b64(&bytes(&a.export_group_info(alice.mls.provider().crypto(), &alice.mls.signer(), true).unwrap()));
    let env = wire::deposit_delegated(&alice.key, vec![alice.delegation.clone()], &hub, now_s(), &gid, "group-info", json!({"mls": first}));
    assert_eq!(answer(&mut alice, env).await["type"], "accepted", "the first GroupInfo");

    let resolver = StaticResolver::default();
    let ctx = Context::new(now_s(), &resolver);
    let kp = authenticate_key_package(&phone.mls.key_package().unwrap(), alice.mls.provider(), &ctx).unwrap().0;
    let built = commits::build(&alice.mls, &mut a, Change::Add(&[kp])).unwrap();
    assert_eq!(handshake(&mut alice, &hub, &gid, &built.commit).await, "accepted");
    a.merge_pending_commit(alice.mls.provider()).unwrap();
    let p = phone.mls.join(&built.welcome.clone().unwrap()).unwrap();
    World { server, hub, gid, alice, phone, bob, a, p, dir }
}

impl World {
    /// The hub is where it was: a commit of Alice's for the epoch both members hold is ordered.
    async fn still_orders(&mut self) {
        let built = commits::build(&self.alice.mls, &mut self.a, Change::Update).unwrap();
        assert_eq!(handshake(&mut self.alice, &self.hub, &self.gid, &built.commit).await, "accepted", "the hub's view is unchanged");
        self.a.merge_pending_commit(self.alice.mls.provider()).unwrap();
        follow(&self.phone, &mut self.p, &built.commit);
    }

    fn end(self) {
        drop(self.server);
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

#[tokio::test]
async fn a_commit_whose_own_new_leaf_carries_a_delegation_its_subject_did_not_sign_is_not_ordered() {
    let mut w = world("path", 86_400).await;
    // the phone's commit replaces its leaf with one whose delegation the device signed for itself
    let own = delegation(&w.bob, &w.phone.key.did(), &w.phone.key, &w.phone.key, now_s() + 86_400);
    let params = LeafNodeParameters::builder().with_extensions(carrying(&own)).build();
    let commit = bytes(w.p.self_update(w.phone.mls.provider(), &w.phone.mls.signer(), params).unwrap().commit());
    assert_eq!(handshake(&mut w.phone, &w.hub, &w.gid, &commit).await, "policy.blocked");
    discard(&w.phone, &mut w.p);

    // with the delegation Bob signed, the same kind of commit is ordered
    let built = commits::build(&w.phone.mls, &mut w.p, Change::Update).unwrap();
    assert_eq!(handshake(&mut w.phone, &w.hub, &w.gid, &built.commit).await, "accepted");
    w.p.merge_pending_commit(w.phone.mls.provider()).unwrap();
    follow(&w.alice, &mut w.a, &built.commit);
    w.still_orders().await;
    w.end();
}

#[tokio::test]
async fn an_update_that_names_another_device_is_not_sequenced_as_a_proposal() {
    let mut w = world("update", 86_400).await;
    // the phone proposes a new leaf for itself that names another device: Bob delegated that name to the phone's key,
    // so the leaf authenticates, as another device than the one it replaces
    let other = KeyPair::generate().did();
    let named = delegation(&w.bob, &other, &w.phone.key, &w.bob, now_s() + 86_400);
    let credential = CredentialWithKey { credential: BasicCredential::new(other.into_bytes()).into(), signature_key: w.phone.key.mls_public().into() };
    let params = LeafNodeParameters::builder().with_credential_with_key(credential).with_extensions(carrying(&named)).build();
    let (proposal, _) = w.p.propose_self_update(w.phone.mls.provider(), &w.phone.mls.signer(), params).unwrap();
    let proposal = bytes(&proposal);
    // M§6.5 rule 2 (2.0, spec-gap 224): the one standalone proposal is a leave, so the hub sequences no Update, and no
    // commit can cover one by reference (the rule for an Update's leaf is held by the `commit-leaves` vectors and by
    // dsip-mls's own tests)
    assert_eq!(handshake(&mut w.phone, &w.hub, &w.gid, &proposal).await, "policy.blocked", "a standalone Update is not sequenced");
    w.p.clear_pending_proposals(w.phone.mls.provider().storage()).unwrap();

    // a member that took the proposal all the same cannot have it committed: the hub does not hold it
    follow(&w.alice, &mut w.a, &proposal);
    let built = commits::build(&w.alice.mls, &mut w.a, Change::Proposals).unwrap();
    assert_eq!(handshake(&mut w.alice, &w.hub, &w.gid, &built.commit).await, "policy.blocked");
    discard(&w.alice, &mut w.a);
    w.a.clear_pending_proposals(w.alice.mls.provider().storage()).unwrap();

    // the hub is where it was
    w.still_orders().await;
    w.end();
}

#[tokio::test]
async fn a_commit_that_adds_a_leaf_that_does_not_authenticate_is_not_ordered() {
    let mut w = world("add", 86_400).await;
    // Carol's device presents a delegation it signed itself
    let (carol, device) = (KeyPair::generate(), KeyPair::generate());
    let unsigned = Device::new(device.clone(), compact(&delegation(&carol, &device.did(), &device, &device, now_s() + 86_400)));
    let kp = KeyPackageIn::tls_deserialize(&mut &unsigned.key_package().unwrap()[..]).unwrap()
        .validate(w.alice.mls.provider().crypto(), ProtocolVersion::Mls10).unwrap();
    let built = commits::build(&w.alice.mls, &mut w.a, Change::Add(&[kp])).unwrap();
    assert_eq!(handshake(&mut w.alice, &w.hub, &w.gid, &built.commit).await, "policy.blocked");
    discard(&w.alice, &mut w.a);

    // and one whose delegation has run out, though Carol signed it, in a KeyPackage that says it lasts longer (M§6.7 has a
    // device make none)
    let lapsed = compact(&delegation(&carol, &device.did(), &device, &carol, now_s() - 10));
    let extension = Extension::Unknown(dsip_messaging::mls_wire::EXT_DSIP_DELEGATION, UnknownExtension(lapsed.into_bytes()));
    let credential = CredentialWithKey { credential: BasicCredential::new(device.did().into_bytes()).into(), signature_key: device.mls_public().into() };
    let kp = KeyPackage::builder()
        .leaf_node_capabilities(dsip_mls::capabilities())
        .leaf_node_extensions(Extensions::single(extension).unwrap())
        .build(dsip_mls::CIPHERSUITE, w.alice.mls.provider(), &dsip_mls::DeviceSigner(&device), credential).unwrap()
        .key_package().clone();
    let built = commits::build(&w.alice.mls, &mut w.a, Change::Add(&[kp])).unwrap();
    assert_eq!(handshake(&mut w.alice, &w.hub, &w.gid, &built.commit).await, "policy.blocked");
    discard(&w.alice, &mut w.a);
    w.still_orders().await;
    w.end();
}

#[tokio::test]
async fn a_commit_from_a_leaf_whose_delegation_ran_out_is_ordered_only_when_it_renews_that_leaf() {
    const LIVES: i64 = 8;
    let started = now_s();
    let mut w = world("lapsed", LIVES).await;
    assert!(now_s() < started + LIVES, "the group was set up while the phone's delegation was live");
    while now_s() <= started + LIVES {
        tokio::time::sleep(Duration::from_millis(250)).await;
    }

    // from the leaf whose delegation has run out: a commit that adds someone is not ordered
    let carol = KeyPair::generate();
    let carols = dev(&w.server, &carol, now_s() + 86_400).await;
    let resolver = StaticResolver::default();
    let ctx = Context::new(now_s(), &resolver);
    let kp = authenticate_key_package(&carols.mls.key_package().unwrap(), w.phone.mls.provider(), &ctx).unwrap().0;
    let built = commits::build(&w.phone.mls, &mut w.p, Change::Add(std::slice::from_ref(&kp))).unwrap();
    assert_eq!(handshake(&mut w.phone, &w.hub, &w.gid, &built.commit).await, "policy.blocked");
    discard(&w.phone, &mut w.p);
    // nor one that replaces the leaf with one carrying the same delegation
    let built = commits::build(&w.phone.mls, &mut w.p, Change::Update).unwrap();
    assert_eq!(handshake(&mut w.phone, &w.hub, &w.gid, &built.commit).await, "policy.blocked");
    discard(&w.phone, &mut w.p);
    // nor the renewal, when it also adds someone
    let renewed = delegation(&w.bob, &w.phone.key.did(), &w.phone.key, &w.bob, now_s() + 86_400);
    let params = || LeafNodeParameters::builder().with_extensions(carrying(&renewed)).build();
    let both = w.p.commit_builder().propose_adds([kp.clone()]).leaf_node_parameters(params())
        .load_psks(w.phone.mls.provider().storage()).unwrap()
        .build(w.phone.mls.provider().rand(), w.phone.mls.provider().crypto(), &w.phone.mls.signer(), |_| true).unwrap()
        .stage_commit(w.phone.mls.provider()).unwrap();
    assert_eq!(handshake(&mut w.phone, &w.hub, &w.gid, &bytes(&both.into_commit())).await, "policy.blocked");
    discard(&w.phone, &mut w.p);

    // the renewal alone, late, is ordered
    let commit = bytes(w.p.self_update(w.phone.mls.provider(), &w.phone.mls.signer(), params()).unwrap().commit());
    assert_eq!(handshake(&mut w.phone, &w.hub, &w.gid, &commit).await, "accepted");
    w.p.merge_pending_commit(w.phone.mls.provider()).unwrap();
    follow(&w.alice, &mut w.a, &commit);

    // and from the renewed leaf the phone commits as any member: Carol is added
    let built = commits::build(&w.phone.mls, &mut w.p, Change::Add(&[kp])).unwrap();
    assert_eq!(handshake(&mut w.phone, &w.hub, &w.gid, &built.commit).await, "accepted");
    w.end();
}
