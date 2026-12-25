//! A deposit is held to its class at the hub, and an application message of the epoch before is taken from a device
//! that had a leaf then, on a real mailbox and real MLS: the hub reads the MLS wire format of a deposit, and of a
//! PublicMessage what it holds, and refuses a handshake that is not a PublicMessage holding a proposal or a commit and
//! an application message that is not a PrivateMessage. A refused deposit changes nothing.
//!
//! Spec: M§6.4, M§6.5 rules 1 and 3 (2.0, spec-gap 223).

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
    deposit(d, hub, group, "handshake", mls).await
}

/// Deposit `mls` as `class` for `group` at the hub: `accepted`, or the reason of the `error`.
async fn deposit(d: &mut Dev, hub: &str, group: &str, class: &str, mls: &[u8]) -> String {
    let env = wire::deposit_delegated(&d.key, vec![d.delegation.clone()], hub, now_s(), group, class, json!({"mls": b64(mls)}));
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

struct World {
    server: MailboxServer,
    hub: String,
    gid: String,
    alice: Dev,
    phone: Dev,
    a: MlsGroup,
    p: MlsGroup,
    dir: std::path::PathBuf,
}

/// Alice's device and Bob's phone at one mailbox, in a group it hubs: created by Alice, the phone added by a commit
/// the hub ordered. The delegation in the phone's leaf runs out `phone_lives` seconds from now.
async fn world(name: &str, phone_lives: i64) -> World {
    let dir = std::env::temp_dir().join(format!("dsip-item-form-{name}-{}", std::process::id()));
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
    World { server, hub, gid, alice, phone, a, p, dir }
}

impl World {
    fn end(self) {
        drop(self.server);
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

#[tokio::test]
async fn a_deposit_that_is_not_of_the_form_of_its_class_is_refused() {
    let mut w = world("form", 86_400).await;
    let message = bytes(&w.p.create_message(w.phone.mls.provider(), &w.phone.mls.signer(), b"{}").unwrap());

    // an application message as a handshake, and a commit and a proposal as application messages
    assert_eq!(deposit(&mut w.phone, &w.hub, &w.gid, "handshake", &message).await, "policy.blocked");
    let built = commits::build(&w.alice.mls, &mut w.a, Change::Update).unwrap();
    assert_eq!(deposit(&mut w.alice, &w.hub, &w.gid, "application", &built.commit).await, "policy.blocked");
    let (proposal, _) = w.p.propose_self_update(w.phone.mls.provider(), &w.phone.mls.signer(), LeafNodeParameters::default()).unwrap();
    w.p.clear_pending_proposals(w.phone.mls.provider().storage()).unwrap();
    assert_eq!(deposit(&mut w.phone, &w.hub, &w.gid, "application", &bytes(&proposal)).await, "policy.blocked");
    // bytes that are no MLS message
    assert_eq!(deposit(&mut w.phone, &w.hub, &w.gid, "handshake", b"not mls").await, "policy.blocked");
    assert_eq!(deposit(&mut w.phone, &w.hub, &w.gid, "application", b"not mls").await, "policy.blocked");

    // a commit inside a PrivateMessage, as a handshake
    let cfg = MlsGroupJoinConfig::builder().wire_format_policy(PURE_CIPHERTEXT_WIRE_FORMAT_POLICY).use_ratchet_tree_extension(true).build();
    let mut private = w.phone.mls.load_group(w.p.group_id().as_slice()).unwrap().expect("the phone's group");
    private.set_configuration(w.phone.mls.provider().storage(), &cfg).unwrap();
    let (commit, _, _) = private.self_update(w.phone.mls.provider(), &w.phone.mls.signer(), LeafNodeParameters::default()).unwrap().into_messages();
    let commit = bytes(&commit);
    assert_eq!(dsip_mls::item_form(&commit), Some(("private", "commit")));
    assert_eq!(deposit(&mut w.phone, &w.hub, &w.gid, "handshake", &commit).await, "policy.blocked");
    private.clear_pending_commit(w.phone.mls.provider().storage()).unwrap();
    private.set_configuration(w.phone.mls.provider().storage(), w.p.configuration()).unwrap();

    // each in the form its class has: the refused deposits changed nothing at the hub
    assert_eq!(deposit(&mut w.phone, &w.hub, &w.gid, "application", &message).await, "accepted");
    assert_eq!(deposit(&mut w.alice, &w.hub, &w.gid, "handshake", &built.commit).await, "accepted");
    w.end();
}

#[tokio::test]
async fn an_application_message_of_the_epoch_before_is_taken_from_a_device_with_a_leaf_in_both() {
    let mut w = world("epoch", 86_400).await;
    let earlier = bytes(&w.p.create_message(w.phone.mls.provider(), &w.phone.mls.signer(), b"{}").unwrap());
    let last = bytes(&w.p.create_message(w.phone.mls.provider(), &w.phone.mls.signer(), b"{\"n\":2}").unwrap());

    // Alice's commit moves the group on; the phone's message of the epoch before is still taken
    let built = commits::build(&w.alice.mls, &mut w.a, Change::Update).unwrap();
    assert_eq!(handshake(&mut w.alice, &w.hub, &w.gid, &built.commit).await, "accepted");
    w.a.merge_pending_commit(w.alice.mls.provider()).unwrap();
    assert_eq!(deposit(&mut w.phone, &w.hub, &w.gid, "application", &earlier).await, "accepted");
    follow(&w.phone, &mut w.p, &built.commit);

    // Alice removes the phone: it deposits nothing more, of either epoch
    let built = commits::build(&w.alice.mls, &mut w.a, Change::Remove(&[w.p.own_leaf_index()])).unwrap();
    assert_eq!(handshake(&mut w.alice, &w.hub, &w.gid, &built.commit).await, "accepted");
    let now = bytes(&w.p.create_message(w.phone.mls.provider(), &w.phone.mls.signer(), b"{\"n\":3}").unwrap());
    assert_eq!(deposit(&mut w.phone, &w.hub, &w.gid, "application", &now).await, "policy.blocked");
    assert_eq!(deposit(&mut w.phone, &w.hub, &w.gid, "application", &last).await, "policy.blocked");
    w.end();
}
