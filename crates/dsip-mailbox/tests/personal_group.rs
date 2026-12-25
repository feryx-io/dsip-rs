//! The hub of a personal group orders no commit that adds a leaf of another identity than its owner, on a real mailbox
//! and real MLS; a commit that adds one of the owner's own devices is ordered.
//!
//! Spec: M§7.1 "What makes a group the personal group" (2.0, spec-gap 225).

use std::time::Duration;

use openmls::prelude::tls_codec::Serialize as _;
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

#[tokio::test]
async fn the_hub_of_a_personal_group_orders_no_commit_that_adds_another_identity() {
    let dir = std::env::temp_dir().join(format!("dsip-personal-group-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let mut cfg = MailboxConfig::new(dir.clone(), "https://mailbox.invalid/blobs".into());
    cfg.serve_any = Some(8);
    cfg.hub_for = HubFor::Any; // the devices deposit before any owner operation enrols them (M§4.1)
    let server = MailboxServer::open(cfg).unwrap();
    let hub = server.did().to_string();
    let (bob, alice) = (KeyPair::generate(), KeyPair::generate());
    let mut phone = dev(&server, &bob, now_s() + 86_400).await;
    let laptop = dev(&server, &bob, now_s() + 86_400).await;
    let alices = dev(&server, &alice, now_s() + 86_400).await;

    let gid = b64(b"personal-group-of-bob");
    let conv = json!({"conversation": dsip_core::ulid::Ulid::generate_at(now_s() as u64 * 1000).as_str(), "kind": "personal",
                      "hub": {"did": hub, "uri": "wss://mailbox.invalid/dsip"}, "successor_of": null});
    let mut g = phone.mls.create_group(b"personal-group-of-bob", &serde_json::to_vec(&conv).unwrap()).unwrap();
    let first = b64(&bytes(&g.export_group_info(phone.mls.provider().crypto(), &phone.mls.signer(), true).unwrap()));
    let env = wire::deposit_delegated(&phone.key, vec![phone.delegation.clone()], &hub, now_s(), &gid, "group-info", json!({"mls": first}));
    assert_eq!(answer(&mut phone, env).await["type"], "accepted", "the first GroupInfo");

    let resolver = StaticResolver::default();
    let ctx = Context::new(now_s(), &resolver);
    // a commit that adds Alice's device
    let kp = authenticate_key_package(&alices.mls.key_package().unwrap(), phone.mls.provider(), &ctx).unwrap().0;
    let built = commits::build(&phone.mls, &mut g, Change::Add(&[kp])).unwrap();
    assert_eq!(handshake(&mut phone, &hub, &gid, &built.commit).await, "policy.blocked");
    g.clear_pending_commit(phone.mls.provider().storage()).unwrap();

    // one that adds Bob's laptop: the refused commit changed nothing at the hub
    let kp = authenticate_key_package(&laptop.mls.key_package().unwrap(), phone.mls.provider(), &ctx).unwrap().0;
    let built = commits::build(&phone.mls, &mut g, Change::Add(&[kp])).unwrap();
    assert_eq!(handshake(&mut phone, &hub, &gid, &built.commit).await, "accepted");
    drop(server);
    let _ = std::fs::remove_dir_all(&dir);
}
