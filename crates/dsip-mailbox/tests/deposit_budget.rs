//! The deposit budget at a mailbox: a deposit whose bulk values total more than `MAX_DEPOSIT_BYTES` is refused
//! `mailbox.object-too-large` at the first hop, before anything of it is read, though each value is within
//! `MAX_MLS_BYTES`; one within the budget goes on to the tests that follow.
//!
//! Spec: M§5.1 "The deposit budget" (2.0, spec-gap 227).

use std::time::Duration;

use serde_json::{json, Value};

use dsip_core::did::StaticResolver;
use dsip_core::envelope::{sign, Envelope};
use dsip_core::keys::KeyPair;
use dsip_core::version::Supported;
use dsip_mailbox::{wire, MailboxConfig, MailboxServer};
use dsip_messaging::checks::{deposit_bulk, MAX_DEPOSIT_BYTES, MAX_MLS_BYTES};
use dsip_transport::conn::{ConnectParams, Connection};
use dsip_transport::now_s;
use dsip_transport::verify::SeenIds;

const CAPS: &[&str] = &["dsip.signaling", "dsip.messaging"];

/// One device, bound to the mailbox.
struct Dev {
    key: KeyPair,
    /// The delegation its deposits carry.
    delegation: Envelope,
    conn: Connection,
}

fn b64(bytes: &[u8]) -> String {
    dsip_core::b64::encode(bytes)
}

/// A delegation of the device `key` (and its MLS key) as `named`, by `subject`, signed by `signer`, until `expires_at`.
fn delegation(subject: &KeyPair, named: &str, key: &KeyPair, signer: &KeyPair, expires_at: i64) -> Envelope {
    let p = dsip_core::delegation::delegation_payload(&subject.did(), named, now_s() - 60, expires_at, CAPS, Some(&key.mls_public()));
    sign(&p, signer, &signer.kid())
}

/// A device of `identity` bound to the mailbox.
async fn dev(server: &MailboxServer, identity: &KeyPair) -> Dev {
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
    Dev { key, delegation: bound, conn }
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

#[tokio::test]
async fn a_deposit_over_the_budget_is_refused_at_the_first_hop() {
    let dir = std::env::temp_dir().join(format!("dsip-deposit-budget-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let mut cfg = MailboxConfig::new(dir.clone(), "https://mailbox.invalid/blobs".into());
    cfg.serve_any = Some(8);
    let server = MailboxServer::open(cfg).unwrap();
    let hub = server.did().to_string();
    let mut d = dev(&server, &KeyPair::generate()).await;
    let gid = b64(b"a-group-nobody-hubs");
    let reason = |a: Value| a["reason"].as_str().unwrap_or("").to_string();

    // a commit at MAX_MLS_BYTES and a Welcome of 100,000 bytes: each within its own limit, together over the budget
    let fields = |welcome: usize| json!({"mls": b64(&vec![0u8; MAX_MLS_BYTES]), "welcome": b64(&vec![0u8; welcome])});
    let over = wire::deposit_delegated(&d.key, vec![d.delegation.clone()], &hub, now_s(), &gid, "handshake", fields(100_000));
    let payload = wire::payload_of(&over).unwrap();
    assert!(deposit_bulk(&payload) > MAX_DEPOSIT_BYTES && over.frame().len() <= dsip_core::WS_MAX_ENVELOPE_BYTES);
    assert_eq!(reason(answer(&mut d, over).await), "mailbox.object-too-large");

    // within the budget the deposit is judged by what follows: here, a group this mailbox does not hub
    let within = wire::deposit_delegated(&d.key, vec![d.delegation.clone()], &hub, now_s(), &gid, "handshake", fields(80_000));
    assert!(deposit_bulk(&wire::payload_of(&within).unwrap()) <= MAX_DEPOSIT_BYTES);
    assert_eq!(reason(answer(&mut d, within).await), "mailbox.unknown-group");
    drop(server);
    let _ = std::fs::remove_dir_all(&dir);
}
