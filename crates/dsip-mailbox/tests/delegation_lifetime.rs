//! How long a device delegation may last, at a mailbox: a `hello` under one that lasts longer than D-Delegation is
//! refused, unless the mailbox is in transition.
//!
//! Spec: §7.4 "Lifetime" (2.0, spec-gap 231) — `expires_at` MUST NOT be greater than `issued_at` + 2,592,000; one that
//! is fails `delegation-invalid` wherever a delegation is verified. M§4.3 (bind with `hello`).
//! Impl (DSIP spec-gap 231): `MailboxConfig::delegation_lifetime` = `Optional` is the transition setting.

use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use serde_json::{json, Value};
use tokio_tungstenite::tungstenite::Message as WsMessage;

use dsip_core::delegation::{DelegationLifetime, DELEGATION_MAX_LIFETIME_S};
use dsip_core::envelope::{sign, sign_bytes, Envelope};
use dsip_core::keys::KeyPair;
use dsip_core::version::Supported;
use dsip_mailbox::{wire, MailboxConfig, MailboxServer};
use dsip_transport::now_s;

const HERE: &str = "wss://mailbox-a.test:9443/dsip";

struct Keys {
    identity: KeyPair,
    device: KeyPair,
    delegation: Envelope,
}

/// A device and the delegation its identity issued it at `now` − 60 for `lasts` seconds.
fn keys(lasts: i64) -> Keys {
    let (identity, device) = (KeyPair::generate(), KeyPair::generate());
    let now = now_s();
    let p = dsip_core::delegation::delegation_payload(&identity.did(), &device.did(), now - 60, now - 60 + lasts,
        &["dsip.signaling", "dsip.messaging"], Some(&device.mls_public()));
    let delegation = sign(&p, &identity, &identity.kid());
    Keys { identity, device, delegation }
}

fn mailbox(dir: &std::path::Path, name: &str, delegation_lifetime: DelegationLifetime) -> MailboxServer {
    let mut cfg = MailboxConfig::new(dir.join(name), "https://mailbox.invalid/blobs".into());
    cfg.serve_any = Some(8);
    cfg.serve_uris = vec![HERE.to_string()];
    cfg.delegation_lifetime = delegation_lifetime;
    MailboxServer::open(cfg).unwrap()
}

fn hello(k: &Keys) -> String {
    let now = now_s();
    let p = json!({
        "dsip": dsip_core::version::version_block(&Supported::all_known(), &[]),
        "type": "hello", "id": wire::new_id(now), "from": k.device.did(), "on_behalf_of": k.identity.did(), "uri": HERE,
        "bindings": ["ws/2.0"], "issued_at": now, "expires_at": now + 30,
    });
    sign_bytes(&serde_json::to_vec(&p).unwrap(), &k.device, &k.device.kid(), vec![k.delegation.clone()]).frame()
}

/// Open a connection to `server` and send `frame` first: `(type, reason, detail)` of its answer.
async fn say(server: &MailboxServer, frame: &str) -> (String, String, String) {
    let (ours, theirs) = tokio::io::duplex(1 << 17);
    let s = server.clone();
    tokio::spawn(async move {
        let _ = s.accept(theirs).await;
    });
    let (mut ws, _) = tokio_tungstenite::client_async("ws://mailbox.test/dsip", ours).await.unwrap();
    ws.send(WsMessage::Text(frame.to_string().into())).await.unwrap();
    let p: Value = match tokio::time::timeout(Duration::from_secs(10), ws.next()).await.expect("answered") {
        Some(Ok(WsMessage::Text(t))) => {
            let env = Envelope::from_frame(&t).unwrap();
            serde_json::from_slice(&dsip_core::b64::decode(&env.payload).unwrap()).unwrap()
        }
        other => panic!("no answer to the hello: {other:?}"),
    };
    let s = |k: &str| p[k].as_str().unwrap_or("").to_string();
    (s("type"), s("reason"), s("detail"))
}

#[tokio::test]
async fn a_mailbox_refuses_a_delegation_that_lasts_too_long_unless_it_is_in_transition() {
    let dir = std::env::temp_dir().join(format!("dsip-mailbox-delegation-lifetime-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let refused = ("error".to_string(), "transport.hello-rejected".to_string(), "delegation-invalid".to_string());
    let required = mailbox(&dir, "required", DelegationLifetime::Required);
    assert_eq!(MailboxConfig::new(dir.join("default"), String::new()).delegation_lifetime, DelegationLifetime::Required, "the default is the rule");
    assert_eq!(say(&required, &hello(&keys(DELEGATION_MAX_LIFETIME_S))).await.0, "hello", "30 days: bound");
    assert_eq!(say(&required, &hello(&keys(DELEGATION_MAX_LIFETIME_S + 1))).await, refused);
    let a_year = keys(365 * 86_400);
    assert_eq!(say(&required, &hello(&a_year)).await, refused);

    let optional = mailbox(&dir, "optional", DelegationLifetime::Optional);
    assert_eq!(say(&optional, &hello(&a_year)).await.0, "hello", "optional: judged as before the rule");
    assert_eq!(say(&optional, &hello(&keys(DELEGATION_MAX_LIFETIME_S))).await.0, "hello");
    let _ = std::fs::remove_dir_all(dir);
}
