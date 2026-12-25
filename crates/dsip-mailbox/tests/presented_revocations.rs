//! A revocation a device presents in its `hello` header, end to end in one process: the mailbox keeps it, ends at once
//! the binding of the device it covers, and refuses that device's next `hello`; and a `hello` whose header revokes
//! its own delegation is refused. One handed over in a `mailbox-config` ends every connection of the device, also those
//! that never synced live.
//!
//! Spec: §7.4 "Presented alongside" (2.0, spec-gap 232), M§4.3, M§12.4.

use std::time::Duration;

use dsip_core::did::StaticResolver;
use dsip_core::envelope::{sign, Envelope};
use dsip_core::keys::KeyPair;
use dsip_core::version::Supported;
use dsip_mailbox::{MailboxConfig, MailboxServer};
use dsip_messaging::wire;
use dsip_transport::conn::{ConnectParams, Connection};
use dsip_transport::now_s;
use dsip_transport::verify::SeenIds;

/// A device of `identity` and its delegation.
fn device_of(identity: &KeyPair) -> (KeyPair, Envelope) {
    let device = KeyPair::generate();
    let now = now_s();
    let p = dsip_core::delegation::delegation_payload(&identity.did(), &device.did(), now - 60, now + 86_400,
        &["dsip.signaling", "dsip.messaging"], Some(&device.mls_public()));
    (device, sign(&p, identity, &identity.kid()))
}

/// `identity`'s revocation of `device`, covering its delegations issued until now.
fn revocation(identity: &KeyPair, device: &str) -> Envelope {
    let now = now_s();
    let dsip = dsip_core::version::version_block(&Supported::all_known(), &[]);
    let id = dsip_core::ulid::Ulid::generate().to_string();
    sign(&dsip_core::delegation::revocation_payload(dsip, &id, &identity.did(), device, now, "lost", now), identity, &identity.kid())
}

async fn bind(server: &MailboxServer, identity: &KeyPair, device: &KeyPair, delegation: &Envelope, revocations: Vec<Envelope>)
    -> dsip_transport::Result<Connection> {
    let (ours, theirs) = tokio::io::duplex(1 << 17);
    let s = server.clone();
    tokio::spawn(async move {
        let _ = s.accept(theirs).await;
    });
    let params = ConnectParams {
        url: "wss://mailbox.invalid/dsip".into(),
        tls: None,
        device,
        on_behalf_of: Some(identity.did()),
        delegations: vec![delegation.clone()],
        revocations,
        supported: Supported::all_known(),
    };
    Connection::over(ours, &params, &StaticResolver::default(), &mut SeenIds::default()).await
}

fn open(dir: &std::path::Path) -> MailboxServer {
    let mut cfg = MailboxConfig::new(dir.to_path_buf(), "https://mailbox.invalid/blobs".into());
    cfg.serve_any = Some(8);
    MailboxServer::open(cfg).unwrap()
}

#[tokio::test]
async fn a_revocation_presented_in_a_hello_ends_the_binding_it_covers() {
    let dir = std::env::temp_dir().join(format!("dsip-mailbox-presented-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let server = open(&dir);
    let bob = KeyPair::generate();
    let (lost, lost_delegation) = device_of(&bob);
    let (kept, kept_delegation) = device_of(&bob);

    let mut first = bind(&server, &bob, &lost, &lost_delegation, vec![]).await.expect("bound");
    let _second = bind(&server, &bob, &kept, &kept_delegation, vec![revocation(&bob, &lost.did())]).await.expect("the presenting device binds");
    let closed = tokio::time::timeout(Duration::from_secs(10), async {
        while let Ok(Some(_)) = first.recv().await {}
    })
    .await;
    assert!(closed.is_ok(), "the binding of the device the presented revocation covers is closed");
    match bind(&server, &bob, &lost, &lost_delegation, vec![]).await {
        Err(e) => assert!(e.to_string().contains("delegation-revoked"), "refused for the revocation kept: {e}"),
        Ok(_) => panic!("a device whose delegation a kept revocation covers binds no more"),
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn a_hello_whose_header_revokes_its_own_delegation_is_refused() {
    let dir = std::env::temp_dir().join(format!("dsip-mailbox-presented-own-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let server = open(&dir);
    let carol = KeyPair::generate();
    let (device, delegation) = device_of(&carol);
    match bind(&server, &carol, &device, &delegation, vec![revocation(&carol, &device.did())]).await {
        Err(e) => assert!(e.to_string().contains("delegation-revoked"), "{e}"),
        Ok(_) => panic!("a hello presenting the revocation of its own delegation is refused"),
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn a_revocation_in_a_mailbox_config_ends_every_connection_of_the_device() {
    let dir = std::env::temp_dir().join(format!("dsip-mailbox-config-revocation-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let server = open(&dir);
    let bob = KeyPair::generate();
    let ((lost, lost_delegation), (kept, kept_delegation)) = (device_of(&bob), device_of(&bob));
    let mut kept_conn = bind(&server, &bob, &kept, &kept_delegation, vec![]).await.expect("bound");
    let sync = |key: &KeyPair| wire::message(key, "sync", server.did(), now_s(), wire::TTL_S, serde_json::json!({"since": null, "limit": 1}));
    kept_conn.send(&sync(&kept)).await.unwrap();   // enrols the identity
    kept_conn.recv().await.unwrap();
    // one connection that never synced, and one beside it
    let mut first = bind(&server, &bob, &lost, &lost_delegation, vec![]).await.expect("bound");
    let mut second = bind(&server, &bob, &lost, &lost_delegation, vec![]).await.expect("bound");
    let rev = revocation(&bob, &lost.did());
    let fields = serde_json::json!({"subject": bob.did(), "revoked_delegations": [format!("{}.{}.{}", rev.protected, rev.payload, rev.signature)]});
    kept_conn.send(&wire::message(&kept, "mailbox-config", server.did(), now_s(), wire::TTL_S, fields)).await.unwrap();
    for (which, conn) in [("first", &mut first), ("second", &mut second)] {
        let closed = tokio::time::timeout(Duration::from_secs(10), async { while let Ok(Some(_)) = conn.recv().await {} }).await;
        assert!(closed.is_ok(), "the {which} connection of the revoked device is closed");
    }
    assert!(bind(&server, &bob, &lost, &lost_delegation, vec![]).await.is_err(), "and it binds no more");
    let _ = std::fs::remove_dir_all(&dir);
}
