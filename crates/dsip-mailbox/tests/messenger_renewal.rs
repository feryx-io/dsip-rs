//! A messaging device that renews its delegation while bound says `hello` again on its connection, and its mailbox
//! then serves it for as long as the renewal lasts: the binding does not end with the delegation it was made under.
//!
//! Spec: §7.4 "What a delegation made lasts as long as the delegation" (2.0, spec-gap 234: a device renews by
//! sending `hello` again with its new delegation); §13.2; M§4.3.

use std::time::Duration;

use dsip_mailbox::{MailboxConfig, MailboxServer};
use dsip_messaging_device::MemoryStore;
use dsip_messenger::{Config, Engine, Host, Messenger, Output};
use dsip_transport::identity::Identity;
use dsip_transport::now_s;
use serde_json::Value;

#[derive(Default)]
struct Watching {
    disconnected: bool,
}

impl Host<MemoryStore> for Watching {
    async fn output(&mut self, _engine: &Engine<MemoryStore>, out: Output) {
        if matches!(out, Output::Disconnected | Output::ConnectionError(_)) {
            self.disconnected = true;
        }
    }
}

const CAPS: &[&str] = &["dsip.signaling", "dsip.media.interactive", "dsip.messaging"];

/// A mailbox serving any identity, and Bob's device bound to it under a delegation with `left` seconds to go, made once
/// everything else is ready; when it ends.
async fn bound(tag: &str, left: i64) -> (Messenger<MemoryStore>, Identity, std::path::PathBuf, i64) {
    let dir = std::env::temp_dir().join(format!("dsip-messenger-renewal-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let (cert, key) = dsip_transport::tls::ensure_self_signed(&dir, &["127.0.0.1".into(), "localhost".into()]).unwrap();
    let tls = dsip_transport::tls::acceptor(&cert, &key).unwrap();
    let tcp = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let uri = format!("wss://127.0.0.1:{}/dsip", tcp.local_addr().unwrap().port());
    let mut cfg = MailboxConfig::new(dir.join("mailbox"), uri.replace("wss://", "https://").replace("/dsip", "/blobs"));
    cfg.serve_any = Some(4);
    cfg.serve_uris = vec![uri.clone()];
    let server = MailboxServer::open(cfg).unwrap();
    server.spawn_tasks();
    let did = server.did().to_string();
    tokio::spawn(async move { server.serve_tls(tcp, tls).await });

    let id = Identity::init(&dir.join("bob"), "Bob", None, None).unwrap();
    let key = id.identity_key().unwrap().clone();
    let now = now_s();
    let short = dsip_core::delegation::issue(&key, &key.kid(), &id.meta.identity, &id.device.did(), CAPS, Some(&id.device.mls_public()), now - 60, now + left);
    let engine_identity = dsip_messenger::engine_identity(&id.meta.identity, &id.device, &key, &short, "Bob");
    let engine = Engine::open(&engine_identity, &did, &uri, MemoryStore::default(), &Value::Null, now as f64).unwrap();
    let cfg = Config { identity: id.meta.identity.clone(), device: id.device.clone(), delegation: short, mailbox: (did, uri),
                       resolver_files: vec![], ca: Some(cert), media_dir: dir.join("media"), host_key: "test".into() };
    let mut mx = Messenger::new(engine, cfg, vec![]).unwrap();
    mx.connect(&mut Watching::default()).await.unwrap();
    (mx, id, dir, now + left)
}

/// Drive the messenger until some seconds after `end`: its frames and its clock.
async fn run_past(end: i64, mx: &mut Messenger<MemoryStore>, host: &mut Watching) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs((end + 4 - now_s()).max(4) as u64);
    let mut clock = tokio::time::interval(Duration::from_millis(250));
    loop {
        tokio::select! {
            _ = tokio::time::sleep_until(deadline) => return,
            _ = clock.tick() => mx.tick(host).await,
            Some(r) = mx.recv() => mx.received(host, r).await,
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_renewal_said_on_the_connection_keeps_the_binding() {
    let (mut mx, id, dir, end) = bound("renewed", 10).await;
    let mut host = Watching::default();
    mx.sync(&mut host, true).await.unwrap();
    // the renewal: the identity's own 30-day delegation of this device
    mx.set_delegation(id.delegation.clone()).unwrap();
    assert!(now_s() < end - 1, "this machine was too slow to renew in time: the test says nothing");
    run_past(end, &mut mx, &mut host).await;
    assert!(!host.disconnected, "the binding ended with the delegation it was made under");
    mx.sync(&mut host, true).await.expect("still served");
    let _ = std::fs::remove_dir_all(dir);
}

#[tokio::test(flavor = "multi_thread")]
async fn without_a_renewal_the_mailbox_closes_the_binding_at_the_delegations_end() {
    let (mut mx, _id, dir, end) = bound("ended", 6).await;
    let mut host = Watching::default();
    mx.sync(&mut host, true).await.unwrap();
    run_past(end, &mut mx, &mut host).await;
    assert!(host.disconnected, "the binding outlasted its delegation");
    let _ = std::fs::remove_dir_all(dir);
}
