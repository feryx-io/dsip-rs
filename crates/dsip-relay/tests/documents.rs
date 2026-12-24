//! Which `did:web` documents a relay fetches, and for whose frames.
//!
//! Spec: §8.1 (the document is fetched and authoritative), §13.2 (the first frame of a connection is a `hello`).

use std::sync::Arc;
use std::time::Duration;

use dsip_core::did::StaticResolver;
use dsip_core::envelope::sign_bytes;
use dsip_core::keys::KeyPair;
use dsip_core::ulid::Ulid;
use dsip_core::version::{version_block, Supported};
use dsip_relay::{RelayConfig, RelayServer};
use dsip_transport::now_s;
use dsip_transport::resolver::WebDocuments;
use dsip_transport::DidWebResolver;
use futures_util::{SinkExt, StreamExt};
use serde_json::json;
use tokio_tungstenite::tungstenite::Message;

/// Send `frame` as the first of a connection to `relay`, and wait for the relay to end it.
async fn first(relay: &RelayServer, frame: String) {
    let (ours, theirs) = tokio::io::duplex(1 << 17);
    let r = relay.clone();
    tokio::spawn(async move {
        let _ = r.accept(theirs, "device").await;
    });
    let (mut ws, _) = tokio_tungstenite::client_async("ws://relay.test/dsip", ours).await.expect("a WebSocket");
    ws.send(Message::Text(frame.into())).await.unwrap();
    tokio::time::timeout(Duration::from_secs(10), async { while let Some(Ok(_)) = ws.next().await {} }).await.expect("the relay closed it");
}

#[tokio::test]
async fn before_a_device_is_bound_a_document_is_fetched_for_its_hello_alone() {
    let docs = Arc::new(WebDocuments::new(DidWebResolver::new()));
    let relay = RelayServer::new(KeyPair::generate(), StaticResolver::default(), RelayConfig { did_web: Some(docs.clone()), ..RelayConfig::default() });
    let (identity, now) = (KeyPair::generate(), now_s());
    // port 1 refuses at once: a fetch that was made is one that failed, which the documents remember
    let web = |name: &str| format!("did:web:localhost%3A1:{name}");
    let fetched = |name: &str| !docs.needs(&web(name), &StaticResolver::default());
    let frame = |t: &str, name: &str, device: &KeyPair, expires_at: i64| {
        let d = dsip_core::delegation::issue(&identity, &format!("{}#key-1", web(name)), &web(name), &device.did(), &["dsip.signaling"], None, now - 60, now + 3600);
        let p = json!({"dsip": version_block(&Supported::all_known(), &[]), "type": t, "id": Ulid::generate().as_str(), "from": device.did(), "on_behalf_of": web(name),
                       "issued_at": now, "expires_at": expires_at});
        sign_bytes(&serde_json::to_vec(&p).unwrap(), device, &device.kid(), vec![d]).frame()
    };
    let device = KeyPair::generate();
    first(&relay, frame("hello", "hello", &device, now + 60)).await;
    assert!(fetched("hello"));
    first(&relay, frame("invite", "invite", &device, now + 60)).await;
    assert!(!fetched("invite"), "not a hello");
    first(&relay, frame("hello", "expired", &device, now - 1)).await;
    assert!(!fetched("expired"));
    let mut tampered = serde_json::from_str::<serde_json::Value>(&frame("hello", "tampered", &device, now + 60)).unwrap();
    tampered["signature"] = serde_json::from_str::<serde_json::Value>(&frame("hello", "x", &device, now + 60)).unwrap()["signature"].clone();
    first(&relay, tampered.to_string()).await;
    assert!(!fetched("tampered"), "its signature does not hold");
}
