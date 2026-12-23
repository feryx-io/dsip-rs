//! A `did:dsip` has one spelling at a relay: a `hello` whose `kid` names its signer in another spelling is refused
//! at the `kid`, though the key record it presents hashes to the same 52 characters in lower case.
//!
//! Spec: §7.2 (a `did:dsip` has one spelling; a record is a DID's when its base32 equals the DID as a string; DSIP
//! spec-gap 246), §10.2 (`kid-invalid`), §13.2 (the `hello` binding).

use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use serde_json::{json, Value};
use tokio_tungstenite::tungstenite::Message as WsMessage;

use dsip_core::did::StaticResolver;
use dsip_core::envelope::{sign, sign_bytes, Envelope};
use dsip_core::keys::KeyPair;
use dsip_core::ulid::Ulid;
use dsip_core::version::{version_block, Supported};
use dsip_relay::{RelayConfig, RelayServer};
use dsip_transport::now_s;

const HERE: &str = "wss://relay.test/dsip";

/// A client `hello` of the device `device` for `identity`, naming the device as `from` and `kid` spell it.
fn hello(identity: &KeyPair, device: &KeyPair, from: &str, kid: &str) -> String {
    let now = now_s();
    let d = dsip_core::delegation::delegation_payload(&identity.did(), &device.did(), now - 60, now + 86_400,
                                                      &["dsip.signaling", "dsip.media.interactive"], Some(&device.mls_public()));
    let p = json!({
        "dsip": version_block(&Supported::all_known(), &[]),
        "type": "hello", "id": Ulid::generate().as_str(), "from": from, "on_behalf_of": identity.did(), "uri": HERE,
        "bindings": ["ws/2.0"], "issued_at": now, "expires_at": now + 30,
    });
    sign_bytes(&serde_json::to_vec(&p).unwrap(), device, kid, vec![sign(&d, identity, &identity.kid())]).frame()
}

/// Open a connection to `relay` and send `frame` first: the relay's `hello` payload, or the reason it closed with.
async fn say(relay: &RelayServer, frame: &str) -> Result<Value, String> {
    let (ours, theirs) = tokio::io::duplex(1 << 17);
    let r = relay.clone();
    tokio::spawn(async move {
        let _ = r.accept(theirs, "test").await;
    });
    let (mut ws, _) = tokio_tungstenite::client_async("ws://relay.test/dsip", ours).await.unwrap();
    ws.send(WsMessage::Text(frame.to_string().into())).await.unwrap();
    match tokio::time::timeout(Duration::from_secs(10), ws.next()).await.expect("answered") {
        Some(Ok(WsMessage::Text(t))) => {
            let env = Envelope::from_frame(&t).unwrap();
            Ok(serde_json::from_slice(&dsip_core::b64::decode(&env.payload).unwrap()).unwrap())
        }
        Some(Ok(WsMessage::Close(Some(c)))) => Err(c.reason.to_string()),
        other => Err(format!("{other:?}")),
    }
}

#[tokio::test]
async fn a_hello_whose_kid_spells_its_did_dsip_another_way_is_refused_at_the_kid() {
    let cfg = RelayConfig { serve_uris: vec![HERE.to_string()], ..RelayConfig::default() };
    let relay = RelayServer::new(KeyPair::generate(), StaticResolver::default(), cfg);
    relay.spawn_clock();
    let (identity, device) = (KeyPair::from_seed([1; 32]), KeyPair::from_seed([101; 32]));
    let did = device.did();
    assert_eq!(say(&relay, &hello(&identity, &device, &did, &device.kid())).await.expect("the one spelling binds")["type"], "hello");

    // the same device, its 52 characters in upper case in `from` and `kid` alike
    let upper = format!("did:dsip:{}", did["did:dsip:".len()..].to_uppercase());
    assert_eq!(say(&relay, &hello(&identity, &device, &upper, &format!("{upper}#sig"))).await.unwrap_err(), "transport.hello-rejected: kid-invalid");
    // and with one character short
    let short = &did[..did.len() - 1];
    assert_eq!(say(&relay, &hello(&identity, &device, &did, &format!("{short}#sig"))).await.unwrap_err(), "transport.hello-rejected: kid-invalid");
}
