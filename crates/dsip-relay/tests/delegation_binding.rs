//! How long a binding lasts: as long as the delegation its `hello` presented. A relay closes the binding at that
//! delegation's `expires_at`, and a device that says `hello` again on the connection, with a delegation that lasts
//! longer, stays bound.
//!
//! Spec: §7.4 "What a delegation made lasts as long as the delegation" (2.0, spec-gap 234); §13.2 (the relay routes
//! for an identity until the delegation ends; a `hello` on an established connection replaces the prior binding).
//! Impl (DSIP spec-gap 234): a `hello` on a bound connection is taken for the same device and identity only.

use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use serde_json::{json, Value};
use tokio::io::DuplexStream;
use tokio_tungstenite::tungstenite::Message as WsMessage;
use tokio_tungstenite::WebSocketStream;

use dsip_core::did::StaticResolver;
use dsip_core::envelope::{sign, sign_bytes, Envelope};
use dsip_core::keys::KeyPair;
use dsip_core::ulid::Ulid;
use dsip_core::version::{version_block, Supported};
use dsip_relay::{RelayConfig, RelayServer};
use dsip_transport::now_s;

const HERE: &str = "wss://relay-a.test/dsip";

type Ws = WebSocketStream<DuplexStream>;

fn controller(seed: u8) -> KeyPair {
    KeyPair::from_seed([seed; 32])
}

fn device_key(seed: u8) -> KeyPair {
    KeyPair::from_seed([seed.wrapping_add(100); 32])
}

/// The delegation the identity of `seed` issues its device, from a minute ago until `left` seconds from now.
fn delegation(seed: u8, left: i64) -> Envelope {
    let now = now_s();
    let (controller, device) = (controller(seed), device_key(seed));
    let payload = dsip_core::delegation::delegation_payload(&controller.did(), &device.did(), now - 60, now + left, &["dsip.signaling"], None);
    sign(&payload, &controller, &controller.kid())
}

fn relay() -> RelayServer {
    let cfg = RelayConfig { serve_uris: vec![HERE.to_string()], ..RelayConfig::default() };
    let relay = RelayServer::new(KeyPair::generate(), StaticResolver::default(), cfg);
    relay.spawn_clock();
    relay
}

/// A client `hello` of the device of `seed` for `identity`, presenting `delegation`: its id and its frame.
fn hello(seed: u8, identity: &str, delegation: &Envelope) -> (String, String) {
    let now = now_s();
    let device = device_key(seed);
    let id = Ulid::generate().to_string();
    let p = json!({
        "dsip": version_block(&Supported::all_known(), &[]),
        "type": "hello", "id": id, "from": device.did(), "on_behalf_of": identity, "uri": HERE,
        "bindings": ["ws/2.0"], "issued_at": now, "expires_at": now + 30,
    });
    (id, sign_bytes(&serde_json::to_vec(&p).unwrap(), &device, &device.kid(), vec![delegation.clone()]).frame())
}

async fn connect(relay: &RelayServer) -> Ws {
    let (ours, theirs) = tokio::io::duplex(1 << 17);
    let r = relay.clone();
    tokio::spawn(async move {
        let _ = r.accept(theirs, "test").await;
    });
    tokio_tungstenite::client_async("ws://relay.test/dsip", ours).await.unwrap().0
}

/// The payload of the next text frame within `wait`; `Err("closed")` when the relay closed the connection first,
/// `Err("nothing")` when neither happened.
async fn next(ws: &mut Ws, wait: Duration) -> Result<Value, &'static str> {
    let deadline = tokio::time::Instant::now() + wait;
    loop {
        match tokio::time::timeout_at(deadline, ws.next()).await {
            Err(_) => return Err("nothing"),
            Ok(Some(Ok(WsMessage::Text(t)))) => {
                let env = Envelope::from_frame(&t).unwrap();
                return Ok(serde_json::from_slice(&dsip_core::b64::decode(&env.payload).unwrap()).unwrap());
            }
            Ok(Some(Ok(WsMessage::Ping(_) | WsMessage::Pong(_)))) => {}
            Ok(_) => return Err("closed"),
        }
    }
}

/// Bind the device of `seed` under a delegation with `left` seconds to go.
async fn bind(relay: &RelayServer, seed: u8, left: i64) -> Ws {
    let mut ws = connect(relay).await;
    let (id, frame) = hello(seed, &controller(seed).did(), &delegation(seed, left));
    ws.send(WsMessage::Text(frame.into())).await.unwrap();
    let answer = next(&mut ws, Duration::from_secs(10)).await.expect("the relay's hello");
    assert_eq!((answer["type"].as_str(), answer["in_reply_to"].as_str()), (Some("hello"), Some(id.as_str())));
    ws
}

#[tokio::test]
async fn a_binding_ends_when_its_delegation_does() {
    let relay = relay();
    let mut short = bind(&relay, 1, 3).await;
    let mut long = bind(&relay, 2, 3_600).await;
    // within a second or two of the delegation's expires_at the relay closes the connection
    assert_eq!(next(&mut short, Duration::from_secs(8)).await, Err("closed"), "the binding outlasted its delegation");
    // the other device's delegation has an hour to go: nothing happens to its binding
    assert_eq!(next(&mut long, Duration::from_secs(2)).await, Err("nothing"));
    // the delegation has run out: the device's next hello is refused like any under an expired delegation
    let mut again = connect(&relay).await;
    let (_, frame) = hello(1, &controller(1).did(), &delegation(1, -1));
    again.send(WsMessage::Text(frame.into())).await.unwrap();
    assert_eq!(next(&mut again, Duration::from_secs(10)).await, Err("closed"));
}

#[tokio::test]
async fn a_hello_said_again_replaces_the_binding_and_its_end() {
    let relay = relay();
    let mut ws = bind(&relay, 3, 3).await;
    // the device renews: the same connection, a hello that presents a delegation with an hour to go
    let (id, frame) = hello(3, &controller(3).did(), &delegation(3, 3_600));
    ws.send(WsMessage::Text(frame.into())).await.unwrap();
    let answer = next(&mut ws, Duration::from_secs(10)).await.expect("the relay answers the hello");
    assert_eq!((answer["type"].as_str(), answer["in_reply_to"].as_str()), (Some("hello"), Some(id.as_str())));
    assert_eq!(answer["capabilities"]["max_envelope_bytes"], 524_288);
    // past the first delegation's end the binding is still there
    assert_eq!(next(&mut ws, Duration::from_secs(6)).await, Err("nothing"), "the binding ended with the delegation it had replaced");
}

#[tokio::test]
async fn a_hello_said_again_is_for_the_same_device_and_identity() {
    let relay = relay();
    let mut ws = bind(&relay, 4, 3).await;
    // the device of identity 4 holds a delegation of identity 5 too, and says hello for that one: refused, and the
    // binding it has stays, with the end it had
    let other = {
        let now = now_s();
        let (controller, device) = (controller(5), device_key(4));
        let payload = dsip_core::delegation::delegation_payload(&controller.did(), &device.did(), now - 60, now + 3_600, &["dsip.signaling"], None);
        sign(&payload, &controller, &controller.kid())
    };
    let (id, frame) = hello(4, &controller(5).did(), &other);
    ws.send(WsMessage::Text(frame.into())).await.unwrap();
    let answer = next(&mut ws, Duration::from_secs(10)).await.expect("an answer");
    assert_eq!((answer["type"].as_str(), answer["reason"].as_str(), answer["in_reply_to"].as_str()), (Some("error"), Some("transport.hello-rejected"), Some(id.as_str())));
    assert_eq!(next(&mut ws, Duration::from_secs(8)).await, Err("closed"), "the refused hello moved the binding's end");
}

#[tokio::test]
async fn a_hello_said_again_under_a_delegation_that_ran_out_is_refused_and_the_binding_stays() {
    let relay = relay();
    let mut ws = bind(&relay, 6, 3_600).await;
    let (id, frame) = hello(6, &controller(6).did(), &delegation(6, -1));
    ws.send(WsMessage::Text(frame.into())).await.unwrap();
    let answer = next(&mut ws, Duration::from_secs(10)).await.expect("an answer");
    assert_eq!((answer["type"].as_str(), answer["reason"].as_str(), answer["in_reply_to"].as_str()), (Some("error"), Some("transport.hello-rejected"), Some(id.as_str())));
    assert!(answer["detail"].as_str().is_some_and(|d| d.starts_with("delegation-expired")), "{answer}");
    assert_eq!(next(&mut ws, Duration::from_secs(2)).await, Err("nothing"));
}
