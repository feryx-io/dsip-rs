//! How long a binding lasts: as long as the delegation its `hello` presented. A relay closes the binding at that
//! delegation's `expires_at`, and a device that says `hello` again on the connection, with a delegation that lasts
//! longer, stays bound.
//!
//! Spec: §7.4 "What a delegation made lasts as long as the delegation" (2.0, spec-gap 234); §13.2 (the relay routes
//! for an identity until the delegation ends; a `hello` on an established connection replaces the prior binding), and
//! "Connection model" (2.0, spec-gap 250): a device has one binding at a relay, its newest, whatever the identity.
//! Impl (DSIP spec-gap 234): a `hello` on a bound connection is taken for the same device only.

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
use dsip_relay::limits::ConnectionLimits;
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
    relay_with(ConnectionLimits::default())
}

fn relay_with(connections: ConnectionLimits) -> RelayServer {
    let cfg = RelayConfig { serve_uris: vec![HERE.to_string()], connections, ..RelayConfig::default() };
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
async fn a_hello_said_again_is_for_the_same_device() {
    let relay = relay();
    let mut ws = bind(&relay, 4, 3).await;
    // another device's hello: refused, and the binding stays, with the end it had
    let (id, frame) = hello(5, &controller(5).did(), &delegation(5, 3_600));
    ws.send(WsMessage::Text(frame.into())).await.unwrap();
    let answer = next(&mut ws, Duration::from_secs(10)).await.expect("an answer");
    assert_eq!((answer["type"].as_str(), answer["reason"].as_str(), answer["in_reply_to"].as_str()), (Some("error"), Some("transport.hello-rejected"), Some(id.as_str())));
    assert_eq!(next(&mut ws, Duration::from_secs(8)).await, Err("closed"), "the refused hello moved the binding's end");
}

/// The delegation the identity of `seed` issues the device of `device`, for an hour.
fn delegation_of(seed: u8, device: u8) -> Envelope {
    let (now, controller) = (now_s(), controller(seed));
    let payload = dsip_core::delegation::delegation_payload(&controller.did(), &device_key(device).did(), now - 60, now + 3_600, &["dsip.signaling"], None);
    sign(&payload, &controller, &controller.kid())
}

/// An `error` about a session from the device of `seed` to `to`, the smallest message a relay routes: its id, once sent.
async fn note(ws: &mut Ws, seed: u8, to: &str) -> Value {
    let (now, device) = (now_s(), device_key(seed));
    let id = Ulid::generate().to_string();
    let p = json!({"dsip": version_block(&Supported::all_known(), &[]), "type": "error", "id": id, "from": device.did(), "to": to,
                   "session": Ulid::generate().as_str(), "reason": "session.unknown", "issued_at": now, "expires_at": now + 300});
    let frame = sign_bytes(&serde_json::to_vec(&p).unwrap(), &device, &device.kid(), vec![delegation(seed, 3_600)]).frame();
    ws.send(WsMessage::Text(frame.into())).await.unwrap();
    json!(id)
}

const SOON: Duration = Duration::from_secs(10);
const A_WHILE: Duration = Duration::from_millis(500);

#[tokio::test]
async fn a_newer_connection_for_another_identity_replaces_the_older_one() {
    let relay = relay();
    let (four, five) = (controller(4).did(), controller(5).did());
    let mut alice = bind(&relay, 7, 3_600).await;
    let mut old = bind(&relay, 4, 3_600).await;
    // the same device binds for identity 5, on another connection
    let mut new = connect(&relay).await;
    let (_, frame) = hello(4, &five, &delegation_of(5, 4));
    new.send(WsMessage::Text(frame.into())).await.unwrap();
    assert_eq!(next(&mut new, SOON).await.unwrap()["type"], "hello");
    assert_eq!(next(&mut old, SOON).await.unwrap()["reason"], "transport.replaced");
    assert_eq!(next(&mut old, SOON).await, Err("closed"));

    // identity 4 has no device here now: what comes for it is refused as for any recipient that is away (this relay has
    // no store), and does not reach the device on its new connection
    let id = note(&mut alice, 7, &four).await;
    let refused = next(&mut alice, SOON).await.unwrap();
    assert_eq!((&refused["in_reply_to"], refused["type"].as_str()), (&id, Some("error")), "{refused}");
    // the old connection has closed since, and the new binding stands
    for to in [&five, &device_key(4).did()] {
        let id = note(&mut alice, 7, to).await;
        assert_eq!(next(&mut new, SOON).await.unwrap()["id"], id);
    }
    assert_eq!(next(&mut new, A_WHILE).await, Err("nothing"));
}

#[tokio::test]
async fn a_hello_said_again_for_another_identity_moves_the_binding() {
    let relay = relay();
    let (four, five) = (controller(4).did(), controller(5).did());
    let mut alice = bind(&relay, 7, 3_600).await;
    let mut ws = bind(&relay, 4, 3).await;
    let (id, frame) = hello(4, &five, &delegation_of(5, 4));
    ws.send(WsMessage::Text(frame.into())).await.unwrap();
    let answer = next(&mut ws, SOON).await.expect("an answer");
    assert_eq!((answer["type"].as_str(), answer["in_reply_to"].as_str()), (Some("hello"), Some(id.as_str())));

    let id = note(&mut alice, 7, &four).await;
    assert_eq!(next(&mut alice, SOON).await.unwrap()["in_reply_to"], id, "refused: identity 4 is away");
    let id = note(&mut alice, 7, &five).await;
    assert_eq!(next(&mut ws, SOON).await.unwrap()["id"], id);
    // it lasts as long as the delegation of identity 5, not as that of identity 4 did
    assert_eq!(next(&mut ws, Duration::from_secs(6)).await, Err("nothing"));
    // and the connection's end ends it
    drop(ws);
    tokio::time::sleep(A_WHILE).await;
    let id = note(&mut alice, 7, &five).await;
    assert_eq!(next(&mut alice, SOON).await.unwrap()["in_reply_to"], id);
}

#[tokio::test]
async fn a_hello_said_again_for_another_identity_counts_against_that_identitys_devices() {
    let relay = relay_with(ConnectionLimits { devices_per_identity: 1, ..ConnectionLimits::default() });
    let (four, five) = (controller(4).did(), controller(5).did());
    let mut alice = bind(&relay, 7, 3_600).await;
    let theirs = bind(&relay, 5, 3_600).await;
    let mut ws = bind(&relay, 4, 3_600).await;
    // identity 5 has the one device it may have: the binding stays as it was
    let (id, frame) = hello(4, &five, &delegation_of(5, 4));
    ws.send(WsMessage::Text(frame.into())).await.unwrap();
    let answer = next(&mut ws, SOON).await.expect("an answer");
    assert_eq!((answer["reason"].as_str(), answer["in_reply_to"].as_str()), (Some("transport.rate-limited"), Some(id.as_str())), "{answer}");
    assert!(answer["retry_after"].as_i64().is_some_and(|s| s > 0), "{answer}");
    let id = note(&mut alice, 7, &four).await;
    assert_eq!(next(&mut ws, SOON).await.unwrap()["id"], id);
    // once that one has gone there is room
    drop(theirs);
    tokio::time::sleep(A_WHILE).await;
    let (id, frame) = hello(4, &five, &delegation_of(5, 4));
    ws.send(WsMessage::Text(frame.into())).await.unwrap();
    let answer = next(&mut ws, SOON).await.expect("an answer");
    assert_eq!((answer["type"].as_str(), answer["in_reply_to"].as_str()), (Some("hello"), Some(id.as_str())), "{answer}");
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

#[tokio::test]
async fn a_relay_judges_the_text_it_received() {
    // §10.2, §10.3 (2.0, spec-gap 255): a frame that names a member twice is no envelope, whichever of the two a parser
    // would keep; §19.4: an introduction is measured as received, whitespace included
    let relay = relay();
    let (mut alice, mut bob) = (bind(&relay, 7, 3_600).await, bind(&relay, 4, 3_600).await);
    let to = controller(4).did();
    let now = now_s();
    let device = device_key(7);
    let introduction = || {
        let id = Ulid::generate().to_string();
        let p = json!({"dsip": version_block(&Supported::all_known(), &[]), "type": "introduction", "id": id, "from": device.did(), "to": to,
                       "identity": {"display_name": "Alice", "claims": []}, "purpose": "hello", "issued_at": now, "expires_at": now + 600});
        (id, sign_bytes(&serde_json::to_vec(&p).unwrap(), &device, &device.kid(), vec![delegation(7, 3_600)]))
    };
    let (_, env) = introduction();
    for twice in [format!(r#"{{"payload":"e30",{}"#, &env.frame()[1..]), format!(r#"{{"p\u0061yload":"e30",{}"#, &env.frame()[1..]),
                  format!(r#"{{"payload":"{}",{}"#, env.payload, &env.frame()[1..])] {
        alice.send(WsMessage::Text(twice.into())).await.unwrap();
        let refused = next(&mut alice, SOON).await.unwrap();
        assert_eq!((refused["type"].as_str(), refused["detail"].as_str()), (Some("error"), Some("envelope-shape")), "{refused}");
    }
    assert_eq!(next(&mut bob, A_WHILE).await, Err("nothing"));

    let cap = dsip_core::INTRODUCTION_MAX_BYTES;
    let spaced = |env: &Envelope, size: usize| env.frame().replacen(',', &format!(",{}", " ".repeat(size - env.frame().len())), 1);
    let (_, over) = introduction();
    alice.send(WsMessage::Text(spaced(&over, cap + 1).into())).await.unwrap();
    let refused = next(&mut alice, SOON).await.unwrap();
    assert_eq!((refused["type"].as_str(), refused["detail"].as_str()), (Some("error"), Some("introduction-too-large")), "{refused}");
    assert_eq!(next(&mut bob, A_WHILE).await, Err("nothing"));
    let (id, at) = introduction();
    alice.send(WsMessage::Text(spaced(&at, cap).into())).await.unwrap();
    assert_eq!(next(&mut bob, SOON).await.unwrap()["id"], json!(id));
}
