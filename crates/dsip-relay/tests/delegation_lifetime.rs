//! How long a device delegation may last: a relay refuses a `hello` under one that lasts longer than D-Delegation,
//! unless it is in transition.
//!
//! Spec: §7.4 "Lifetime" (2.0, spec-gap 231) — `expires_at` MUST NOT be greater than `issued_at` + 2,592,000; one that
//! is fails `delegation-invalid` wherever a delegation is verified.
//! Impl (DSIP spec-gap 231): `RelayConfig::delegation_lifetime` = `Optional` is the transition setting.

use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use serde_json::{json, Value};
use tokio_tungstenite::tungstenite::Message as WsMessage;

use dsip_core::delegation::{DelegationLifetime, DELEGATION_MAX_LIFETIME_S};
use dsip_core::did::StaticResolver;
use dsip_core::envelope::{sign, sign_bytes, Envelope};
use dsip_core::keys::KeyPair;
use dsip_core::ulid::Ulid;
use dsip_core::version::{version_block, Supported};
use dsip_relay::{RelayConfig, RelayServer};
use dsip_transport::now_s;

const HERE: &str = "wss://relay-a.test/dsip";

/// A device's key and the delegation its identity issued it at `now` − 60 for `lasts` seconds.
fn device(seed: u8, lasts: i64) -> (String, KeyPair, Envelope) {
    let now = now_s();
    let controller = KeyPair::from_seed([seed; 32]);
    let device = KeyPair::from_seed([seed.wrapping_add(100); 32]);
    let payload = dsip_core::delegation::delegation_payload(&controller.did(), &device.did(), now - 60, now - 60 + lasts,
                                                            &["dsip.signaling", "dsip.media.interactive"], None);
    (controller.did(), device, sign(&payload, &controller, &controller.kid()))
}

fn relay(delegation_lifetime: DelegationLifetime) -> RelayServer {
    let cfg = RelayConfig { serve_uris: vec![HERE.to_string()], delegation_lifetime, ..RelayConfig::default() };
    let relay = RelayServer::new(KeyPair::generate(), StaticResolver::default(), cfg);
    relay.spawn_clock();
    relay
}

fn hello((identity, device, delegation): &(String, KeyPair, Envelope)) -> String {
    let now = now_s();
    let p = json!({
        "dsip": version_block(&Supported::all_known(), &[]),
        "type": "hello", "id": Ulid::generate().as_str(), "from": device.did(), "on_behalf_of": identity, "uri": HERE,
        "bindings": ["ws/2.0"], "issued_at": now, "expires_at": now + 30,
    });
    sign_bytes(&serde_json::to_vec(&p).unwrap(), device, &device.kid(), vec![delegation.clone()]).frame()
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
async fn a_relay_refuses_a_hello_under_a_delegation_that_lasts_too_long() {
    let required = relay(DelegationLifetime::Required);
    assert_eq!(RelayConfig::default().delegation_lifetime, DelegationLifetime::Required, "the default is the rule");
    let at_the_cap = device(1, DELEGATION_MAX_LIFETIME_S);
    assert_eq!(say(&required, &hello(&at_the_cap)).await.expect("30 days: bound")["type"], "hello");
    let over = device(2, DELEGATION_MAX_LIFETIME_S + 1);
    assert_eq!(say(&required, &hello(&over)).await.unwrap_err(), "transport.hello-rejected: delegation-invalid");
    let a_year = device(3, 365 * 86_400);
    assert_eq!(say(&required, &hello(&a_year)).await.unwrap_err(), "transport.hello-rejected: delegation-invalid");
}

#[tokio::test]
async fn a_relay_in_transition_binds_a_device_whose_delegation_lasts_a_year() {
    let optional = relay(DelegationLifetime::Optional);
    let a_year = device(3, 365 * 86_400);
    let answer = say(&optional, &hello(&a_year)).await.expect("optional: judged as before the rule");
    assert_eq!((answer["type"].as_str(), answer["from"].as_str()), (Some("hello"), Some(optional.did())));
    // one within the bound binds as ever
    assert!(say(&optional, &hello(&device(1, DELEGATION_MAX_LIFETIME_S))).await.is_ok());
    // and the rest of §7.4 holds: a delegation without `dsip.signaling` binds nothing
    let now = now_s();
    let (controller, key) = (KeyPair::from_seed([9; 32]), KeyPair::from_seed([109; 32]));
    let p = dsip_core::delegation::delegation_payload(&controller.did(), &key.did(), now - 60, now + 365 * 86_400, &["dsip.media.interactive"], None);
    let no_signaling = (controller.did(), key, sign(&p, &controller, &controller.kid()));
    assert_eq!(say(&optional, &hello(&no_signaling)).await.unwrap_err(), "transport.hello-rejected: delegation-capability");
}
