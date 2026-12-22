//! What a relay, as a target's authority, answers a `subscribe` by the classes its `events` names.
//!
//! Spec: §9.3 (a class the authority does not serve contributes nothing; a `subscribe` is admitted only when it names a
//! served class and every served class named admits it by its own rule; otherwise the uniform `reject`; one body per
//! subscription; DSIP spec-gap 238), P§6 (a subject's own devices watch its presence).

use std::time::Duration;

use serde_json::{json, Value};

use dsip_core::did::StaticResolver;
use dsip_core::envelope::{sign, Envelope};
use dsip_core::keys::KeyPair;
use dsip_core::version::Supported;
use dsip_endpoint::{Core, CoreConfig, IdentityKeys};
use dsip_relay::{RelayConfig, RelayServer};
use dsip_transport::conn::{ConnectParams, Connection};
use dsip_transport::now_s;
use dsip_transport::verify::SeenIds;

fn keys(seed: u8, name: &str) -> IdentityKeys {
    let now = now_s();
    let controller = KeyPair::from_seed([seed; 32]);
    let device = KeyPair::from_seed([seed.wrapping_add(100); 32]);
    let payload = dsip_core::delegation::delegation_payload(&controller.did(), &device.did(), now - 60, now + 86_400,
                                                            &["dsip.signaling", "dsip.media.interactive"], Some(&device.mls_public()));
    IdentityKeys { identity: controller.did(), delegation: sign(&payload, &controller, &controller.kid()), device, display_name: name.into() }
}

fn payload(frame: &str) -> Value {
    let env = Envelope::from_frame(frame).unwrap();
    serde_json::from_slice(&dsip_core::b64::decode(&env.payload).unwrap()).unwrap()
}

/// One device bound to the relay.
struct Device {
    core: Core,
    conn: Connection,
}

impl Device {
    async fn bind(relay: &RelayServer, k: IdentityKeys) -> Device {
        let (ours, theirs) = tokio::io::duplex(1 << 17);
        let r = relay.clone();
        let name = k.display_name.clone();
        tokio::spawn(async move {
            let _ = r.accept(theirs, &name).await;
        });
        let params = ConnectParams {
            url: "wss://relay.test/dsip".into(),
            tls: None,
            device: &k.device,
            on_behalf_of: Some(k.identity.clone()),
            delegations: vec![k.delegation.clone()],
            revocations: vec![],
            supported: Supported::all_known(),
        };
        let conn = Connection::over(ours, &params, &StaticResolver::default(), &mut SeenIds::default()).await.expect("bound");
        Device { core: Core::new(k, CoreConfig::default(), StaticResolver::default(), now_s()), conn }
    }

    /// Send a `subscribe` to `target` naming `events`; the relay's answer to it.
    async fn subscribe(&mut self, to: &str, target: &str, events: &[&str]) -> Value {
        let p = json!({
            "dsip": {"core": "2.0", "min_core": "2.0", "profiles": ["verified-broadcast/1.0"], "extensions": [], "critical": []},
            "type": "subscribe", "to": to, "target": target, "events": events, "expires_in": 600,
        });
        let frame = self.core.sign_payload(p, now_s(), 30).unwrap();
        let id = payload(&frame)["id"].clone();
        self.conn.send(&Envelope::from_frame(&frame).unwrap()).await.unwrap();
        tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                let p = payload(&self.conn.recv().await.unwrap().expect("open"));
                if p["in_reply_to"] == id || p["subscription"] == id || p["session"] == id {
                    return p;
                }
            }
        })
        .await
        .expect("answered")
    }
}

#[tokio::test]
async fn a_subscribe_is_answered_by_the_served_classes_it_names() {
    let relay = RelayServer::new(KeyPair::generate(), StaticResolver::default(), RelayConfig::default());
    relay.spawn_clock();
    let mut alice = Device::bind(&relay, keys(1, "Alice")).await;
    let (here, me) = (relay.did().to_string(), alice.core.keys().identity.clone());

    // a class this relay does not serve admits nothing, even for the subject's own device: the uniform reject
    let unserved = alice.subscribe(&here, &me, &["x-example"]).await;
    assert_eq!((unserved["type"].as_str(), unserved["reason"].as_str()), (Some("reject"), Some("policy.blocked")), "{unserved}");
    // and it is the answer for a target the relay has never seen
    let nobody = alice.subscribe(&here, &KeyPair::from_seed([9; 32]).did(), &["x-example"]).await;
    assert_eq!((nobody["type"].as_str(), nobody["reason"].as_str()), (Some("reject"), Some("policy.blocked")), "{nobody}");

    // beside a served class it contributes nothing: presence admits by its own rule and gives the body
    let beside = alice.subscribe(&here, &me, &["presence", "x-example"]).await;
    assert_eq!((beside["type"].as_str(), beside["state"].as_str(), beside["seq"].as_i64()), (Some("notify"), Some("active"), Some(1)), "{beside}");
    assert_eq!(beside["body"]["event"], "presence");

    // every served class named admits by its own rule: the identity is no published stream, so publication refuses
    let both = alice.subscribe(&here, &me, &["presence", "publication"]).await;
    assert_eq!((both["type"].as_str(), both["reason"].as_str()), (Some("reject"), Some("policy.blocked")), "{both}");
}
