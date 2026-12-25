//! Whom a `hello` and a request are for: a relay accepts a client `hello` only at a URI it serves and with no `to`
//! but its own DID, acts only on requests addressed to it, and goes on routing what is addressed to others.
//!
//! Spec: §13.2 and §20.5 (a client `hello` names the URI it was sent to; 2.0, spec-gap 219), §10.2 ("Addressed to
//! the receiver": `transport.misdirected`), §13.3 (routing).

use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use serde_json::{json, Value};
use tokio_tungstenite::tungstenite::Message as WsMessage;

use dsip_core::did::StaticResolver;
use dsip_core::envelope::{sign, sign_bytes, Envelope};
use dsip_core::hello_uri::HelloUriMode;
use dsip_core::keys::KeyPair;
use dsip_core::ulid::Ulid;
use dsip_core::version::{version_block, Supported};
use dsip_endpoint::{AnswerPolicy, CallOut, Calls, CallsConfig, Core, CoreConfig, CoreEvent, IdentityKeys, Invite};
use dsip_relay::{RelayConfig, RelayServer};
use dsip_session::SessionState;
use dsip_transport::conn::{ConnectParams, Connection};
use dsip_transport::now_s;
use dsip_transport::verify::SeenIds;

const HERE: &str = "wss://relay-a.test/dsip";
const ELSEWHERE: &str = "wss://relay-b.test/dsip";

fn keys(seed: u8, name: &str) -> IdentityKeys {
    let now = now_s();
    let controller = KeyPair::from_seed([seed; 32]);
    let device = KeyPair::from_seed([seed.wrapping_add(100); 32]);
    let payload = dsip_core::delegation::delegation_payload(&controller.did(), &device.did(), now - 60, now + 86_400,
                                                            &["dsip.signaling", "dsip.media.interactive"], Some(&device.mls_public()));
    IdentityKeys { identity: controller.did(), delegation: sign(&payload, &controller, &controller.kid()), device, display_name: name.into() }
}

fn relay(uris: &[&str], hello_uri: HelloUriMode) -> RelayServer {
    let cfg = RelayConfig { serve_uris: uris.iter().map(|u| u.to_string()).collect(), hello_uri, ..RelayConfig::default() };
    let relay = RelayServer::new(KeyPair::generate(), StaticResolver::default(), cfg);
    relay.spawn_clock();
    relay
}

/// A client `hello` from `k`, with `uri` and `to` as given.
fn hello(k: &IdentityKeys, uri: Option<&str>, to: Option<&str>) -> String {
    let now = now_s();
    let mut p = json!({
        "dsip": version_block(&Supported::all_known(), &[]),
        "type": "hello", "id": Ulid::generate().as_str(), "from": k.device.did(), "on_behalf_of": k.identity,
        "bindings": ["ws/2.0"], "issued_at": now, "expires_at": now + 30,
    });
    if let Some(uri) = uri {
        p["uri"] = uri.into();
    }
    if let Some(to) = to {
        p["to"] = to.into();
    }
    sign_bytes(&serde_json::to_vec(&p).unwrap(), &k.device, &k.device.kid(), vec![k.delegation.clone()]).frame()
}

fn payload(frame: &str) -> Value {
    let env = Envelope::from_frame(frame).unwrap();
    serde_json::from_slice(&dsip_core::b64::decode(&env.payload).unwrap()).unwrap()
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
        Some(Ok(WsMessage::Text(t))) => Ok(payload(&t)),
        Some(Ok(WsMessage::Close(Some(c)))) => Err(c.reason.to_string()),
        other => Err(format!("{other:?}")),
    }
}

#[tokio::test]
async fn a_hello_sent_to_one_relay_is_refused_at_another() {
    let (a, b) = (relay(&[HERE], HelloUriMode::Required), relay(&[ELSEWHERE], HelloUriMode::Required));
    let alice = keys(1, "Alice");
    let frame = hello(&alice, Some(HERE), None);
    let answer = say(&a, &frame).await.expect("the relay it names takes it");
    assert_eq!(answer["type"], "hello");
    assert_eq!(answer["from"], a.did());
    assert!(answer.get("uri").is_none(), "the server's hello names no uri (§13.2)");
    // the same signed hello, shown to a relay that serves another URI
    assert_eq!(say(&b, &frame).await.unwrap_err(), "transport.hello-rejected: hello-uri-not-served");
    // host case and the default port are not a difference; the path is
    assert!(say(&a, &hello(&alice, Some("wss://RELAY-A.test:443/dsip"), None)).await.is_ok());
    assert_eq!(say(&a, &hello(&alice, Some("wss://relay-a.test/other"), None)).await.unwrap_err(), "transport.hello-rejected: hello-uri-not-served");
}

#[tokio::test]
async fn a_hello_with_no_uri_is_refused_unless_the_relay_is_in_transition() {
    let alice = keys(1, "Alice");
    let required = relay(&[HERE], HelloUriMode::Required);
    assert_eq!(say(&required, &hello(&alice, None, None)).await.unwrap_err(), "transport.hello-rejected: schema-invalid");
    let optional = relay(&[HERE], HelloUriMode::Optional);
    assert_eq!(say(&optional, &hello(&alice, None, None)).await.expect("optional: taken")["type"], "hello");
    // a uri that is carried is checked in either mode
    assert!(say(&optional, &hello(&alice, Some(HERE), None)).await.is_ok());
    assert_eq!(say(&optional, &hello(&alice, Some(ELSEWHERE), None)).await.unwrap_err(), "transport.hello-rejected: hello-uri-not-served");
}

#[tokio::test]
async fn a_relay_with_no_served_uri_takes_any_uri_and_still_asks_for_one() {
    // Impl (DSIP spec-gap 219): nothing configured, nothing to compare with
    let unconfigured = relay(&[], HelloUriMode::Required);
    let alice = keys(1, "Alice");
    assert!(say(&unconfigured, &hello(&alice, Some(ELSEWHERE), None)).await.is_ok());
    assert_eq!(say(&unconfigured, &hello(&alice, None, None)).await.unwrap_err(), "transport.hello-rejected: schema-invalid");
}

#[tokio::test]
async fn a_hello_that_names_a_server_names_this_one() {
    let (a, b) = (relay(&[HERE], HelloUriMode::Required), relay(&[HERE], HelloUriMode::Required));
    let alice = keys(1, "Alice");
    assert!(say(&a, &hello(&alice, Some(HERE), Some(a.did()))).await.is_ok());
    assert_eq!(say(&a, &hello(&alice, Some(HERE), Some(b.did()))).await.unwrap_err(), "transport.hello-rejected: misdirected");
}

/// One device bound to `relay` at [`HERE`].
struct Device {
    core: Core,
    calls: Calls,
    conn: Connection,
}

impl Device {
    async fn bind(relay: &RelayServer, k: IdentityKeys, answer: AnswerPolicy) -> Device {
        let (ours, theirs) = tokio::io::duplex(1 << 17);
        let r = relay.clone();
        let name = k.display_name.clone();
        tokio::spawn(async move {
            let _ = r.accept(theirs, &name).await;
        });
        let params = ConnectParams {
            url: HERE.into(),
            tls: None,
            device: &k.device,
            on_behalf_of: Some(k.identity.clone()),
            delegations: vec![k.delegation.clone()],
            revocations: vec![],
            supported: Supported::all_known(),
        };
        let conn = Connection::over(ours, &params, &StaticResolver::default(), &mut SeenIds::default()).await.expect("bound");
        let mut core = Core::new(k, CoreConfig::default(), StaticResolver::default(), now_s());
        core.set_video(false);
        Device { core, calls: Calls::new(CallsConfig { media: false, answer, ..CallsConfig::default() }), conn }
    }

    async fn act(&mut self, out: Vec<CallOut>) {
        for o in out {
            if let CallOut::Core(CoreEvent::Send { frame, .. }) = o {
                self.conn.send(&Envelope::from_frame(&frame).unwrap()).await.unwrap();
            }
        }
    }

    async fn until(&mut self, session: &str, state: SessionState) {
        tokio::time::timeout(Duration::from_secs(10), async {
            while self.core.endpoint().session(session).map(|s| s.state) != Some(state) {
                let frame = self.conn.recv().await.unwrap().expect("open");
                let ev = self.core.inbound(&frame, now_s()).unwrap();
                let out = self.calls.observe(&mut self.core, ev, now_s()).unwrap();
                self.act(out).await;
            }
        })
        .await
        .unwrap_or_else(|_| panic!("{session} never reached {state:?}"));
    }

    /// Send a `subscribe` to `target`'s presence addressed to `to`; the relay's answer to it.
    async fn subscribe(&mut self, to: &str, target: &str) -> Value {
        let p = json!({
            "dsip": {"core": "2.0", "min_core": "2.0", "profiles": ["verified-broadcast/1.0"], "extensions": [], "critical": []},
            "type": "subscribe", "to": to, "target": target, "events": ["presence"], "expires_in": 600,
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
async fn the_relay_acts_on_what_is_addressed_to_it_and_routes_the_rest() {
    let (here, other) = (relay(&[HERE], HelloUriMode::Required), relay(&[ELSEWHERE], HelloUriMode::Required));
    let mut alice = Device::bind(&here, keys(1, "Alice"), AnswerPolicy::Ring).await;
    let mut bob = Device::bind(&here, keys(2, "Bob"), AnswerPolicy::Accept).await;
    let me = alice.core.keys().identity.clone();

    // a subscribe for the authority at another relay: this one does not act on it
    let refused = alice.subscribe(other.did(), &me).await;
    assert_eq!(refused["type"], "error");
    assert_eq!(refused["reason"], "transport.misdirected");
    assert_eq!(refused["from"], here.did());
    // the same request addressed to this relay is its own to answer (own presence: admitted, P§6)
    let taken = alice.subscribe(here.did(), &me).await;
    assert_ne!(taken["reason"], "transport.misdirected", "{taken}");
    assert_eq!(taken["type"], "notify", "{taken}");

    // an invite is addressed to Bob, not to the relay, and is routed as before
    let to = bob.core.keys().identity.clone();
    let (sid, out) = alice.calls.place(&mut alice.core, &to, Invite { clear_without_key: true, ..Default::default() }, now_s()).unwrap();
    alice.act(out).await;
    bob.until(&sid, SessionState::Active).await;
    alice.until(&sid, SessionState::Active).await;
}
