//! How long a device's access to its mailbox lasts: as long as the delegation it bound with. At that delegation's
//! `expires_at` the mailbox closes the device's binding; a device that says `hello` again on the connection, with a
//! delegation that lasts longer, stays bound and served.
//!
//! Spec: M§4.3 (a device's access lasts as long as the delegation it bound with), §7.4 "What a delegation made lasts
//! as long as the delegation" (2.0, spec-gap 234), §13.2 (a `hello` on an established connection replaces the prior
//! binding).
//! Impl (DSIP spec-gap 234): a `hello` on a bound connection is taken for the same device and identity only.

use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use serde_json::{json, Value};
use tokio::io::DuplexStream;
use tokio_tungstenite::tungstenite::Message as WsMessage;
use tokio_tungstenite::WebSocketStream;

use dsip_core::envelope::{sign, sign_bytes, Envelope};
use dsip_core::keys::KeyPair;
use dsip_core::version::Supported;
use dsip_mailbox::{wire, MailboxConfig, MailboxServer};
use dsip_transport::now_s;

const HERE: &str = "wss://mailbox-a.test:9443/dsip";

type Ws = WebSocketStream<DuplexStream>;

struct Keys {
    identity: KeyPair,
    device: KeyPair,
}

impl Keys {
    fn new() -> Keys {
        Keys { identity: KeyPair::generate(), device: KeyPair::generate() }
    }

    /// The delegation the identity issues the device, from a minute ago until `left` seconds from now.
    fn delegation(&self, left: i64) -> Envelope {
        let now = now_s();
        let p = dsip_core::delegation::delegation_payload(&self.identity.did(), &self.device.did(), now - 60, now + left,
            &["dsip.signaling", "dsip.messaging"], Some(&self.device.mls_public()));
        sign(&p, &self.identity, &self.identity.kid())
    }

    /// A client `hello` presenting a delegation with `left` seconds to go: its id and its frame.
    fn hello(&self, left: i64) -> (String, String) {
        let now = now_s();
        let id = wire::new_id(now);
        let p = json!({
            "dsip": dsip_core::version::version_block(&Supported::all_known(), &[]),
            "type": "hello", "id": id, "from": self.device.did(), "on_behalf_of": self.identity.did(), "uri": HERE,
            "bindings": ["ws/2.0"], "issued_at": now, "expires_at": now + 30,
        });
        (id, sign_bytes(&serde_json::to_vec(&p).unwrap(), &self.device, &self.device.kid(), vec![self.delegation(left)]).frame())
    }
}

fn mailbox(name: &str) -> (MailboxServer, std::path::PathBuf) {
    let dir = std::env::temp_dir().join(format!("dsip-mailbox-delegation-binding-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let mut cfg = MailboxConfig::new(dir.clone(), "https://mailbox.invalid/blobs".into());
    cfg.serve_any = Some(8);
    cfg.serve_uris = vec![HERE.to_string()];
    let server = MailboxServer::open(cfg).unwrap();
    server.spawn_tasks();
    (server, dir)
}

async fn connect(server: &MailboxServer) -> Ws {
    let (ours, theirs) = tokio::io::duplex(1 << 17);
    let s = server.clone();
    tokio::spawn(async move {
        let _ = s.accept(theirs).await;
    });
    tokio_tungstenite::client_async("ws://mailbox.test/dsip", ours).await.unwrap().0
}

/// The payload of the next text frame within `wait`; `Err("closed")` when the mailbox closed the connection first,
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

async fn bind(server: &MailboxServer, k: &Keys, left: i64) -> Ws {
    let mut ws = connect(server).await;
    let (id, frame) = k.hello(left);
    ws.send(WsMessage::Text(frame.into())).await.unwrap();
    let answer = next(&mut ws, Duration::from_secs(10)).await.expect("the mailbox's hello");
    assert_eq!((answer["type"].as_str(), answer["in_reply_to"].as_str()), (Some("hello"), Some(id.as_str())));
    ws
}

/// Send a `sync` and return its answer.
async fn sync(ws: &mut Ws, k: &Keys, server: &MailboxServer, live: bool) -> Result<Value, &'static str> {
    let env = wire::message(&k.device, "sync", server.did(), now_s(), wire::TTL_S, json!({"since": null, "live": live}));
    ws.send(WsMessage::Text(env.frame().into())).await.unwrap();
    next(ws, Duration::from_secs(10)).await
}

#[tokio::test]
async fn a_mailbox_binding_ends_when_its_delegation_does() {
    let (server, dir) = mailbox("ends");
    let (short, long) = (Keys::new(), Keys::new());
    let mut a = bind(&server, &short, 3).await;
    assert_eq!(sync(&mut a, &short, &server, true).await.expect("served")["type"], "items", "the identity enrols and is served");
    let mut b = bind(&server, &long, 3_600).await;
    assert_eq!(sync(&mut b, &long, &server, true).await.expect("served")["type"], "items");
    // at the delegation's expires_at (within a tick of it) the mailbox closes the binding
    assert_eq!(next(&mut a, Duration::from_secs(10)).await, Err("closed"), "the binding outlasted its delegation");
    assert_eq!(next(&mut b, Duration::from_secs(1)).await, Err("nothing"), "another identity's device is untouched");
    assert_eq!(sync(&mut b, &long, &server, false).await.expect("served")["type"], "items");
    // bound again with a delegation that verifies, the device is served: its registration stayed
    let mut again = bind(&server, &short, 3_600).await;
    assert_eq!(sync(&mut again, &short, &server, true).await.expect("served")["type"], "items");
    let _ = std::fs::remove_dir_all(dir);
}

#[tokio::test]
async fn a_binding_that_never_synced_live_ends_with_its_delegation_too() {
    let (server, dir) = mailbox("not-live");
    let k = Keys::new();
    let mut ws = bind(&server, &k, 3).await;
    assert_eq!(next(&mut ws, Duration::from_secs(10)).await, Err("closed"));
    let _ = std::fs::remove_dir_all(dir);
}

#[tokio::test]
async fn a_hello_said_again_renews_the_binding() {
    let (server, dir) = mailbox("renewed");
    let k = Keys::new();
    let mut ws = bind(&server, &k, 3).await;
    assert_eq!(sync(&mut ws, &k, &server, true).await.expect("served")["type"], "items");
    let (id, frame) = k.hello(3_600);
    ws.send(WsMessage::Text(frame.into())).await.unwrap();
    let answer = next(&mut ws, Duration::from_secs(10)).await.expect("the mailbox answers the hello");
    assert_eq!((answer["type"].as_str(), answer["in_reply_to"].as_str()), (Some("hello"), Some(id.as_str())));
    assert!(answer["capabilities"]["mailbox"].is_object(), "{answer}");
    // past the first delegation's end the binding is still there, and the device is served
    assert_eq!(next(&mut ws, Duration::from_secs(7)).await, Err("nothing"), "the binding ended with the delegation it had replaced");
    assert_eq!(sync(&mut ws, &k, &server, true).await.expect("served")["type"], "items");
    // a hello for another identity is refused on this connection, and changes nothing
    let other = Keys { identity: KeyPair::generate(), device: KeyPair::from_secret(&k.device.secret()) };
    let (id, frame) = other.hello(3_600);
    ws.send(WsMessage::Text(frame.into())).await.unwrap();
    let answer = next(&mut ws, Duration::from_secs(10)).await.expect("an answer");
    assert_eq!((answer["type"].as_str(), answer["reason"].as_str(), answer["in_reply_to"].as_str()), (Some("error"), Some("transport.hello-rejected"), Some(id.as_str())));
    assert_eq!(sync(&mut ws, &k, &server, false).await.expect("served")["type"], "items");
    let _ = std::fs::remove_dir_all(dir);
}
