//! Whom a `hello` and a request are for, at a mailbox: a client `hello` is accepted only at a URI the mailbox serves
//! and with no `to` but its own DID, and an owner operation addressed to another mailbox is refused.
//!
//! Spec: §13.2 and §20.5 (a client `hello` names the URI it was sent to; 2.0, spec-gap 219), M§4.3, §10.2 ("Addressed
//! to the receiver": `transport.misdirected`).

use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use serde_json::{json, Value};
use tokio_tungstenite::tungstenite::Message as WsMessage;

use dsip_core::did::StaticResolver;
use dsip_core::envelope::{sign, sign_bytes, Envelope};
use dsip_core::hello_uri::HelloUriMode;
use dsip_core::keys::KeyPair;
use dsip_core::version::Supported;
use dsip_mailbox::{wire, MailboxConfig, MailboxServer};
use dsip_transport::conn::{ConnectParams, Connection};
use dsip_transport::now_s;
use dsip_transport::verify::SeenIds;

const HERE: &str = "wss://mailbox-a.test:9443/dsip";
const ELSEWHERE: &str = "wss://mailbox-b.test:9443/dsip";

struct Keys {
    identity: KeyPair,
    device: KeyPair,
    delegation: Envelope,
}

fn keys() -> Keys {
    let (identity, device) = (KeyPair::generate(), KeyPair::generate());
    let now = now_s();
    let p = dsip_core::delegation::delegation_payload(&identity.did(), &device.did(), now - 60, now + 86_400,
        &["dsip.signaling", "dsip.messaging"], Some(&device.mls_public()));
    let delegation = sign(&p, &identity, &identity.kid());
    Keys { identity, device, delegation }
}

/// A mailbox with its own state directory under `dir`, serving `uris`.
fn mailbox(dir: &std::path::Path, name: &str, uris: &[&str], hello_uri: HelloUriMode) -> MailboxServer {
    let mut cfg = MailboxConfig::new(dir.join(name), "https://mailbox.invalid/blobs".into());
    cfg.serve_any = Some(8);
    cfg.serve_uris = uris.iter().map(|u| u.to_string()).collect();
    cfg.hello_uri = hello_uri;
    MailboxServer::open(cfg).unwrap()
}

fn dir(test: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("dsip-mailbox-audience-{test}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    dir
}

fn pipe(server: &MailboxServer) -> tokio::io::DuplexStream {
    let (ours, theirs) = tokio::io::duplex(1 << 17);
    let s = server.clone();
    tokio::spawn(async move {
        let _ = s.accept(theirs).await;
    });
    ours
}

async fn bind(server: &MailboxServer, k: &Keys, url: &str) -> dsip_transport::Result<Connection> {
    let params = ConnectParams {
        url: url.into(),
        tls: None,
        device: &k.device,
        on_behalf_of: Some(k.identity.did()),
        delegations: vec![k.delegation.clone()],
        revocations: vec![],
        supported: Supported::all_known(),
    };
    Connection::over(pipe(server), &params, &StaticResolver::default(), &mut SeenIds::default()).await
}

fn payload(frame: &str) -> Value {
    let env = Envelope::from_frame(frame).unwrap();
    serde_json::from_slice(&dsip_core::b64::decode(&env.payload).unwrap()).unwrap()
}

/// A client `hello` from `k`, with `uri` and `to` as given.
fn hello(k: &Keys, uri: Option<&str>, to: Option<&str>) -> String {
    let now = now_s();
    let mut p = json!({
        "dsip": dsip_core::version::version_block(&Supported::all_known(), &[]),
        "type": "hello", "id": wire::new_id(now), "from": k.device.did(), "on_behalf_of": k.identity.did(),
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

/// Open a connection to `server` and send `frame` first: the payload of its answer.
async fn say(server: &MailboxServer, frame: &str) -> Value {
    let (mut ws, _) = tokio_tungstenite::client_async("ws://mailbox.test/dsip", pipe(server)).await.unwrap();
    ws.send(WsMessage::Text(frame.to_string().into())).await.unwrap();
    match tokio::time::timeout(Duration::from_secs(10), ws.next()).await.expect("answered") {
        Some(Ok(WsMessage::Text(t))) => payload(&t),
        other => panic!("no answer to the hello: {other:?}"),
    }
}

/// `(type, reason, detail)` of an answer.
fn answer(p: &Value) -> (&str, &str, &str) {
    let s = |k: &str| p[k].as_str().unwrap_or("");
    (s("type"), s("reason"), s("detail"))
}

#[tokio::test]
async fn a_hello_sent_to_one_mailbox_is_refused_at_another() {
    let dir = dir("hello");
    let (a, b) = (mailbox(&dir, "a", &[HERE], HelloUriMode::Required), mailbox(&dir, "b", &[ELSEWHERE], HelloUriMode::Required));
    let alice = keys();
    let frame = hello(&alice, Some(HERE), None);
    let taken = say(&a, &frame).await;
    assert_eq!((answer(&taken).0, taken["from"].as_str()), ("hello", Some(a.did())));
    // the same signed hello, shown to a mailbox that serves another URI
    assert_eq!(answer(&say(&b, &frame).await), ("error", "transport.hello-rejected", "hello-uri-not-served"));
    // the client's own dial names the URL it was given: a query is not part of it
    assert!(bind(&a, &alice, &format!("{HERE}?device=1")).await.is_ok());
    assert!(bind(&b, &alice, HERE).await.is_err());
    // a hello that names a server in `to` names this one
    assert_eq!(answer(&say(&a, &hello(&alice, Some(HERE), Some(a.did()))).await).0, "hello");
    assert_eq!(answer(&say(&a, &hello(&alice, Some(HERE), Some(b.did()))).await), ("error", "transport.hello-rejected", "misdirected"));
    let _ = std::fs::remove_dir_all(dir);
}

#[tokio::test]
async fn a_hello_with_no_uri_is_refused_unless_the_mailbox_is_in_transition() {
    let dir = dir("transition");
    let alice = keys();
    let required = mailbox(&dir, "required", &[HERE], HelloUriMode::Required);
    assert_eq!(answer(&say(&required, &hello(&alice, None, None)).await), ("error", "transport.hello-rejected", "hello-uri-not-served"));
    let optional = mailbox(&dir, "optional", &[HERE], HelloUriMode::Optional);
    assert_eq!(answer(&say(&optional, &hello(&alice, None, None)).await).0, "hello");
    // a uri that is carried is checked in either mode
    assert_eq!(answer(&say(&optional, &hello(&alice, Some(ELSEWHERE), None)).await), ("error", "transport.hello-rejected", "hello-uri-not-served"));
    // Impl (DSIP spec-gap 219): with no URI configured there is nothing to compare with, and a uri is still asked for
    let unconfigured = mailbox(&dir, "unconfigured", &[], HelloUriMode::Required);
    assert_eq!(answer(&say(&unconfigured, &hello(&alice, Some(ELSEWHERE), None)).await).0, "hello");
    assert_eq!(answer(&say(&unconfigured, &hello(&alice, None, None)).await).1, "transport.hello-rejected");
    let _ = std::fs::remove_dir_all(dir);
}

/// Send `kind` with `fields` from `k`'s device, addressed to `to`; the mailbox's answer to it.
async fn ask(conn: &mut Connection, k: &Keys, to: &str, kind: &str, fields: Value) -> Value {
    let env = wire::message(&k.device, kind, to, now_s(), wire::TTL_S, fields);
    let id = wire::payload_of(&env).unwrap()["id"].as_str().unwrap().to_string();
    conn.send(&env).await.unwrap();
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            let p = payload(&conn.recv().await.unwrap().expect("open"));
            if p["in_reply_to"] == id {
                return p;
            }
        }
    })
    .await
    .expect("answered")
}

#[tokio::test]
async fn an_owner_operation_addressed_to_another_mailbox_is_refused() {
    let dir = dir("config");
    let (a, b) = (mailbox(&dir, "a", &[HERE], HelloUriMode::Required), mailbox(&dir, "b", &[ELSEWHERE], HelloUriMode::Required));
    let alice = keys();
    let mut conn = bind(&a, &alice, HERE).await.expect("bound");
    let config = json!({"subject": alice.identity.did()});

    let refused = ask(&mut conn, &alice, b.did(), "mailbox-config", config.clone()).await;
    assert_eq!(answer(&refused), ("error", "transport.misdirected", "misdirected"));
    assert_eq!(refused["from"], a.did());
    // a sync for another mailbox is not this one's to answer either
    let refused = ask(&mut conn, &alice, b.did(), "sync", json!({})).await;
    assert_eq!(answer(&refused).1, "transport.misdirected");

    // addressed to this mailbox, the same operation is its own to decide
    let taken = ask(&mut conn, &alice, a.did(), "mailbox-config", config).await;
    assert_ne!(answer(&taken).1, "transport.misdirected", "{taken}");
    assert_eq!(answer(&taken).0, "accepted", "{taken}");
    let _ = std::fs::remove_dir_all(dir);
}
