//! A sleeping device woken when an item is stored for its identity, end to end in one process: a push gateway over
//! HTTPS with a recording provider, a mailbox that wakes, Bob's device enrolling, registering and going away, Alice's
//! introductions arriving for him. A device registered `callers: granted` sleeps through an introduction and through a
//! grant that answers none its owner sent.
//!
//! Spec: W§4.2 (`wake-register` at a mailbox; spec-gap 176: an owner operation, M§4.1), W§4.4 (the `wake`
//! capability), W§5.1 (`message`: not while bound, at most one per W-Coalesce; "Whose call", 2.0,
//! spec-gap 242), W§5.3 (what the gateway forwards).

use std::sync::Arc;
use std::time::Duration;

use dsip_core::did::StaticResolver;
use dsip_core::envelope::{encode_payload, sign, sign_bytes, Envelope};
use dsip_core::keys::KeyPair;
use dsip_core::version::Supported;
use dsip_mailbox::{wire, MailboxConfig, MailboxServer};
use dsip_push::providers::Recorder;
use dsip_push::{Gateway, GatewayConfig, Limits, Provider};
use dsip_transport::conn::{ConnectParams, Connection};
use dsip_transport::liveness::LivenessConfig;
use dsip_transport::now_s;
use dsip_transport::verify::SeenIds;
use dsip_transport::wake::{Answer, WakeClient};
use dsip_transport::waker::WakeConfig;
use serde_json::{json, Value};

struct Keys {
    identity: KeyPair,
    device: KeyPair,
    delegation: Envelope,
}

fn keys() -> Keys {
    let (identity, device) = (KeyPair::generate(), KeyPair::generate());
    let now = now_s();
    let p = dsip_core::delegation::delegation_payload(&identity.did(), &device.did(), now - 60, now + 86_400, &["dsip.signaling", "dsip.messaging"], Some(&device.mls_public()));
    let delegation = sign(&p, &identity, &identity.kid());
    Keys { identity, device, delegation }
}

async fn bind(server: &MailboxServer, k: &Keys) -> Connection {
    let (ours, theirs) = tokio::io::duplex(1 << 17);
    let s = server.clone();
    tokio::spawn(async move {
        let _ = s.accept(theirs).await;
    });
    let params = ConnectParams {
        url: "wss://mailbox.invalid/dsip".into(),
        tls: None,
        device: &k.device,
        on_behalf_of: Some(k.identity.did()),
        delegations: vec![k.delegation.clone()],
        revocations: vec![],
        supported: Supported::all_known(),
    };
    Connection::over(ours, &params, &StaticResolver::default(), &mut SeenIds::default()).await.expect("bound")
}

fn payload(frame: &str) -> Value {
    let env = Envelope::from_frame(frame).unwrap();
    serde_json::from_slice(&dsip_core::b64::decode(&env.payload).unwrap()).unwrap()
}

/// The answer to the request `id`.
async fn answer(conn: &mut Connection, id: &str) -> Value {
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

struct World {
    server: MailboxServer,
    recorder: Recorder,
    client: WakeClient,
    gateway: String,
    dir: std::path::PathBuf,
}

async fn world(tag: &str, cfg: impl FnOnce(&mut MailboxConfig)) -> World {
    let dir = std::env::temp_dir().join(format!("dsip-mailbox-wake-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let (cert, key) = dsip_transport::tls::ensure_self_signed(&dir, &["localhost".into(), "127.0.0.1".into()]).unwrap();
    let tcp = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = tcp.local_addr().unwrap().port();
    let did = format!("did:web:localhost%3A{port}");
    let endpoint = format!("https://localhost:{port}/wake");
    let recorder = Recorder::default();
    let providers: std::collections::HashMap<String, Arc<dyn Provider>> = [("fcm".to_string(), Arc::new(recorder.clone()) as Arc<dyn Provider>)].into();
    let gateway = Arc::new(Gateway::new(GatewayConfig {
        key: KeyPair::generate(),
        did: did.clone(),
        handle_key: rand::random(),
        apps: vec![("fcm".into(), "dsip-test".into())],
        providers,
        resolver: StaticResolver::default(),
        web: None,
        limits: Limits::default(),
        wakers: None,
        delegation_lifetime: Default::default(),
        ended: None,
        revocations: Some(Arc::new(dsip_push::Revocations::open(&dir.join("revoked.redb")).unwrap())),
    }));
    let mut docs = StaticResolver::default();
    docs.insert(gateway.document(&endpoint));
    let acceptor = dsip_transport::tls::acceptor(&cert, &key).unwrap();
    let ep = endpoint.clone();
    tokio::spawn(async move { dsip_push::server::serve(gateway, &ep, tcp, acceptor).await });
    let client = WakeClient::new(Arc::new(docs)).with_ca(&std::fs::read(&cert).unwrap()).unwrap();
    let mut c = MailboxConfig::new(dir.join("mailbox"), "https://mailbox.invalid/blobs".into());
    c.wake = Some(WakeConfig { client: client.clone(), gateways: Some(vec![did.clone()]), store: Some(dir.join("mailbox/wake-registrations.json")) });
    cfg(&mut c);
    let server = MailboxServer::open(c).unwrap();
    server.spawn_tasks();
    World { server, recorder, client, gateway: did, dir }
}

/// `device` enrols `token` at the gateway and sends `wake-register` to the mailbox; returns the mailbox's answer.
async fn register(w: &World, k: &Keys, conn: &mut Connection, token: &str) -> Value {
    register_for(w, k, conn, token, None).await
}

/// [`register`], to be woken for `callers` (W§4.2).
async fn register_for(w: &World, k: &Keys, conn: &mut Connection, token: &str, callers: Option<&str>) -> Value {
    let (wake_key, handle) = enrolled(w, token).await;
    register_handle(w, k, conn, &wake_key, &handle, callers).await
}

/// A wake key and the handle the gateway gave it for `token` (W§3).
async fn enrolled(w: &World, token: &str) -> (KeyPair, String) {
    let wake_key = KeyPair::generate();
    let enrol = dsip_wake::enrol_message(&wake_key.did(), &w.gateway, "fcm", "dsip-test", token, None, now_s());
    let answer_ = w.client.send(&w.gateway, &sign(&enrol, &wake_key, &wake_key.kid())).await.expect("the gateway answered");
    let Answer::Accepted { handle: Some(handle) } = answer_ else { panic!("enrolment refused: {answer_:?}") };
    (wake_key, handle)
}

/// `k`'s device sends `wake-register` for `handle`; the mailbox's answer.
async fn register_handle(w: &World, k: &Keys, conn: &mut Connection, wake_key: &KeyPair, handle: &str, callers: Option<&str>) -> Value {
    let now = now_s();
    let reg = dsip_wake::registration_payload(&wake_key.did(), w.server.did(), &w.gateway, handle, now - 1, now + 86_400);
    let reg = serde_json::to_value(sign(&reg, wake_key, &wake_key.kid())).unwrap();
    let msg = dsip_wake::register_message(&k.device.did(), w.server.did(), &reg, None, None, callers, now);
    let id = msg["id"].as_str().unwrap().to_string();
    conn.send(&sign(&msg, &k.device, &k.device.kid())).await.unwrap();
    answer(conn, &id).await
}

/// Alice introduces herself to Bob through his mailbox (M§14.1): an item stored for Bob's identity. Her purpose is
/// sealed to Bob's key agreement key and the introduction lists `profile-card/1.0` (§19.4), as a device's does: its
/// cap is then 45,056 bytes, where a plain introduction's is 32,768.
async fn introduce(conn: &mut Connection, alice: &Keys, bob: &KeyPair, mailbox: &str) {
    let now = now_s();
    let mut p = json!({"dsip": wire::version_block(), "type": "introduction", "id": wire::new_id(now), "from": alice.identity.did(),
        "to": bob.did(), "identity": {"display_name": "Alice"}, "purpose": "hi", "issued_at": now, "expires_at": now + 86_400});
    dsip_core::profile_card::list_profile_card(&mut p);
    assert!(dsip_messaging::first_contact::seal_introduction(&mut p, "hi", bob.ka_public(), &dsip_core::hpke::fresh_eseed()));
    let bob = &bob.did();
    let e = sign_bytes(&encode_payload(&p), &alice.device, &alice.device.kid(), vec![alice.delegation.clone()]);
    let env = wire::message(&alice.device, "deposit", mailbox, now, wire::TTL_S,
        json!({"class": "introduction", "recipient": bob, "envelope": format!("{}.{}.{}", e.protected, e.payload, e.signature)}));
    let id = wire::payload_of(&env).unwrap()["id"].as_str().unwrap().to_string();
    conn.send(&env).await.unwrap();
    let a = answer(conn, &id).await;
    assert_eq!(a["type"], "accepted", "{a}");
}

/// Wait until the recorder holds `n` pushes, then a little longer to see that no more come.
async fn pushes(rec: &Recorder, n: usize) -> Vec<Value> {
    tokio::time::timeout(Duration::from_secs(10), async {
        while rec.pushes().len() < n {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("{n} pushes never arrived: {:?}", rec.pushes()));
    tokio::time::sleep(Duration::from_millis(300)).await;
    rec.pushes()
}

#[tokio::test]
async fn a_sleeping_device_is_woken_once_a_minute_for_what_is_stored_for_it() {
    let w = world("message", |c| c.serve_any = Some(4)).await;
    let (alice, bob) = (keys(), keys());
    let mut bob_conn = bind(&w.server, &bob).await;
    assert_eq!(bob_conn.relay.capabilities["wake"], json!({"profiles": ["wake/0.1"], "kinds": ["message"]}));
    // the registration is Bob's first owner operation: it enrols him (spec-gap 176)
    let a = register(&w, &bob, &mut bob_conn, "fcm-token-bob").await;
    assert_eq!(a["type"], "wake-accepted", "{a}");

    // stored while Bob is bound: no wake
    let mut alice_conn = bind(&w.server, &alice).await;
    introduce(&mut alice_conn, &alice, &bob.identity, w.server.did()).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(w.recorder.pushes().is_empty(), "{:?}", w.recorder.pushes());

    // asleep: the next item wakes him, the one after it within W-Coalesce does not
    bob_conn.close(tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode::Normal, "asleep").await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    let carol = keys();
    introduce(&mut alice_conn, &carol, &bob.identity, w.server.did()).await;
    let dave = keys();
    introduce(&mut alice_conn, &dave, &bob.identity, w.server.did()).await;
    let p = pushes(&w.recorder, 1).await;
    assert_eq!(p.len(), 1, "coalesced: {p:?}");
    assert_eq!((p[0]["class"].as_str(), p[0]["token"].as_str()), (Some("message"), Some("fcm-token-bob")));
    assert_eq!(p[0]["data"]["dsip-wake"], json!({"kind": "message", "waker": w.server.did()}), "no session, no hint");
    let _ = std::fs::remove_dir_all(&w.dir);
}

/// Found on the public servers: a phone that lost its network without closing its connection stayed bound at its
/// mailbox for weeks, so nothing stored for it woke it (W§5.1: no wake while bound).
#[tokio::test]
async fn a_device_that_vanished_without_closing_is_unbound_as_dead_and_woken() {
    let w = world("vanished", |c| {
        c.serve_any = Some(4);
        c.liveness = LivenessConfig { ping_after: Duration::from_millis(100), dead_after: Duration::from_millis(400) };
    })
    .await;
    let (alice, bob) = (keys(), keys());
    let mut bob_conn = bind(&w.server, &bob).await;
    let a = register(&w, &bob, &mut bob_conn, "fcm-token-bob").await;
    assert_eq!(a["type"], "wake-accepted", "{a}");

    // Bob's connection stays open and says nothing from here on: no frame, no Pong to the mailbox's Pings (§13.2)
    tokio::time::sleep(Duration::from_millis(900)).await;
    let mut alice_conn = bind(&w.server, &alice).await;
    introduce(&mut alice_conn, &alice, &bob.identity, w.server.did()).await;
    let p = pushes(&w.recorder, 1).await;
    assert_eq!((p[0]["class"].as_str(), p[0]["token"].as_str()), (Some("message"), Some("fcm-token-bob")));
    drop(bob_conn);
    let _ = std::fs::remove_dir_all(&w.dir);
}

/// A device that is there answers the mailbox's Pings by reading (§13.2), and stays bound: nothing wakes it.
#[tokio::test]
async fn a_quiet_device_that_answers_pings_stays_bound() {
    let w = world("quiet", |c| {
        c.serve_any = Some(4);
        c.liveness = LivenessConfig { ping_after: Duration::from_millis(100), dead_after: Duration::from_millis(400) };
    })
    .await;
    let (alice, bob) = (keys(), keys());
    let mut bob_conn = bind(&w.server, &bob).await;
    let a = register(&w, &bob, &mut bob_conn, "fcm-token-bob").await;
    assert_eq!(a["type"], "wake-accepted", "{a}");
    // Bob reads, and has nothing to say
    let reading = tokio::spawn(async move {
        let _ = bob_conn.recv().await;
        bob_conn
    });
    tokio::time::sleep(Duration::from_millis(900)).await;
    let mut alice_conn = bind(&w.server, &alice).await;
    introduce(&mut alice_conn, &alice, &bob.identity, w.server.did()).await;
    tokio::time::sleep(Duration::from_millis(400)).await;
    assert!(w.recorder.pushes().is_empty(), "bound: pushed to, not woken: {:?}", w.recorder.pushes());
    reading.abort();
    let _ = std::fs::remove_dir_all(&w.dir);
}

#[tokio::test]
async fn an_identity_the_mailbox_does_not_serve_cannot_register() {
    let owner = KeyPair::generate();
    let w = world("not-served", |c| c.owners = vec![owner.did()]).await;
    let bob = keys();
    let mut bob_conn = bind(&w.server, &bob).await;
    let a = register(&w, &bob, &mut bob_conn, "fcm-token-bob").await;
    assert_eq!((a["type"].as_str(), a["reason"].as_str()), (Some("error"), Some("mailbox.not-served")), "{a}");
    let _ = std::fs::remove_dir_all(&w.dir);
}

/// `from` deposits a grant of its identity's for `to`, naming `session`, at the mailbox (M§14.1).
async fn grant(conn: &mut Connection, from: &Keys, to: &KeyPair, session: &str, mailbox: &str) {
    let now = now_s();
    let p = json!({"dsip": wire::version_block(), "type": "grant", "id": wire::new_id(now), "from": from.identity.did(), "to": to.did(),
        "session": session, "scope": ["dsip.message"], "valid_until": now + 86_400, "issued_at": now, "expires_at": now + 3600});
    let e = sign_bytes(&encode_payload(&p), &from.device, &from.device.kid(), vec![from.delegation.clone()]);
    let env = wire::message(&from.device, "deposit", mailbox, now, wire::TTL_S,
        json!({"class": "grant", "recipient": to.did(), "envelope": format!("{}.{}.{}", e.protected, e.payload, e.signature)}));
    let id = wire::payload_of(&env).unwrap()["id"].as_str().unwrap().to_string();
    conn.send(&env).await.unwrap();
    let a = answer(conn, &id).await;
    assert_eq!(a["type"], "accepted", "{a}");
}

/// Everything in a directory, copied: what a mailbox that stopped leaves for the one that starts.
fn copy_dir(from: &std::path::Path, to: &std::path::Path) {
    std::fs::create_dir_all(to).unwrap();
    for e in std::fs::read_dir(from).unwrap().map(|e| e.unwrap()) {
        let to = to.join(e.file_name());
        if e.path().is_dir() { copy_dir(&e.path(), &to) } else { std::fs::copy(e.path(), to).map(|_| ()).unwrap() }
    }
}

#[tokio::test]
async fn a_device_registered_for_granted_callers_sleeps_through_first_contact_it_did_not_ask_for() {
    let mut w = world("granted", |c| c.serve_any = Some(4)).await;
    let hub = w.server.did().to_string();
    let (alice, bob, carol) = (keys(), keys(), keys());
    let mut bob_conn = bind(&w.server, &bob).await;
    let a = register_for(&w, &bob, &mut bob_conn, "fcm-token-bob", Some("granted")).await;
    assert_eq!(a["type"], "wake-accepted", "{a}");
    // Bob introduced himself to Carol: his device listed it (M§5.7)
    let intro = wire::new_id(now_s());
    // and he holds a grant of Alice's, listed too (spec-gap 241)
    let held = wire::new_id(now_s());
    let listed = wire::message(&bob.device, "mailbox-config", &hub, now_s(), wire::TTL_S,
        json!({"subject": bob.identity.did(), "introductions": [{"id": intro, "to": carol.identity.did()}],
               "grants_held": [{"id": held, "from": alice.identity.did()}]}));
    let id = wire::payload_of(&listed).unwrap()["id"].as_str().unwrap().to_string();
    bob_conn.send(&listed).await.unwrap();
    assert_eq!(answer(&mut bob_conn, &id).await["type"], "accepted");
    bob_conn.close(tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode::Normal, "asleep").await;
    tokio::time::sleep(Duration::from_millis(300)).await;

    // an introduction, a grant that names nothing Bob sent, and one that names his introduction and is not Carol's
    let mut conn = bind(&w.server, &alice).await;
    introduce(&mut conn, &alice, &bob.identity, &hub).await;
    grant(&mut conn, &alice, &bob.identity, &wire::new_id(now_s()), &hub).await;
    grant(&mut conn, &alice, &bob.identity, &intro, &hub).await;
    // nor one that follows the grant he holds: it is solicited (M§14.1) and still answers no introduction (W§5.1)
    grant(&mut conn, &alice, &bob.identity, &held, &hub).await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(w.recorder.pushes().is_empty(), "{:?}", w.recorder.pushes());

    // the mailbox starts again from what it kept: his choice is still there
    let state = w.dir.join("mailbox-2");
    copy_dir(&w.dir.join("mailbox"), &state);
    let mut c = MailboxConfig::new(state.clone(), "https://mailbox.invalid/blobs".into());
    c.serve_any = Some(4);
    c.wake = Some(WakeConfig { client: w.client.clone(), gateways: Some(vec![w.gateway.clone()]), store: Some(state.join("wake-registrations.json")) });
    w.server = MailboxServer::open(c).unwrap();
    w.server.spawn_tasks();
    assert_eq!(w.server.did(), hub);
    let mut conn = bind(&w.server, &alice).await;
    introduce(&mut conn, &alice, &bob.identity, &hub).await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(w.recorder.pushes().is_empty(), "{:?}", w.recorder.pushes());

    // Carol's answer to his introduction wakes him, at once: what he slept through began no W-Coalesce
    grant(&mut conn, &carol, &bob.identity, &intro, &hub).await;
    let p = pushes(&w.recorder, 1).await;
    assert_eq!(p.len(), 1, "{p:?}");
    assert_eq!(p[0]["data"]["dsip-wake"], json!({"kind": "message", "waker": hub}));

    // all of it is there when he syncs (M§5.4)
    let mut bob_conn = bind(&w.server, &bob).await;
    let sync = wire::message(&bob.device, "sync", &hub, now_s(), wire::TTL_S, json!({"since": null, "live": false}));
    let id = wire::payload_of(&sync).unwrap()["id"].as_str().unwrap().to_string();
    bob_conn.send(&sync).await.unwrap();
    let got = answer(&mut bob_conn, &id).await;
    let classes: Vec<&str> = got["items"].as_array().expect("items").iter().filter_map(|i| i["class"].as_str()).collect();
    assert_eq!(classes, vec!["introduction", "grant", "grant", "grant", "introduction", "grant"], "{got}");
    let _ = std::fs::remove_dir_all(&w.dir);
}

/// W§5.3 `wake-revoke` (2.0, spec-gap 243): a device that revoked its mailbox at the gateway is not woken by it, and the
/// mailbox ends the registration at the gateway's answer (W§4.3). A new handle works, at once.
#[tokio::test]
async fn a_device_that_revoked_its_mailbox_at_the_gateway_is_not_woken_by_it() {
    let w = world("revoked", |c| c.serve_any = Some(4)).await;
    let (alice, bob) = (keys(), keys());
    let store = w.dir.join("mailbox/wake-registrations.json");
    let registered = || serde_json::from_slice::<Value>(&std::fs::read(&store).unwrap()).unwrap().as_object().unwrap().len();
    let mut bob_conn = bind(&w.server, &bob).await;
    let (wake_key, handle) = enrolled(&w, "fcm-token-bob").await;
    let a = register_handle(&w, &bob, &mut bob_conn, &wake_key, &handle, None).await;
    assert_eq!(a["type"], "wake-accepted", "{a}");
    dsip_transport::wake::revoke(&w.client, &w.gateway, &wake_key, &handle, Some(w.server.did())).await.expect("revoked");
    assert_eq!(registered(), 1, "the mailbox does not know yet");
    bob_conn.close(tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode::Normal, "asleep").await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    let mut conn = bind(&w.server, &alice).await;
    introduce(&mut conn, &alice, &bob.identity, w.server.did()).await;
    tokio::time::timeout(Duration::from_secs(10), async {
        while registered() > 0 {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("the mailbox ended the registration");
    assert!(w.recorder.pushes().is_empty(), "{:?}", w.recorder.pushes());

    let mut bob_conn = bind(&w.server, &bob).await;
    let a = register(&w, &bob, &mut bob_conn, "fcm-token-bob").await;
    assert_eq!(a["type"], "wake-accepted", "{a}");
    bob_conn.close(tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode::Normal, "asleep").await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    introduce(&mut conn, &keys(), &bob.identity, w.server.did()).await;
    assert_eq!(pushes(&w.recorder, 1).await.len(), 1);
    let _ = std::fs::remove_dir_all(&w.dir);
}
