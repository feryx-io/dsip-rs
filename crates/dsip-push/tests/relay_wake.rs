//! A sleeping phone woken for a call, end to end in one process: a push gateway over HTTPS with a recording
//! provider, a relay that wakes, Bob's phone enrolling, registering and going away, Alice calling. A phone registered
//! `callers: granted` is woken for the callers its identity granted, and receives every call when it binds. A phone that
//! revoked its relay at the gateway sleeps through its calls.
//!
//! Spec: W§3 (enrolment), W§4.2 (registration), W§5.1–W§5.3 (`call`, `call-ended`, "Whose call" (2.0,
//! spec-gap 242), the gateway's checks and what it
//! forwards, `wake.registration-ended`, `wake-revoke` (2.0, spec-gap 243)), W§4.3 (the registration it ends), W§6 (the sealed hint), §13.3 (the held invite flushed on the binding).

use std::sync::Arc;
use std::time::Duration;

use dsip_core::did::StaticResolver;
use dsip_core::envelope::{encode_payload, sign, sign_bytes, Envelope};
use dsip_core::keys::KeyPair;
use dsip_core::ulid::Ulid;
use dsip_core::version::{version_block, Supported};
use dsip_endpoint::{AnswerPolicy, CallCommand, CallOut, Calls, CallsConfig, Core, CoreConfig, CoreEvent, IdentityKeys, Invite};
use dsip_push::providers::Recorder;
use dsip_push::{Gateway, GatewayConfig, Limits, Provider};
use dsip_relay::wake::WakeConfig;
use dsip_relay::{RelayConfig, RelayServer};
use dsip_transport::conn::{ConnectParams, Connection};
use dsip_transport::now_s;
use dsip_transport::verify::SeenIds;
use dsip_transport::wake::{Answer, WakeClient};
use serde_json::{json, Value};

fn keys(seed: u8, name: &str) -> IdentityKeys {
    let now = now_s();
    let controller = KeyPair::from_seed([seed; 32]);
    let device = KeyPair::from_seed([seed.wrapping_add(100); 32]);
    let payload = dsip_core::delegation::delegation_payload(&controller.did(), &device.did(), now - 60, now + 86_400,
                                                            &["dsip.signaling", "dsip.media.interactive"], Some(&device.mls_public()));
    IdentityKeys { identity: controller.did(), delegation: sign(&payload, &controller, &controller.kid()), device, display_name: name.into() }
}

async fn bind(relay: &RelayServer, k: &IdentityKeys) -> Connection {
    let (ours, theirs) = tokio::io::duplex(1 << 17);
    let (r, name) = (relay.clone(), k.display_name.clone());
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
    Connection::over(ours, &params, &StaticResolver::default(), &mut SeenIds::default()).await.expect("bound")
}

fn payload(frame: &str) -> Value {
    let env = Envelope::from_frame(frame).unwrap();
    serde_json::from_slice(&dsip_core::b64::decode(&env.payload).unwrap()).unwrap()
}

/// The next frame whose payload satisfies `want`.
async fn next(conn: &mut Connection, want: impl Fn(&Value) -> bool) -> Value {
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            let f = conn.recv().await.unwrap().expect("open");
            let p = payload(&f);
            if want(&p) {
                return p;
            }
        }
    })
    .await
    .expect("the frame arrived")
}

/// Wait until the recorder holds `n` pushes.
async fn pushes(rec: &Recorder, n: usize) -> Vec<Value> {
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            let p = rec.pushes();
            if p.len() >= n {
                return p;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("{n} pushes never arrived: {:?}", rec.pushes()))
}

struct World {
    relay: RelayServer,
    recorder: Recorder,
    client: WakeClient,
    gateway: String,
    dir: std::path::PathBuf,
}

/// The relay of the world at `dir`: its key and its wake registrations are the same each time it starts.
fn relay_at(dir: &std::path::Path, queue: &str, client: &WakeClient, gateway: &str) -> RelayServer {
    // a woken phone takes what was held for it, so this relay holds envelopes (§13.3)
    let queue_store = Arc::new(dsip_relay::store::QueueStore::open(&dir.join(queue)).unwrap());
    let wake = WakeConfig { client: client.clone(), gateways: Some(vec![gateway.to_string()]), store: Some(dir.join("wake-registrations.json")) };
    let cfg = RelayConfig { wake: Some(wake), queue_store: Some(queue_store), ..RelayConfig::default() };
    let relay = RelayServer::new(KeyPair::from_seed([99; 32]), StaticResolver::default(), cfg);
    relay.spawn_clock();
    relay
}

async fn world(tag: &str) -> World {
    let dir = std::env::temp_dir().join(format!("dsip-push-test-{tag}-{}", std::process::id()));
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
        ended: Some(dir.join("ended.json")),
        revocations: Some(Arc::new(dsip_push::Revocations::open(&dir.join("revoked.redb")).unwrap())),
    }));
    let mut docs = StaticResolver::default();
    docs.insert(gateway.document(&endpoint));
    let acceptor = dsip_transport::tls::acceptor(&cert, &key).unwrap();
    let ep = endpoint.clone();
    tokio::spawn(async move { dsip_push::server::serve(gateway, &ep, tcp, acceptor).await });
    let client = WakeClient::new(Arc::new(docs)).with_ca(&std::fs::read(&cert).unwrap()).unwrap();
    let relay = relay_at(&dir, "queue.redb", &client, &did);
    World { relay, recorder, client, gateway: did, dir }
}

/// Bob's phone enrols `token` at the gateway and registers with the relay; returns its seal secret.
async fn enrol_and_register(w: &World, bob: &IdentityKeys, conn: &mut Connection, token: &str) -> [u8; 32] {
    register_for(w, bob, conn, token, None).await
}

/// [`enrol_and_register`], to be woken for `callers` (W§4.2).
async fn register_for(w: &World, bob: &IdentityKeys, conn: &mut Connection, token: &str, callers: Option<&str>) -> [u8; 32] {
    let (wake_key, handle) = enrolled(w, token).await;
    register_handle(w, bob, conn, &wake_key, &handle, callers).await
}

/// A wake key and the handle the gateway gave it for `token` (W§3).
async fn enrolled(w: &World, token: &str) -> (KeyPair, String) {
    let wake_key = KeyPair::generate();
    let enrol = dsip_wake::enrol_message(&wake_key.did(), &w.gateway, "fcm", "dsip-test", token, None, now_s());
    let answer = w.client.send(&w.gateway, &sign(&enrol, &wake_key, &wake_key.kid())).await.expect("the gateway answered");
    let Answer::Accepted { handle: Some(handle) } = answer else { panic!("enrolment refused: {answer:?}") };
    (wake_key, handle)
}

/// Bob's phone registers `handle` with the relay; returns its seal secret.
async fn register_handle(w: &World, bob: &IdentityKeys, conn: &mut Connection, wake_key: &KeyPair, handle: &str, callers: Option<&str>) -> [u8; 32] {
    let now = now_s();
    let reg = dsip_wake::registration_payload(&wake_key.did(), w.relay.did(), &w.gateway, handle, now - 1, now + 86_400);
    let reg = serde_json::to_value(sign(&reg, wake_key, &wake_key.kid())).unwrap();
    let secret: [u8; 32] = rand::random();
    let seal_key = dsip_core::hpke::xwing_public(&secret);
    let msg = dsip_wake::register_message(&bob.device.did(), w.relay.did(), &reg, Some(&seal_key), None, callers, now);
    let id = msg["id"].as_str().unwrap().to_string();
    conn.send(&sign(&msg, &bob.device, &bob.device.kid())).await.unwrap();
    let a = next(conn, |p| p["in_reply_to"] == id.as_str()).await;
    assert_eq!(a["type"], "wake-accepted", "{a}");
    secret
}

fn core(k: IdentityKeys) -> (Core, Calls) {
    let mut core = Core::new(k, CoreConfig::default(), StaticResolver::default(), now_s());
    core.set_video(false);
    (core, Calls::new(CallsConfig { media: false, answer: AnswerPolicy::Ring, ..CallsConfig::default() }))
}

async fn act(conn: &mut Connection, out: Vec<CallOut>) {
    for o in out {
        if let CallOut::Core(CoreEvent::Send { frame, .. }) = o {
            conn.send(&Envelope::from_frame(&frame).unwrap()).await.unwrap();
        }
    }
}

/// Close Bob's connection and wait until the relay has unbound him.
async fn sleep_phone(mut conn: Connection) {
    conn.close(tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode::Normal, "asleep").await;
    tokio::time::sleep(Duration::from_millis(300)).await;
}

#[tokio::test]
async fn a_sleeping_phone_is_woken_for_a_call_and_receives_it_when_it_binds() {
    let w = world("call").await;
    let (alice, bob) = (keys(1, "Alice"), keys(2, "Bob"));
    let mut bob_conn = bind(&w.relay, &bob).await;
    let secret = enrol_and_register(&w, &bob, &mut bob_conn, "fcm-token-bob").await;
    sleep_phone(bob_conn).await;

    let mut alice_conn = bind(&w.relay, &alice).await;
    let (mut a_core, mut a_calls) = core(alice.clone());
    let (sid, out) = a_calls.place(&mut a_core, &bob.identity, Invite { clear_without_key: true, ..Default::default() }, now_s()).unwrap();
    act(&mut alice_conn, out).await;

    let p = pushes(&w.recorder, 1).await;
    let data = &p[0]["data"]["dsip-wake"];
    assert_eq!((p[0]["class"].as_str(), p[0]["token"].as_str()), (Some("call"), Some("fcm-token-bob")));
    assert_eq!((data["kind"].as_str(), data["session"].as_str(), data["waker"].as_str()), (Some("call"), Some(sid.as_str()), Some(w.relay.did())));
    let hint = dsip_wake::open_hint(&data["sealed"], &sid, &secret).expect("the hint opens");
    assert_eq!(hint, serde_json::json!({"from": alice.device.did(), "on_behalf_of": alice.identity}));

    // woken, the phone binds and the held invite is flushed to it (§13.3)
    let mut bob_conn = bind(&w.relay, &bob).await;
    let invite = next(&mut bob_conn, |p| p["type"] == "invite").await;
    assert_eq!(invite["id"], sid.as_str());
}

#[tokio::test]
async fn a_call_cancelled_before_the_phone_binds_ends_on_its_screen() {
    let w = world("cancel").await;
    let (alice, bob) = (keys(3, "Alice"), keys(4, "Bob"));
    let mut bob_conn = bind(&w.relay, &bob).await;
    enrol_and_register(&w, &bob, &mut bob_conn, "fcm-token-bob").await;
    sleep_phone(bob_conn).await;

    let mut alice_conn = bind(&w.relay, &alice).await;
    let (mut a_core, mut a_calls) = core(alice);
    let (sid, out) = a_calls.place(&mut a_core, &bob.identity, Invite { clear_without_key: true, ..Default::default() }, now_s()).unwrap();
    act(&mut alice_conn, out).await;
    pushes(&w.recorder, 1).await;
    let out = a_calls.command(&mut a_core, CallCommand::Cancel { session: sid.clone() }, now_s()).unwrap();
    act(&mut alice_conn, out).await;

    let p = pushes(&w.recorder, 2).await;
    let data = &p[1]["data"]["dsip-wake"];
    assert_eq!((data["kind"].as_str(), data["session"].as_str()), (Some("call-ended"), Some(sid.as_str())));
    assert!(data.get("sealed").is_none(), "only a call carries the hint");
}

#[tokio::test]
async fn a_dead_token_ends_the_registration() {
    let w = world("dead").await;
    let (alice, bob) = (keys(5, "Alice"), keys(6, "Bob"));
    let mut bob_conn = bind(&w.relay, &bob).await;
    // the recorder answers a token beginning `unregistered-` as a dead one (APNs 410)
    enrol_and_register(&w, &bob, &mut bob_conn, "unregistered-bob").await;
    sleep_phone(bob_conn).await;

    let mut alice_conn = bind(&w.relay, &alice).await;
    let (mut a_core, mut a_calls) = core(alice);
    let (sid, out) = a_calls.place(&mut a_core, &bob.identity, Invite { clear_without_key: true, ..Default::default() }, now_s()).unwrap();
    act(&mut alice_conn, out).await;
    // the gateway answers wake.registration-ended and the relay forgets the registration: the cancel wakes nothing
    tokio::time::sleep(Duration::from_millis(500)).await;
    let out = a_calls.command(&mut a_core, CallCommand::Cancel { session: sid }, now_s()).unwrap();
    act(&mut alice_conn, out).await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(w.recorder.pushes().is_empty(), "{:?}", w.recorder.pushes());
}

/// A grant to `to`, signed by `signer`, a device or an identity, which presents `delegations`.
fn grant(signer: &KeyPair, from: &str, delegations: Vec<Envelope>, to: &str, scope: &str, valid_until: i64) -> Envelope {
    let now = now_s();
    let p = json!({"dsip": version_block(&Supported::all_known(), &[]), "type": "grant", "id": Ulid::generate().as_str(), "from": from, "to": to,
                   "session": Ulid::generate().as_str(), "scope": [scope], "valid_until": valid_until, "issued_at": now, "expires_at": now + 30});
    sign_bytes(&encode_payload(&p), signer, &signer.kid(), delegations)
}

/// `bob`'s device's grant to `to`, as his phone issues one.
fn granted(bob: &IdentityKeys, to: &str) -> Envelope {
    grant(&bob.device, &bob.device.did(), vec![bob.delegation.clone()], to, "dsip.invite", now_s() + 86_400)
}

/// `from` calls `to`, its invite presenting `grants`; the session. The engine makes the invite, and the grants are put in
/// as a caller would that holds them.
async fn call(conn: &mut Connection, from: &IdentityKeys, to: &str, grants: &[Envelope]) -> String {
    let (mut c, mut calls) = core(from.clone());
    let (sid, out) = calls.place(&mut c, to, Invite { clear_without_key: true, ..Default::default() }, now_s()).unwrap();
    let frame = out.into_iter().find_map(|o| match o { CallOut::Core(CoreEvent::Send { frame, .. }) => Some(frame), _ => None }).expect("an invite");
    let mut p = payload(&frame);
    if !grants.is_empty() {
        p["claims"] = grants.iter().map(|g| json!({"type": "dsip-grant", "grant": g})).collect();
    }
    let e = sign_bytes(&encode_payload(&p), &from.device, &from.device.kid(), vec![from.delegation.clone()]);
    conn.send(&e).await.unwrap();
    sid
}

/// The sessions of the `call` wakes pushed, once there are `n`, and a little longer to see that no more come.
async fn called(rec: &Recorder, n: usize) -> Vec<String> {
    pushes(rec, n).await;
    tokio::time::sleep(Duration::from_millis(400)).await;
    rec.pushes().iter().map(|p| &p["data"]["dsip-wake"]).filter(|d| d["kind"] == "call").map(|d| d["session"].as_str().unwrap().to_string()).collect()
}

/// What the relay said to `conn` of anything it was sent; nothing, for a call that is held.
async fn told(conn: &mut Connection) -> Vec<Value> {
    let mut out = vec![];
    while let Ok(Ok(Some(f))) = tokio::time::timeout(Duration::from_millis(200), conn.recv()).await {
        out.push(payload(&f));
    }
    out
}

#[tokio::test]
async fn a_phone_registered_for_granted_callers_is_woken_for_the_ones_its_identity_granted() {
    let w = world("granted").await;
    let (alice, bob, carol, eve) = (keys(11, "Alice"), keys(12, "Bob"), keys(13, "Carol"), keys(14, "Eve"));
    let mut bob_conn = bind(&w.relay, &bob).await;
    let secret = register_for(&w, &bob, &mut bob_conn, "fcm-token-bob", Some("granted")).await;
    // Bob took one grant to Alice back at his relay (§19.4)
    let revoked = granted(&bob, &alice.identity);
    let r = payload(&revoked.frame());
    let p = json!({"dsip": version_block(&Supported::all_known(), &[]), "type": "grant-revocation", "id": Ulid::generate().as_str(),
                   "from": bob.device.did(), "to": w.relay.did(), "grant": r["id"], "grantee": alice.identity, "valid_until": r["valid_until"],
                   "issued_at": now_s(), "expires_at": now_s() + 30});
    bob_conn.send(&sign(&p, &bob.device, &bob.device.kid())).await.unwrap();
    assert!(told(&mut bob_conn).await.is_empty());
    sleep_phone(bob_conn).await;

    let mut conn = bind(&w.relay, &alice).await;
    let until = now_s() + 86_400;
    let by = |k: &IdentityKeys, from: &str, presents: &IdentityKeys, scope: &str, until: i64| grant(&k.device, from, vec![presents.delegation.clone()], &alice.identity, scope, until);
    let not_admitted: Vec<(&str, Vec<Envelope>)> = vec![
        ("no grant", vec![]),
        ("a grant to another identity", vec![granted(&bob, &carol.identity)]),
        ("a grant from another identity", vec![granted(&carol, &alice.identity)]),
        ("one Bob revoked", vec![revoked.clone()]),
        ("one for something else", vec![by(&bob, &bob.device.did(), &bob, "dsip.subscribe", until)]),
        ("one that is over", vec![by(&bob, &bob.device.did(), &bob, "dsip.invite", now_s())]),
        ("a signer the relay does not know, in Bob's name", vec![by(&eve, &bob.identity, &eve, "dsip.invite", until)]),
        ("a signer the relay does not know, with Bob's phone's delegation", vec![by(&eve, &bob.identity, &bob, "dsip.invite", until)]),
    ];
    let mut held = vec![];
    for (_, grants) in &not_admitted {
        held.push(call(&mut conn, &alice, &bob.identity, grants).await);
    }
    // the one that admits her, beside one that does not
    let woken = call(&mut conn, &alice, &bob.identity, &[revoked, granted(&bob, &alice.identity)]).await;
    let named = |sid: &String| held.iter().position(|h| h == sid).map(|i| not_admitted[i].0);
    let got = called(&w.recorder, 1).await;
    assert_eq!(got, vec![woken.clone()], "woken for: {:?}", got.iter().map(named).collect::<Vec<_>>());
    let data = &w.recorder.pushes()[0]["data"]["dsip-wake"];
    assert_eq!(dsip_wake::open_hint(&data["sealed"], &woken, &secret).expect("the hint opens")["on_behalf_of"], alice.identity.as_str());
    // the caller is told nothing of it
    assert_eq!(told(&mut conn).await, Vec::<Value>::new());

    // when Bob binds, every one of them is delivered (§13.3)
    let mut bob_conn = bind(&w.relay, &bob).await;
    held.push(woken);
    let mut delivered = vec![];
    while delivered.len() < held.len() {
        delivered.push(next(&mut bob_conn, |p| p["type"] == "invite").await["id"].as_str().unwrap().to_string());
    }
    delivered.sort();
    held.sort();
    assert_eq!(delivered, held);
    let _ = std::fs::remove_dir_all(&w.dir);
}

#[tokio::test]
async fn a_held_call_that_woke_nobody_ends_without_a_word_to_the_phone() {
    let w = world("granted-cancel").await;
    let (alice, bob) = (keys(15, "Alice"), keys(16, "Bob"));
    let mut bob_conn = bind(&w.relay, &bob).await;
    register_for(&w, &bob, &mut bob_conn, "fcm-token-bob", Some("granted")).await;
    sleep_phone(bob_conn).await;
    let mut conn = bind(&w.relay, &alice).await;
    let cancel = |sid: &str| {
        let p = json!({"dsip": version_block(&Supported::all_known(), &[]), "type": "cancel", "id": Ulid::generate().as_str(), "from": alice.device.did(),
                       "to": bob.identity, "session": sid, "reason": "session.cancelled", "issued_at": now_s(), "expires_at": now_s() + 30});
        sign_bytes(&encode_payload(&p), &alice.device, &alice.device.kid(), vec![alice.delegation.clone()])
    };
    let unwoken = call(&mut conn, &alice, &bob.identity, &[]).await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    conn.send(&cancel(&unwoken)).await.unwrap();
    let woken = call(&mut conn, &alice, &bob.identity, &[granted(&bob, &alice.identity)]).await;
    pushes(&w.recorder, 1).await;
    conn.send(&cancel(&woken)).await.unwrap();
    pushes(&w.recorder, 2).await;
    tokio::time::sleep(Duration::from_millis(400)).await;
    let got: Vec<(String, String)> = w.recorder.pushes().iter().map(|p| &p["data"]["dsip-wake"])
        .map(|d| (d["kind"].as_str().unwrap().to_string(), d["session"].as_str().unwrap().to_string())).collect();
    assert_eq!(got, vec![("call".to_string(), woken.clone()), ("call-ended".to_string(), woken)]);
    let _ = std::fs::remove_dir_all(&w.dir);
}

#[tokio::test]
async fn a_phone_that_asks_for_any_caller_is_woken_without_a_grant() {
    let w = world("any").await;
    let (alice, bob) = (keys(17, "Alice"), keys(18, "Bob"));
    let mut bob_conn = bind(&w.relay, &bob).await;
    register_for(&w, &bob, &mut bob_conn, "fcm-token-bob", Some("any")).await;
    sleep_phone(bob_conn).await;
    let mut conn = bind(&w.relay, &alice).await;
    let sid = call(&mut conn, &alice, &bob.identity, &[]).await;
    assert_eq!(called(&w.recorder, 1).await, vec![sid]);
    let _ = std::fs::remove_dir_all(&w.dir);
}

#[tokio::test]
async fn whom_a_phone_is_woken_for_outlasts_a_relay_restart() {
    let mut w = world("granted-restart").await;
    let (alice, bob) = (keys(19, "Alice"), keys(20, "Bob"));
    let mut bob_conn = bind(&w.relay, &bob).await;
    register_for(&w, &bob, &mut bob_conn, "fcm-token-bob", Some("granted")).await;
    sleep_phone(bob_conn).await;
    // the relay as it starts again: the same key and registrations, and Bob bound nowhere
    w.relay = relay_at(&w.dir, "queue-2.redb", &w.client, &w.gateway);

    let mut conn = bind(&w.relay, &alice).await;
    // this relay's queue is new, so it learns of Bob's identity (§13.3) from another device of his, asleep again
    let laptop = another_device(&bob, 120);
    sleep_phone(bind(&w.relay, &laptop).await).await;
    call(&mut conn, &alice, &bob.identity, &[]).await;
    let woken = call(&mut conn, &alice, &bob.identity, &[granted(&bob, &alice.identity)]).await;
    assert_eq!(called(&w.recorder, 1).await, vec![woken]);
    let _ = std::fs::remove_dir_all(&w.dir);
}

/// Another device of `of`'s identity.
fn another_device(of: &IdentityKeys, seed: u8) -> IdentityKeys {
    let device = KeyPair::from_seed([seed; 32]);
    IdentityKeys { delegation: delegated(of, &device, now_s() - 60, now_s() + 86_400), device, ..of.clone() }
}

/// A delegation of `of`'s identity to `device`. [`keys`] makes the identity from its device's seed less 100.
fn delegated(of: &IdentityKeys, device: &KeyPair, issued_at: i64, expires_at: i64) -> Envelope {
    let controller = (0..=255u8).map(|s| KeyPair::from_seed([s; 32])).find(|k| k.did() == of.identity).expect("a test identity");
    let p = dsip_core::delegation::delegation_payload(&of.identity, &device.did(), issued_at, expires_at, &["dsip.signaling"], None);
    sign(&p, &controller, &controller.kid())
}

/// A grant lives longer than a delegation can (§7.4): the one it presents runs out while the phone that signed it goes on
/// acting for its identity, and the relay knows that phone by its registration.
#[tokio::test]
async fn a_grant_admits_after_the_delegation_it_presents_has_run_out() {
    let w = world("granted-old").await;
    let (alice, bob) = (keys(21, "Alice"), keys(22, "Bob"));
    let mut bob_conn = bind(&w.relay, &bob).await;
    register_for(&w, &bob, &mut bob_conn, "fcm-token-bob", Some("granted")).await;
    sleep_phone(bob_conn).await;
    let mut conn = bind(&w.relay, &alice).await;
    let ended = |device: &KeyPair| vec![delegated(&bob, device, now_s() - 86_400, now_s() - 60)];
    let until = now_s() + 86_400;
    // a device of Bob's this relay does not know now, then his phone
    let lost = KeyPair::from_seed([130; 32]);
    call(&mut conn, &alice, &bob.identity, &[grant(&lost, &lost.did(), ended(&lost), &alice.identity, "dsip.invite", until)]).await;
    let woken = call(&mut conn, &alice, &bob.identity, &[grant(&bob.device, &bob.device.did(), ended(&bob.device), &alice.identity, "dsip.invite", until)]).await;
    assert_eq!(called(&w.recorder, 1).await, vec![woken]);
    let _ = std::fs::remove_dir_all(&w.dir);
}

/// The devices the relay holds a wake registration of, as it keeps them on disk.
fn registered(w: &World) -> Vec<String> {
    let held: Value = serde_json::from_slice(&std::fs::read(w.dir.join("wake-registrations.json")).unwrap()).unwrap();
    held.as_object().unwrap().keys().cloned().collect()
}

/// W§5.3 `wake-revoke` (2.0, spec-gap 243): the relay is told nothing by the phone. Its next wake is refused, nothing is
/// pushed, and it ends the registration (W§4.3). A registration of the same handle is refused as well; a new handle works.
#[tokio::test]
async fn a_phone_that_revoked_its_relay_at_the_gateway_is_not_woken_until_it_enrols_again() {
    let w = world("revoked").await;
    let (alice, bob) = (keys(23, "Alice"), keys(24, "Bob"));
    let mut bob_conn = bind(&w.relay, &bob).await;
    let (wake_key, handle) = enrolled(&w, "fcm-token-bob").await;
    let mut conn = bind(&w.relay, &alice).await;
    for signed_again in [false, true] {
        register_handle(&w, &bob, &mut bob_conn, &wake_key, &handle, None).await;
        if !signed_again {
            dsip_transport::wake::revoke(&w.client, &w.gateway, &wake_key, &handle, Some(w.relay.did())).await.expect("revoked");
        }
        assert_eq!(registered(&w), vec![bob.device.did()], "the relay does not know yet");
        sleep_phone(bob_conn).await;
        call(&mut conn, &alice, &bob.identity, &[]).await;
        tokio::time::timeout(Duration::from_secs(10), async {
            while !registered(&w).is_empty() {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        })
        .await
        .expect("the relay ended the registration");
        assert!(w.recorder.pushes().is_empty(), "{:?}", w.recorder.pushes());
        // the call was held all the same (§13.3)
        bob_conn = bind(&w.relay, &bob).await;
        next(&mut bob_conn, |p| p["type"] == "invite").await;
    }
    enrol_and_register(&w, &bob, &mut bob_conn, "fcm-token-bob").await;
    sleep_phone(bob_conn).await;
    let sid = call(&mut conn, &alice, &bob.identity, &[]).await;
    assert_eq!(called(&w.recorder, 1).await, vec![sid]);
    let _ = std::fs::remove_dir_all(&w.dir);
}

/// `k`'s device signs `p` and sends it to the relay; the message's id.
async fn say(conn: &mut Connection, k: &IdentityKeys, profiles: &[&str], mut p: Value, lifetime: i64) -> String {
    let (id, now) = (Ulid::generate().as_str().to_string(), now_s());
    p["dsip"] = version_block(&Supported::all_known(), profiles);
    (p["id"], p["from"], p["issued_at"], p["expires_at"]) = (json!(id), json!(k.device.did()), json!(now), json!(now + lifetime));
    conn.send(&sign_bytes(&encode_payload(&p), &k.device, &k.device.kid(), vec![k.delegation.clone()])).await.unwrap();
    id
}

/// A phone leaves a resting record while it is awake: refused until it has registered to be woken, then what its watchers
/// are told of it while it sleeps, also by the relay started again; and gone with its registration, when the gateway says
/// that its token is dead.
///
/// Spec: P§13.2, W§4.3 (2.0, spec-gap 275).
#[tokio::test]
async fn a_sleeping_phone_is_reachable_until_it_can_no_longer_be_woken() {
    let mut w = world("resting").await;
    let (alice, bob) = (keys(21, "Alice"), keys(22, "Bob"));
    let relay_did = w.relay.did().to_string();
    let resting = |state: &str, seq: i64| json!({"type": "presence", "to": relay_did, "subject": bob.identity, "device": bob.device.did(), "state": state, "resting": true, "seq": seq});
    let grant = grant(&bob.device, &bob.device.did(), vec![bob.delegation.clone()], &alice.identity, "dsip.subscribe", now_s() + 86_400);
    let watch = json!({"type": "subscribe", "to": relay_did, "target": bob.identity, "events": ["presence"], "expires_in": 600,
                       "claims": [{"type": "dsip-grant", "grant": grant}]});
    let shown = |n: &Value| (n["body"]["state"].clone(), n["body"]["records"].as_array().map_or(0, Vec::len), n["body"]["records"][0]["resting"].clone());

    let mut phone = bind(&w.relay, &bob).await;
    assert_eq!(phone.relay.capabilities["presence"]["resting"], true);
    let early = say(&mut phone, &bob, &["presence/0.3"], resting("reachable", 1), 86_400).await;
    let e = next(&mut phone, |p| p["in_reply_to"] == early.as_str()).await;
    assert_eq!(e["reason"], "presence.not-wakeable");
    enrol_and_register(&w, &bob, &mut phone, "unregistered-bob").await;
    let left = say(&mut phone, &bob, &["presence/0.3"], resting("reachable", 1), 86_400).await;
    sleep_phone(phone).await;

    let mut conn = bind(&w.relay, &alice).await;
    say(&mut conn, &alice, &["presence/0.1", "presence/0.3"], watch.clone(), 30).await;
    let n = next(&mut conn, |p| p["type"] == "notify").await;
    assert_eq!(shown(&n), (json!("offline"), 1, json!(true)), "{n}");
    // the record is the phone's own, signed
    assert_eq!(payload(n["body"]["records"][0]["frame"].as_str().unwrap())["id"], left.as_str());

    // the relay killed, and started again with what it had written
    assert!(w.relay.written().await);
    drop(conn);
    std::fs::copy(w.dir.join("queue.redb"), w.dir.join("queue-after.redb")).unwrap();
    w.relay = relay_at(&w.dir, "queue-after.redb", &w.client, &w.gateway);
    let mut conn = bind(&w.relay, &alice).await;
    say(&mut conn, &alice, &["presence/0.1", "presence/0.3"], watch, 30).await;
    let n = next(&mut conn, |p| p["type"] == "notify").await;
    assert_eq!(shown(&n), (json!("offline"), 1, json!(true)), "{n}");

    // a call finds the token dead: the registration ends, and the record with it
    call(&mut conn, &alice, &bob.identity, &[]).await;
    let n = next(&mut conn, |p| p["type"] == "notify").await;
    assert_eq!(shown(&n), (json!("offline"), 0, Value::Null), "{n}");
    let _ = std::fs::remove_dir_all(&w.dir);
}
