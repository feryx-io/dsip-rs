//! A grant that follows a grant, at a mailbox service: the owner's device lists the grants it holds, the mailbox enters
//! the answer to an introduction itself, and what their issuers send next (a renewal, a changed share) is stored whatever
//! the first-contact budgets have taken. A mailbox from before `grants_held` refuses the list and nothing else.
//!
//! Spec: M§5.7 (`mailbox-config` `grants_held`), M§14.1 (a grant that follows a held grant is solicited and takes its
//! place), core §19.4 (renewing a grant, a changed share: each names the grant it follows in `session`); DSIP
//! spec-gap 241.

use std::path::{Path, PathBuf};
use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use serde_json::{json, Value};
use tokio_tungstenite::tungstenite::Message as Ws;

use dsip_core::did::StaticResolver;
use dsip_core::envelope::{encode_payload, sign, sign_bytes, Envelope};
use dsip_core::keys::KeyPair;
use dsip_core::version::Supported;
use dsip_mailbox::{wire, MailboxConfig, MailboxServer};
use dsip_messaging_device::{Event, MemoryStore, Ui};
use dsip_messenger::{Config, Engine, Host, Messenger, Output};
use dsip_transport::conn::{ConnectParams, Connection};
use dsip_transport::identity::Identity;
use dsip_transport::now_s;
use dsip_transport::verify::SeenIds;

const CAPS: &[&str] = &["dsip.signaling", "dsip.messaging"];

/// One identity with one device.
struct Keys {
    identity: KeyPair,
    device: KeyPair,
    delegation: Envelope,
}

fn keys() -> Keys {
    let (identity, device) = (KeyPair::generate(), KeyPair::generate());
    let p = dsip_core::delegation::delegation_payload(&identity.did(), &device.did(), now_s() - 60, now_s() + 86_400, CAPS, Some(&device.mls_public()));
    let delegation = sign(&p, &identity, &identity.kid());
    Keys { identity, device, delegation }
}

async fn bind(server: &MailboxServer, k: &Keys) -> Connection {
    let (ours, theirs) = tokio::io::duplex(1 << 20);
    let s = server.clone();
    tokio::spawn(async move {
        let _ = s.accept(theirs).await;
    });
    let params = ConnectParams { url: "wss://mailbox.invalid/dsip".into(), tls: None, device: &k.device, on_behalf_of: Some(k.identity.did()),
        delegations: vec![k.delegation.clone()], revocations: vec![], supported: Supported::all_known() };
    Connection::over(ours, &params, &StaticResolver::default(), &mut SeenIds::default()).await.expect("bound")
}

/// Send `env` and wait for its answer.
async fn answer(conn: &mut Connection, env: &Envelope) -> Value {
    let id = wire::payload_of(env).unwrap()["id"].as_str().unwrap().to_string();
    conn.send(env).await.unwrap();
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            let p = wire::payload_of(&Envelope::from_frame(&conn.recv().await.unwrap().expect("open")).unwrap()).unwrap();
            if p["in_reply_to"] == id {
                return p;
            }
        }
    })
    .await
    .expect("answered")
}

/// A signed grant of `by`'s to `to` naming `session`: `(its id, the compact envelope)`. Its device signs it, as a
/// calling engine does.
fn grant(by: &Keys, to: &str, session: &str) -> (String, String) {
    grant_issued(by, to, session, now_s(), 30)
}

/// [`grant`], issued at `now` to be delivered within `delivery_s`.
fn grant_issued(by: &Keys, to: &str, session: &str, now: i64, delivery_s: i64) -> (String, String) {
    let id = wire::new_id(now);
    let p = json!({"dsip": wire::version_block(), "type": "grant", "id": id, "from": by.device.did(), "to": to, "session": session,
        "scope": ["dsip.message", "dsip.invite"], "valid_until": now + 30 * 86_400, "issued_at": now, "expires_at": now + delivery_s});
    let g = sign_bytes(&encode_payload(&p), &by.device, &by.device.kid(), vec![by.delegation.clone()]);
    (id, format!("{}.{}.{}", g.protected, g.payload, g.signature))
}

/// Deposit `envelope`, a grant for `to`: the reason it was refused, if it was.
async fn deposit(conn: &mut Connection, by: &Keys, hub: &str, to: &str, envelope: &str) -> Result<(), String> {
    let env = wire::message(&by.device, "deposit", hub, now_s(), wire::TTL_S, json!({"class": "grant", "recipient": to, "envelope": envelope}));
    let a = answer(conn, &env).await;
    if a["type"] == "accepted" { Ok(()) } else { Err(a["reason"].as_str().unwrap_or("").to_string()) }
}

fn temp(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("dsip-grants-held-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// Use up the budget `by` has at a mailbox that takes one first-contact deposit a sender: from here on only what is
/// solicited is accepted from it.
async fn spend(conn: &mut Connection, by: &Keys, hub: &str) {
    let nobody = KeyPair::generate().did();
    assert_eq!(deposit(conn, by, hub, &nobody, &grant(by, &nobody, &wire::new_id(now_s())).1).await, Ok(()));
}

/// Everything in a directory, copied: what a mailbox that stopped leaves for the one that starts.
fn copy_dir(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).unwrap();
    for e in std::fs::read_dir(from).unwrap().map(|e| e.unwrap()) {
        let to = to.join(e.file_name());
        if e.path().is_dir() { copy_dir(&e.path(), &to) } else { std::fs::copy(e.path(), to).map(|_| ()).unwrap() }
    }
}

/// A mailbox that takes `limit` first-contact deposits an hour from one sender.
fn open(state: &Path, limit: usize) -> MailboxServer {
    let mut cfg = MailboxConfig::new(state.to_path_buf(), "https://mailbox.invalid/blobs".into());
    cfg.serve_any = Some(8);
    cfg.intro_limit = limit as _;
    MailboxServer::open(cfg).unwrap()
}

fn limited() -> Result<(), String> {
    Err("policy.rate-limited".into())
}

#[tokio::test]
async fn what_a_contact_sends_next_passes_whatever_first_contact_has_taken() {
    let dir = temp("service");
    let mut server = open(&dir.join("one"), 1);
    let hub = server.did().to_string();
    let (alice, bob, mallory) = (keys(), keys(), keys());
    let me = alice.identity.did();
    let held = wire::new_id(now_s());
    {
        let mut a = bind(&server, &alice).await;
        let listed = wire::message(&alice.device, "mailbox-config", &hub, now_s(), wire::TTL_S,
            json!({"subject": me, "grants_held": [{"id": held, "from": bob.identity.did()}]}));
        assert_eq!(answer(&mut a, &listed).await["type"], "accepted");
    }
    let (mut b, mut m) = (bind(&server, &bob).await, bind(&server, &mallory).await);
    // a grant naming it from another identity is an unsolicited grant; it takes its sender's budget, and the entry stays
    assert_eq!(deposit(&mut m, &mallory, &hub, &me, &grant(&mallory, &me, &held).1).await, Ok(()));
    assert_eq!(deposit(&mut m, &mallory, &hub, &me, &grant(&mallory, &me, &held).1).await, limited());
    // so does Bob's own when it follows nothing Alice holds
    assert_eq!(deposit(&mut b, &bob, &hub, &me, &grant(&bob, &me, &wire::new_id(now_s())).1).await, Ok(()));
    assert_eq!(deposit(&mut b, &bob, &hub, &me, &grant(&bob, &me, &wire::new_id(now_s())).1).await, limited());

    // his renewal passes, and the changed share that follows it, with nothing listed in between
    let (renewal, envelope) = grant(&bob, &me, &held);
    assert_eq!(deposit(&mut b, &bob, &hub, &me, &envelope).await, Ok(()));
    let (share, envelope) = grant(&bob, &me, &renewal);
    assert_eq!(deposit(&mut b, &bob, &hub, &me, &envelope).await, Ok(()));
    // one follows one: a second that names the renewal is unsolicited
    assert_eq!(deposit(&mut b, &bob, &hub, &me, &grant(&bob, &me, &renewal).1).await, limited());

    // the mailbox starts again from what it kept, the entry the share left with it
    copy_dir(&dir.join("one"), &dir.join("two"));
    server = open(&dir.join("two"), 1);
    assert_eq!(server.did(), hub);
    let (mut b, mut m) = (bind(&server, &bob).await, bind(&server, &mallory).await);
    assert_eq!(deposit(&mut m, &mallory, &hub, &me, &grant(&mallory, &me, &share).1).await, limited());
    assert_eq!(deposit(&mut b, &bob, &hub, &me, &grant(&bob, &me, &share).1).await, Ok(()));
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn what_follows_the_answer_to_an_introduction_passes_with_nothing_listed() {
    let dir = temp("answer");
    let server = open(&dir.join("one"), 1);
    let hub = server.did().to_string();
    let (alice, bob, carol, mallory) = (keys(), keys(), keys(), keys());
    let me = alice.identity.did();
    let (to_bob, to_carol) = (wire::new_id(now_s()), wire::new_id(now_s()));
    {
        // the introduction to Bob is listed with him, the one to Carol by its id alone
        let mut a = bind(&server, &alice).await;
        let listed = wire::message(&alice.device, "mailbox-config", &hub, now_s(), wire::TTL_S,
            json!({"subject": me, "introductions": [{"id": to_bob, "to": bob.identity.did()}], "introductions_sent": [to_carol]}));
        assert_eq!(answer(&mut a, &listed).await["type"], "accepted");
    }
    let (mut b, mut c, mut m) = (bind(&server, &bob).await, bind(&server, &carol).await, bind(&server, &mallory).await);
    // the budgets of Bob and Carol are spent: only what is solicited passes from here on
    spend(&mut b, &bob, &hub).await;
    spend(&mut c, &carol, &hub).await;
    assert_eq!(deposit(&mut m, &mallory, &hub, &me, &grant(&mallory, &me, &to_bob).1).await, Ok(()));
    assert_eq!(deposit(&mut m, &mallory, &hub, &me, &grant(&mallory, &me, &to_bob).1).await, limited());
    let (first, envelope) = grant(&bob, &me, &to_bob);
    assert_eq!(deposit(&mut b, &bob, &hub, &me, &envelope).await, Ok(()));
    let (hers, envelope) = grant(&carol, &me, &to_carol);
    assert_eq!(deposit(&mut c, &carol, &hub, &me, &envelope).await, Ok(()));

    // the mailbox starts again; Bob's first renewal passes, and the next in turn; nobody else's
    drop((b, c, m));
    copy_dir(&dir.join("one"), &dir.join("two"));
    let server = open(&dir.join("two"), 1);
    let (mut b, mut c, mut m) = (bind(&server, &bob).await, bind(&server, &carol).await, bind(&server, &mallory).await);
    assert_eq!(deposit(&mut m, &mallory, &hub, &me, &grant(&mallory, &me, &first).1).await, limited());
    let (renewal, envelope) = grant(&bob, &me, &first);
    assert_eq!(deposit(&mut b, &bob, &hub, &me, &envelope).await, Ok(()));
    assert_eq!(deposit(&mut b, &bob, &hub, &me, &grant(&bob, &me, &renewal).1).await, Ok(()));
    // Carol's answer was entered by nobody: her device has to list it
    assert_eq!(deposit(&mut c, &carol, &hub, &me, &grant(&carol, &me, &hers).1).await, limited());
    let _ = std::fs::remove_dir_all(&dir);
}

/// What the messenger said.
#[derive(Default)]
struct Said {
    granted: usize,
    delivered: Vec<String>,
    refused: Vec<String>,
}

impl Host<MemoryStore> for Said {
    async fn output(&mut self, _engine: &Engine<MemoryStore>, out: Output) {
        match out {
            Output::Event(Event::Ui(Ui::Granted { .. })) => self.granted += 1,
            Output::Event(e @ (Event::Refused { .. } | Event::Error { .. } | Event::Drop { .. })) => self.refused.push(serde_json::to_string(&e).unwrap()),
            Output::Error(e) => self.refused.push(e),
            Output::GrantDelivered { to, .. } => self.delivered.push(to),
            _ => {}
        }
    }
}

/// Alice's identity directory, and TLS for the mailboxes she is given.
struct World {
    dir: PathBuf,
    id: Identity,
    cert: PathBuf,
    tls: tokio_rustls::TlsAcceptor,
}

fn world(tag: &str) -> World {
    let dir = temp(tag);
    let (cert, key) = dsip_transport::tls::ensure_self_signed(&dir, &["127.0.0.1".into(), "localhost".into()]).unwrap();
    let tls = dsip_transport::tls::acceptor(&cert, &key).unwrap();
    let id = Identity::init(&dir.join("alice"), "Alice", None, None).unwrap();
    World { dir, id, cert, tls }
}

/// A mailbox on a port of its own.
async fn served(w: &World, name: &str, limit: usize) -> (MailboxServer, String) {
    let tcp = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let uri = format!("wss://127.0.0.1:{}/dsip", tcp.local_addr().unwrap().port());
    let mut cfg = MailboxConfig::new(w.dir.join(name), uri.replace("wss://", "https://").replace("/dsip", "/blobs"));
    cfg.serve_any = Some(8);
    cfg.intro_limit = limit as _;
    let server = MailboxServer::open(cfg).unwrap();
    let (s, tls) = (server.clone(), w.tls.clone());
    tokio::spawn(async move { s.serve_tls(tcp, tls).await });
    (server, uri)
}

fn messenger(w: &World, mailbox: (String, String), state: &Value) -> Messenger<MemoryStore> {
    let key = w.id.identity_key().unwrap();
    let engine_identity = dsip_messenger::engine_identity(&w.id.meta.identity, &w.id.device, key, &w.id.delegation, "Alice");
    let engine = Engine::open(&engine_identity, &mailbox.0, &mailbox.1, MemoryStore::default(), state, now_s() as f64).unwrap();
    let cfg = Config { identity: w.id.meta.identity.clone(), device: w.id.device.clone(), delegation: w.id.delegation.clone(), mailbox,
                       resolver_files: vec![], ca: Some(w.cert.clone()), media_dir: w.dir.join("media"), host_key: "test".into() };
    Messenger::new(engine, cfg, vec![]).unwrap()
}

/// Drive the messenger for `ms`: its frames and its clock.
async fn run(mx: &mut Messenger<MemoryStore>, host: &mut Said, ms: u64) {
    let deadline = tokio::time::Instant::now() + Duration::from_millis(ms);
    let mut clock = tokio::time::interval(Duration::from_millis(100));
    loop {
        tokio::select! {
            _ = tokio::time::sleep_until(deadline) => return,
            _ = clock.tick() => mx.tick(host).await,
            Some(r) = mx.recv() => mx.received(host, r).await,
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_device_lists_the_grants_it_holds_however_they_came() {
    let w = world("device");
    let (server, uri) = served(&w, "one", 1).await;
    let hub = server.did().to_string();
    let me = w.id.meta.identity.clone();
    let (bob, carol, mallory) = (keys(), keys(), keys());
    let mut host = Said::default();
    let mut mx = messenger(&w, (hub.clone(), uri), &Value::Null);
    mx.connect(&mut host).await.unwrap();
    mx.sync(&mut host, true).await.unwrap();
    run(&mut mx, &mut host, 500).await;

    // Carol's grant comes through the mailbox, unsolicited; it takes her budget. The user has granted her in a call
    mx.engine_mut().dealt_with(&[carol.identity.did()]);
    let (hers, envelope) = grant(&carol, &me, &wire::new_id(now_s()));
    let mut c = bind(&server, &carol).await;
    assert_eq!(deposit(&mut c, &carol, &hub, &me, &envelope).await, Ok(()));
    // Bob's came over the relay: the calling side holds both by now, and says so
    let (his, relayed) = grant(&bob, &me, &wire::new_id(now_s()));
    run(&mut mx, &mut host, 500).await;
    assert_eq!(host.granted, 1);
    mx.engine_mut().note_grants(&[(carol.identity.did(), envelope), (bob.identity.did(), relayed)]);
    run(&mut mx, &mut host, 500).await;

    // both are listed: what each sends next passes, and nobody else's
    let (mut b, mut m) = (bind(&server, &bob).await, bind(&server, &mallory).await);
    spend(&mut b, &bob, &hub).await;
    spend(&mut m, &mallory, &hub).await;
    assert_eq!(deposit(&mut m, &mallory, &hub, &me, &grant(&mallory, &me, &hers).1).await, limited());
    let (hers, envelope) = grant(&carol, &me, &hers);
    assert_eq!(deposit(&mut c, &carol, &hub, &me, &envelope).await, Ok(()));
    let (second, envelope) = grant(&bob, &me, &his);
    assert_eq!(deposit(&mut b, &bob, &hub, &me, &envelope).await, Ok(()));
    run(&mut mx, &mut host, 500).await;
    assert_eq!(host.granted, 3);

    // at a new mailbox she lists what she holds, both again
    let state = mx.engine().state();
    drop(mx);
    let (server, uri) = served(&w, "two", 1).await;
    let hub = server.did().to_string();
    let mut mx = messenger(&w, (hub.clone(), uri), &state);
    mx.connect(&mut host).await.unwrap();
    mx.sync(&mut host, true).await.unwrap();
    run(&mut mx, &mut host, 800).await;
    let (mut b, mut c, mut m) = (bind(&server, &bob).await, bind(&server, &carol).await, bind(&server, &mallory).await);
    spend(&mut b, &bob, &hub).await;
    spend(&mut c, &carol, &hub).await;
    assert_eq!(deposit(&mut m, &mallory, &hub, &me, &grant(&mallory, &me, &hers).1).await, Ok(()));
    assert_eq!(deposit(&mut m, &mallory, &hub, &me, &grant(&mallory, &me, &hers).1).await, limited());
    assert_eq!(deposit(&mut c, &carol, &hub, &me, &grant(&carol, &me, &hers).1).await, Ok(()));
    let (third, envelope) = grant(&bob, &me, &second);
    assert_eq!(deposit(&mut b, &bob, &hub, &me, &envelope).await, Ok(()));
    run(&mut mx, &mut host, 500).await;

    // that mailbox loses its state and keeps its key: her cursor is not one of its own, and she lists them again
    let state = mx.engine().state();
    drop(mx);
    std::fs::create_dir_all(w.dir.join("three")).unwrap();
    std::fs::copy(w.dir.join("two").join("service.key"), w.dir.join("three").join("service.key")).unwrap();
    let (server, uri) = served(&w, "three", 1).await;
    assert_eq!(server.did(), hub);
    let mut mx = messenger(&w, (hub.clone(), uri), &state);
    mx.connect(&mut host).await.unwrap();
    mx.sync(&mut host, true).await.unwrap();
    run(&mut mx, &mut host, 800).await;
    let (mut b, mut m) = (bind(&server, &bob).await, bind(&server, &mallory).await);
    spend(&mut b, &bob, &hub).await;
    assert_eq!(deposit(&mut m, &mallory, &hub, &me, &grant(&mallory, &me, &third).1).await, Ok(()));
    assert_eq!(deposit(&mut m, &mallory, &hub, &me, &grant(&mallory, &me, &third).1).await, limited());
    assert_eq!(deposit(&mut b, &bob, &hub, &me, &grant(&bob, &me, &third).1).await, Ok(()));
    assert!(host.refused.is_empty(), "{:?}", host.refused);
    let _ = std::fs::remove_dir_all(&w.dir);
}

/// Whether what `by` sends after `follows` passes at a mailbox that takes one first-contact deposit a sender: its id.
async fn follows(server: &MailboxServer, by: &Keys, me: &str, follows: &str) -> Option<String> {
    let hub = server.did().to_string();
    let mut conn = bind(server, by).await;
    // its budget is spent, by this or by what it sent before
    let nobody = KeyPair::generate().did();
    let _ = deposit(&mut conn, by, &hub, &nobody, &grant(by, &nobody, &wire::new_id(now_s())).1).await;
    let (id, envelope) = grant(by, me, follows);
    let answer = deposit(&mut conn, by, &hub, me, &envelope).await;
    assert!(answer == Ok(()) || answer == limited(), "{answer:?}");
    answer.is_ok().then_some(id)
}

/// Spec: M§5.7 (2.0, spec-gap 240).
#[tokio::test(flavor = "multi_thread")]
async fn grants_of_many_strangers_leave_the_contacts_entries_alone() {
    let w = world("strangers");
    let many = dsip_messaging::mailbox::GRANTS_HELD_KEPT + 8;
    let (server, uri) = served(&w, "one", 1).await;
    let hub = server.did().to_string();
    let me = w.id.meta.identity.clone();
    let bob = keys();
    let mut host = Said::default();
    let mut mx = messenger(&w, (hub.clone(), uri), &Value::Null);
    let (his, relayed) = grant(&bob, &me, &wire::new_id(now_s()));
    let his_grant = (bob.identity.did(), relayed);
    mx.engine_mut().note_grants(std::slice::from_ref(&his_grant));
    mx.connect(&mut host).await.unwrap();
    mx.sync(&mut host, true).await.unwrap();
    run(&mut mx, &mut host, 500).await;

    // more strangers than the mailbox keeps entries each send one; the device takes them all
    let mut strangers = vec![];
    for n in 0..many {
        let k = keys();
        let (id, envelope) = grant(&k, &me, &wire::new_id(now_s()));
        assert_eq!(deposit(&mut bind(&server, &k).await, &k, &hub, &me, &envelope).await, Ok(()));
        strangers.push((k, id, envelope));
        // her inbox holds one that nobody asked for: each is delivered before the next comes
        for _ in 0..500 {
            if host.granted <= n {
                run(&mut mx, &mut host, 20).await;
            }
        }
        assert_eq!(host.granted, n + 1);
    }
    // the calling side was given two of them to hold, and says so
    let said: Vec<_> = strangers[..2].iter().map(|(k, _, e)| (k.identity.did(), e.clone())).chain([his_grant]).collect();
    mx.engine_mut().note_grants(&said);
    run(&mut mx, &mut host, 800).await;

    let (server, mut mx) = restarted(&w, mx, &mut host, "one", "two").await;
    let (first, second) = (&strangers[0], &strangers[1]);
    let his = follows(&server, &bob, &me, &his).await.expect("the contact's entry is there");
    assert!(follows(&server, &first.0, &me, &first.1).await.is_none());
    assert!(follows(&server, &second.0, &me, &second.1).await.is_none());

    // the user answers the first: what it sent is listed, and the second's is not
    mx.engine_mut().grant(&first.0.identity.did(), None, now_s() as f64);
    run(&mut mx, &mut host, 800).await;
    let hers = follows(&server, &first.0, &me, &first.1).await.expect("listed once the user dealt with them");
    assert!(follows(&server, &second.0, &me, &second.1).await.is_none());
    run(&mut mx, &mut host, 500).await;

    // both sides start again
    let (server, mut mx) = restarted(&w, mx, &mut host, "two", "three").await;
    let hers = follows(&server, &first.0, &me, &hers).await.expect("still listed");
    run(&mut mx, &mut host, 500).await;
    assert!(follows(&server, &second.0, &me, &second.1).await.is_none());

    // and a mailbox that has no list is told of the two, and of no stranger
    let state = mx.engine().state();
    drop(mx);
    let (server, uri) = served(&w, "other", 1).await;
    let mut mx = messenger(&w, (server.did().to_string(), uri), &state);
    mx.connect(&mut host).await.unwrap();
    mx.sync(&mut host, true).await.unwrap();
    run(&mut mx, &mut host, 800).await;
    assert!(follows(&server, &bob, &me, &his).await.is_some());
    assert!(follows(&server, &first.0, &me, &hers).await.is_some());
    assert!(follows(&server, &second.0, &me, &second.1).await.is_none());
    assert!(host.refused.is_empty(), "{:?}", host.refused);
    let _ = std::fs::remove_dir_all(&w.dir);
}

/// A state of v2026.12.20 has one grant of each identity and not how it came.
///
/// Spec: M§5.7 (2.0, spec-gap 240).
#[tokio::test(flavor = "multi_thread")]
async fn a_device_upgraded_lists_the_grants_of_those_its_user_dealt_with() {
    let w = world("upgraded");
    let (server, uri) = served(&w, "one", 1).await;
    let me = w.id.meta.identity.clone();
    let (bob, carol) = (keys(), keys());
    let (his, relayed) = grant(&bob, &me, &wire::new_id(now_s()));
    let (hers, unasked) = grant(&carol, &me, &wire::new_id(now_s()));
    let held = [(bob.identity.did(), relayed), (carol.identity.did(), unasked)];
    let mut old = messenger(&w, (server.did().to_string(), uri.clone()), &Value::Null);
    old.engine_mut().set_grants(&held.iter().cloned().collect());
    let mut state = old.engine().state();
    drop(old);
    assert!(state.as_object_mut().unwrap().remove("held_grants").is_some());

    let mut host = Said::default();
    let mut mx = messenger(&w, (server.did().to_string(), uri), &state);
    mx.engine_mut().note_grants(&held);
    mx.connect(&mut host).await.unwrap();
    mx.sync(&mut host, true).await.unwrap();
    run(&mut mx, &mut host, 500).await;
    assert!(follows(&server, &bob, &me, &his).await.is_none(), "neither says that it was asked for");
    mx.engine_mut().dealt_with(&[bob.identity.did()]);
    run(&mut mx, &mut host, 500).await;
    assert!(follows(&server, &bob, &me, &his).await.is_some());
    assert!(follows(&server, &carol, &me, &hers).await.is_none());
    assert!(host.refused.is_empty(), "{:?}", host.refused);
    let _ = std::fs::remove_dir_all(&w.dir);
}

/// Stop the messenger and the mailbox `from`, and start both again from what they kept, the mailbox as `to`.
async fn restarted(w: &World, mx: Messenger<MemoryStore>, host: &mut Said, from: &str, to: &str) -> (MailboxServer, Messenger<MemoryStore>) {
    let state = mx.engine().state();
    drop(mx);
    copy_dir(&w.dir.join(from), &w.dir.join(to));
    let (server, uri) = served(w, to, 1).await;
    let mut mx = messenger(w, (server.did().to_string(), uri), &state);
    mx.connect(host).await.unwrap();
    mx.sync(host, true).await.unwrap();
    run(&mut mx, host, 800).await;
    (server, mx)
}

#[tokio::test(flavor = "multi_thread")]
async fn a_blocked_contacts_next_grant_is_first_contact_until_it_is_unblocked() {
    let w = world("blocked");
    let (server, uri) = served(&w, "one", 1).await;
    let hub = server.did().to_string();
    let me = w.id.meta.identity.clone();
    let (bob, carol) = (keys(), keys());
    let mut host = Said::default();
    let mut mx = messenger(&w, (hub.clone(), uri), &Value::Null);
    let (his, relayed) = grant(&bob, &me, &wire::new_id(now_s()));
    let (hers, also) = grant(&carol, &me, &wire::new_id(now_s()));
    let held = [(bob.identity.did(), relayed), (carol.identity.did(), also)];
    mx.engine_mut().note_grants(&held);
    mx.connect(&mut host).await.unwrap();
    mx.sync(&mut host, true).await.unwrap();
    // an introduction to Bob is out too: its entry goes with the grants'
    mx.engine_mut().hold_key_record(&bob.identity.record_b64());
    let intro = mx.engine_mut().introduce(&bob.identity.did(), "lunch?", false, now_s() as f64).unwrap();
    mx.send_frame(&mut host, &intro.send).await.unwrap();
    run(&mut mx, &mut host, 800).await;

    let (mut b, mut c) = (bind(&server, &bob).await, bind(&server, &carol).await);
    spend(&mut c, &carol, &hub).await;
    let (his, envelope) = grant(&bob, &me, &his);
    assert_eq!(deposit(&mut b, &bob, &hub, &me, &envelope).await, Ok(()));
    run(&mut mx, &mut host, 500).await;
    assert_eq!(host.granted, 1);

    mx.engine_mut().set_blocked(&[bob.identity.did()]);
    run(&mut mx, &mut host, 500).await;
    // what Bob sends next is counted, then limited; Carol's passes
    let (next, envelope) = grant(&bob, &me, &his);
    assert_eq!(deposit(&mut b, &bob, &hub, &me, &envelope).await, Ok(()));
    assert_eq!(deposit(&mut b, &bob, &hub, &me, &grant(&bob, &me, &next).1).await, limited());
    assert_eq!(deposit(&mut b, &bob, &hub, &me, &grant(&bob, &me, &intro.id).1).await, limited());
    let (hers, envelope) = grant(&carol, &me, &hers);
    assert_eq!(deposit(&mut c, &carol, &hub, &me, &envelope).await, Ok(()));

    // after a restart of each side, with the calling side saying all it holds again, nothing of Bob's is listed
    drop((b, c));
    let (server, mut mx) = restarted(&w, mx, &mut host, "one", "two").await;
    mx.engine_mut().note_grants(&held);
    run(&mut mx, &mut host, 500).await;
    let (mut b, mut c) = (bind(&server, &bob).await, bind(&server, &carol).await);
    assert_eq!(deposit(&mut b, &bob, &hub, &me, &grant(&bob, &me, &next).1).await, limited());
    let (hers, envelope) = grant(&carol, &me, &hers);
    assert_eq!(deposit(&mut c, &carol, &hub, &me, &envelope).await, Ok(()));

    // unblocked, the latest of his she holds is listed again
    mx.engine_mut().set_blocked(&[]);
    run(&mut mx, &mut host, 500).await;
    let (next, envelope) = grant(&bob, &me, &next);
    assert_eq!(deposit(&mut b, &bob, &hub, &me, &envelope).await, Ok(()));
    run(&mut mx, &mut host, 500).await;

    // blocked while the mailbox is away: it is told at the next binding
    mx.lost_connection();
    mx.engine_mut().set_blocked(&[bob.identity.did()]);
    drop((b, c));
    let (server, _mx) = restarted(&w, mx, &mut host, "two", "three").await;
    let (mut b, mut c) = (bind(&server, &bob).await, bind(&server, &carol).await);
    assert_eq!(deposit(&mut b, &bob, &hub, &me, &grant(&bob, &me, &next).1).await, limited());
    assert_eq!(deposit(&mut c, &carol, &hub, &me, &grant(&carol, &me, &hers).1).await, Ok(()));
    assert!(host.refused.is_empty(), "{:?}", host.refused);
    let _ = std::fs::remove_dir_all(&w.dir);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_grant_deposited_again_is_stored_and_the_device_ignores_the_copy() {
    let w = world("again");
    let (server, uri) = served(&w, "one", 1).await;
    let hub = server.did().to_string();
    let me = w.id.meta.identity.clone();
    let bob = keys();
    let mut host = Said::default();
    let mut mx = messenger(&w, (hub.clone(), uri), &Value::Null);
    let (his, relayed) = grant(&bob, &me, &wire::new_id(now_s()));
    mx.engine_mut().note_grants(&[(bob.identity.did(), relayed)]);
    mx.connect(&mut host).await.unwrap();
    mx.sync(&mut host, true).await.unwrap();
    run(&mut mx, &mut host, 800).await;
    let mut b = bind(&server, &bob).await;
    spend(&mut b, &bob, &hub).await;

    // Bob's follower twice, as after a lost answer, and the one after it
    let (next, envelope) = grant(&bob, &me, &his);
    assert_eq!(deposit(&mut b, &bob, &hub, &me, &envelope).await, Ok(()));
    assert_eq!(deposit(&mut b, &bob, &hub, &me, &envelope).await, Ok(()));
    run(&mut mx, &mut host, 500).await;
    assert_eq!(host.granted, 1, "one event for the two");
    assert_eq!(deposit(&mut b, &bob, &hub, &me, &grant(&bob, &me, &next).1).await, Ok(()));
    run(&mut mx, &mut host, 500).await;
    assert_eq!(host.granted, 2);
    assert!(host.refused.is_empty(), "{:?}", host.refused);
    let _ = std::fs::remove_dir_all(&w.dir);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_contacts_grant_refused_at_the_quota_is_delivered_when_there_is_room() {
    let w = world("quota");
    let bob = Identity::init(&w.dir.join("bob"), "Bob", None, None).unwrap();
    let his = Keys { identity: bob.identity_key().unwrap().clone(), device: bob.device.clone(), delegation: bob.delegation.clone() };
    let me = w.id.meta.identity.clone();
    let (held, first) = grant(&his, &me, &wire::new_id(now_s()));
    // room for one grant and a half
    let tcp = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let uri = format!("wss://127.0.0.1:{}/dsip", tcp.local_addr().unwrap().port());
    let mut cfg = MailboxConfig::new(w.dir.join("one"), uri.replace("wss://", "https://").replace("/dsip", "/blobs"));
    cfg.serve_any = Some(8);
    cfg.quota_bytes = first.len() as i64 * 3 / 2;
    let server = MailboxServer::open(cfg).unwrap();
    let hub = server.did().to_string();
    let (s, tls) = (server.clone(), w.tls.clone());
    tokio::spawn(async move { s.serve_tls(tcp, tls).await });

    // a mailbox in `queue` mode lets go of what her device has acknowledged (M§4.4)
    let hers = Keys { identity: w.id.identity_key().unwrap().clone(), device: w.id.device.clone(), delegation: w.id.delegation.clone() };
    {
        let mut a = bind(&server, &hers).await;
        let queue = wire::message(&hers.device, "mailbox-config", &hub, now_s(), wire::TTL_S, json!({"subject": me, "mode": "queue"}));
        assert_eq!(answer(&mut a, &queue).await["type"], "accepted");
    }
    // Alice holds a grant of Bob's, and goes away
    let mut host = Said::default();
    let mut mx = messenger(&w, (hub.clone(), uri.clone()), &Value::Null);
    mx.engine_mut().note_grants(&[(his.identity.did(), first)]);
    mx.connect(&mut host).await.unwrap();
    mx.sync(&mut host, true).await.unwrap();
    run(&mut mx, &mut host, 800).await;
    let state = mx.engine().state();
    drop(mx);

    // Bob's messenger finds her mailbox in her document
    let mut bobs = bobs_messenger(&w, &bob, &(hub.clone(), uri.clone()), &Value::Null);
    let mut said = Said::default();
    let (second, envelope) = grant(&his, &me, &held);
    assert!(bobs.deposit_grant(&said, &me, &envelope).await.unwrap(), "stored");
    let (_, envelope) = grant(&his, &me, &second);
    assert!(!bobs.deposit_grant(&said, &me, &envelope).await.unwrap(), "no room: kept");
    run(&mut bobs, &mut said, 1500).await;
    assert_eq!(bobs.engine().grants_due(now_s() as f64 + 20.0).len(), 1, "refused again, and still kept");

    // Alice comes back, takes the first and acknowledges it: the second is accepted, and reaches her
    let mut mx = messenger(&w, (hub.clone(), uri), &state);
    mx.connect(&mut host).await.unwrap();
    mx.sync(&mut host, true).await.unwrap();
    run(&mut mx, &mut host, 500).await;
    assert_eq!(host.granted, 1);
    mx.sync(&mut host, true).await.unwrap(); // its `ack_through` makes the room
    for _ in 0..24 {
        run(&mut bobs, &mut said, 250).await;
        run(&mut mx, &mut host, 250).await;
    }
    assert_eq!(host.granted, 2);
    assert!(bobs.engine().grants_due(now_s() as f64 + 20.0).is_empty(), "accepted once, not deposited again");
    assert_eq!(said.delivered, std::slice::from_ref(&me), "said of the one that was kept, for the engine that issued it (spec-gap 236)");
    assert!(host.refused.is_empty() && said.refused.is_empty(), "{:?} {:?}", host.refused, said.refused);
    let _ = std::fs::remove_dir_all(&w.dir);
}

/// Bob's messenger, which finds Alice's mailbox `hers` in her document; it is never connected to his own.
fn bobs_messenger(w: &World, bob: &Identity, hers: &(String, String), state: &Value) -> Messenger<MemoryStore> {
    let me = &w.id.meta.identity;
    let mut doc = dsip_messenger::did_document(me, w.id.identity_key().unwrap(), &hers.0, &hers.1);
    doc["id"] = json!(me);
    let file = w.dir.join("alice.json");
    std::fs::write(&file, doc.to_string()).unwrap();
    let engine_identity = dsip_messenger::engine_identity(&bob.meta.identity, &bob.device, bob.identity_key().unwrap(), &bob.delegation, "Bob");
    let engine = Engine::open(&engine_identity, &hers.0, &hers.1, MemoryStore::default(), state, now_s() as f64).unwrap();
    let cfg = Config { identity: bob.meta.identity.clone(), device: bob.device.clone(), delegation: bob.delegation.clone(), mailbox: hers.clone(),
                       resolver_files: vec![file], ca: Some(w.cert.clone()), media_dir: w.dir.join("bobs"), host_key: "test".into() };
    Messenger::new(engine, cfg, vec![]).unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn a_requester_away_for_days_gets_the_grant() {
    // core §19.4 "Validity of a grant's delivery" (2.0, spec-gap 254). The clock is the real one, so what waited two days
    // here was issued two days ago
    const DAY: i64 = 86_400;
    let w = world("days");
    let bob = Identity::init(&w.dir.join("bob"), "Bob", None, None).unwrap();
    let his = Keys { identity: bob.identity_key().unwrap().clone(), device: bob.device.clone(), delegation: bob.delegation.clone() };
    let me = w.id.meta.identity.clone();
    let ago = now_s() - 2 * DAY;

    // Alice's mailbox is away when Bob answers her, and when he changes the answer; his messenger stops and starts
    let port = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap().local_addr().unwrap().port();
    let uri = format!("wss://127.0.0.1:{port}/dsip");
    let open = |name: &str| {
        let mut cfg = MailboxConfig::new(w.dir.join(name), format!("https://127.0.0.1:{port}/blobs"));
        cfg.serve_any = Some(8);
        cfg.intro_limit = 3;
        MailboxServer::open(cfg).unwrap()
    };
    let server = open("one");
    let hers = (server.did().to_string(), uri.clone());
    let asked = wire::new_id(ago);
    {
        // she told it of the introduction Bob answers, which enrols her, and went away
        let hers = Keys { identity: w.id.identity_key().unwrap().clone(), device: w.id.device.clone(), delegation: w.id.delegation.clone() };
        let mut a = bind(&server, &hers).await;
        let listed = wire::message(&hers.device, "mailbox-config", server.did(), now_s(), wire::TTL_S,
            json!({"subject": me, "introductions": [{"id": asked, "to": bob.meta.identity}]}));
        assert_eq!(answer(&mut a, &listed).await["type"], "accepted");
    }
    let mut said = Said::default();
    let mut bobs = bobs_messenger(&w, &bob, &hers, &Value::Null);
    let (first, envelope) = grant_issued(&his, &me, &asked, ago, 7 * DAY);
    assert!(!bobs.deposit_grant(&said, &me, &envelope).await.unwrap(), "kept");
    let (changed, envelope) = grant_issued(&his, &me, &first, ago, 7 * DAY);
    assert!(!bobs.deposit_grant(&said, &me, &envelope).await.unwrap(), "kept, in place of the first");
    let state = bobs.engine().state();
    drop(bobs);
    let tcp = tokio::net::TcpListener::bind(("127.0.0.1", port)).await.unwrap();
    let (s, tls) = (server.clone(), w.tls.clone());
    let serving = tokio::spawn(async move { s.serve_tls(tcp, tls).await });
    let mut bobs = bobs_messenger(&w, &bob, &hers, &state);
    run(&mut bobs, &mut said, 4000).await;
    let queued = |m: &Messenger<MemoryStore>| m.engine().state()["grant_outbox"]["grants"].as_object().map_or(0, |g| g.len());
    assert_eq!(queued(&bobs), 0, "accepted: {:?}", said.refused);

    // that mailbox stops and another starts from what it kept; then she comes back
    serving.abort();
    let _ = serving.await;
    copy_dir(&w.dir.join("one"), &w.dir.join("two"));
    let server = open("two");
    assert_eq!(server.did(), hers.0);
    let tcp = tokio::net::TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let uri = format!("wss://127.0.0.1:{}/dsip", tcp.local_addr().unwrap().port());
    let (s, tls) = (server.clone(), w.tls.clone());
    tokio::spawn(async move { s.serve_tls(tcp, tls).await });
    let mut host = Said::default();
    let mut mx = messenger(&w, (hers.0.clone(), uri), &Value::Null);
    mx.connect(&mut host).await.unwrap();
    mx.sync(&mut host, true).await.unwrap();
    run(&mut mx, &mut host, 800).await;
    assert_eq!(host.granted, 1, "the changed one alone: {:?}", host.refused);
    let held = mx.engine().grant_held(&bob.meta.identity).unwrap();
    assert_eq!(held, envelope);
    assert!(dsip_core::b64::decode(held.split('.').nth(1).unwrap()).is_some_and(|p| String::from_utf8_lossy(&p).contains(&changed)));

    // deposited again it is accepted, and her device, started again, ignores it (M§14.1); one that asks for more than
    // seven days, or is past its end, is refused
    let mut b = bind(&server, &his).await;
    assert_eq!(deposit(&mut b, &his, &hers.0, &me, &envelope).await, Ok(()));
    let state = mx.engine().state();
    let mailbox = (hers.0.clone(), mx.engine().mailbox().uri);
    drop(mx);
    let mut mx = messenger(&w, mailbox, &state);
    mx.connect(&mut host).await.unwrap();
    mx.sync(&mut host, true).await.unwrap();
    run(&mut mx, &mut host, 800).await;
    assert_eq!(host.granted, 1);
    for (at, for_s) in [(now_s(), 7 * DAY + 1), (ago, DAY)] {
        let (_, no) = grant_issued(&his, &me, &changed, at, for_s);
        assert_eq!(deposit(&mut b, &his, &hers.0, &me, &no).await, Err("policy.blocked".into()));
    }
    assert!(host.refused.is_empty(), "{:?}", host.refused);
    let _ = std::fs::remove_dir_all(&w.dir);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_grant_kept_is_not_sent_once_it_is_withdrawn_or_its_grantee_blocked() {
    let w = world("withdrawn");
    let bob = Identity::init(&w.dir.join("bob"), "Bob", None, None).unwrap();
    let his = Keys { identity: bob.identity_key().unwrap().clone(), device: bob.device.clone(), delegation: bob.delegation.clone() };
    let me = w.id.meta.identity.clone();
    let hers = (KeyPair::generate().did(), "wss://127.0.0.1:9/dsip".to_string());
    let said = Said::default();
    let mut bobs = bobs_messenger(&w, &bob, &hers, &Value::Null);
    let week = |session: &str| grant_issued(&his, &me, session, now_s(), 7 * 86_400);
    let due = |m: &Messenger<MemoryStore>| m.engine().grants_due(now_s() as f64 + 60.0).len();
    let ((one, first), (_, second)) = (week(&wire::new_id(now_s())), week(&wire::new_id(now_s())));
    for g in [&first, &second] {
        assert!(!bobs.deposit_grant(&said, &me, g).await.unwrap());
    }
    assert_eq!(due(&bobs), 2);
    assert!(bobs.withdraw_grant(&said, &one).unwrap());
    assert_eq!((due(&bobs), bobs.withdraw_grants_to(&said, &me).unwrap(), due(&bobs)), (1, 1, 0));
    assert!(!bobs.deposit_grant(&said, &me, &second).await.unwrap());
    bobs.engine_mut().set_blocked(std::slice::from_ref(&me));
    assert_eq!(due(&bobs), 0);
    assert!(bobs.deposit_grant(&said, &me, &second).await.is_err(), "nothing is queued for a blocked identity");
    let _ = std::fs::remove_dir_all(&w.dir);
}

/// Alice withdraws the grants she gave Bob. Her device tells her mailbox, which serves him nothing more by them: neither the
/// KeyPackages he would add her to a group with, nor after it lost its state and started anew. Carol's grant still counts.
///
/// Spec: M§5.7 `revoked_grants`, M§14.2 (an id listed there authorizes nothing), core §19.4.
#[tokio::test(flavor = "multi_thread")]
async fn a_grant_withdrawn_admits_no_longer_at_the_mailbox() {
    let w = world("revoked");
    let (server, uri) = served(&w, "one", 9).await;
    let hub = server.did().to_string();
    let me = w.id.meta.identity.clone();
    let hers = Keys { identity: w.id.identity_key().unwrap().clone(), device: w.id.device.clone(), delegation: w.id.delegation.clone() };
    let (bob, carol) = (keys(), keys());
    // his grant was renewed: he may present either
    let ((first, first_env), (next, next_env)) = (grant(&hers, &bob.identity.did(), "x"), grant(&hers, &bob.identity.did(), "y"));
    let (_, carols) = grant(&hers, &carol.identity.did(), "z");
    let mut host = Said::default();
    let mut mx = messenger(&w, (hub.clone(), uri), &Value::Null);
    mx.connect(&mut host).await.unwrap();
    mx.sync(&mut host, true).await.unwrap();
    let up = mx.engine_mut().key_packages_frame(4, now_s() as f64).unwrap();
    mx.send_frame(&mut host, &up).await.unwrap();
    run(&mut mx, &mut host, 800).await;

    async fn fetch(server: &MailboxServer, by: &Keys, target: &str, grant: &str) -> String {
        let mut c = bind(server, by).await;
        let ask = wire::message(&by.device, "key-package-fetch", server.did(), now_s(), wire::TTL_S, json!({"target": target, "grant": grant}));
        let a = answer(&mut c, &ask).await;
        a["reason"].as_str().or(a["type"].as_str()).unwrap_or_default().to_string()
    }
    for g in [&first_env, &next_env] {
        assert_eq!(fetch(&server, &bob, &me, g).await, "key-packages");
    }
    assert_eq!(fetch(&server, &carol, &me, &carols).await, "key-packages");

    let until = now_s() + 30 * 86_400;
    let withdrawn = [(first, until), (next, until)];
    mx.engine_mut().note_revoked_grants(&withdrawn);
    run(&mut mx, &mut host, 800).await;
    for g in [&first_env, &next_env] {
        assert_eq!(fetch(&server, &bob, &me, g).await, "policy.first-contact-required");
    }
    assert_eq!(fetch(&server, &carol, &me, &carols).await, "key-packages");
    assert!(host.refused.is_empty() && mx.engine().settled(), "{:?}", host.refused);

    // another mailbox, or one that lost everything, is told as well, from what the device kept
    let state = mx.engine().state();
    drop(mx);
    let (server, uri) = served(&w, "two", 9).await;
    let mut mx = messenger(&w, (server.did().to_string(), uri), &state);
    mx.connect(&mut host).await.unwrap();
    mx.sync(&mut host, true).await.unwrap();
    let up = mx.engine_mut().key_packages_frame(4, now_s() as f64).unwrap();
    mx.send_frame(&mut host, &up).await.unwrap();
    run(&mut mx, &mut host, 1500).await;
    assert_eq!(fetch(&server, &bob, &me, &next_env).await, "policy.first-contact-required");
    assert_eq!(fetch(&server, &carol, &me, &carols).await, "key-packages");
    let _ = std::fs::remove_dir_all(&w.dir);
}

/// A front of `server` that answers a `mailbox-config` with `grants_held` as one from before spec-gap 241 does:
/// `schema-invalid`, naming no request. Everything else passes. Returns its URI, and every `mailbox-config` seen.
async fn from_before(w: &World, server: MailboxServer, key: KeyPair) -> (String, std::sync::Arc<std::sync::Mutex<Vec<Value>>>) {
    let tcp = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let uri = format!("wss://127.0.0.1:{}/dsip", tcp.local_addr().unwrap().port());
    let seen = std::sync::Arc::new(std::sync::Mutex::new(vec![]));
    let (tls, configs) = (w.tls.clone(), seen.clone());
    tokio::spawn(async move {
        loop {
            let (socket, _) = tcp.accept().await.unwrap();
            let (tls, server, key, configs) = (tls.clone(), server.clone(), key.clone(), configs.clone());
            tokio::spawn(async move {
                let mut client = tokio_tungstenite::accept_async(tls.accept(socket).await.unwrap()).await.unwrap();
                let (ours, theirs) = tokio::io::duplex(1 << 20);
                tokio::spawn(async move {
                    let _ = server.accept(theirs).await;
                });
                let (mut inner, _) = tokio_tungstenite::client_async("ws://mailbox.invalid/dsip", ours).await.unwrap();
                loop {
                    tokio::select! {
                        f = client.next() => {
                            let Some(Ok(f)) = f else { return };
                            let p = f.to_text().ok().and_then(|t| Envelope::from_frame(t).ok()).and_then(|e| wire::payload_of(&e)).unwrap_or_default();
                            if p["type"] == "mailbox-config" {
                                configs.lock().unwrap().push(p.clone());
                            }
                            if p.get("grants_held").is_some() || p.get("dropped_contacts").is_some() {
                                let to = p["from"].as_str().unwrap();
                                let e = wire::error(&key, to, now_s(), None, "transport.routing-refused", Some("schema-invalid"));
                                client.send(Ws::Text(e.frame().into())).await.unwrap();
                            } else if inner.send(f).await.is_err() {
                                return;
                            }
                        }
                        f = inner.next() => {
                            let Some(Ok(f)) = f else { return };
                            if client.send(f).await.is_err() {
                                return;
                            }
                        }
                    }
                }
            });
        }
    });
    (uri, seen)
}

#[tokio::test(flavor = "multi_thread")]
async fn a_mailbox_that_does_not_take_the_list_refuses_nothing_else() {
    let w = world("before");
    let mut cfg = MailboxConfig::new(w.dir.join("one"), "https://mailbox.invalid/blobs".into());
    cfg.serve_any = Some(8);
    cfg.intro_limit = 1;
    let server = MailboxServer::open(cfg).unwrap();
    let hub = server.did().to_string();
    let key = KeyPair::from_hex(&std::fs::read_to_string(w.dir.join("one").join("service.key")).unwrap()).unwrap();
    assert_eq!(key.did(), hub);
    let (uri, configs) = from_before(&w, server.clone(), key).await;
    let me = w.id.meta.identity.clone();
    let (bob, carol, mallory) = (keys(), keys(), keys());
    let mut host = Said::default();
    let mut mx = messenger(&w, (hub.clone(), uri), &Value::Null);
    mx.engine_mut().note_grants(&[(bob.identity.did(), grant(&bob, &me, &wire::new_id(now_s())).1)]);
    mx.connect(&mut host).await.unwrap();
    mx.sync(&mut host, true).await.unwrap();
    // her introduction to Carol, listed in the same session
    mx.engine_mut().hold_key_record(&carol.identity.record_b64());
    let intro = mx.engine_mut().introduce(&carol.identity.did(), "lunch?", false, now_s() as f64).unwrap();
    mx.send_frame(&mut host, &intro.send).await.unwrap();
    run(&mut mx, &mut host, 1500).await;
    // it was refused once, in a message of its own, and is not sent again on every tick or binding
    let lists = || configs.lock().unwrap().iter().filter(|c| c.get("grants_held").is_some()).cloned().collect::<Vec<_>>();
    assert_eq!(lists().len(), 1);
    assert_eq!(lists()[0].get("introductions"), None);
    assert_eq!(host.refused.len(), 1, "{:?}", host.refused);
    assert!(host.refused[0].contains("held grants"), "{:?}", host.refused);
    assert!(mx.engine().settled(), "nothing waits for an answer that does not come");
    mx.lost_connection();
    mx.connect(&mut host).await.unwrap();
    mx.sync(&mut host, true).await.unwrap();
    run(&mut mx, &mut host, 1000).await;
    assert_eq!(lists().len(), 1);
    // a contact blocked is said once too, and refused alone
    mx.engine_mut().set_blocked(&[bob.identity.did()]);
    run(&mut mx, &mut host, 1000).await;
    assert_eq!(configs.lock().unwrap().iter().filter(|c| c.get("dropped_contacts").is_some()).count(), 1);
    assert_eq!((lists().len(), host.refused.len()), (1, 2), "{:?}", host.refused);
    assert!(host.refused[1].contains("dropped contacts"), "{:?}", host.refused);
    assert!(mx.engine().settled());
    // the introduction is listed: Carol's answer passes when her budget is spent
    let (mut c, mut m) = (bind(&server, &carol).await, bind(&server, &mallory).await);
    spend(&mut c, &carol, &hub).await;
    assert_eq!(deposit(&mut m, &mallory, &hub, &me, &grant(&mallory, &me, &intro.id).1).await, Ok(()));
    assert_eq!(deposit(&mut m, &mallory, &hub, &me, &grant(&mallory, &me, &intro.id).1).await, limited());
    assert_eq!(deposit(&mut c, &carol, &hub, &me, &grant(&carol, &me, &intro.id).1).await, Ok(()));
    let _ = std::fs::remove_dir_all(&w.dir);
}
