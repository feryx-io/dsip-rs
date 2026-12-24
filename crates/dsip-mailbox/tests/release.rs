//! A release of an identity waits 604,800 s at its mailbox: the identity is served as before, the `hello` to each of its
//! devices says when the release takes effect, a device bound all along binds again and learns of it, and any device
//! cancels it. A waiting release outlasts a restart, and one that comes due deletes what is held and frees the place.
//!
//! Spec: M§4.1 "Release", M§4.3 `release_at`, M§5.7 `release` (2.0, spec-gap 237).

use std::path::{Path, PathBuf};
use std::time::Duration;

use dsip_core::did::StaticResolver;
use dsip_core::envelope::{sign, Envelope};
use dsip_core::keys::KeyPair;
use dsip_core::version::Supported;
use dsip_mailbox::{wire, MailboxConfig, MailboxServer};
use dsip_messaging::enrolment::T_RELEASE_S;
use dsip_messaging_device::{Event, MemoryStore, Ui};
use dsip_messenger::{Config, Engine, Host, Messenger, Output};
use dsip_transport::conn::{ConnectParams, Connection};
use dsip_transport::now_s;
use dsip_transport::verify::SeenIds;
use serde_json::{json, Value};

const CAPS: &[&str] = &["dsip.signaling", "dsip.messaging"];

struct Device {
    identity: KeyPair,
    device: KeyPair,
    delegation: Envelope,
}

/// A new device of `identity`, delegated for `left` seconds.
fn device(identity: &KeyPair, left: i64) -> Device {
    let device = KeyPair::generate();
    let now = now_s();
    let p = dsip_core::delegation::delegation_payload(&identity.did(), &device.did(), now - 60, now + left, CAPS, Some(&device.mls_public()));
    Device { delegation: sign(&p, identity, &identity.kid()), identity: identity.clone(), device }
}

fn dir(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("dsip-mailbox-release-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

/// A mailbox that serves `owners` and enrols one more identity.
fn open(dir: &Path, owners: &[String]) -> MailboxServer {
    let mut cfg = MailboxConfig::new(dir.join("mailbox"), "https://mailbox.invalid/blobs".into());
    cfg.serve_any = Some(1);
    cfg.owners = owners.to_vec();
    MailboxServer::open(cfg).unwrap()
}

async fn bind(server: &MailboxServer, k: &Device) -> Connection {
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

fn release_at(c: &Connection) -> Option<i64> {
    wire::release_at(&c.relay.capabilities)
}

/// The answer to `kind` with `fields`, sent from `k`'s device.
async fn ask(conn: &mut Connection, k: &Device, server: &MailboxServer, kind: &str, fields: Value) -> Value {
    let env = wire::message(&k.device, kind, server.did(), now_s(), wire::TTL_S, fields);
    let id = wire::read_payload(&env).unwrap()["id"].clone();
    conn.send(&env).await.unwrap();
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            let p = wire::read_payload(&Envelope::from_frame(&conn.recv().await.unwrap().expect("open")).unwrap()).unwrap();
            if p["in_reply_to"] == id {
                return p;
            }
        }
    })
    .await
    .expect("answered")
}

async fn release(conn: &mut Connection, k: &Device, server: &MailboxServer, on: bool) -> Value {
    ask(conn, k, server, "mailbox-config", json!({"subject": k.identity.did(), "release": on})).await
}

/// The mailbox ended the connection.
async fn closed(conn: &mut Connection) -> bool {
    tokio::time::timeout(Duration::from_secs(10), async { while let Ok(Some(_)) = conn.recv().await {} }).await.is_ok()
}

async fn enrolled(server: &MailboxServer) -> Vec<Value> {
    server.admin("enrolments", &[], false).await["enrolled"].as_array().unwrap().clone()
}

/// Change what a stopped mailbox saved as its waiting releases.
fn saved_releases(dir: &Path, value: Option<Value>) -> usize {
    let db = rusqlite::Connection::open(dir.join("mailbox/mailbox.sqlite")).unwrap();
    match value {
        Some(v) => db.execute("UPDATE parts SET value = ?1 WHERE key = 'releases'", [v.to_string()]).unwrap(),
        None => db.execute("DELETE FROM parts WHERE key = 'releases'", []).unwrap(),
    }
}

#[tokio::test]
async fn a_release_waits_is_told_to_every_device_and_any_of_them_cancels_it() {
    let dir = dir("waits");
    let server = open(&dir, &[]);
    let bob = KeyPair::generate();
    let (phone, laptop) = (device(&bob, 86_400), device(&bob, 86_400));
    let (mut p, mut l) = (bind(&server, &phone).await, bind(&server, &laptop).await);
    assert_eq!(ask(&mut p, &phone, &server, "sync", json!({"since": null})).await["type"], "items");
    assert_eq!((release_at(&p), release_at(&l)), (None, None));

    let asked = now_s();
    assert_eq!(release(&mut p, &phone, &server, true).await["type"], "accepted");
    // the laptop was bound all along: it binds again, and its hello says when
    assert!(closed(&mut l).await, "the other device's binding is ended");
    let mut l = bind(&server, &laptop).await;
    let at = release_at(&l).expect("a release waits");
    assert!((asked + T_RELEASE_S..=now_s() + T_RELEASE_S).contains(&at), "{at}");
    // the device that asked keeps its binding, and is served as before; so is the other
    assert_eq!(ask(&mut p, &phone, &server, "sync", json!({"since": null})).await["type"], "items");
    assert_eq!(ask(&mut l, &laptop, &server, "sync", json!({"since": null})).await["type"], "items");
    let row = &enrolled(&server).await[0];
    assert_eq!(row["release_at"], at);
    // nobody else is told
    let stranger = device(&KeyPair::generate(), 86_400);
    assert_eq!(release_at(&bind(&server, &stranger).await), None);

    // asked again, by the other device: the time stands, and nobody has to bind again for it
    tokio::time::sleep(Duration::from_millis(1_100)).await;
    assert_eq!(release(&mut l, &laptop, &server, true).await["type"], "accepted");
    assert_eq!(ask(&mut p, &phone, &server, "sync", json!({"since": null})).await["type"], "items", "still bound");
    assert_eq!(enrolled(&server).await[0]["release_at"], at);

    // it outlasts a restart
    drop((p, l, server));
    let server = open(&dir, &[]);
    let (mut p, mut l) = (bind(&server, &phone).await, bind(&server, &laptop).await);
    assert_eq!((release_at(&p), release_at(&l)), (Some(at), Some(at)));

    // cancelled by the device that did not ask first, with the message's other fields applied; the phone binds again
    let a = ask(&mut l, &laptop, &server, "mailbox-config", json!({"subject": bob.did(), "release": false, "mode": "queue"})).await;
    assert_eq!(a["type"], "accepted", "{a}");
    assert!(closed(&mut p).await);
    assert_eq!(release_at(&bind(&server, &phone).await), None);
    assert_eq!(enrolled(&server).await[0]["release_at"], Value::Null);
    // with nothing to cancel it is a configuration like any other
    assert_eq!(release(&mut l, &laptop, &server, false).await["type"], "accepted");

    // a message refused for another of its fields cancels nothing
    assert_eq!(release(&mut l, &laptop, &server, true).await["type"], "accepted");
    let env = wire::message(&laptop.device, "mailbox-config", server.did(), now_s(), wire::TTL_S, json!({"subject": bob.did(), "release": false, "mode": "other"}));
    l.send(&env).await.unwrap();
    let a = wire::read_payload(&Envelope::from_frame(&l.recv().await.unwrap().expect("open")).unwrap()).unwrap();
    assert_eq!(a["type"], "error", "{a}");
    assert!(enrolled(&server).await[0]["release_at"].is_i64());
    let _ = std::fs::remove_dir_all(dir);
}

#[tokio::test]
async fn a_release_that_is_due_ends_the_enrolment_and_an_earlier_state_has_none() {
    let dir = dir("due");
    let server = open(&dir, &[]);
    let bob = KeyPair::generate();
    let phone = device(&bob, 86_400);
    let mut p = bind(&server, &phone).await;
    assert_eq!(ask(&mut p, &phone, &server, "sync", json!({"since": null})).await["type"], "items");
    assert_eq!(release(&mut p, &phone, &server, true).await["type"], "accepted");
    drop((p, server));

    // the state as a release from before spec-gap 237 writes it: the identity is enrolled, and no release waits
    assert_eq!(saved_releases(&dir, None), 1);
    let server = open(&dir, &[]);
    let mut p = bind(&server, &phone).await;
    assert_eq!((release_at(&p), enrolled(&server).await.len()), (None, 1));
    assert_eq!(release(&mut p, &phone, &server, true).await["type"], "accepted");
    drop((p, server));

    // its time comes while the mailbox is up: the binding ends, and the place is free
    assert_eq!(saved_releases(&dir, Some(json!({bob.did(): now_s() + 2}))), 1);
    let server = open(&dir, &[]);
    let mut p = bind(&server, &phone).await;
    assert!(release_at(&p).is_some());
    server.spawn_tasks();
    assert!(closed(&mut p).await);
    assert!(enrolled(&server).await.is_empty());
    // a later owner operation enrols afresh
    let mut p = bind(&server, &phone).await;
    assert_eq!(release_at(&p), None);
    assert_eq!(ask(&mut p, &phone, &server, "sync", json!({"since": null})).await["type"], "items");
    assert_eq!(release(&mut p, &phone, &server, true).await["type"], "accepted");
    drop((p, server));

    // or while it was down
    assert_eq!(saved_releases(&dir, Some(json!({bob.did(): now_s() - 5}))), 1);
    let server = open(&dir, &[]);
    assert!(enrolled(&server).await.is_empty(), "before any device binds");
    assert_eq!(release_at(&bind(&server, &phone).await), None);
    let _ = std::fs::remove_dir_all(dir);
}

#[tokio::test]
async fn a_configured_identity_and_a_device_whose_delegation_ended_release_nothing() {
    let dir = dir("refused");
    let owner = KeyPair::generate();
    let server = open(&dir, &[owner.did()]);
    let phone = device(&owner, 86_400);
    let mut p = bind(&server, &phone).await;
    assert_eq!(release(&mut p, &phone, &server, true).await["reason"], "mailbox.not-enrolled");

    // M§4.3 (spec-gap 234): the frame that finds the delegation ended is the first the mailbox handles since
    let bob = KeyPair::generate();
    let (short, laptop) = (device(&bob, 3), device(&bob, 86_400));
    let (mut s, mut l) = (bind(&server, &short).await, bind(&server, &laptop).await);
    assert_eq!(ask(&mut s, &short, &server, "sync", json!({"since": null})).await["type"], "items");
    assert_eq!(ask(&mut l, &laptop, &server, "sync", json!({"since": null})).await["type"], "items");
    tokio::time::sleep(Duration::from_secs(4)).await;
    assert_eq!(release(&mut s, &short, &server, true).await["reason"], "policy.blocked");
    assert_eq!(enrolled(&server).await[0]["release_at"], Value::Null);
    let _ = std::fs::remove_dir_all(dir);
}

#[derive(Default)]
struct Watching {
    ui: Vec<Ui>,
    disconnected: usize,
}

impl Host<MemoryStore> for Watching {
    async fn output(&mut self, _engine: &Engine<MemoryStore>, out: Output) {
        match out {
            Output::Event(Event::Ui(u @ (Ui::ReleaseWaiting { .. } | Ui::ReleaseOver { .. }))) => self.ui.push(u),
            Output::Disconnected | Output::ConnectionError(_) => self.disconnected += 1,
            _ => {}
        }
    }
}

/// A device's messenger and what it showed.
struct Running {
    mx: Messenger<MemoryStore>,
    host: Watching,
}

impl Running {
    async fn start(k: &Device, did: &str, uri: &str, ca: &Path, dir: &Path) -> Running {
        let engine_identity = dsip_messenger::engine_identity(&k.identity.did(), &k.device, &k.identity, &k.delegation, "Bob");
        let engine = Engine::open(&engine_identity, did, uri, MemoryStore::default(), &Value::Null, now_s() as f64).unwrap();
        let cfg = Config { identity: k.identity.did(), device: k.device.clone(), delegation: k.delegation.clone(), mailbox: (did.into(), uri.into()),
                           resolver_files: vec![], ca: Some(ca.to_path_buf()), media_dir: dir.join("media"), host_key: "test".into() };
        let mut r = Running { mx: Messenger::new(engine, cfg, vec![]).unwrap(), host: Watching::default() };
        r.mx.connect(&mut r.host).await.unwrap();
        r.mx.sync(&mut r.host, true).await.unwrap();
        r
    }

    /// Its frames, its clock and its redials, until `done` or 15 s.
    async fn until(&mut self, done: impl Fn(&Watching) -> bool) -> bool {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(15);
        let mut clock = tokio::time::interval(Duration::from_millis(250));
        while !done(&self.host) {
            tokio::select! {
                _ = tokio::time::sleep_until(deadline) => return false,
                _ = clock.tick() => {
                    self.mx.tick(&mut self.host).await;
                    self.mx.check_reconnect(&mut self.host).await.unwrap();
                }
                Some(r) = self.mx.recv() => self.mx.received(&mut self.host, r).await,
            }
        }
        true
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn the_messenger_shows_a_release_on_every_device_and_stays_away_once_released() {
    let dir = dir("messenger");
    let (cert, key) = dsip_transport::tls::ensure_self_signed(&dir, &["127.0.0.1".into(), "localhost".into()]).unwrap();
    let tls = dsip_transport::tls::acceptor(&cert, &key).unwrap();
    let tcp = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let uri = format!("wss://127.0.0.1:{}/dsip", tcp.local_addr().unwrap().port());
    let mut cfg = MailboxConfig::new(dir.join("mailbox"), uri.replace("wss://", "https://").replace("/dsip", "/blobs"));
    cfg.serve_any = Some(1);
    cfg.serve_uris = vec![uri.clone()];
    let server = MailboxServer::open(cfg).unwrap();
    server.spawn_tasks();
    let serving = server.clone();
    tokio::spawn(async move { serving.serve_tls(tcp, tls).await });
    let bob = KeyPair::generate();
    let mut phone = Running::start(&device(&bob, 86_400), server.did(), &uri, &cert, &dir).await;
    let mut laptop = Running::start(&device(&bob, 86_400), server.did(), &uri, &cert, &dir).await;

    phone.mx.release(&mut phone.host).await.unwrap();
    assert!(phone.until(|h| !h.ui.is_empty()).await, "told by the hello said again");
    let at = phone.mx.engine().release_at().unwrap();
    assert_eq!(phone.host.ui, [Ui::ReleaseWaiting { at, asked_here: true }]);
    assert_eq!(phone.host.disconnected, 0);
    assert!(laptop.until(|h| !h.ui.is_empty()).await, "told at its next binding");
    assert_eq!(laptop.host.ui, [Ui::ReleaseWaiting { at, asked_here: false }]);
    laptop.mx.sync(&mut laptop.host, true).await.expect("served as before");

    laptop.mx.cancel_release(&mut laptop.host).await.unwrap();
    let over = Ui::ReleaseOver { at, due: false };
    assert!(laptop.until(|h| h.ui.last() == Some(&over)).await && phone.until(|h| h.ui.last() == Some(&over)).await);
    phone.mx.sync(&mut phone.host, true).await.expect("served as before");

    let _ = tokio::time::timeout(Duration::from_secs(2), phone.until(|_| false)).await; // its syncs are answered

    // a release that is due (as the last hello said it): the mailbox ends the enrolment, and the device does not come back
    let now = now_s();
    phone.mx.engine_mut().mailbox_hello(&json!({"mailbox": {"release_at": now}}), now as f64);
    let before = phone.host.disconnected;
    let gone = server.admin("release", &[("identity", &bob.did())], true).await;
    assert_eq!(gone["released"], bob.did(), "{gone}");
    assert!(phone.until(|h| h.disconnected > before).await);
    tokio::time::timeout(Duration::from_secs(4), phone.until(|_| false)).await.unwrap_err();
    assert!(enrolled(&server).await.is_empty(), "nothing enrolled the identity again");
    let _ = std::fs::remove_dir_all(dir);
}
