//! What a messenger downloads is bounded, and which attachments it fetches without being asked: two devices over real
//! mailboxes, and a source beside them that answers as it likes.
//!
//! Spec: M§8.4 rules 5 to 7 and "Fetching" (spec-gap 106); the bounds are `dsip_messenger::Downloads`.

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use dsip_mailbox::{MailboxConfig, MailboxServer};
use dsip_messaging_device::{blob, Event, MemoryStore, Ui};
use dsip_messenger::{Config, Downloads, Engine, Host, Messenger, Output, Start};
use dsip_transport::hints::HintsClient;
use dsip_transport::identity::Identity;
use dsip_transport::{now_s, Addresses};

type Device = (Messenger<MemoryStore>, Ears, String);

#[derive(Default)]
struct Ears {
    joined: Vec<String>,
    texts: Vec<String>,
    /// `(content id, source, file)` of each blob opened.
    opened: Vec<(String, String, std::path::PathBuf)>,
    rejected: Vec<(String, String)>,
    pending: Vec<i64>,
    gave_up: Vec<String>,
    /// `(host, size)` and what `fetch_blob` takes, of each that waits.
    waits: Vec<(String, u64, [Value; 4])>,
    other: Vec<String>,
}

impl Host<MemoryStore> for Ears {
    async fn output(&mut self, _engine: &Engine<MemoryStore>, out: Output) {
        match out {
            Output::Event(Event::Ui(Ui::Joined { group, .. })) => self.joined.push(group),
            Output::Event(Event::Ui(Ui::Message { object, .. })) if object["kind"] == "text" => self.texts.push(object["text"].as_str().unwrap_or("").into()),
            Output::Blob { object, from, path, .. } => self.opened.push((object["id"].as_str().unwrap_or("").into(), from, path)),
            Output::BlobSourceRejected { uri, why } => self.rejected.push((uri, why)),
            Output::BlobPending { attempt, .. } => self.pending.push(attempt),
            Output::BlobGaveUp { why, .. } => self.gave_up.push(why),
            Output::BlobWaits { host, size, group, sender, object, blobs } => self.waits.push((host, size, [json!(group), json!(sender), object, blobs])),
            other => self.other.push(format!("{other:?}").chars().take(200).collect()),
        }
    }
}

/// What the tests set: every attachment by itself, from this machine, unless a test is about just that.
fn everything() -> Downloads {
    Downloads { start: Start::Everything, addresses: Addresses::Any, ..Downloads::default() }
}

fn bounded(mx: Messenger<MemoryStore>, d: Downloads) -> Messenger<MemoryStore> {
    mx.with_downloads(d).unwrap()
}

/// How one path of the [`Source`] answers.
#[derive(Clone)]
enum Answer {
    Body(Vec<u8>),
    /// A `200` that goes on for as long as it is read, up to 200 MB.
    Endless,
    Redirect(String),
    /// Takes the request and says nothing.
    Silence,
}

/// An HTTPS server under the test certificate.
struct Source {
    base: String,
    answers: Arc<Mutex<HashMap<String, Answer>>>,
    /// The paths asked for, and the bytes sent.
    asked: Arc<Mutex<(Vec<String>, u64)>>,
}

impl Source {
    async fn start(tls: tokio_rustls::TlsAcceptor) -> Source {
        let tcp = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("https://127.0.0.1:{}", tcp.local_addr().unwrap().port());
        let s = Source { base, answers: Default::default(), asked: Default::default() };
        let (answers, asked) = (s.answers.clone(), s.asked.clone());
        tokio::spawn(async move {
            while let Ok((c, _)) = tcp.accept().await {
                let (tls, answers, asked) = (tls.clone(), answers.clone(), asked.clone());
                tokio::spawn(async move {
                    let Ok(mut c) = tls.accept(c).await else { return };
                    let (mut got, mut buf) = (vec![], [0u8; 4096]);
                    while !got.windows(4).any(|w| w == b"\r\n\r\n") {
                        match c.read(&mut buf).await {
                            Ok(n) if n > 0 => got.extend_from_slice(&buf[..n]),
                            _ => return,
                        }
                    }
                    let path = String::from_utf8_lossy(&got).split(' ').nth(1).unwrap_or("").to_string();
                    asked.lock().unwrap().0.push(path.clone());
                    let answer = answers.lock().unwrap().get(&path).cloned();
                    let head = |rest: String| format!("HTTP/1.1 {rest}\r\nconnection: close\r\n\r\n").into_bytes();
                    match answer {
                        Some(Answer::Body(b)) => drop(c.write_all(&[head(format!("200 OK\r\ncontent-length: {}", b.len())), b].concat()).await),
                        Some(Answer::Redirect(to)) => drop(c.write_all(&head(format!("302 Found\r\nlocation: {to}\r\ncontent-length: 0"))).await),
                        Some(Answer::Silence) => tokio::time::sleep(Duration::from_secs(600)).await,
                        Some(Answer::Endless) => {
                            let _ = c.write_all(&head("200 OK".into())).await;
                            for _ in 0..3200 {
                                if c.write_all(&[7u8; 65_536]).await.is_err() {
                                    break;
                                }
                                asked.lock().unwrap().1 += 65_536;
                            }
                        }
                        None => drop(c.write_all(&head("404 Not Found\r\ncontent-length: 0".into())).await),
                    }
                    let _ = c.shutdown().await;
                });
            }
        });
        s
    }

    fn set(&self, path: &str, a: Answer) {
        self.answers.lock().unwrap().insert(path.into(), a);
    }

    fn asked(&self) -> Vec<String> {
        self.asked.lock().unwrap().0.clone()
    }
}

struct World {
    dir: std::path::PathBuf,
    alice: Device,
    bob: Device,
    group: String,
    source: Source,
    mailbox_a: String,
    mailbox_b: String,
}

async fn mailbox(dir: &std::path::Path, name: &str, tls: &tokio_rustls::TlsAcceptor, hints: &str, copies: bool) -> (String, String) {
    let tcp = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let uri = format!("wss://127.0.0.1:{}/dsip", tcp.local_addr().unwrap().port());
    let mut cfg = MailboxConfig::new(dir.join(name), uri.replace("wss://", "https://").replace("/dsip", "/blobs"));
    cfg.serve_any = Some(16);
    if !copies {
        cfg.max_blob_bytes = 30; // two bytes sealed: no file sent here is as small, so the mailbox fetches none, and what the source is asked is the device's
    }
    cfg.hints_nodes = vec![hints.to_string()];
    cfg.ca = Some(dir.join("cert.pem"));
    let server = MailboxServer::open(cfg).unwrap();
    server.spawn_tasks();
    let (did, acceptor) = (server.did().to_string(), tls.clone());
    tokio::spawn(async move { server.serve_tls(tcp, acceptor).await });
    (did, uri)
}

// The facade's futures are large and a test thread's stack is small: every one awaited here is boxed.

async fn device(dir: &std::path::Path, name: &str, mailbox: &(String, String), hints: &str, bounds: Downloads) -> Device {
    let at = dir.join(name);
    let id = Identity::init(&at, name, None, None).unwrap();
    let (identity, now) = (id.meta.identity.clone(), now_s());
    let engine_identity = dsip_messenger::engine_identity(&identity, &id.device, id.identity_key().unwrap(), &id.delegation, name);
    let engine = Engine::open(&engine_identity, &mailbox.0, &mailbox.1, MemoryStore::default(), &Value::Null, now as f64).unwrap();
    let cfg = Config { identity: identity.clone(), device: id.device.clone(), delegation: id.delegation.clone(), mailbox: mailbox.clone(),
                       resolver_files: vec![], ca: Some(dir.join("cert.pem")), media_dir: at.join("media"), host_key: "test".into() };
    let pem = std::fs::read(dir.join("cert.pem")).unwrap();
    let mx = Messenger::new(engine, cfg, vec![]).unwrap().with_hints(HintsClient::new(vec![hints.into()], Some(&pem)).unwrap());
    let (mut mx, mut ears) = (bounded(mx, bounds), Ears::default());
    Box::pin(mx.connect(&mut ears)).await.unwrap();
    let frame = mx.engine_mut().key_packages_frame(2, now as f64).unwrap();
    Box::pin(mx.send_frame(&mut ears, &frame)).await.unwrap();
    Box::pin(mx.sync(&mut ears, true)).await.unwrap();
    Box::pin(mx.settle(&mut ears)).await;
    let advertised = dsip_transport::hints::endpoints(None, Some((&mailbox.0, &mailbox.1)));
    let hint = dsip_transport::hints::reachability(&identity, &id.device, &id.delegation, &advertised, now, 3600);
    HintsClient::new(vec![hints.into()], None).unwrap().publish(&hint).await;
    (mx, ears, identity)
}

/// Alice and Bob in a direct conversation, each at a mailbox of their own, which takes copies of blobs only with `copies`;
/// Bob downloads within `bounds`.
async fn world(name: &str, copies: bool, bounds: Downloads) -> World {
    let dir = std::env::temp_dir().join(format!("dsip-downloads-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let (cert, key) = dsip_transport::tls::ensure_self_signed(&dir, &["127.0.0.1".into(), "localhost".into()]).unwrap();
    let tls = dsip_transport::tls::acceptor(&cert, &key).unwrap();
    let hints = dsip_testkit::hints_node().await;
    let (a, b) = (mailbox(&dir, "mailbox-a", &tls, &hints, copies).await, mailbox(&dir, "mailbox-b", &tls, &hints, copies).await);
    let mut alice = Box::pin(device(&dir, "alice", &a, &hints, everything())).await;
    let mut bob = Box::pin(device(&dir, "bob", &b, &hints, bounds)).await;
    let now = now_s() as f64;
    let grant = bob.0.engine_mut().grant(&alice.2, None, now);
    alice.0.engine_mut().set_grants(&BTreeMap::from([(bob.2.clone(), grant)]));
    let answer = Box::pin(alice.0.fetch_key_packages(&mut alice.1, &bob.2, None)).await.unwrap();
    let frames = alice.0.engine_mut().create_direct(&bob.2, &answer, None, now).unwrap();
    Box::pin(alice.0.send_frames(&mut alice.1, &frames)).await.unwrap();
    Box::pin(alice.0.settle(&mut alice.1)).await;
    pump(&mut bob, "Bob joins", 60, |e| !e.joined.is_empty()).await;
    let group = bob.1.joined[0].clone();
    World { dir, alice, bob, group, source: Source::start(tls).await, mailbox_a: a.1.replace("wss://", "https://").replace("/dsip", ""),
            mailbox_b: b.1.replace("wss://", "https://").replace("/dsip", "") }
}

/// Run `d` as a host does until `done` holds of what it heard; how long the longest step of its loop took.
async fn pump(d: &mut Device, what: &str, seconds: u64, done: impl Fn(&Ears) -> bool) -> Duration {
    let (mx, ears, _) = d;
    let mut longest = Duration::ZERO;
    let ended = tokio::time::timeout(Duration::from_secs(seconds), async {
        while !done(ears) {
            let frame = tokio::select! {
                Some(frame) = mx.recv() => Some(frame),
                _ = tokio::time::sleep(Duration::from_millis(200)) => None,
            };
            let step = Instant::now();
            match frame {
                Some(frame) => Box::pin(mx.received(ears, frame)).await,
                None => Box::pin(mx.tick(ears)).await,
            }
            mx.retry_blobs(ears).unwrap();
            Box::pin(mx.settle(ears)).await;
            longest = longest.max(step.elapsed());
        }
    })
    .await;
    assert!(ended.is_ok(), "{what}: opened {:?}, rejected {:?}, pending {:?}, gave up {:?}, texts {:?}, other {:#?}", ears.opened, ears.rejected, ears.pending, ears.gave_up, ears.texts, ears.other);
    longest
}

impl World {
    /// Alice sends a file whose content names `uri` and declares `size` (`None`: what it has); the bytes stored.
    async fn send_file(&mut self, uri: &str, plain: &[u8], size: Option<u64>) -> Vec<u8> {
        let sealed = blob::seal_blob(&[9; 32], &[1; 12], plain);
        let key = dsip_core::b64::encode(&[9; 32]);
        let up = blob::Uploaded { uri, sha256: &sealed.sha256, size: size.unwrap_or(sealed.bytes.len() as u64), key: &key, content_type: "application/pdf" };
        self.send_uploaded(&up).await;
        sealed.bytes
    }

    /// Alice sends the file at `up`.
    async fn send_uploaded(&mut self, up: &blob::Uploaded<'_>) {
        let now = now_s();
        let mx = &mut self.alice.0;
        let id = mx.engine_mut().new_id(now as f64);
        let conversation = mx.engine().conversations(now as f64).into_iter().find(|c| c.group == self.group).unwrap().conversation;
        let object = blob::attachment_content(&id, &conversation, &self.alice.2, now, "file", Some("plan.pdf"), up, None);
        let frame = mx.engine_mut().send(&self.group, &object, now as f64).unwrap().send;
        Box::pin(mx.send_frame(&mut self.alice.1, &frame)).await.unwrap();
        Box::pin(mx.settle(&mut self.alice.1)).await;
    }

    async fn say(&mut self, text: &str) {
        let frame = self.alice.0.engine_mut().send_text(&self.group, text, now_s() as f64).unwrap();
        Box::pin(self.alice.0.send_frame(&mut self.alice.1, &frame)).await.unwrap();
        Box::pin(self.alice.0.settle(&mut self.alice.1)).await;
    }
}

impl Drop for World {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_body_longer_than_the_content_declares_is_not_read_on() {
    let mut w = Box::pin(world("long", false, everything())).await;
    w.source.set("/endless", Answer::Endless);
    let uri = format!("{}/endless", w.source.base);
    Box::pin(w.send_file(&uri, b"a small file", None)).await;
    pump(&mut w.bob, "Bob gives it up", 20, |e| !e.gave_up.is_empty()).await;
    assert_eq!(w.bob.1.gave_up, ["mismatch"], "for good: it would be as long the next time");
    assert!(w.bob.1.rejected[0].1.contains("over 40 bytes"), "{:?}", w.bob.1.rejected);
    assert!(w.bob.1.pending.is_empty() && w.source.asked().len() == 1);
    // what the sockets between them hold, not what the source had to give
    assert!(w.source.asked.lock().unwrap().1 < 20_000_000, "{} bytes sent", w.source.asked.lock().unwrap().1);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_redirect_is_not_followed() {
    let mut w = Box::pin(world("redirect", false, everything())).await;
    w.source.set("/here", Answer::Redirect(format!("{}/there", w.source.base)));
    let uri = format!("{}/here", w.source.base);
    let stored = Box::pin(w.send_file(&uri, b"moved", None)).await;
    w.source.set("/there", Answer::Body(stored));
    pump(&mut w.bob, "Bob says what became of it", 20, |e| !e.pending.is_empty() || !e.opened.is_empty()).await;
    assert_eq!(w.bob.1.rejected[0].1, "status 302");
    assert!(!w.source.asked().contains(&"/there".to_string()), "{:?}", w.source.asked());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_source_that_does_not_answer_holds_up_nothing_else() {
    let mut w = Box::pin(world("silent", false, everything())).await;
    w.source.set("/silence", Answer::Silence);
    let uri = format!("{}/silence", w.source.base);
    Box::pin(w.send_file(&uri, b"never", None)).await;
    let asked = w.source.asked.clone();
    pump(&mut w.bob, "Bob asks for it", 20, move |_| !asked.lock().unwrap().0.is_empty()).await;
    Box::pin(w.say("meanwhile")).await;
    let longest = pump(&mut w.bob, "Bob reads on", 20, |e| e.texts.contains(&"meanwhile".to_string())).await;
    assert!(longest < Duration::from_secs(10), "a step of his loop took {longest:?}");
    // and it ends by itself: 30 s for so small a file, then tried again later
    assert_eq!(w.bob.0.downloads_under_way(), 1);
    pump(&mut w.bob, "it is given its time", 45, |e| e.pending == [1]).await;
    assert_eq!(w.bob.1.rejected, [(uri, "not done within 30 s".to_string())]);
}

#[tokio::test(flavor = "multi_thread")]
async fn one_declared_larger_than_the_host_takes_is_not_asked_for() {
    let mut w = Box::pin(world("large", false, Downloads { max_blob_bytes: 1000, ..everything() })).await;
    let uri = format!("{}/large", w.source.base);
    Box::pin(w.send_file(&uri, b"small, but says otherwise", Some(1001))).await;
    pump(&mut w.bob, "Bob gives it up", 20, |e| !e.gave_up.is_empty()).await;
    assert_eq!(w.bob.1.gave_up, ["too-large: 1001 bytes, over 1000"]);
    assert!(w.source.asked().is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn an_address_that_is_not_public_is_asked_only_when_it_is_our_mailbox() {
    let mut w = Box::pin(world("private", false, Downloads { addresses: Addresses::Public, ..everything() })).await;
    let uri = format!("{}/private", w.source.base);
    let stored = Box::pin(w.send_file(&uri, b"in the house", None)).await;
    w.source.set("/private", Answer::Body(stored.clone()));
    pump(&mut w.bob, "Bob gives it up", 20, |e| !e.gave_up.is_empty() || !e.opened.is_empty()).await;
    assert_eq!(w.bob.1.rejected, [(uri, "not a public address".to_string())]);
    assert!(w.source.asked().is_empty());
    // his own mailbox is on this machine too, and that is his to say
    let up = Box::pin(w.bob.0.upload_blob(b"ok", "application/pdf")).await.unwrap();
    Box::pin(w.send_uploaded(&up.uploaded())).await;
    pump(&mut w.bob, "Bob opens it", 20, |e| !e.opened.is_empty()).await;
    assert_eq!(w.bob.1.opened[0].1, up.uri);
    assert!(up.uri.starts_with(&w.mailbox_b), "{}", up.uri);
}

#[tokio::test(flavor = "multi_thread")]
async fn an_attachment_elsewhere_waits_until_the_user_asks() {
    // the default, but for the addresses: this is all on one machine
    let mut w = Box::pin(world("waits", false, Downloads { addresses: Addresses::Any, ..Downloads::default() })).await;
    let uri = format!("{}/elsewhere", w.source.base);
    Box::pin(w.send_file(&uri, b"the plan", None)).await;
    // his mailbox's copy is asked for first, as often as the retries go: there is none, the source does not serve it yet
    pump(&mut w.bob, "Bob is told where it is", 90, |e| !e.waits.is_empty()).await;
    assert!(w.source.asked().is_empty(), "{:?}", w.source.asked());
    let (host, size, [group, sender, object, blobs]) = w.bob.1.waits.remove(0);
    assert_eq!((format!("https://{host}"), size), (w.source.base.clone(), 36));
    assert!(w.bob.1.opened.is_empty() && w.bob.1.gave_up.is_empty() && w.bob.1.waits.is_empty(), "said once");
    w.source.set("/elsewhere", Answer::Body(blob::seal_blob(&[9; 32], &[1; 12], b"the plan").bytes));
    w.bob.0.fetch_blob(group.as_str().unwrap(), sender.as_str().unwrap(), &object, &blobs);
    pump(&mut w.bob, "Bob has it", 20, |e| !e.opened.is_empty()).await;
    assert_eq!(w.bob.1.opened[0].1, uri);
    assert_eq!(std::fs::read(&w.bob.1.opened[0].2).unwrap(), b"the plan");
    assert_eq!(w.source.asked(), ["/elsewhere"]);
}

#[tokio::test(flavor = "multi_thread")]
async fn our_mailboxs_copy_is_fetched_without_asking() {
    let mut w = Box::pin(world("copy", true, Downloads { addresses: Addresses::Any, ..Downloads::default() })).await;
    // Alice stores it at her own mailbox (M§8.4 rule 2); Bob's takes a copy (rule 6)
    let up = Box::pin(w.alice.0.upload_blob(b"a recording", "audio/ogg")).await.unwrap();
    assert!(up.uri.starts_with(&w.mailbox_a));
    let now = now_s();
    let conversation = w.alice.0.engine().conversations(now as f64).into_iter().find(|c| c.group == w.group).unwrap().conversation;
    let id = w.alice.0.engine_mut().new_id(now as f64);
    let object = blob::attachment_content(&id, &conversation, &w.alice.2, now, "file", Some("a.ogg"), &up.uploaded(), None);
    let frame = w.alice.0.engine_mut().send(&w.group, &object, now as f64).unwrap().send;
    Box::pin(w.alice.0.send_frame(&mut w.alice.1, &frame)).await.unwrap();
    Box::pin(w.alice.0.settle(&mut w.alice.1)).await;
    // from Bob's own mailbox, not from Alice's, which is the hub of the conversation
    pump(&mut w.bob, "Bob has it", 60, |e| !e.opened.is_empty()).await;
    assert!(w.bob.1.waits.is_empty() && w.bob.1.opened[0].1.ends_with(&up.sha256), "{:?}", w.bob.1.opened);
    assert!(w.bob.1.opened[0].1.starts_with(&w.mailbox_b), "{:?}", w.bob.1.opened);
    // the message deleted, its file goes too
    let file = w.bob.1.opened[0].2.clone();
    assert!(file.exists());
    assert!(w.bob.0.forget_message(&w.bob.1, &w.group, &id).unwrap());
    assert!(!file.exists() && w.bob.0.engine().thread(&w.group).iter().all(|m| m["object"]["id"] != id.as_str()));
    assert!(!w.bob.0.forget_message(&w.bob.1, &w.group, &id).unwrap(), "already gone");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_large_attachment_and_one_past_the_days_measure_wait_for_the_user() {
    // 36 bytes as stored: too large to be fetched unasked; small enough, but the day has no room for it
    for bounds in [Downloads { unasked_blob_bytes: 35, ..Downloads::default() }, Downloads { unasked_day_bytes: 35, ..Downloads::default() }] {
        let mut w = Box::pin(world("measure", false, Downloads { addresses: Addresses::Any, ..bounds })).await;
        let uri = format!("{}/elsewhere", w.source.base);
        Box::pin(w.send_file(&uri, b"the plan", None)).await;
        // at once: our mailbox is not asked first
        pump(&mut w.bob, "Bob is told of it", 3, |e| !e.waits.is_empty()).await;
        assert!(w.bob.1.opened.is_empty() && w.source.asked().is_empty());
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn an_attachment_whose_message_is_deleted_while_it_is_fetched_leaves_no_file() {
    let mut w = Box::pin(world("deleted", false, everything())).await;
    w.source.set("/slow", Answer::Silence);
    let uri = format!("{}/slow", w.source.base);
    Box::pin(w.send_file(&uri, b"not kept", None)).await;
    let asked = w.source.asked.clone();
    pump(&mut w.bob, "Bob asks for it", 20, move |_| !asked.lock().unwrap().0.is_empty()).await;
    assert_eq!(w.bob.0.downloads_under_way(), 1);
    assert!(w.bob.0.forget_thread(&w.bob.1, &w.group).unwrap() >= 1);
    let saved: Value = dsip_messaging_device::Store::get(w.bob.0.engine().store(), "test").unwrap().unwrap();
    assert_eq!(saved["pending_blobs"], json!([]), "not fetched again after a restart");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_download_under_way_when_the_device_stops_is_made_again() {
    let mut w = Box::pin(world("restart", false, everything())).await;
    w.source.set("/later", Answer::Silence);
    let uri = format!("{}/later", w.source.base);
    let stored = Box::pin(w.send_file(&uri, b"not lost", None)).await;
    let asked = w.source.asked.clone();
    pump(&mut w.bob, "Bob asks for it", 20, move |_| !asked.lock().unwrap().0.is_empty()).await;
    w.bob.0.save(&w.bob.1).unwrap();
    let saved: Value = dsip_messaging_device::Store::get(w.bob.0.engine().store(), "test").unwrap().unwrap();
    let kept = saved["pending_blobs"].as_array().unwrap();
    assert_eq!((kept.len(), &kept[0]["object"]["blob"]["uri"], stored.is_empty()), (1, &json!(uri), false));
}
