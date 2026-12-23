//! First contact addressed to one device of an identity, end to end: a real mailbox holds it in the identity's inbox, and
//! each of the identity's devices takes it when it can tell whose device it names. The answer reaches the one who asked,
//! as the answer it asked for.
//!
//! Spec: M§14.1 (2.0, spec-gap 240: "a device takes a delivered one that is `to` its identity, `to` itself, or `to`
//! another device it can verify as its identity's"), core §19.4 (one inbox; whose grant is the answer).

use std::path::{Path, PathBuf};
use std::time::Duration;

use serde_json::{json, Value};

use dsip_core::envelope::{encode_payload, sign_bytes};
use dsip_core::keys::KeyPair;
use dsip_mailbox::{wire, MailboxConfig, MailboxServer};
use dsip_messaging_device::{Event, MemoryStore, Ui};
use dsip_messenger::{Config, Engine, Host, Messenger, Output};
use dsip_transport::identity::Identity;
use dsip_transport::now_s;

/// What a device says.
#[derive(Default)]
struct Ears {
    joined: Vec<String>,
    /// The requests shown, `(id, from)`.
    requests: Vec<(String, String)>,
    /// The grants shown, `(by, the introduction it answers)`.
    granted: Vec<(String, String)>,
    dropped: Vec<String>,
}

impl Host<MemoryStore> for Ears {
    async fn output(&mut self, _engine: &Engine<MemoryStore>, out: Output) {
        match out {
            Output::Event(Event::Ui(Ui::Joined { group, .. })) => self.joined.push(group),
            Output::Event(Event::Ui(Ui::Request { id, from, .. })) => self.requests.push((id, from)),
            Output::Event(Event::Ui(Ui::Granted { by, request, .. })) => self.granted.push((by, request)),
            Output::Event(Event::Ui(Ui::Dropped { why })) => self.dropped.push(why),
            _ => {}
        }
    }
}

struct Device {
    mx: Messenger<MemoryStore>,
    ears: Ears,
    id: Identity,
}

// The facade's futures are large and a test thread's stack is small: every one awaited here is boxed.
impl Device {
    /// The device kept in `dir/name`, bound to `mailbox` with its KeyPackages uploaded, syncing live.
    async fn start(dir: &Path, name: &str, mailbox: &(String, String), documents: &[PathBuf]) -> Device {
        let at = dir.join(name);
        let id = Identity::load(&at).unwrap();
        let engine_identity = dsip_messenger::engine_identity(&id.meta.identity, &id.device, id.identity_key().unwrap(), &id.delegation, name);
        let engine = Engine::open(&engine_identity, &mailbox.0, &mailbox.1, MemoryStore::default(), &Value::Null, now_s() as f64).unwrap();
        let cfg = Config { identity: id.meta.identity.clone(), device: id.device.clone(), delegation: id.delegation.clone(), mailbox: mailbox.clone(),
                           resolver_files: documents.to_vec(), ca: Some(dir.join("cert.pem")), media_dir: at.join("media"), host_key: "test".into() };
        let (mut mx, mut ears) = (Messenger::new(engine, cfg, vec![]).unwrap(), Ears::default());
        Box::pin(mx.connect(&mut ears)).await.unwrap();
        let frame = mx.engine_mut().key_packages_frame(2, now_s() as f64).unwrap();
        Box::pin(mx.send_frame(&mut ears, &frame)).await.unwrap();
        Box::pin(mx.settle(&mut ears)).await;
        Box::pin(mx.sync(&mut ears, true)).await.unwrap();
        Box::pin(mx.settle(&mut ears)).await;
        Device { mx, ears, id }
    }

    fn did(&self) -> String {
        self.id.device.did()
    }

    async fn send(&mut self, frames: &[String]) {
        Box::pin(self.mx.send_frames(&mut self.ears, frames)).await.unwrap();
        Box::pin(self.mx.settle(&mut self.ears)).await;
    }

    async fn pump(&mut self, what: &str, done: impl Fn(&Ears) -> bool) {
        tokio::time::timeout(Duration::from_secs(30), async {
            while !done(&self.ears) {
                tokio::select! {
                    Some(frame) = self.mx.recv() => Box::pin(self.mx.received(&mut self.ears, frame)).await,
                    _ = tokio::time::sleep(Duration::from_millis(100)) => Box::pin(self.mx.tick(&mut self.ears)).await,
                }
                Box::pin(self.mx.settle(&mut self.ears)).await;
            }
        })
        .await
        .unwrap_or_else(|_| panic!("{what}: joined {:?}, requests {:?}, granted {:?}, dropped {:?}", self.ears.joined, self.ears.requests, self.ears.granted, self.ears.dropped));
    }

    /// Deposit first contact of `class` for `to` at the mailbox of `identity`; the answer.
    async fn deposit(&mut self, identity: &str, class: &str, to: &str, envelope: &str) -> Value {
        let mut conn = Box::pin(self.mx.peer_connect(identity)).await.unwrap();
        let did = conn.relay.did.clone();
        let frame = self.mx.engine_mut().first_contact_frame(&did, class, to, envelope, now_s() as f64);
        Box::pin(dsip_messenger::peer_exchange(&mut conn, &frame)).await.unwrap()
    }

    /// Ask `identity` for permission in an introduction `to` its `device`, listed at this device's own mailbox with the
    /// identity it goes to; its id.
    async fn introduce(&mut self, identity: &str, device: &str) -> String {
        let now = now_s();
        let id = wire::new_id(now);
        let p = json!({"dsip": wire::version_block(), "type": "introduction", "id": id, "from": self.id.meta.identity, "to": device,
            "identity": {"display_name": "Bob"}, "purpose": "lunch?", "issued_at": now, "expires_at": now + 86_400});
        let e = sign_bytes(&encode_payload(&p), &self.id.device, &self.id.device.kid(), vec![self.id.delegation.clone()]);
        let own = self.mx.config().mailbox.0.clone();
        let listed = wire::message(&self.id.device, "mailbox-config", &own, now, wire::TTL_S,
            json!({"subject": self.id.meta.identity, "introductions": [{"id": id, "to": identity}]}));
        assert_eq!(Box::pin(self.mx.request(&mut self.ears, &listed.frame())).await.unwrap()["type"], "accepted");
        let a = self.deposit(identity, "introduction", device, &format!("{}.{}.{}", e.protected, e.payload, e.signature)).await;
        assert_eq!((&a["type"], a.get("cursor")), (&json!("accepted"), None), "{a}");
        id
    }
}

/// A mailbox that takes `limit` first-contact deposits an hour from one sender: its DID and URI.
async fn mailbox(dir: &Path, name: &str, tls: &tokio_rustls::TlsAcceptor, limit: usize) -> (String, String) {
    let tcp = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let uri = format!("wss://127.0.0.1:{}/dsip", tcp.local_addr().unwrap().port());
    let mut cfg = MailboxConfig::new(dir.join(name), uri.replace("wss://", "https://").replace("/dsip", "/blobs"));
    cfg.serve_any = Some(4);
    cfg.intro_limit = limit;
    let server = MailboxServer::open(cfg).unwrap();
    let (did, tls) = (server.did().to_string(), tls.clone());
    tokio::spawn(async move { server.serve_tls(tcp, tls).await });
    (did, uri)
}

/// `id`'s document, naming `mailbox`, as a file.
fn document(dir: &Path, name: &str, id: &Identity, mailbox: &(String, String)) -> PathBuf {
    let mut doc = dsip_messenger::did_document(&id.meta.identity, id.identity_key().unwrap(), &mailbox.0, &mailbox.1);
    doc["id"] = json!(id.meta.identity);
    let file = dir.join(format!("{name}.json"));
    std::fs::write(&file, doc.to_string()).unwrap();
    file
}

#[tokio::test(flavor = "multi_thread")]
async fn each_device_takes_what_is_addressed_to_one_it_can_verify_and_the_answer_comes_back() {
    let dir = std::env::temp_dir().join(format!("dsip-first-contact-device-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let (cert, key) = dsip_transport::tls::ensure_self_signed(&dir, &["127.0.0.1".into(), "localhost".into()]).unwrap();
    let tls = dsip_transport::tls::acceptor(&cert, &key).unwrap();
    let (hers, his) = (mailbox(&dir, "hers", &tls, 50).await, mailbox(&dir, "his", &tls, 1).await);
    let alice = Identity::init(&dir.join("phone"), "Alice", None, None).unwrap();
    for name in ["laptop", "tablet"] {
        Identity::init(&dir.join(name), "Alice", None, Some(&dir.join("phone"))).unwrap();
    }
    let bob = Identity::init(&dir.join("bob"), "Bob", None, None).unwrap();
    let documents = [document(&dir, "alice", &alice, &hers), document(&dir, "bob", &bob, &his)];
    let (me, him) = (alice.meta.identity.clone(), bob.meta.identity.clone());

    // the phone and the laptop are in her personal group; the tablet is bound to her mailbox and in no group yet
    let mut phone = Box::pin(Device::start(&dir, "phone", &hers, &documents)).await;
    let mut laptop = Box::pin(Device::start(&dir, "laptop", &hers, &documents)).await;
    let mut tablet = Box::pin(Device::start(&dir, "tablet", &hers, &documents)).await;
    let frames = phone.mx.engine_mut().create_personal(now_s() as f64).unwrap();
    phone.send(&frames).await;
    let personal = phone.mx.engine_mut().personal().unwrap();
    let answer = Box::pin(phone.mx.fetch_key_packages(&mut phone.ears, &me, None)).await.unwrap();
    let frame = phone.mx.engine_mut().add_device(&personal, &laptop.did(), &answer, now_s() as f64).unwrap();
    phone.send(&[frame]).await;
    laptop.pump("the laptop joins", |e| e.joined.contains(&personal)).await;

    // Bob asks the phone, the laptop and the tablet
    let mut bob = Box::pin(Device::start(&dir, "bob", &his, &documents)).await;
    let to_phone = bob.introduce(&me, &phone.did()).await;
    let to_laptop = bob.introduce(&me, &laptop.did()).await;
    let to_tablet = bob.introduce(&me, &tablet.did()).await;
    let shown = [(to_phone.clone(), him.clone()), (to_laptop.clone(), him.clone())];
    for d in [&mut phone, &mut laptop] {
        // it knows of no tablet, so what is addressed to that is dropped, as anything for someone else is
        d.pump("both are shown, and the third is dropped", |e| e.requests.len() == 2 && e.dropped.len() == 1).await;
        assert_eq!(d.ears.requests, shown);
        assert!(d.ears.dropped[0].contains("does not verify"), "{:?}", d.ears.dropped);
    }
    tablet.pump("the tablet takes its own", |e| e.requests.len() == 1 && e.dropped.len() == 2).await;
    assert_eq!(tablet.ears.requests, [(to_tablet, him.clone())]);

    // her answers are what Bob asked for, though his mailbox takes no more of her unasked: the entry names her identity
    let nobody = KeyPair::generate().did();
    let unasked = phone.mx.engine_mut().grant(&nobody, None, now_s() as f64);
    assert_eq!(phone.deposit(&him, "grant", &nobody, &unasked).await["type"], "accepted");
    let unasked = phone.mx.engine_mut().grant(&him, None, now_s() as f64);
    assert_eq!(phone.deposit(&him, "grant", &him, &unasked).await["reason"], "policy.rate-limited");
    for (d, id) in [(&mut phone, &to_phone), (&mut laptop, &to_laptop)] {
        let r = d.mx.engine_mut().accept_request(id, now_s() as f64).unwrap();
        assert_eq!(r.requester, him);
        assert_eq!(d.deposit(&him, "grant", &r.requester, &r.envelope).await["type"], "accepted");
    }
    bob.pump("both answers", |e| e.granted.len() == 2).await;
    assert_eq!(bob.ears.granted, [(me.clone(), to_phone), (me.clone(), to_laptop)]);
    assert!(bob.ears.dropped.is_empty(), "{:?}", bob.ears.dropped);

    // a device that knows whose device it introduces itself to lists the identity (§19.4)
    let intro = phone.mx.engine_mut().introduce(&laptop.did(), "a second look", true, now_s() as f64).unwrap();
    let notice = wire::payload_of(&dsip_core::envelope::Envelope::from_frame(&intro.send).unwrap()).unwrap();
    assert_eq!(notice["introductions"], json!([{"id": intro.id, "to": me}]));
    let _ = std::fs::remove_dir_all(&dir);
}
