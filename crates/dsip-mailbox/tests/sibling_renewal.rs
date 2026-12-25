//! Two messaging devices of one identity on a real mailbox, one of them without the identity's controller key and under
//! a delegation that ends while the test runs: the other renews it in the personal group, and it stays bound.
//!
//! Spec: M§12.3 "Renewing another device's delegation" (2.0, spec-gap 256); §7.4 "What a delegation made lasts as long
//! as the delegation" (2.0, spec-gap 234).

use std::path::{Path, PathBuf};
use std::time::Duration;

use dsip_core::delegation::{issue, times};
use dsip_core::envelope::Envelope;
use dsip_mailbox::{MailboxConfig, MailboxServer};
use dsip_messaging::wire;
use dsip_messaging_device::{Event, MemoryStore, Ui};
use dsip_messenger::{Config, Engine, Host, Messenger, Output};
use dsip_transport::identity::Identity;
use dsip_transport::now_s;
use serde_json::{json, Value};

const CAPS: &[&str] = &["dsip.signaling", "dsip.messaging"];

#[derive(Default)]
struct Watching {
    ended: bool,
    renewed: Vec<Envelope>,
    sent: Vec<String>,
}

impl Host<MemoryStore> for Watching {
    async fn output(&mut self, engine: &Engine<MemoryStore>, out: Output) {
        match out {
            Output::Disconnected | Output::ConnectionError(_) => self.ended = true,
            // what an app gives its phone
            Output::Event(Event::Ui(Ui::DelegationRenewed { .. })) => self.renewed.push(engine.delegation().clone()),
            Output::Event(Event::Ui(Ui::DelegationRenewalSent { device, .. })) => self.sent.push(device),
            _ => {}
        }
    }
}

struct Device {
    mx: Messenger<MemoryStore>,
    host: Watching,
}

struct Server {
    did: String,
    uri: String,
    ca: PathBuf,
}

async fn mailbox(dir: &Path) -> Server {
    let (cert, key) = dsip_transport::tls::ensure_self_signed(dir, &["127.0.0.1".into(), "localhost".into()]).unwrap();
    let tls = dsip_transport::tls::acceptor(&cert, &key).unwrap();
    let tcp = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let uri = format!("wss://127.0.0.1:{}/dsip", tcp.local_addr().unwrap().port());
    let mut cfg = MailboxConfig::new(dir.join("mailbox"), uri.replace("wss://", "https://").replace("/dsip", "/blobs"));
    cfg.serve_any = Some(4);
    cfg.serve_uris = vec![uri.clone()];
    let server = MailboxServer::open(cfg).unwrap();
    server.spawn_tasks();
    let did = server.did().to_string();
    tokio::spawn(async move { server.serve_tls(tcp, tls).await });
    Server { did, uri, ca: cert }
}

impl Device {
    /// A device of `id`'s identity bound to `server`: with the controller key when `holds_key`.
    async fn bound(server: &Server, dir: &Path, id: &Identity, device: &dsip_core::keys::KeyPair, holds_key: bool, delegation: Envelope) -> Device {
        let controller = holds_key.then(|| id.identity_key().unwrap());
        let json = dsip_messenger::engine_identity_with(&id.meta.identity, device, controller, &delegation, "Bob", None);
        let engine = Engine::open(&json, &server.did, &server.uri, MemoryStore::default(), &Value::Null, now_s() as f64).unwrap();
        let cfg = Config { identity: id.meta.identity.clone(), device: device.clone(), delegation, mailbox: (server.did.clone(), server.uri.clone()),
                           resolver_files: vec![], ca: Some(server.ca.clone()), media_dir: dir.join("media"), host_key: "test".into() };
        let mut d = Device { mx: Messenger::new(engine, cfg, vec![]).unwrap(), host: Watching::default() };
        d.mx.connect(&mut d.host).await.unwrap();
        d.mx.sync(&mut d.host, true).await.unwrap();
        d
    }

    async fn drive(&mut self) {
        if let Ok(Some(r)) = tokio::time::timeout(Duration::from_millis(50), self.mx.recv()).await {
            self.mx.received(&mut self.host, r).await;
        }
        self.mx.tick(&mut self.host).await;
    }

    fn personal(&self) -> Option<String> {
        self.mx.engine().personal()
    }
}

/// Drive both until `done`, or `until` has passed: whether it was done.
async fn both(a: &mut Device, b: &mut Device, until: i64, done: impl Fn(&Device, &Device) -> bool) -> bool {
    loop {
        a.drive().await;
        b.drive().await;
        if done(a, b) {
            return true;
        }
        if now_s() >= until {
            return false;
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn the_device_that_holds_the_key_keeps_the_other_bound_past_its_delegations_end() {
    let dir = std::env::temp_dir().join(format!("dsip-sibling-renewal-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let server = mailbox(&dir).await;
    let id = Identity::init(&dir.join("bob"), "Bob", None, None).unwrap();
    let mut phone = Device::bound(&server, &dir, &id, &id.device, true, id.delegation.clone()).await;
    let frames = phone.mx.engine_mut().create_personal(now_s() as f64).unwrap();
    phone.mx.send_frames(&mut phone.host, &frames).await.unwrap();

    // half its lifetime has nearly passed, and it ends soon
    const LEFT: i64 = 24;
    let laptop_key = dsip_core::keys::KeyPair::generate();
    let key = id.identity_key().unwrap();
    let end = now_s() + LEFT;
    let short = issue(key, &key.kid(), &id.meta.identity, &laptop_key.did(), CAPS, Some(&laptop_key.mls_public()), end - 2 * LEFT + 12, end);
    let mut laptop = Device::bound(&server, &dir, &id, &laptop_key, false, short.clone()).await;
    let frame = laptop.mx.engine_mut().key_packages_frame(1, now_s() as f64).unwrap();
    let uploaded = wire::payload_of(&Envelope::from_frame(&frame).unwrap()).unwrap();
    laptop.mx.send_frame(&mut laptop.host, &frame).await.unwrap();
    assert!(both(&mut phone, &mut laptop, end, |p, _| p.personal().is_some()).await);
    let personal = phone.personal().unwrap();
    let answer = json!({"type": "key-packages", "key_packages": uploaded["key_packages"]});
    let add = phone.mx.engine_mut().add_device(&personal, &laptop_key.did(), &answer, now_s() as f64).unwrap();
    phone.mx.send_frame(&mut phone.host, &add).await.unwrap();

    assert!(both(&mut phone, &mut laptop, end - 1, |_, l| !l.host.renewed.is_empty()).await, "renewed before the end; sent {:?}", phone.host.sent);
    assert_eq!(phone.host.sent, [laptop_key.did()]);
    let renewed = laptop.host.renewed[0].clone();
    assert!(times(&renewed).unwrap().1 > end + 86_400);
    assert_eq!(laptop.mx.config().delegation, renewed, "what the messenger's next hello presents");

    // past the end of the one it bound with
    both(&mut phone, &mut laptop, end + 4, |_, _| false).await;
    assert!(!laptop.host.ended, "the binding ended with the delegation it was made under");
    laptop.mx.sync(&mut laptop.host, true).await.expect("still served");
    assert!(laptop.mx.engine().leaves_to_renew().is_empty());
    let leaf = |d: &Device| d.mx.engine().conversations(now_s() as f64).into_iter().find(|c| c.group == personal).unwrap().leaves.into_iter()
        .find(|l| l.device == laptop_key.did()).unwrap();
    assert!(leaf(&phone).authenticated && leaf(&laptop).authenticated, "its leaf carries the renewal");
    assert_eq!(phone.host.sent.len(), 1, "sent once");
    let _ = std::fs::remove_dir_all(dir);
}
