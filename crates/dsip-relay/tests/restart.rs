//! A relay stopped and started again from its store: every task of the first one is ended where it is, with no connection
//! closed and nobody unbound, what it had changed is written, the file is closed, and a second relay with the same key
//! opens it.
//!
//! Spec: §13.3 "What a relay holds outlasts a restart", §12.9 "What survives a restart" (2.0, spec-gap 235); P§3, P§7,
//! P§8 for the presence authority, §9.3 for the targets it has seen (2.0, spec-gap 249); §19.4 and §13.3 "Bounded store" for the introductions held (2.0, spec-gap 240): what
//! gave way stays away. A relay with no store: §13.3 (`offline_retention_s: 0`), §12.9 (the replay window
//! floor).

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use serde_json::{json, Value};

use dsip_core::did::StaticResolver;
use dsip_core::envelope::{sign, Envelope};
use dsip_core::keys::KeyPair;
use dsip_core::ulid::Ulid;
use dsip_core::version::{version_block, Supported};
use dsip_endpoint::{Core, CoreConfig, CoreEvent, IdentityKeys};
use dsip_relay::store::QueueStore;
use dsip_relay::{RelayConfig, RelayServer};
use dsip_session::LocalEvent;
use dsip_transport::conn::{ConnectParams, Connection};
use dsip_transport::now_s;
use dsip_transport::verify::SeenIds;
use tokio::task::JoinHandle;

fn keys(seed: u8, name: &str) -> IdentityKeys {
    let now = now_s();
    let controller = KeyPair::from_seed([seed; 32]);
    let device = KeyPair::from_seed([seed.wrapping_add(100); 32]);
    let payload = dsip_core::delegation::delegation_payload(&controller.did(), &device.did(), now - 60, now + 86_400,
                                                            &["dsip.signaling", "dsip.media.interactive"], Some(&device.mls_public()));
    IdentityKeys { identity: controller.did(), delegation: sign(&payload, &controller, &controller.kid()), device, display_name: name.into() }
}

/// Another device of the identity of [`keys`]`(seed, _)`.
fn other_device(seed: u8, device: u8) -> IdentityKeys {
    let now = now_s();
    let (controller, device) = (KeyPair::from_seed([seed; 32]), KeyPair::from_seed([device; 32]));
    let payload = dsip_core::delegation::delegation_payload(&controller.did(), &device.did(), now - 60, now + 86_400, &["dsip.signaling"], None);
    IdentityKeys { identity: controller.did(), delegation: sign(&payload, &controller, &controller.kid()), device, display_name: "another".into() }
}

/// The identity of `seed` revokes `device`, `ago` seconds before now.
fn revocation(seed: u8, device: &IdentityKeys, ago: i64) -> Envelope {
    let controller = KeyPair::from_seed([seed; 32]);
    let now = now_s();
    let p = dsip_core::delegation::revocation_payload(version_block(&Supported::all_known(), &[]), Ulid::generate().as_str(), &controller.did(),
                                                      &device.device.did(), now - ago, "lost", now);
    sign(&p, &controller, &controller.kid())
}

fn payload(frame: &str) -> Value {
    let env = Envelope::from_frame(frame).unwrap();
    serde_json::from_slice(&dsip_core::b64::decode(&env.payload).unwrap()).unwrap()
}

/// A relay as a process: its clock and connections are tasks that end with it.
struct Process {
    relay: RelayServer,
    tasks: std::sync::Mutex<Vec<JoinHandle<()>>>,
}

impl Process {
    fn start(store: Option<&Path>, cfg: RelayConfig) -> Process {
        let queue_store = store.map(|p| Arc::new(open_at(p)));
        let relay = RelayServer::new(KeyPair::from_seed([77; 32]), StaticResolver::default(), RelayConfig { queue_store, ..cfg });
        let clock = relay.spawn_clock();
        Process { relay, tasks: std::sync::Mutex::new(vec![clock]) }
    }

    /// End every task where it is: no connection is closed and nobody is unbound. Then the last batch is written.
    async fn kill(self) {
        for t in self.tasks.into_inner().unwrap() {
            t.abort();
            let _ = t.await;
        }
        assert!(self.relay.written().await);
    }

    async fn bind(&self, k: &IdentityKeys) -> Device {
        self.bind_presenting(k, vec![]).await.expect("bound")
    }

    /// Bind `k`, its `hello` presenting `revocations`.
    async fn bind_presenting(&self, k: &IdentityKeys, revocations: Vec<Envelope>) -> Result<Device, String> {
        let (ours, theirs) = tokio::io::duplex(1 << 18);
        let (r, name) = (self.relay.clone(), k.display_name.clone());
        self.tasks.lock().unwrap().push(tokio::spawn(async move {
            let _ = r.accept(theirs, &name).await;
        }));
        let params = ConnectParams {
            url: "wss://relay.test/dsip".into(),
            tls: None,
            device: &k.device,
            on_behalf_of: Some(k.identity.clone()),
            delegations: vec![k.delegation.clone()],
            revocations,
            supported: Supported::all_known(),
        };
        let conn = Connection::over(ours, &params, &StaticResolver::default(), &mut SeenIds::default()).await.map_err(|e| e.to_string())?;
        Ok(Device { core: Core::new(k.clone(), CoreConfig::default(), StaticResolver::default(), now_s()), conn })
    }
}

struct Device {
    core: Core,
    conn: Connection,
}

impl Device {
    async fn send(&mut self, frame: &str) {
        self.conn.send(&Envelope::from_frame(frame).unwrap()).await.unwrap();
    }

    /// Sign `body` with the fields every message has, now; the frame.
    fn signed(&mut self, mut body: Value, ttl: i64) -> String {
        body["dsip"] = version_block(&Supported::all_known(), &[]);
        self.core.sign_payload(body, now_s(), ttl).unwrap()
    }

    /// An `error` about a session, to `to`: the smallest message a relay routes.
    fn note(&mut self, to: &str) -> String {
        self.signed(json!({"type": "error", "to": to, "session": Ulid::generate().as_str(), "reason": "session.unknown"}), 300)
    }

    fn introduction(&mut self, to: &str) -> String {
        let id = self.core.new_id(now_s());
        let out = self.core.local(LocalEvent::Introduce { id, to: to.into(), purpose: None, contact_token: None }, now_s()).unwrap();
        out.into_iter().find_map(|e| if let CoreEvent::Send { frame, .. } = e { Some(frame) } else { None }).expect("an introduction")
    }

    fn presence(&mut self, relay: &str, state: &str, seq: i64) -> String {
        let k = self.core.keys();
        let body = json!({"type": "presence", "to": relay, "subject": k.identity, "device": k.device.did(), "state": state, "seq": seq});
        self.signed(body, 600)
    }

    fn subscribe(&mut self, relay: &str, target: &str, claims: Vec<Value>) -> String {
        let mut body = json!({"type": "subscribe", "to": relay, "target": target, "events": ["presence"], "expires_in": 600});
        if !claims.is_empty() {
            body["claims"] = claims.into();
        }
        self.signed(body, 30)
    }

    /// The next payload `want` picks, the ones before it passed over.
    async fn next(&mut self, what: &str, want: impl Fn(&Value) -> bool) -> Value {
        tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                let p = payload(&self.conn.recv().await.unwrap().expect("open"));
                if want(&p) {
                    return p;
                }
            }
        })
        .await
        .unwrap_or_else(|_| panic!("no {what}"))
    }

    /// Everything that arrives until the relay has answered a message sent now.
    async fn settled(&mut self) -> Vec<Value> {
        let probe = self.note(&KeyPair::from_seed([250; 32]).did());
        self.send(&probe).await;
        let id = payload(&probe)["id"].clone();
        let mut out = vec![];
        loop {
            let p = self.next("answer to the probe", |_| true).await;
            if p["in_reply_to"] == id {
                assert_eq!(p["reason"], "transport.unknown-recipient");
                return out;
            }
            out.push(p);
        }
    }
}

/// The store in `path`: the writer of the relay that had it lets go of the file a moment after its last commit.
fn open_at(path: &Path) -> QueueStore {
    (0..100).find_map(|_| QueueStore::open(path).map_err(|_| std::thread::sleep(Duration::from_millis(20))).ok()).expect("the store opens")
}

fn open(dir: &Dir) -> QueueStore {
    open_at(&dir.store())
}

struct Dir(PathBuf);

impl Dir {
    fn new(tag: &str) -> Dir {
        let d = std::env::temp_dir().join(format!("dsip-relay-restart-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        Dir(d)
    }
    fn store(&self) -> PathBuf {
        self.0.join("queue.redb")
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[tokio::test]
async fn what_was_held_is_delivered_in_order_and_who_was_known_still_is() {
    let dir = Dir::new("held");
    let (alice, bob, carol) = (keys(1, "Alice"), keys(2, "Bob"), keys(3, "Carol"));
    let first = Process::start(Some(&dir.store()), RelayConfig::default());
    drop(first.bind(&bob).await); // known, then away
    let _carol = first.bind(&carol).await; // bound when the relay stops
    let mut a = first.bind(&alice).await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    let mut held = vec![];
    for _ in 0..3 {
        let f = a.note(&bob.identity);
        a.send(&f).await;
        held.push(payload(&f)["id"].clone());
    }
    assert!(a.settled().await.is_empty(), "nothing is said about an envelope that is held");
    first.kill().await;

    let second = Process::start(Some(&dir.store()), RelayConfig::default());
    let mut a = second.bind(&alice).await;
    // §13.3: known until the retention window after the last binding has run, for one bound at the stop too
    for who in [&bob, &carol] {
        let f = a.note(&who.identity);
        a.send(&f).await;
        if who.identity == bob.identity {
            held.push(payload(&f)["id"].clone());
        }
    }
    assert!(a.settled().await.is_empty(), "both are known: held, not refused");
    let mut b = second.bind(&bob).await;
    let got: Vec<Value> = b.settled().await.into_iter().map(|p| p["id"].clone()).collect();
    assert_eq!(got, held, "in the order they arrived, before the restart and after");
    second.kill().await;
}

#[tokio::test]
async fn an_envelope_from_before_the_restart_is_refused_a_second_time_and_one_not_yet_seen_is_taken() {
    let dir = Dir::new("replay");
    let (alice, bob) = (keys(1, "Alice"), keys(2, "Bob"));
    let first = Process::start(Some(&dir.store()), RelayConfig::default());
    let _bob = first.bind(&bob).await;
    let mut a = first.bind(&alice).await;
    let (sent, unsent) = (a.note(&bob.identity), a.note(&bob.identity));
    a.send(&sent).await;
    a.settled().await;
    first.kill().await;
    tokio::time::sleep(Duration::from_millis(1100)).await; // the second start is a later second than what was signed

    let second = Process::start(Some(&dir.store()), RelayConfig::default());
    let mut b = second.bind(&bob).await;
    let mut a = second.bind(&alice).await;
    a.send(&sent).await;
    let refused = a.next("refusal", |p| p["type"] == "error").await;
    assert_eq!(refused["detail"], "duplicate-id", "{refused}");
    // what a client held while the relay was away is not refused for having been signed before the start
    a.send(&unsent).await;
    let id = payload(&unsent)["id"].clone();
    b.next("envelope signed before the restart", |p| p["id"] == id).await;
    second.kill().await;
}

#[tokio::test]
async fn a_grant_issued_days_ago_waits_through_a_restart_and_is_taken_once() {
    // §19.4 "Validity of a grant's delivery", §13.3, §12.9 (2.0, spec-gap 254)
    let dir = Dir::new("grant");
    let (alice, bob) = (keys(1, "Alice"), keys(2, "Bob"));
    let first = Process::start(Some(&dir.store()), RelayConfig::default());
    let mut b = first.bind(&bob).await;
    let intro = b.introduction(&alice.identity);
    let state = b.core.contacts();
    drop(b); // known, then away
    let mut a = first.bind(&alice).await;
    let issued = now_s() - 2 * 86_400;
    let asked = payload(&intro)["id"].as_str().unwrap().to_string();
    let id = a.core.new_id(issued);
    let (g, _) = a.core.grant_request(&asked, &bob.identity, id.clone(), vec!["dsip.invite".into()], issued + 86_400 * 365, None, issued).unwrap();
    let g = g.expect("a grant");
    let mut parts = g.split('.').map(String::from);
    let mut next = || parts.next().unwrap();
    let grant = Envelope { protected: next(), payload: next(), signature: next() }.frame();
    assert_eq!(payload(&grant)["expires_at"], issued + 604_800);
    a.send(&grant).await;
    assert!(a.settled().await.is_empty(), "held, not refused");
    first.kill().await;
    // its id is kept until its `expires_at`
    assert!(open(&dir).load().unwrap().seen.contains(&(id.clone(), issued + 604_800)));

    let second = Process::start(Some(&dir.store()), RelayConfig::default());
    let mut b = second.bind(&bob).await;
    b.core.load_contacts(&state);
    let frame = tokio::time::timeout(Duration::from_secs(10), b.conn.recv()).await.unwrap().unwrap().expect("open");
    assert_eq!(payload(&frame)["id"], id);
    b.core.inbound(&frame, now_s()).unwrap();
    assert!(b.core.endpoint().contacts.grants_held.contains_key(&id), "the requester holds it");
    second.kill().await;

    let third = Process::start(Some(&dir.store()), RelayConfig::default());
    let mut a = third.bind(&alice).await;
    a.send(&grant).await;
    let refused = a.next("refusal", |p| p["type"] == "error").await;
    assert_eq!(refused["detail"], "duplicate-id", "{refused}");
    third.kill().await;
}

#[tokio::test]
async fn the_introduction_window_outlasts_a_restart() {
    let dir = Dir::new("intro");
    let cfg = || RelayConfig { intro_limit: 2, ..RelayConfig::default() };
    let (alice, bob) = (keys(1, "Alice"), keys(2, "Bob"));
    let first = Process::start(Some(&dir.store()), cfg());
    let mut a = first.bind(&alice).await;
    for _ in 0..2 {
        let f = a.introduction(&bob.identity);
        a.send(&f).await;
    }
    assert!(a.settled().await.is_empty());
    first.kill().await;

    let second = Process::start(Some(&dir.store()), cfg());
    let mut a = second.bind(&alice).await;
    let f = a.introduction(&bob.identity);
    a.send(&f).await;
    let refused = a.next("refusal", |p| p["type"] == "error").await;
    assert_eq!(refused["reason"], "policy.rate-limited");
    assert!((3000..=3600).contains(&refused["retry_after"].as_i64().unwrap()), "the window runs from before the restart: {refused}");
    second.kill().await;
}

#[tokio::test]
async fn a_revoked_grant_stays_revoked_and_a_record_stays_through_its_grace() {
    let dir = Dir::new("authority");
    let (alice, bob) = (keys(1, "Alice"), keys(2, "Bob"));
    let first = Process::start(Some(&dir.store()), RelayConfig::default());
    let here = first.relay.did().to_string();
    let mut b = first.bind(&bob).await;
    let mut a = first.bind(&alice).await;

    // Bob grants Alice his presence twice, and takes one back
    let now = now_s();
    let mut grant = || {
        let id = b.core.new_id(now);
        let intro = b.core.new_id(now);
        let (g, _) = b.core.grant_request(&intro, &alice.identity, id.clone(), vec!["dsip.subscribe".into()], now + 86_400, None, now).unwrap();
        let g = g.expect("a grant");
        let mut parts = g.split('.');
        let env = json!({"protected": parts.next(), "payload": parts.next(), "signature": parts.next()});
        (id, json!({"type": "dsip-grant", "grant": env}))
    };
    let ((revoked, presented), (_, kept)) = (grant(), grant());
    let f = b.core.grant_revocation(&revoked, &here, now_s()).unwrap().expect("a revocation");
    b.send(&f).await;
    let record = b.presence(&here, "busy", 1);
    b.send(&record).await;
    assert!(b.settled().await.is_empty());
    let f = a.subscribe(&here, &bob.identity, vec![presented.clone()]);
    a.send(&f).await;
    assert_eq!(a.next("answer", |p| p["type"] == "reject").await["reason"], "policy.blocked");
    first.kill().await;

    let second = Process::start(Some(&dir.store()), RelayConfig::default());
    let mut a = second.bind(&alice).await;
    // P§7, §19.4: kept until the grant's valid_until
    let f = a.subscribe(&here, &bob.identity, vec![presented]);
    a.send(&f).await;
    assert_eq!(a.next("answer", |p| p["type"] == "reject" || p["type"] == "notify").await["type"], "reject", "the grant is still revoked");
    // P§3: the restart is the unbind of Bob's device; its record, as he signed it, is there through the grace
    let f = a.subscribe(&here, &bob.identity, vec![kept]);
    a.send(&f).await;
    let n = a.next("notify", |p| p["type"] == "notify").await;
    assert_eq!((n["body"]["records"][0]["state"].as_str(), n["body"]["records"][0]["frame"].as_str()), (Some("busy"), Some(record.as_str())), "{n}");
    // P§8: the last record was accepted within the publish interval, before the restart
    let mut b = second.bind(&bob).await;
    let f = b.presence(&here, "away", 2);
    b.send(&f).await;
    let refused = b.next("refusal", |p| p["type"] == "error").await;
    assert_eq!(refused["reason"], "policy.rate-limited", "{refused}");
    second.kill().await;
}

#[tokio::test]
async fn a_target_is_seen_for_the_retention_window_after_its_last_binding_and_across_a_restart() {
    const WINDOW_S: i64 = 4;
    let dir = Dir::new("seen");
    let cfg = || RelayConfig { offline_retention: WINDOW_S, ..RelayConfig::default() };
    let (alice, bob) = (keys(1, "Alice"), keys(2, "Bob"));
    let first = Process::start(Some(&dir.store()), cfg());
    let here = first.relay.did().to_string();
    let mut b = first.bind(&bob).await;
    let now = now_s();
    let (id, intro) = (b.core.new_id(now), b.core.new_id(now));
    let (g, _) = b.core.grant_request(&intro, &alice.identity, id, vec!["dsip.subscribe".into()], now + 86_400, None, now).unwrap();
    let env = Envelope::from_compact(&g.expect("a grant")).unwrap();
    let grant = json!({"type": "dsip-grant", "grant": {"protected": env.protected, "payload": env.payload, "signature": env.signature}});
    // Bob goes, and a while later the relay stops
    drop(b);
    tokio::time::sleep(Duration::from_millis(1500)).await;
    let gone = now_s(); // no earlier than the end of his binding
    first.kill().await;

    let second = Process::start(Some(&dir.store()), cfg());
    let mut a = second.bind(&alice).await;
    let f = a.subscribe(&here, &bob.identity, vec![grant.clone()]);
    a.send(&f).await;
    let n = a.next("answer", |p| p["type"] == "reject" || p["type"] == "notify").await;
    assert_eq!((n["type"].as_str(), n["body"]["state"].as_str()), (Some("notify"), Some("offline")), "seen, as a known recipient is known: {n}");
    // the window runs from the end of his binding, not from the restart: past it he is a target like one never seen
    while now_s() <= gone + WINDOW_S {
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let f = a.subscribe(&here, &bob.identity, vec![grant]);
    a.send(&f).await;
    assert_eq!(a.next("refusal", |p| p["type"] == "reject").await["reason"], "policy.blocked");
    second.kill().await;
}

#[tokio::test]
async fn a_record_with_no_grace_is_gone_after_a_restart() {
    let dir = Dir::new("no-grace");
    let cfg = |who: &IdentityKeys| RelayConfig { presence_grace: 0, presence_public: vec![who.identity.clone()], ..RelayConfig::default() };
    let (alice, bob) = (keys(1, "Alice"), keys(2, "Bob"));
    let first = Process::start(Some(&dir.store()), cfg(&bob));
    let here = first.relay.did().to_string();
    let mut b = first.bind(&bob).await;
    let f = b.presence(&here, "busy", 1);
    b.send(&f).await;
    assert!(b.settled().await.is_empty());
    first.kill().await;

    let second = Process::start(Some(&dir.store()), cfg(&bob));
    let mut a = second.bind(&alice).await;
    let f = a.subscribe(&here, &bob.identity, vec![]);
    a.send(&f).await;
    let n = a.next("notify", |p| p["type"] == "notify").await;
    assert!(n["body"]["records"].as_array().is_none_or(Vec::is_empty), "{n}");
    second.kill().await;
}

#[tokio::test]
async fn a_relay_with_no_store_says_it_holds_nothing_and_holds_nothing() {
    let (alice, bob) = (keys(1, "Alice"), keys(2, "Bob"));
    let early = {
        // signed before this relay starts
        let mut core = Core::new(alice.clone(), CoreConfig::default(), StaticResolver::default(), now_s());
        let body = json!({"dsip": version_block(&Supported::all_known(), &[]), "type": "error", "to": bob.identity, "reason": "session.unknown",
                          "session": Ulid::generate().as_str()});
        core.sign_payload(body, now_s(), 300).unwrap()
    };
    tokio::time::sleep(Duration::from_millis(1100)).await;
    let relay = Process::start(None, RelayConfig { presence_public: vec![bob.identity.clone()], ..RelayConfig::default() });
    let b = relay.bind(&bob).await;
    let mut a = relay.bind(&alice).await;
    let said = &a.conn.relay.capabilities;
    assert_eq!((said["offline_retention_s"].as_i64(), said["store_and_forward"].as_bool()), (Some(0), Some(false)), "{said}");

    // §12.9: it kept no replay ids, so for a while it takes nothing issued before it started
    a.send(&early).await;
    let refused = a.next("refusal", |p| p["type"] == "error").await;
    assert_eq!(refused["detail"], "replay-window", "{refused}");

    drop(b);
    // §13.3: Bob is known and away; refused at once. An introduction is dropped, and its sender is told nothing
    tokio::time::sleep(Duration::from_millis(200)).await;
    let f = a.introduction(&bob.identity);
    a.send(&f).await;
    let f = a.note(&bob.identity);
    a.send(&f).await;
    let refused = a.next("answer", |_| true).await;
    assert_eq!(refused["in_reply_to"], payload(&f)["id"], "the introduction is not answered: {refused}");
    // within the second his binding ended he is known, and unknown after it (a retention window of 0)
    assert!(matches!(refused["reason"].as_str(), Some("transport.routing-refused" | "transport.unknown-recipient")), "{refused}");
    let mut b = relay.bind(&bob).await;
    assert!(b.settled().await.is_empty(), "nothing was held");
    // and what it routes it routes
    let f = a.note(&bob.identity);
    a.send(&f).await;
    b.next("routed envelope", |p| p["id"] == payload(&f)["id"]).await;
    relay.kill().await;
}

#[tokio::test]
async fn a_revoked_device_stays_refused_after_a_restart() {
    let dir = Dir::new("revoked");
    let (bob, carol, dave) = (keys(2, "Bob"), keys(3, "Carol"), keys(4, "Dave"));
    let first = Process::start(Some(&dir.store()), RelayConfig::default());
    // §7.4: Bob's first device is revoked by a frame another of his devices hands over, Carol's by what a `hello`
    // presents; Dave, who is not here, is revoked by a frame Bob's device hands over
    let mut bobs = first.bind(&other_device(2, 52)).await;
    bobs.send(&revocation(2, &bob, 0).frame()).await;
    bobs.send(&revocation(4, &dave, 0).frame()).await;
    assert_eq!(bobs.settled().await, Vec::<Value>::new(), "a revocation taken is not answered");
    first.bind_presenting(&other_device(3, 53), vec![revocation(3, &carol, 0)]).await.expect("the presenting device binds");
    first.kill().await;

    let second = Process::start(Some(&dir.store()), RelayConfig::default());
    for k in [&bob, &carol] {
        let refused = second.bind_presenting(k, vec![]).await.err().expect("a revoked device does not bind");
        assert!(refused.contains("delegation-revoked"), "{}: {refused}", k.display_name);
    }
    second.bind(&other_device(2, 52)).await;
    second.bind(&other_device(3, 53)).await;
    // §12.9: a service keeps the revocations of the identities it serves or has bound, not every record handed to it
    second.bind(&dave).await;
    // and the one Dave's identity presents counts from then on
    let refused = second.bind_presenting(&dave, vec![revocation(4, &dave, 0)]).await.err().expect("a revoked device does not bind");
    assert!(refused.contains("delegation-revoked"), "{refused}");
}

#[tokio::test]
async fn a_revocation_goes_when_nothing_it_covers_can_be_live() {
    let dir = Dir::new("revocation-ends");
    let bob = keys(2, "Bob");
    let ends_soon = dsip_core::delegation::DELEGATION_MAX_LIFETIME_S - 2;
    let first = Process::start(Some(&dir.store()), RelayConfig::default());
    let mut bobs = first.bind(&other_device(2, 52)).await;
    bobs.send(&revocation(2, &bob, ends_soon).frame()).await;
    bobs.settled().await;
    first.kill().await;
    assert_eq!(open(&dir).load().unwrap().revocations.len(), 1);
    tokio::time::sleep(Duration::from_secs(3)).await;
    let second = Process::start(Some(&dir.store()), RelayConfig::default());
    second.bind(&bob).await;
    tokio::time::sleep(Duration::from_millis(1_500)).await;
    second.kill().await;
    // a row of a subject whose records all ended goes too
    assert!(open(&dir).load().unwrap().revocations.is_empty());
}

/// Introductions to each of `to` in turn, each from an identity of its own (`seeds`), none of which is told anything;
/// their ids.
async fn strangers(relay: &Process, seeds: std::ops::Range<u8>, to: &[&str]) -> Vec<Value> {
    let mut ids = vec![];
    for (seed, to) in seeds.zip(to.iter().cycle()) {
        let mut d = relay.bind(&keys(seed, "a stranger")).await;
        let f = d.introduction(to);
        d.send(&f).await;
        assert_eq!(d.settled().await, Vec::<Value>::new(), "a sender within its own limit is told nothing");
        ids.push(payload(&f)["id"].clone());
    }
    ids
}

/// Bind `k` for the first time and leave: known from here on, and away.
async fn known_and_away(relay: &Process, k: &IdentityKeys) {
    drop(relay.bind(k).await);
    tokio::time::sleep(Duration::from_millis(200)).await;
}

async fn delivered(relay: &Process, k: &IdentityKeys) -> Vec<Value> {
    relay.bind(k).await.settled().await.into_iter().map(|p| p["id"].clone()).collect()
}

#[tokio::test]
async fn at_the_bound_the_oldest_introduction_gives_way_and_does_not_come_back() {
    let dir = Dir::new("intro-bound");
    let cfg = || RelayConfig { inbox_cap: 4, intro_limit: 50, ..RelayConfig::default() };
    let (alice, bob) = (keys(1, "Alice"), keys(2, "Bob"));
    let phone = bob.device.did();
    let first = Process::start(Some(&dir.store()), cfg());
    known_and_away(&first, &bob).await;
    let mut ids = strangers(&first, 10..11, &[&bob.identity]).await;
    let mut a = first.bind(&alice).await;
    let note = a.note(&bob.identity);
    a.send(&note).await;
    assert!(a.settled().await.is_empty());
    // the inbox is the identity's: those to his device are counted and held with those to him
    ids.extend(strangers(&first, 11..13, &[&phone, &bob.identity]).await);
    ids.extend(strangers(&first, 13..14, &[&bob.identity]).await); // in the place of the first
    first.kill().await;

    let second = Process::start(Some(&dir.store()), cfg());
    ids.extend(strangers(&second, 14..15, &[&bob.identity]).await); // in the place of the second, to his device
    let expected = [vec![payload(&note)["id"].clone()], ids[2..].to_vec()].concat();
    second.kill().await;
    let third = Process::start(Some(&dir.store()), cfg());
    assert_eq!(delivered(&third, &bob).await, expected, "the note stays, and what gave way is gone");
    third.kill().await;
}

#[tokio::test]
async fn at_the_inboxs_limit_the_oldest_gives_way_and_only_the_sender_over_its_own_is_told() {
    let dir = Dir::new("intro-limit");
    let cfg = || RelayConfig { intro_limit: 2, ..RelayConfig::default() };
    let (alice, bob, carol) = (keys(1, "Alice"), keys(2, "Bob"), keys(3, "Carol"));
    let phone = bob.device.did();
    let first = Process::start(Some(&dir.store()), cfg());
    known_and_away(&first, &bob).await;
    let mut ids = strangers(&first, 10..13, &[&bob.identity, &phone]).await;
    // Alice is over her own limit, spent on someone else; what is refused displaces nothing
    let mut a = first.bind(&alice).await;
    for _ in 0..2 {
        let f = a.introduction(&carol.identity);
        a.send(&f).await;
    }
    assert!(a.settled().await.is_empty());
    let f = a.introduction(&bob.identity);
    a.send(&f).await;
    let refused = a.settled().await;
    assert_eq!((refused.len(), &refused[0]["reason"]), (1, &json!("policy.rate-limited")), "{refused:?}");
    first.kill().await;

    // the inbox's window runs from before the restart
    let second = Process::start(Some(&dir.store()), cfg());
    ids.extend(strangers(&second, 13..14, &[&phone]).await);
    assert_eq!(delivered(&second, &bob).await, ids[2..]);
    // those delivered while he is bound displace nothing, and nobody is told that he has had more than two
    let mut b = second.bind(&bob).await;
    let live = strangers(&second, 14..17, &[&bob.identity]).await;
    let got: Vec<Value> = b.settled().await.into_iter().map(|p| p["id"].clone()).collect();
    assert_eq!(got, live);
    second.kill().await;
}

/// `n` smallest messages from `d` to `to`, none of which it is told anything about; their ids.
async fn notes(d: &mut Device, to: &str, n: usize) -> Vec<Value> {
    let mut ids = vec![];
    for _ in 0..n {
        let f = d.note(to);
        d.send(&f).await;
        ids.push(payload(&f)["id"].clone());
    }
    assert_eq!(d.settled().await, Vec::<Value>::new(), "taken");
    ids
}

#[tokio::test]
async fn an_envelope_of_another_type_takes_the_place_of_the_oldest_introduction_in_its_queue() {
    let dir = Dir::new("intro-gives-way");
    let cfg = || RelayConfig { inbox_cap: 3, intro_limit: 50, ..RelayConfig::default() };
    let (alice, bob, stranger) = (keys(1, "Alice"), keys(2, "Bob"), keys(9, "nobody here knows").identity);
    let phone = bob.device.did();
    let first = Process::start(Some(&dir.store()), cfg());
    known_and_away(&first, &bob).await;
    // one to his phone, then two to him: the inbox is full, and so is neither queue
    let intros = strangers(&first, 10..13, &[&phone, &bob.identity, &bob.identity]).await;
    let mut a = first.bind(&alice).await;
    let mut kept = notes(&mut a, &bob.identity, 1).await;
    // his queue is full: the oldest introduction in it goes, not the older one in his phone's
    kept.extend(notes(&mut a, &bob.identity, 1).await);
    first.kill().await;

    // what gave way does not come back, and the next takes the other's place; then nothing gives way
    let second = Process::start(Some(&dir.store()), cfg());
    let mut a = second.bind(&alice).await;
    kept.extend(notes(&mut a, &bob.identity, 1).await);
    let f = a.note(&bob.identity);
    a.send(&f).await;
    let refused = a.settled().await;
    assert_eq!((refused.len(), &refused[0]["reason"], &refused[0]["in_reply_to"]), (1, &json!("transport.routing-refused"), &payload(&f)["id"]), "{refused:?}");
    second.kill().await;
    let third = Process::start(Some(&dir.store()), cfg());
    let mut got = delivered(&third, &bob).await;
    got.sort_by_key(|id| id.to_string());
    let mut expected = [vec![intros[0].clone()], kept].concat();
    expected.sort_by_key(|id| id.to_string());
    assert_eq!(got, expected);

    // what is refused for another reason takes nobody's place: the relay does not know this recipient
    let asked = strangers(&third, 20..23, &[&stranger]).await;
    let mut a = third.bind(&alice).await;
    let f = a.note(&stranger);
    a.send(&f).await;
    assert_eq!(a.settled().await[0]["reason"], "transport.unknown-recipient");
    assert_eq!(delivered(&third, &keys(9, "nobody here knows")).await, asked);
    third.kill().await;
}

#[tokio::test]
async fn an_envelope_that_does_not_fit_across_recipients_takes_no_place() {
    let dir = Dir::new("intro-stays");
    let (alice, bob) = (keys(1, "Alice"), keys(2, "Bob"));
    let size = {
        let relay = Process::start(None, RelayConfig::default());
        let size = relay.bind(&alice).await.introduction(&bob.identity).len();
        relay.kill().await;
        size
    };
    let relay = Process::start(Some(&dir.store()), RelayConfig { inbox_cap: 1, queue_budget_bytes: size * 5 / 4, ..RelayConfig::default() });
    known_and_away(&relay, &bob).await;
    let mut d = relay.bind(&keys(10, "a stranger")).await;
    let intro = d.introduction(&bob.identity);
    d.send(&intro).await;
    let mut a = relay.bind(&alice).await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    let long = a.signed(json!({"type": "error", "to": bob.identity, "session": Ulid::generate().as_str(), "reason": "session.unknown", "detail": {"filler": "x".repeat(size)}}), 300);
    a.send(&long).await;
    let refused = a.next("an answer", |p| p["in_reply_to"] == payload(&long)["id"]).await;
    assert_eq!(refused["reason"], "transport.routing-refused");
    assert_eq!(delivered(&relay, &bob).await, [payload(&intro)["id"].clone()]);
    relay.kill().await;
}

#[tokio::test]
async fn an_introduction_displaces_nothing_else_and_is_dropped_where_there_is_no_room() {
    let dir = Dir::new("intro-room");
    let (alice, bob) = (keys(1, "Alice"), keys(2, "Bob"));
    let relay = Process::start(Some(&dir.store()), RelayConfig { inbox_cap: 2, ..RelayConfig::default() });
    known_and_away(&relay, &bob).await;
    let mut a = relay.bind(&alice).await;
    let notes = [a.note(&bob.identity), a.note(&bob.identity)];
    for f in &notes {
        a.send(f).await;
    }
    assert!(a.settled().await.is_empty());
    strangers(&relay, 10..11, &[&bob.identity]).await;
    let f = a.note(&bob.identity);
    a.send(&f).await;
    assert_eq!(a.settled().await[0]["reason"], "transport.routing-refused");
    assert_eq!(delivered(&relay, &bob).await, notes.iter().map(|f| payload(f)["id"].clone()).collect::<Vec<_>>());
    relay.kill().await;

    // across recipients: one that does not fit is dropped, and one that takes the place of another fits
    let size = {
        let relay = Process::start(None, RelayConfig::default());
        let size = relay.bind(&alice).await.introduction(&bob.identity).len();
        relay.kill().await;
        size
    };
    for (cap, kept) in [(100, 0..2), (2, 1..3)] {
        let dir = Dir::new(&format!("intro-budget-{cap}"));
        let cfg = RelayConfig { inbox_cap: cap, queue_budget_bytes: size * 5 / 2, ..RelayConfig::default() };
        let relay = Process::start(Some(&dir.store()), cfg);
        let mut ids = vec![];
        for seed in 10..13 {
            let mut d = relay.bind(&keys(seed, "a stranger")).await;
            let f = d.introduction(&bob.identity);
            d.send(&f).await;
            // a message sent to see that this one is done with would be refused at the bound itself
            assert!(tokio::time::timeout(Duration::from_millis(300), d.conn.recv()).await.is_err(), "its sender is told nothing");
            ids.push(payload(&f)["id"].clone());
        }
        assert_eq!(delivered(&relay, &bob).await, ids[kept], "inbox_cap {cap}");
        relay.kill().await;
    }
}
