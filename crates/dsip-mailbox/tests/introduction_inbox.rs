//! First contact at a mailbox service from many identities: the recipient's inbox bounds what is held and never answers.
//! The oldest held gives way to the new one, for good; what is not counted stays; and only a sender over its own limit
//! is told anything.
//!
//! Spec: core §19.4 "Rate limits", §13.3 "Bounded store", M§14.1 (2.0, spec-gap 240).

use std::path::{Path, PathBuf};
use std::time::Duration;

use serde_json::{json, Value};

use dsip_core::did::StaticResolver;
use dsip_core::envelope::{encode_payload, sign, sign_bytes, Envelope};
use dsip_core::keys::KeyPair;
use dsip_core::version::Supported;
use dsip_mailbox::{wire, MailboxConfig, MailboxServer};
use dsip_transport::conn::{ConnectParams, Connection};
use dsip_transport::now_s;
use dsip_transport::verify::SeenIds;

const CAPS: &[&str] = &["dsip.signaling", "dsip.messaging"];

/// One identity with one device, bound.
struct Dev {
    identity: KeyPair,
    key: KeyPair,
    delegation: Envelope,
    conn: Connection,
}

async fn connect(server: &MailboxServer, identity: &KeyPair, key: &KeyPair, delegation: &Envelope) -> Connection {
    let (ours, theirs) = tokio::io::duplex(1 << 20);
    let s = server.clone();
    tokio::spawn(async move {
        let _ = s.accept(theirs).await;
    });
    let params = ConnectParams { url: "wss://mailbox.invalid/dsip".into(), tls: None, device: key, on_behalf_of: Some(identity.did()),
        delegations: vec![delegation.clone()], revocations: vec![], supported: Supported::all_known() };
    Connection::over(ours, &params, &StaticResolver::default(), &mut SeenIds::default()).await.expect("bound")
}

async fn dev(server: &MailboxServer) -> Dev {
    let (identity, key) = (KeyPair::generate(), KeyPair::generate());
    let p = dsip_core::delegation::delegation_payload(&identity.did(), &key.did(), now_s() - 60, now_s() + 86_400, CAPS, Some(&key.mls_public()));
    let delegation = sign(&p, &identity, &identity.kid());
    let conn = connect(server, &identity, &key, &delegation).await;
    Dev { identity, key, delegation, conn }
}

impl Dev {
    /// Bind again, at a server that took the place of the one before.
    async fn rebind(&mut self, server: &MailboxServer) {
        self.conn = connect(server, &self.identity, &self.key, &self.delegation).await;
    }

    async fn next(&mut self, what: &str, want: impl Fn(&Value) -> bool) -> Value {
        tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                let p = wire::payload_of(&Envelope::from_frame(&self.conn.recv().await.unwrap().expect("open")).unwrap()).unwrap();
                if want(&p) {
                    return p;
                }
            }
        })
        .await
        .unwrap_or_else(|_| panic!("no {what}"))
    }

    /// Send a message of `fields` to the mailbox and wait for its answer.
    async fn ask(&mut self, server: &MailboxServer, kind: &str, fields: Value) -> Value {
        let env = wire::message(&self.key, kind, server.did(), now_s(), wire::TTL_S, fields);
        let id = wire::payload_of(&env).unwrap()["id"].clone();
        self.conn.send(&env).await.unwrap();
        self.next("answer", |p| p["in_reply_to"] == id).await
    }

    /// Deposit first contact of `class` for `to`; the envelope's id and the mailbox's answer.
    async fn deposit(&mut self, server: &MailboxServer, class: &str, to: &str, fields: Value) -> (String, Value) {
        let now = now_s();
        let id = wire::new_id(now);
        let mut p = json!({"dsip": wire::version_block(), "type": class, "id": id, "from": self.identity.did(), "to": to, "issued_at": now,
            "expires_at": now + 30});
        p.as_object_mut().unwrap().extend(fields.as_object().unwrap().clone());
        let e = sign_bytes(&encode_payload(&p), &self.key, &self.key.kid(), vec![self.delegation.clone()]);
        let envelope = format!("{}.{}.{}", e.protected, e.payload, e.signature);
        let a = self.ask(server, "deposit", json!({"class": class, "recipient": to, "envelope": envelope})).await;
        (id, a)
    }

    async fn introduce(&mut self, server: &MailboxServer, to: &str) -> (String, Value) {
        let fields = json!({"identity": {"display_name": "Someone"}, "purpose": "hello", "expires_at": now_s() + 86_400});
        self.deposit(server, "introduction", to, fields).await
    }

    async fn grant(&mut self, server: &MailboxServer, to: &str, session: &str) -> (String, Value) {
        self.deposit(server, "grant", to, json!({"session": session, "scope": ["dsip.message"], "valid_until": now_s() + 86_400})).await
    }

    /// The cursors and the ids of what the mailbox holds after `since` for this device's identity, in cursor order; an
    /// item that carries no envelope is its class.
    async fn sync(&mut self, server: &MailboxServer, since: Value, live: bool) -> (Vec<String>, Vec<String>) {
        let a = self.ask(server, "sync", json!({"since": since, "live": live})).await;
        assert_eq!(a["type"], "items", "{a}");
        a["items"].as_array().unwrap().iter().map(|i| (i["cursor"].as_str().unwrap().to_string(), id_of(i))).unzip()
    }

    async fn held(&mut self, server: &MailboxServer) -> Vec<String> {
        self.sync(server, Value::Null, false).await.1
    }
}

fn id_of(item: &Value) -> String {
    let Some(compact) = item["envelope"].as_str() else { return item["class"].as_str().unwrap().to_string() };
    let p: Value = serde_json::from_slice(&dsip_core::b64::decode(compact.split('.').nth(1).unwrap()).unwrap()).unwrap();
    p["id"].as_str().unwrap().to_string()
}

/// What an answer tells its receiver: its members, and what of them is not an id or a time.
fn told(answer: &Value) -> (Vec<String>, Value) {
    let mut a = answer.clone();
    for k in ["id", "in_reply_to", "to", "issued_at", "expires_at"] {
        a[k] = Value::Null;
    }
    (a.as_object().unwrap().keys().cloned().collect(), a)
}

fn temp(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("dsip-introduction-inbox-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// Everything in a directory, copied: what a mailbox that stopped leaves for the one that starts.
fn copy_dir(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).unwrap();
    for e in std::fs::read_dir(from).unwrap().map(|e| e.unwrap()) {
        let to = to.join(e.file_name());
        if e.path().is_dir() { copy_dir(&e.path(), &to) } else { std::fs::copy(e.path(), to).map(|_| ()).unwrap() }
    }
}

fn open(state: &Path, limit: usize, cap: usize) -> MailboxServer {
    open_window(state, limit, 3600, cap)
}

fn open_window(state: &Path, limit: usize, window: i64, cap: usize) -> MailboxServer {
    let mut cfg = MailboxConfig::new(state.to_path_buf(), "https://mailbox.invalid/blobs".into());
    cfg.serve_any = Some(1); // whoever is served first; the rest are strangers here
    cfg.intro_limit = limit;
    cfg.intro_window = window;
    cfg.inbox_cap = cap;
    MailboxServer::open(cfg).unwrap()
}

#[tokio::test]
async fn at_the_hold_bound_the_oldest_gives_way_and_stays_away() {
    let dir = temp("bound");
    let mut server = open(&dir.join("one"), 50, 3);
    let mut bob = dev(&server).await;
    let me = bob.identity.did();
    assert!(bob.held(&server).await.is_empty(), "his mailbox is served from here on");

    // what is not first contact, or is and was asked for, is outside the bound: a record of his own, and Carol's grant
    let a = bob.ask(&server, "deposit", json!({"class": "archive", "group": "Zw", "ref_group": "Zw", "ref_seq": 1, "akid": wire::new_id(now_s()), "archive": "YXJjaGl2ZQ"})).await;
    assert_eq!(a["type"], "accepted", "{a}");
    let (mut carol, asked) = (dev(&server).await, wire::new_id(now_s()));
    let listed = json!({"subject": me, "introductions": [{"id": asked, "to": carol.identity.did()}]});
    assert_eq!(bob.ask(&server, "mailbox-config", listed).await["type"], "accepted");
    let (solicited, answer) = carol.grant(&server, &me, &asked).await;
    let as_any = told(&answer);

    let mut ids = vec![];
    for _ in 0..3 {
        let (id, a) = dev(&server).await.introduce(&server, &me).await;
        assert_eq!(told(&a), as_any);
        ids.push(id);
    }
    let kept = |ids: &[String]| [vec!["archive".to_string(), solicited.clone()], ids.to_vec()].concat();
    let (cursors, held) = bob.sync(&server, Value::Null, false).await;
    assert_eq!(held, kept(&ids));
    let seen = cursors[2].clone(); // the first introduction's

    // from here on each new one takes the place of the oldest, an unsolicited grant like an introduction, and its sender
    // is told what everyone is, someone who writes to nobody here among them
    let (id, a) = dev(&server).await.introduce(&server, &me).await;
    assert_eq!(told(&a), as_any, "nothing says that the inbox is full");
    ids.push(id);
    let (id, a) = dev(&server).await.grant(&server, &me, &wire::new_id(now_s())).await;
    assert_eq!(told(&a), as_any);
    ids.push(id);
    let (_, a) = dev(&server).await.introduce(&server, &KeyPair::generate().did()).await;
    assert_eq!(told(&a), as_any, "nor whether anyone is served here");
    assert_eq!(bob.held(&server).await, kept(&ids[2..]));
    // a device that had reached one that is gone goes on from there
    let (_, after) = bob.sync(&server, json!(seen), false).await;
    assert_eq!(after, ids[2..]);

    // the mailbox starts again from what it kept: what gave way does not come back, and the next one displaces the oldest
    copy_dir(&dir.join("one"), &dir.join("two"));
    server = open(&dir.join("two"), 50, 3);
    bob.rebind(&server).await;
    let (_, held) = bob.sync(&server, Value::Null, true).await;
    assert_eq!(held, kept(&ids[2..]));
    let (id, a) = dev(&server).await.introduce(&server, &me).await;
    assert_eq!(told(&a), as_any);
    let pushed = bob.next("push", |p| p["type"] == "items").await;
    assert_eq!(id_of(&pushed["items"][0]), id, "a device bound live is handed the new one");
    ids.push(id);
    assert_eq!(bob.held(&server).await, kept(&ids[3..]));
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn only_a_sender_over_its_own_limit_is_answered() {
    let dir = temp("limit");
    let server = open(&dir, 2, 16);
    let mut bob = dev(&server).await;
    let me = bob.identity.did();
    assert!(bob.held(&server).await.is_empty());
    let (mut a, mut b, mut c) = (dev(&server).await, dev(&server).await, dev(&server).await);
    let (first, _) = a.introduce(&server, &me).await;
    let (second, _) = b.introduce(&server, &me).await;
    assert_eq!(bob.held(&server).await, [first, second.clone()]);
    // two in the window are the inbox's limit: a third is held in the place of the first
    let (third, answer) = c.introduce(&server, &me).await;
    assert_eq!(answer["type"], "accepted");
    assert_eq!(bob.held(&server).await, [second, third.clone()]);
    // the sender's own limit is over the whole service, whoever it writes to, and it alone is told
    let (fourth, answer) = c.introduce(&server, &KeyPair::generate().did()).await;
    assert_eq!(answer["type"], "accepted", "{fourth}");
    let (_, answer) = c.introduce(&server, &me).await;
    assert_eq!(answer["reason"], "policy.rate-limited", "{answer}");
    assert!((3500..=3600).contains(&answer["retry_after"].as_i64().unwrap()), "{answer}");
    let (fifth, answer) = a.introduce(&server, &me).await;
    assert_eq!(answer["type"], "accepted", "{answer}");
    assert_eq!(bob.held(&server).await, [third, fifth], "what was refused displaced nothing");
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn an_introduction_to_a_device_is_in_its_identitys_inbox() {
    let dir = temp("device");
    let server = open(&dir, 50, 2);
    let mut bob = dev(&server).await;
    let (me, phone) = (bob.identity.did(), bob.key.did());
    assert!(bob.held(&server).await.is_empty());
    let mut ids = vec![];
    for to in [&me, &phone, &me, &phone] {
        let (id, a) = dev(&server).await.introduce(&server, to).await;
        assert_eq!(a["type"], "accepted");
        ids.push(id);
    }
    assert_eq!(bob.held(&server).await, ids[2..]);
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn a_contact_token_the_mailbox_cannot_check_changes_nothing() {
    let dir = temp("token");
    let server = open(&dir, 50, 1);
    let mut bob = dev(&server).await;
    let me = bob.identity.did();
    assert!(bob.held(&server).await.is_empty());
    let fields = json!({"identity": {}, "purpose": "hello", "contact_token": "from-a-card"});
    let (bearing, a) = dev(&server).await.deposit(&server, "introduction", &me, fields).await;
    assert_eq!(a["type"], "accepted", "{a}");
    assert_eq!(bob.held(&server).await, [bearing]);
    let (next, _) = dev(&server).await.introduce(&server, &me).await;
    assert_eq!(bob.held(&server).await, [next]);
    let _ = std::fs::remove_dir_all(&dir);
}

/// The limits are the operator's: a mailbox that starts again goes by what it is configured with now, not by what it was
/// when its state was saved.
#[tokio::test]
async fn a_restarted_mailbox_goes_by_the_limits_it_is_configured_with() {
    let dir = temp("configured");
    let server = open(&dir.join("one"), 50, 5);
    let mut bob = dev(&server).await;
    let me = bob.identity.did();
    assert!(bob.held(&server).await.is_empty(), "his mailbox is served from here on");
    let mut ids = vec![];
    for _ in 0..5 {
        ids.push(dev(&server).await.introduce(&server, &me).await.0);
    }
    assert_eq!(bob.held(&server).await, ids);

    // a lower hold bound: nothing held goes for it, until a new one needs the room, and then it is kept to
    copy_dir(&dir.join("one"), &dir.join("two"));
    let server = open(&dir.join("two"), 50, 2);
    bob.rebind(&server).await;
    assert_eq!(bob.held(&server).await, ids);
    ids.push(dev(&server).await.introduce(&server, &me).await.0);
    assert_eq!(bob.held(&server).await, ids[4..]);

    // a lower limit, of a sender's over the whole service and of the inbox; what gave way did so for good
    copy_dir(&dir.join("two"), &dir.join("three"));
    let server = open(&dir.join("three"), 1, 9);
    bob.rebind(&server).await;
    assert_eq!(bob.held(&server).await, ids[4..]);
    let mut carol = dev(&server).await;
    ids.push(carol.introduce(&server, &me).await.0);
    assert_eq!(bob.held(&server).await, ids[5..], "at its limit the inbox holds the new one in the oldest's place");
    let nobody = KeyPair::generate().did();
    assert_eq!(carol.introduce(&server, &nobody).await.1["reason"], "policy.rate-limited");

    // a higher one, and a higher hold bound
    copy_dir(&dir.join("three"), &dir.join("four"));
    let server = open(&dir.join("four"), 50, 9);
    bob.rebind(&server).await;
    carol.rebind(&server).await;
    for _ in 0..4 {
        let (id, a) = carol.introduce(&server, &me).await;
        assert_eq!(a["type"], "accepted", "{a}");
        ids.push(id);
    }
    assert_eq!(bob.held(&server).await, ids[5..]);

    // a shorter window: hers are past it, as the inbox's are
    copy_dir(&dir.join("four"), &dir.join("five"));
    let server = open_window(&dir.join("five"), 1, 1, 9);
    bob.rebind(&server).await;
    carol.rebind(&server).await;
    tokio::time::sleep(Duration::from_millis(2_100)).await;
    let (id, a) = carol.introduce(&server, &me).await;
    assert_eq!(a["type"], "accepted", "{a}");
    ids.push(id);
    assert_eq!(bob.held(&server).await, ids[5..]);
    let _ = std::fs::remove_dir_all(&dir);
}

/// A state file as mailboxes wrote it before the database, of an owner who enrolled: it has the limits of its time.
#[tokio::test]
async fn the_state_of_an_earlier_release_goes_by_the_configured_limits() {
    let dir = temp("earlier");
    let first = open(&dir.join("key"), 50, 5);
    let mut bob = dev(&first).await;
    let me = bob.identity.did();
    let mut v = dsip_messaging::mailbox::Mailbox::new(&json!({"now": now_s(), "owner": me, "serves": [me], "devices": [bob.key.did()],
        "intro_limit": 50, "intro_window": 3600, "inbox_cap": 5}));
    for n in 0..5 {
        v.step(&json!({"first_contact": {"id": format!("i{n}"), "from": format!("d{n}"), "sender_identity": format!("s{n}"), "recipient": me,
            "kind": "introduction", "expires_at": now_s() + 86_400}}));
    }
    let mut mailbox = v.full_state();
    let mut store = serde_json::Map::new();
    let mut ids = vec![];
    for it in mailbox["items"].as_array_mut().unwrap() {
        it.as_object_mut().unwrap().remove("counted");
        let id = wire::new_id(now_s());
        let payload = dsip_core::b64::encode(json!({"id": id}).to_string().as_bytes());
        store.insert(it["cursor"].as_str().unwrap().into(), json!({"class": "introduction", "group": "", "source": "",
            "stored_at": now_s(), "envelope": format!("e30.{payload}.e30")}));
        ids.push(id);
    }
    let drop_box = dsip_messaging::mailbox::Mailbox::new(&json!({"now": now_s(), "intro_limit": 50, "inbox_cap": 5})).full_state();
    std::fs::create_dir_all(dir.join("old")).unwrap();
    std::fs::copy(dir.join("key").join("service.key"), dir.join("old").join("service.key")).unwrap();
    let state = json!({"format": 2, "owners": {me.clone(): {"mailbox": mailbox, "store": {"items": store, "key_packages": {}, "last_resort": {}}}}, "enrolled": [me], "drop_box": drop_box});
    std::fs::write(dir.join("old").join("mailbox-state.json"), state.to_string()).unwrap();

    let server = open(&dir.join("old"), 1, 2);
    bob.rebind(&server).await;
    assert_eq!(bob.held(&server).await, ids);
    let mut carol = dev(&server).await;
    ids.push(carol.introduce(&server, &me).await.0);
    assert_eq!(bob.held(&server).await, ids[4..]);
    assert_eq!(carol.introduce(&server, &KeyPair::generate().did()).await.1["reason"], "policy.rate-limited");
    let _ = std::fs::remove_dir_all(&dir);
}
