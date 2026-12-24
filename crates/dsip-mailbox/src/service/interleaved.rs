//! What comes between two steps of one frame, or of one save.
//!
//! Spec: M§12.4, M§9, M§8.4.

use dsip_core::envelope::sign;

use super::*;

const CAPS: &[&str] = &["dsip.signaling", "dsip.messaging"];

fn open(name: &str, with: impl FnOnce(&mut MailboxConfig)) -> MailboxServer {
    let dir = std::env::temp_dir().join(format!("dsip-mailbox-interleaved-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let mut cfg = MailboxConfig::new(dir, "https://mailbox.invalid/blobs".into());
    cfg.serve_any = Some(4);
    with(&mut cfg);
    MailboxServer::open(cfg).unwrap()
}

struct Dev {
    identity: KeyPair,
    key: KeyPair,
    delegation: Envelope,
}

impl Dev {
    fn new() -> Dev {
        let (identity, key) = (KeyPair::generate(), KeyPair::generate());
        let p = dsip_core::delegation::delegation_payload(&identity.did(), &key.did(), now_s() - 60, now_s() + 86_400, CAPS, Some(&key.mls_public()));
        let delegation = sign(&p, &identity, &identity.kid());
        Dev { identity, key, delegation }
    }

    fn revocation(&self) -> Envelope {
        let block = json!({"core": "2.0", "min_core": "2.0", "profiles": [], "extensions": [], "critical": []});
        let p = dsip_core::delegation::revocation_payload(block, &wire::new_id(now_s()), &self.identity.did(), &self.key.did(), now_s() + 86_400,
            "device-lost", now_s());
        sign(&p, &self.identity, &self.identity.kid())
    }

    async fn bind(&self, server: &MailboxServer) -> dsip_transport::Result<Connection> {
        let (ours, theirs) = tokio::io::duplex(1 << 20);
        let s = server.clone();
        tokio::spawn(async move {
            let _ = s.accept(theirs).await;
        });
        let params = ConnectParams { url: "wss://mailbox.invalid/dsip".into(), tls: None, device: &self.key, on_behalf_of: Some(self.identity.did()),
            delegations: vec![self.delegation.clone()], revocations: vec![], supported: Supported::all_known() };
        Connection::over(ours, &params, &StaticResolver::default(), &mut SeenIds::default()).await
    }

    fn message(&self, server: &MailboxServer, kind: &str, fields: Value) -> Envelope {
        wire::message_delegated(&self.key, vec![self.delegation.clone()], kind, server.did(), now_s(), wire::TTL_S, fields)
    }
}

/// The service is asked for again and again, so that each step of a frame waits behind this: as soon as `now` holds, `act`,
/// under the same lock.
async fn once(server: &MailboxServer, now: impl Fn(&Service) -> bool, act: impl FnOnce(&mut Service)) {
    let wait = async {
        loop {
            let mut st = server.service.lock().await;
            if now(&st) {
                return act(&mut st);
            }
            tokio::task::yield_now().await; // who wants it waits for it
        }
    };
    tokio::time::timeout(Duration::from_secs(20), wait).await.expect("came");
}

/// What a sibling's `mailbox-config` does of a device it revokes.
fn revoke(st: &mut Service, d: &Dev) {
    let identity = d.identity.did();
    st.revocations.hand_of_served(&d.revocation(), now_s());
    let emissions = st.step(&identity, &json!({"config": {"id": "r", "device": "sibling", "revoked_devices": [d.key.did()]}}));
    st.close_bindings(&emissions);
}

fn registered(st: &Service, d: &Dev) -> bool {
    st.owned.get(&d.identity.did()).is_some_and(|o| o.mailbox.devices().contains(&d.key.did()))
}

#[tokio::test]
async fn a_device_revoked_while_its_frame_is_dealt_with_is_not_registered_again() {
    let server = open("frame", |_| {});
    let d = Dev::new();
    let env = d.message(&server, "sync", json!({"since": null}));
    let id = wire::payload_of(&env).unwrap()["id"].as_str().unwrap().to_string();
    server.service.lock().await.ensure_owner(&d.identity.did());
    let service = server.service.clone();
    let (device, identity) = (d.key.did(), d.identity.did());
    let frame = tokio::spawn(async move { handle(&service, env.frame(), &device, &identity, &mut Fetches::of_connection()).await });
    once(&server, |st| st.seen.contains(&id), |st| revoke(st, &d)).await;
    frame.await.unwrap();
    assert!(!registered(&*server.service.lock().await, &d));
}

#[tokio::test]
async fn a_device_revoked_while_its_hello_is_answered_is_not_bound() {
    let server = open("hello", |_| {});
    let d = Dev::new();
    server.service.lock().await.ensure_owner(&d.identity.did());
    let ids = server.service.lock().await.seen.entries().len();
    let (conn, ()) = tokio::join!(d.bind(&server), once(&server, |st| st.seen.entries().len() > ids, |st| revoke(st, &d)));
    if let Ok(mut conn) = conn {
        assert!(!matches!(tokio::time::timeout(Duration::from_secs(5), conn.recv()).await, Ok(Ok(Some(_))) | Err(_)), "closed");
    }
    let st = server.service.lock().await;
    assert!(!registered(&st, &d) && st.bound.is_empty());
}

#[test]
fn an_answer_is_awaited_for_what_a_hub_answers() {
    let key = KeyPair::generate();
    let of = |class: &str| awaited(&wire::deposit(&key, "did:key:hub", now_s(), "Zw", class, json!({})));
    assert!(["application", "handshake", "group-info"].iter().all(|c| of(c).is_some()) && of("ephemeral").is_none());
}

#[tokio::test]
async fn first_contact_brought_for_others_has_a_number_an_hour_for_each_who_brings_it() {
    let server = open("carried", |_| {});
    let mut st = server.service.lock().await;
    assert!((0..CARRIED_PER_HOUR).all(|_| st.carries_one_more("a") == 0));
    assert!(st.carries_one_more("a") > 0 && st.carries_one_more("b") == 0);
}

#[tokio::test]
async fn ids_seen_are_forgotten_when_their_time_has_passed() {
    let server = open("seen", |_| {});
    let mut st = server.service.lock().await;
    st.seen.insert("long ago", now_s() - 10_000, 0);
    st.seen.insert("now", now_s(), 0);
    st.tidied = 0;
    assert!(st.save(true));
    assert!(!st.seen.contains("long ago") && st.seen.contains("now"));
}

#[tokio::test]
async fn an_owner_that_left_and_came_back_before_a_save_is_saved() {
    let server = open("came-back", |_| {});
    let mut st = server.service.lock().await;
    let of = "did:web:a.example";
    st.ensure_owner(of);
    assert!(st.save(true));
    st.gone.push(format!("owner/{of}"));
    st.owned.get_mut(of).unwrap().mailbox.mark(); // as it was, to the letter
    assert!(st.save(true));
    assert!(Db::open(&st.state_dir.join(DB_FILE)).unwrap().load().unwrap()["owners"].get(of).is_some());
}

/// An item of `owner` that names the blob `sha`.
fn item_with_blob(st: &mut Service, owner: &str, entry: &Value) {
    st.ensure_owner(owner);
    let item = Item::from_deposit(&json!({"class": "application", "group": "Zw", "mls": "AAAA", "blobs": [entry]}), "", now_s());
    st.owned.get_mut(owner).unwrap().store.put("c:0000000000000001", item);
}

#[tokio::test]
async fn a_copy_waits_on_while_the_certificates_cannot_be_read() {
    let server = open("no-ca", |c| c.ca = Some("/nowhere/ca.pem".into()));
    let (owner, sha) = ("did:web:a.example".to_string(), "a".repeat(64));
    let entry = json!({"uri": format!("https://other.example/blobs/{sha}"), "sha256": sha, "size": 10});
    item_with_blob(&mut *server.service.lock().await, &owner, &entry);
    blobs::replicate_blob(server.service.clone(), owner.clone(), entry.clone(), 2).await;
    let st = server.service.lock().await;
    let (_, attempt, at) = st.replicate_later.get(&(owner, sha)).expect("waits");
    assert!((*attempt, *at > now_s()) == (2, true));
    assert_eq!(st.blobs.used("did:web:a.example"), 0);
}

#[tokio::test]
async fn a_blob_its_other_holder_lets_go_of_during_an_upload_is_not_said_to_be_here() {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    let server = open("blob", |_| {});
    let (d, bytes) = (Dev::new(), [7; 1_000]);
    let (alice, sha) = (d.identity.did(), hex_sha256(&bytes));
    {
        let mut st = server.service.lock().await;
        st.ensure_owner(&alice);
        std::fs::write(st.blobs.path(&sha), bytes).unwrap();
        st.blobs.hold(&sha, 1_000, "did:web:b.example");
    }
    let auth = d.message(&server, "blob-put", json!({"sha256": sha, "size": bytes.len()}));
    let (mut ours, theirs) = tokio::io::duplex(1 << 16);
    let s = server.clone();
    tokio::spawn(async move { s.accept(theirs).await.map_err(|e| e.to_string()) });
    let head = format!("PUT /blobs/{sha} HTTP/1.1\r\nHost: m\r\nAuthorization: DSIP {}.{}.{}\r\nContent-Length: 1000\r\n\r\n",
        auth.protected, auth.payload, auth.signature);
    ours.write_all(head.as_bytes()).await.unwrap();
    once(&server, |st| st.blobs.used(&alice) > 0, |st| assert!(st.blobs.let_go(&sha, "did:web:b.example"))).await;
    ours.write_all(&bytes).await.unwrap();
    let mut said = String::new();
    let _ = ours.read_to_string(&mut said).await;
    let st = server.service.lock().await;
    assert_eq!((st.blobs.has(&sha), st.blobs.path(&sha).exists()), (false, false), "{said}");
    assert!(said.starts_with("HTTP/1.1 507"), "{said}");
}
