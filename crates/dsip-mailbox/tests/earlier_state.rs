//! A state directory that dsip-mailbox 0.8.2 wrote opens: `state-0.8.2/` is one, made by [`make`] there, and everything in it
//! is there after the start that lays it out anew, and after the next.
//!
//! Spec: M§9, §12.10 ("What survives a restart").

use std::path::{Path, PathBuf};
use std::time::Duration;

use openmls::prelude::tls_codec::Serialize as _;
use openmls::prelude::*;
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use dsip_core::did::StaticResolver;
use dsip_core::envelope::{sign, Envelope};
use dsip_core::keys::KeyPair;
use dsip_core::version::Supported;
use dsip_mailbox::{wire, MailboxConfig, MailboxServer};
use dsip_messaging_device::commits::{self, Change};
use dsip_mls::Device;
use dsip_transport::conn::{ConnectParams, Connection};
use dsip_transport::now_s;
use dsip_transport::verify::SeenIds;

const BLOB: [u8; 100] = [7; 100];
const FORWARDED: &str = "R1JP";
/// A time, and a span, the test does not live to see the end of.
const FAR: i64 = 4_000_000_000;

struct Dev {
    key: KeyPair,
    delegation: Envelope,
    conn: Connection,
}

fn delegation(key: &KeyPair) -> Envelope {
    let identity = KeyPair::from_fixture_name("alice");
    let caps = &["dsip.signaling", "dsip.messaging"];
    sign(&dsip_core::delegation::delegation_payload(&identity.did(), &key.did(), now_s() - 60, now_s() + 86_400, caps, Some(&key.mls_public())),
        &identity, &identity.kid())
}

/// Alice's device of that name, bound.
async fn dev(server: &MailboxServer, name: &str) -> dsip_transport::Result<Dev> {
    let key = KeyPair::from_fixture_name(name);
    let delegation = delegation(&key);
    let (ours, theirs) = tokio::io::duplex(1 << 20);
    let s = server.clone();
    tokio::spawn(async move {
        let _ = s.accept(theirs).await;
    });
    let params = ConnectParams { url: "wss://mailbox.invalid/dsip".into(), tls: None, device: &key,
        on_behalf_of: Some(KeyPair::from_fixture_name("alice").did()), delegations: vec![delegation.clone()], revocations: vec![],
        supported: Supported::all_known() };
    let conn = Connection::over(ours, &params, &StaticResolver::default(), &mut SeenIds::default()).await?;
    Ok(Dev { key, delegation, conn })
}

async fn answer(d: &mut Dev, env: Envelope) -> Value {
    let id = wire::payload_of(&env).unwrap()["id"].clone();
    d.conn.send(&env).await.unwrap();
    tokio::time::timeout(Duration::from_secs(20), async {
        loop {
            let p = wire::payload_of(&Envelope::from_frame(&d.conn.recv().await.unwrap().expect("open")).unwrap()).unwrap();
            if p["in_reply_to"] == id {
                return p;
            }
            assert_ne!((&p["type"], p["in_reply_to"].is_null()), (&json!("error"), true), "{p}");
        }
    })
    .await
    .expect("answered")
}

async fn ask(d: &mut Dev, server: &MailboxServer, kind: &str, fields: Value) -> Value {
    let env = wire::message(&d.key, kind, server.did(), now_s(), wire::TTL_S, fields);
    answer(d, env).await
}

async fn deposit(d: &mut Dev, to: &str, group: &str, class: &str, fields: Value) -> Value {
    let env = wire::deposit_delegated(&d.key, vec![d.delegation.clone()], to, now_s(), group, class, fields);
    answer(d, env).await
}

/// One HTTP request on the blob endpoint: the status and the body's length.
async fn http(server: &MailboxServer, head: String, body: &[u8]) -> (u16, usize) {
    let (mut ours, theirs) = tokio::io::duplex(1 << 20);
    let s = server.clone();
    tokio::spawn(async move {
        let _ = s.accept(theirs).await;
    });
    ours.write_all(head.as_bytes()).await.unwrap();
    ours.write_all(body).await.unwrap();
    let mut got = vec![];
    let _ = ours.read_to_end(&mut got).await;
    let end = got.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
    (String::from_utf8_lossy(&got[9..12]).parse().unwrap(), got.len() - end)
}

fn sha(bytes: &[u8]) -> String {
    use sha2::Digest as _;
    sha2::Sha256::digest(bytes).iter().map(|b| format!("{b:02x}")).collect()
}

/// The service's key is the fixture `mailbox`, so that no key is kept with the state.
fn open(state: &Path) -> MailboxServer {
    std::fs::create_dir_all(state).unwrap();
    std::fs::write(state.join("service.key"), KeyPair::from_fixture_name("mailbox").secret_hex()).unwrap();
    let mut cfg = MailboxConfig::new(state.to_path_buf(), "https://mailbox.invalid/blobs".into());
    cfg.serve_any = Some(4);
    cfg.mls_retention = FAR; // what waits is as old as the state
    MailboxServer::open(cfg).unwrap()
}

/// Make the state directory `$STATE`. Run with the release whose layout is wanted.
#[tokio::test]
#[ignore]
async fn make() {
    let state = PathBuf::from(std::env::var("STATE").unwrap());
    let server = open(&state);
    let alice_id = KeyPair::from_fixture_name("alice").did();
    let mut alice = dev(&server, "alice-phone").await.unwrap();
    // a hub Alice's mailbox forwards to, a revoked device, KeyPackages, items, a blob
    let lost = KeyPair::from_fixture_name("alice-lost").did();
    let rev = dsip_core::delegation::revocation_payload(json!({"core": "2.0", "min_core": "2.0", "profiles": [], "extensions": [], "critical": []}),
        dsip_core::ulid::Ulid::generate_at(now_s() as u64 * 1000).as_str(), &alice_id, &lost, FAR, "device-lost", now_s());
    let identity = KeyPair::from_fixture_name("alice");
    let rev = sign(&rev, &identity, &identity.kid());
    let config = json!({"subject": alice_id, "groups": [{"group": FORWARDED, "state": "joined", "hub": KeyPair::from_fixture_name("hub").did(),
        "hub_uri": "wss://127.0.0.1:1/dsip"}], "revoked_delegations": [format!("{}.{}.{}", rev.protected, rev.payload, rev.signature)]});
    let said = ask(&mut alice, &server, "mailbox-config", config).await;
    assert_eq!(said["type"], "accepted", "{said}");
    let packages = json!({"subject": alice_id, "key_packages": ["AAAA", "BBBB"], "last_resort": "CCCC"});
    assert_eq!(ask(&mut alice, &server, "key-packages", packages).await["type"], "accepted");
    for n in 1..=3 {
        let fields = json!({"akid": "01K0000000000000000000000A", "ref_group": FORWARDED, "ref_seq": n, "archive": "AAAA"});
        assert_eq!(deposit(&mut alice, server.did(), FORWARDED, "archive", fields).await["type"], "accepted");
    }
    let auth = wire::message_delegated(&alice.key, vec![alice.delegation.clone()], "blob-put", server.did(), now_s(), wire::TTL_S,
        json!({"sha256": sha(&BLOB), "size": BLOB.len()}));
    let head = format!("PUT /blobs/{} HTTP/1.1\r\nHost: m\r\nAuthorization: DSIP {}.{}.{}\r\nContent-Length: 100\r\n\r\n", sha(&BLOB),
        auth.protected, auth.payload, auth.signature);
    assert_eq!(http(&server, head, &BLOB).await.0, 201);
    // a group hubbed here, with a member whose mailbox nobody finds: what is ordered waits for him
    let mls = |key: &KeyPair, d: &Envelope| Device::new(key.clone(), format!("{}.{}.{}", d.protected, d.payload, d.signature));
    let me = mls(&alice.key, &alice.delegation);
    let conv = json!({"conversation": dsip_core::ulid::Ulid::generate_at(now_s() as u64 * 1000).as_str(), "kind": "group",
                      "hub": {"did": server.did(), "uri": "wss://mailbox.invalid/dsip"}, "successor_of": null});
    let mut group = me.create_group(b"g", &serde_json::to_vec(&conv).unwrap()).unwrap();
    let info = group.export_group_info(me.provider().crypto(), &me.signer(), true).unwrap().tls_serialize_detached().unwrap();
    let gid = dsip_core::b64::encode(b"g");
    let said = deposit(&mut alice, server.did(), &gid, "group-info", json!({"mls": dsip_core::b64::encode(&info)})).await;
    assert_eq!(said["type"], "accepted", "{said}");
    let (bob, phone) = (KeyPair::from_fixture_name("bob"), KeyPair::from_fixture_name("bob-phone"));
    let caps = &["dsip.signaling", "dsip.messaging"];
    let d = sign(&dsip_core::delegation::delegation_payload(&bob.did(), &phone.did(), now_s() - 60, now_s() + 86_400, caps, Some(&phone.mls_public())),
        &bob, &bob.kid());
    let resolver = StaticResolver::default();
    let ctx = dsip_core::envelope::Context::new(now_s(), &resolver);
    let kp = dsip_mls::authenticate_key_package(&mls(&phone, &d).key_package().unwrap(), me.provider(), &ctx).unwrap().0;
    let add = commits::build(&me, &mut group, Change::Add(&[kp])).unwrap();
    let said = deposit(&mut alice, server.did(), &gid, "handshake", add.fields(&[])).await;
    assert_eq!((&said["type"], &said["seq"]), (&json!("accepted"), &json!(1)), "{said}");
    std::fs::write(state.join("commit.json"), add.fields(&[]).to_string()).unwrap();
}

#[tokio::test]
async fn a_state_of_0_8_2_opens_and_all_of_it_is_there() {
    let from = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/state-0.8.2");
    let state = std::env::temp_dir().join(format!("dsip-mailbox-earlier-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&state);
    std::fs::create_dir_all(state.join("blobs")).unwrap();
    for f in ["mailbox.sqlite", "commit.json"] {
        std::fs::copy(from.join(f), state.join(f)).unwrap();
    }
    std::fs::write(state.join("blobs").join(sha(&BLOB)), BLOB).unwrap();
    let commit: Value = serde_json::from_slice(&std::fs::read(state.join("commit.json")).unwrap()).unwrap();
    let alice_id = KeyPair::from_fixture_name("alice").did();
    // the start that lays it out anew, and one from what that wrote
    for n in 0..2 {
        let server = open(&state);
        let status = server.status().await;
        assert_eq!((&status["hubs"]["groups"], &status["hubs"]["fanout_payloads"], &status["storage"]["blob_bytes_on_disk"]),
            (&json!(1), &json!(2), &json!(100)), "{n}: the commit, and the latest GroupInfo: {status}");
        assert_eq!(status["hubs"]["pending_fanout"], 1, "{n}: {status}");
        assert!(dev(&server, "alice-lost").await.is_err(), "{n}: the revocation holds");
        let mut alice = dev(&server, "alice-phone").await.unwrap();
        let items = ask(&mut alice, &server, "sync", json!({"since": null})).await;
        assert_eq!(items["items"].as_array().unwrap().iter().filter(|i| i["class"] == "archive").count(), 3, "{n}: {items}");
        let own = ask(&mut alice, &server, "key-package-fetch", json!({"target": alice_id})).await;
        assert_eq!(own["key_packages"], json!([if n == 0 { "AAAA" } else { "BBBB" }]), "{n}: {own}");
        let get = format!("GET /blobs/{} HTTP/1.1\r\nHost: m\r\n\r\n", sha(&BLOB));
        assert_eq!(http(&server, get, &[]).await, (200, 100), "{n}");
        // the commit was ordered: again, it is a duplicate with its number
        let again = deposit(&mut alice, server.did(), &dsip_core::b64::encode(b"g"), "handshake", commit.clone()).await;
        assert_eq!((&again["type"], &again["seq"], &again["duplicate"]), (&json!("accepted"), &json!(1), &json!(true)), "{n}: {again}");
        // and what goes to another hub is sent where the mailbox was told
        let hub = KeyPair::from_fixture_name("hub").did();
        let said = deposit(&mut alice, &hub, FORWARDED, "application", json!({"mls": "AAAA"})).await;
        assert_eq!((&said["reason"], &said["detail"]), (&json!("mailbox.hub-unreachable"), &json!("the group's hub could not be reached")), "{n}: {said}");
    }
    let _ = std::fs::remove_dir_all(&state);
}
