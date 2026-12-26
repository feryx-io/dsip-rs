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
/// Where a blob is that nobody serves.
const AWAY: &str = "https://127.0.0.1:1/blobs/";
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

async fn put(server: &MailboxServer, d: &Dev, bytes: &[u8]) {
    let auth = wire::message_delegated(&d.key, vec![d.delegation.clone()], "blob-put", server.did(), now_s(), wire::TTL_S,
        json!({"sha256": sha(bytes), "size": bytes.len()}));
    let head = format!("PUT /blobs/{} HTTP/1.1\r\nHost: m\r\nAuthorization: DSIP {}.{}.{}\r\nContent-Length: {}\r\n\r\n", sha(bytes),
        auth.protected, auth.payload, auth.signature, bytes.len());
    assert_eq!(http(server, head, bytes).await.0, 201);
}

/// The service's key is the fixture `mailbox`, so that no key is kept with the state.
fn open(state: &Path) -> MailboxServer {
    std::fs::create_dir_all(state).unwrap();
    std::fs::write(state.join("service.key"), KeyPair::from_fixture_name("mailbox").secret_hex()).unwrap();
    let mut cfg = MailboxConfig::new(state.to_path_buf(), "https://mailbox.invalid/blobs".into());
    cfg.serve_any = Some(4);
    cfg.admission = true;
    (cfg.mls_retention, cfg.blob_retention) = (FAR, FAR); // what waits is as old as the state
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
    // a code with a use left once Alice is enrolled
    let code = server.admin("admission-new", &[("spec", "2")], true).await["code"].clone();
    // a hub Alice's mailbox forwards to, a revoked device, KeyPackages, items, a blob
    let lost = KeyPair::from_fixture_name("alice-lost").did();
    let rev = dsip_core::delegation::revocation_payload(json!({"core": "2.0", "min_core": "2.0", "profiles": [], "extensions": [], "critical": []}),
        dsip_core::ulid::Ulid::generate_at(now_s() as u64 * 1000).as_str(), &alice_id, &lost, FAR, "device-lost", now_s());
    let identity = KeyPair::from_fixture_name("alice");
    let rev = sign(&rev, &identity, &identity.kid());
    let config = json!({"subject": alice_id, "admission": code, "groups": [
        {"group": FORWARDED, "state": "joined", "hub": KeyPair::from_fixture_name("hub").did(), "hub_uri": "wss://127.0.0.1:1/dsip"},
        {"group": dsip_core::b64::encode(b"g"), "state": "joined", "hub": server.did()}],
        "revoked_delegations": [format!("{}.{}.{}", rev.protected, rev.payload, rev.signature)]});
    let said = ask(&mut alice, &server, "mailbox-config", config).await;
    assert_eq!(said["type"], "accepted", "{said}");
    let packages = json!({"subject": alice_id, "key_packages": ["AAAA", "BBBB"], "last_resort": "CCCC"});
    assert_eq!(ask(&mut alice, &server, "key-packages", packages).await["type"], "accepted");
    for n in 1..=3 {
        let fields = json!({"akid": "01K0000000000000000000000A", "ref_group": FORWARDED, "ref_seq": n, "archive": "AAAA"});
        assert_eq!(deposit(&mut alice, server.did(), FORWARDED, "archive", fields).await["type"], "accepted");
    }
    put(&server, &alice, &BLOB).await;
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
    // a message whose attachment is at a mailbox that is away: its copy waits
    group.merge_pending_commit(me.provider()).unwrap();
    let mls_bytes = group.create_message(me.provider(), &me.signer(), b"hello").unwrap().tls_serialize_detached().unwrap();
    let blobs = json!([{"uri": format!("{AWAY}{}", "a".repeat(64)), "sha256": "a".repeat(64), "size": 10}]);
    let said = deposit(&mut alice, server.did(), &gid, "application", json!({"mls": dsip_core::b64::encode(&mls_bytes), "blobs": blobs})).await;
    assert_eq!(said["type"], "accepted", "{said}");
    // a ratchet tree that is a blob: the GroupInfo names it
    let conv = json!({"conversation": dsip_core::ulid::Ulid::generate_at(now_s() as u64 * 1000).as_str(), "kind": "group",
                      "hub": {"did": server.did(), "uri": "wss://mailbox.invalid/dsip"}, "successor_of": null});
    let named = me.create_group(b"t", &serde_json::to_vec(&conv).unwrap()).unwrap();
    let tree = dsip_mls::ratchet_tree(&named).unwrap();
    put(&server, &alice, &tree).await;
    let info = named.export_group_info(me.provider().crypto(), &me.signer(), false).unwrap().tls_serialize_detached().unwrap();
    let blob = json!({"uri": format!("https://mailbox.invalid/blobs/{}", sha(&tree)), "sha256": sha(&tree), "size": tree.len()});
    let fields = json!({"mls": dsip_core::b64::encode(&info), "ratchet_tree_blob": blob});
    let said = deposit(&mut alice, server.did(), &dsip_core::b64::encode(b"t"), "group-info", fields).await;
    assert_eq!(said["type"], "accepted", "{said}");
    std::fs::write(state.join("tree"), &tree).unwrap();
    // an introduction, from someone the mailbox does not serve
    let now = now_s();
    let p = json!({"dsip": wire::version_block(), "type": "introduction", "id": wire::new_id(now), "from": bob.did(), "to": alice_id, "issued_at": now,
        "expires_at": now + 86_400, "identity": {"display_name": "Bob"}, "purpose": "hello"});
    let e = dsip_core::envelope::sign_bytes(&dsip_core::envelope::encode_payload(&p), &phone, &phone.kid(), vec![d]);
    let fields = json!({"class": "introduction", "recipient": alice_id, "envelope": format!("{}.{}.{}", e.protected, e.payload, e.signature)});
    let said = ask(&mut alice, &server, "deposit", fields).await;
    assert_eq!(said["type"], "accepted", "{said}");
    tokio::time::sleep(Duration::from_secs(3)).await; // the copy is tried, and put off
    ask(&mut alice, &server, "deposit", json!({"class": "archive", "group": FORWARDED, "akid": "01K0000000000000000000000A",
        "ref_group": FORWARDED, "ref_seq": 4, "archive": "AAAA"})).await; // saves it
}

/// The documents under `prefix` in the database of `state`, by the rest of their keys.
fn parts(state: &Path, prefix: &str) -> Vec<(String, Value)> {
    let db = rusqlite::Connection::open(state.join("mailbox.sqlite")).unwrap();
    let mut q = db.prepare("SELECT key, value FROM parts ORDER BY key").unwrap();
    let rows = q.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))).unwrap().map(Result::unwrap);
    rows.filter_map(|(k, v)| Some((k.strip_prefix(prefix)?.to_string(), serde_json::from_str(&v).unwrap()))).collect()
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
    let tree = std::fs::read(from.join("tree")).unwrap();
    for blob in [&BLOB[..], &tree] {
        std::fs::write(state.join("blobs").join(sha(blob)), blob).unwrap();
    }
    // an introduction lasts a week at the most, and is held as long (§19.4): this one as if it had been made today
    rusqlite::Connection::open(state.join("mailbox.sqlite")).unwrap().execute(
        "UPDATE items SET record = json_set(record, '$.expires_at', ?1), item = json_set(item, '$.expires_at', ?1)
         WHERE json_extract(item, '$.class') = 'introduction'", [FAR]).unwrap();
    let commit: Value = serde_json::from_slice(&std::fs::read(state.join("commit.json")).unwrap()).unwrap();
    let alice_id = KeyPair::from_fixture_name("alice").did();
    // the start that lays it out anew, and one from what that wrote
    for n in 0..2 {
        let server = open(&state);
        let status = server.status().await;
        assert_eq!((&status["hubs"]["groups"], &status["hubs"]["fanout_payloads"], &status["storage"]["blob_bytes_on_disk"]),
            (&json!(2), &json!(4), &json!(100 + tree.len())), "{n}: the commit, the message, and the latest GroupInfo of each group: {status}");
        assert_eq!(status["hubs"]["pending_fanout"], 1, "{n}: the message, for Bob; the commit waits as his welcome: {status}");
        assert!(dev(&server, "alice-lost").await.is_err(), "{n}: the revocation holds");
        let codes = server.admin("admissions", &[], false).await;
        assert_eq!((codes["codes"].as_array().unwrap().len(), &codes["codes"][0]["uses"]), (1, &json!(1)), "{n}: {codes}");
        let copies = parts(&state, "replicate/");
        assert_eq!(copies.iter().map(|(k, _)| k.clone()).collect::<Vec<_>>(), [format!("{alice_id}/{}", "a".repeat(64))], "{n}: the copy that waits");
        assert_eq!(copies[0].1[0]["uri"], format!("{AWAY}{}", "a".repeat(64)), "{n}: {copies:?}");
        // the tree is let go of when its time is over, and what was uploaded otherwise is not
        for (blob, named) in [(&BLOB[..], false), (&tree, true)] {
            let held = &parts(&state, &format!("blob/{}", sha(blob)))[0].1;
            assert_eq!(held["owners"][&alice_id].is_i64(), named, "{n}: {held}");
        }
        let mut alice = dev(&server, "alice-phone").await.unwrap();
        let items = ask(&mut alice, &server, "sync", json!({"since": null})).await;
        for (class, many) in [("archive", 4), ("application", 1), ("handshake", 1), ("introduction", 1)] {
            assert_eq!(items["items"].as_array().unwrap().iter().filter(|i| i["class"] == class).count(), many, "{n}: {class}: {items}");
        }
        let own = ask(&mut alice, &server, "key-package-fetch", json!({"target": alice_id})).await;
        assert_eq!(own["key_packages"], json!([if n == 0 { "AAAA" } else { "BBBB" }]), "{n}: {own}");
        for blob in [&BLOB[..], &tree] {
            let get = format!("GET /blobs/{} HTTP/1.1\r\nHost: m\r\n\r\n", sha(blob));
            assert_eq!(http(&server, get, &[]).await, (200, blob.len()), "{n}");
        }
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

/// Up to 0.8.2 an upload of KeyPackages was stored whole, whatever was counted of it: a device had more here than it could
/// have uploaded since, and nothing it sent was taken.
#[tokio::test]
async fn key_packages_past_the_count_are_dropped_and_the_device_uploads_again() {
    let state = std::env::temp_dir().join(format!("dsip-mailbox-kp-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&state);
    let alice_id = KeyPair::from_fixture_name("alice").did();
    let server = open(&state);
    let code = server.admin("admission-new", &[("spec", "2")], true).await["code"].clone();
    let mut alice = dev(&server, "alice-phone").await.unwrap();
    assert_eq!(ask(&mut alice, &server, "mailbox-config", json!({"subject": alice_id, "admission": code})).await["type"], "accepted");
    let made = |d: &Dev| {
        let own = Device::new(d.key.clone(), format!("{}.{}.{}", d.delegation.protected, d.delegation.payload, d.delegation.signature));
        dsip_core::b64::encode(&own.key_package().unwrap())
    };
    let mut upload = json!({"subject": alice_id, "key_packages": [made(&alice)], "last_resort": made(&alice)});
    assert_eq!(ask(&mut alice, &server, "key-packages", upload.clone()).await["type"], "accepted");
    let phone = alice.key.did();
    drop((alice, server));
    // as 0.8.2 kept them: 211 stored, a hundred counted, with no word of when they end
    let one = |n: usize| format!("{n:0>30000}");
    let db = rusqlite::Connection::open(state.join("mailbox.sqlite")).unwrap();
    for n in 0..211 {
        db.execute("INSERT OR REPLACE INTO parts (key, value) VALUES (?1, ?2)", [format!("kp/{alice_id}/{phone}/{n}"), json!(one(n)).to_string()]).unwrap();
    }
    let owner = format!("owner/{alice_id}");
    let doc: String = db.query_row("SELECT value FROM parts WHERE key = ?1", [&owner], |r| r.get(0)).unwrap();
    let mut doc: Value = serde_json::from_str(&doc).unwrap();
    let kp = doc.pointer_mut(&format!("/mailbox/kp/{phone}")).expect("what the machine has of the device's KeyPackages");
    *kp = json!({"one_time": 100, "last_resort": true});
    db.execute("UPDATE parts SET value = ?1 WHERE key = ?2", [doc.to_string(), owner]).unwrap();
    drop(db);
    let server = open(&state);
    let mut alice = dev(&server, "alice-phone").await.unwrap();
    (upload["key_packages"], upload["last_resort"]) = (json!([made(&alice)]), json!(made(&alice)));
    let said = ask(&mut alice, &server, "key-packages", upload.clone()).await;
    assert_eq!(said["type"], "accepted", "{said}");
    let left = parts(&state, &format!("kp/{alice_id}/{phone}/"));
    assert_eq!(left.len(), 101, "gone from the database too: a hundred, and the last-resort one");
    for (n, new) in [("-1", &upload["last_resort"]), ("211", &upload["key_packages"][0])] {
        assert!(left.iter().any(|(k, v)| k == n && v == new), "{n} is the new one");
    }
    let own = ask(&mut alice, &server, "key-package-fetch", json!({"target": alice_id})).await;
    assert_eq!(own["key_packages"], json!([one(112)]), "the oldest of the newest hundred");
    let _ = std::fs::remove_dir_all(&state);
}
