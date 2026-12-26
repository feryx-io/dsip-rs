//! What one identity, device, address or far end may take of a mailbox: groups hubbed for it, blobs, KeyPackages and their
//! fetches, connections, frames, and what waits to be written to it. What another tenant has is not touched by any of it.
//!
//! Spec: M§4.4, M§5.5, M§5.6, M§6.5, M§14.3; §13.2.

use std::path::PathBuf;
use std::time::{Duration, Instant};

use openmls::prelude::tls_codec::Serialize as _;
use openmls::prelude::*;
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use dsip_core::did::StaticResolver;
use dsip_core::envelope::{sign, Envelope};
use dsip_core::keys::KeyPair;
use dsip_core::version::Supported;
use dsip_mailbox::service::HubFor;
use dsip_mailbox::{wire, MailboxConfig, MailboxServer};
use dsip_mls::Device;
use dsip_transport::conn::{ConnectParams, Connection};
use dsip_transport::limits::{ConnectionLimits, RateLimits};
use dsip_transport::now_s;
use dsip_transport::verify::SeenIds;

struct Dev {
    identity: KeyPair,
    key: KeyPair,
    delegation: Envelope,
    mls: Device,
    conn: Connection,
}

fn dir_of(name: &str) -> PathBuf {
    std::env::temp_dir().join(format!("dsip-mailbox-bounds-{name}-{}", std::process::id()))
}

fn dir(name: &str) -> PathBuf {
    let dir = dir_of(name);
    let _ = std::fs::remove_dir_all(&dir);
    dir
}

/// A mailbox that enrols `serve_any` identities, set up by `with`.
fn open(name: &str, serve_any: usize, with: impl FnOnce(&mut MailboxConfig)) -> MailboxServer {
    let mut cfg = MailboxConfig::new(dir(name), "https://mailbox.invalid/blobs".into());
    cfg.serve_any = Some(serve_any);
    with(&mut cfg);
    MailboxServer::open(cfg).unwrap()
}

/// Bind a device of `identity`, over a pipe of `pipe` bytes, and sync once.
async fn try_dev(server: &MailboxServer, identity: &KeyPair, key: KeyPair, pipe: usize) -> dsip_transport::Result<Dev> {
    let caps = &["dsip.signaling", "dsip.messaging"];
    let p = dsip_core::delegation::delegation_payload(&identity.did(), &key.did(), now_s() - 60, now_s() + 86_400, caps, Some(&key.mls_public()));
    let delegation = sign(&p, identity, &identity.kid());
    let (ours, theirs) = tokio::io::duplex(pipe);
    let s = server.clone();
    tokio::spawn(async move {
        let _ = s.accept(theirs).await;
    });
    let params = ConnectParams { url: "wss://mailbox.invalid/dsip".into(), tls: None, device: &key, on_behalf_of: Some(identity.did()),
        delegations: vec![delegation.clone()], revocations: vec![], supported: Supported::all_known() };
    let conn = Connection::over(ours, &params, &StaticResolver::default(), &mut SeenIds::default()).await?;
    let mls = Device::new(key.clone(), format!("{}.{}.{}", delegation.protected, delegation.payload, delegation.signature));
    let mut d = Dev { identity: identity.clone(), key, delegation, mls, conn };
    // the first owner operation enrols its identity where there is room (M§4.1)
    ask(&mut d, server, "sync", json!({"since": null, "limit": 1})).await;
    Ok(d)
}

async fn dev(server: &MailboxServer) -> Dev {
    try_dev(server, &KeyPair::generate(), KeyPair::generate(), 1 << 20).await.expect("bound")
}

/// Send `env` and wait for its answer.
async fn answer(d: &mut Dev, env: Envelope) -> Value {
    let id = wire::payload_of(&env).unwrap()["id"].clone();
    d.conn.send(&env).await.unwrap();
    tokio::time::timeout(Duration::from_secs(30), async {
        loop {
            let p = wire::payload_of(&Envelope::from_frame(&d.conn.recv().await.unwrap().expect("open")).unwrap()).unwrap();
            if p["in_reply_to"] == id {
                return p;
            }
        }
    })
    .await
    .expect("answered")
}

async fn ask(d: &mut Dev, server: &MailboxServer, kind: &str, fields: Value) -> Value {
    let env = wire::message(&d.key, kind, server.did(), now_s(), wire::TTL_S, fields);
    answer(d, env).await
}

/// A KeyPackage of `d`, as it is uploaded.
fn key_package(d: &Dev) -> String {
    dsip_core::b64::encode(&d.mls.key_package().unwrap())
}

fn said(a: &Value) -> &str {
    a[if a["type"] == "error" { "reason" } else { "type" }].as_str().unwrap_or("")
}

/// `d` creates a group with this service as its hub, and deposits its first GroupInfo.
async fn host(d: &mut Dev, server: &MailboxServer, name: &str) -> (Value, MlsGroup) {
    host_as(d, server, name, json!({})).await
}

async fn host_as(d: &mut Dev, server: &MailboxServer, name: &str, mut fields: Value) -> (Value, MlsGroup) {
    let conv = json!({"conversation": dsip_core::ulid::Ulid::generate_at(now_s() as u64 * 1000).as_str(), "kind": "group",
                      "hub": {"did": server.did(), "uri": "wss://mailbox.invalid/dsip"}, "successor_of": null});
    let group = d.mls.create_group(name.as_bytes(), &serde_json::to_vec(&conv).unwrap()).unwrap();
    let info = group.export_group_info(d.mls.provider().crypto(), &d.mls.signer(), true).unwrap().tls_serialize_detached().unwrap();
    let gid = dsip_core::b64::encode(name.as_bytes());
    fields["mls"] = json!(dsip_core::b64::encode(&info));
    let env = wire::deposit_delegated(&d.key, vec![d.delegation.clone()], server.did(), now_s(), &gid, "group-info", fields);
    (answer(d, env).await, group)
}

// --- hubs

#[tokio::test]
async fn a_group_is_hosted_for_an_identity_served_here_and_as_many_as_it_may_have() {
    // one is enrolled and the place is taken
    let server = open("hub-for", 1, |c| c.max_hub_groups_per_identity = 2);
    let (mut alice, mut stranger) = (dev(&server).await, dev(&server).await);
    assert_eq!(said(&host(&mut alice, &server, "a1").await.0), "accepted");
    assert_eq!(said(&host(&mut stranger, &server, "s1").await.0), "policy.blocked");
    assert_eq!(said(&host(&mut alice, &server, "a2").await.0), "accepted");
    assert_eq!(said(&host(&mut alice, &server, "a3").await.0), "mailbox.quota-exceeded");
    assert_eq!(server.status().await["hubs"]["groups"], 2);
    // one that says it moves here has nobody served here in it either
    let moved = host_as(&mut stranger, &server, "s2", json!({"handover_seq": 7})).await.0;
    assert_eq!(said(&moved), "policy.blocked");

    let any = open("hub-any", 1, |c| c.hub_for = HubFor::Any);
    let (_alice, mut stranger) = (dev(&any).await, dev(&any).await);
    assert_eq!(said(&host(&mut stranger, &any, "s1").await.0), "accepted");
}

#[tokio::test]
async fn a_group_of_more_devices_than_the_hub_takes_is_refused() {
    let server = open("devices", 4, |c| c.max_group_devices = 1);
    let (mut alice, bob) = (dev(&server).await, dev(&server).await);
    let (first, mut group) = host(&mut alice, &server, "g").await;
    assert_eq!(said(&first), "accepted");
    let resolver = StaticResolver::default();
    let ctx = dsip_core::envelope::Context::new(now_s(), &resolver);
    let kp = dsip_mls::authenticate_key_package(&bob.mls.key_package().unwrap(), alice.mls.provider(), &ctx).unwrap().0;
    let add = dsip_messaging_device::commits::build(&alice.mls, &mut group, dsip_messaging_device::commits::Change::Add(&[kp])).unwrap();
    let gid = dsip_core::b64::encode(b"g");
    let env = wire::deposit_delegated(&alice.key, vec![alice.delegation.clone()], server.did(), now_s(), &gid, "handshake", add.fields(&[]));
    assert_eq!(said(&answer(&mut alice, env).await), "policy.blocked");
    // the hub's view is what it was: a commit that adds nobody is ordered
    group.clear_pending_commit(alice.mls.provider().storage()).unwrap();
    let update = dsip_messaging_device::commits::build(&alice.mls, &mut group, dsip_messaging_device::commits::Change::Update).unwrap();
    let env = wire::deposit_delegated(&alice.key, vec![alice.delegation.clone()], server.did(), now_s(), &gid, "handshake", update.fields(&[]));
    assert_eq!(said(&answer(&mut alice, env).await), "accepted");
}

#[tokio::test]
async fn what_waits_for_a_member_that_is_not_there_is_bounded_and_the_member_can_be_removed() {
    use dsip_messaging_device::commits::{build, Change};
    let server = open("waiting", 4, |c| c.hub_group_bytes = 800_000);
    let mut alice = dev(&server).await;
    let (_, mut group) = host(&mut alice, &server, "g").await;
    // Bob is served nowhere: what the group says waits for him
    let (bob, phone) = (KeyPair::generate(), KeyPair::generate());
    let caps = &["dsip.signaling", "dsip.messaging"];
    let p = dsip_core::delegation::delegation_payload(&bob.did(), &phone.did(), now_s() - 60, now_s() + 86_400, caps, Some(&phone.mls_public()));
    let d = sign(&p, &bob, &bob.kid());
    let phone = Device::new(phone, format!("{}.{}.{}", d.protected, d.payload, d.signature));
    let resolver = StaticResolver::default();
    let ctx = dsip_core::envelope::Context::new(now_s(), &resolver);
    let kp = dsip_mls::authenticate_key_package(&phone.key_package().unwrap(), alice.mls.provider(), &ctx).unwrap().0;
    let gid = dsip_core::b64::encode(b"g");
    let deposit = |alice: &Dev, class: &str, fields: Value| {
        wire::deposit_delegated(&alice.key, vec![alice.delegation.clone()], server.did(), now_s(), &gid, class, fields)
    };
    let add = build(&alice.mls, &mut group, Change::Add(&[kp])).unwrap();
    let env = deposit(&alice, "handshake", add.fields(&[]));
    assert_eq!(said(&answer(&mut alice, env).await), "accepted");
    group.merge_pending_commit(alice.mls.provider()).unwrap();
    let text = "a".repeat(80_000);
    let mut refused = None;
    for _ in 0..12 {
        let mls = group.create_message(alice.mls.provider(), &alice.mls.signer(), text.as_bytes()).unwrap().tls_serialize_detached().unwrap();
        let env = deposit(&alice, "application", json!({"mls": dsip_core::b64::encode(&mls)}));
        let a = answer(&mut alice, env).await;
        if a["type"] == "error" {
            refused = Some(a);
            break;
        }
    }
    let refused = refused.expect("a bound");
    assert_eq!(said(&refused), "mailbox.quota-exceeded");
    assert!(refused["retry_after"].as_i64().unwrap() > 0);
    let status = server.status().await;
    assert!(status["hubs"]["fanout_bytes"].as_i64().unwrap() <= 800_000, "{status}");
    // the commit that removes him has room, and what waited goes with him
    let bob = group.members().find(|m| m.index != group.own_leaf_index()).unwrap().index;
    let remove = build(&alice.mls, &mut group, Change::Remove(&[bob])).unwrap();
    let env = deposit(&alice, "handshake", remove.fields(&[]));
    assert_eq!(said(&answer(&mut alice, env).await), "accepted");
}

#[tokio::test]
async fn a_group_that_moved_away_makes_room_for_another() {
    let d = dir("moved");
    let cfg = || {
        let mut c = MailboxConfig::new(d.clone(), "https://mailbox.invalid/blobs".into());
        (c.serve_any, c.max_hub_groups_per_identity) = (Some(4), 1);
        c
    };
    let server = MailboxServer::open(cfg()).unwrap();
    let mut alice = dev(&server).await;
    let (_, mut group) = host(&mut alice, &server, "g1").await;
    assert_eq!(said(&host(&mut alice, &server, "g2").await.0), "mailbox.quota-exceeded");
    let joined = json!({"subject": alice.identity.did(), "groups": [{"group": dsip_core::b64::encode(b"g1"), "state": "joined", "hub": server.did()}]});
    assert_eq!(said(&ask(&mut alice, &server, "mailbox-config", joined).await), "accepted");
    let hub = json!({"did": KeyPair::generate().did(), "uri": "wss://other.invalid/dsip"});
    let away = dsip_messaging_device::commits::build(&alice.mls, &mut group, dsip_messaging_device::commits::Change::MoveHub(&hub)).unwrap();
    let gid = dsip_core::b64::encode(b"g1");
    let handshake = |alice: &Dev| wire::deposit_delegated(&alice.key, vec![alice.delegation.clone()], server.did(), now_s(), &gid, "handshake", away.fields(&[]));
    let env = handshake(&alice);
    assert_eq!(said(&answer(&mut alice, env).await), "accepted");
    // once her mailbox has the commit
    for n in 0.. {
        if server.status().await["hubs"]["pending_fanout"] == 0 {
            break;
        }
        assert!(n < 100);
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    for name in ["g3", "g4"] {
        let said = said(&host(&mut alice, &server, name).await.0).to_string();
        assert_eq!(said, if name == "g3" { "accepted" } else { "mailbox.quota-exceeded" });
    }
    // what this hub has to say of the one that left it goes on saying (M§7.4), after a restart as well
    let env = handshake(&alice);
    assert_eq!(said(&answer(&mut alice, env).await), "mailbox.unknown-group");
    let copy = dir("moved-copy");
    std::fs::create_dir_all(copy.join("blobs")).unwrap();
    for f in std::fs::read_dir(&d).unwrap().flatten().filter(|f| f.path().is_file()) {
        std::fs::copy(f.path(), copy.join(f.file_name())).unwrap();
    }
    let again = MailboxServer::open(MailboxConfig { state: copy, max_hub_groups_per_identity: 2, ..cfg() }).unwrap();
    let mut alice = try_dev(&again, &alice.identity, KeyPair::generate(), 1 << 20).await.expect("bound");
    assert_eq!(again.status().await["hubs"]["groups"], 2);
    assert_eq!(said(&host(&mut alice, &again, "g5").await.0), "accepted");
}

/// A connection of a service: it is bound as itself.
async fn service(server: &MailboxServer, key: &KeyPair) -> Connection {
    let (ours, theirs) = tokio::io::duplex(1 << 20);
    let s = server.clone();
    tokio::spawn(async move {
        let _ = s.accept(theirs).await;
    });
    let params = ConnectParams { url: "wss://mailbox.invalid/dsip".into(), tls: None, device: key, on_behalf_of: None, delegations: vec![],
        revocations: vec![], supported: Supported::all_known() };
    Connection::over(ours, &params, &StaticResolver::default(), &mut SeenIds::default()).await.expect("bound")
}

/// `env` sent over `conn`, and its answer.
async fn over(conn: &mut Connection, env: &Envelope) -> Value {
    let id = wire::payload_of(env).unwrap()["id"].clone();
    conn.send(env).await.unwrap();
    tokio::time::timeout(Duration::from_secs(20), async {
        loop {
            let p = wire::payload_of(&Envelope::from_frame(&conn.recv().await.unwrap().expect("open")).unwrap()).unwrap();
            if p["in_reply_to"] == id {
                return p;
            }
        }
    })
    .await
    .expect("answered in time")
}

#[tokio::test]
async fn a_mailbox_that_forwards_for_members_is_not_one_device_and_each_member_is() {
    let server = open("carrier", 4, |c| c.rates = RateLimits { envelopes_per_minute: 12, invites_per_minute: 0, identity_factor: 0 });
    let (mut alice, mut bob) = (dev(&server).await, dev(&server).await);
    for (d, name) in [(&mut alice, "a"), (&mut bob, "b")] {
        assert_eq!(said(&host(d, &server, name).await.0), "accepted");
    }
    let key = KeyPair::generate();
    let mut mailbox = service(&server, &key).await;
    // whether the hub orders them is all the same to the rate
    let deposit = |d: &Dev, name: &str| wire::deposit_delegated(&d.key, vec![d.delegation.clone()], server.did(), now_s(),
        &dsip_core::b64::encode(name.as_bytes()), "application", json!({"mls": "AAAA"}));
    let mut refused = vec![];
    for (d, name) in [(&alice, "a"), (&bob, "b")] {
        let mut within = 0;
        loop {
            let a = over(&mut mailbox, &deposit(d, name)).await;
            if a["retry_after"].is_i64() {
                refused.push(a);
                break;
            }
            within += 1;
            assert!(within < 13, "{a}");
        }
        assert!(within >= 8, "{within}");
    }
    // a device keeps what is refused so, and deposits it again
    assert!(refused.iter().all(|a| said(a) == "mailbox.quota-exceeded"), "{refused:?}");
}

/// A mailbox on a port of its own, and its URI.
async fn served(name: &str, tls: &tokio_rustls::TlsAcceptor, ca: &std::path::Path) -> (MailboxServer, String) {
    let tcp = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let uri = format!("wss://{}/dsip", tcp.local_addr().unwrap());
    let server = open(name, 4, |c| {
        c.ca = Some(ca.into());
        c.hub_for = HubFor::Any;
    });
    let (s, tls) = (server.clone(), tls.clone());
    tokio::spawn(async move { s.serve_tls(tcp, tls).await });
    (server, uri)
}

#[tokio::test(flavor = "multi_thread")]
async fn activity_forwarded_to_a_hub_is_not_waited_for() {
    let at = dir("tls");
    std::fs::create_dir_all(&at).unwrap();
    let (cert, key) = dsip_transport::tls::ensure_self_signed(&at, &["127.0.0.1".into()]).unwrap();
    let tls = dsip_transport::tls::acceptor(&cert, &key).unwrap();
    let ((hub, uri), (mailbox, _)) = (served("fw-hub", &tls, &cert).await, served("fw-mailbox", &tls, &cert).await);
    let mut alice = dev(&mailbox).await;
    let gid = dsip_core::b64::encode(b"g");
    let config = json!({"subject": alice.identity.did(), "groups": [{"group": gid, "state": "joined", "hub": hub.did(), "hub_uri": uri}]});
    assert_eq!(said(&ask(&mut alice, &mailbox, "mailbox-config", config).await), "accepted");
    assert_eq!(said(&host(&mut alice, &hub, "g").await.0), "accepted");
    let deposit = |alice: &Dev, class: &str, fields: Value| {
        wire::deposit_delegated(&alice.key, vec![alice.delegation.clone()], hub.did(), now_s(), &gid, class, fields)
    };
    // more than may wait for a hub's answer
    for n in 0..1_100 {
        let env = deposit(&alice, "ephemeral", json!({"sealed": "AAAA"}));
        alice.conn.send(&env).await.unwrap();
        if n % 100 == 0 {
            // what goes through an open connection waits for its turn there, 256 at once
            tokio::time::sleep(Duration::from_millis(300)).await;
        }
    }
    let env = deposit(&alice, "application", json!({"mls": "AAAA"}));
    let id = wire::payload_of(&env).unwrap()["id"].clone();
    alice.conn.send(&env).await.unwrap();
    loop {
        let frame = tokio::time::timeout(Duration::from_secs(30), alice.conn.recv()).await.expect("answered").unwrap().expect("open");
        let p = wire::payload_of(&Envelope::from_frame(&frame).unwrap()).unwrap();
        assert_ne!(said(&p), "mailbox.hub-unreachable", "{p}");
        if p["in_reply_to"] == id {
            break;
        }
    }
}

// --- blobs

/// PUT `bytes` as `d`'s: the status.
async fn put(d: &Dev, server: &MailboxServer, bytes: &[u8]) -> u16 {
    use sha2::Digest as _;
    let sha: String = sha2::Sha256::digest(bytes).iter().map(|b| format!("{b:02x}")).collect();
    let auth = wire::message_delegated(&d.key, vec![d.delegation.clone()], "blob-put", server.did(), now_s(), wire::TTL_S, json!({"sha256": sha, "size": bytes.len()}));
    let (mut ours, theirs) = tokio::io::duplex(1 << 20);
    let s = server.clone();
    tokio::spawn(async move {
        let _ = s.accept(theirs).await;
    });
    let head = format!("PUT /blobs/{sha} HTTP/1.1\r\nHost: mailbox.invalid\r\nAuthorization: DSIP {}.{}.{}\r\nContent-Length: {}\r\n\r\n",
        auth.protected, auth.payload, auth.signature, bytes.len());
    ours.write_all(head.as_bytes()).await.unwrap();
    let _ = ours.write_all(bytes).await; // refused before the body, perhaps
    let mut said = String::new();
    let _ = ours.read_to_string(&mut said).await;
    said.split(' ').nth(1).and_then(|c| c.parse().ok()).unwrap_or(0)
}

#[tokio::test]
async fn an_owner_is_charged_for_its_own_blobs_and_the_disk_has_a_bound_of_its_own() {
    let server = open("blobs", 4, |c| {
        c.quota_bytes = 10_000;
        c.blob_disk_bytes = 15_000;
    });
    let (alice, bob) = (dev(&server).await, dev(&server).await);
    assert_eq!(put(&alice, &server, &[1; 9_000]).await, 201);
    assert_eq!(put(&alice, &server, &[2; 2_000]).await, 507, "over her own quota");
    // what Alice has is not Bob's
    assert_eq!(put(&bob, &server, &[3; 5_000]).await, 201);
    // Bob has room in his quota, and the disk has none
    assert_eq!(put(&bob, &server, &[4; 4_000]).await, 507);
    let status = server.status().await;
    assert_eq!((&status["storage"]["blob_bytes_on_disk"], &status["storage"]["blob_disk_bytes"]), (&json!(14_000), &json!(15_000)), "{status}");
}

// --- tables

#[tokio::test]
async fn key_packages_of_one_identity_are_fetched_so_often_by_another() {
    let server = open("fetch", 4, |c| c.key_package_fetches_per_hour = 2);
    let (mut alice, bob, mut carol) = (dev(&server).await, dev(&server).await, dev(&server).await);
    let target = json!({"target": bob.identity.did()});
    for _ in 0..2 {
        assert_ne!(said(&ask(&mut alice, &server, "key-package-fetch", target.clone()).await), "transport.rate-limited");
    }
    let refused = ask(&mut alice, &server, "key-package-fetch", target.clone()).await;
    assert_eq!(said(&refused), "transport.rate-limited");
    assert!(refused["retry_after"].as_i64().unwrap() > 0);
    // neither another requester nor another target is held to it
    assert_ne!(said(&ask(&mut carol, &server, "key-package-fetch", target).await), "transport.rate-limited");
    let other = json!({"target": carol.identity.did()});
    assert_ne!(said(&ask(&mut alice, &server, "key-package-fetch", other).await), "transport.rate-limited");
}

#[tokio::test]
async fn the_hub_one_owner_registers_for_a_group_is_not_anothers() {
    let server = open("hub-refs", 4, |_| {});
    let (mut alice, mut bob) = (dev(&server).await, dev(&server).await);
    let hub = KeyPair::generate().did();
    for (d, uri) in [(&mut alice, "wss://127.0.0.1:1/alice"), (&mut bob, "wss://127.0.0.1:1/bob")] {
        let config = json!({"subject": d.identity.did(), "groups": [{"group": "R1JP", "state": "joined", "hub": hub, "hub_uri": uri}]});
        assert_eq!(said(&ask(d, &server, "mailbox-config", config).await), "accepted");
    }
    // both have a hub to forward to; a third identity, which registered none, has not, whatever the others said
    let mut carol = dev(&server).await;
    let mut to_hub = Vec::new();
    for d in [&mut alice, &mut carol] {
        let env = wire::deposit_delegated(&d.key, vec![d.delegation.clone()], &hub, now_s(), "R1JP", "application", json!({"mls": "AAAA"}));
        to_hub.push(answer(d, env).await);
    }
    assert_eq!(said(&to_hub[0]), "mailbox.hub-unreachable", "{}", to_hub[0]);
    assert_ne!(to_hub[1]["detail"], to_hub[0]["detail"], "{}", to_hub[1]);
}

#[tokio::test]
async fn a_welcome_does_not_say_where_the_hub_of_a_group_is_that_the_owner_has() {
    let server = open("welcome-hub", 4, |_| {});
    let (mut alice, mut mallory) = (dev(&server).await, dev(&server).await);
    let hub = KeyPair::generate().did();
    let config = json!({"subject": alice.identity.did(), "admit": "open",
        "groups": [{"group": "R1JP", "state": "joined", "hub": hub, "hub_uri": "wss://127.0.0.1:1/dsip"}]});
    assert_eq!(said(&ask(&mut alice, &server, "mailbox-config", config).await), "accepted");
    // one names another hub, the next the same one somewhere else, and one a group she does not have yet
    let elsewhere = KeyPair::generate().did();
    for (n, (group, did)) in [("R1JP", &elsewhere), ("R1JP", &hub), ("TkVX", &hub)].into_iter().enumerate() {
        let fields = json!({"recipient": alice.identity.did(), "mls": dsip_core::b64::encode(&[n as u8]),
            "hub": {"did": did, "uri": "wss://nowhere.invalid/dsip"}});
        let env = wire::deposit_delegated(&mallory.key, vec![mallory.delegation.clone()], server.did(), now_s(), group, "welcome", fields);
        assert_eq!(said(&answer(&mut mallory, env).await), "accepted");
    }
    let path = dir_of("welcome-hub").join("mailbox.sqlite");
    let refs: String = rusqlite::Connection::open(path).unwrap()
        .query_row("SELECT value FROM parts WHERE key = ?1", [format!("hub_refs/{}", alice.identity.did())], |r| r.get(0)).unwrap();
    let refs: Value = serde_json::from_str(&refs).unwrap();
    assert_eq!(refs["R1JP"], json!({"did": hub, "uri": "wss://127.0.0.1:1/dsip"}));
    assert_eq!(refs["TkVX"]["uri"], "wss://nowhere.invalid/dsip");
}

#[tokio::test]
async fn an_identity_not_served_keeps_nothing_here() {
    let server = open("unserved", 1, |_| {});
    let (_alice, mut stranger) = (dev(&server).await, dev(&server).await);
    let hub = server.did().to_string();
    let env = wire::message(&stranger.key, "deposit", &hub, now_s(), wire::TTL_S,
        json!({"group": "R1JP", "class": "archive", "akid": "01K0000000000000000000000A", "ref_group": "R1JP", "ref_seq": 1, "archive": "AAAA"}));
    assert_eq!(said(&answer(&mut stranger, env).await), "mailbox.not-served");
    let packages = ask(&mut stranger, &server, "key-packages", json!({"subject": "did:web:x.example", "key_packages": ["AAAA"]})).await;
    assert_eq!(packages["type"], "error", "{packages}");
}

// --- connections and rates

#[tokio::test]
async fn a_device_over_its_rate_is_answered_later_and_no_other_is() {
    let server = open("rate", 4, |c| c.rates = RateLimits { envelopes_per_minute: 60, invites_per_minute: 0, identity_factor: 0 });
    let (mut busy, mut other) = (dev(&server).await, dev(&server).await);
    let sync = json!({"since": null, "limit": 1});
    for _ in 0..60 {
        assert_eq!(ask(&mut busy, &server, "sync", sync.clone()).await["type"], "items");
    }
    let start = Instant::now();
    for _ in 0..3 {
        assert_eq!(ask(&mut busy, &server, "sync", sync.clone()).await["type"], "items", "nothing is refused");
    }
    assert!(start.elapsed() > Duration::from_millis(900), "{:?}", start.elapsed());
    let start = Instant::now();
    assert_eq!(ask(&mut other, &server, "sync", sync).await["type"], "items");
    assert!(start.elapsed() < Duration::from_millis(900), "{:?}", start.elapsed());
}

#[tokio::test]
async fn an_identity_has_so_many_devices_bound() {
    let server = open("bound", 4, |c| c.connections = ConnectionLimits { devices_per_identity: 2, ..ConnectionLimits::default() });
    let bob = KeyPair::generate();
    let first = KeyPair::generate();
    let _one = try_dev(&server, &bob, first.clone(), 1 << 20).await.expect("bound");
    let _two = try_dev(&server, &bob, KeyPair::generate(), 1 << 20).await.expect("bound");
    let refused = try_dev(&server, &bob, KeyPair::generate(), 1 << 20).await.err().expect("refused");
    assert!(format!("{refused:?}").contains("transport.rate-limited"), "{refused:?}");
    // one that is bound binds again, and others are not concerned
    assert!(try_dev(&server, &bob, first, 1 << 20).await.is_ok());
    dev(&server).await;
}

#[tokio::test]
async fn a_device_that_does_not_read_is_closed_and_others_are_served() {
    let server = open("slow", 4, |c| c.send_queue_bytes = 200_000);
    let bob = KeyPair::generate();
    let mut slow = try_dev(&server, &bob, KeyPair::generate(), 64 * 1024).await.expect("bound");
    let mut other = dev(&server).await;
    let hub = server.did().to_string();
    // what its own archive comes to is asked for again and again, and never read
    for n in 1..=4 {
        let fields = json!({"group": "R1JP", "class": "archive", "akid": "01K0000000000000000000000A", "ref_group": "R1JP", "ref_seq": n, "archive": "A".repeat(60_000)});
        let env = wire::message(&slow.key, "deposit", &hub, now_s(), wire::TTL_S, fields);
        assert_eq!(said(&answer(&mut slow, env).await), "accepted");
    }
    for _ in 0..12 {
        let env = wire::message(&slow.key, "sync", &hub, now_s(), wire::TTL_S, json!({"since": null}));
        if slow.conn.send(&env).await.is_err() {
            break;
        }
    }
    for n in 0.. {
        assert_eq!(ask(&mut other, &server, "sync", json!({"since": null})).await["type"], "items");
        let c = server.status().await["connections"].clone();
        if c["cut_off"] == 1 {
            break;
        }
        assert!(n < 100, "{c}");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    // what is stored is there when it binds again
    let mut again = try_dev(&server, &bob, KeyPair::generate(), 1 << 20).await.expect("bound");
    assert_eq!(ask(&mut again, &server, "sync", json!({"since": null})).await["items"].as_array().unwrap().len(), 4);
}

#[tokio::test]
async fn a_connection_past_the_total_is_closed_and_an_ended_one_gives_its_place() {
    let server = open("total", 4, |c| c.connections = ConnectionLimits { total: 1, ..ConnectionLimits::default() });
    let one = dev(&server).await;
    assert!(try_dev(&server, &KeyPair::generate(), KeyPair::generate(), 1 << 20).await.is_err());
    drop(one);
    for n in 0.. {
        if try_dev(&server, &KeyPair::generate(), KeyPair::generate(), 1 << 20).await.is_ok() {
            break;
        }
        assert!(n < 50);
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

// --- what is saved

#[tokio::test]
async fn what_was_accepted_is_there_after_a_stop_with_no_warning() {
    let d = dir("restart");
    let cfg = || {
        let mut c = MailboxConfig::new(d.clone(), "https://mailbox.invalid/blobs".into());
        c.serve_any = Some(4);
        c
    };
    let copy = dir("restart-copy");
    let (alice, made, gid) = {
        let server = MailboxServer::open(cfg()).unwrap();
        let mut alice = dev(&server).await;
        assert_eq!(said(&host(&mut alice, &server, "g").await.0), "accepted");
        let made = [key_package(&alice), key_package(&alice), key_package(&alice)];
        let packages = json!({"subject": alice.identity.did(), "key_packages": made[..2], "last_resort": made[2]});
        assert_eq!(said(&ask(&mut alice, &server, "key-packages", packages).await), "accepted");
        for n in 1..=3 {
            let fields = json!({"group": "R1JP", "class": "archive", "akid": "01K0000000000000000000000A", "ref_group": "R1JP", "ref_seq": n, "archive": "AAAA"});
            assert_eq!(said(&ask(&mut alice, &server, "deposit", fields).await), "accepted");
        }
        // the store as it is at this moment, the service running: what a crash leaves
        std::fs::create_dir_all(copy.join("blobs")).unwrap();
        for f in std::fs::read_dir(&d).unwrap().flatten().filter(|f| f.path().is_file()) {
            std::fs::copy(f.path(), copy.join(f.file_name())).unwrap();
        }
        (alice, made, dsip_core::b64::encode(b"g"))
    };
    let mut c = cfg();
    c.state = copy;
    let server = MailboxServer::open(c).unwrap();
    let status = server.status().await;
    assert_eq!(status["hubs"]["groups"], 1, "{gid}: {status}");
    let mut again = try_dev(&server, &alice.identity, KeyPair::generate(), 1 << 20).await.expect("bound");
    assert_eq!(ask(&mut again, &server, "sync", json!({"since": null})).await["items"].as_array().unwrap().iter()
        .filter(|i| i["class"] == "archive").count(), 3);
    let own = ask(&mut again, &server, "key-package-fetch", json!({"target": alice.identity.did()})).await;
    assert_eq!(own["key_packages"], json!([made[0]]));
}

/// A first-contact envelope of `d` for `to`.
fn introduction(d: &Dev, to: &str) -> (String, String) {
    let (now, id) = (now_s(), wire::new_id(now_s()));
    let p = json!({"dsip": wire::version_block(), "type": "introduction", "id": id, "from": d.identity.did(), "to": to, "issued_at": now,
        "expires_at": now + 86_400, "identity": {"display_name": "Someone"}, "purpose": "hello"});
    let e = dsip_core::envelope::sign_bytes(&dsip_core::envelope::encode_payload(&p), &d.key, &d.key.kid(), vec![d.delegation.clone()]);
    (id, format!("{}.{}.{}", e.protected, e.payload, e.signature))
}

#[tokio::test]
async fn what_a_full_disk_does_not_take_is_refused_and_taken_when_it_is_said_again() {
    let d = dir("full");
    let cfg = |state: PathBuf| {
        let mut c = MailboxConfig::new(state, "https://mailbox.invalid/blobs".into());
        // a sender has one introduction an hour, and an inbox holds one
        (c.serve_any, c.intro_limit, c.inbox_cap) = (Some(2), 1, 1);
        c
    };
    let server = MailboxServer::open(cfg(d.clone())).unwrap();
    let (bob_id, lost) = (KeyPair::generate(), KeyPair::generate());
    let mut bob = try_dev(&server, &bob_id, KeyPair::generate(), 1 << 20).await.expect("bound");
    let _lost = try_dev(&server, &bob_id, lost.clone(), 1 << 20).await.expect("bound");
    let (mut first, mut second) = (dev(&server).await, dev(&server).await);
    let me = bob_id.did();
    let made = [key_package(&bob), key_package(&bob), key_package(&bob), key_package(&bob)];
    let packages = |n: usize| json!({"subject": me, "key_packages": [made[n]], "last_resort": made[n + 1]});
    assert_eq!(said(&ask(&mut bob, &server, "key-packages", packages(0)).await), "accepted");
    let (held, envelope) = introduction(&first, &me);
    assert_eq!(said(&ask(&mut first, &server, "deposit", json!({"class": "introduction", "recipient": me, "envelope": envelope})).await), "accepted");

    let disk = rusqlite::Connection::open(d.join("mailbox.sqlite")).unwrap();
    disk.execute_batch("CREATE TRIGGER full_parts BEFORE INSERT ON parts BEGIN SELECT RAISE(FAIL, 'full'); END;
                        CREATE TRIGGER full_items BEFORE INSERT ON items BEGIN SELECT RAISE(FAIL, 'full'); END;").unwrap();
    let archive = |n: i64| json!({"group": "R1JP", "class": "archive", "akid": "01K0000000000000000000000A", "ref_group": "R1JP", "ref_seq": n, "archive": "AAAA"});
    let rev = dsip_core::delegation::revocation_payload(json!({"core": "2.0", "min_core": "2.0", "profiles": [], "extensions": [], "critical": []}),
        &wire::new_id(now_s()), &me, &lost.did(), now_s() + 86_400, "device-lost", now_s());
    let rev = sign(&rev, &bob_id, &bob_id.kid());
    let config = json!({"subject": me, "groups": [{"group": "R1JP", "state": "joined", "hub": server.did()}],
        "revoked_delegations": [format!("{}.{}.{}", rev.protected, rev.payload, rev.signature)]});
    let (new, envelope) = introduction(&second, &me);
    let asked = json!({"class": "introduction", "recipient": me, "envelope": envelope});
    // one for somebody who is not served here is answered no other way, and takes nothing of her one an hour either
    let nobody = KeyPair::generate().did();
    let (_, other) = introduction(&second, &nobody);
    let other = ask(&mut second, &server, "deposit", json!({"class": "introduction", "recipient": nobody, "envelope": other})).await;
    assert_eq!(said(&other), "mailbox.quota-exceeded", "{other}");
    for n in 0..2 {
        for a in [
            ask(&mut second, &server, "deposit", asked.clone()).await,
            ask(&mut bob, &server, "deposit", archive(1)).await,
            ask(&mut bob, &server, "key-packages", packages(2)).await,
            ask(&mut bob, &server, "mailbox-config", config.clone()).await,
        ] {
            assert_eq!(said(&a), "mailbox.quota-exceeded", "{n}: {a}");
            assert!(a["retry_after"].as_i64().unwrap() > 0, "{a}");
        }
    }
    let envelopes = |a: &Value| -> Vec<String> {
        let of = |c: &str| {
            let p: Value = serde_json::from_slice(&dsip_core::b64::decode(c.split('.').nth(1).unwrap()).unwrap()).unwrap();
            p["id"].as_str().unwrap().to_string()
        };
        a["items"].as_array().unwrap().iter().map(|i| i["envelope"].as_str().map_or(i["class"].to_string(), of)).collect()
    };
    let all = json!({"since": null});
    assert_eq!(envelopes(&ask(&mut bob, &server, "sync", all.clone()).await), [held], "what was held is, and whole");
    // the revocation holds, whatever the disk says
    assert!(try_dev(&server, &bob_id, lost.clone(), 1 << 20).await.is_err());

    disk.execute_batch("DROP TRIGGER full_parts; DROP TRIGGER full_items;").unwrap();
    for a in [
        ask(&mut second, &server, "deposit", asked).await,
        ask(&mut bob, &server, "deposit", archive(1)).await,
        ask(&mut bob, &server, "key-packages", packages(2)).await,
        ask(&mut bob, &server, "mailbox-config", config).await,
    ] {
        assert_eq!(said(&a), "accepted", "{a}");
    }
    // and all of it is there after a stop with no warning
    let copy = dir("full-copy");
    std::fs::create_dir_all(copy.join("blobs")).unwrap();
    for f in std::fs::read_dir(&d).unwrap().flatten().filter(|f| f.path().is_file()) {
        std::fs::copy(f.path(), copy.join(f.file_name())).unwrap();
    }
    let again = MailboxServer::open(cfg(copy)).unwrap();
    assert!(try_dev(&again, &bob_id, lost, 1 << 20).await.is_err());
    let mut bob = try_dev(&again, &bob_id, KeyPair::generate(), 1 << 20).await.expect("bound");
    assert_eq!(envelopes(&ask(&mut bob, &again, "sync", all).await), [new, "\"archive\"".into()]);
    for (one, last) in [(json!([made[0]]), Value::Null), (json!([made[2]]), Value::Null), (json!([]), json!(made[3]))] {
        let served = ask(&mut bob, &again, "key-package-fetch", json!({"target": me})).await;
        assert_eq!((&served["key_packages"], &served["last_resort"]), (&one, &last));
    }
}

// --- KeyPackages: whose they are, and for how long

#[tokio::test]
async fn a_key_package_is_the_devices_own_and_is_served_until_its_delegation_ends() {
    let server = open("kp-ends", 4, |_| ());
    let (mut alice, mut bob) = (dev(&server).await, dev(&server).await);
    let me = alice.identity.did();
    // not a KeyPackage, another identity's, and one good one with a bad one: nothing of it is kept
    let own = key_package(&alice);
    for bad in [json!(["AAAA"]), json!([key_package(&bob)]), json!([own, "AAAA"])] {
        let a = ask(&mut alice, &server, "key-packages", json!({"subject": me, "key_packages": bad})).await;
        assert_eq!(said(&a), "policy.blocked", "{a}");
    }
    let fetch = json!({"target": me});
    assert_eq!(said(&ask(&mut alice, &server, "key-package-fetch", fetch.clone()).await), "mailbox.no-key-packages");
    // one under a delegation that is nearly over, then one under the next
    let until = now_s() + 4;
    let caps = &["dsip.signaling", "dsip.messaging"];
    let p = dsip_core::delegation::delegation_payload(&me, &alice.key.did(), now_s() - 60, until, caps, Some(&alice.key.mls_public()));
    let d = sign(&p, &alice.identity, &alice.identity.kid());
    let old = Device::new(alice.key.clone(), format!("{}.{}.{}", d.protected, d.payload, d.signature));
    let old = [(); 3].map(|()| dsip_core::b64::encode(&old.key_package().unwrap()));
    let a = ask(&mut alice, &server, "key-packages", json!({"subject": me, "key_packages": old[..2], "last_resort": old[2]})).await;
    assert_eq!(said(&a), "accepted", "{a}");
    assert_eq!(said(&ask(&mut alice, &server, "key-packages", json!({"subject": me, "key_packages": [own]})).await), "accepted");
    let served = ask(&mut alice, &server, "key-package-fetch", fetch.clone()).await;
    assert_eq!(served["key_packages"], json!([old[0]]), "the oldest first, while it lasts");
    tokio::time::sleep(Duration::from_secs((until - now_s()).max(0) as u64 + 1)).await;
    let served = ask(&mut alice, &server, "key-package-fetch", fetch.clone()).await;
    assert_eq!((&served["key_packages"], &served["last_resort"]), (&json!([own]), &Value::Null), "the ended one is passed over");
    assert_eq!(said(&ask(&mut alice, &server, "key-package-fetch", fetch).await), "mailbox.no-key-packages", "and so is the last resort");
    let late = ask(&mut alice, &server, "key-packages", json!({"subject": me, "key_packages": [old[1]]})).await;
    assert_eq!(said(&late), "policy.blocked", "{late}");
    let _ = &mut bob;
}
