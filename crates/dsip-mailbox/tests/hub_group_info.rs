//! The GroupInfo a hub keeps, and what a refused commit leaves behind, on a real mailbox and real MLS: a member's
//! `group-info` deposit is taken only when it describes the group as the hub has it, and a commit the hub refuses
//! changes nothing in its view, so the next commit for that epoch is ordered. A GroupInfo carried on a commit is checked
//! with the commit: one that is not of the group as the commit leaves it has the commit refused, and one that is
//! becomes the GroupInfo the hub keeps and hands on.
//!
//! Spec: M§6.5 rule 1 and rule 2 (2.0, spec-gap 221), M§7.3.

use std::time::Duration;

use openmls::prelude::tls_codec::{Deserialize as _, Serialize as _};
use openmls::prelude::*;
use serde_json::{json, Value};

use dsip_core::did::StaticResolver;
use dsip_core::envelope::{sign, Context, Envelope};
use dsip_core::keys::KeyPair;
use dsip_core::version::Supported;
use dsip_mailbox::service::HubFor;
use dsip_mailbox::{wire, MailboxConfig, MailboxServer};
use dsip_messaging_device::commits::{self, Change};
use dsip_mls::{authenticate_key_package, Device};
use dsip_transport::conn::{ConnectParams, Connection};
use dsip_transport::now_s;
use dsip_transport::verify::SeenIds;

/// One device, bound to the mailbox.
struct Dev {
    key: KeyPair,
    delegation: Envelope,
    mls: Device,
    conn: Connection,
}

fn b64(bytes: &[u8]) -> String {
    dsip_core::b64::encode(bytes)
}

async fn dev(server: &MailboxServer, identity: &KeyPair) -> Dev {
    let key = KeyPair::generate();
    let now = now_s();
    let p = dsip_core::delegation::delegation_payload(&identity.did(), &key.did(), now - 60, now + 86_400, &["dsip.signaling", "dsip.messaging"],
        Some(&key.mls_public()));
    let delegation = sign(&p, identity, &identity.kid());
    let (ours, theirs) = tokio::io::duplex(1 << 20);
    let s = server.clone();
    tokio::spawn(async move {
        let _ = s.accept(theirs).await;
    });
    let params = ConnectParams { url: "wss://mailbox.invalid/dsip".into(), tls: None, device: &key, on_behalf_of: Some(identity.did()),
        delegations: vec![delegation.clone()], revocations: vec![], supported: Supported::all_known() };
    let conn = Connection::over(ours, &params, &StaticResolver::default(), &mut SeenIds::default()).await.expect("bound");
    let mls = Device::new(key.clone(), format!("{}.{}.{}", delegation.protected, delegation.payload, delegation.signature));
    Dev { key, delegation, mls, conn }
}

fn payload(frame: &str) -> Value {
    wire::payload_of(&Envelope::from_frame(frame).unwrap()).unwrap()
}

/// Send `env` and wait for its answer.
async fn answer(d: &mut Dev, env: Envelope) -> Value {
    let id = wire::payload_of(&env).unwrap()["id"].as_str().unwrap().to_string();
    d.conn.send(&env).await.unwrap();
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            let p = payload(&d.conn.recv().await.unwrap().expect("open"));
            if p["in_reply_to"] == id {
                return p;
            }
        }
    })
    .await
    .expect("answered")
}

/// Deposit `fields` under `class` for `group` at the hub: the answer.
async fn deposit(d: &mut Dev, hub: &str, group: &str, class: &str, fields: Value) -> Value {
    let env = wire::deposit_delegated(&d.key, vec![d.delegation.clone()], hub, now_s(), group, class, fields);
    answer(d, env).await
}

/// What the answer says: `accepted`, or the reason of an `error`.
fn said(a: &Value) -> String {
    if a["type"] == "error" { a["reason"].as_str().unwrap_or("").to_string() } else { a["type"].as_str().unwrap_or("").to_string() }
}

/// The GroupInfo of `group` as `d` has it, with its tree.
fn group_info(d: &Dev, group: &MlsGroup) -> String {
    b64(&group.export_group_info(d.mls.provider().crypto(), &d.mls.signer(), true).unwrap().tls_serialize_detached().unwrap())
}

/// The GroupInfo the hub handed on for `group`, as `d`'s mailbox holds it.
async fn handed_on(d: &mut Dev, hub: &str, group: &str) -> Option<String> {
    let mut since = Value::Null;
    let mut found = None;
    loop {
        let env = wire::message(&d.key, "sync", hub, now_s(), wire::TTL_S, json!({"since": since}));
        let p = answer(d, env).await;
        assert_eq!(p["type"], "items", "{p}");
        for item in p["items"].as_array().into_iter().flatten() {
            if item["class"] == "group-info" && item["group"] == group {
                found = item["mls"].as_str().map(String::from);
            }
        }
        if p["next"].is_null() {
            return found;
        }
        since = p["next"].clone();
    }
}

/// Whether the hub hands `group_info` on for `group`, within a few seconds.
async fn hands_on(d: &mut Dev, hub: &str, group: &str, group_info: &str) -> bool {
    for _ in 0..50 {
        if handed_on(d, hub, group).await.as_deref() == Some(group_info) {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    false
}

/// `d` applies a commit another member made.
fn follow(d: &Dev, group: &mut MlsGroup, commit: &[u8]) {
    let msg = MlsMessageIn::tls_deserialize_exact(commit).unwrap().try_into_protocol_message().unwrap();
    let ProcessedMessageContent::StagedCommitMessage(staged) = group.process_message(d.mls.provider(), msg).unwrap().into_content() else {
        panic!("a commit")
    };
    group.merge_staged_commit(d.mls.provider(), *staged).unwrap();
}

struct World {
    server: MailboxServer,
    hub: String,
    gid: String,
    alice: Dev,
    phone: Dev,
    laptop: Dev,
    a: MlsGroup,
    p: MlsGroup,
    l: MlsGroup,
    dir: std::path::PathBuf,
}

/// Alice's device and Bob's two at one mailbox, in a group it hubs: created by Alice (the first GroupInfo), Bob's
/// devices added by one commit the hub ordered, and Alice's GroupInfo of that epoch deposited.
async fn world(name: &str) -> World {
    let dir = std::env::temp_dir().join(format!("dsip-hub-group-info-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let mut cfg = MailboxConfig::new(dir.clone(), "https://mailbox.invalid/blobs".into());
    cfg.serve_any = Some(8);
    cfg.hub_for = HubFor::Any; // the devices deposit before any owner operation enrols them (M§4.1)
    let server = MailboxServer::open(cfg).unwrap();
    let hub = server.did().to_string();
    let (alice_id, bob_id) = (KeyPair::generate(), KeyPair::generate());
    let mut alice = dev(&server, &alice_id).await;
    let (phone, laptop) = (dev(&server, &bob_id).await, dev(&server, &bob_id).await);

    let id = format!("group-{name}");
    let gid = b64(id.as_bytes());
    let conv = json!({"conversation": dsip_core::ulid::Ulid::generate_at(now_s() as u64 * 1000).as_str(), "kind": "group",
                      "hub": {"did": hub, "uri": "wss://mailbox.invalid/dsip"}, "successor_of": null});
    let mut a = alice.mls.create_group(id.as_bytes(), &serde_json::to_vec(&conv).unwrap()).unwrap();
    // Alice's mailbox takes the group's items (M§6.6)
    let config = wire::message(&alice.key, "mailbox-config", &hub, now_s(), wire::TTL_S,
        json!({"subject": alice_id.did(), "groups": [{"group": gid, "state": "joined", "hub": hub}]}));
    assert_eq!(said(&answer(&mut alice, config).await), "accepted");
    let first = group_info(&alice, &a);
    assert_eq!(said(&deposit(&mut alice, &hub, &gid, "group-info", json!({"mls": first})).await), "accepted", "the first GroupInfo");

    let resolver = StaticResolver::default();
    let ctx = Context::new(now_s(), &resolver);
    let kps: Vec<KeyPackage> =
        [&phone, &laptop].iter().map(|d| authenticate_key_package(&d.mls.key_package().unwrap(), alice.mls.provider(), &ctx).unwrap().0).collect();
    let built = commits::build(&alice.mls, &mut a, Change::Add(&kps)).unwrap();
    let added = deposit(&mut alice, &hub, &gid, "handshake", built.fields(&[])).await;
    assert_eq!((said(&added).as_str(), added["seq"].as_i64()), ("accepted", Some(1)), "{added}");
    a.merge_pending_commit(alice.mls.provider()).unwrap();
    let welcome = built.welcome.clone().unwrap();
    let (p, l) = (phone.mls.join(&welcome).unwrap(), laptop.mls.join(&welcome).unwrap());
    let current = group_info(&alice, &a);
    assert_eq!(said(&deposit(&mut alice, &hub, &gid, "group-info", json!({"mls": current})).await), "accepted");
    assert!(hands_on(&mut alice, &hub, &gid, &current).await, "the hub handed it to the members' mailboxes");
    World { server, hub, gid, alice, phone, laptop, a, p, l, dir }
}

#[tokio::test]
async fn a_group_info_is_taken_only_when_it_describes_the_group_as_the_hub_has_it() {
    let mut w = world("deposits").await;
    let (hub, gid) = (w.hub.clone(), w.gid.clone());
    let kept = handed_on(&mut w.alice, &hub, &gid).await;

    // the phone keeps the GroupInfo of this epoch; then Alice's update is ordered, which the phone follows and the
    // laptop does not
    let of_last_epoch = group_info(&w.phone, &w.p);
    let built = commits::build(&w.alice.mls, &mut w.a, Change::Update).unwrap();
    assert_eq!(said(&deposit(&mut w.alice, &hub, &gid, "handshake", built.fields(&[])).await), "accepted");
    w.a.merge_pending_commit(w.alice.mls.provider()).unwrap();
    follow(&w.phone, &mut w.p, &built.commit);
    let epoch = w.a.epoch().as_u64();

    // of another group, under this group's name
    let other = w.phone.mls.create_group(b"another-group", &serde_json::to_vec(&json!({"conversation": "01K742SG00XZRF7H1Z8WN9CGAD", "kind": "group",
        "hub": {"did": hub, "uri": "wss://mailbox.invalid/dsip"}, "successor_of": null})).unwrap()).unwrap();
    let of_other = group_info(&w.phone, &other);
    assert_eq!(said(&deposit(&mut w.phone, &hub, &gid, "group-info", json!({"mls": of_other})).await), "mailbox.unknown-group");
    // of an epoch the group has left
    assert_eq!(said(&deposit(&mut w.phone, &hub, &gid, "group-info", json!({"mls": of_last_epoch})).await), "mailbox.stale-epoch");
    // bytes that are no GroupInfo
    assert_eq!(said(&deposit(&mut w.phone, &hub, &gid, "group-info", json!({"mls": b64(b"not a group info")})).await), "mailbox.stale-epoch");
    // of this epoch, with another tree: the laptop made a commit of its own from the epoch before, which no hub ordered
    commits::build(&w.laptop.mls, &mut w.l, Change::Update).unwrap();
    w.l.merge_pending_commit(w.laptop.mls.provider()).unwrap();
    assert_eq!(w.l.epoch().as_u64(), epoch);
    let of_other_tree = group_info(&w.laptop, &w.l);
    assert_eq!(said(&deposit(&mut w.laptop, &hub, &gid, "group-info", json!({"mls": of_other_tree})).await), "policy.blocked");
    // the group as the hub has it, signed by another member's device than the one that deposits it
    let alices = group_info(&w.alice, &w.a);
    assert_eq!(said(&deposit(&mut w.phone, &hub, &gid, "group-info", json!({"mls": alices})).await), "policy.blocked");

    // what the hub keeps and hands on is what it was
    assert_eq!(handed_on(&mut w.alice, &hub, &gid).await, kept, "no refused GroupInfo was kept");

    // a true one replaces it
    let true_one = group_info(&w.phone, &w.p);
    assert_ne!(Some(&true_one), kept.as_ref());
    assert_eq!(said(&deposit(&mut w.phone, &hub, &gid, "group-info", json!({"mls": true_one})).await), "accepted");
    assert!(hands_on(&mut w.alice, &hub, &gid, &true_one).await);

    // and the hub's view is the group's: the next commit is ordered
    let built = commits::build(&w.phone.mls, &mut w.p, Change::Update).unwrap();
    let next = deposit(&mut w.phone, &hub, &gid, "handshake", built.fields(&[])).await;
    assert_eq!((said(&next).as_str(), next["seq"].as_i64()), ("accepted", Some(3)), "{next}");
    drop(w.server);
    let _ = std::fs::remove_dir_all(&w.dir);
}

#[tokio::test]
async fn the_first_group_info_of_a_group_is_of_the_group_the_deposit_names() {
    let mut w = world("first").await;
    let hub = w.hub.clone();
    let other = w.phone.mls.create_group(b"a-group-of-the-phone", &serde_json::to_vec(&json!({"conversation": "01K742SG00XZRF7H1Z8WN9CGAD",
        "kind": "group", "hub": {"did": hub, "uri": "wss://mailbox.invalid/dsip"}, "successor_of": null})).unwrap()).unwrap();
    let of_other = group_info(&w.phone, &other);
    // under another name the hub does not host it; under its own it does
    let named = b64(b"some-other-name");
    assert_eq!(said(&deposit(&mut w.phone, &hub, &named, "group-info", json!({"mls": of_other})).await), "mailbox.unknown-group");
    assert_eq!(said(&deposit(&mut w.phone, &hub, &named, "handshake", json!({"mls": of_other})).await), "mailbox.unknown-group", "nothing is hosted under that name");
    assert_eq!(said(&deposit(&mut w.phone, &hub, &b64(b"a-group-of-the-phone"), "group-info", json!({"mls": of_other})).await), "accepted");
    drop(w.server);
    let _ = std::fs::remove_dir_all(&w.dir);
}

#[tokio::test]
async fn a_refused_commit_changes_nothing_and_the_next_commit_for_the_epoch_is_ordered() {
    let mut w = world("commits").await;
    let (hub, gid) = (w.hub.clone(), w.gid.clone());
    let kept = handed_on(&mut w.alice, &hub, &gid).await;
    let epoch = w.a.epoch().as_u64();

    // Alice removes one of Bob's two devices: valid MLS, refused under M§7.3 (a member removes another identity whole)
    let laptop_leaf = commits::device_leaves(&w.a, &w.laptop.key.did());
    assert_eq!(laptop_leaf.len(), 1);
    let built = commits::build(&w.alice.mls, &mut w.a, Change::Remove(&laptop_leaf)).unwrap();
    let refused = built.fields(&[]);
    assert_eq!(said(&deposit(&mut w.alice, &hub, &gid, "handshake", refused.clone()).await), "policy.blocked");
    w.a.clear_pending_commit(w.alice.mls.provider().storage()).unwrap();
    // deposited again it is refused again, for the same reason: the hub is still at that epoch
    let again = deposit(&mut w.alice, &hub, &gid, "handshake", refused).await;
    assert_eq!(said(&again), "policy.blocked", "{again}");

    // a valid commit for the same epoch, by another member, is ordered
    assert_eq!(w.p.epoch().as_u64(), epoch);
    let built = commits::build(&w.phone.mls, &mut w.p, Change::Update).unwrap();
    let ordered = deposit(&mut w.phone, &hub, &gid, "handshake", built.fields(&[])).await;
    assert_eq!((said(&ordered).as_str(), ordered["seq"].as_i64()), ("accepted", Some(2)), "{ordered}");
    w.p.merge_pending_commit(w.phone.mls.provider()).unwrap();
    follow(&w.alice, &mut w.a, &built.commit);
    follow(&w.laptop, &mut w.l, &built.commit);

    // the laptop is still a member at the hub: its GroupInfo of the new epoch is taken, and a commit of Alice's that
    // was built on the refused one's epoch is one epoch late
    assert_eq!(handed_on(&mut w.alice, &hub, &gid).await, kept, "the refused commit and what followed changed no GroupInfo");
    let of_now = group_info(&w.laptop, &w.l);
    assert_eq!(said(&deposit(&mut w.laptop, &hub, &gid, "group-info", json!({"mls": of_now})).await), "accepted");
    assert!(hands_on(&mut w.alice, &hub, &gid, &of_now).await);
    let built = commits::build(&w.alice.mls, &mut w.a, Change::Update).unwrap();
    let third = deposit(&mut w.alice, &hub, &gid, "handshake", built.fields(&[])).await;
    assert_eq!((said(&third).as_str(), third["seq"].as_i64()), ("accepted", Some(3)), "{third}");
    drop(w.server);
    let _ = std::fs::remove_dir_all(&w.dir);
}

/// The fields of `built`'s handshake deposit, with `group_info` carried on it.
fn carrying(built: &commits::Built, group_info: &str) -> Value {
    let mut fields = built.fields(&[]);
    fields["group_info"] = json!(group_info);
    fields
}

#[tokio::test]
async fn a_commit_carrying_a_group_info_of_the_epoch_before_is_refused_and_ordered_without_it() {
    let mut w = world("carried-stale").await;
    let (hub, gid) = (w.hub.clone(), w.gid.clone());
    let kept = handed_on(&mut w.alice, &hub, &gid).await;

    // the phone's GroupInfo of this epoch, on its commit that leaves it
    let of_this_epoch = group_info(&w.phone, &w.p);
    let built = commits::build(&w.phone.mls, &mut w.p, Change::Update).unwrap();
    let refused = deposit(&mut w.phone, &hub, &gid, "handshake", carrying(&built, &of_this_epoch)).await;
    assert_eq!(said(&refused), "policy.blocked", "{refused}");
    // bytes that are no GroupInfo, likewise
    let refused = deposit(&mut w.phone, &hub, &gid, "handshake", carrying(&built, &b64(b"not a group info"))).await;
    assert_eq!(said(&refused), "policy.blocked", "{refused}");
    assert_eq!(handed_on(&mut w.alice, &hub, &gid).await, kept, "the GroupInfo of a refused commit was not kept");

    // the hub is as it was: the same commit, without the GroupInfo, is ordered
    let ordered = deposit(&mut w.phone, &hub, &gid, "handshake", built.fields(&[])).await;
    assert_eq!((said(&ordered).as_str(), ordered["seq"].as_i64()), ("accepted", Some(2)), "{ordered}");
    w.p.merge_pending_commit(w.phone.mls.provider()).unwrap();
    assert_eq!(handed_on(&mut w.alice, &hub, &gid).await, kept);
    // and its view is the group's after that commit: the phone's GroupInfo of the new epoch is taken
    let of_now = group_info(&w.phone, &w.p);
    assert_eq!(said(&deposit(&mut w.phone, &hub, &gid, "group-info", json!({"mls": of_now})).await), "accepted");
    drop(w.server);
    let _ = std::fs::remove_dir_all(&w.dir);
}

#[tokio::test]
async fn a_commit_carrying_the_group_info_it_leaves_is_ordered_and_the_group_info_kept_and_handed_on() {
    let mut w = world("carried").await;
    let (hub, gid) = (w.hub.clone(), w.gid.clone());
    let kept = handed_on(&mut w.alice, &hub, &gid).await;

    // the phone commits and sends the GroupInfo of the epoch its commit leaves, signed by its leaf, on the commit
    let built = commits::build(&w.phone.mls, &mut w.p, Change::Update).unwrap();
    w.p.merge_pending_commit(w.phone.mls.provider()).unwrap();
    let carried = group_info(&w.phone, &w.p);
    assert_ne!(Some(&carried), kept.as_ref());
    // carried by another member's device than the one whose leaf signed it, the commit is not ordered
    follow(&w.laptop, &mut w.l, &built.commit);
    let laptops = group_info(&w.laptop, &w.l);
    let refused = deposit(&mut w.phone, &hub, &gid, "handshake", carrying(&built, &laptops)).await;
    assert_eq!(said(&refused), "policy.blocked", "{refused}");
    assert_eq!(handed_on(&mut w.alice, &hub, &gid).await, kept);

    let ordered = deposit(&mut w.phone, &hub, &gid, "handshake", carrying(&built, &carried)).await;
    assert_eq!((said(&ordered).as_str(), ordered["seq"].as_i64()), ("accepted", Some(2)), "{ordered}");
    // the hub's latest GroupInfo is the carried one, and it reached a member's mailbox with no `group-info` deposit
    assert!(hands_on(&mut w.alice, &hub, &gid, &carried).await, "the carried GroupInfo was handed on");

    // the hub's view is the group's: the next commit is ordered
    follow(&w.alice, &mut w.a, &built.commit);
    let built = commits::build(&w.alice.mls, &mut w.a, Change::Update).unwrap();
    let next = deposit(&mut w.alice, &hub, &gid, "handshake", built.fields(&[])).await;
    assert_eq!((said(&next).as_str(), next["seq"].as_i64()), ("accepted", Some(3)), "{next}");
    // a commit without a GroupInfo leaves the one the hub keeps as it was
    assert_eq!(handed_on(&mut w.alice, &hub, &gid).await.as_deref(), Some(carried.as_str()));
    drop(w.server);
    let _ = std::fs::remove_dir_all(&w.dir);
}
