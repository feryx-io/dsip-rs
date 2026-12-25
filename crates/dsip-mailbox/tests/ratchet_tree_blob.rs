//! The ratchet tree by blob, end to end: real mailboxes, their HTTPS blob endpoints, and devices on real MLS. A
//! group grows until its Welcome and its GroupInfo would pass `MAX_MLS_BYTES` with the ratchet tree inline. From
//! then on the committer's device uploads the tree to its mailbox and its deposits name it; the hub copies the
//! reference onto the welcome it forwards, the member's mailbox hands it over with the item, and the new member
//! fetches the tree, checks it and joins. A device that lost its state joins again by external commit from a
//! GroupInfo whose tree is a blob, and a hub the group moves to is bootstrapped from one, fetching the tree from the
//! committer's mailbox. A small group goes on carrying its tree inline.
//!
//! Spec: M§6.4 (2.0, spec-gap 209), M§5.2 (the class table: `ratchet_tree_blob`), M§5.4 (the item carries it
//! unchanged), M§5.6 (the upload), M§6.5 rule 6 and M§7.4 (the hub's GroupInfo), M§6.8 (the external join).

use std::collections::BTreeMap;
use std::time::Duration;

use serde_json::{json, Value};

use dsip_mailbox::{MailboxConfig, MailboxServer};
use dsip_messaging_device::{Event, MemoryStore, Ui};
use dsip_messenger::{Config, Engine, Host, Messenger, Output};
use dsip_transport::hints::{HintsClient, Published};
use dsip_transport::identity::Identity;
use dsip_transport::now_s;

/// A mailbox serving any identity that enrols, on 127.0.0.1 under the shared test certificate.
async fn mailbox(dir: &std::path::Path, name: &str, tls: &tokio_rustls::TlsAcceptor, hints: &str) -> (String, String) {
    let tcp = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let uri = format!("wss://127.0.0.1:{}/dsip", tcp.local_addr().unwrap().port());
    let mut cfg = MailboxConfig::new(dir.join(name), format!("{}/blobs", uri.replace("wss://", "https://").trim_end_matches("/dsip")));
    cfg.serve_any = Some(16);
    cfg.hints_nodes = vec![hints.to_string()];
    cfg.ca = Some(dir.join("cert.pem"));
    let server = MailboxServer::open(cfg).unwrap();
    server.spawn_tasks();
    let did = server.did().to_string();
    let acceptor = tls.clone();
    tokio::spawn(async move { server.serve_tls(tcp, acceptor).await });
    (did, uri)
}

// The facade's futures are large and a test thread's stack is small: every one awaited here is boxed.

/// What a test device hears.
#[derive(Default)]
struct Ears {
    joined: Vec<String>,
    /// Groups joined by external commit.
    rejoined: Vec<String>,
    texts: Vec<String>,
    /// Groups whose welcome waited for its ratchet tree.
    tree_wanted: Vec<String>,
    /// The epochs commits of others moved a group to, and the hubs groups moved to.
    epochs: Vec<u64>,
    moved: Vec<String>,
    /// Groups this device did not join by external commit, and the code (M§6.8).
    refused: Vec<(String, String)>,
    /// Why items could not be processed.
    unprocessable: Vec<String>,
    other: Vec<String>,
}

impl Host<MemoryStore> for Ears {
    async fn output(&mut self, _engine: &Engine<MemoryStore>, out: Output) {
        match out {
            Output::Event(Event::Ui(Ui::Joined { group, external: Some(true), .. })) => self.rejoined.push(group),
            Output::Event(Event::Ui(Ui::Joined { group, .. })) => self.joined.push(group),
            Output::Event(Event::Ui(Ui::JoinRefused { group, code })) => self.refused.push((group, code)),
            Output::Event(Event::Ui(Ui::TreeWanted { group, .. })) => self.tree_wanted.push(group),
            Output::Event(Event::Ui(Ui::Epoch { epoch, .. })) => self.epochs.push(epoch),
            Output::Event(Event::Ui(Ui::HubMoved { hub, .. })) => self.moved.push(hub),
            Output::Event(Event::Ui(Ui::Unprocessable { why, .. })) => self.unprocessable.push(why),
            Output::Event(Event::Ui(Ui::Message { object, .. })) if object["kind"] == "text" => {
                self.texts.push(object["text"].as_str().unwrap_or("").to_string())
            }
            other => self.other.push(format!("{other:?}").chars().take(240).collect()),
        }
    }
}

type Device = (Messenger<MemoryStore>, Ears, String);

/// The device in `dir/name` (made there when new) bound to its mailbox with a fresh engine, its KeyPackages uploaded,
/// its hint published, syncing live.
async fn device(dir: &std::path::Path, name: &str, mailbox: &(String, String), hints: &str) -> Device {
    let at = dir.join(name);
    let id = if at.join("device.key").exists() { Identity::load(&at).unwrap() } else { Identity::init(&at, name, None, None).unwrap() };
    let identity = id.meta.identity.clone();
    let now = now_s();
    let engine_identity = dsip_messenger::engine_identity(&identity, &id.device, id.identity_key().unwrap(), &id.delegation, name);
    let engine = Engine::open(&engine_identity, &mailbox.0, &mailbox.1, MemoryStore::default(), &Value::Null, now as f64).unwrap();
    let cfg = Config { identity: identity.clone(), device: id.device.clone(), delegation: id.delegation.clone(), mailbox: mailbox.clone(),
                       resolver_files: vec![], ca: Some(dir.join("cert.pem")), media_dir: at.join("media"), host_key: "test".into() };
    let pem = std::fs::read(dir.join("cert.pem")).unwrap();
    let mut mx = Messenger::new(engine, cfg, vec![]).unwrap().with_hints(HintsClient::new(vec![hints.into()], Some(&pem)).unwrap())
        .with_downloads(dsip_messenger::Downloads { addresses: dsip_transport::Addresses::Any, ..Default::default() }).unwrap();
    let mut ears = Ears::default();
    Box::pin(mx.connect(&mut ears)).await.unwrap();
    let frame = mx.engine_mut().key_packages_frame(2, now as f64).unwrap();
    Box::pin(mx.send_frame(&mut ears, &frame)).await.unwrap();
    Box::pin(mx.settle(&mut ears)).await;
    Box::pin(mx.sync(&mut ears, true)).await.unwrap();
    Box::pin(mx.settle(&mut ears)).await;
    let advertised = dsip_transport::hints::endpoints(None, Some((&mailbox.0, &mailbox.1)));
    let hint = dsip_transport::hints::reachability(&identity, &id.device, &id.delegation, &advertised, now, 3600);
    let published = HintsClient::new(vec![hints.into()], None).unwrap().publish(&hint).await;
    assert!(matches!(published[0].1, Published::Accepted { .. }), "{published:?}");
    (mx, ears, identity)
}

/// Pump `d` until `done` holds of what it heard.
async fn pump(d: &mut Device, what: &str, done: impl Fn(&Ears) -> bool) {
    pump_engine(d, what, |_, ears| done(ears)).await
}

/// Pump `d` until `done` holds of its engine and what it heard.
async fn pump_engine(d: &mut Device, what: &str, done: impl Fn(&Engine<MemoryStore>, &Ears) -> bool) {
    let (mx, ears, _) = d;
    tokio::time::timeout(Duration::from_secs(60), async {
        while !done(mx.engine(), ears) {
            tokio::select! {
                Some(frame) = mx.recv() => Box::pin(mx.received(ears, frame)).await,
                _ = tokio::time::sleep(Duration::from_millis(200)) => Box::pin(mx.tick(ears)).await,
            }
            Box::pin(mx.settle(ears)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("{what}: joined {:?}, rejoined {:?}, texts {:?}, other {:#?}", ears.joined, ears.rejoined, ears.texts, ears.other));
}

/// `alice` holds `peer`'s grant (M§14.2) and its `key-packages` answer.
async fn key_packages(alice: &mut Device, peer: &mut Device) -> Value {
    let now = now_s() as f64;
    let grant = peer.0.engine_mut().grant(&alice.2.clone(), None, now);
    let mut held: BTreeMap<String, String> = alice.0.engine().state()["grants_held"].as_object().into_iter().flatten()
        .map(|(k, v)| (k.clone(), v.as_str().unwrap_or("").to_string())).collect();
    held.insert(peer.2.clone(), grant);
    alice.0.engine_mut().set_grants(&held);
    let (mx, ears, _) = alice;
    let answer = Box::pin(mx.fetch_key_packages(ears, &peer.2, None)).await.unwrap();
    mx.engine_mut().key_package_devices(&peer.2, &answer, now).unwrap();
    answer
}

/// Send `frames` from `d` and wait for every answer.
async fn send(d: &mut Device, frames: &[String]) {
    let (mx, ears, _) = d;
    Box::pin(mx.send_frames(ears, frames)).await.unwrap();
    Box::pin(mx.settle(ears)).await;
    assert!(mx.engine().settled(), "every deposit answered: {:#?}", ears.other);
}

/// The group a creation registers (M§6.6).
fn group_of(frames: &[String]) -> String {
    frames.first().and_then(|f| dsip_core::envelope::Envelope::from_frame(f).ok()).and_then(|e| dsip_mailbox::wire::payload_of(&e))
        .and_then(|p| p["groups"][0]["group"].as_str().map(String::from)).expect("a group")
}

async fn say(d: &mut Device, group: &str, text: &str) {
    let now = now_s() as f64;
    let frame = d.0.engine_mut().send_text(group, text, now).unwrap();
    send(d, &[frame]).await;
}

/// The blobs a mailbox holds.
fn blobs(dir: &std::path::Path, mailbox: &str) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(dir.join(mailbox).join("blobs")).into_iter().flatten().flatten()
        .map(|e| e.file_name().to_string_lossy().into_owned()).filter(|n| n.len() == 64).collect();
    names.sort();
    names
}

/// Wait until `mailbox` holds the blob `sha`: a member mailbox replicates a ratchet tree as it does a manifest blob
/// (M§8.4; 2.0, spec-gap 210).
async fn replicated(dir: &std::path::Path, mailbox: &str, sha: &str) {
    for _ in 0..200 {
        if blobs(dir, mailbox).iter().any(|b| b == sha) {
            return;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    panic!("{mailbox} never replicated the ratchet tree {sha}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_group_past_the_inline_limit_sends_its_ratchet_tree_by_blob() {
    let dir = std::env::temp_dir().join(format!("dsip-tree-blob-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let (cert, key) = dsip_transport::tls::ensure_self_signed(&dir, &["127.0.0.1".into(), "localhost".into()]).unwrap();
    let tls = dsip_transport::tls::acceptor(&cert, &key).unwrap();
    let hints = dsip_testkit::hints_node().await;
    let a_box = mailbox(&dir, "mailbox-a", &tls, &hints).await;
    let b_box = mailbox(&dir, "mailbox-b", &tls, &hints).await;
    let mut alice = Box::pin(device(&dir, "alice", &a_box, &hints)).await;

    // --- a small group: the tree goes inline, as before, and nothing is uploaded
    let mut bob = Box::pin(device(&dir, "bob", &b_box, &hints)).await;
    let answer = Box::pin(key_packages(&mut alice, &mut bob)).await;
    let frames = alice.0.engine_mut().create_direct(&bob.2, &answer, None, now_s() as f64).unwrap();
    let direct = group_of(&frames);
    Box::pin(send(&mut alice, &frames)).await;
    Box::pin(pump(&mut bob, "Bob joins the direct conversation", |e| e.joined.contains(&direct))).await;
    assert!(bob.1.tree_wanted.is_empty(), "a two-leaf Welcome carries its tree");
    assert!(blobs(&dir, "mailbox-a").is_empty() && alice.0.engine().tree_uploads().is_empty(), "nothing was uploaded");

    // --- a group created with six others at once. A commit carries the KeyPackage of each device it adds, and its
    // deposit their grants, so one commit cannot add them all: the device adds what fits and commits again for the
    // rest (M§7.2 "What one commit can add"; 2.0, spec-gap 212). Every member joins.
    let mut members = vec![];
    for i in 0..6 {
        members.push(Box::pin(device(&dir, &format!("member-{i}"), &a_box, &hints)).await);
    }
    let mut targets = BTreeMap::new();
    for m in members.iter_mut() {
        targets.insert(m.2.clone(), Box::pin(key_packages(&mut alice, m)).await);
    }
    let frames = alice.0.engine_mut().create_group(&targets, None, now_s() as f64).unwrap();
    let group = group_of(&frames);
    Box::pin(send(&mut alice, &frames)).await;
    let made = alice.0.engine().conversations(now_s() as f64).into_iter().find(|c| c.group == group).unwrap();
    assert_eq!(made.members.len(), 7, "all six were added");
    assert!(made.epoch > 1, "over more than one commit: epoch {}", made.epoch);
    for (i, m) in members.iter_mut().enumerate() {
        Box::pin(pump(m, &format!("member {i} joins"), |e| e.joined.contains(&group))).await;
    }

    // --- the eighth leaf, at another mailbox: the Welcome leaves its tree out and the tree is a blob at Alice's
    // mailbox; her hub copies the reference onto the welcome, Nina's mailbox hands it over, her device fetches it
    let before = blobs(&dir, "mailbox-a");
    let mut nina = Box::pin(device(&dir, "nina", &b_box, &hints)).await;
    let answer = Box::pin(key_packages(&mut alice, &mut nina)).await;
    let frame = alice.0.engine_mut().add_member(&group, &nina.2, &answer, now_s() as f64).unwrap();
    let deposit = dsip_mailbox::wire::payload_of(&dsip_core::envelope::Envelope::from_frame(&frame).unwrap()).unwrap();
    let blob = deposit["ratchet_tree_blob"].clone();
    assert!(blob["sha256"].is_string(), "eight leaves: the commit's deposit names the tree: {:?}", deposit.as_object().map(|o| o.keys().collect::<Vec<_>>()));
    assert_eq!(blob["uri"], json!(format!("{}/blobs/{}", a_box.1.replace("wss://", "https://").trim_end_matches("/dsip"), blob["sha256"].as_str().unwrap())));
    assert_eq!(alice.0.engine().tree_uploads().len(), 1, "the host is asked to upload it");
    Box::pin(send(&mut alice, &[frame])).await;
    assert!(alice.0.engine().tree_uploads().is_empty());
    let stored = blobs(&dir, "mailbox-a");
    assert!(stored.contains(&blob["sha256"].as_str().unwrap().to_string()) && stored.len() > before.len(), "the tree is a blob at Alice's mailbox");
    assert_eq!(std::fs::metadata(dir.join("mailbox-a/blobs").join(blob["sha256"].as_str().unwrap())).unwrap().len(), blob["size"].as_u64().unwrap());
    Box::pin(pump(&mut nina, "Nina joins from a welcome whose tree came by blob", |e| e.joined.contains(&group))).await;
    assert_eq!(nina.1.tree_wanted, vec![group.clone()], "her welcome named the tree; she fetched it");
    // her mailbox replicated the tree, so a device of hers need not go to Alice's mailbox for it (spec-gap 210)
    replicated(&dir, "mailbox-b", blob["sha256"].as_str().unwrap()).await;
    assert_eq!(nina.0.engine().conversations(now_s() as f64).into_iter().find(|c| c.group == group).unwrap().members.len(), 8);

    // she reads what the group says, and so does a member who followed the commits
    Box::pin(say(&mut alice, &group, "eight of us")).await;
    Box::pin(pump(&mut nina, "Nina reads the group", |e| e.texts.contains(&"eight of us".to_string()))).await;
    Box::pin(pump(&mut members[0], "member 0 reads the group", |e| e.texts.contains(&"eight of us".to_string()))).await;

    // --- a device joins by external commit from what its identity knows of the group (M§6.8; 2.0, spec-gap 220), so
    // member 1 has a second device: in its personal group, and in the group, where it is the ninth leaf
    let me = members[1].2.clone();
    let frames = members[1].0.engine_mut().create_personal(now_s() as f64).unwrap();
    Box::pin(send(&mut members[1], &frames)).await;
    let personal = members[1].0.engine_mut().personal().unwrap();
    let tablet_did = Identity::init(&dir.join("member-1-tablet"), "member-1-tablet", None, Some(&dir.join("member-1"))).unwrap().device.did();
    let mut tablet = Box::pin(device(&dir, "member-1-tablet", &a_box, &hints)).await;
    for gid in [&personal, &group] {
        let (mx, ears, _) = &mut members[1];
        let answer = Box::pin(mx.fetch_key_packages(ears, &me, None)).await.unwrap();
        let frame = mx.engine_mut().add_device(gid, &tablet_did, &answer, now_s() as f64).unwrap();
        Box::pin(send(&mut members[1], &[frame])).await;
        Box::pin(pump(&mut tablet, "member 1's second device joins", |e| e.joined.contains(gid))).await;
    }

    // --- member 1's first device lost its state: it joins again by external commit (M§6.8) from the GroupInfo its
    // mailbox holds, whose tree is a blob too
    let lost = members.remove(1);
    drop(lost);
    let mut again = Box::pin(device(&dir, "member-1", &a_box, &hints)).await;
    Box::pin(pump_engine(&mut again, "the GroupInfo is delivered", |engine, _| {
        [&group, &personal].iter().all(|g| engine.available().iter().any(|a| &a.group == *g))
    })).await;
    assert!(again.0.engine().state()["group_info_tree"][&group]["sha256"].is_string(), "the GroupInfo came without its tree");
    // it holds nothing of the group and no record of it: the group is not joined, the personal group is (M§12.3)
    // (the GroupInfo is read with its tree, which is fetched first)
    let waits = again.0.engine_mut().external_join(&group, now_s() as f64).unwrap();
    assert!(waits.is_empty() && again.0.engine().tree_fetches().len() == 1, "{waits:?}");
    Box::pin(pump(&mut again, "the device is told it cannot join the group", |e| !e.refused.is_empty())).await;
    assert_eq!(again.1.refused, vec![(group.clone(), "external-join-from-unknown-group".to_string())]);
    assert!(again.1.rejoined.is_empty() && again.0.engine().settled());
    let out = again.0.engine_mut().external_join(&personal, now_s() as f64).unwrap();
    {
        let (mx, ears, _) = &mut again;
        Box::pin(mx.handle(ears, out)).await.unwrap();
    }
    Box::pin(pump(&mut again, "the device joins its personal group by external commit", |e| e.rejoined.contains(&personal))).await;
    // its sibling sees it join and says what it knows of the group
    Box::pin(pump(&mut tablet, "the second device follows the join", |e| !e.epochs.is_empty())).await;
    Box::pin(pump_engine(&mut again, "the record of the group arrives", |engine, _| engine.available().iter().any(|a| a.group == group && a.known))).await;
    let frames = again.0.engine_mut().external_join(&group, now_s() as f64).unwrap();
    assert!(frames.is_empty(), "the commit waits for the tree");
    assert_eq!(again.0.engine().tree_fetches().len(), 1);
    Box::pin(pump(&mut again, "the device joins again by external commit", |e| e.rejoined.contains(&group))).await;
    let epoch = again.0.engine().conversations(now_s() as f64).into_iter().find(|c| c.group == group).unwrap().epoch;
    Box::pin(pump(&mut alice, "Alice follows the external join", |e| e.epochs.contains(&epoch))).await;
    Box::pin(say(&mut alice, &group, "welcome back")).await;
    Box::pin(pump(&mut again, "the rejoined device reads the group", |e| e.texts.contains(&"welcome back".to_string()))).await;

    // --- a blob that is not the tree its reference names is never given to MLS: her mailbox, which replicated the
    // tree, and Alice's both serve other bytes under the tree's name, and the new member's device refuses them
    let mut olga = Box::pin(device(&dir, "olga", &b_box, &hints)).await;
    let answer = Box::pin(key_packages(&mut alice, &mut olga)).await;
    let frame = alice.0.engine_mut().add_member(&group, &olga.2, &answer, now_s() as f64).unwrap();
    let deposit = dsip_mailbox::wire::payload_of(&dsip_core::envelope::Envelope::from_frame(&frame).unwrap()).unwrap();
    let sha = deposit["ratchet_tree_blob"]["sha256"].as_str().expect("by blob").to_string();
    Box::pin(send(&mut alice, &[frame])).await;
    replicated(&dir, "mailbox-b", &sha).await;
    for mailbox in ["mailbox-a", "mailbox-b"] {
        let at = dir.join(mailbox).join("blobs").join(&sha);
        let mut other = std::fs::read(&at).unwrap();
        let middle = other.len() / 2;
        other[middle] ^= 1;
        std::fs::write(&at, &other).unwrap();
    }
    Box::pin(pump(&mut olga, "Olga's device refuses a tree that is not the reference's", |e| !e.unprocessable.is_empty())).await;
    assert!(olga.1.unprocessable[0].contains("mismatch"), "{:?}", olga.1.unprocessable);
    assert!(olga.1.joined.is_empty() && olga.0.engine().tree_fetches().is_empty() && olga.1.tree_wanted == vec![group.clone()]);

    // --- a tree larger than the host takes is not asked for, and the welcome that needs it is given up
    let mut petra = Box::pin(device(&dir, "petra", &b_box, &hints)).await;
    petra.0 = petra.0.with_downloads(dsip_messenger::Downloads { addresses: dsip_transport::Addresses::Any, max_tree_bytes: 1000, ..Default::default() }).unwrap();
    let answer = Box::pin(key_packages(&mut alice, &mut petra)).await;
    let frame = alice.0.engine_mut().add_member(&group, &petra.2, &answer, now_s() as f64).unwrap();
    Box::pin(send(&mut alice, &[frame])).await;
    Box::pin(pump(&mut petra, "Petra's device gives up a tree that is too large", |e| !e.unprocessable.is_empty())).await;
    assert!(petra.1.unprocessable[0].contains("too-large"), "{:?}", petra.1.unprocessable);
    assert!(petra.1.joined.is_empty() && petra.0.engine().tree_fetches().is_empty());

    // --- the group moves to the other mailbox (M§7.4): the new hub is bootstrapped from a GroupInfo without its tree,
    // which it fetches from Alice's mailbox
    Box::pin(pump(&mut nina, "Nina follows the external join", |e| e.epochs.contains(&epoch))).await;
    let frame = alice.0.engine_mut().move_hub_to(&group, &b_box.0, &b_box.1, now_s() as f64).unwrap();
    Box::pin(send(&mut alice, &[frame])).await;
    assert_eq!(alice.0.engine().conversations(now_s() as f64).into_iter().find(|c| c.group == group).unwrap().hub.did, b_box.0);
    Box::pin(pump(&mut nina, "Nina follows the move", |e| e.moved.contains(&b_box.0))).await;
    Box::pin(say(&mut alice, &group, "at the new hub")).await;
    Box::pin(pump(&mut nina, "Nina reads what the new hub ordered", |e| e.texts.contains(&"at the new hub".to_string()))).await;
    let _ = std::fs::remove_dir_all(&dir);
}
