//! Messaging between two `did:dsip` identities, each with its own mailbox, found through reachability hints alone: no
//! DID documents anywhere. Each device enrols at its mailbox (spec-gap 115) and publishes a hint naming it on a hints
//! node (DHT Hints Profile §10); Alice's device finds Bob's mailbox through Bob's hint to fetch his KeyPackages, her
//! mailbox (the conversation's hub) finds it the same way to fan the welcome out, and her text reaches Bob.
//!
//! Spec: M§4.2 (a mailbox found through a hint, for an identity with no document), §8.1 rule 6, §8.3 (the winning
//! record), M§5.5, M§7.2, M§14.2 (the grant Bob gave Alice), DHT Hints Profile §2, §10.

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::{json, Value};

use dsip_mailbox::{MailboxConfig, MailboxServer};
use dsip_messaging_device::{Event, MemoryStore, Ui};
use dsip_messenger::{Config, Engine, Host, Messenger, Output};
use dsip_transport::hints::{HintsClient, Published};
use dsip_transport::identity::Identity;
use dsip_transport::now_s;

/// A hints node's HTTP API, reduced to what this test needs (`dsip_testkit::hints`): the latest frame per subject
/// and the credential bundles posted to it. A real node verifies what it stores; here every reader verifies (§8.3),
/// which is what the test is about.
async fn hints_node() -> String {
    dsip_testkit::hints_node().await
}

/// The node, and what it holds by subject: a test takes a hint away as its expiry would.
async fn hints_node_holding() -> (String, Arc<Mutex<HashMap<String, String>>>) {
    dsip_testkit::hints_node_holding().await
}

/// A mailbox serving any identity that enrols, on 127.0.0.1 under the shared test certificate, finding other
/// identities' mailboxes through `hints`.
async fn mailbox(dir: &std::path::Path, name: &str, tls: &tokio_rustls::TlsAcceptor, hints: &str) -> (String, String) {
    mailbox_and_server(dir, name, tls, hints).await.0
}

/// [`mailbox`], and the server, for what its operator does.
async fn mailbox_and_server(dir: &std::path::Path, name: &str, tls: &tokio_rustls::TlsAcceptor, hints: &str) -> ((String, String), MailboxServer) {
    let tcp = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let uri = format!("wss://127.0.0.1:{}/dsip", tcp.local_addr().unwrap().port());
    let mut cfg = MailboxConfig::new(dir.join(name), format!("{}/blobs", uri.replace("wss://", "https://").trim_end_matches("/dsip")));
    cfg.serve_any = Some(4);
    cfg.hints_nodes = vec![hints.to_string()];
    cfg.ca = Some(dir.join("cert.pem"));
    // a waker (W§4.4): it keeps hint schedules (W§4.5); no test here has it wake anything
    let wake_client = dsip_transport::wake::WakeClient::new(Arc::new(dsip_core::did::StaticResolver::default()));
    cfg.wake = Some(dsip_transport::waker::WakeConfig { client: wake_client, gateways: None, store: None });
    let server = MailboxServer::open(cfg).unwrap();
    server.spawn_tasks();
    let did = server.did().to_string();
    let acceptor = tls.clone();
    let serving = server.clone();
    tokio::spawn(async move { serving.serve_tls(tcp, acceptor).await });
    ((did, uri), server)
}

/// What a test device hears.
#[derive(Default)]
struct Ears {
    joined: Vec<String>,
    texts: Vec<(String, String)>,
    /// Everything else, to show when a step does not come.
    other: Vec<String>,
}

impl Host<MemoryStore> for Ears {
    async fn output(&mut self, _engine: &Engine<MemoryStore>, out: Output) {
        match out {
            Output::Event(Event::Ui(Ui::Joined { group, .. })) => self.joined.push(group),
            Output::Event(Event::Ui(Ui::Message { from, object, .. })) if object["kind"] == "text" => {
                self.texts.push((from, object["text"].as_str().unwrap_or("").to_string()))
            }
            other => self.other.push(format!("{other:?}").chars().take(300).collect()),
        }
    }
}

/// A `did:key` device bound to its mailbox, with KeyPackages uploaded, its hint published, syncing live.
async fn device(dir: &std::path::Path, name: &str, mailbox: (String, String), hints: &str) -> (Messenger<MemoryStore>, Ears, String) {
    let (mx, ears, identity, _) = device_and_keys(dir, name, mailbox, hints).await;
    (mx, ears, identity)
}

/// [`device`], and the keys it signs its hints with.
async fn device_and_keys(dir: &std::path::Path, name: &str, mailbox: (String, String), hints: &str) -> (Messenger<MemoryStore>, Ears, String, Identity) {
    let id = Identity::init(&dir.join(name), name, None, None).unwrap();
    let identity = id.meta.identity.clone();
    let now = now_s();
    let engine_identity = dsip_messenger::engine_identity(&identity, &id.device, id.identity_key().unwrap(), &id.delegation, name);
    let engine = Engine::open(&engine_identity, &mailbox.0, &mailbox.1, MemoryStore::default(), &Value::Null, now as f64).unwrap();
    let cfg = Config { identity: identity.clone(), device: id.device.clone(), delegation: id.delegation.clone(), mailbox: mailbox.clone(),
                       resolver_files: vec![], ca: Some(dir.join("cert.pem")), media_dir: dir.join(name).join("media"), host_key: "test".into() };
    let pem = std::fs::read(dir.join("cert.pem")).unwrap();
    let mut mx = Messenger::new(engine, cfg, vec![]).unwrap().with_hints(HintsClient::new(vec![hints.into()], Some(&pem)).unwrap());
    let mut ears = Ears::default();
    mx.connect(&mut ears).await.unwrap();
    let frame = mx.engine_mut().key_packages_frame(2, now as f64).unwrap();
    mx.send_frame(&mut ears, &frame).await.unwrap();
    mx.settle(&mut ears).await;
    mx.sync(&mut ears, true).await.unwrap();
    mx.settle(&mut ears).await;
    // M§4.2: a did:dsip identity's mailbox is in its hint, published once the mailbox has bound it
    let advertised = dsip_transport::hints::endpoints(None, Some((&mailbox.0, &mailbox.1)));
    let hint = dsip_transport::hints::reachability(&identity, &id.device, &id.delegation, &advertised, now, 3600);
    let published = HintsClient::new(vec![hints.into()], None).unwrap().publish(&hint).await;
    assert!(matches!(published[0].1, Published::Accepted { .. }), "{published:?}");
    (mx, ears, identity, id)
}

/// Pump `mx` until `done` holds of what it heard.
async fn pump(mx: &mut Messenger<MemoryStore>, ears: &mut Ears, what: &str, done: impl Fn(&Ears) -> bool) {
    tokio::time::timeout(Duration::from_secs(20), async {
        while !done(ears) {
            tokio::select! {
                Some(frame) = mx.recv() => mx.received(ears, frame).await,
                _ = tokio::time::sleep(Duration::from_millis(200)) => mx.tick(ears).await,
            }
            mx.settle(ears).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("{what}: joined {:?}, texts {:?}, other {:#?}", ears.joined, ears.texts, ears.other));
}

#[tokio::test(flavor = "multi_thread")]
async fn did_key_identities_message_through_mailboxes_found_by_their_hints() {
    let dir = std::env::temp_dir().join(format!("dsip-discovery-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let (cert, key) = dsip_transport::tls::ensure_self_signed(&dir, &["127.0.0.1".into(), "localhost".into()]).unwrap();
    let tls = dsip_transport::tls::acceptor(&cert, &key).unwrap();
    let hints = hints_node().await;
    let a_box = mailbox(&dir, "mailbox-a", &tls, &hints).await;
    let b_box = mailbox(&dir, "mailbox-b", &tls, &hints).await;
    let (mut alice, mut a_ears, _alice_did) = device(&dir, "alice", a_box, &hints).await;
    let (mut bob, mut b_ears, bob_did) = device(&dir, "bob", b_box.clone(), &hints).await;

    // Alice's device finds Bob's mailbox through his hint (no document holds it)
    assert_eq!(alice.discover_mailbox(&bob_did).await.unwrap(), b_box);

    // Bob lets Alice write (M§14.2), and she creates a direct conversation with him
    let now = now_s() as f64;
    let grant = bob.engine_mut().grant(&alice.config().identity.clone(), None, now);
    alice.engine_mut().set_grants(&BTreeMap::from([(bob_did.clone(), grant)]));
    let answer = alice.fetch_key_packages(&mut a_ears, &bob_did, None).await.unwrap();
    alice.engine_mut().key_package_devices(&bob_did, &answer, now).unwrap();
    let frames = alice.engine_mut().create_direct(&bob_did, &answer, None, now).unwrap();
    // the group the creation registers (M§6.6), as dsip-msg reads it
    let group = frames.first().and_then(|f| dsip_core::envelope::Envelope::from_frame(f).ok()).and_then(|e| dsip_mailbox::wire::payload_of(&e))
        .and_then(|p| p["groups"][0]["group"].as_str().map(String::from)).expect("a group");
    alice.send_frames(&mut a_ears, &frames).await.unwrap();
    alice.settle(&mut a_ears).await;
    // her mailbox, the hub, fans the welcome out to Bob's, found through the same hint
    pump(&mut bob, &mut b_ears, "Bob joins", |e| e.joined.contains(&group)).await;

    let conversation = alice.engine().conversations(now).into_iter().find(|c| c.group == group).unwrap().conversation;
    let obj = json!({"object": "content", "id": alice.engine_mut().new_id(now), "conversation": conversation, "sender": alice.config().identity,
                     "sent_at": now as i64, "purpose": "message", "kind": "text", "content_type": "text/plain", "text": "found you"});
    let sent = alice.engine_mut().send(&group, &obj, now).unwrap();
    alice.send_frame(&mut a_ears, &sent.send).await.unwrap();
    alice.settle(&mut a_ears).await;
    pump(&mut bob, &mut b_ears, "Bob reads it", |e| !e.texts.is_empty()).await;
    assert_eq!(b_ears.texts[0].1, "found you");
    let _ = std::fs::remove_dir_all(&dir);
}

/// Found on the public mailboxes: a phone asleep for more than an hour has no hint (it lives an hour, and only a
/// device re-signs it), so its own mailbox, the hub of a conversation, found no mailbox for it and stored nothing.
#[tokio::test(flavor = "multi_thread")]
async fn a_mailbox_delivers_to_an_identity_it_serves_whose_hint_has_lapsed() {
    let dir = std::env::temp_dir().join(format!("dsip-discovery-lapsed-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let (cert, key) = dsip_transport::tls::ensure_self_signed(&dir, &["127.0.0.1".into(), "localhost".into()]).unwrap();
    let tls = dsip_transport::tls::acceptor(&cert, &key).unwrap();
    let (hints, held) = hints_node_holding().await;
    // one mailbox for both: the hub of their conversation is Bob's own mailbox
    let the_box = mailbox(&dir, "mailbox", &tls, &hints).await;
    let (mut alice, mut a_ears, _alice_did) = device(&dir, "alice", the_box.clone(), &hints).await;
    let (mut bob, mut b_ears, bob_did) = device(&dir, "bob", the_box.clone(), &hints).await;

    let now = now_s() as f64;
    let grant = bob.engine_mut().grant(&alice.config().identity.clone(), None, now);
    alice.engine_mut().set_grants(&BTreeMap::from([(bob_did.clone(), grant)]));
    let answer = alice.fetch_key_packages(&mut a_ears, &bob_did, None).await.unwrap();
    alice.engine_mut().key_package_devices(&bob_did, &answer, now).unwrap();

    // Bob's hint lapses before the mailbox ever looked him up
    assert!(held.lock().unwrap().remove(&bob_did).is_some(), "Bob's hint was on the node");

    let frames = alice.engine_mut().create_direct(&bob_did, &answer, None, now).unwrap();
    let group = frames.first().and_then(|f| dsip_core::envelope::Envelope::from_frame(f).ok()).and_then(|e| dsip_mailbox::wire::payload_of(&e))
        .and_then(|p| p["groups"][0]["group"].as_str().map(String::from)).expect("a group");
    alice.send_frames(&mut a_ears, &frames).await.unwrap();
    alice.settle(&mut a_ears).await;
    pump(&mut bob, &mut b_ears, "Bob joins, with no hint of his anywhere", |e| e.joined.contains(&group)).await;
    let _ = std::fs::remove_dir_all(&dir);
}

/// The hint schedule (Wake Profile W§4.5, DSIP spec-gap 196): a device leaves the hints of the time it will sleep with
/// its mailbox, which publishes each at its time, so another mailbox still finds the identity when the device's own
/// hint has lapsed.
#[tokio::test(flavor = "multi_thread")]
async fn a_sleeping_identity_is_found_through_the_hints_its_mailbox_publishes_for_it() {
    let dir = std::env::temp_dir().join(format!("dsip-discovery-schedule-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let (cert, key) = dsip_transport::tls::ensure_self_signed(&dir, &["127.0.0.1".into(), "localhost".into()]).unwrap();
    let tls = dsip_transport::tls::acceptor(&cert, &key).unwrap();
    let (hints, held) = hints_node_holding().await;
    let a_box = mailbox(&dir, "mailbox-a", &tls, &hints).await;
    let b_box = mailbox(&dir, "mailbox-b", &tls, &hints).await;
    let (mut alice, mut a_ears, _alice_did) = device(&dir, "alice", a_box, &hints).await;
    let (mut bob, mut b_ears, bob_did, bob_id) = device_and_keys(&dir, "bob", b_box.clone(), &hints).await;
    assert!(bob.mailbox_keeps_schedules(), "the mailbox says it keeps hint schedules (W§4.4)");

    let now = now_s();
    let grant = bob.engine_mut().grant(&alice.config().identity.clone(), None, now as f64);
    alice.engine_mut().set_grants(&BTreeMap::from([(bob_did.clone(), grant)]));
    let answer = alice.fetch_key_packages(&mut a_ears, &bob_did, None).await.unwrap();
    alice.engine_mut().key_package_devices(&bob_did, &answer, now as f64).unwrap();

    // Bob leaves a schedule: a hint due in three seconds, and the next of its series
    let advertised = dsip_transport::hints::endpoints(None, Some((&b_box.0, &b_box.1)));
    let scheduled: Vec<_> = [now + 3, now + 3 + dsip_transport::hints::SCHEDULE_STEP_S]
        .into_iter()
        .map(|at| dsip_transport::hints::reachability(&bob_did, &bob_id.device, &bob_id.delegation, &advertised, at, 3600))
        .collect();
    // the schedule carries the credential bundle its hints name (W§4.5): without it the mailbox, which holds none
    // for this device, refuses the hints
    let hints: Vec<_> = scheduled.iter().map(|s| s.hint.clone()).collect();
    let bare = bob.hint_schedule(&mut b_ears, &hints, None).await.unwrap();
    assert!(matches!(&bare, dsip_transport::wake::Answer::Refused { reason, .. } if reason == "wake.schedule-invalid"), "{bare:?}");
    let left = bob.hint_schedule(&mut b_ears, &hints, Some(&scheduled[0].credentials)).await.unwrap();
    assert!(matches!(left, dsip_transport::wake::Answer::Accepted { .. }), "{left:?}");

    // a hint of another identity in Bob's schedule is refused whole (W§4.5 check 1)
    let alices = dsip_transport::hints::reachability(&alice.config().identity, &alice.config().device, &alice.config().delegation, &advertised, now + 9, 3600);
    let refused = bob.hint_schedule(&mut b_ears, std::slice::from_ref(&alices.hint), Some(&alices.credentials)).await.unwrap();
    assert!(matches!(&refused, dsip_transport::wake::Answer::Refused { reason, .. } if reason == "wake.schedule-invalid"), "{refused:?}");

    // Bob sleeps, and the hint he published himself lapses; that refusal's `replace` dropped nothing, being refused
    assert!(held.lock().unwrap().remove(&bob_did).is_some(), "Bob's own hint was on the node");
    tokio::time::timeout(Duration::from_secs(15), async {
        while !held.lock().unwrap().contains_key(&bob_did) {
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
    })
    .await
    .expect("Bob's mailbox published his scheduled hint at its time");
    let published = held.lock().unwrap().get(&bob_did).cloned().unwrap();
    assert_eq!(published, scheduled[0].frame(), "the hint Bob signed, byte for byte");

    // Alice's mailbox, the hub, finds Bob's through it
    let frames = alice.engine_mut().create_direct(&bob_did, &answer, None, now as f64).unwrap();
    let group = frames.first().and_then(|f| dsip_core::envelope::Envelope::from_frame(f).ok()).and_then(|e| dsip_mailbox::wire::payload_of(&e))
        .and_then(|p| p["groups"][0]["group"].as_str().map(String::from)).expect("a group");
    alice.send_frames(&mut a_ears, &frames).await.unwrap();
    alice.settle(&mut a_ears).await;
    pump(&mut bob, &mut b_ears, "Bob joins, found through his scheduled hint", |e| e.joined.contains(&group)).await;

    // the hints of two days take several messages, and what else Bob has to do goes in between
    let credentials = dsip_transport::hints::credentials(&bob_did, &bob_id.device, &bob_id.delegation, None);
    let ahead = dsip_transport::hints::schedule(&bob_did, &bob_id.device, &credentials, &advertised, now_s(), 60, now + 30 * 86_400, &[]);
    let mut upload = dsip_messenger::ScheduleUpload::new(&ahead, Some(&credentials));
    let messages = upload.left();
    assert!(messages > 2, "{} hints in {messages}", ahead.len());
    assert_eq!(bob.hint_schedule_part(&mut b_ears, &mut upload).await.unwrap(), None, "more to go");
    let frame = bob.engine_mut().send_text(&group, "in between", now_s() as f64).unwrap();
    bob.send_frame(&mut b_ears, &frame).await.unwrap();
    bob.settle(&mut b_ears).await;
    assert_eq!(upload.left(), messages - 1);
    let last = loop {
        if let Some(answer) = bob.hint_schedule_part(&mut b_ears, &mut upload).await.unwrap() {
            break answer;
        }
    };
    assert!(matches!(last, dsip_transport::wake::Answer::Accepted { .. }) && upload.left() == 0, "{last:?}");
    let _ = std::fs::remove_dir_all(&dir);
}

/// M§6.5 rule 5 (2.0, DSIP spec-gap 230): a hub may reuse a resolution of a member's mailbox for a short time for items
/// with a `seq`; a `welcome` has none and nothing recovers it, so it is delivered on a resolution made for it. Bob
/// moves from mailbox A, the hub's own, to B while A still holds the resolution it made for him a moment ago, and
/// stays enrolled at A: the welcome of the next group goes to B.
#[tokio::test(flavor = "multi_thread")]
async fn a_welcome_follows_a_member_that_moved_while_its_mailbox_was_still_remembered() {
    let dir = std::env::temp_dir().join(format!("dsip-discovery-moved-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let (cert, key) = dsip_transport::tls::ensure_self_signed(&dir, &["127.0.0.1".into(), "localhost".into()]).unwrap();
    let tls = dsip_transport::tls::acceptor(&cert, &key).unwrap();
    let hints = hints_node().await;
    let a_box = mailbox(&dir, "mailbox-a", &tls, &hints).await;
    let b_box = mailbox(&dir, "mailbox-b", &tls, &hints).await;
    let (mut alice, mut a_ears, _alice_did) = device(&dir, "alice", a_box.clone(), &hints).await;
    // Bob starts at mailbox A, which is also the hub of what Alice creates
    let (mut bob, mut b_ears, bob_did, bob_id) = device_and_keys(&dir, "bob", a_box.clone(), &hints).await;

    let now = now_s() as f64;
    let grant = bob.engine_mut().grant(&alice.config().identity.clone(), None, now);
    alice.engine_mut().set_grants(&BTreeMap::from([(bob_did.clone(), grant)]));
    let answer = alice.fetch_key_packages(&mut a_ears, &bob_did, None).await.unwrap();
    alice.engine_mut().key_package_devices(&bob_did, &answer, now).unwrap();
    let group_of = |frames: &[String]| {
        frames.first().and_then(|f| dsip_core::envelope::Envelope::from_frame(f).ok()).and_then(|e| dsip_mailbox::wire::payload_of(&e))
            .and_then(|p| p["groups"][0]["group"].as_str().map(String::from)).expect("a group")
    };
    // a direct conversation: the hub resolves Bob's mailbox, itself, and delivers the welcome in-process
    let frames = alice.engine_mut().create_direct(&bob_did, &answer, None, now).unwrap();
    let direct = group_of(&frames);
    alice.send_frames(&mut a_ears, &frames).await.unwrap();
    alice.settle(&mut a_ears).await;
    pump(&mut bob, &mut b_ears, "Bob joins at mailbox A", |e| e.joined.contains(&direct)).await;

    // Bob moves to mailbox B with everything his device holds, and his newer hint names B; he is still enrolled at A
    let saved = bob.engine().save();
    drop(bob);
    let engine_identity = dsip_messenger::engine_identity(&bob_did, &bob_id.device, bob_id.identity_key().unwrap(), &bob_id.delegation, "bob");
    let engine = Engine::new(&engine_identity, &b_box.0, &b_box.1, Some(saved), now_s() as f64).unwrap();
    let cfg = Config { identity: bob_did.clone(), device: bob_id.device.clone(), delegation: bob_id.delegation.clone(), mailbox: b_box.clone(),
                       resolver_files: vec![], ca: Some(dir.join("cert.pem")), media_dir: dir.join("bob").join("media"), host_key: "test".into() };
    let pem = std::fs::read(dir.join("cert.pem")).unwrap();
    let mut bob = Messenger::new(engine, cfg, vec![]).unwrap().with_hints(HintsClient::new(vec![hints.clone()], Some(&pem)).unwrap());
    let mut b_ears = Ears::default();
    bob.connect(&mut b_ears).await.unwrap();
    bob.settle(&mut b_ears).await;
    bob.sync(&mut b_ears, true).await.unwrap();
    bob.settle(&mut b_ears).await;
    let advertised = dsip_transport::hints::endpoints(None, Some((&b_box.0, &b_box.1)));
    let at = now_s() + 1;
    let hint = dsip_transport::hints::reachability(&bob_did, &bob_id.device, &bob_id.delegation, &advertised, at, 3600);
    let published = HintsClient::new(vec![hints.clone()], None).unwrap().publish(&hint).await;
    assert!(matches!(published[0].1, Published::Accepted { .. }), "{published:?}");

    // within the time the hub may reuse what it resolved, Alice creates a group with Bob: its welcome is delivered on a
    // resolution of its own, at mailbox B
    let answer = alice.fetch_key_packages(&mut a_ears, &bob_did, None).await.unwrap();
    alice.engine_mut().key_package_devices(&bob_did, &answer, now_s() as f64).unwrap();
    let targets = BTreeMap::from([(bob_did.clone(), answer)]);
    let frames = alice.engine_mut().create_group(&targets, None, now_s() as f64).unwrap();
    let group = group_of(&frames);
    alice.send_frames(&mut a_ears, &frames).await.unwrap();
    alice.settle(&mut a_ears).await;
    pump(&mut bob, &mut b_ears, "Bob joins the group through mailbox B, where he moved", |e| e.joined.contains(&group)).await;
    let _ = std::fs::remove_dir_all(&dir);
}

/// Writes `text` in `group`.
async fn say(mx: &mut Messenger<MemoryStore>, ears: &mut Ears, group: &str, text: &str) {
    let now = now_s() as f64;
    let conversation = mx.engine().conversations(now).into_iter().find(|c| c.group == group).unwrap().conversation;
    let obj = json!({"object": "content", "id": mx.engine_mut().new_id(now), "conversation": conversation, "sender": mx.config().identity,
                     "sent_at": now as i64, "purpose": "message", "kind": "text", "content_type": "text/plain", "text": text});
    let sent = mx.engine_mut().send(group, &obj, now).unwrap();
    mx.send_frame(ears, &sent.send).await.unwrap();
    mx.settle(ears).await;
}

/// A mailbox that ended an enrolment (idle expiry, or its operator) kept nothing of it, and the identity enrols afresh by
/// connecting. Its conversations go on: the device learns it from the refusal of its cursor, and registers its groups again.
///
/// Spec: M§4.1 "When an enrolment ends" (a later owner operation enrols afresh, with nothing kept), M§5.4, M§5.7
/// (`joined` with a `hub` registers), M§6.6 (fan-out for a group not registered is refused).
async fn conversation_after_the_place_was_lost(tag: &str, hubs: bool) {
    let dir = std::env::temp_dir().join(format!("dsip-discovery-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let (cert, key) = dsip_transport::tls::ensure_self_signed(&dir, &["127.0.0.1".into(), "localhost".into()]).unwrap();
    let tls = dsip_transport::tls::acceptor(&cert, &key).unwrap();
    let hints = hints_node().await;
    let (a_box, a_server) = mailbox_and_server(&dir, "mailbox-a", &tls, &hints).await;
    let (b_box, b_server) = mailbox_and_server(&dir, "mailbox-b", &tls, &hints).await;
    let (mut alice, mut a_ears, alice_did) = device(&dir, "alice", a_box, &hints).await;
    let (mut bob, mut b_ears, bob_did) = device(&dir, "bob", b_box, &hints).await;
    let now = now_s() as f64;
    let grant = bob.engine_mut().grant(&alice_did, None, now);
    alice.engine_mut().set_grants(&BTreeMap::from([(bob_did.clone(), grant)]));
    let answer = alice.fetch_key_packages(&mut a_ears, &bob_did, None).await.unwrap();
    alice.engine_mut().key_package_devices(&bob_did, &answer, now).unwrap();
    let frames = alice.engine_mut().create_direct(&bob_did, &answer, None, now).unwrap();
    alice.send_frames(&mut a_ears, &frames).await.unwrap();
    alice.settle(&mut a_ears).await;
    pump(&mut bob, &mut b_ears, "Bob joins", |e| !e.joined.is_empty()).await;
    let group = b_ears.joined[0].clone();
    // each has read something at its mailbox, so each has a cursor there
    say(&mut alice, &mut a_ears, &group, "before").await;
    pump(&mut bob, &mut b_ears, "Bob reads it", |e| e.texts.len() == 1).await;
    say(&mut bob, &mut b_ears, &group, "yes").await;
    pump(&mut alice, &mut a_ears, "Alice reads the answer", |e| e.texts.len() == 1).await;
    bob.settle(&mut b_ears).await;

    // the one's place ends: the hub's own member, or the other; who stays writes meanwhile
    let (server, gone, mx, ears, other, other_ears) = if hubs {
        (&a_server, &alice_did, &mut alice, &mut a_ears, &mut bob, &mut b_ears)
    } else {
        (&b_server, &bob_did, &mut bob, &mut b_ears, &mut alice, &mut a_ears)
    };
    let ended = server.admin("release", &[("identity", gone)], true).await;
    assert_eq!(ended["released"], json!(gone), "{ended}");
    pump(mx, ears, "its binding is closed", |e| e.other.iter().any(|o| o.starts_with("Disconnected"))).await;
    say(other, other_ears, &group, "meanwhile").await;
    mx.connect(ears).await.unwrap();
    mx.sync(ears, true).await.unwrap();
    mx.settle(ears).await;
    pump(mx, ears, "what the hub still held comes", |e| e.texts.iter().any(|(_, t)| t == "meanwhile")).await;

    say(&mut alice, &mut a_ears, &group, "from Alice").await;
    pump(&mut bob, &mut b_ears, "Bob reads what came after", |e| e.texts.iter().any(|(_, t)| t == "from Alice")).await;
    say(&mut bob, &mut b_ears, &group, "from Bob").await;
    pump(&mut alice, &mut a_ears, "Alice reads what came after", |e| e.texts.iter().any(|(_, t)| t == "from Bob")).await;
    assert_eq!((a_ears.texts.len(), b_ears.texts.len()), if hubs { (3, 2) } else { (2, 3) }, "nothing twice: {:?} {:?}", a_ears.texts, b_ears.texts);
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_member_whose_place_ended_goes_on_with_its_conversations() {
    conversation_after_the_place_was_lost("member-again", false).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn the_creator_of_a_conversation_whose_place_ended_goes_on_with_it() {
    conversation_after_the_place_was_lost("creator-again", true).await;
}
