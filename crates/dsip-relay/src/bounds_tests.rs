//! What the relay holds and does for one device, sender, identity or address is bounded, over in-process connections.
//!
//! Spec: §13.2 (`rate_limit`, `transport.rate-limited`), §13.3 (held for a device that is not bound; "Bounded store"),
//! §12.7 rule 3, §19.4, P§3.

use super::tests::{bind, keys};
use super::*;
use dsip_endpoint::{Command, Core, CoreConfig, CoreEvent, IdentityKeys, Invite};
use dsip_session::LocalEvent;
use dsip_transport::conn::{ConnectParams, Connection};

fn relay(cfg: RelayConfig) -> RelayServer {
    let db = redb::Database::builder().create_with_backend(redb::backends::InMemoryBackend::new()).unwrap();
    let store = Arc::new(store::QueueStore::over(db).unwrap());
    RelayServer::new(KeyPair::from_seed([77; 32]), StaticResolver::default(), RelayConfig { queue_store: Some(store), ..cfg })
}

fn core(k: &IdentityKeys) -> Core {
    Core::new(k.clone(), CoreConfig::default(), StaticResolver::default(), now_s())
}

fn signed(core: &mut Core, mut body: Value) -> Envelope {
    body["dsip"] = version_block(&Supported::all_known(), &[]);
    Envelope::from_frame(&core.sign_payload(body, now_s(), 300).unwrap()).unwrap()
}

/// The smallest envelope a relay routes.
fn note(core: &mut Core, to: &str) -> Envelope {
    signed(core, json!({"type": "error", "to": to, "session": Ulid::generate().as_str(), "reason": "session.unknown"}))
}

fn sent(events: Vec<CoreEvent>) -> Envelope {
    let frame = events.into_iter().find_map(|e| if let CoreEvent::Send { frame, .. } = e { Some(frame) } else { None });
    Envelope::from_frame(&frame.expect("something to send")).unwrap()
}

fn invite(core: &mut Core, to: &str) -> Envelope {
    let session = core.new_id(now_s());
    sent(core.command(Command::PlaceCall { session, to: to.into(), invite: Invite { clear_without_key: true, ..Default::default() } }, now_s()).unwrap())
}

fn introduction(core: &mut Core, to: &str) -> Envelope {
    let id = core.new_id(now_s());
    sent(core.local(LocalEvent::Introduce { id, to: to.into(), purpose: None, contact_token: None }, now_s()).unwrap())
}

fn id_of(e: &Envelope) -> String {
    claimed_id(&e.frame()).unwrap()
}

async fn next(c: &mut Connection) -> Value {
    let f = tokio::time::timeout(Duration::from_secs(10), c.recv()).await.expect("something arrives").unwrap().expect("open");
    payload_of(&f).unwrap()
}

/// The ids of what arrives until nothing has for a while.
async fn all(c: &mut Connection) -> Vec<String> {
    let mut out = vec![];
    while let Ok(Ok(Some(f))) = tokio::time::timeout(Duration::from_millis(300), c.recv()).await {
        out.push(claimed_id(&f).unwrap());
    }
    out
}

/// Wait until `is` holds of the relay's state.
async fn until(relay: &RelayServer, what: &str, is: impl Fn(&State) -> bool) {
    for _ in 0..500 {
        if is(&*relay.state.lock().await) {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("never {what}");
}

/// `k` bound here once and is away.
async fn known_and_away(relay: &RelayServer, k: &IdentityKeys) {
    drop(bind(relay, k).await);
    until(relay, "away", |st| !st.devices.contains_key(&k.device.did()) && st.tracker.known(&k.identity)).await;
}

/// Bind `k` over a pipe that holds `pipe` bytes each way.
async fn bind_through(relay: &RelayServer, k: &IdentityKeys, pipe: usize) -> std::result::Result<Connection, dsip_transport::Error> {
    let (ours, theirs) = tokio::io::duplex(pipe);
    let r = relay.clone();
    tokio::spawn(async move {
        let _ = r.accept(theirs, "test").await;
    });
    let params = ConnectParams {
        url: "wss://relay.test/dsip".into(),
        tls: None,
        device: &k.device,
        on_behalf_of: Some(k.identity.clone()),
        delegations: vec![k.delegation.clone()],
        revocations: vec![],
        supported: Supported::all_known(),
    };
    Connection::over(ours, &params, &StaticResolver::default(), &mut SeenIds::default()).await
}

/// Another device of the identity of `keys(seed)`.
fn another(seed: u8, device: u8) -> IdentityKeys {
    let (controller, device) = (KeyPair::from_seed([seed; 32]), KeyPair::from_seed([device; 32]));
    let now = now_s();
    let p = dsip_core::delegation::delegation_payload(&controller.did(), &device.did(), now - 60, now + 86_400, &["dsip.signaling"], None);
    IdentityKeys { identity: controller.did(), delegation: sign(&p, &controller, &controller.kid()), device, display_name: String::new() }
}

/// The size of a note's frame, and a little.
fn note_size() -> usize {
    note(&mut core(&keys(1)), &keys(2).identity).frame().len() + 100
}

fn rates(envelopes_per_minute: u32, invites_per_minute: u32, identity_factor: u32) -> RelayConfig {
    RelayConfig { rates: RateLimits { envelopes_per_minute, invites_per_minute, identity_factor }, ..RelayConfig::default() }
}

#[tokio::test(start_paused = true)]
async fn what_goes_beyond_the_advertised_rate_is_refused_unread_and_far_beyond_it_the_connection_ends() {
    let relay = relay(rates(6, 30, 0));
    let (alice, bob) = (keys(1), keys(2));
    let (mut a, mut b) = (bind(&relay, &alice).await, bind(&relay, &bob).await);
    assert_eq!(a.relay.capabilities["rate_limit"], json!({"envelopes_per_minute": 6, "invites_per_minute": 30}), "what is advertised is enforced");
    let mut alice = core(&alice);
    let routed: Vec<Envelope> = (0..5).map(|_| note(&mut alice, &bob.identity)).collect(); // the hello was the first of six
    for e in &routed {
        a.send(e).await.unwrap();
    }
    assert_eq!(all(&mut b).await, routed.iter().map(id_of).collect::<Vec<_>>());
    // every type counts, before it is looked at: these would each be refused for another reason
    for t in ["error", "wake-register", "hint-schedule", "introduction", "hello", "presence"] {
        let id = Ulid::generate().to_string();
        let mut e = routed[0].clone();
        e.payload = dsip_core::b64::encode(json!({"type": t, "id": id, "session": "s"}).to_string().as_bytes());
        a.send(&e).await.unwrap();
        let p = next(&mut a).await;
        assert_eq!((&p["type"], &p["reason"], &p["in_reply_to"]), (&json!("error"), &json!("transport.rate-limited"), &json!(id)), "{t}");
        assert!((1..=60).contains(&p["retry_after"].as_i64().unwrap()) && p.get("session").is_none(), "{p}");
    }
    let mut e = routed[0].clone();
    e.payload = dsip_core::b64::encode(json!({"type": "error", "id": "no id"}).to_string().as_bytes());
    a.send(&e).await.unwrap();
    assert!(next(&mut a).await.get("in_reply_to").is_none(), "what is not an id is not repeated");
    // ten refusals a minute are answered, then the connection is closed; the device has the same limit on its next one
    for _ in 0..5 {
        let _ = a.send(&routed[0]).await;
    }
    until(&relay, "closed", |st| !st.devices.contains_key(&alice.keys().device.did())).await;
    assert_eq!(all(&mut a).await.len(), 3);
    assert!(bind_through(&relay, alice.keys(), 1 << 17).await.is_err(), "a hello counts too");
    assert!(all(&mut b).await.is_empty());
}

#[tokio::test(start_paused = true)]
async fn invites_have_a_limit_of_their_own_that_an_identitys_devices_share() {
    let relay = relay(rates(600, 1, 1));
    let (alice, bob) = (keys(1), keys(2));
    let desk = another(1, 90);
    let (mut a, mut d, mut b) = (bind(&relay, &alice).await, bind(&relay, &desk).await, bind(&relay, &bob).await);
    let (mut alice, mut desk) = (core(&alice), core(&desk));
    let first = invite(&mut alice, &bob.identity);
    a.send(&first).await.unwrap();
    assert_eq!(next(&mut b).await["id"], id_of(&first));
    for (conn, core) in [(&mut a, &mut alice), (&mut d, &mut desk)] {
        let e = invite(core, &bob.identity);
        conn.send(&e).await.unwrap();
        let p = next(conn).await;
        assert_eq!((&p["reason"], &p["in_reply_to"], p["retry_after"].as_i64()), (&json!("transport.rate-limited"), &json!(id_of(&e)), Some(60)));
    }
    let e = note(&mut alice, &bob.identity);
    a.send(&e).await.unwrap();
    assert_eq!(next(&mut b).await["id"], id_of(&e), "anything else is routed");
    let st = relay.state.lock().await;
    assert_eq!(st.tracker.held().0, 1, "a refused invite makes no attempt");
}

#[tokio::test]
async fn a_device_that_reads_too_slowly_is_unbound_and_what_comes_next_is_held_for_it() {
    let size = note_size();
    let relay = relay(RelayConfig { send_queue_bytes: 3 * size, ..RelayConfig::default() });
    let (alice, bob) = (keys(1), keys(2));
    let mut a = bind(&relay, &alice).await;
    let b = bind_through(&relay, &bob, 1 << 15).await.unwrap(); // and it does not read
    let mut alice = core(&alice);
    let notes: Vec<Envelope> = (0..10).map(|_| note(&mut alice, &bob.identity)).collect();
    for e in &notes {
        a.send(e).await.unwrap();
    }
    until(&relay, "held", |st| st.tracker.inbox.get(&bob.identity).is_some_and(|q| q.last().unwrap().message.id == id_of(&notes[9]))).await;
    {
        let st = relay.state.lock().await;
        assert!(!st.devices.contains_key(&bob.device.did()) && st.tracker.legs_for(&bob.identity).is_empty() && st.ending.is_empty());
        assert!(st.tracker.inbox[&bob.identity].len() >= 4, "from the one that found no room on");
        assert_eq!(status::status(&st, now_s(), false)["connections"]["cut_off"], 1);
    }
    assert!(all(&mut a).await.is_empty(), "their sender is told nothing: they are held");
    drop(b);
    let mut b = bind(&relay, &bob).await;
    let got = all(&mut b).await;
    assert_eq!(got, notes[10 - got.len()..].iter().map(id_of).collect::<Vec<_>>());
}

#[tokio::test]
async fn what_was_held_is_flushed_whatever_the_bound_and_is_held_on_when_it_is_not_read() {
    let size = note_size();
    let relay = relay(RelayConfig { send_queue_bytes: size, ..RelayConfig::default() });
    let (alice, bob) = (keys(1), keys(2));
    known_and_away(&relay, &bob).await;
    let mut a = bind(&relay, &alice).await;
    let mut alice = core(&alice);
    let notes: Vec<Envelope> = (0..12).map(|_| note(&mut alice, &bob.identity)).collect();
    for e in &notes {
        a.send(e).await.unwrap();
    }
    until(&relay, "held", |st| st.tracker.inbox.get(&bob.identity).is_some_and(|q| q.len() == 12)).await;
    let held = relay.state.lock().await.queued_bytes(None);
    // it binds, reads the relay's hello and vanishes
    let b = bind_through(&relay, &bob, 1 << 15).await.unwrap();
    {
        let st = relay.state.lock().await;
        assert!(st.tracker.inbox.is_empty() && st.devices.contains_key(&bob.device.did()));
        assert!(st.queued_bytes(None) > held / 2, "what is on its way still counts, or a binding would make room");
        assert_eq!(st.queued_bytes(None), st.queued_bytes(Some(&alice.keys().identity)));
    }
    drop(b);
    until(&relay, "held again", |st| st.tracker.inbox.contains_key(&bob.identity)).await;
    let mut b = bind(&relay, &bob).await;
    let got = all(&mut b).await;
    assert!(got.len() >= 9, "all but what was in the pipe: {}", got.len());
    assert_eq!(got, notes[12 - got.len()..].iter().map(id_of).collect::<Vec<_>>(), "in order");
    let st = relay.state.lock().await;
    assert_eq!((st.queued_bytes(None), st.tracker.inbox.len()), (0, 0));
}

#[tokio::test]
async fn a_device_that_takes_long_over_what_was_held_is_pinged_meanwhile_and_stays_bound() {
    let liveness = dsip_transport::liveness::LivenessConfig { ping_after: Duration::from_millis(200), dead_after: Duration::from_millis(1_000) };
    let relay = relay(RelayConfig { liveness, ..RelayConfig::default() });
    let (alice, bob) = (keys(1), keys(2));
    known_and_away(&relay, &bob).await;
    let mut a = bind(&relay, &alice).await;
    let mut alice = core(&alice);
    let notes: Vec<Envelope> = (0..40).map(|_| note(&mut alice, &bob.identity)).collect();
    for e in &notes {
        a.send(e).await.unwrap();
        tokio::task::yield_now().await;
    }
    until(&relay, "held", |st| st.tracker.inbox.get(&bob.identity).is_some_and(|q| q.len() == 40)).await;
    // it says nothing of its own, and more waits for it all the while than the pipe holds
    let mut b = bind_through(&relay, &bob, 1 << 15).await.unwrap();
    for e in &notes {
        assert_eq!(next(&mut b).await["id"], id_of(e));
        tokio::time::sleep(Duration::from_millis(60)).await;
    }
    assert!(relay.state.lock().await.devices.contains_key(&bob.device.did()));
}

#[tokio::test]
async fn a_write_that_nobody_takes_ends_the_connection_though_the_far_end_still_talks() {
    let liveness = dsip_transport::liveness::LivenessConfig { ping_after: Duration::from_millis(100), dead_after: Duration::from_millis(500) };
    let relay = relay(RelayConfig { liveness, ..RelayConfig::default() });
    let (alice, bob) = (keys(1), keys(2));
    let mut b = bind_through(&relay, &bob, 1 << 15).await.unwrap();
    let mut a = bind(&relay, &alice).await;
    let mut alice_core = core(&alice);
    for _ in 0..4 {
        a.send(&note(&mut alice_core, &bob.identity)).await.unwrap();
    }
    let mut bob_core = core(&bob);
    let began = std::time::Instant::now();
    let talks = async {
        // it is never silent, and reads nothing
        while b.send(&introduction(&mut bob_core, &alice.identity)).await.is_ok() {
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    };
    let ended = until(&relay, "unbound", |st| !st.devices.contains_key(&bob.device.did()));
    tokio::select! {
        _ = async { tokio::join!(talks, std::future::pending::<()>()) } => {}
        _ = ended => {}
    }
    assert!(began.elapsed() >= Duration::from_millis(400), "not before the write had its time");
}

#[tokio::test]
async fn a_frame_is_kept_only_while_something_needs_it() {
    let relay = relay(RelayConfig::default());
    let (alice, bob, carol) = (keys(1), keys(2), keys(3));
    known_and_away(&relay, &carol).await;
    let (mut a, mut b) = (bind(&relay, &alice).await, bind(&relay, &bob).await);
    let mut alice = core(&alice);
    let delivered = note(&mut alice, &bob.identity);
    a.send(&delivered).await.unwrap();
    next(&mut b).await;
    a.send(&note(&mut alice, &keys(4).identity)).await.unwrap();
    assert_eq!(next(&mut a).await["reason"], "transport.unknown-recipient");
    assert!(relay.state.lock().await.frames.is_empty(), "neither what was delivered nor what was refused");

    let held = note(&mut alice, &carol.identity);
    a.send(&held).await.unwrap();
    let call = invite(&mut alice, &bob.identity);
    a.send(&call).await.unwrap();
    next(&mut b).await;
    {
        let st = relay.state.lock().await;
        assert_eq!(st.frames.keys().cloned().collect::<BTreeSet<_>>(), BTreeSet::from([id_of(&held), id_of(&call)]));
        assert_eq!((st.queued_bytes(None), st.attempt_bytes(None)), (held.frame().len(), call.frame().len()));
    }
    // §12.7 rule 3: a device that binds while the call rings gets the invite
    let mut second = bind(&relay, &another(2, 91)).await;
    assert_eq!(next(&mut second).await["id"], id_of(&call));
    // once the attempt has an outcome nothing needs it
    let cancel = signed(&mut alice, json!({"type": "cancel", "to": bob.identity, "session": id_of(&call), "reason": "user.cancelled"}));
    a.send(&cancel).await.unwrap();
    assert_eq!(next(&mut b).await["type"], "cancel");
    let mut st = relay.state.lock().await;
    let now = now_s();
    st.forget(now);
    assert_eq!(st.frames.keys().cloned().collect::<Vec<_>>(), [id_of(&held)]);
}

#[tokio::test]
async fn one_sender_does_not_fill_the_store_for_the_others() {
    let size = note_size();
    let relay = relay(RelayConfig { queue_sender_bytes: Some(size * 5 / 2), ..RelayConfig::default() });
    let (alice, bob, carol) = (keys(1), keys(2), keys(3));
    known_and_away(&relay, &bob).await;
    let (mut a, mut c, mut desk) = (bind(&relay, &alice).await, bind(&relay, &carol).await, bind(&relay, &another(1, 90)).await);
    let (mut alice, mut carol, mut desk_core) = (core(&alice), core(&carol), core(&another(1, 90)));
    for _ in 0..2 {
        a.send(&note(&mut alice, &bob.identity)).await.unwrap();
    }
    until(&relay, "held", |st| st.tracker.inbox.get(&bob.identity).is_some_and(|q| q.len() == 2)).await;
    // the share is the identity's, whichever of its devices sends
    for (conn, core) in [(&mut a, &mut alice), (&mut desk, &mut desk_core)] {
        let e = note(core, &bob.identity);
        conn.send(&e).await.unwrap();
        let p = next(conn).await;
        assert_eq!((&p["reason"], &p["in_reply_to"]), (&json!("transport.routing-refused"), &json!(id_of(&e))));
    }
    a.send(&introduction(&mut alice, &bob.identity)).await.unwrap();
    assert!(all(&mut a).await.is_empty(), "§19.4: an introduction is dropped silently");
    c.send(&note(&mut carol, &bob.identity)).await.unwrap();
    assert!(all(&mut c).await.is_empty());
    assert_eq!(relay.state.lock().await.tracker.inbox[&bob.identity].len(), 3, "another sender has its own share");
}

#[tokio::test]
async fn an_invite_beyond_the_budget_reaches_who_is_there_and_is_not_kept() {
    let (alice, bob) = (keys(1), keys(2));
    let size = invite(&mut core(&alice), &bob.identity).frame().len();
    let relay = relay(RelayConfig { queue_budget_bytes: size * 3 / 2, ..RelayConfig::default() });
    let (mut a, mut b) = (bind(&relay, &alice).await, bind(&relay, &bob).await);
    let mut alice = core(&alice);
    a.send(&invite(&mut alice, &bob.identity)).await.unwrap();
    assert_eq!(next(&mut b).await["type"], "invite");
    let second = invite(&mut alice, &bob.identity);
    a.send(&second).await.unwrap();
    assert_eq!(next(&mut b).await["id"], id_of(&second), "what others hold here stops no call to somebody who is there");
    // a device that binds now is sent the call that was kept, and is no leg of the other: its end does not wait for it
    let mut desk = bind(&relay, &another(2, 91)).await;
    assert_eq!(all(&mut desk).await.len(), 1);
    let mut bob = core(&bob);
    let no = signed(&mut bob, json!({"type": "reject", "to": alice.keys().device.did(), "session": id_of(&second), "reason": "user.declined"}));
    b.send(&no).await.unwrap();
    assert_eq!(next(&mut a).await["id"], id_of(&no), "the attempt's outcome, at once");
    let st = relay.state.lock().await;
    assert_eq!(st.frames.keys().cloned().collect::<Vec<_>>().len(), 1);
    assert!(!st.frames.contains_key(&id_of(&second)));
}

#[tokio::test]
async fn an_answer_to_a_caller_that_is_away_is_held_for_it() {
    let relay = relay(RelayConfig::default());
    let (alice, bob) = (keys(1), keys(2));
    let (mut a, mut b) = (bind(&relay, &alice).await, bind(&relay, &bob).await);
    let call = invite(&mut core(&alice), &bob.identity);
    a.send(&call).await.unwrap();
    next(&mut b).await;
    drop(a);
    until(&relay, "away", |st| !st.devices.contains_key(&alice.device.did())).await;
    let mut bob = core(&bob);
    let body = json!({"type": "progress", "to": alice.device.did(), "session": id_of(&call), "status": "ringing"});
    let ringing = signed(&mut bob, body);
    b.send(&ringing).await.unwrap();
    until(&relay, "held", |st| st.tracker.inbox.contains_key(&alice.device.did())).await;
    let mut a = bind(&relay, &alice).await;
    assert_eq!(next(&mut a).await["id"], id_of(&ringing));
    assert!(all(&mut b).await.is_empty());
}

#[tokio::test]
async fn an_identity_has_so_many_devices_and_the_relay_so_many_connections() {
    let connections = ConnectionLimits { devices_per_identity: 1, total: 2, ..ConnectionLimits::default() };
    let relay = relay(RelayConfig { connections, ..RelayConfig::default() });
    let first = bind(&relay, &keys(1)).await;
    let refused = bind_through(&relay, &another(1, 90), 1 << 17).await.err().expect("refused").to_string();
    assert!(refused.contains("transport.rate-limited"), "{refused}");
    // the device that is bound may bind again: it is not one more
    let again = bind(&relay, &keys(1)).await;
    until(&relay, "one left", |st| st.connections.count().0 == 1).await;
    drop(first);
    let _second = bind(&relay, &keys(2)).await;
    let (_ours, theirs) = tokio::io::duplex(1 << 10);
    assert!(matches!(relay.accept(theirs, "test").await, Err(Error::LimitReached("max_connections"))));
    drop(again);
    until(&relay, "gone", |st| st.connections.count().0 == 1 && !st.identities.contains_key(&keys(1).identity)).await;
}

#[tokio::test]
async fn an_introduction_limit_of_zero_refuses_every_one() {
    let relay = relay(RelayConfig { intro_limit: 0, ..RelayConfig::default() });
    let (alice, bob) = (keys(1), keys(2));
    let mut a = bind(&relay, &alice).await;
    a.send(&introduction(&mut core(&alice), &bob.identity)).await.unwrap();
    assert_eq!(next(&mut a).await["reason"], "policy.rate-limited");
}

#[tokio::test]
async fn a_presence_record_is_kept_only_when_it_was_taken_and_while_it_is_current() {
    let relay = relay(RelayConfig::default());
    let alice = keys(1);
    let mut a = bind(&relay, &alice).await;
    let mut core = core(&alice);
    let mut record = |subject: &str, seq: i64| {
        signed(&mut core, json!({"type": "presence", "to": relay.did(), "subject": subject, "device": alice.device.did(), "state": "busy", "seq": seq}))
    };
    let (taken, another_subject) = (record(&alice.identity, 1), record(&keys(2).identity, 2));
    a.send(&taken).await.unwrap();
    a.send(&another_subject).await.unwrap();
    assert_eq!(next(&mut a).await["type"], "error");
    let mut st = relay.state.lock().await;
    assert_eq!(st.presence_frames.keys().cloned().collect::<Vec<_>>(), [id_of(&taken)]);
    st.authority.restore([Kept::Record {
        subject: alice.identity.clone(),
        record: dsip_broadcast::authority::PresenceRecord {
            id: "newer".into(), device: alice.device.did(), state: None, kid: None, sealed_state: None, seq: 9, expires_at: now_s() + 60, audience: None, resting: false,
        },
        grace_until: None,
    }]);
    st.forget(now_s());
    assert!(st.presence_frames.is_empty(), "the record that replaced it has its own");
}

#[tokio::test]
async fn what_the_authority_keeps_for_one_device_or_publisher_is_bounded() {
    let relay = relay(RelayConfig::default());
    let mut st = relay.state.lock().await;
    let subscription = |i: usize| dsip_broadcast::authority::Subscription {
        subscriber: "alice".into(), device: "phone".into(), target: format!("t{i}"), events: vec!["presence".into()], expires_at: i64::MAX,
        seq: 0, own: false, grant: None, audience: None, sealed: false, resting: false, body: Value::Null,
    };
    for i in 0..SUBSCRIPTIONS_PER_DEVICE {
        st.authority.subscriptions.insert(format!("s{i}"), subscription(i));
    }
    let subscribe = |target: &str, expires_in: i64| json!({"target": target, "events": ["presence"], "expires_in": expires_in});
    let full = |st: &State, t: &str, device: &str, p: Value, size: usize| st.authority_is_full(t, device, "alice", &p, size).is_some();
    assert!(full(&st, "subscribe", "phone", subscribe("new", 600), 1));
    assert!(!full(&st, "subscribe", "phone", subscribe("t7", 600), 1), "a renewal");
    assert!(!full(&st, "subscribe", "phone", subscribe("t7", 0), 1), "a termination");
    assert!(!full(&st, "subscribe", "tablet", subscribe("new", 600), 1), "another device");

    let publication = |i: usize, state: &str, expires_at: i64| dsip_broadcast::authority::Publication {
        publication: format!("p{i}"), publisher: "alice".into(), state: state.into(), expires_at, variants: vec![], policy: json!({}), provenance: vec![], frame: None,
    };
    let now = now_s();
    for i in 0..PUBLICATIONS_PER_PUBLISHER {
        st.authority.publications.insert(format!("alice/{i}"), publication(i, if i == 0 { "withdrawn" } else { "live" }, now - KEPT_AFTER_S - 1));
    }
    assert!(full(&st, "publish", "phone", json!({"stream_id": "alice/new"}), 1));
    assert!(!full(&st, "publish", "phone", json!({"stream_id": "alice/7"}), 1), "one that replaces another");
    assert!(full(&st, "publish", "phone", json!({"stream_id": "alice/7"}), PUBLICATION_FRAMES_MAX + 1));
    st.records.insert("p7".into(), "x".repeat(1000));
    st.statements.insert("p7".into(), vec!["x".into(); STATEMENTS_PER_PUBLICATION]);
    assert!(full(&st, "provenance", "phone", json!({"original_publication": "p7"}), 1));
    assert!(!full(&st, "provenance", "phone", json!({"original_publication": "p8"}), 1));
    assert_eq!(st.publication_bytes(Some("alice")), 1000 + STATEMENTS_PER_PUBLICATION);
    st.sender_bytes = 1000;
    assert!(full(&st, "publish", "phone", json!({"stream_id": "alice/8"}), 1), "its share");
    assert!(!full(&st, "publish", "phone", json!({"stream_id": "alice/7"}), 1000), "the record it replaces goes");

    // one that is over goes a day after its record expired
    st.forget(now);
    assert!(!st.authority.publications.contains_key("alice/0") && st.authority.publications.contains_key("alice/1"));
}

#[tokio::test]
async fn whom_a_device_acted_for_is_forgotten_a_day_after_the_relay_has() {
    let relay = RelayServer::new(KeyPair::generate(), StaticResolver::default(), RelayConfig::default()); // it holds nothing
    let bob = keys(2);
    known_and_away_storeless(&relay, &bob).await;
    let mut st = relay.state.lock().await;
    let (now, device) = (now_s(), bob.device.did());
    st.forget(now);
    assert!(st.last_seen.contains_key(&device), "for a day it is known whom it acted for");
    st.last_seen.insert(device.clone(), now - KEPT_AFTER_S - 1);
    st.tracker.devices.remove(&device);
    st.forget(now);
    assert!(!st.last_seen.contains_key(&device));
}

async fn known_and_away_storeless(relay: &RelayServer, k: &IdentityKeys) {
    drop(bind(relay, k).await);
    until(relay, "away", |st| st.devices.is_empty() && st.last_seen.contains_key(&k.device.did())).await;
}

#[tokio::test]
async fn a_device_that_binds_for_another_identity_is_no_longer_one_of_the_first() {
    let relay = relay(RelayConfig::default());
    let first = another(1, 90);
    let second = another(2, 90);
    let _a = bind(&relay, &first).await;
    let _b = bind(&relay, &second).await;
    let st = relay.state.lock().await;
    assert!(!st.identities.contains_key(&first.identity));
    assert_eq!(st.identities[&second.identity].len(), 1);
}
