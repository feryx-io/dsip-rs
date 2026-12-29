//! Presence between phones on the testkit's in-process relays: a grant issued in answer to an introduction that came
//! another way (as at a mailbox) and held by its grantee, a watch it admits, the relay's assertion and then a record
//! the watched device signed, a watch no grant admits, a watch through the relay a `did:dsip`'s hint names, and sealed
//! records: read with the keys a grant carried, and rotated when a grant is withdrawn.
//!
//! Spec: P§3 (records to the authority, verified by the subscriber), P§4, P§6 (private unless granted; a grant in
//! `claims` admits), §9.3, §19.4, M§14.1, §8.1 (a hint says where to try), P§7 (withdrawing a share), P§12.3–P§12.5
//! (keys in a grant, opening, rotation and re-granting).

use std::collections::BTreeMap;
use std::time::Duration;

use dsip_phone::{GrantRequest, Phone, Presence};
use dsip_testkit::Network;

async fn phone(net: &Network, name: &str) -> Phone {
    Phone::builder().identity(net.identity(name)).relay(net.url()).dialer(net.dialer()).build().await.expect("phone")
}

async fn sealing_phone(net: &Network, name: &str) -> Phone {
    Phone::builder().identity(net.identity(name)).relay(net.url()).dialer(net.dialer()).seal_presence().build().await.expect("phone")
}

/// Wait until `phone` shows a presence for `target` that `want` accepts.
async fn until(phone: &Phone, target: &str, what: &str, want: impl Fn(&Presence) -> bool) -> Presence {
    let mut rx = phone.presence();
    let got = tokio::time::timeout(dsip_testkit::TIMEOUT, async {
        loop {
            if let Some(p) = rx.borrow_and_update().get(target).filter(|p| want(p)) {
                return p.clone();
            }
            rx.changed().await.expect("the phone runs");
        }
    })
    .await;
    got.unwrap_or_else(|_| panic!("{what}: {:?}", phone.presence().borrow().clone()))
}

/// `grantor` answers an introduction from `grantee` with a grant that shares presence, and `grantee` holds it.
async fn grant(grantor: &Phone, grantee: &Phone) {
    // §7.2: the introduction presented the requester's key records, which the grant's sealed parts go to
    grantor.hold_key_records(grantee.key_records());
    let request = GrantRequest {
        introduction: dsip_core::ulid::Ulid::generate().to_string(),
        requester: grantee.identity().into(),
        scope: vec!["dsip.invite".into(), "dsip.message".into(), "dsip.subscribe".into()],
        valid_until: dsip_transport::now_s() + 86_400, profile: None,
    };
    let frame = grantor.grant_request(request).await.unwrap().expect("a grant");
    assert!(grantee.hold_grant(&frame).await.unwrap(), "the grantee holds it");
}

#[tokio::test]
async fn a_grant_carries_the_profile_card_the_host_gave() {
    // §19.4 (profile-card/1.0): sealed to the requester, the extension listed; without a card neither is there
    let net = Network::new();
    let alice = phone(&net, "Alice").await;
    let bob = phone(&net, "Bob").await;
    // §7.2: the introduction presented the requester's key records, which the grant's sealed parts go to
    bob.hold_key_records(alice.key_records());
    let issue = |profile: Option<serde_json::Value>| GrantRequest {
        introduction: dsip_core::ulid::Ulid::generate().to_string(),
        requester: alice.identity().into(),
        scope: vec!["dsip.message".into()],
        valid_until: dsip_transport::now_s() + 3600,
        profile,
    };
    let payload = |compact: String| -> serde_json::Value {
        let part = compact.split('.').nth(1).expect("compact").to_string();
        serde_json::from_slice(&dsip_core::b64::decode(&part).expect("base64url")).expect("json")
    };
    let carded = payload(bob.grant_request(issue(Some(serde_json::json!({"display_name": "Bob"})))).await.unwrap().expect("a grant"));
    assert_eq!(carded["profile"]["alg"], dsip_core::hpke::ALG, "{carded}");
    assert!(dsip_core::profile_card::lists_profile_card(&carded), "{carded}");
    let bare = payload(bob.grant_request(issue(None)).await.unwrap().expect("a grant"));
    assert!(bare.get("profile").is_none() && !dsip_core::profile_card::lists_profile_card(&bare), "{bare}");
    // a card a receiver would not take is not sent
    let bad = payload(bob.grant_request(issue(Some(serde_json::json!({"display_name": ""})))).await.unwrap().expect("a grant"));
    assert!(bad.get("profile").is_none(), "{bad}");
}

#[tokio::test]
async fn a_grants_card_goes_to_the_key_agreement_key_the_requester_delegated() {
    // §7.3 (spec-gap 179), §10.4 rule 3: Alice's identity delegated an X-Wing key, as her hint's bundle carries it.
    // Once Bob holds it his grant's card is sealed to that key, which every device of hers has; before, to her key
    // record's own, which only the device with her identity key opens.
    let net = Network::new();
    let mut id = net.identity("Alice");
    let own = id.identity_key().unwrap().ka_seed();
    let delegated = id.derived_key_agreement_secret(0).unwrap();
    id.issue_key_agreement(delegated, dsip_transport::now_s()).unwrap();
    let credential: serde_json::Value = serde_json::from_str(&id.key_agreement.as_ref().unwrap().delegation.frame()).unwrap();
    let alice = Phone::builder().identity(id).relay(net.url()).dialer(net.dialer()).build().await.expect("phone");
    let bob = phone(&net, "Bob").await;
    bob.hold_key_records(alice.key_records());
    let card = serde_json::json!({"display_name": "Bob"});
    let issue = || GrantRequest {
        introduction: dsip_core::ulid::Ulid::generate().to_string(),
        requester: alice.identity().into(),
        scope: vec!["dsip.message".into()],
        valid_until: dsip_transport::now_s() + 3600,
        profile: Some(card.clone()),
    };
    let payload = |compact: String| -> serde_json::Value {
        let part = compact.split('.').nth(1).expect("compact").to_string();
        serde_json::from_slice(&dsip_core::b64::decode(&part).expect("base64url")).expect("json")
    };
    let opens = |g: &serde_json::Value, sk: &[u8; 32]| matches!(dsip_core::profile_card::open_grant_profile(g, sk), Ok(Some(_)));
    let before = payload(bob.grant_request(issue()).await.unwrap().expect("a grant"));
    assert!(opens(&before, &own) && !opens(&before, &delegated), "to the key record's own key: {before}");
    bob.hold_key_agreement(credential);
    let after = payload(bob.grant_request(issue()).await.unwrap().expect("a grant"));
    assert!(opens(&after, &delegated) && !opens(&after, &own), "to the delegated key: {after}");
}

#[tokio::test]
async fn a_granted_watcher_sees_the_relays_claim_then_the_record_the_device_signed() {
    let net = Network::new();
    let alice = phone(&net, "Alice").await;
    let bob = phone(&net, "Bob").await;
    grant(&bob, &alice).await;

    alice.watch(bob.identity()).await;
    // §9.3: bound, and no device of his has said more: his relay's claim
    let p = until(&alice, bob.identity(), "Bob's relay says he is there", |p| p.source == "assertion").await;
    assert_eq!(p.state, "available");

    bob.set_presence(Some("busy"));
    let p = until(&alice, bob.identity(), "Bob's busy record", |p| p.source == "record").await;
    assert_eq!((p.state.as_str(), p.token.as_str(), p.unreadable), ("busy", "busy", 0));

    alice.unwatch(bob.identity());
    tokio::time::timeout(dsip_testkit::TIMEOUT, async {
        while alice.presence().borrow().contains_key(bob.identity()) {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("nothing shown once unwatched");
}

#[tokio::test]
async fn a_granted_watcher_is_admitted_after_the_relay_restarts_before_the_watched_device_is_back() {
    // §9.3 (spec-gap 149 (a)), §13.3: the relay that starts again from its store has seen Bob, whose device is not
    // bound at it yet; Alice's grant admits her (P§6) and the relay says what it knows: he is not there
    let dir = std::env::temp_dir().join(format!("dsip-presence-restart-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("a directory");
    let store = std::sync::Arc::new(dsip_relay::store::QueueStore::open(&dir.join("queue.redb")).expect("a store"));
    let with_store = || dsip_relay::RelayConfig { queue_store: Some(store.clone()), ..Default::default() };
    let before = Network::with(with_store());
    let bob = phone(&before, "Bob").await;
    assert!(before.relay().written().await, "what the first relay knows is in the store");
    let after = Network::with(with_store());
    let alice = phone(&after, "Alice").await;
    grant(&bob, &alice).await;

    alice.watch(bob.identity()).await;
    let p = until(&alice, bob.identity(), "Bob's relay says he is not there", |_| true).await;
    assert_eq!(p.state, "offline");
    drop((alice, bob, after, before));
    let _ = std::fs::remove_dir_all(&dir);
}

/// How many subscribes the relay of `net` has refused as `policy.blocked`, as its status says.
async fn subscribes_refused(net: &Network) -> i64 {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let addr = std::net::TcpListener::bind("127.0.0.1:0").expect("a port").local_addr().expect("its address");
    let serving = net.relay().spawn_status(addr);
    let mut page = String::new();
    for _ in 0..50 {
        if let Ok(mut s) = tokio::net::TcpStream::connect(addr).await {
            s.write_all(b"GET /status HTTP/1.0\r\n\r\n").await.expect("a request");
            s.read_to_string(&mut page).await.expect("a page");
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    serving.abort();
    let status: serde_json::Value = serde_json::from_str(page.split("\r\n\r\n").nth(1).expect("a body")).expect("json");
    let refused = status["totals"]["refused"].as_array().expect("the refusals").clone();
    let subscribes = refused.iter().filter(|e| e["reason"] == "policy.blocked" && e["detail"] == "subscribe");
    subscribes.map(|e| e["count"].as_i64().expect("a count")).sum()
}

#[tokio::test]
async fn a_waiting_watch_is_asked_again_for_its_targets_grant_and_not_for_another() {
    // Bob is at a relay of his own: Alice's has never seen him, so it refuses her watch though he shares with her (§9.3)
    let (net, elsewhere) = (Network::new(), Network::new());
    let alice = phone(&net, "Alice").await;
    let carol = phone(&net, "Carol").await;
    let bob = phone(&elsewhere, "Bob").await;
    grant(&bob, &alice).await;
    alice.watch(bob.identity()).await;
    let refused = |n: i64| {
        let net = &net;
        async move {
            let until = tokio::time::Instant::now() + dsip_testkit::TIMEOUT;
            while subscribes_refused(net).await < n {
                assert!(tokio::time::Instant::now() < until, "{n} refused");
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        }
    };
    refused(1).await;

    grant(&carol, &alice).await;
    tokio::time::sleep(Duration::from_secs(3)).await; // due watches are asked once a second
    assert_eq!(subscribes_refused(&net).await, 1, "Carol's grant says nothing about Bob");

    grant(&bob, &alice).await;
    refused(2).await;
}

#[tokio::test]
async fn presence_is_private_unless_granted() {
    let net = Network::new();
    let alice = phone(&net, "Alice").await;
    let bob = phone(&net, "Bob").await;
    bob.set_presence(Some("away"));
    // P§6: no grant of Bob's to present; the relay refuses, and nothing is shown
    alice.watch(bob.identity()).await;
    tokio::time::sleep(Duration::from_secs(3)).await;
    assert_eq!(alice.presence().borrow().clone(), BTreeMap::new());
    // the relay's operator sees the refusal in its status, by reason
    assert_eq!(subscribes_refused(&net).await, 1);

    // a grant of Bob's is presented when it is taken, not at the end of the refused watch's wait
    let taken = std::time::Instant::now();
    grant(&bob, &alice).await;
    until(&alice, bob.identity(), "Bob, once he shares", |p| p.state == "away").await;
    assert!(taken.elapsed() < Duration::from_secs(30), "{:?}", taken.elapsed());
}

#[tokio::test]
async fn a_grant_is_held_only_by_its_grantee() {
    let net = Network::new();
    let (alice, bob, carol) = (phone(&net, "Alice").await, phone(&net, "Bob").await, phone(&net, "Carol").await);
    let request = GrantRequest {
        introduction: dsip_core::ulid::Ulid::generate().to_string(),
        requester: alice.identity().into(),
        scope: vec!["dsip.subscribe".into()],
        valid_until: dsip_transport::now_s() + 60, profile: None,
    };
    let frame = bob.grant_request(request).await.unwrap().expect("a grant");
    assert!(!carol.hold_grant(&frame).await.unwrap(), "addressed to Alice");
    assert!(!alice.hold_grant("not.a.grant").await.unwrap());
    assert!(alice.hold_grant(&frame).await.unwrap());
}

#[tokio::test]
async fn a_did_key_bound_elsewhere_is_watched_at_the_relay_its_hint_names() {
    // §8.1: Bob has no document; his hint names his relay, which is not Alice's
    let (mine, theirs) = (Network::new(), Network::new());
    let node = dsip_testkit::hints_node().await;
    let hints = dsip_transport::hints::HintsClient::new(vec![node], None).unwrap();
    let bob_id = theirs.identity("Bob");
    let now = dsip_transport::now_s();
    let endpoints = dsip_transport::hints::endpoints(Some(theirs.url()), None);
    hints.publish(&dsip_transport::hints::reachability(&bob_id.meta.identity, &bob_id.device, &bob_id.delegation, &endpoints, now, 3600)).await;
    let bob = Phone::builder().identity(bob_id).relay(theirs.url()).dialer(theirs.dialer()).build().await.unwrap();
    let peers = Network::peers(&[&mine, &theirs]);
    let alice = Phone::builder()
        .identity(mine.identity("Alice"))
        .relay(mine.url())
        .dialer(mine.dialer())
        .hints(hints)
        .configure(move |c| c.peer_dialer = Some(peers))
        .build()
        .await
        .unwrap();
    grant(&bob, &alice).await;

    bob.set_presence(Some("dnd"));
    alice.watch(bob.identity()).await;
    let p = until(&alice, bob.identity(), "Bob's record, through his relay", |p| p.source == "record").await;
    assert_eq!(p.state, "dnd");
}

/// A dialer whose relay can go away: the streams it gave are cut, and it refuses to dial.
struct Cut {
    to: std::sync::Arc<dyn dsip_transport::conn::Dialer>,
    down: std::sync::Arc<std::sync::atomic::AtomicBool>,
    cut: std::sync::Arc<tokio::sync::Notify>,
}

impl dsip_transport::conn::Dialer for Cut {
    fn dial(&self) -> dsip_transport::conn::DialFuture {
        if self.down.load(std::sync::atomic::Ordering::Relaxed) {
            return Box::pin(async { Err(std::io::Error::from(std::io::ErrorKind::ConnectionRefused)) });
        }
        let (dial, cut) = (self.to.dial(), std::sync::Arc::clone(&self.cut));
        Box::pin(async move {
            let mut far = dial.await?;
            let (ours, mut near) = tokio::io::duplex(1 << 17);
            tokio::spawn(async move {
                tokio::select! {
                    _ = tokio::io::copy_bidirectional(&mut far, &mut near) => {}
                    _ = cut.notified() => {}
                }
            });
            Ok(Box::new(ours) as Box<dyn dsip_transport::conn::Io>)
        })
    }
}

/// The one other relay a phone reaches, through a [`Cut`].
struct CutPeer(String, Cut);

impl dsip_transport::agent::PeerDialer for CutPeer {
    fn dial(&self, url: &str) -> Option<dsip_transport::conn::DialFuture> {
        (url == self.0).then(|| dsip_transport::conn::Dialer::dial(&self.1))
    }
}

/// A phone that lost the network waits a minute before it asks a contact's relay again; told the network is back
/// (`Phone::reconnect_now`), it binds at its own relay and asks the contact's then (§13.2, §9.3).
#[tokio::test]
async fn a_watch_through_another_relay_is_asked_again_when_the_network_is_back() {
    let (mine, theirs) = (Network::new(), Network::new());
    let node = dsip_testkit::hints_node().await;
    let hints = dsip_transport::hints::HintsClient::new(vec![node], None).unwrap();
    let bob_id = theirs.identity("Bob");
    let now = dsip_transport::now_s();
    let endpoints = dsip_transport::hints::endpoints(Some(theirs.url()), None);
    hints.publish(&dsip_transport::hints::reachability(&bob_id.meta.identity, &bob_id.device, &bob_id.delegation, &endpoints, now, 3600)).await;
    let bob = Phone::builder().identity(bob_id).relay(theirs.url()).dialer(theirs.dialer()).build().await.unwrap();
    let (down, cut) = (std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)), std::sync::Arc::new(tokio::sync::Notify::new()));
    let through = |to| Cut { to, down: std::sync::Arc::clone(&down), cut: std::sync::Arc::clone(&cut) };
    let peer = std::sync::Arc::new(CutPeer(theirs.url().to_string(), through(theirs.dialer())));
    let alice = Phone::builder()
        .identity(mine.identity("Alice"))
        .relay(mine.url())
        .dialer(std::sync::Arc::new(through(mine.dialer())))
        .hints(hints)
        .configure(move |c| c.peer_dialer = Some(peer))
        .build()
        .await
        .unwrap();
    grant(&bob, &alice).await;
    bob.set_presence(Some("dnd"));
    alice.watch(bob.identity()).await;
    until(&alice, bob.identity(), "Bob's record, through his relay", |p| p.state == "dnd").await;

    // no network: both connections go, and the watch is asked again in vain, so it waits its minute
    down.store(true, std::sync::atomic::Ordering::Relaxed);
    cut.notify_waiters();
    tokio::time::sleep(Duration::from_secs(4)).await;
    bob.set_presence(Some("away"));

    down.store(false, std::sync::atomic::Ordering::Relaxed);
    alice.reconnect_now();
    let mut rx = alice.presence();
    let seen = tokio::time::timeout(Duration::from_secs(5), async {
        while rx.borrow_and_update().get(bob.identity()).map(|p| p.state.as_str()) != Some("away") {
            rx.changed().await.expect("the phone runs");
        }
    });
    seen.await.expect("Bob's new record within seconds of the network coming back");
}

#[tokio::test]
async fn sealed_records_are_read_with_the_keys_a_grant_carried() {
    let net = Network::new();
    let alice = phone(&net, "Alice").await;
    let bob = sealing_phone(&net, "Bob").await;
    grant(&bob, &alice).await;
    bob.set_presence(Some("away"));
    alice.watch(bob.identity()).await;
    // P§12.2, P§12.4: sealed to the relay, opened by the grantee with the key its grant carried
    let p = until(&alice, bob.identity(), "Bob's sealed record, opened", |p| p.source == "record").await;
    assert_eq!((p.state.as_str(), p.unreadable), ("away", 0));
}

#[tokio::test]
async fn withdrawing_a_grant_rotates_the_keys_and_the_other_grantees_get_new_ones() {
    let net = Network::new();
    let (alice, carol) = (phone(&net, "Alice").await, phone(&net, "Carol").await);
    let bob = sealing_phone(&net, "Bob").await;
    grant(&bob, &alice).await;
    grant(&bob, &carol).await;
    bob.set_presence(Some("busy"));
    for w in [&alice, &carol] {
        w.watch(bob.identity()).await;
        until(w, bob.identity(), "Bob busy", |p| p.state == "busy" && p.source == "record").await;
    }

    // P§7: Alice's share ends at Bob's relay; P§12.5: main rotates, and Carol's grant is followed by one with main.1
    assert_eq!(bob.revoke_grants_to(alice.identity()).await.unwrap(), 1);
    let issued = tokio::time::timeout(dsip_testkit::TIMEOUT, bob.issued_grant()).await.expect("a re-grant").expect("the phone runs");
    assert_eq!(issued.to, carol.identity());
    assert!(carol.hold_grant(&issued.grant).await.unwrap(), "Carol holds the grant that follows hers");

    tokio::time::timeout(dsip_testkit::TIMEOUT, async {
        while alice.presence().borrow().contains_key(bob.identity()) {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("Alice no longer sees Bob");
    // §19.4 (spec-gap 190): Alice is sent no revocation; her watch, which presented the grant, ending by policy
    // while the grant still ran is how her phone tells its host. Carol's share goes on: nothing for her.
    let ended = tokio::time::timeout(dsip_testkit::TIMEOUT, alice.share_ended()).await.expect("Alice is told").expect("the phone runs");
    assert_eq!(ended.identity, bob.identity());
    assert!(tokio::time::timeout(Duration::from_millis(300), carol.share_ended()).await.is_err(), "Carol's share did not end");
    // Bob's record went again under the new key, which only Carol holds
    bob.set_presence(Some("dnd"));
    let p = until(&carol, bob.identity(), "Bob dnd, under the new key", |p| p.state == "dnd").await;
    assert_eq!(p.unreadable, 0);
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert!(!alice.presence().borrow().contains_key(bob.identity()), "the revoked grant admits no longer");
}

#[tokio::test]
async fn the_relay_carries_a_sealed_record_it_cannot_read() {
    let net = Network::new();
    let bob = sealing_phone(&net, "Bob").await;
    let mut dave = net.device("Dave").await;
    // §7.2: the introduction presented the requester's key records, which the grant's sealed parts go to
    bob.hold_key_records(dave.agent.key_records());
    let request = GrantRequest {
        introduction: dsip_core::ulid::Ulid::generate().to_string(),
        requester: dave.identity(),
        scope: vec!["dsip.subscribe".into()],
        valid_until: dsip_transport::now_s() + 3600, profile: None,
    };
    let frame = bob.grant_request(request).await.unwrap().expect("a grant");
    assert!(dave.agent.hold_grant(&frame).await.unwrap());
    bob.set_presence(Some("busy"));
    tokio::time::sleep(Duration::from_millis(500)).await;

    let p = serde_json::json!({"dsip": {"core": "2.0", "min_core": "2.0", "profiles": ["broadcast/1.0", "presence/0.2"], "extensions": [], "critical": []},
                               "type": "subscribe", "to": dave.agent.relay().did.clone(), "target": bob.identity(), "events": ["presence"],
                               "expires_in": 600, "claims": dave.agent.presence_claims(bob.identity())});
    dave.agent.send_payload(p, 30).await.unwrap();
    let records = dave
        .expect("a notify with Bob's record", |e| match e {
            dsip_transport::agent::AgentEvent::Received { payload, .. } if payload["type"] == "notify" => {
                payload["body"]["records"].as_array().filter(|r| !r.is_empty()).cloned()
            }
            _ => None,
        })
        .await;
    let (record, _) = dave.agent.verify_record(records[0]["frame"].as_str().unwrap()).expect("it verifies");
    // P§12.2: kid and sealed_state in place of state, under presence/0.2
    assert!(record.get("state").is_none(), "{record}");
    assert_eq!(record["kid"], "main.0");
    assert_eq!(record["sealed_state"].as_str().map(str::len), Some(208));
    assert!(dave.agent.presence_key(bob.identity(), "main.0").is_some(), "the grant carried main.0");
}

#[tokio::test]
async fn a_sibling_seals_at_the_epoch_another_device_rotated_to() {
    let net = Network::new();
    let bob_id = net.identity("Bob");
    let sibling = net.device_of(&bob_id, "Bob's laptop");
    let bob = Phone::builder().identity(bob_id).relay(net.url()).dialer(net.dialer()).seal_presence().build().await.unwrap();
    let laptop = Phone::builder().identity(sibling).relay(net.url()).dialer(net.dialer()).seal_presence().build().await.unwrap();
    let alice = phone(&net, "Alice").await;
    grant(&bob, &alice).await;
    laptop.set_presence(Some("away"));
    bob.set_presence(Some("busy"));
    tokio::time::sleep(Duration::from_secs(1)).await;

    // P§12.5: the phone rotates main; Dave, granted afterwards, holds only main.1
    assert_eq!(bob.revoke_grants_to(alice.identity()).await.unwrap(), 1);
    tokio::time::sleep(Duration::from_secs(1)).await;
    let dave = phone(&net, "Dave").await;
    grant(&bob, &dave).await;
    dave.watch(bob.identity()).await;
    // the laptop saw main.1 in the phone's record through its own watch and sealed again under it
    let p = until(&dave, bob.identity(), "both of Bob's devices readable", |p| p.source == "record" && p.unreadable == 0).await;
    assert!(["busy", "away"].contains(&p.state.as_str()), "{p:?}");
}

#[tokio::test]
async fn a_changed_card_follows_the_grant_and_the_watch_goes_on() {
    // §19.4 "A changed card" (spec-gap 192): the grant that carries it follows the one issued, permits the same and
    // revokes nothing, so the grantee's watch is not ended (which it would take for the share ending, spec-gap 190)
    let net = Network::new();
    let bob = sealing_phone(&net, "Bob").await;
    let alice = phone(&net, "Alice").await;
    // §7.2: the introduction presented the requester's key records, which the grant's sealed parts go to
    bob.hold_key_records(alice.key_records());
    let request = GrantRequest {
        introduction: dsip_core::ulid::Ulid::generate().to_string(),
        requester: alice.identity().into(),
        scope: vec!["dsip.invite".into(), "dsip.subscribe".into()],
        valid_until: dsip_transport::now_s() + 86_400,
        profile: None,
    };
    let payload = |compact: &str| -> serde_json::Value {
        let part = compact.split('.').nth(1).expect("compact").to_string();
        serde_json::from_slice(&dsip_core::b64::decode(&part).expect("base64url")).expect("json")
    };
    let first = bob.grant_request(request).await.unwrap().expect("a grant");
    assert!(alice.hold_grant(&first).await.unwrap());
    alice.watch(bob.identity()).await;
    bob.set_presence(Some("busy"));
    until(&alice, bob.identity(), "Bob busy", |p| p.state == "busy" && p.unreadable == 0).await;

    assert_eq!(bob.granted().await.unwrap(), vec![alice.identity().to_string()]);
    assert_eq!(bob.send_card("did:dsip:nobody", serde_json::json!({"display_name": "Bob"})).await.unwrap(), Vec::<String>::new());
    let sent = bob.send_card(alice.identity(), serde_json::json!({"display_name": "Bob"})).await.unwrap();
    assert_eq!(sent.len(), 1, "one grant issued to Alice, one that follows it");
    let (old, new) = (payload(&first), payload(&sent[0]));
    assert_eq!(new["session"], old["id"], "it follows the grant issued: {new}");
    assert_eq!((&new["scope"], &new["valid_until"], &new["to"]), (&old["scope"], &old["valid_until"], &old["to"]));
    assert_eq!(new["profile"]["alg"], dsip_core::hpke::ALG, "{new}");
    assert!(dsip_core::profile_card::lists_profile_card(&new), "{new}");
    assert!(alice.hold_grant(&sent[0]).await.unwrap(), "the grantee holds the grant that follows");

    // nothing was revoked: no share ended for Alice, and Bob's next record reaches her, readable
    assert!(tokio::time::timeout(Duration::from_secs(3), alice.share_ended()).await.is_err(), "the share did not end");
    bob.set_presence(Some("away"));
    let p = until(&alice, bob.identity(), "Bob away, after the card", |p| p.state == "away").await;
    assert_eq!(p.unreadable, 0);
    // the grant issued now is the new one, once
    assert_eq!(bob.send_card(alice.identity(), serde_json::json!({"display_name": "Robert"})).await.unwrap().len(), 1);
    assert_eq!(bob.revoke_grants_to(alice.identity()).await.unwrap(), 1);
}

#[tokio::test]
async fn a_renewed_grant_admits_past_the_first_ones_end_and_the_watch_goes_on() {
    // §19.4 "Renewing a grant" (spec-gap 213): the grant that follows lasts longer, permits the same and revokes
    // nothing, so the grantee's watch is not ended early (which it would take for the share ending, spec-gap 190),
    // and what the grant admitted goes on after the followed grant's own valid_until: a call, and the watch
    let net = Network::new();
    let bob = Phone::builder().identity(net.identity("Bob")).relay(net.url()).dialer(net.dialer()).seal_presence()
        .configure(|c| c.first_contact_required = true).build().await.expect("phone");
    let alice = phone(&net, "Alice").await;
    bob.hold_key_records(alice.key_records());
    let ends = dsip_transport::now_s() + 8;
    let request = GrantRequest {
        introduction: dsip_core::ulid::Ulid::generate().to_string(),
        requester: alice.identity().into(),
        scope: vec!["dsip.invite".into(), "dsip.subscribe".into()],
        valid_until: ends,
        profile: None,
    };
    let payload = |compact: &str| -> serde_json::Value {
        let part = compact.split('.').nth(1).expect("compact").to_string();
        serde_json::from_slice(&dsip_core::b64::decode(&part).expect("base64url")).expect("json")
    };
    let first = bob.grant_request(request).await.unwrap().expect("a grant");
    assert!(alice.hold_grant(&first).await.unwrap());
    alice.watch(bob.identity()).await;
    bob.set_presence(Some("busy"));
    until(&alice, bob.identity(), "Bob busy", |p| p.state == "busy" && p.unreadable == 0).await;
    assert_eq!(bob.grants_until().await.unwrap(), vec![(alice.identity().to_string(), ends)]);

    // a renewal that ends no later renews nothing; nor is there one for an identity that holds no grant
    let later = ends + 86_400;
    assert_eq!(bob.renew_grants_to(alice.identity(), ends, None).await.unwrap(), Vec::<String>::new());
    assert_eq!(bob.renew_grants_to("did:dsip:nobody", later, None).await.unwrap(), Vec::<String>::new());
    let sent = bob.renew_grants_to(alice.identity(), later, Some(serde_json::json!({"display_name": "Bob"}))).await.unwrap();
    assert_eq!(sent.len(), 1, "one grant issued to Alice, one that renews it");
    let (old, new) = (payload(&first), payload(&sent[0]));
    assert_eq!(new["session"], old["id"], "it follows the grant issued: {new}");
    assert_eq!((&new["scope"], &new["to"]), (&old["scope"], &old["to"]));
    assert_eq!(new["valid_until"], later);
    assert_eq!(new["profile"]["alg"], dsip_core::hpke::ALG, "the renewal carries the card the host gave: {new}");
    assert_eq!(bob.grants_until().await.unwrap(), vec![(alice.identity().to_string(), later)]);
    assert_eq!(bob.renew_grants_to(alice.identity(), later, None).await.unwrap(), Vec::<String>::new(), "renewed once");
    // the grantee holds it and subscribes again presenting it (P§7 "Renewing a share")
    assert!(alice.hold_grant(&sent[0]).await.unwrap(), "the grantee holds the grant that follows");
    alice.watch(bob.identity()).await;

    // past the first grant's end: no share ended for Alice, Bob's next record reaches her, and her call rings
    let wait = (ends + 2 - dsip_transport::now_s()).max(0) as u64;
    assert!(tokio::time::timeout(Duration::from_secs(wait), alice.share_ended()).await.is_err(), "the share did not end");
    bob.set_presence(Some("away"));
    let p = until(&alice, bob.identity(), "Bob away, after the first grant's end", |p| p.state == "away").await;
    assert_eq!(p.unreadable, 0);
    alice.hold_key_records(net.key_records());
    let _call = alice.call(bob.identity()).await.unwrap();
    let incoming = tokio::time::timeout(dsip_testkit::TIMEOUT, bob.incoming()).await.expect("Alice's call").expect("the phone runs");
    assert_eq!(incoming.from, alice.identity());
    assert!(matches!(incoming.call.state(), dsip_phone::CallState::Ringing), "admitted by the renewal: {:?}", incoming.call.state());
    assert_eq!(bob.revoke_grants_to(alice.identity()).await.unwrap(), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_revoked_grant_is_followed_by_a_new_one_without_an_introduction() {
    // §19.4 "Granting again after a revocation" (spec-gap 216): the grantee was sent no revocation and still holds
    // the revoked grant, so a grant that follows it is held in its place; it carries the keys the revocation
    // rotated to, and admits the watch and the calls again
    let net = Network::new();
    let bob = Phone::builder().identity(net.identity("Bob")).relay(net.url()).dialer(net.dialer()).seal_presence()
        .configure(|c| c.first_contact_required = true).build().await.expect("phone");
    let alice = phone(&net, "Alice").await;
    bob.hold_key_records(alice.key_records());
    let ends = dsip_transport::now_s() + 86_400;
    let scope = vec!["dsip.invite".to_string(), "dsip.subscribe".to_string()];
    let request = GrantRequest {
        introduction: dsip_core::ulid::Ulid::generate().to_string(),
        requester: alice.identity().into(),
        scope: scope.clone(),
        valid_until: ends,
        profile: None,
    };
    let payload = |compact: &str| -> serde_json::Value {
        let part = compact.split('.').nth(1).expect("compact").to_string();
        serde_json::from_slice(&dsip_core::b64::decode(&part).expect("base64url")).expect("json")
    };
    let first = bob.grant_request(request).await.unwrap().expect("a grant");
    assert!(alice.hold_grant(&first).await.unwrap());
    alice.watch(bob.identity()).await;
    bob.set_presence(Some("busy"));
    until(&alice, bob.identity(), "Bob busy", |p| p.state == "busy" && p.unreadable == 0).await;

    // nothing to grant again while the grant is live
    let again = |valid_until| dsip_phone::GrantAgain { identity: alice.identity().into(), scope: scope.clone(), valid_until, profile: None };
    assert_eq!(bob.revoked().await.unwrap(), Vec::<String>::new());
    assert_eq!(bob.grant_again(again(ends)).await.unwrap(), None, "a live grant is not granted again");
    assert_eq!(bob.granted().await.unwrap(), vec![alice.identity().to_string()], "and is not replaced by the attempt");

    assert_eq!(bob.revoke_grants_to(alice.identity()).await.unwrap(), 1);
    let ended = tokio::time::timeout(dsip_testkit::TIMEOUT, alice.share_ended()).await.expect("the share ends").expect("the phone runs");
    assert_eq!(ended.identity, bob.identity());
    assert_eq!(bob.revoked().await.unwrap(), vec![alice.identity().to_string()]);

    let later = ends + 86_400;
    let sent = bob.grant_again(again(later)).await.unwrap().expect("a grant that follows the revoked one");
    let (old, new) = (payload(&first), payload(&sent));
    assert_eq!(new["session"], old["id"], "it follows the revoked grant: {new}");
    assert_eq!((&new["scope"], &new["to"], &new["valid_until"]), (&old["scope"], &old["to"], &serde_json::json!(later)));
    assert_eq!(bob.revoked().await.unwrap(), Vec::<String>::new(), "followed once");
    assert_eq!(bob.grant_again(again(later)).await.unwrap(), None);
    assert_eq!(bob.granted().await.unwrap(), vec![alice.identity().to_string()]);

    // the grantee holds it in the revoked grant's place, reads Bob's records with the keys it brought, and rings him
    assert!(alice.hold_grant(&sent).await.unwrap(), "the grantee holds the grant that follows");
    // the watch that ended with the share is asked again by itself, at once and not at the end of its wait
    bob.set_presence(Some("away"));
    let p = until(&alice, bob.identity(), "Bob away, granted again", |p| p.state == "away").await;
    assert_eq!(p.unreadable, 0, "the new grant's keys open the records sealed after the rotation");
    alice.hold_key_records(net.key_records());
    let _call = alice.call(bob.identity()).await.unwrap();
    let incoming = tokio::time::timeout(dsip_testkit::TIMEOUT, bob.incoming()).await.expect("Alice's call").expect("the phone runs");
    assert!(matches!(incoming.call.state(), dsip_phone::CallState::Ringing), "admitted by the new grant: {:?}", incoming.call.state());
}

#[tokio::test(flavor = "multi_thread")]
async fn revoking_withdraws_every_grant_to_the_identity() {
    // P§12.5: revoking a grant that carries presence keys rotates them and re-issues the other grants that carry
    // them, under new ids. A second grant to the identity being revoked is one of those: it is withdrawn too.
    let net = Network::new();
    let bob = Phone::builder().identity(net.identity("Bob")).relay(net.url()).dialer(net.dialer()).seal_presence()
        .configure(|c| c.first_contact_required = true).build().await.expect("phone");
    let alice = phone(&net, "Alice").await;
    bob.hold_key_records(alice.key_records());
    let request = || GrantRequest {
        introduction: dsip_core::ulid::Ulid::generate().to_string(),
        requester: alice.identity().into(),
        scope: vec!["dsip.invite".to_string(), "dsip.subscribe".to_string()],
        valid_until: dsip_transport::now_s() + 86_400,
        profile: None,
    };
    bob.grant_request(request()).await.unwrap().expect("a grant");
    bob.grant_request(request()).await.unwrap().expect("a second grant");
    assert_eq!(bob.granted().await.unwrap(), vec![alice.identity().to_string()]);

    assert_eq!(bob.revoke_grants_to(alice.identity()).await.unwrap(), 2);
    assert_eq!(bob.granted().await.unwrap(), Vec::<String>::new(), "no grant to Alice is left");
}

#[tokio::test]
async fn revoking_a_device_changes_the_keys_and_the_grantees_read_on() {
    // §7.3 "After a device is revoked", P§12.5 "A new key agreement key" (2.0, spec-gap 236)
    let net = Network::new();
    let id = net.identity("Bob");
    let lost = net.device_of(&id, "Bob's laptop").device.did();
    let bob = Phone::builder().identity(id).relay(net.url()).dialer(net.dialer()).seal_presence().build().await.unwrap();
    let alice = phone(&net, "Alice").await;
    grant(&bob, &alice).await;
    bob.set_presence(Some("busy"));
    alice.watch(bob.identity()).await;
    until(&alice, bob.identity(), "Bob busy", |p| p.state == "busy" && p.source == "record").await;

    let mut key = bob.key_agreement();
    assert!(key.borrow_and_update().is_none(), "the key record's own key until now");
    bob.revoke_device(&lost, "lost").await.unwrap();
    tokio::time::timeout(dsip_testkit::TIMEOUT, key.changed()).await.expect("the host is told").unwrap();
    assert_eq!(key.borrow().as_ref().unwrap().withheld.keys().cloned().collect::<Vec<_>>(), vec![lost]);
    assert!(bob.revoke_device(bob.device(), "lost").await.is_err(), "not itself");

    let issued = tokio::time::timeout(dsip_testkit::TIMEOUT, bob.issued_grant()).await.expect("a re-grant").expect("the phone runs");
    assert_eq!(issued.to, alice.identity());
    alice.hold_grant(&issued.grant).await.unwrap();
    bob.set_presence(Some("dnd"));
    let p = until(&alice, bob.identity(), "Bob dnd, under the new key", |p| p.state == "dnd").await;
    assert_eq!(p.unreadable, 0);
}

#[tokio::test]
async fn a_watcher_follows_an_audience_to_its_new_tag() {
    // P§12.5 (2.0, spec-gap 236): the audience's tag changes with the key; the grantee asks again presenting the grant
    // that names the new one
    let net = Network::new();
    let mut cfg = net.config();
    cfg.presence = Some(dsip_transport::PresenceSealing { sealed: ["main".to_string()].into(), audiences: ["work".to_string()].into(), t_rotate: None });
    let id = net.identity("Bob");
    let lost = net.device_of(&id, "Bob's laptop").device.did();
    let mut bob = net.connect(id, cfg).await;
    let alice = phone(&net, "Alice").await;
    bob.agent.hold_key_records(&alice.key_records());
    let old = bob.agent.audience_tag("work");
    let grant = bob.agent.grant_request(&dsip_core::ulid::Ulid::generate().to_string(), alice.identity(), vec!["dsip.subscribe".into()],
                                        dsip_transport::now_s() + 3600, Some(old.clone())).await.unwrap().expect("a grant");
    alice.hold_grant(&grant).await.unwrap();
    let mut publisher = dsip_broadcast::presence::Publisher::new(&bob.identity(), &bob.device(), &bob.agent.relay().did.clone(), 300);
    let record = publisher.set_for(Some(&old), Some("away"), dsip_transport::now_s()).unwrap();
    bob.agent.send_presence(record, 300).await.unwrap();
    alice.watch(&bob.identity()).await;
    until(&alice, &bob.identity(), "Bob away for work", |p| p.state == "away" && p.source == "record").await;

    bob.agent.revoke_device(&lost, "compromised").await.unwrap();
    let next = bob.expect("the grant that follows", |e| if let dsip_transport::agent::AgentEvent::GrantIssued { grant, .. } = e { Some(grant.clone()) } else { None }).await;
    alice.hold_grant(&next).await.unwrap();
    let new = bob.agent.audience_tag("work");
    let now = dsip_transport::now_s();
    publisher.rename(&bob.agent.replaced_audience_tags(), now);
    let record = publisher.tick(now).expect("its record goes out again at once");
    assert_eq!(record["audience"], new.as_str());
    assert!(publisher.set_for(Some(&new), Some("busy"), now).is_none(), "then the interval applies");
    tokio::time::sleep(Duration::from_secs(6)).await;
    let record = publisher.tick(dsip_transport::now_s()).unwrap();
    bob.agent.send_presence(record, 300).await.unwrap();
    let p = until(&alice, &bob.identity(), "Bob busy, under the new tag", |p| p.state == "busy").await;
    assert_eq!(p.unreadable, 0);
}
