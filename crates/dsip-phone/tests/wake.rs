//! A phone registering to be woken (W§4.2) through the phone's own API: enrolled at a gateway, registered with its
//! relay, asleep, then woken for a call with a hint it opens; a registration the relay refuses, one removed, and a
//! relay that wakes no one.
//!
//! Spec: W§3, W§4.2, W§4.4, W§5.1, W§5.3 (`wake-revoke`), W§6.

use std::time::Duration;

use dsip_core::keys::KeyPair;
use dsip_phone::Phone;
use dsip_testkit::{push, Network, PushGateway};
use dsip_transport::wake::{enrol, Answer};
use serde_json::{json, Value};

async fn phone(net: &Network, name: &str) -> Phone {
    Phone::builder().identity(net.identity(name)).relay(net.url()).dialer(net.dialer()).build().await.expect("phone")
}

/// Enrol `token` at the gateway and register `bob` with his relay; the relay's answer and the seal secret.
async fn register(gw: &PushGateway, net: &Network, bob: &Phone, token: &str) -> (Answer, [u8; 32]) {
    register_for(gw, net, bob, token, None).await
}

/// [`register`], to be woken for `callers` (W§4.2).
async fn register_for(gw: &PushGateway, net: &Network, bob: &Phone, token: &str, callers: Option<&str>) -> (Answer, [u8; 32]) {
    let wake_key = KeyPair::generate();
    let handle = enrol(&gw.client, &gw.did, &wake_key, "fcm", push::APP, token, None).await.expect("enrolled");
    assert_eq!(bob.relay_did(), net.relay().did());
    let reg = dsip_wake::registration(&wake_key, bob.relay_did(), &gw.did, &handle, dsip_transport::now_s());
    let (secret, public) = dsip_wake::seal_keys();
    (bob.wake_register(reg, Some(public), None, callers.map(String::from)).await.expect("an answer"), secret)
}

/// The pushes, once there are `n`.
async fn pushes(gw: &PushGateway, n: usize) -> Vec<Value> {
    tokio::time::timeout(dsip_testkit::TIMEOUT, async {
        loop {
            let p = gw.recorder.pushes();
            if p.len() >= n {
                return p;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("{n} pushes never came: {:?}", gw.recorder.pushes()))
}

#[tokio::test]
async fn a_registered_phone_asleep_is_woken_for_a_call_with_a_hint_it_opens() {
    let gw = PushGateway::start().await;
    let net = Network::waking(&gw);
    let bob = phone(&net, "Bob").await;
    let wake = bob.relay_wake().expect("the relay wakes");
    assert!(wake["profiles"].as_array().unwrap().contains(&json!("wake/0.1")), "{wake}");
    let (answer, secret) = register(&gw, &net, &bob, "fcm-token-bob").await;
    assert_eq!(answer, Answer::Accepted { handle: None });
    let bob_identity = bob.identity().to_string();
    bob.close().await.unwrap();
    tokio::time::sleep(Duration::from_millis(300)).await;

    let alice = phone(&net, "Alice").await;
    alice.hold_key_records(net.key_records());
    let call = alice.call(&bob_identity).await.expect("placed");
    let p = pushes(&gw, 1).await;
    let data = &p[0]["data"]["dsip-wake"];
    assert_eq!((p[0]["class"].as_str(), p[0]["token"].as_str()), (Some("call"), Some("fcm-token-bob")));
    assert_eq!(data["session"].as_str(), Some(call.session()));
    let hint = dsip_wake::open_hint(&data["sealed"], call.session(), &secret).expect("the hint opens");
    assert_eq!(hint, json!({"from": alice.device(), "on_behalf_of": alice.identity()}));
}

/// W§5.1 "Whose call" (2.0, spec-gap 242), through the phones' own API: Alice's phone presents the grant it holds with
/// every call it places, so Bob's, registered `callers: granted`, is woken for her and not for Carol.
#[tokio::test]
async fn a_phone_registered_for_granted_callers_sleeps_through_the_others() {
    let gw = PushGateway::start().await;
    let net = Network::waking(&gw);
    let alice = net.identity("Alice");
    let alice_dir = alice.dir.clone();
    let alice = Phone::builder().identity(alice).relay(net.url()).dialer(net.dialer()).build().await.expect("phone");
    let (bob, carol) = (phone(&net, "Bob").await, phone(&net, "Carol").await);
    let request = dsip_phone::GrantRequest {
        introduction: dsip_core::ulid::Ulid::generate().to_string(),
        requester: alice.identity().into(),
        scope: vec!["dsip.invite".into()],
        valid_until: dsip_transport::now_s() + 86_400,
        profile: None,
    };
    let grant = bob.grant_request(request).await.unwrap().expect("a grant");
    assert!(alice.hold_grant(&grant).await.unwrap());
    let (answer, _) = register_for(&gw, &net, &bob, "fcm-token-bob", Some(dsip_wake::CALLERS_GRANTED)).await;
    assert_eq!(answer, Answer::Accepted { handle: None });
    let bob_identity = bob.identity().to_string();
    bob.close().await.unwrap();
    tokio::time::sleep(Duration::from_millis(300)).await;

    carol.hold_key_records(net.key_records());
    let hers = carol.call(&bob_identity).await.expect("placed");
    alice.hold_key_records(net.key_records());
    let call = alice.call(&bob_identity).await.expect("placed");
    pushes(&gw, 1).await;
    // the same identity's phone, told to omit the signed grant: Bob sleeps through its call, which is held for him
    alice.close().await.unwrap();
    let alice = Phone::builder().identity(dsip_phone::Identity::load(&alice_dir).unwrap()).relay(net.url()).dialer(net.dialer())
        .grant_claims(dsip_phone::GrantClaims::Omitted).build().await.expect("phone");
    let quiet = alice.call(&bob_identity).await.expect("placed");
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(quiet.state(), dsip_phone::CallState::Calling, "held, and its caller told nothing");
    let woken: Vec<Value> = gw.recorder.pushes().iter().map(|p| p["data"]["dsip-wake"]["session"].clone()).collect();
    assert_eq!(woken, vec![json!(call.session())], "Carol's is {}", hers.session());
}

#[tokio::test]
async fn a_registration_naming_another_waker_is_refused() {
    let gw = PushGateway::start().await;
    let net = Network::waking(&gw);
    let bob = phone(&net, "Bob").await;
    let wake_key = KeyPair::generate();
    let handle = enrol(&gw.client, &gw.did, &wake_key, "fcm", push::APP, "fcm-token", None).await.expect("enrolled");
    let reg = dsip_wake::registration(&wake_key, "did:web:another.relay.example", &gw.did, &handle, dsip_transport::now_s());
    let answer = bob.wake_register(reg, None, None, None).await.expect("an answer");
    assert!(matches!(&answer, Answer::Refused { reason, .. } if reason == "wake.waker-mismatch"), "{answer:?}");
}

#[tokio::test]
async fn a_removed_registration_wakes_nothing() {
    let gw = PushGateway::start().await;
    let net = Network::waking(&gw);
    let bob = phone(&net, "Bob").await;
    let (answer, _) = register(&gw, &net, &bob, "fcm-token-bob").await;
    assert_eq!(answer, Answer::Accepted { handle: None });
    assert_eq!(bob.wake_remove().await.expect("an answer"), Answer::Accepted { handle: None });
    let bob_identity = bob.identity().to_string();
    bob.close().await.unwrap();
    tokio::time::sleep(Duration::from_millis(300)).await;

    let alice = phone(&net, "Alice").await;
    alice.hold_key_records(net.key_records());
    let _call = alice.call(&bob_identity).await.expect("placed");
    tokio::time::sleep(Duration::from_millis(1000)).await;
    assert!(gw.recorder.pushes().is_empty(), "{:?}", gw.recorder.pushes());
}

/// W§5.3 (2.0, spec-gap 243): a phone that stops being woken by its relay says so to the relay and to the gateway. With
/// the relay out of reach the gateway is told all the same.
#[tokio::test]
async fn a_phone_that_stops_being_woken_by_its_relay_ends_it_at_the_gateway_too() {
    let gw = PushGateway::start().await;
    let net = Network::waking(&gw);
    let bob = phone(&net, "Bob").await;
    let wake_key = KeyPair::generate();
    let handle = enrol(&gw.client, &gw.did, &wake_key, "fcm", push::APP, "fcm-token-bob", None).await.expect("enrolled");
    let register = || dsip_wake::registration(&wake_key, bob.relay_did(), &gw.did, &handle, dsip_transport::now_s());
    assert_eq!(bob.wake_register(register(), None, None, None).await.unwrap(), Answer::Accepted { handle: None });
    let stopped = bob.wake_stop(&gw.client, &gw.did, &wake_key, &handle).await;
    assert_eq!(stopped.removed.unwrap(), Answer::Accepted { handle: None });
    stopped.revoked.expect("the gateway holds it");
    // the relay takes a registration of the same handle, and it wakes nothing
    assert_eq!(bob.wake_register(register(), None, None, None).await.unwrap(), Answer::Accepted { handle: None });
    let bob_identity = bob.identity().to_string();
    bob.close().await.unwrap();
    tokio::time::sleep(Duration::from_millis(300)).await;
    let alice = phone(&net, "Alice").await;
    alice.hold_key_records(net.key_records());
    let _call = alice.call(&bob_identity).await.expect("placed");
    tokio::time::sleep(Duration::from_millis(1000)).await;
    assert!(gw.recorder.pushes().is_empty(), "{:?}", gw.recorder.pushes());

    // no relay to send `remove` to: the phone is closed
    let stopped = bob.wake_stop(&gw.client, &gw.did, &wake_key, &handle).await;
    assert!(stopped.removed.is_err());
    stopped.revoked.expect("the gateway holds it");
}

#[tokio::test]
async fn a_relay_that_wakes_no_one_says_nothing_of_it() {
    let net = Network::new();
    let bob = phone(&net, "Bob").await;
    assert!(bob.relay_wake().is_none());
}

#[tokio::test]
async fn an_enrolment_for_an_app_the_gateway_does_not_push_for_is_refused() {
    let gw = PushGateway::start().await;
    let err = enrol(&gw.client, &gw.did, &KeyPair::generate(), "fcm", "another.app", "t", None).await.unwrap_err();
    assert!(matches!(&err, dsip_transport::wake::WakeError::Refused(r) if r == "wake.unsupported-app"), "{err}");
}

/// A relay that wakes and keeps hint schedules, publishing to a hints node; the node's URL.
async fn scheduling(gw: &PushGateway) -> (Network, String) {
    let node = dsip_testkit::hints::hints_node().await;
    (Network::scheduling(gw, &node), node)
}

/// W§4.5 at a relay: a phone leaves the hints of the time it will sleep, and the relay publishes each at its time,
/// byte for byte, so an identity with a relay and no mailbox stays findable. A schedule with another identity's hint
/// is refused whole.
#[tokio::test(flavor = "multi_thread")]
async fn a_sleeping_phone_stays_findable_through_the_hints_its_relay_publishes_for_it() {
    let gw = PushGateway::start().await;
    let (net, node) = scheduling(&gw).await;
    let id = net.identity("Bob");
    let (bob_did, device, delegation) = (id.meta.identity.clone(), id.device.clone(), id.delegation.clone());
    let bob = Phone::builder().identity(id).relay(net.url()).dialer(net.dialer()).build().await.expect("phone");
    assert!(bob.relay_keeps_schedules(), "the relay says it keeps hint schedules (W§4.4): {:?}", bob.relay_wake());

    let now = dsip_transport::now_s();
    let advertised = dsip_transport::hints::endpoints(Some(net.url()), None);
    let scheduled: Vec<_> = [now + 2, now + 2 + dsip_transport::hints::SCHEDULE_STEP_S]
        .into_iter()
        .map(|at| dsip_transport::hints::reachability(&bob_did, &device, &delegation, &advertised, at, 3600))
        .collect();
    // the schedule carries the credential bundle its hints name (W§4.5): without it the relay, which holds none for
    // this device, refuses the hints
    let hints: Vec<_> = scheduled.iter().map(|s| s.hint.clone()).collect();
    let bare = bob.hint_schedule(&hints, None).await.expect("an answer");
    assert!(matches!(&bare, Answer::Refused { reason, .. } if reason == "wake.schedule-invalid"), "{bare:?}");
    assert_eq!(bob.hint_schedule(&hints, Some(&scheduled[0].credentials)).await.expect("an answer"), Answer::Accepted { handle: None });

    // another identity's hint in Bob's schedule: refused (W§4.5 check 1), and what he left stays
    let eve = net.identity("Eve");
    let hers = dsip_transport::hints::reachability(&eve.meta.identity, &eve.device, &eve.delegation, &advertised, now + 9, 3600);
    let refused = bob.hint_schedule(std::slice::from_ref(&hers.hint), Some(&hers.credentials)).await.expect("an answer");
    assert!(matches!(&refused, Answer::Refused { reason, .. } if reason == "wake.schedule-invalid"), "{refused:?}");

    // Bob sleeps; nothing of his is on the node until the first hint's time
    bob.close().await.unwrap();
    let client = dsip_transport::hints::HintsClient::new(vec![node], None).expect("a client");
    assert!(client.frames(&bob_did).await.is_empty(), "not published before its time");
    let published = tokio::time::timeout(Duration::from_secs(15), async {
        loop {
            if let Some(f) = client.frames(&bob_did).await.into_iter().next() {
                return f;
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
    })
    .await
    .expect("the relay published Bob's scheduled hint at its time");
    assert_eq!(published, scheduled[0].frame(), "the hint Bob signed, byte for byte");
}

#[tokio::test]
async fn a_relay_with_no_hints_node_keeps_no_schedules_and_says_so() {
    let gw = PushGateway::start().await;
    let net = Network::waking(&gw);
    let id = net.identity("Bob");
    let (bob_did, device, delegation) = (id.meta.identity.clone(), id.device.clone(), id.delegation.clone());
    let bob = Phone::builder().identity(id).relay(net.url()).dialer(net.dialer()).build().await.expect("phone");
    assert!(bob.relay_wake().is_some() && !bob.relay_keeps_schedules(), "it wakes, and keeps no schedules");
    let now = dsip_transport::now_s();
    let advertised = dsip_transport::hints::endpoints(Some(net.url()), None);
    let hint = dsip_transport::hints::reachability(&bob_did, &device, &delegation, &advertised, now + 60, 3600);
    let refused = bob.hint_schedule(std::slice::from_ref(&hint.hint), Some(&hint.credentials)).await.expect("an answer");
    assert!(matches!(&refused, Answer::Refused { reason, .. } if reason == "transport.routing-refused"), "{refused:?}");
}

/// §12.9 T-Establish and invite validity: a phone that waits longer for the callee's holds its invite as long, so a
/// device woken after the usual 30 s still gets the call.
#[tokio::test]
async fn a_call_waits_as_long_as_it_is_told_for_a_phone_to_wake() {
    let gw = PushGateway::start().await;
    let net = Network::waking(&gw);
    let bob = phone(&net, "Bob").await;
    let (answer, _) = register(&gw, &net, &bob, "fcm-token-bob").await;
    assert_eq!(answer, Answer::Accepted { handle: None });
    let bob_identity = bob.identity().to_string();
    bob.close().await.unwrap();
    tokio::time::sleep(Duration::from_millis(300)).await;

    let mut placed = vec![];
    // (asked for, whether the call goes on after 17 s, how long its invite lasts)
    for (name, wait, goes_on, valid_s) in [("Alice", Some(45), true, 45), ("Carol", None, false, 30), ("Dave", Some(1), false, 30), ("Erin", Some(600), true, 60)] {
        let mut b = Phone::builder().identity(net.identity(name)).relay(net.url()).dialer(net.dialer());
        if let Some(s) = wait {
            b = b.establish_timeout(Duration::from_secs(s));
        }
        let p = b.build().await.expect("phone");
        p.hold_key_records(net.key_records());
        let before = dsip_transport::now_s();
        let call = p.call(&bob_identity).await.expect("placed");
        let session = call.session().to_string();
        placed.push((name, p, call, goes_on, valid_s, session, before));
    }
    // the push says until when the relay holds the invite: its `expires_at`
    let pushed = pushes(&gw, placed.len()).await;
    for (name, _, call, _, valid_s, session, before) in &placed {
        let push = pushed.iter().find(|p| p["data"]["dsip-wake"]["session"].as_str() == Some(session)).expect("a push for the call");
        let lasts = push["deliver_by"].as_i64().expect("deliver_by") - before;
        assert!((*valid_s..valid_s + 5).contains(&lasts), "{name}'s invite lasts {lasts} s");
        assert_eq!(call.state(), dsip_phone::CallState::Calling, "{name}");
    }
    tokio::time::sleep(Duration::from_secs(17)).await;
    for (name, _, call, goes_on, ..) in &placed {
        let calling = call.state() == dsip_phone::CallState::Calling;
        assert_eq!(calling, *goes_on, "{name}: {:?}", call.state());
        if !goes_on {
            assert!(format!("{:?}", call.state()).contains("session.timeout"), "{name}: {:?}", call.state());
        }
    }
}

/// P§13 (2.0, spec-gap 275): a phone that can be woken leaves with its relay what is shown of it while it sleeps, sealed when it
/// seals its presence; whoever watches it goes on seeing that once it is gone, and no longer once it says it is invisible.
#[tokio::test]
async fn a_phone_that_sleeps_is_seen_as_reachable() {
    let gw = PushGateway::start().await;
    let net = Network::waking(&gw);
    for (seals, name) in [(false, "Bob"), (true, "Dave")] {
        let builder = |id| {
            let b = Phone::builder().identity(id).relay(net.url()).dialer(net.dialer());
            if seals { b.seal_presence() } else { b }
        };
        let bob = builder(net.identity(name)).build().await.expect("phone");
        let alice = phone(&net, "Alice").await;
        bob.hold_key_records(alice.key_records());
        let request = dsip_phone::GrantRequest {
            introduction: dsip_core::ulid::Ulid::generate().to_string(),
            requester: alice.identity().into(),
            scope: vec!["dsip.subscribe".into()],
            valid_until: dsip_transport::now_s() + 86_400,
            profile: None,
        };
        let grant = bob.grant_request(request).await.unwrap().expect("a grant");
        assert!(alice.hold_grant(&grant).await.unwrap());
        let target = bob.identity().to_string();
        let mut rx = alice.presence();
        let mut seen = async |what: &str, state: &str, source: &str| {
            let shown = tokio::time::timeout(dsip_testkit::TIMEOUT, async {
                while !rx.borrow_and_update().get(&target).is_some_and(|p| (p.state.as_str(), p.source.as_str(), p.unreadable) == (state, source, 0)) {
                    rx.changed().await.expect("the phone runs");
                }
            });
            assert!(shown.await.is_ok(), "{name}: {what}: {:?}", alice.presence().borrow().clone());
        };

        assert!(bob.relay_keeps_resting());
        assert_eq!(register(&gw, &net, &bob, "fcm-token").await.0, Answer::Accepted { handle: None });
        alice.watch(bob.identity()).await;
        seen("bound, and nothing said", "available", "assertion").await;
        bob.set_resting(Some("reachable"));
        seen("bound, and not in use", "reachable", "record").await;
        bob.set_presence(Some("available"));
        seen("in use", "available", "record").await;
        bob.set_presence(Some("busy"));
        tokio::time::sleep(Duration::from_millis(200)).await;
        bob.set_resting(Some("offline"));
        seen("on a call", "busy", "record").await;
        bob.close().await.unwrap();
    }
    // asleep, with nothing said but what it left
    let (bob, alice) = (phone(&net, "Erin").await, phone(&net, "Frank").await);
    assert_eq!(register(&gw, &net, &bob, "fcm-token").await.0, Answer::Accepted { handle: None });
    bob.hold_key_records(alice.key_records());
    let request = dsip_phone::GrantRequest {
        introduction: dsip_core::ulid::Ulid::generate().to_string(), requester: alice.identity().into(), scope: vec!["dsip.subscribe".into()],
        valid_until: dsip_transport::now_s() + 86_400, profile: None,
    };
    let grant = bob.grant_request(request).await.unwrap().expect("a grant");
    assert!(alice.hold_grant(&grant).await.unwrap());
    bob.set_resting(Some("reachable"));
    tokio::time::sleep(Duration::from_millis(300)).await;
    let target = bob.identity().to_string();
    bob.close().await.unwrap();
    tokio::time::sleep(Duration::from_millis(300)).await;
    alice.watch(&target).await;
    let mut rx = alice.presence();
    let shown = tokio::time::timeout(dsip_testkit::TIMEOUT, rx.wait_for(|m| m.get(&target).is_some_and(|p| p.state == "reachable" && p.source == "record"))).await;
    assert!(shown.is_ok(), "{:?}", alice.presence().borrow().clone());
}
