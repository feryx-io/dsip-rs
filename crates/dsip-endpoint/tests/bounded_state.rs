//! What an endpoint keeps for calls has a bound, whoever calls: what a refused invite names is not kept, a session
//! and its offers go once it has ended and the replay window has passed, a few calls ring at once, and what is
//! learned of peers gives way to the newer, never a contact's to a stranger's, never a live call's.
//!
//! Spec: §12.4 (session state after ENDED), §12.9 (replay ids), §19.4 (introductions), §7.2, §7.4.

use dsip_core::did::StaticResolver;
use dsip_core::envelope::sign;
use dsip_core::keys::KeyPair;
use dsip_core::REPLAY_WINDOW_S;
use dsip_endpoint::{Command, Core, CoreConfig, CoreEvent, IdentityKeys, Invite};
use dsip_session::{Emission, LocalEvent, SessionState, UiEvent};
use serde_json::Value;

const NOW: i64 = 1_790_000_000;

fn pair(n: u32, kind: u8) -> KeyPair {
    let mut seed = [kind; 32];
    seed[..4].copy_from_slice(&n.to_be_bytes());
    KeyPair::from_seed(seed)
}

/// Device `device` of the identity numbered `n`.
fn core_with(n: u32, device: u8, cfg: CoreConfig) -> Core {
    let (controller, device) = (pair(n, 1), pair(n, 100 + device));
    let payload = dsip_core::delegation::delegation_payload(&controller.did(), &device.did(), NOW - 60, NOW + 86_400, &["dsip.signaling"], Some(&device.mls_public()));
    let keys = IdentityKeys { identity: controller.did(), delegation: sign(&payload, &controller, &controller.kid()), device, display_name: format!("n{n}") };
    Core::new(keys, cfg, StaticResolver::default(), NOW)
}

fn core(n: u32) -> Core {
    core_with(n, 0, CoreConfig::default())
}

fn closed() -> CoreConfig {
    CoreConfig { first_contact_required: true, ..Default::default() }
}

fn frame(events: &[CoreEvent], ty: &str) -> Option<String> {
    events.iter().find_map(|e| match e { CoreEvent::Send { frame, msg_type, .. } if msg_type == ty => Some(frame.clone()), _ => None })
}

/// An invite from `from` to `to`, and its session.
fn invite(from: &mut Core, to: &Core, now: i64) -> (String, String) {
    let session = from.new_id(now);
    let ev = from.command(Command::PlaceCall { session: session.clone(), to: to.keys().identity.clone(), invite: Invite { clear_without_key: true, ..Default::default() } }, now).unwrap();
    (frame(&ev, "invite").unwrap(), session)
}

fn introduce(from: &mut Core, to: &Core, now: i64) -> (String, String) {
    let id = from.new_id(now);
    let ev = from.local(LocalEvent::Introduce { id: id.clone(), to: to.keys().identity.clone(), purpose: None, contact_token: None }, now).unwrap();
    (frame(&ev, "introduction").unwrap(), id)
}

fn reason(events: &[CoreEvent]) -> Option<String> {
    let env = dsip_core::envelope::Envelope::from_frame(&frame(events, "reject")?).unwrap();
    let p: Value = serde_json::from_slice(&dsip_core::b64::decode(&env.payload).unwrap()).unwrap();
    p["reason"].as_str().map(String::from)
}

fn offered(events: &[CoreEvent]) -> bool {
    events.iter().any(|e| matches!(e, CoreEvent::Emission(Emission::Ui(UiEvent::Offered))))
}

#[test]
fn what_a_refused_invite_names_is_not_kept() {
    let mut bob = core_with(0, 0, closed());
    let empty = bob.holdings();
    let mut last = String::new();
    for n in 1..=20 {
        let (f, _) = invite(&mut core(n), &bob, NOW);
        assert_eq!(reason(&bob.inbound(&f, NOW).unwrap()).as_deref(), Some("policy.first-contact-required"));
        last = f;
    }
    let held = bob.holdings();
    assert_eq!((held.offers, held.links, held.delegations, held.key_records), (empty.offers, empty.links, empty.delegations, empty.key_records));
    // §12.9: the id is remembered for the window all the same
    let again = bob.inbound(&last, NOW + 1).unwrap();
    assert!(matches!(&again[..], [CoreEvent::Rejected { code, .. }] if code == "duplicate-id"), "{again:?}");
    // §12.4: and the ended session until the window has passed
    bob.tick(NOW + REPLAY_WINDOW_S + 2).unwrap();
    assert_eq!(bob.holdings().sessions, 0);
}

#[test]
fn an_ended_session_goes_after_the_replay_window_and_a_live_one_stays() {
    let (mut alice, mut bob, mut carol) = (core(1), core(2), core(3));
    let (f, live) = invite(&mut alice, &bob, NOW);
    bob.inbound(&f, NOW).unwrap();
    bob.local(LocalEvent::Alert { session: live.clone(), ring_timeout: None }, NOW).unwrap();
    bob.local(LocalEvent::Accept { session: live.clone(), answered_by: None }, NOW).unwrap();
    let (f, ended) = invite(&mut carol, &bob, NOW);
    bob.inbound(&f, NOW).unwrap();
    assert_eq!(bob.holdings().offers, 2);
    bob.local(LocalEvent::AutoReject { session: ended.clone(), reason: "user.busy".into() }, NOW).unwrap();
    bob.tick(NOW + 1).unwrap();
    assert_eq!(bob.holdings().offers, 1, "an ended call's offer goes at once");
    assert_eq!(bob.endpoint().session(&ended).map(|s| s.state), Some(SessionState::Ended), "§12.4: its state is kept for the window");
    bob.tick(NOW + REPLAY_WINDOW_S + 1).unwrap();
    assert!(bob.endpoint().session(&ended).is_none());
    assert_eq!(bob.endpoint().session(&live).map(|s| s.state), Some(SessionState::Active));
    assert_eq!(bob.holdings().offers, 1);
    // a day later the call is still up, and what is known of the other side with it
    bob.tick(NOW + 80_000).unwrap();
    assert_eq!(bob.endpoint().session(&live).map(|s| s.state), Some(SessionState::Active));
    assert!(bob.endpoint().identities().contains_key(&alice.keys().device.did()));
}

#[test]
fn an_offer_nobody_answers_ends_some_time_after_its_invite() {
    // a host that leaves the call silent: nothing rings, so no timer runs
    let (mut alice, mut bob) = (core(1), core(2));
    let (f, sid) = invite(&mut alice, &bob, NOW);
    bob.inbound(&f, NOW).unwrap();
    bob.tick(NOW + 60).unwrap();
    assert_eq!(bob.endpoint().session(&sid).map(|s| s.state), Some(SessionState::Offered));
    bob.tick(NOW + 3 * REPLAY_WINDOW_S).unwrap();
    bob.tick(NOW + 5 * REPLAY_WINDOW_S).unwrap();
    assert_eq!((bob.holdings().sessions, bob.holdings().offers), (0, 0));
}

#[test]
fn a_few_calls_ring_at_once_and_a_contact_still_gets_through() {
    let mut bob = core(0);
    // one identity, its fifth call at once
    let mut busy = core(1);
    for i in 0..5 {
        let (f, _) = invite(&mut busy, &bob, NOW);
        let ev = bob.inbound(&f, NOW).unwrap();
        assert_eq!(offered(&ev), i < 4, "call {i}");
        assert_eq!(reason(&ev).as_deref(), (i == 4).then_some("endpoint.unavailable"));
    }
    // others nobody here knows, until half the room is theirs
    let taken = (2..12).filter(|n| { let (f, _) = invite(&mut core(*n), &bob, NOW); offered(&bob.inbound(&f, NOW).unwrap()) }).count();
    assert_eq!(taken, 4);
    // a contact rings all the same
    let mut carol = core(20);
    bob.endpoint_mut().contacts.allow.insert(carol.keys().identity.clone());
    let (f, _) = invite(&mut carol, &bob, NOW);
    assert!(offered(&bob.inbound(&f, NOW).unwrap()));
    // an invite that ran out rings no more: there is room again
    let (f, _) = invite(&mut core(30), &bob, NOW + 60);
    assert!(offered(&bob.inbound(&f, NOW + 60).unwrap()));
}

#[test]
fn an_identity_has_few_requests_waiting_and_the_latest_stay() {
    let mut bob = core_with(0, 0, closed());
    let mut carol = core(1);
    bob.endpoint_mut().contacts.allow.insert(carol.keys().identity.clone());
    let (f, hers) = introduce(&mut carol, &bob, NOW);
    bob.inbound(&f, NOW).unwrap();
    let mut mallory = core(2);
    let mut last = String::new();
    for i in 0..10 {
        let (f, id) = introduce(&mut mallory, &bob, NOW + i);
        bob.inbound(&f, NOW + i).unwrap();
        last = id;
    }
    let requests: Vec<String> = bob.requests().into_iter().map(|(id, _)| id).collect();
    assert_eq!(requests.len(), 5, "{requests:?}");
    assert!(requests.contains(&hers) && requests.contains(&last));
}

#[test]
fn a_contact_file_with_more_than_is_kept_now_still_loads() {
    let mut file = core(0).contacts();
    for n in 0..1_000 {
        file.requests.insert(format!("01HZ{n:022}"), (format!("did:dsip:i{n}"), format!("did:dsip:d{n}")));
    }
    let file: dsip_endpoint::ContactFile = serde_json::from_str(&serde_json::to_string(&file).unwrap()).unwrap();
    let mut bob = core(0);
    bob.load_contacts(&file);
    assert_eq!(bob.requests().len(), 1_000);
}

#[test]
fn what_is_learned_of_strangers_gives_way_and_a_contacts_does_not() {
    let mut bob = core_with(0, 0, closed());
    let mut carol = core(1);
    let (her, device) = (carol.keys().identity.clone(), carol.keys().device.did());
    let (f, intro) = introduce(&mut carol, &bob, NOW);
    bob.inbound(&f, NOW).unwrap();
    let id = bob.new_id(NOW);
    bob.local(LocalEvent::Grant { introduction: intro, id, scope: vec![], valid_until: NOW + 86_400 * 30, presence_audience: None }, NOW).unwrap();
    // devices of one stranger, one after the other: the latest are known
    let mut last = String::new();
    for d in 0..20 {
        let mut s = core_with(2, d, CoreConfig::default());
        last = s.keys().device.did();
        let (f, _) = introduce(&mut s, &bob, NOW + 1 + d as i64);
        bob.inbound(&f, NOW + 1 + d as i64).unwrap();
    }
    let theirs = pair(2, 1).did();
    let known: Vec<&String> = bob.endpoint().identities().iter().filter(|(_, i)| **i == theirs).map(|(d, _)| d).collect();
    assert_eq!(known.len(), 16);
    assert!(known.contains(&&last));
    // and strangers without number
    for n in 0..900 {
        let mut s = core(1_000 + n);
        let (f, _) = introduce(&mut s, &bob, NOW + 30);
        bob.inbound(&f, NOW + 30).unwrap();
    }
    let held = bob.holdings();
    assert!(held.links <= 512 && held.delegations <= 512, "{held:?}");
    assert!(held.key_records <= 2 * 512 + 4, "{held:?}");
    assert!(held.requests <= 256, "{held:?}");
    assert_eq!(bob.endpoint().identities().get(&device), Some(&her));
    let file = bob.contacts();
    assert!(!file.key_records.is_empty(), "the grantee's record is still there to seal to");
    // her call is taken with what is held of her
    let (f, _) = invite(&mut carol, &bob, NOW + 31);
    assert!(offered(&bob.inbound(&f, NOW + 31).unwrap()));
}
