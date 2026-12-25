//! Whose grant answers an introduction this device sent: the identity it was sent to. A grant naming the introduction
//! from another identity names nothing, however it arrives (through the relay, or handed over by the host from a
//! mailbox), and the request stays pending for the answer. The answer, once held, is presented on every invite sent
//! under it.
//!
//! Spec: §19.4 "Outcomes" (the answer to an introduction is the introduced identity's; DSIP spec-gap 239; an `invite`
//! presents the signed grant in `claims`, DSIP spec-gap 242).

use dsip_core::did::StaticResolver;
use dsip_core::envelope::{sign, Envelope};
use dsip_core::keys::KeyPair;
use dsip_endpoint::{Command, Core, CoreConfig, CoreEvent, GrantClaims, IdentityKeys, Invite};
use dsip_session::LocalEvent;
use serde_json::{json, Value};

const NOW: i64 = 1_790_000_000;

fn core(seed: u8, name: &str) -> Core {
    let controller = KeyPair::from_seed([seed; 32]);
    let device = KeyPair::from_seed([seed.wrapping_add(100); 32]);
    let payload = dsip_core::delegation::delegation_payload(&controller.did(), &device.did(), NOW - 60, NOW + 86_400, &["dsip.signaling"], Some(&device.mls_public()));
    let keys = IdentityKeys { identity: controller.did(), delegation: sign(&payload, &controller, &controller.kid()), device, display_name: name.into() };
    Core::new(keys, CoreConfig::default(), StaticResolver::default(), NOW)
}

fn frames(events: &[CoreEvent], ty: &str) -> Vec<String> {
    events.iter().filter_map(|e| match e { CoreEvent::Send { frame, msg_type, .. } if msg_type == ty => Some(frame.clone()), _ => None }).collect()
}

/// A ULID of `NOW` ending in `tail` (§10.3: its time is the message's `issued_at`).
fn ulid(tail: &str) -> String {
    let base = dsip_core::ulid::Ulid::from_parts(NOW as u64 * 1000, [0; 10]).to_string();
    format!("{}{tail}", &base[..26 - tail.len()])
}

/// A grant of `by`'s to `to`, naming `session`, as `by`'s device signs one.
fn grant_naming(by: &mut Core, to: &str, session: &str) -> String {
    let p = json!({"dsip": {"core": "2.0", "min_core": "2.0", "profiles": [], "extensions": [], "critical": []},
                   "type": "grant", "to": to, "session": session, "scope": ["dsip.invite"], "valid_until": NOW + 3600});
    by.sign_payload(p, NOW, 30).unwrap()
}

#[test]
fn a_grant_naming_our_introduction_from_another_identity_leaves_it_pending() {
    let (mut alice, mut bob, mut carol) = (core(1, "Alice"), core(2, "Bob"), core(3, "Carol"));
    let (me, intro) = (alice.keys().identity.clone(), ulid("A"));
    let to = bob.keys().identity.clone();
    let sent = alice.local(LocalEvent::Introduce { id: intro.clone(), to, purpose: None, contact_token: None }, NOW).unwrap();
    assert!(alice.contacts().pending_sent.contains_key(&intro));

    // Carol's grant names the introduction that went to Bob: handed over by the host, it is not held
    let hers = grant_naming(&mut carol, &me, &intro);
    let (held, _) = alice.hold_grant(&hers, NOW).unwrap();
    assert!(!held, "not the introduced identity's: no answer");
    assert!(alice.contacts().pending_sent.contains_key(&intro), "the request stays pending");
    assert!(alice.contacts().grants_held.is_empty());
    // nor through the relay
    alice.inbound(&grant_naming(&mut carol, &me, &intro), NOW).unwrap();
    assert!(alice.contacts().pending_sent.contains_key(&intro));
    assert!(alice.contacts().grants_held.is_empty());

    // Bob's own grant is the answer
    bob.inbound(&frames(&sent, "introduction")[0], NOW).unwrap();
    let ev = bob
        .local(LocalEvent::Grant { introduction: intro.clone(), id: ulid("B"), scope: vec!["dsip.invite".into()], valid_until: NOW + 3600, presence_audience: None }, NOW)
        .unwrap();
    let (held, _) = alice.hold_grant(&frames(&ev, "grant")[0], NOW).unwrap();
    assert!(held, "the introduced identity's grant is held");
    assert!(alice.contacts().pending_sent.is_empty());
    assert_eq!(alice.contacts().grants_held.values().map(|g| g.identity.clone()).collect::<Vec<_>>(), vec![bob.keys().identity.clone()]);
}

#[test]
fn a_grant_for_an_introduction_the_host_sent_is_held_as_before() {
    // the introduction went through the messaging device and its mailbox (M§14.1): the engine holds no entry for it
    let (mut alice, mut bob) = (core(1, "Alice"), core(2, "Bob"));
    let me = alice.keys().identity.clone();
    let (held, _) = alice.hold_grant(&grant_naming(&mut bob, &me, &ulid("C")), NOW).unwrap();
    assert!(held);
    assert!(alice.contacts().pending_sent.is_empty());
}

fn payload(frame: &str) -> Value {
    let env = Envelope::from_frame(frame).unwrap();
    serde_json::from_slice(&dsip_core::b64::decode(&env.payload).unwrap()).unwrap()
}

/// The invite `from` sends to `to`: its frame and its payload.
fn invite(from: &mut Core, to: &str, session: &str) -> (String, Value) {
    let ev = from.command(Command::PlaceCall { session: session.into(), to: to.into(), invite: Invite { clear_without_key: true, ..Default::default() } }, NOW).unwrap();
    let frame = frames(&ev, "invite").remove(0);
    let p = payload(&frame);
    (frame, p)
}

#[test]
fn an_invite_presents_the_signed_grant_it_is_sent_under() {
    // §19.4, W§5.1 "Whose call" (2.0, spec-gap 242)
    let (mut alice, mut bob) = (core(1, "Alice"), core(2, "Bob"));
    let (me, to) = (alice.keys().identity.clone(), bob.keys().identity.clone());
    let (_, p) = invite(&mut alice, &to, &ulid("1"));
    assert!(p.get("grant").is_none() && p.get("claims").is_none(), "nothing held, nothing presented");

    let first = grant_naming(&mut bob, &me, &ulid("C"));
    assert!(alice.hold_grant(&first, NOW).unwrap().0);
    let (frame, p) = invite(&mut alice, &to, &ulid("2"));
    let as_claim = |frame: &str| json!({"type": "dsip-grant", "grant": serde_json::from_str::<Value>(frame).unwrap()});
    assert_eq!(p["grant"], payload(&first)["id"], "the id stays");
    assert_eq!(p["claims"], json!([as_claim(&first)]), "the envelope as Bob's device signed it");
    // the callee takes an invite that carries claims: it rings
    let ev = bob.inbound(&frame, NOW).unwrap();
    assert!(ev.iter().any(|e| matches!(e, CoreEvent::Received { message, refused: false, .. } if message.msg_type == "invite")), "{ev:?}");
    assert!(frames(&ev, "reject").is_empty() && frames(&ev, "error").is_empty(), "{ev:?}");

    // a host that calls peers from before `claims` names the grant by id only
    alice.set_grant_claims(GrantClaims::Omitted);
    let (frame, p) = invite(&mut alice, &to, &ulid("7"));
    assert_eq!(p["grant"], payload(&first)["id"]);
    assert!(p.get("claims").is_none(), "{p}");
    let ev = bob.inbound(&frame, NOW).unwrap();
    assert!(frames(&ev, "error").is_empty() && ev.iter().any(|e| matches!(e, CoreEvent::Received { refused: false, .. })), "{ev:?}");
    alice.set_grant_claims(GrantClaims::Presented);
    assert_eq!(invite(&mut alice, &to, &ulid("8")).1["claims"], json!([as_claim(&first)]));

    // the signed grant outlasts a restart with the contacts
    let kept = alice.contacts();
    let mut again = core(1, "Alice");
    again.load_contacts(&kept);
    assert_eq!(invite(&mut again, &to, &ulid("3")).1["claims"], json!([as_claim(&first)]));
    // contacts from before the signed grant was kept: the id alone
    let mut old = kept.clone();
    old.grant_frames.clear();
    let mut before = core(1, "Alice");
    before.load_contacts(&old);
    let (_, p) = invite(&mut before, &to, &ulid("4"));
    assert!(p["grant"].is_string() && p.get("claims").is_none());

    // let in again by a later introduction, Alice holds two and cannot tell which still stands: both are presented
    let second = grant_naming(&mut bob, &me, &ulid("D"));
    assert!(alice.hold_grant(&second, NOW).unwrap().0);
    let (_, p) = invite(&mut alice, &to, &ulid("5"));
    let claims = p["claims"].as_array().unwrap();
    assert_eq!(claims.len(), 2);
    assert!(claims.contains(&as_claim(&first)) && claims.contains(&as_claim(&second)));
    // and never more than four
    for tail in ["E", "F", "G"] {
        let g = grant_naming(&mut bob, &me, &ulid(tail));
        assert!(alice.hold_grant(&g, NOW).unwrap().0);
    }
    assert_eq!(invite(&mut alice, &to, &ulid("6")).1["claims"].as_array().unwrap().len(), 4);
}
