//! Whose grant answers an introduction this device sent: the identity it was sent to. A grant naming the introduction
//! from another identity names nothing, however it arrives (through the relay, or handed over by the host from a
//! mailbox), and the request stays pending for the answer.
//!
//! Spec: §19.4 "Outcomes" (the answer to an introduction is the introduced identity's; DSIP spec-gap 239).

use dsip_core::did::StaticResolver;
use dsip_core::envelope::sign;
use dsip_core::keys::KeyPair;
use dsip_endpoint::{Core, CoreConfig, CoreEvent, IdentityKeys};
use dsip_session::LocalEvent;
use serde_json::json;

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
