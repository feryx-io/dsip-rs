//! A call to somebody whose key agreement key was not found is not placed: nothing is signed, no session opens and no
//! media is asked for, unless the invite says that the user chose to send this one in clear. The choice is for that call
//! alone. The host hears whether a session's bodies are sealed, on both sides.
//!
//! Spec: §10.4 "Who seals", "A key that was not found" (2.0, spec-gap 257).

use dsip_core::did::{DidDocument, StaticResolver};
use dsip_core::envelope::sign;
use dsip_core::keys::KeyPair;
use dsip_endpoint::{CallOut, Calls, CallsConfig, Command, Core, CoreConfig, CoreEvent, Error, IdentityKeys, Invite, RecipientKey};
use dsip_session::LocalEvent;
use serde_json::{json, Value};

const NOW: i64 = 1_790_000_000;
const WEB: &str = "did:web:bob.example";

fn core(seed: u8, name: &str) -> Core {
    let (controller, device) = (KeyPair::from_seed([seed; 32]), KeyPair::from_seed([seed + 100; 32]));
    let payload = dsip_core::delegation::delegation_payload(&controller.did(), &device.did(), NOW - 60, NOW + 86_400, &["dsip.signaling"], Some(&device.mls_public()));
    let unseal_keys = vec![(controller.did(), controller.ka_seed()), (device.did(), device.ka_seed())];
    let delegation = sign(&payload, &controller, &controller.kid());
    let keys = IdentityKeys { identity: controller.did(), delegation, device, display_name: name.into() };
    let mut c = Core::new(keys, CoreConfig { unseal_keys, ..Default::default() }, StaticResolver::default(), NOW);
    c.set_video(false);
    c
}

fn record(seed: u8) -> Vec<String> {
    vec![KeyPair::from_seed([seed; 32]).record_b64()]
}

fn call(c: &mut Core, to: &str, clear_without_key: bool) -> dsip_endpoint::Result<Vec<CoreEvent>> {
    let session = c.new_id(NOW);
    c.command(Command::PlaceCall { session, to: to.into(), invite: Invite { clear_without_key, ..Default::default() } }, NOW)
}

fn frames(out: &[CoreEvent]) -> Vec<String> {
    out.iter().filter_map(|e| if let CoreEvent::Send { frame, .. } = e { Some(frame.clone()) } else { None }).collect()
}

fn payload(frame: &str) -> Value {
    let env = dsip_core::envelope::Envelope::from_frame(frame).unwrap();
    serde_json::from_slice(&dsip_core::b64::decode(&env.payload).unwrap()).unwrap()
}

fn said(out: &[CoreEvent]) -> Vec<bool> {
    out.iter().filter_map(|e| if let CoreEvent::Bodies { sealed, .. } = e { Some(*sealed) } else { None }).collect()
}

/// Whether the one frame of `out` is an invite sealed to the callee, with nothing sealable left in clear.
fn sealed(out: &[CoreEvent]) -> bool {
    let [frame] = frames(out).try_into().expect("one frame");
    let p = payload(&frame);
    assert_eq!(p["type"], "invite");
    let clear = ["identity", "intent", "policy", "media", "transports"].iter().filter(|f| p.get(**f).is_some()).count();
    assert!(clear == 0 || clear == 5, "all or none: {p}");
    assert_eq!(p.get("sealed").is_some(), clear == 0);
    clear == 0
}

#[test]
fn a_key_that_was_not_found_sends_nothing() {
    let (mut alice, bob) = (core(1, "Alice"), KeyPair::from_seed([2; 32]).did());
    assert_eq!(alice.recipient_key(&bob, NOW), RecipientKey::NotFound);
    assert!(matches!(call(&mut alice, &bob, false), Err(Error::KeyNotFound(did)) if did == bob));
    // nor through the engine's own event, which carries no choice
    let session = alice.new_id(NOW);
    assert!(matches!(alice.local(LocalEvent::PlaceCall { session, to: bob.clone() }, NOW), Err(Error::KeyNotFound(_))));
    assert_eq!((alice.holdings().sessions, alice.holdings().offers), (0, 0), "no session opened");
    assert!(frames(&alice.tick(NOW + 1).unwrap()).is_empty(), "and nothing waits to be sent");

    // the call glue asks for no media either: no microphone opens for a call that is not placed
    let mut calls = Calls::new(CallsConfig::default());
    assert!(matches!(calls.place(&mut alice, &bob, Invite::default(), NOW), Err(Error::KeyNotFound(_))));
    let (_, out) = calls.place(&mut alice, &bob, Invite { clear_without_key: true, ..Default::default() }, NOW).unwrap();
    assert!(matches!(out.as_slice(), [CallOut::Media(_)]), "chosen: it goes on");
}

#[test]
fn the_choice_covers_one_call() {
    let (mut alice, bob) = (core(1, "Alice"), KeyPair::from_seed([2; 32]).did());
    let out = call(&mut alice, &bob, true).unwrap();
    assert!(!sealed(&out));
    assert_eq!(said(&out), [false]);
    assert!(matches!(call(&mut alice, &bob, false), Err(Error::KeyNotFound(_))), "the next call is asked about again");
    // nor is it kept with the contacts
    let file = serde_json::to_string(&alice.contacts()).unwrap();
    assert!(!file.contains(&bob), "{file}");
    // a choice that placed no call leaves nothing behind
    let refused = Command::PlaceCall { session: alice.new_id(NOW), to: bob.clone(),
                                       invite: Invite { clear_without_key: true, claims: vec![json!({"x": 1.5})], ..Default::default() } };
    assert!(matches!(alice.command(refused, NOW), Err(Error::NumberRange(_))));
    assert!(matches!(call(&mut alice, &bob, false), Err(Error::KeyNotFound(_))));
}

#[test]
fn a_key_held_is_sealed_to_whatever_was_chosen() {
    let (mut alice, bob) = (core(1, "Alice"), KeyPair::from_seed([2; 32]).did());
    // the media is being prepared when the key comes: what was chosen before no longer counts
    let mut calls = Calls::new(CallsConfig { media: true, ..Default::default() });
    let (session, _) = calls.place(&mut alice, &bob, Invite { clear_without_key: true, ..Default::default() }, NOW).unwrap();
    alice.hold_key_records(&record(2));
    assert!(matches!(alice.recipient_key(&bob, NOW), RecipientKey::Held(_)));
    let out = calls.media(&mut alice, dsip_endpoint::MediaResult::Offer { session: session.clone(), sdp: "v=0\r\n".into() }, NOW).unwrap();
    let out: Vec<CoreEvent> = out.into_iter().filter_map(|o| if let CallOut::Core(e) = o { Some(e) } else { None }).collect();
    assert!(sealed(&out));
    assert_eq!(said(&out), [true]);
    assert_eq!(alice.bodies_sealed(&session), Some(true));
    assert!(sealed(&call(&mut alice, &bob, false).unwrap()));
}

#[test]
fn only_a_document_says_that_there_is_no_key() {
    let mut alice = core(1, "Alice");
    assert_eq!(alice.recipient_key(WEB, NOW), RecipientKey::NotFound);
    assert!(matches!(call(&mut alice, WEB, false), Err(Error::KeyNotFound(_))));
    alice.resolved(WEB, Err(dsip_core::did::ResolveError::NotFound(WEB.into())), NOW).unwrap();
    assert_eq!(alice.recipient_key(WEB, NOW), RecipientKey::NotFound, "a document that could not be obtained says nothing");

    let doc = DidDocument::minimal_web(WEB, KeyPair::from_seed([2; 32]).public(), None);
    assert!(doc.xwing_key_agreement().is_none(), "it names no key agreement key");
    alice.resolved(WEB, Ok(doc), NOW).unwrap();
    assert_eq!(alice.recipient_key(WEB, NOW), RecipientKey::None);
    let out = call(&mut alice, WEB, false).unwrap();
    assert!(!sealed(&out), "there is none: it goes in clear, and nobody is asked");
    assert_eq!(said(&out), [false], "and the user sees that it does");
}

/// Deliver the frames of `out` to `to`; what it did.
fn deliver(out: &[CoreEvent], to: &mut Core) -> Vec<CoreEvent> {
    frames(out).iter().flat_map(|f| to.inbound(f, NOW).unwrap()).collect()
}

#[test]
fn both_sides_hear_whether_the_bodies_are_sealed() {
    for known in [false, true] {
        let (mut alice, mut bob) = (core(1, "Alice"), core(2, "Bob"));
        let to = bob.keys().identity.clone();
        if known {
            alice.hold_key_records(&record(2));
        }
        let sent = call(&mut alice, &to, true).unwrap();
        let got = deliver(&sent, &mut bob);
        assert_eq!(said(&got), [known]);
        let session = payload(&frames(&sent)[0])["id"].as_str().unwrap().to_string();
        assert_eq!((alice.bodies_sealed(&session), bob.bodies_sealed(&session)), (Some(known), Some(known)));

        // Bob's answer goes to Alice's device, whose record came with her invite: it is sealed, and so is what follows
        let alert = bob.local(LocalEvent::Alert { session: session.clone(), ring_timeout: None }, NOW).unwrap();
        let answer = bob.command(Command::Accept { session: session.clone(), answered_by: Some("user".into()), sdp: None }, NOW).unwrap();
        assert!(frames(&answer).iter().all(|f| payload(f).get("sealed").is_some()));
        assert!(said(&answer).is_empty(), "the session's status is what it was");
        assert!(said(&deliver(&alert, &mut alice)).is_empty() && said(&deliver(&answer, &mut alice)).is_empty());
        let info = alice.command(Command::Info { session: session.clone(), data: json!({"candidates": [], "end_of_candidates": true}) }, NOW).unwrap();
        assert!(payload(frames(&info).last().unwrap()).get("sealed").is_some(), "to Bob's device, by the record its answer brought");
        assert_eq!(alice.bodies_sealed(&session), Some(known), "the invite stays read");

        alice.local(LocalEvent::Hangup { session: session.clone(), reason: None }, NOW).unwrap();
        alice.tick(NOW + 1).unwrap();
        assert_eq!(alice.bodies_sealed(&session), None, "it goes with the session");
    }
}
