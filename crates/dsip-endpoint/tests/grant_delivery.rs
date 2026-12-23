//! A grant that waited for its grantee: what its issuer signs, one received days later, and the same one again after a
//! restart.
//!
//! Spec: §19.4 "Validity of a grant's delivery", §12.9 (replay window, "What survives a restart"); 2.0, spec-gap 254.

use dsip_core::did::StaticResolver;
use dsip_core::envelope::{sign, Envelope};
use dsip_core::keys::KeyPair;
use dsip_endpoint::{ContactFile, Core, CoreConfig, CoreEvent, IdentityKeys};
use dsip_session::LocalEvent;
use serde_json::{json, Value};

const NOW: i64 = 1_790_000_000;
const DAY: i64 = 86_400;

fn core(seed: u8, now: i64) -> Core {
    let (controller, device) = (KeyPair::from_seed([seed; 32]), KeyPair::from_seed([seed + 100; 32]));
    let payload = dsip_core::delegation::delegation_payload(&controller.did(), &device.did(), NOW, NOW + 7 * DAY, &["dsip.signaling"], Some(&device.mls_public()));
    let keys = IdentityKeys { identity: controller.did(), delegation: sign(&payload, &controller, &controller.kid()), device, display_name: "x".into() };
    Core::new(keys, CoreConfig::default(), StaticResolver::default(), now)
}

fn payload(frame: &str) -> Value {
    serde_json::from_slice(&dsip_core::b64::decode(&Envelope::from_frame(frame).unwrap().payload).unwrap()).unwrap()
}

fn sent(events: Vec<CoreEvent>, ty: &str) -> String {
    events.into_iter().find_map(|e| match e { CoreEvent::Send { frame, msg_type, .. } if msg_type == ty => Some(frame), _ => None }).expect("sent")
}

/// What became of `frame` at `now`: its rejection's code, or none.
fn refused(c: &mut Core, frame: &str, now: i64) -> Option<String> {
    c.inbound(frame, now).unwrap().into_iter().find_map(|e| match e { CoreEvent::Rejected { code, .. } => Some(code), _ => None })
}

/// Alice asks Bob, who answers at once with a grant until `valid_until`; the grant's frame, not delivered.
fn asked_and_granted(alice: &mut Core, bob: &mut Core, valid_until: i64) -> String {
    let intro = alice.new_id(NOW);
    let to = bob.keys().identity.clone();
    let f = sent(alice.local(LocalEvent::Introduce { id: intro.clone(), to, purpose: None, contact_token: None }, NOW).unwrap(), "introduction");
    assert_eq!(refused(bob, &f, NOW), None);
    let id = bob.new_id(NOW);
    let ev = LocalEvent::Grant { introduction: intro, id, scope: vec![], valid_until, presence_audience: None };
    sent(bob.local(ev, NOW).unwrap(), "grant")
}

#[test]
fn a_grant_is_signed_to_be_delivered_for_seven_days_or_until_it_ends() {
    let (mut alice, mut bob) = (core(1, NOW), core(2, NOW));
    for (valid_s, delivery_s) in [(365 * DAY, 604_800), (604_800, 604_800), (3_600, 3_600), (10, 10)] {
        let p = payload(&asked_and_granted(&mut alice, &mut bob, NOW + valid_s));
        assert_eq!((p["issued_at"].as_i64(), p["expires_at"].as_i64()), (Some(NOW), Some(NOW + delivery_s)));
        assert_eq!(p["valid_until"], NOW + valid_s);
    }
    // what follows a grant: a renewal
    let first = payload(&asked_and_granted(&mut alice, &mut bob, NOW + 3_600))["id"].as_str().unwrap().to_string();
    let id = bob.new_id(NOW);
    let (renewal, _) = bob.renew_grant(&first, id, NOW + 30 * DAY, None, NOW).unwrap();
    let p: Value = serde_json::from_slice(&dsip_core::b64::decode(renewal.unwrap().split('.').nth(1).unwrap()).unwrap()).unwrap();
    assert_eq!((&p["type"], &p["session"], p["expires_at"].as_i64()), (&json!("grant"), &json!(first), Some(NOW + 604_800)));
}

#[test]
fn a_grant_received_days_later_is_held_and_the_same_one_is_refused_after_a_restart() {
    let (mut alice, mut bob) = (core(1, NOW), core(2, NOW));
    let grant = asked_and_granted(&mut alice, &mut bob, NOW + 365 * DAY);
    let id = payload(&grant)["id"].as_str().unwrap().to_string();
    let restarted = |c: &Core, now: i64| {
        let file: ContactFile = serde_json::from_str(&serde_json::to_string(&c.contacts()).unwrap()).unwrap();
        let mut again = core(1, now);
        again.load_contacts(&file);
        again
    };
    // she was away; the introduction she sent is still waiting for it
    let mut alice = restarted(&alice, NOW + 3 * DAY);
    assert_eq!(refused(&mut alice, &grant, NOW + 3 * DAY), None);
    assert!(alice.endpoint().contacts.grants_held.contains_key(&id));
    // §12.9: its id is held until its expires_at, across restarts
    for later in [NOW + 4 * DAY, NOW + 7 * DAY - 1] {
        alice = restarted(&alice, later);
        assert_eq!(refused(&mut alice, &grant, later).as_deref(), Some("duplicate-id"));
    }
    assert_eq!(refused(&mut alice, &grant, NOW + 7 * DAY).as_deref(), Some("expired"));
    // received in time, it is held until its valid_until
    assert!(restarted(&alice, NOW + 30 * DAY).endpoint().contacts.grants_held.contains_key(&id));
}

#[test]
fn a_grant_signed_for_thirty_seconds_works_as_it_did() {
    let (mut alice, mut bob) = (core(1, NOW), core(2, NOW));
    let long = payload(&asked_and_granted(&mut alice, &mut bob, NOW + 365 * DAY));
    // as an endpoint from before spec-gap 254 signs it
    let mut p = long.clone();
    for k in ["id", "issued_at", "expires_at"] {
        p.as_object_mut().unwrap().remove(k);
    }
    let old = bob.sign_payload(p, NOW, 30).unwrap();
    let mut late = core(1, NOW);
    assert_eq!(refused(&mut late, &old, NOW + 30).as_deref(), Some("expired"));
    assert_eq!(refused(&mut alice, &old, NOW + 29), None);
    assert!(alice.endpoint().contacts.grants_held.contains_key(payload(&old)["id"].as_str().unwrap()));
}
