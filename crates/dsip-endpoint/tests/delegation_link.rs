//! How long an endpoint goes on treating a peer's device as its identity's: as long as the delegation it verified.
//! The link ends at that delegation's `expires_at` and when the endpoint holds a revocation that covers it; from then
//! the device acts for no identity until it presents a delegation that verifies. Across a restart the link is kept
//! only with the delegation it came from.
//!
//! Spec: §7.4 "What a delegation made lasts as long as the delegation" (2.0, spec-gap 234).

use dsip_core::delegation::DelegationLifetime;
use dsip_core::did::StaticResolver;
use dsip_core::envelope::{sign, Envelope};
use dsip_core::keys::KeyPair;
use dsip_endpoint::{Command, Core, CoreConfig, CoreEvent, IdentityKeys, Invite};
use dsip_session::LocalEvent;

const NOW: i64 = 1_790_000_000;

fn controller(seed: u8) -> KeyPair {
    KeyPair::from_seed([seed; 32])
}

/// The device of the identity of `seed`, under a delegation issued at `issued_at` that lasts to `until`.
fn core_at(seed: u8, issued_at: i64, until: i64, now: i64) -> Core {
    let controller = controller(seed);
    let device = KeyPair::from_seed([seed.wrapping_add(100); 32]);
    let payload = dsip_core::delegation::delegation_payload(&controller.did(), &device.did(), issued_at, until, &["dsip.signaling"], Some(&device.mls_public()));
    let keys = IdentityKeys { identity: controller.did(), delegation: sign(&payload, &controller, &controller.kid()), device, display_name: "peer".into() };
    Core::new(keys, CoreConfig::default(), StaticResolver::default(), now)
}

/// [`core`], applying the lifetime rule of §7.4 as `delegation_lifetime` says.
fn core_under(seed: u8, until: i64, delegation_lifetime: DelegationLifetime) -> Core {
    let keys = core(seed, until).keys().clone();
    Core::new(keys, CoreConfig { delegation_lifetime, ..Default::default() }, StaticResolver::default(), NOW)
}

fn core(seed: u8, until: i64) -> Core {
    core_at(seed, NOW - 60, until, NOW)
}

/// A ULID of `at` ending in `tail`.
fn ulid(at: i64, tail: &str) -> String {
    let base = dsip_core::ulid::Ulid::from_parts(at as u64 * 1000, [0; 10]).to_string();
    format!("{}{tail}", &base[..26 - tail.len()])
}

/// `from` introduces itself to `to` at `at`: the frame.
fn introduction(from: &mut Core, to: &Core, at: i64, tail: &str) -> String {
    let to = to.keys().identity.clone();
    let sent = from.local(LocalEvent::Introduce { id: ulid(at, tail), to, purpose: None, contact_token: None }, at).unwrap();
    sent.iter().find_map(|e| match e { CoreEvent::Send { frame, msg_type, .. } if msg_type == "introduction" => Some(frame.clone()), _ => None }).expect("an introduction")
}

/// Whom `at` takes the pending introduction `id` to be from.
fn introduced_by(at: &Core, id: &str) -> Option<String> {
    at.requests().into_iter().find(|(i, _)| i == id).map(|(_, identity)| identity)
}

#[test]
fn a_link_ends_with_the_delegation_it_came_from() {
    let (mut alice, mut bob) = (core(1, NOW + 100), core(2, NOW + 86_400));
    let (identity, device) = (alice.keys().identity.clone(), alice.keys().device.did());
    bob.inbound(&introduction(&mut alice, &bob, NOW, "A"), NOW).unwrap();
    assert_eq!(introduced_by(&bob, &ulid(NOW, "A")), Some(identity.clone()), "the device acts for its identity");
    assert_eq!(bob.endpoint().link_until(&device), Some(NOW + 100), "the link is kept with the delegation's expires_at");
    assert_eq!(bob.contacts().peer_delegations.len(), 1);

    // a second before the end the device is still its identity's
    bob.inbound(&introduction(&mut alice, &bob, NOW + 99, "B"), NOW + 99).unwrap();
    assert_eq!(introduced_by(&bob, &ulid(NOW + 99, "B")), Some(identity.clone()));
    // at the end it acts for no identity: what it sends is the device's own
    bob.inbound(&introduction(&mut alice, &bob, NOW + 100, "C"), NOW + 100).unwrap();
    assert_eq!(introduced_by(&bob, &ulid(NOW + 100, "C")), Some(device.clone()), "the link outlasted its delegation");
    assert!(bob.contacts().peer_delegations.is_empty(), "a delegation that ran out is not kept");

    // a delegation that verifies makes the device its identity's again
    let mut renewed = core_at(1, NOW + 90, NOW + 5_000, NOW + 101);
    bob.inbound(&introduction(&mut renewed, &bob, NOW + 101, "D"), NOW + 101).unwrap();
    assert_eq!(introduced_by(&bob, &ulid(NOW + 101, "D")), Some(identity));
    assert_eq!(bob.endpoint().link_until(&device), Some(NOW + 5_000));
}

#[test]
fn a_link_ends_when_a_revocation_that_covers_it_is_held() {
    let (mut alice, mut bob) = (core(1, NOW + 86_400), core(2, NOW + 86_400));
    let (identity, device) = (alice.keys().identity.clone(), alice.keys().device.did());
    bob.inbound(&introduction(&mut alice, &bob, NOW, "A"), NOW).unwrap();
    assert_eq!(introduced_by(&bob, &ulid(NOW, "A")), Some(identity.clone()));

    let key = controller(1);
    let dsip = serde_json::json!({"core": "2.0", "min_core": "2.0", "profiles": [], "extensions": [], "critical": []});
    let revocation: Envelope = sign(&dsip_core::delegation::revocation_payload(dsip, &ulid(NOW + 5, "R"), &identity, &device, NOW + 5, "lost", NOW + 5), &key, &key.kid());
    bob.tick(NOW + 5).unwrap();
    bob.hold_revocation(revocation);
    assert_eq!(bob.endpoint().link_until(&device), Some(NOW + 5), "the link ends at once, long before the delegation's own end");
    assert!(bob.contacts().peer_delegations.is_empty());
    // the revoked delegation, presented again, links nothing
    bob.inbound(&introduction(&mut alice, &bob, NOW + 6, "B"), NOW + 6).unwrap();
    assert_eq!(introduced_by(&bob, &ulid(NOW + 6, "B")), Some(device.clone()));
    // one issued after the revocation re-enrolls the device
    let mut enrolled = core_at(1, NOW + 7, NOW + 5_000, NOW + 8);
    bob.inbound(&introduction(&mut enrolled, &bob, NOW + 8, "C"), NOW + 8).unwrap();
    assert_eq!(introduced_by(&bob, &ulid(NOW + 8, "C")), Some(identity));
}

#[test]
fn a_link_is_kept_across_a_restart_only_with_its_delegation() {
    let (mut alice, mut bob) = (core(1, NOW + 1_000), core(2, NOW + 86_400));
    let (identity, device) = (alice.keys().identity.clone(), alice.keys().device.did());
    bob.inbound(&introduction(&mut alice, &bob, NOW, "A"), NOW).unwrap();
    let saved = bob.contacts();
    assert_eq!(saved.identities.get(&device), Some(&identity));

    let mut restarted = core(2, NOW + 86_400);
    restarted.load_contacts(&saved);
    assert_eq!(restarted.endpoint().identities().get(&device), Some(&identity));
    assert_eq!(restarted.endpoint().link_until(&device), Some(NOW + 1_000), "restored with the delegation's end");

    // the same file without the delegation: the entry alone restores nothing
    let mut bare = saved.clone();
    bare.peer_delegations.clear();
    let mut restarted = core(2, NOW + 86_400);
    restarted.load_contacts(&bare);
    assert_eq!(restarted.endpoint().identities().get(&device), None);

    // loaded after the delegation ran out, it restores nothing either
    let mut late = core_at(2, NOW - 60, NOW + 86_400, NOW + 1_000);
    late.load_contacts(&saved);
    assert_eq!(late.endpoint().identities().get(&device), None);
}

/// The device of the identity of `seed` whose own seed is `device_seed`, under a delegation issued a minute before
/// [`NOW`].
fn other_device(seed: u8, device_seed: u8) -> Core {
    let controller = controller(seed);
    let device = KeyPair::from_seed([device_seed; 32]);
    let payload = dsip_core::delegation::delegation_payload(&controller.did(), &device.did(), NOW - 60, NOW + 86_400, &["dsip.signaling", "dsip.media.interactive"], Some(&device.mls_public()));
    let keys = IdentityKeys { identity: controller.did(), delegation: sign(&payload, &controller, &controller.kid()), device, display_name: "peer".into() };
    Core::new(keys, CoreConfig::default(), StaticResolver::default(), NOW)
}

#[test]
fn a_revocation_presented_with_an_invite_ends_the_link_it_covers_and_is_kept() {
    // §7.4 "Presented alongside" (2.0, spec-gap 232): Alice's second device holds her identity's revocation of her
    // first and presents it with the invite it sends Bob. Bob keeps it: the first device's link ends at once, and
    // stays ended across a restart, with no frame handed to Bob for it.
    let (mut lost, mut bob) = (core(1, NOW + 86_400), core(2, NOW + 86_400));
    let (identity, device) = (lost.keys().identity.clone(), lost.keys().device.did());
    bob.inbound(&introduction(&mut lost, &bob, NOW, "A"), NOW).unwrap();
    assert_eq!(introduced_by(&bob, &ulid(NOW, "A")), Some(identity.clone()));

    let key = controller(1);
    let dsip = serde_json::json!({"core": "2.0", "min_core": "2.0", "profiles": [], "extensions": [], "critical": []});
    let revocation: Envelope = sign(&dsip_core::delegation::revocation_payload(dsip, &ulid(NOW + 1, "R"), &identity, &device, NOW + 1, "lost", NOW + 1), &key, &key.kid());
    let mut kept = other_device(1, 150);
    kept.hold_revocation(revocation.clone());
    assert_eq!(kept.presented_revocations(NOW + 2), vec![revocation.clone()], "its own identity's, while it can still cover a live delegation");
    assert!(kept.presented_revocations(NOW + 1 + dsip_core::delegation::DELEGATION_MAX_LIFETIME_S).is_empty(), "not past D-Delegation");

    let sid = kept.new_id(NOW + 2);
    let out = kept.command(Command::PlaceCall { session: sid, to: bob.keys().identity.clone(), invite: Invite { clear_without_key: true, ..Default::default() } }, NOW + 2).unwrap();
    let invite = out.into_iter().find_map(|e| match e { CoreEvent::Send { frame, msg_type, .. } if msg_type == "invite" => Some(frame), _ => None }).expect("an invite");
    let header = dsip_core::envelope::ProtectedHeader::parse(&dsip_core::b64::decode(&Envelope::from_frame(&invite).unwrap().protected).unwrap()).unwrap();
    assert_eq!(header.revocation_envelopes(), vec![revocation.clone()], "the invite presents the identity's revocation");

    bob.tick(NOW + 2).unwrap();
    bob.inbound(&invite, NOW + 2).unwrap();
    assert_eq!(bob.endpoint().link_until(&device), Some(NOW + 2), "the link the revocation covers ends at once");
    assert!(bob.contacts().revocations.iter().any(|c| *c == format!("{}.{}.{}", revocation.protected, revocation.payload, revocation.signature)), "kept");
    bob.inbound(&introduction(&mut lost, &bob, NOW + 3, "B"), NOW + 3).unwrap();
    assert_eq!(introduced_by(&bob, &ulid(NOW + 3, "B")), Some(device.clone()), "the revoked device acts for no identity");

    let mut restarted = core_at(2, NOW - 60, NOW + 86_400, NOW + 4);
    restarted.load_contacts(&bob.contacts());
    restarted.inbound(&introduction(&mut lost, &restarted, NOW + 4, "C"), NOW + 4).unwrap();
    assert_eq!(introduced_by(&restarted, &ulid(NOW + 4, "C")), Some(device), "kept across a restart");
}

/// Spec: §7.4 "Lifetime" (2.0, spec-gap 231) — a delegation that lasts longer than 30 days is none, unless the endpoint is in
/// transition; a revocation then counts for as long as such a delegation could.
#[test]
fn a_delegation_that_lasts_a_year_links_only_in_transition() {
    const YEAR: i64 = 365 * 86_400;
    let mut alice = core(1, NOW + YEAR);
    let (identity, device) = (alice.keys().identity.clone(), alice.keys().device.did());
    let mut strict = core(2, NOW + 86_400);
    let introduction = introduction(&mut alice, &strict, NOW, "A");
    strict.inbound(&introduction, NOW).unwrap();
    assert_eq!(strict.endpoint().link_until(&device), None);

    let mut bob = core_under(2, NOW + 86_400, DelegationLifetime::Optional);
    bob.inbound(&introduction, NOW).unwrap();
    assert_eq!(introduced_by(&bob, &ulid(NOW, "A")), Some(identity.clone()));
    // kept across a restart with the setting
    let mut restarted = core_under(2, NOW + 86_400, DelegationLifetime::Optional);
    restarted.load_contacts(&bob.contacts());
    assert_eq!(restarted.endpoint().link_until(&device), Some(NOW + YEAR));

    let key = controller(1);
    let dsip = serde_json::json!({"core": "2.0", "min_core": "2.0", "profiles": [], "extensions": [], "critical": []});
    let revocation = sign(&dsip_core::delegation::revocation_payload(dsip, &ulid(NOW + 5, "R"), &identity, &device, NOW + 5, "lost", NOW + 5), &key, &key.kid());
    bob.tick(NOW + 5).unwrap();
    bob.hold_revocation(revocation);
    let later = NOW + 40 * 86_400;
    bob.tick(later).unwrap();
    bob.inbound(&self::introduction(&mut alice, &bob, later, "B"), later).unwrap();
    assert_ne!(introduced_by(&bob, &ulid(later, "B")), Some(identity), "the revocation still counts after 40 days");
}
