//! Sealed presence through the core (P§12): the keys a grant carries are sealed to the grantee and opened by it,
//! records are sealed at the current epoch and opened with the keys held, an ended grant rotates and re-grants with the
//! revocations its chain needs, a sibling's higher epoch is adopted, and the key state survives a restart.
//!
//! Spec: P§7, P§12.1–P§12.5.

use std::collections::BTreeSet;

use dsip_core::did::StaticResolver;
use dsip_core::envelope::{sign, Envelope};
use dsip_core::keys::KeyPair;
use dsip_endpoint::{ContactFile, Core, CoreConfig, CoreEvent, IdentityKeys, PresenceSealing};
use dsip_session::{Emission, KeysAction, LocalEvent};
use serde_json::{json, Value};

const NOW: i64 = 1_790_000_000;
const RELAY: &str = "did:key:z6MkhzX9qTeXBWkucyMVric1E9JrqUD5LPAkD2BNavakAptf";

/// A device `device_seed` of the identity `seed`, sealing `main` when `sealing`.
fn core(seed: u8, device_seed: u8, name: &str, sealing: bool) -> Core {
    core_with(seed, device_seed, name, sealing, None)
}

/// [`core`], its identity given the delegated key agreement secret `delegated` (§7.3): held before the key record's
/// own, as a device holding both holds them.
fn core_with(seed: u8, device_seed: u8, name: &str, sealing: bool, delegated: Option<[u8; 32]>) -> Core {
    let controller = KeyPair::from_seed([seed; 32]);
    let device = KeyPair::from_seed([device_seed; 32]);
    let payload = dsip_core::delegation::delegation_payload(&controller.did(), &device.did(), NOW - 60, NOW + 86_400, &["dsip.signaling"], Some(&device.mls_public()));
    let keys = IdentityKeys { identity: controller.did(), delegation: sign(&payload, &controller, &controller.kid()), device, display_name: name.into() };
    let cfg = CoreConfig {
        unseal_keys: delegated.into_iter().chain([controller.ka_seed()]).map(|sk| (controller.did(), sk)).collect(),
        presence: sealing.then(|| PresenceSealing { sealed: BTreeSet::from(["main".to_string()]), ..Default::default() }),
        ..Default::default()
    };
    Core::new(keys, cfg, StaticResolver::default(), NOW)
}

fn id(c: &Core) -> String {
    c.keys().identity.clone()
}

fn payload(frame: &str) -> Value {
    let env = Envelope::from_frame(frame).unwrap();
    serde_json::from_slice(&dsip_core::b64::decode(&env.payload).unwrap()).unwrap()
}

fn frames(events: &[CoreEvent], ty: &str) -> Vec<String> {
    events.iter().filter_map(|e| match e { CoreEvent::Send { frame, msg_type, .. } if msg_type == ty => Some(frame.clone()), _ => None }).collect()
}

fn sent_types(events: &[CoreEvent]) -> Vec<String> {
    events.iter().filter_map(|e| match e { CoreEvent::Send { msg_type, .. } => Some(msg_type.clone()), _ => None }).collect()
}

/// `grantee` introduces itself to `grantor`, which grants it `dsip.subscribe` until `NOW + 3600` as `grant`. Returns
/// the grant frame, delivered.
fn grant(grantor: &mut Core, grantee: &mut Core, intro: &str, grant: &str, now: i64) -> String {
    let ev = grantee.local(LocalEvent::Introduce { id: intro.into(), to: id(grantor), purpose: None, contact_token: None }, now).unwrap();
    grantor.inbound(&frames(&ev, "introduction")[0], now).unwrap();
    let ev = grantor
        .local(
            LocalEvent::Grant { introduction: intro.into(), id: grant.into(), scope: vec!["dsip.subscribe".into()], valid_until: NOW + 3600, presence_audience: None },
            now,
        )
        .unwrap();
    let frame = frames(&ev, "grant").pop().expect("a grant");
    grantee.inbound(&frame, now).unwrap();
    frame
}

/// A record of `c`'s device for no audience, signed (and sealed when `c` seals `main`).
fn record(c: &mut Core, state: &str, seq: i64, now: i64) -> String {
    let p = json!({"dsip": {"core": "2.0", "min_core": "2.0", "profiles": ["presence/0.1"], "extensions": [], "critical": []},
                   "type": "presence", "to": RELAY, "subject": id(c), "device": c.keys().device.did(), "state": state, "seq": seq});
    c.sign_presence(p, now, 300).unwrap()
}

/// What `watcher` reads of `frame`: the state, or the P§12.4 code.
fn read(watcher: &Core, frame: &str, now: i64) -> Result<String, &'static str> {
    let (p, _) = watcher.verify_record(frame, now).expect("the record verifies");
    let fields = dsip_core::presence_seal::RecordFields::of(&p).expect("sealed fields");
    let subject = p["subject"].as_str().unwrap().to_string();
    dsip_core::presence_seal::open_record(&fields, p["sealed_state"].as_str().unwrap(), |kid| watcher.presence_key(&subject, kid)).map_err(|e| e.code())
}

/// A ULID of `NOW` ending in `tail` (§10.3: its time is the message's `issued_at`).
fn ulid(tail: &str) -> String {
    let base = dsip_core::ulid::Ulid::from_parts(NOW as u64 * 1000, [0; 10]).to_string();
    format!("{}{tail}", &base[..26 - tail.len()])
}

#[test]
fn a_grant_carries_sealed_keys_the_grantee_opens_and_records_are_sealed() {
    let (mut alice, mut bob) = (core(1, 101, "Alice", true), core(2, 102, "Bob", false));
    let frame = grant(&mut alice, &mut bob, &ulid("NTR01"), &ulid("GRNT01"), NOW);
    let g = payload(&frame);
    assert_eq!(g["presence_keys"]["alg"], "hpke-base-xwing-sha256-aes256gcm", "P§12.3: {g}");
    assert!(bob.presence_key(&id(&alice), "main.0").is_some(), "P§12.4: the grantee holds main.0");
    assert_eq!(bob.presence_key(&id(&alice), "main.0"), alice.presence_key(&id(&alice), "main.0"));

    let rec = record(&mut alice, "busy", 1, NOW);
    let p = payload(&rec);
    assert!(p.get("state").is_none() && p["kid"] == "main.0", "P§12.2: {p}");
    assert_eq!(p["dsip"]["profiles"], json!(["presence/0.2"]));
    assert_eq!(read(&bob, &rec, NOW), Ok("busy".into()));
    let carol = core(3, 103, "Carol", false);
    assert_eq!(read(&carol, &rec, NOW), Err("presence-key-unknown"), "no grant, no key");
}

#[test]
fn revoking_rotates_re_grants_the_others_and_revokes_the_whole_chain() {
    let mut alice = core(1, 101, "Alice", true);
    let (mut bob, mut carol) = (core(2, 102, "Bob", false), core(3, 103, "Carol", false));
    alice.set_authority(Some(RELAY.into()));
    grant(&mut alice, &mut bob, &ulid("NTR01"), &ulid("GRNT01"), NOW);
    grant(&mut alice, &mut carol, &ulid("NTR02"), &ulid("GRNT02"), NOW);

    // Bob's share ends: its revocation, then main rotates at once and Carol's grant is followed by one with main.1
    let ev = alice.local(LocalEvent::Revoke { grant: ulid("GRNT01") }, NOW + 10).unwrap();
    assert_eq!(sent_types(&ev), vec!["grant-revocation", "grant"], "P§7 then P§12.5: {ev:?}");
    assert_eq!(payload(&frames(&ev, "grant-revocation")[0])["grant"], ulid("GRNT01").as_str());
    assert!(ev.iter().any(|e| matches!(e, CoreEvent::Emission(Emission::Keys { action: KeysAction::Rotated, scope, epoch: 1 }) if scope == "main")));
    let regrant = frames(&ev, "grant").pop().unwrap();
    let g3 = payload(&regrant)["id"].as_str().unwrap().to_string();
    assert_eq!(payload(&regrant)["session"], ulid("GRNT02").as_str(), "it follows Carol's grant");
    carol.inbound(&regrant, NOW + 10).unwrap();
    assert!(carol.presence_key(&id(&alice), "main.0").is_some() && carol.presence_key(&id(&alice), "main.1").is_some(), "two epochs held");

    let rec = record(&mut alice, "dnd", NOW + 20, NOW + 20);
    assert_eq!(payload(&rec)["kid"], "main.1");
    assert_eq!(read(&carol, &rec, NOW + 20), Ok("dnd".into()));
    assert_eq!(read(&bob, &rec, NOW + 20), Err("presence-key-unknown"), "Bob's grant ended: he cannot read main.1");

    // Carol's share ends: the newest grant and the one it followed are both revoked (spec-gap 159)
    let ev = alice.local(LocalEvent::Revoke { grant: g3.clone() }, NOW + 30).unwrap();
    let revoked: Vec<Value> = frames(&ev, "grant-revocation").iter().map(|f| payload(f)["grant"].clone()).collect();
    assert_eq!(revoked, vec![json!(g3), json!(ulid("GRNT02"))]);
    for f in frames(&ev, "grant-revocation") {
        assert_eq!(payload(&f)["grantee"], id(&carol).as_str());
    }
}

#[test]
fn without_an_authority_the_host_is_told_what_to_revoke() {
    let (mut alice, mut bob) = (core(1, 101, "Alice", true), core(2, 102, "Bob", false));
    grant(&mut alice, &mut bob, &ulid("NTR01"), &ulid("GRNT01"), NOW);
    let ev = alice.local(LocalEvent::Revoke { grant: ulid("GRNT01") }, NOW + 10).unwrap();
    assert!(sent_types(&ev).is_empty(), "{ev:?}");
    assert!(ev.iter().any(|e| matches!(e, CoreEvent::Emission(Emission::Revoke(ids)) if ids == &vec![ulid("GRNT01")])));
}

#[test]
fn a_sibling_adopts_a_higher_epoch_and_re_grants() {
    let mut phone = core(1, 101, "Alice", true);
    let mut laptop = core(1, 111, "Alice", true);
    let (mut bob, mut carol) = (core(2, 102, "Bob", false), core(3, 103, "Carol", false));
    grant(&mut phone, &mut bob, &ulid("NTR01"), &ulid("GRNT01"), NOW);
    grant(&mut laptop, &mut carol, &ulid("NTR02"), &ulid("GRNT02"), NOW);
    phone.local(LocalEvent::Revoke { grant: ulid("GRNT01") }, NOW + 10).unwrap();

    // the laptop sees the phone's record at main.1 through its own watch
    let rec = record(&mut phone, "away", NOW + 20, NOW + 20);
    let (p, _) = laptop.verify_record(&rec, NOW + 20).unwrap();
    let ev = laptop.own_record(&p, NOW + 20).unwrap();
    assert!(ev.iter().any(|e| matches!(e, CoreEvent::Emission(Emission::Keys { action: KeysAction::Seen, epoch: 1, .. }))), "{ev:?}");
    let regrant = frames(&ev, "grant").pop().expect("Carol's grant is followed");
    carol.inbound(&regrant, NOW + 20).unwrap();
    assert_eq!(read(&carol, &rec, NOW + 20), Ok("away".into()), "Carol reads the phone's main.1 through the laptop's grant");
    assert_eq!(payload(&record(&mut laptop, "away", NOW + 21, NOW + 21))["kid"], "main.1", "the laptop seals at main.1");

    // its own records change nothing
    let own = record(&mut laptop, "busy", NOW + 30, NOW + 30);
    let (p, _) = laptop.verify_record(&own, NOW + 30).unwrap();
    assert!(laptop.own_record(&p, NOW + 30).unwrap().iter().all(|e| !matches!(e, CoreEvent::Emission(Emission::Keys { .. }) | CoreEvent::Send { .. })));
}

#[test]
fn key_state_survives_a_restart() {
    let (mut alice, mut bob) = (core(1, 101, "Alice", true), core(2, 102, "Bob", false));
    grant(&mut alice, &mut bob, &ulid("NTR01"), &ulid("GRNT01"), NOW);
    alice.local(LocalEvent::Revoke { grant: ulid("GRNT01") }, NOW + 10).unwrap();

    let saved: ContactFile = serde_json::from_str(&serde_json::to_string(&alice.contacts()).unwrap()).unwrap();
    let mut again = core(1, 101, "Alice", true);
    again.load_contacts(&saved);
    assert_eq!(payload(&record(&mut again, "busy", NOW + 20, NOW + 20))["kid"], "main.1", "the epoch is kept");

    let saved: ContactFile = serde_json::from_str(&serde_json::to_string(&bob.contacts()).unwrap()).unwrap();
    let mut bob_again = core(2, 102, "Bob", false);
    bob_again.load_contacts(&saved);
    assert_eq!(bob_again.presence_key(&id(&alice), "main.0"), alice.presence_key(&id(&alice), "main.0"), "held keys are kept");
}

/// Found on devices: an identity that came to hold a delegated key agreement key (§7.3) derived every presence key
/// from another secret from then on (P§12.1), at the same epochs, so the keys its grants had carried opened nothing
/// and its watchers saw it sealed to others for as long as their grants lasted. A changed secret now rotates, and
/// the grants are followed by ones carrying the keys in use.
#[test]
fn another_identity_secret_rotates_and_re_grants() {
    let (mut alice, mut bob) = (core(1, 101, "Alice", true), core(2, 102, "Bob", false));
    grant(&mut alice, &mut bob, &ulid("NTR01"), &ulid("GRNT01"), NOW);
    let saved: ContactFile = serde_json::from_str(&serde_json::to_string(&alice.contacts()).unwrap()).unwrap();
    assert!(saved.presence_secret.is_some(), "the secret the keys came from is marked");

    // the same secret after a restart: nothing rotates
    let mut same = core(1, 101, "Alice", true);
    same.load_contacts(&saved);
    let ev = same.tick(NOW + 5).unwrap();
    assert!(ev.iter().all(|e| !matches!(e, CoreEvent::Emission(Emission::Keys { .. }) | CoreEvent::Send { .. })), "{ev:?}");
    assert_eq!(read(&bob, &record(&mut same, "busy", NOW + 6, NOW + 6), NOW + 6), Ok("busy".into()));

    // a run that seals nothing derives no keys: it leaves the mark as it found it, and the next sealing run is quiet
    let mut plain = core(1, 101, "Alice", false);
    plain.load_contacts(&saved);
    let after: ContactFile = serde_json::from_str(&serde_json::to_string(&plain.contacts()).unwrap()).unwrap();
    assert_eq!(after.presence_secret, saved.presence_secret);
    let mut same = core(1, 101, "Alice", true);
    same.load_contacts(&after);
    assert!(same.tick(NOW + 5).unwrap().iter().all(|e| !matches!(e, CoreEvent::Emission(Emission::Keys { .. }))));

    // Alice's identity now has a delegated key: main.0 names another key, which Bob does not hold
    let mut alice = core_with(1, 101, "Alice", true, Some([77; 32]));
    alice.load_contacts(&saved);
    assert_ne!(alice.presence_key(&id(&alice), "main.0"), bob.presence_key(&id(&alice), "main.0"));
    let ev = alice.tick(NOW + 10).unwrap();
    assert!(ev.iter().any(|e| matches!(e, CoreEvent::Emission(Emission::Keys { action: KeysAction::Rotated, scope, epoch: 1 }) if scope == "main")), "{ev:?}");
    let regrant = frames(&ev, "grant").pop().expect("Bob's grant is followed");
    assert_eq!(payload(&regrant)["session"], ulid("GRNT01").as_str());
    let rec = record(&mut alice, "away", NOW + 20, NOW + 20);
    assert_eq!(payload(&rec)["kid"], "main.1");
    assert_eq!(read(&bob, &rec, NOW + 20), Err("presence-key-unknown"), "until the grant that follows reaches him");
    bob.inbound(&regrant, NOW + 20).unwrap();
    assert_eq!(read(&bob, &rec, NOW + 20), Ok("away".into()));

    // once: the state saved now carries the new secret's mark
    let saved: ContactFile = serde_json::from_str(&serde_json::to_string(&alice.contacts()).unwrap()).unwrap();
    let mut again = core_with(1, 101, "Alice", true, Some([77; 32]));
    again.load_contacts(&saved);
    let ev = again.tick(NOW + 30).unwrap();
    assert!(ev.iter().all(|e| !matches!(e, CoreEvent::Emission(Emission::Keys { .. }))), "{ev:?}");

    // a state saved before the mark was kept cannot say: it rotates once
    let mut old = saved.clone();
    old.presence_secret = None;
    let mut again = core_with(1, 101, "Alice", true, Some([77; 32]));
    again.load_contacts(&old);
    let ev = again.tick(NOW + 40).unwrap();
    assert!(ev.iter().any(|e| matches!(e, CoreEvent::Emission(Emission::Keys { action: KeysAction::Rotated, epoch: 2, .. }))), "{ev:?}");
}

/// [`core_with`], sealing `main` and the audience labelled `work` too.
fn core_work(seed: u8, device_seed: u8, delegated: Option<[u8; 32]>) -> Core {
    let mut c = core_with(seed, device_seed, "Alice", true, delegated);
    let cfg = CoreConfig {
        unseal_keys: delegated.into_iter().chain([KeyPair::from_seed([seed; 32]).ka_seed()]).map(|sk| (id(&c), sk)).collect(),
        presence: Some(PresenceSealing { sealed: BTreeSet::from(["main".to_string()]), audiences: BTreeSet::from(["work".to_string()]), t_rotate: None }),
        ..Default::default()
    };
    let k = c.keys();
    let keys = IdentityKeys { identity: k.identity.clone(), delegation: k.delegation.clone(), device: KeyPair::from_seed([device_seed; 32]), display_name: k.display_name.clone() };
    c = Core::new(keys, cfg, StaticResolver::default(), NOW);
    c
}

/// Alice grants Bob the audience labelled `work`; returns its tag at that time.
fn grant_work(alice: &mut Core, bob: &mut Core) -> String {
    let tag = alice.audience_tag("work").unwrap();
    let ev = bob.local(LocalEvent::Introduce { id: ulid("NTR01"), to: id(alice), purpose: None, contact_token: None }, NOW).unwrap();
    alice.inbound(&frames(&ev, "introduction")[0], NOW).unwrap();
    let ev = LocalEvent::Grant { introduction: ulid("NTR01"), id: ulid("GRNT01"), scope: vec!["dsip.subscribe".into()], valid_until: NOW + 3600, presence_audience: Some(tag.clone()) };
    let ev = alice.local(ev, NOW).unwrap();
    bob.inbound(&frames(&ev, "grant")[0], NOW).unwrap();
    tag
}

fn stored(c: &Core) -> ContactFile {
    serde_json::from_str(&serde_json::to_string(&c.contacts()).unwrap()).unwrap()
}

/// P§12.5 "A new key agreement key" (spec-gap 236): every scope rotates at once, an audience goes on under its new
/// tag, the grant that follows names that tag, and what is sealed afterwards does not open with the secret held before.
#[test]
fn a_new_key_agreement_key_renames_an_audience_and_re_grants_it() {
    let (mut alice, mut bob) = (core_work(1, 101, None), core(2, 102, "Bob", false));
    let old = grant_work(&mut alice, &mut bob);
    // a device of Alice's that stays behind with the old secret
    let left = core_work(1, 104, None);

    let ev = alice.set_key_agreement([77; 32], NOW + 1).unwrap();
    let new = alice.audience_tag("work").unwrap();
    assert_ne!(old, new);
    assert_eq!(alice.replaced_audience_tags().get(&old), Some(&new));
    let rotated: Vec<(String, i64)> = ev.iter().filter_map(|e| match e { CoreEvent::Emission(Emission::Keys { scope, epoch, .. }) => Some((scope.clone(), *epoch)), _ => None }).collect();
    assert_eq!(rotated, vec![("main".to_string(), 1), (new.clone(), 1)]);
    let regrants = frames(&ev, "grant");
    assert_eq!(regrants.len(), 1);
    assert_eq!(payload(&regrants[0])["presence_audience"], new.as_str());
    assert!(!sent_types(&ev).contains(&"grant-revocation".to_string()), "nothing is revoked");
    bob.inbound(&regrants[0], NOW + 1).unwrap();

    let mut p = json!({"dsip": {"core": "2.0", "min_core": "2.0", "profiles": ["presence/0.1"], "extensions": [], "critical": []},
                       "type": "presence", "to": RELAY, "subject": id(&alice), "device": alice.keys().device.did(), "state": "busy", "seq": NOW + 2});
    p["audience"] = new.as_str().into();
    let rec = alice.sign_presence(p, NOW + 2, 300).unwrap();
    assert_eq!(payload(&rec)["kid"], format!("{new}.1"));
    assert_eq!(read(&bob, &rec, NOW + 2), Ok("busy".into()));
    assert_ne!(read(&left, &rec, NOW + 2), Ok("busy".into()), "the secret held before does not open it");

    assert!(alice.set_key_agreement([77; 32], NOW + 3).unwrap().is_empty(), "the same key changes nothing");
}

/// A restart in the middle of the change: with the state as it was before, the change is made again with later epochs;
/// with the state after it, nothing is.
#[test]
fn a_change_of_key_agreement_key_that_was_not_finished_is_made_again() {
    let (mut alice, mut bob) = (core_work(1, 101, None), core(2, 102, "Bob", false));
    grant_work(&mut alice, &mut bob);
    let before = stored(&alice);
    alice.set_key_agreement([77; 32], NOW + 1).unwrap();
    let mut middle = stored(&alice); // the grants did not go out: the host kept the mark
    middle.presence_secret = before.presence_secret.clone();

    for (file, epoch) in [(before, 1), (middle, 2)] {
        let mut again = core_work(1, 101, Some([77; 32]));
        again.load_contacts(&file);
        assert!(again.presence_change_waits());
        assert_eq!(stored(&again).presence_secret, file.presence_secret, "not done until it went out");
        let ev = again.tick(NOW).unwrap();
        let g = payload(&frames(&ev, "grant")[0]);
        let tag = again.audience_tag("work").unwrap();
        assert_eq!(g["presence_audience"], tag.as_str());
        assert!(ev.iter().any(|e| matches!(e, CoreEvent::Emission(Emission::Keys { scope, epoch: e, .. }) if *scope == tag && *e == epoch)), "{ev:?}");
        let mut quiet = core_work(1, 101, Some([77; 32]));
        quiet.load_contacts(&stored(&again));
        assert!(!quiet.presence_change_waits());
    }
}

/// §7.3 "A sender never goes back" (spec-gap 236): what is sealed to a contact goes to the latest key it delegated,
/// also once that delegation has expired and after a restart; an earlier delegation does not come back.
#[test]
fn a_grant_that_was_lost_is_passed_over_by_the_next_one() {
    let (mut alice, mut bob) = (core_work(1, 0xd1, Some([7; 32])), core_with(2, 0xd2, "Bob", false, None));
    grant_work(&mut alice, &mut bob);
    // the key changes twice; the grants of the first change are lost, across a restart too
    let lost = frames(&alice.set_key_agreement([8; 32], NOW + 10).unwrap(), "grant");
    assert_eq!((lost.len(), alice.unsent_grants().len()), (1, 1));
    let file = stored(&alice);
    let mut alice = core_work(1, 0xd1, Some([8; 32]));
    alice.load_contacts(&file);
    let ev = alice.tick(NOW + 20).unwrap();
    let ev = if frames(&ev, "grant").is_empty() { alice.repeat_presence_change(NOW + 20).unwrap() } else { ev };
    let again = frames(&ev, "grant");
    assert_eq!(again.len(), 1);
    assert_eq!(payload(&again[0])["session"], ulid("GRNT01").as_str(), "it follows the grant Bob holds");
    let got = bob.inbound(&again[0], NOW + 21).unwrap();
    assert!(got.iter().any(|e| matches!(e, CoreEvent::Emission(Emission::Ui(dsip_session::UiEvent::Granted { .. })))), "{got:?}");
    let sent = payload(&again[0])["id"].as_str().unwrap().to_string();
    alice.grant_sent(&sent);
    assert!(alice.unsent_grants().is_empty() && stored(&alice).grants_unsent.is_empty());

    // one that was sent is the one followed next
    let next = frames(&alice.set_key_agreement([9; 32], NOW + 30).unwrap(), "grant");
    assert_eq!(payload(&next[0])["session"], sent.as_str());
}

#[test]
fn what_was_learned_of_a_contact_s_key_agreement_key_holds_after_it_expired_and_across_a_restart() {
    let bob = KeyPair::from_seed([2; 32]);
    let give = |secret: [u8; 32], issued_at: i64, expires_at: i64| {
        let p = json!({"type": "KeyAgreementDelegation", "subject": bob.did(), "key": dsip_core::b64::encode(&dsip_core::hpke::xwing_public(&secret)),
                       "issued_at": issued_at, "expires_at": expires_at});
        let e = dsip_core::envelope::sign_presenting(&serde_json::to_vec(&p).unwrap(), &bob, &bob.kid(), vec![], vec![bob.record_b64()]);
        json!({"protected": e.protected, "payload": e.payload, "signature": e.signature})
    };
    let (first, second) = (give([88; 32], NOW - 100, NOW + 1000), give([99; 32], NOW - 50, NOW + 10));
    let mut alice = core(1, 101, "Alice", true);
    let mut before = core_with(2, 102, "Bob", false, Some([88; 32]));
    let mut after = core_with(2, 103, "Bob", false, Some([99; 32]));
    grant(&mut alice, &mut before, &ulid("NTR01"), &ulid("GRNT01"), NOW);
    after.load_contacts(&stored(&before));
    assert!(alice.hold_key_agreement(&first, NOW) && alice.hold_key_agreement(&second, NOW));

    let mut alice = {
        let file = stored(&alice);
        let mut c = core_with(1, 101, "Alice", true, Some([77; 32]));
        c.load_contacts(&file);
        c
    };
    let ev = alice.tick(NOW + 60).unwrap(); // the second delegation has expired; the change of Alice's own key re-grants
    assert!(alice.hold_key_agreement(&first, NOW + 60));
    let g = frames(&ev, "grant").pop().unwrap();
    before.inbound(&g, NOW + 60).unwrap();
    after.inbound(&g, NOW + 60).unwrap();
    assert!(after.presence_key(&id(&alice), "main.1").is_some(), "sealed to the latest key");
    assert!(before.presence_key(&id(&alice), "main.1").is_none(), "neither to the earlier one nor to `#ka`");
    assert_eq!(stored(&alice).key_agreements, vec![second], "kept while the contact is");
}

/// A grantor that does not hold the grantee's key agreement delegation seals the keys to its key record's `#ka`
/// (§7.3, §10.4 rule 3). A grantee holding a delegated key too opens them with the one that fits, not the first only.
#[test]
fn keys_sealed_to_the_key_record_s_own_key_open_for_an_identity_with_a_delegated_one() {
    let (mut alice, mut bob) = (core(1, 101, "Alice", true), core_with(2, 102, "Bob", false, Some([88; 32])));
    let frame = grant(&mut alice, &mut bob, &ulid("NTR01"), &ulid("GRNT01"), NOW);
    assert!(payload(&frame).get("presence_keys").is_some());
    assert_eq!(read(&bob, &record(&mut alice, "dnd", 1, NOW), NOW), Ok("dnd".into()));

    // found on devices: a build that tried one secret only held this grant as if it carried no keys (spec-gap 162),
    // and the grant is delivered once. The state it left, loaded by this one, has the keys: the held grant is opened
    let mut saved: ContactFile = serde_json::from_str(&serde_json::to_string(&bob.contacts()).unwrap()).unwrap();
    assert!(!saved.presence_held.is_empty() && saved.presence_keys.as_ref().is_some_and(|k| !k.held.is_empty()));
    saved.presence_held.clear();
    saved.presence_keys.as_mut().unwrap().held.clear();
    let mut bob = core_with(2, 102, "Bob", false, Some([88; 32]));
    bob.load_contacts(&saved);
    assert_eq!(read(&bob, &record(&mut alice, "busy", 2, NOW), NOW), Ok("busy".into()));
    let again: ContactFile = serde_json::from_str(&serde_json::to_string(&bob.contacts()).unwrap()).unwrap();
    assert!(!again.presence_held.is_empty(), "and kept");
}

#[test]
fn a_device_sends_its_grant_revocations_again_when_it_binds() {
    // §12.9 "What survives a restart" (2.0, spec-gap 235): each grant of a chain by itself, until its valid_until,
    // also when there was no authority to send it to
    let mut alice = core(1, 101, "Alice", true);
    let (mut bob, mut carol) = (core(2, 102, "Bob", false), core(3, 103, "Carol", false));
    grant(&mut alice, &mut bob, &ulid("NTR01"), &ulid("GRNT01"), NOW);
    grant(&mut alice, &mut carol, &ulid("NTR02"), &ulid("GRNT02"), NOW);
    let ev = alice.local(LocalEvent::Revoke { grant: ulid("GRNT01") }, NOW + 10).unwrap();
    let g3 = payload(&frames(&ev, "grant").pop().unwrap())["id"].as_str().unwrap().to_string();
    alice.local(LocalEvent::Revoke { grant: g3.clone() }, NOW + 20).unwrap();
    assert!(alice.grant_revocations_again(NOW + 20).unwrap().is_empty(), "bound to no authority");

    let mut again = core(1, 101, "Alice", true);
    again.load_contacts(&serde_json::from_str(&serde_json::to_string(&alice.contacts()).unwrap()).unwrap());
    again.set_authority(Some(RELAY.into()));
    let sent: Vec<Value> = again.grant_revocations_again(NOW + 30).unwrap().iter().map(|f| payload(f)).collect();
    let ids: std::collections::BTreeSet<&str> = sent.iter().map(|p| p["grant"].as_str().unwrap()).collect();
    assert_eq!(ids, [ulid("GRNT01").as_str(), ulid("GRNT02").as_str(), g3.as_str()].into(), "{sent:?}");
    assert!(sent.iter().all(|p| p["type"] == "grant-revocation" && p["to"] == RELAY));
    assert_eq!(sent.last().unwrap()["grantee"], id(&bob).as_str(), "the latest first");
    let end = sent.iter().map(|p| p["valid_until"].as_i64().unwrap()).max().unwrap();
    assert!(again.grant_revocations_again(end).unwrap().is_empty(), "nothing is left to withdraw");
}
