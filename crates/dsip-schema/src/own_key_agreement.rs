//! The key agreement key an identity delegated, as one of its own devices holds it: the secret, the credential naming
//! it, the secrets it replaced, and the revoked devices it was not given to.
//!
//! Spec: §7.3 (key agreement delegation; "A sender never goes back"; "After a device is revoked", 2.0, spec-gap 236),
//! M§12.4 (the `key-agreement-key` object, 2.0, spec-gap 251). How a sender chooses among delegations is [`crate::key_agreement`].

use std::collections::BTreeMap;

use dsip_core::delegation::DELEGATION_MAX_LIFETIME_S;
use dsip_core::did::{is_schema_did, KeyRecords, Resolver};
use dsip_core::envelope::{encode_payload, sign_presenting, Context, Envelope};
use dsip_core::keys::KeyPair;
use dsip_core::{b64, hpke};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::key_agreement::{verify_undated, LIFETIME_CAP_S};

/// An X-Wing key agreement key other than the identity's own and the identity's credential naming it.
///
/// Spec: §7.3 (spec-gaps 179, 236).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyAgreement {
    /// The X-Wing seed: the decapsulation key (§10.4).
    #[serde(with = "seed")]
    pub secret: [u8; 32],
    /// The `KeyAgreementDelegation`, signed by the identity.
    #[serde(with = "frame")]
    pub delegation: Envelope,
    /// The secrets of the delegated keys this one replaced, the latest first: they open what was sealed to those keys,
    /// and no delegation names them again. Absent in what was stored before a key could be replaced: nothing was.
    #[serde(default, skip_serializing_if = "Vec::is_empty", with = "seeds")]
    pub retired: Vec<[u8; 32]>,
    /// The revoked devices this key was made to exclude, each with its revocation's `revoked_at`: the secret goes over no
    /// channel one of them can read ([`may_send`]). An entry stays for as long as the key does.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub withheld: BTreeMap<String, i64>,
    /// The unaccounted devices: revoked by another device of the identity, and not in [`KeyAgreement::withheld`] of this
    /// key, or with an earlier time there, so one of them may have been given it. They are kept until a current key has
    /// them. A device that holds the identity key replaces it once more ([`KeyAgreement::is_due`], [`replace`]).
    ///
    /// Spec: M§12.4 "Two devices that revoke at once" (2.0, spec-gap 251).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub due: BTreeMap<String, i64>,
}

impl std::fmt::Debug for KeyAgreement {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "KeyAgreement(retired: {}, withheld: {:?})", self.retired.len(), self.withheld)
    }
}

/// What [`adopt`] made of a key another device of the identity passed on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Adopted {
    /// It is the current key now.
    Current,
    /// The one held is the later: this one is kept to open what was sealed to it.
    Older,
    /// It is the one held.
    Same,
}

/// Why [`replace`] made no key; nothing is changed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NotReplaced {
    /// The secret is one the identity replaced, or its key record's own: neither is named again (§7.3).
    KeyReplaced,
    /// The revoked device given is not a DID.
    NotADevice(String),
}

impl std::fmt::Display for NotReplaced {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            NotReplaced::KeyReplaced => f.write_str("this key agreement key was replaced and is not named again (§7.3)"),
            NotReplaced::NotADevice(d) => write!(f, "not the DID of a device: {d:?}"),
        }
    }
}

impl std::error::Error for NotReplaced {}

impl KeyAgreement {
    /// The key of the seed `secret` and the identity's credential naming it, with nothing replaced before it.
    pub fn new(secret: [u8; 32], delegation: Envelope) -> KeyAgreement {
        KeyAgreement { secret, delegation, retired: vec![], withheld: BTreeMap::new(), due: BTreeMap::new() }
    }

    /// The X-Wing encapsulation key, 1,216 bytes.
    pub fn public(&self) -> Vec<u8> {
        hpke::xwing_public(&self.secret)
    }

    /// The `issued_at` of its delegation; 0 when it cannot be read.
    pub fn issued_at(&self) -> i64 {
        self.named().0
    }

    /// The `issued_at` and the `key` its delegation states, 0 and empty when it cannot be read: what decides which of two
    /// is current.
    fn named(&self) -> (i64, String) {
        let p: Value = b64::decode(&self.delegation.payload).and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default();
        (p["issued_at"].as_i64().unwrap_or(0), p["key"].as_str().unwrap_or_default().to_string())
    }

    /// Whether a device that holds the identity key replaces this one once more ([`replace`]): a device revoked
    /// elsewhere is unaccounted, and its revocation is not older than a delegation can last.
    ///
    /// Spec: M§12.4 "Two devices that revoke at once" (2.0, spec-gap 251).
    pub fn is_due(&self, now: i64) -> bool {
        self.due.values().any(|at| unaccounted(*at, now))
    }

    /// The `key-agreement-key` object that carries this key to the identity's other messaging devices: private, sent to
    /// the personal group only, and only while [`may_send`] says so.
    ///
    /// Spec: M§12.4 (2.0, spec-gap 251).
    pub fn to_object(&self) -> Value {
        json!({"object": "key-agreement-key", "key": b64::encode(&self.secret), "delegation": self.delegation, "withheld": self.withheld})
    }

    /// The key a `key-agreement-key` object carries, nothing in it verified ([`adopt`] does); `None` when a member is
    /// not what its schema admits.
    ///
    /// Spec: M§12.4 (2.0, spec-gap 251) — `withheld` may be absent, which is the same as empty.
    pub fn from_object(object: &Value) -> Option<KeyAgreement> {
        let secret = b64::decode(object["key"].as_str()?)?.try_into().ok()?;
        let delegation = Envelope::from_value(&object["delegation"]).ok()?;
        let withheld = object.get("withheld").map_or(Some(BTreeMap::new()), |w| serde_json::from_value(w.clone()).ok())?;
        Some(KeyAgreement { withheld, ..KeyAgreement::new(secret, delegation) })
    }

    /// Every secret held: the current one, then the replaced ones, the latest first.
    pub fn secrets(&self) -> impl Iterator<Item = [u8; 32]> + '_ {
        std::iter::once(self.secret).chain(self.retired.iter().copied())
    }

    /// Keep `secret`, which this key replaced or came out ahead of, to open what was sealed to it.
    fn retire(&mut self, secret: [u8; 32]) {
        if secret != self.secret && !self.retired.contains(&secret) {
            self.retired.insert(0, secret);
        }
    }
}

/// The identity `identity`'s delegation of the X-Wing key of `secret`, signed by its key `controller` under `kid`, for a
/// year, the longest (§7.3), in place of `held`: whose secret is kept to open what was sealed to it, and whose
/// `issued_at` this one's exceeds. `None` when `secret` is a key that was replaced: it is not named again.
///
/// Spec: §7.3, "A sender never goes back" (2.0, spec-gap 236) — a new delegation's `issued_at` MUST be greater than that
/// of every one the identity issued before, and a replaced key MUST NOT be named again.
/// Impl: issued 60 s in the past, for verifiers whose clock is behind. The credential's own header presents no key
/// record: it travels in a credential bundle, whose `keys` serve it (DHT Hints Profile §2.1), and a verifier that is
/// given it elsewhere holds the identity's record already.
pub fn issue(held: Option<&KeyAgreement>, identity: &str, controller: &KeyPair, kid: &str, secret: [u8; 32], now: i64) -> Option<KeyAgreement> {
    // a first delegation may name any key; one that follows another, neither a replaced one nor the key record's own
    if held.is_some_and(|k| k.retired.contains(&secret) || (k.secret != secret && controller.ka_seed() == secret)) {
        return None;
    }
    let issued_at = held.map_or(now - 60, |k| (now - 60).max(k.issued_at() + 1));
    let payload = json!({
        "type": "KeyAgreementDelegation", "subject": identity, "key": b64::encode(&hpke::xwing_public(&secret)),
        "issued_at": issued_at, "expires_at": issued_at + LIFETIME_CAP_S,
    });
    let mut ka = KeyAgreement::new(secret, sign_presenting(&encode_payload(&payload), controller, kid, vec![], vec![]));
    if let Some(k) = held {
        (ka.retired, ka.withheld, ka.due) = (k.retired.clone(), k.withheld.clone(), k.due.clone());
        ka.retire(k.secret);
    }
    Some(ka)
}

/// Replace `held` with the key of `secret`, which none of `revoked` (device → `revoked_at`) and of the devices it was
/// due to be replaced for ([`KeyAgreement::due`]) is given ([`issue`]). The devices the key before excluded stay
/// excluded.
///
/// Spec: §7.3 "After a device is revoked" (2.0, spec-gap 236); M§12.4 (2.0, spec-gap 251) — `withheld` names the devices
/// revoked when the key was made and those the key before it excluded.
/// An entry of `revoked` that is not a DID as the schemas spell one is refused: a `key-agreement-key` object that names
/// it is refused by every device it is sent to.
/// Impl (DSIP spec-gap 236): the caller makes `secret` at random and derives it from nothing: a revoked device may hold
/// the identity key, and would derive it too.
pub fn replace(held: Option<&KeyAgreement>, identity: &str, controller: &KeyPair, kid: &str, secret: [u8; 32], revoked: &[(String, i64)], now: i64) -> Result<KeyAgreement, NotReplaced> {
    if let Some((device, _)) = revoked.iter().find(|(d, _)| !is_schema_did(d)) {
        return Err(NotReplaced::NotADevice(device.clone()));
    }
    let mut ka = issue(held, identity, controller, kid, secret, now).ok_or(NotReplaced::KeyReplaced)?;
    let due = std::mem::take(&mut ka.due);
    join(&mut ka.withheld, due.into_iter().chain(revoked.iter().cloned()));
    Ok(ka)
}

/// The key records (§7.2) an identity's delegation of a device presents in its header: what a device that does not hold
/// the identity key verifies the identity's credentials with ([`adopt`]'s `carried`).
pub fn presented_records(delegation: &Envelope) -> KeyRecords {
    let header = b64::decode(&delegation.protected).and_then(|raw| dsip_core::envelope::ProtectedHeader::parse(&raw).ok());
    header.map(|h| h.key_records()).unwrap_or_default()
}

/// Of two copies of this device's own state, kept by its host and by its messaging device, the one state they make: the
/// current key by [`adopt`]'s rule, with every secret either holds. Neither is verified again: both were when they were
/// taken.
///
/// Spec: §7.3 (which one is current), M§12.4 "Receiving" (2.0, spec-gap 251).
pub fn later(a: Option<KeyAgreement>, b: Option<KeyAgreement>, now: i64) -> Option<KeyAgreement> {
    match (a, b) {
        (Some(a), Some(b)) => Some(merge(a, b, now).0),
        (a, b) => a.or(b),
    }
}

/// The state of a device that holds `ours` and takes `theirs`, both verified, and what `theirs` was to it.
///
/// Spec: M§12.4 "Receiving", "Two devices that revoke at once" (2.0, spec-gap 251) — the greater `issued_at` is current,
/// ties to the smaller encapsulation key, and the other is kept to open what was sealed to it; a copy of the key held is
/// that key, with the later delegation and the `withheld` of both.
fn merge(ours: KeyAgreement, theirs: KeyAgreement, now: i64) -> (KeyAgreement, Adopted) {
    let ((our_time, our_key), (their_time, their_key)) = (ours.named(), theirs.named());
    let same = our_key == their_key;
    let newer = (our_time, &their_key) < (their_time, &our_key);
    let (mut ka, other) = if newer { (theirs, ours) } else { (ours, theirs) };
    // the latest first, as they were retired
    for s in other.retired.iter().rev().chain([&other.secret]) {
        ka.retire(*s);
    }
    join(&mut ka.due, other.due);
    join(if same { &mut ka.withheld } else { &mut ka.due }, other.withheld);
    let KeyAgreement { withheld, due, .. } = &mut ka;
    due.retain(|device, at| unaccounted(*at, now) && withheld.get(device).is_none_or(|t| *t < *at));
    (ka, if same { Adopted::Same } else if newer { Adopted::Current } else { Adopted::Older })
}

/// Hold `new`, a key another device of `identity` made and passed on, in `held`: the one whose delegation is the later
/// (ties to the smaller key) is current, and the other is kept to open what was sealed to it. An error, and nothing
/// changed, when its delegation does not verify, expiry aside, is not `identity`'s, or names another key than its
/// secret's. `carried` are the identity's key records, for a verifier that holds none (§7.2).
///
/// Spec: M§12.4 "Receiving" (2.0, spec-gap 251) — the delegation held was verified when it was taken and is not verified
/// again: an identity that has changed its signing key since does not go back to an older key.
pub fn adopt(held: &mut Option<KeyAgreement>, new: KeyAgreement, identity: &str, resolver: &dyn Resolver, carried: &KeyRecords, now: i64) -> Result<Adopted, &'static str> {
    let credential = serde_json::to_value(&new.delegation).unwrap_or_default();
    let theirs = verify_undated(&credential, &Context::new(now, resolver), carried, None, Some(identity))?;
    if theirs.public != new.public() {
        return Err("key-mismatch");
    }
    let (ka, adopted) = match held.take() {
        Some(ours) => merge(ours, new, now),
        None => (new, Adopted::Current),
    };
    *held = Some(ka);
    Ok(adopted)
}

/// Whether the key withheld from `withheld` (device → `revoked_at`) may be sent to a group with `leaves`, each its
/// device and when the delegation in its credential was issued (`None` when it cannot be read): no leaf is
/// [`excluded`].
///
/// Spec: M§12.4 "Sending" (2.0, spec-gap 251).
pub fn may_send<'a>(withheld: &BTreeMap<String, i64>, leaves: impl IntoIterator<Item = (&'a str, Option<i64>)>) -> bool {
    !leaves.into_iter().any(|(device, delegated_at)| excluded(withheld, device, delegated_at))
}

/// Whether a leaf of `device`, delegated at `delegated_at`, is one the key was made to exclude. However long ago the
/// revocation was: a leaf whose delegation has expired still reads the group. A device delegated anew is not excluded.
///
/// Spec: M§12.4 "Sending" (2.0, spec-gap 251).
pub fn excluded(withheld: &BTreeMap<String, i64>, device: &str, delegated_at: Option<i64>) -> bool {
    withheld.get(device).is_some_and(|revoked_at| delegated_at.is_none_or(|at| at <= *revoked_at))
}

/// Put the entries of `from` (device → `revoked_at`) in `into`, the later time for a device in both.
fn join(into: &mut BTreeMap<String, i64>, from: impl IntoIterator<Item = (String, i64)>) {
    for (device, at) in from {
        into.entry(device).and_modify(|t| *t = at.max(*t)).or_insert(at);
    }
}

/// Whether a revocation at `revoked_at` can still be unaccounted: it covers no delegation that is live after
/// D-Delegation (§7.4). Spec: M§12.4 "Two devices that revoke at once" (2.0, spec-gap 251).
fn unaccounted(revoked_at: i64, now: i64) -> bool {
    now < revoked_at.saturating_add(DELEGATION_MAX_LIFETIME_S)
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn unhex(s: &str) -> Option<[u8; 32]> {
    let s = s.trim();
    if s.len() != 64 || !s.is_ascii() {
        return None;
    }
    let mut out = [0; 32];
    for (i, o) in out.iter_mut().enumerate() {
        *o = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).ok()?;
    }
    Some(out)
}

/// A seed as 64 hex characters.
mod seed {
    use serde::{de::Error, Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(v: &[u8; 32], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&super::hex(v))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<[u8; 32], D::Error> {
        super::unhex(&String::deserialize(d)?).ok_or_else(|| D::Error::custom("a seed is 64 hex characters"))
    }
}

/// Seeds, each as [`seed`].
mod seeds {
    use serde::{de::Error, Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(v: &[[u8; 32]], s: S) -> Result<S::Ok, S::Error> {
        s.collect_seq(v.iter().map(|k| super::hex(k)))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<[u8; 32]>, D::Error> {
        Vec::<String>::deserialize(d)?.iter().map(|k| super::unhex(k).ok_or_else(|| D::Error::custom("a seed is 64 hex characters"))).collect()
    }
}

/// An envelope as its frame's text.
mod frame {
    use dsip_core::envelope::Envelope;
    use serde::{de::Error, Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(v: &Envelope, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&v.frame())
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Envelope, D::Error> {
        Envelope::from_frame(&String::deserialize(d)?).map_err(|_| D::Error::custom("not an envelope"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    const NOW: i64 = 1_760_000_000;

    fn made(held: Option<&KeyAgreement>, n: u8, revoked: &[(String, i64)], now: i64) -> KeyAgreement {
        let id = KeyPair::from_seed([1; 32]);
        replace(held, &id.did(), &id, &id.kid(), [n; 32], revoked, now).unwrap()
    }

    fn take(held: &mut Option<KeyAgreement>, new: &KeyAgreement) -> Result<Adopted, &'static str> {
        let id = KeyPair::from_seed([1; 32]);
        let r = dsip_core::did::StaticResolver::default();
        adopt(held, KeyAgreement { retired: vec![], ..new.clone() }, &id.did(), &r, &KeyRecords::from_b64([id.record_b64().as_str()]), NOW + 5)
    }

    #[test]
    fn a_replaced_key_is_kept_and_not_named_again() {
        let id = KeyPair::from_seed([1; 32]);
        let first = made(None, 2, &[], NOW);
        let second = made(Some(&first), 3, &[("did:web:gone".into(), NOW)], NOW);
        assert!(second.issued_at() > first.issued_at(), "later than every one before, within the same second too");
        assert_eq!(second.secrets().collect::<Vec<_>>(), vec![[3; 32], [2; 32]]);
        for old in [[2; 32], id.ka_seed()] {
            assert!(issue(Some(&second), &id.did(), &id, &id.kid(), old, NOW + 9).is_none());
        }
        let stored: KeyAgreement = serde_json::from_str(&serde_json::to_string(&second).unwrap()).unwrap();
        assert_eq!((stored.retired, stored.withheld), (second.retired, second.withheld));
        // what an older release stored has neither member
        let old = json!({"secret": "02".repeat(32), "delegation": first.delegation.frame()});
        assert!(serde_json::from_value::<KeyAgreement>(old).unwrap().retired.is_empty());
    }

    #[test]
    fn two_devices_that_replace_the_key_at_once_come_to_the_same_one() {
        let shared = made(None, 2, &[], NOW - 1000);
        let (x, y) = (("did:web:x".to_string(), NOW), ("did:web:y".to_string(), NOW));
        let a = made(Some(&shared), 3, std::slice::from_ref(&x), NOW);
        let b = made(Some(&shared), 4, std::slice::from_ref(&y), NOW);
        let (mut at_a, mut at_b) = (Some(a.clone()), Some(b.clone()));
        let (ra, rb) = (take(&mut at_a, &b).unwrap(), take(&mut at_b, &a).unwrap());
        let (at_a, at_b) = (at_a.unwrap(), at_b.unwrap());
        assert_eq!(at_a.secret, at_b.secret);
        assert_ne!(ra, rb, "one changes, the other keeps its own");
        for k in [&at_a, &at_b] {
            assert_eq!(k.secrets().count(), 3, "all three open what was sealed to them");
        }
        // the current one was made without knowing of the other's revocation: both see that it is replaced once more
        assert_eq!(at_a.due.len(), 1);
        assert_eq!(at_a.due, at_b.due);
        let c = made(Some(&at_a), 5, &[], NOW + 1);
        assert!(c.due.is_empty());
        assert_eq!(c.withheld, BTreeMap::from([x, y]));
        let mut at_b = Some(at_b);
        assert_eq!(take(&mut at_b, &c), Ok(Adopted::Current));
        assert_eq!(take(&mut at_b, &a), Ok(Adopted::Older), "one that comes late changes nothing");
        assert_eq!(take(&mut at_b, &c), Ok(Adopted::Same));
        let at_b = at_b.unwrap();
        assert!(at_b.due.is_empty());
        // a copy kept from before is the earlier, whichever way round, and what it held is kept
        for k in [later(Some(at_b.clone()), Some(shared.clone()), NOW), later(Some(shared), Some(at_b.clone()), NOW)] {
            assert_eq!(k.unwrap().secrets().collect::<BTreeSet<_>>(), at_b.secrets().collect());
        }
    }

    fn at(entries: &[(&str, i64)]) -> BTreeMap<String, i64> {
        entries.iter().map(|(d, t)| (d.to_string(), *t)).collect()
    }

    /// Spec-gap 251: whichever copy comes last, a device in both keeps the later time and the key its later delegation.
    #[test]
    fn two_copies_of_one_key_are_joined() {
        let id = KeyPair::from_seed([1; 32]);
        let first = KeyAgreement { withheld: at(&[("did:web:x", NOW), ("did:web:y", NOW - 50)]), ..made(None, 2, &[], NOW - 100) };
        let named_again = issue(Some(&first), &id.did(), &id, &id.kid(), [2; 32], NOW).unwrap();
        let second = KeyAgreement { withheld: at(&[("did:web:x", NOW - 50), ("did:web:y", NOW)]), ..named_again };
        for (mine, theirs) in [(&first, &second), (&second, &first)] {
            let mut held = Some(mine.clone());
            assert_eq!(take(&mut held, theirs), Ok(Adopted::Same));
            for k in [held, later(Some(mine.clone()), Some(theirs.clone()), NOW)] {
                let k = k.unwrap();
                assert_eq!((&k.withheld, k.issued_at(), k.retired.len()), (&at(&[("did:web:x", NOW), ("did:web:y", NOW)]), second.issued_at(), 0));
                assert!(k.due.is_empty());
            }
        }
    }

    /// Spec-gap 251: an unaccounted device outlasts a key that does not account for it either, with the latest time it
    /// was revoked at, until a current key has it or a delegation its revocation covers can no longer be live.
    #[test]
    fn an_unaccounted_device_is_kept_until_a_key_accounts_for_it() {
        let shared = made(None, 2, &[], NOW - 1000);
        let mut held = Some(made(Some(&shared), 3, &[("did:web:x".into(), NOW)], NOW - 20));
        let b = made(Some(&shared), 4, &[("did:web:y".into(), NOW)], NOW - 10);
        let c = made(Some(&b), 5, &[], NOW);
        assert_eq!(take(&mut held, &b), Ok(Adopted::Current));
        assert_eq!(take(&mut held, &c), Ok(Adopted::Current));
        // an older key that excludes an earlier revocation of the same device does not take the time back
        assert_eq!(take(&mut held, &made(Some(&shared), 6, &[("did:web:x".into(), NOW - 500)], NOW - 500)), Ok(Adopted::Older));
        let held = held.unwrap();
        assert_eq!(held.due, at(&[("did:web:x", NOW)]));
        assert!(held.is_due(NOW + DELEGATION_MAX_LIFETIME_S - 1) && !held.is_due(NOW + DELEGATION_MAX_LIFETIME_S));
        // a copy of this device's state from before the third key knows no more and loses nothing
        assert_eq!(later(Some(held.clone()), Some(b), NOW).unwrap().due, held.due);
        let last = made(Some(&held), 7, &[], NOW + 1);
        assert_eq!((last.withheld, last.due.len()), (at(&[("did:web:x", NOW), ("did:web:y", NOW)]), 0));
    }

    /// Spec-gap 251: the limit of D-Delegation is for what is unaccounted, not for what is excluded.
    #[test]
    fn an_old_revocation_still_keeps_the_key_from_a_group_with_a_lapsed_leaf() {
        let first = made(None, 2, &[("did:web:x".into(), NOW)], NOW);
        let much_later = NOW + 2 * DELEGATION_MAX_LIFETIME_S;
        let ka = made(Some(&first), 3, &[("did:web:y".into(), much_later)], much_later);
        assert_eq!(ka.withheld, at(&[("did:web:x", NOW), ("did:web:y", much_later)]));
        assert!(!may_send(&ka.withheld, [("did:web:z", Some(NOW)), ("did:web:x", Some(NOW))]), "covered");
        assert!(!may_send(&ka.withheld, [("did:web:x", None)]), "a delegation that cannot be read");
        assert!(may_send(&ka.withheld, [("did:web:z", Some(NOW)), ("did:web:x", Some(NOW + 1))]), "enrolled again");
    }

    /// Spec-gap 251: an identity that signs with another key since does not go back to an older key agreement key.
    #[test]
    fn the_delegation_held_is_not_verified_again() {
        let id = KeyPair::from_seed([1; 32]);
        let held_one = made(None, 2, &[], NOW);
        let mut held = Some(KeyAgreement { delegation: Envelope { signature: "AA".into(), ..held_one.delegation.clone() }, ..held_one });
        let older = issue(None, &id.did(), &id, &id.kid(), [3; 32], NOW - 100).unwrap();
        assert_eq!(take(&mut held, &older), Ok(Adopted::Older));
        assert_eq!(held.unwrap().secrets().collect::<Vec<_>>(), vec![[2; 32], [3; 32]]);
    }

    #[test]
    fn a_revoked_device_that_is_not_a_did_is_refused() {
        let id = KeyPair::from_seed([1; 32]);
        let first = made(None, 2, &[], NOW);
        for bad in ["", "tablet", "did:web:", "did:dsip:tablet", &id.did().to_uppercase(), &id.did().replace("did:dsip:", "did:dsip:A")] {
            let got = replace(Some(&first), &id.did(), &id, &id.kid(), [3; 32], &[(id.did(), NOW), (bad.to_string(), NOW)], NOW);
            assert_eq!(got, Err(NotReplaced::NotADevice(bad.to_string())));
        }
        assert_eq!(replace(Some(&first), &id.did(), &id, &id.kid(), id.ka_seed(), &[], NOW), Err(NotReplaced::KeyReplaced));
    }

    #[test]
    fn the_object_carries_the_key_and_what_it_excludes_and_nothing_else() {
        let ka = KeyAgreement { due: at(&[("did:web:y", NOW)]), ..made(Some(&made(None, 2, &[], NOW)), 3, &[("did:web:x".into(), NOW)], NOW) };
        let mut object = ka.to_object();
        let got = KeyAgreement::from_object(&object).unwrap();
        assert_eq!(got, KeyAgreement { retired: vec![], due: BTreeMap::new(), ..ka });
        object.as_object_mut().unwrap().remove("withheld");
        assert!(KeyAgreement::from_object(&object).unwrap().withheld.is_empty());
        object["key"] = json!("AAEC");
        assert!(KeyAgreement::from_object(&object).is_none());
    }

    #[test]
    fn a_key_that_is_not_the_identity_s_is_not_held() {
        let mine = made(None, 2, &[], NOW);
        let other = KeyPair::from_seed([9; 32]);
        let theirs = issue(None, &other.did(), &other, &other.kid(), [8; 32], NOW + 1).unwrap();
        let mut held = Some(mine.clone());
        assert!(take(&mut held, &theirs).is_err());
        let wrong = KeyAgreement { secret: [7; 32], ..made(Some(&mine), 3, &[], NOW) };
        assert_eq!(take(&mut held, &wrong), Err("key-mismatch"));
        assert_eq!(held.unwrap().secret, mine.secret);
    }
}
