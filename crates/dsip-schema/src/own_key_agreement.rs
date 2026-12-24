//! The key agreement key an identity delegated, as one of its own devices holds it: the secret, the credential naming
//! it, the secrets it replaced, and the revoked devices it was not given to.
//!
//! Spec: §7.3 (key agreement delegation; "A sender never goes back"; "After a device is revoked", 2.0, spec-gap 236),
//! M§12.4. How a sender chooses among delegations is [`crate::key_agreement`].

use std::collections::BTreeMap;

use dsip_core::delegation::DELEGATION_MAX_LIFETIME_S;
use dsip_core::did::{KeyRecords, Resolver};
use dsip_core::envelope::{encode_payload, sign_presenting, Context, Envelope};
use dsip_core::keys::KeyPair;
use dsip_core::{b64, hpke};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::key_agreement::{verify_undated, KeyAgreementDelegation, LIFETIME_CAP_S};

/// An X-Wing key agreement key other than the identity's own and the identity's credential naming it.
///
/// Spec: §7.3 (spec-gaps 179, 236).
#[derive(Clone, Serialize, Deserialize)]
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
    /// The revoked devices that were not given this key, each with its revocation's `revoked_at`: the secret goes over
    /// no channel one of them can read.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub withheld: BTreeMap<String, i64>,
    /// The revoked devices this key was made without knowing of, by another device of the identity that revoked
    /// something else at the same time: one of them may have been given it, so a device that holds the identity key
    /// replaces it once more ([`replace`]). Empty otherwise.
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
        let p: Value = b64::decode(&self.delegation.payload).and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default();
        p["issued_at"].as_i64().unwrap_or(0)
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

    /// Note which of `revoked` (device → `revoked_at`) this key was made without knowing of.
    fn note_due(&mut self, revoked: BTreeMap<String, i64>) {
        self.due.extend(revoked.into_iter().filter(|(d, at)| self.withheld.get(d).is_none_or(|t| t < at)));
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
/// due to be replaced for ([`KeyAgreement::due`]) is given ([`issue`]). The
/// devices withheld from the key before stay withheld for as long as a delegation their revocation covers can last.
///
/// Spec: §7.3 "After a device is revoked" (2.0, spec-gap 236).
/// Impl (DSIP spec-gap 236): the caller makes `secret` at random and derives it from nothing: a revoked device may hold
/// the identity key, and would derive it too.
pub fn replace(held: Option<&KeyAgreement>, identity: &str, controller: &KeyPair, kid: &str, secret: [u8; 32], revoked: &[(String, i64)], now: i64) -> Option<KeyAgreement> {
    let mut ka = issue(held, identity, controller, kid, secret, now)?;
    ka.withheld.retain(|_, at| at.saturating_add(DELEGATION_MAX_LIFETIME_S) > now);
    ka.withheld.extend(std::mem::take(&mut ka.due));
    ka.withheld.extend(revoked.iter().cloned());
    Some(ka)
}

/// The key records (§7.2) an identity's delegation of a device presents in its header: what a device that does not hold
/// the identity key verifies the identity's credentials with ([`adopt`]'s `carried`).
pub fn presented_records(delegation: &Envelope) -> KeyRecords {
    let header = b64::decode(&delegation.protected).and_then(|raw| dsip_core::envelope::ProtectedHeader::parse(&raw).ok());
    header.map(|h| h.key_records()).unwrap_or_default()
}

/// Of two copies of this device's own state, kept by its host and by its messaging device, the later, with every secret
/// either holds. Neither is verified again: both were when they were taken.
///
/// Spec: §7.3 (which one is current; 2.0, spec-gap 236).
pub fn later(a: Option<KeyAgreement>, b: Option<KeyAgreement>) -> Option<KeyAgreement> {
    let (Some(a), Some(b)) = (&a, &b) else { return a.or(b) };
    let key = |k: &KeyAgreement| b64::encode(&k.public());
    let b_later = b.issued_at() > a.issued_at() || (b.issued_at() == a.issued_at() && key(b) < key(a));
    let (mut now, other) = if b_later { (b.clone(), a) } else { (a.clone(), b) };
    if other.secret == now.secret {
        now.withheld.extend(other.withheld.clone());
        now.due.extend(other.due.clone());
    }
    // the latest first, as they were retired
    for s in other.retired.iter().rev().copied().chain((!now.retired.contains(&other.secret)).then_some(other.secret)) {
        now.retire(s);
    }
    Some(now)
}

/// Hold `new`, a key another device of `identity` made and passed on, in `held`: the one whose delegation is the later
/// (ties to the smaller key) is current, and the other is kept to open what was sealed to it. An error, and nothing
/// held, when its delegation does not verify, is not `identity`'s, or names another key than its secret's. `carried`
/// are the identity's key records, for a verifier that holds none (§7.2).
///
/// Spec: §7.3 (which one is current; "After a device is revoked"; 2.0, spec-gap 236).
pub fn adopt(held: &mut Option<KeyAgreement>, new: KeyAgreement, identity: &str, resolver: &dyn Resolver, carried: &KeyRecords, now: i64) -> Result<Adopted, &'static str> {
    let ctx = Context::new(now, resolver);
    let verify = |d: &Envelope| -> Result<KeyAgreementDelegation, &'static str> {
        verify_undated(&serde_json::to_value(d).unwrap_or_default(), &ctx, carried, None, Some(identity))
    };
    let theirs = verify(&new.delegation)?;
    if theirs.public != new.public() {
        return Err("key-mismatch");
    }
    let Some(ours) = held.as_mut() else {
        *held = Some(KeyAgreement { retired: vec![], due: BTreeMap::new(), ..new });
        return Ok(Adopted::Current);
    };
    if ours.secret == new.secret {
        ours.withheld.extend(new.withheld);
        return Ok(Adopted::Same);
    }
    if ours.retired.contains(&new.secret) || verify(&ours.delegation).is_ok_and(|o| !theirs.supersedes(&o)) {
        ours.retire(new.secret);
        ours.note_due(new.withheld);
        return Ok(Adopted::Older);
    }
    let mut ka = KeyAgreement { retired: std::mem::take(&mut ours.retired), due: BTreeMap::new(), ..new };
    ka.retire(ours.secret);
    ka.note_due(std::mem::take(&mut ours.withheld));
    ka.note_due(std::mem::take(&mut ours.due));
    *held = Some(ka);
    Ok(Adopted::Current)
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
        let second = made(Some(&first), 3, &[("did:dsip:gone".into(), NOW)], NOW);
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
        let (x, y) = (("did:dsip:x".to_string(), NOW), ("did:dsip:y".to_string(), NOW));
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
        for k in [later(Some(at_b.clone()), Some(shared.clone())), later(Some(shared), Some(at_b.clone()))] {
            assert_eq!(k.unwrap().secrets().collect::<BTreeSet<_>>(), at_b.secrets().collect());
        }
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
