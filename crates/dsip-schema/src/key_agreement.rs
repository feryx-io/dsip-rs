//! Key agreement delegation (1.x, spec-gap 179; 2.0, spec-gap 199): an identity-signed credential naming an X-Wing
//! key agreement key, so that an identity's devices open what is sealed to it (sealed introductions, sealed bodies,
//! sealed presence) without holding its signing key.
//!
//! Spec: §7.3 (the credential, its verification, which one is current, the key agreement key of a DID); §7.2 (a
//! document's X-Wing JWK, a `did:dsip` record's `#ka`); §10.4 rule 3 and M§6.9 (the recipient key); DHT Hints
//! Profile §2.1 (carried in a credential bundle, which is refused when it does not verify).

use dsip_core::b64;
use dsip_core::did::{jwk_public, KeyRecords};
use dsip_core::hpke::KA_PUB_LEN;
use dsip_core::envelope::{self, Context, Envelope};
use serde_json::{json, Value};

use crate::own_key_agreement::{self, KeyAgreement};
use crate::validate::validate_against;

/// The longest lifetime: one year (§7.3).
pub const LIFETIME_CAP_S: i64 = 31_536_000;
/// How far ahead `issued_at` may be: the replay window (§7.3, §12.9).
pub const FUTURE_S: i64 = 300;

/// A verified key agreement delegation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyAgreementDelegation {
    /// The identity it is of.
    pub subject: String,
    /// The X-Wing key, unpadded base64url.
    pub key: String,
    /// The key's 1,216 bytes.
    pub public: Vec<u8>,
    /// When issued.
    pub issued_at: i64,
    /// When it ends.
    pub expires_at: i64,
}

/// Why a credential does not verify, in the order checked; the vectors' codes.
///
/// Spec: §7.3.
pub fn verify(credential: &Value, ctx: &Context, subject: Option<&str>) -> Result<KeyAgreementDelegation, &'static str> {
    verify_with(credential, ctx, &KeyRecords::new(), None, subject)
}

/// [`verify`] with the key records of whatever carries the credential (a bundle's `keys`, §7.2), and `at`, the clock
/// its times are judged at when that is not the receiver's (`None`: `ctx.now`).
///
/// Spec: §7.3; DHT Hints Profile §2.1.
pub fn verify_with(
    credential: &Value,
    ctx: &Context,
    carried: &KeyRecords,
    at: Option<i64>,
    subject: Option<&str>,
) -> Result<KeyAgreementDelegation, &'static str> {
    let d = verify_undated(credential, ctx, carried, at, subject)?;
    if at.unwrap_or(ctx.now) >= d.expires_at {
        return Err("expired");
    }
    Ok(d)
}

/// [`verify_with`] without the `expired` check, every other included: what decides which delegation is current.
///
/// Spec: §7.3 "A sender never goes back" (2.0, spec-gap 236) — a delegation that has expired still supersedes the older
/// ones and the `#ka` key.
pub fn verify_undated(
    credential: &Value,
    ctx: &Context,
    carried: &KeyRecords,
    at: Option<i64>,
    subject: Option<&str>,
) -> Result<KeyAgreementDelegation, &'static str> {
    let now = at.unwrap_or(ctx.now);
    // as a delegation is: shape, header, kid resolution, signature, payload parse; no core fields, no replay window
    let env = Envelope::from_value(credential).map_err(|_| "credential-invalid")?;
    let ver = envelope::verify_raw_with(&env, ctx, carried, false).map_err(|_| "credential-invalid")?;
    let p = &ver.payload;
    validate_against("key-agreement-delegation", p).map_err(|_| "schema-invalid")?;
    // the pattern admits exactly the unpadded base64url of 1,216 bytes
    let key = p["key"].as_str().unwrap_or_default().to_string();
    let public = b64::decode(&key).filter(|k| k.len() == KA_PUB_LEN).ok_or("schema-invalid")?;
    let text = |k: &str| p[k].as_str().unwrap_or_default().to_string();
    let int = |k: &str| p[k].as_i64().unwrap_or_default();
    let (who, issued_at, expires_at) = (text("subject"), int("issued_at"), int("expires_at"));
    // signed directly by the subject: a device's key never counts, even under a live delegation
    if ver.signer_did != who {
        return Err("not-subject-signed");
    }
    if subject.is_some_and(|s| s != who) {
        return Err("subject-mismatch");
    }
    if !(issued_at < expires_at && expires_at <= issued_at + LIFETIME_CAP_S) {
        return Err("validity-invalid");
    }
    if issued_at > now + FUTURE_S {
        return Err("not-yet-valid");
    }
    Ok(KeyAgreementDelegation { subject: who, key, public, issued_at, expires_at })
}

impl KeyAgreementDelegation {
    /// Whether this one is current rather than `other`, of the same subject: the greater `issued_at`, ties to the
    /// smaller `key`.
    ///
    /// Spec: §7.3.
    pub fn supersedes(&self, other: &KeyAgreementDelegation) -> bool {
        (other.issued_at, &self.key) < (self.issued_at, &other.key)
    }
}

/// Of the delegations that verify for `subject`, expiry aside, the current one: the greatest `issued_at`, ties to the
/// smaller `key`.
///
/// Spec: §7.3, "A sender never goes back" (2.0, spec-gap 236).
pub fn current(delegations: &[Value], subject: &str, ctx: &Context) -> Option<KeyAgreementDelegation> {
    delegations
        .iter()
        .filter_map(|d| verify_undated(d, ctx, &KeyRecords::new(), None, Some(subject)).ok())
        .reduce(|held, d| if d.supersedes(&held) { d } else { held })
}

/// Hold `credential` among `held`, one delegation per subject: the current one, which goes on counting after it has
/// expired. Whether it verifies, expiry aside; one that is older than the one held changes nothing.
///
/// Spec: §7.3 "A sender never goes back" (2.0, spec-gap 236) — a sender keeps the current delegation of a subject for as
/// long as it keeps anything else about the subject.
pub fn hold(held: &mut Vec<Value>, credential: &Value, ctx: &Context) -> bool {
    let Ok(new) = verify_undated(credential, ctx, &KeyRecords::new(), None, None) else { return false };
    let of_subject = |c: &Value| subject_of(c).as_deref() == Some(new.subject.as_str());
    let mine: Vec<Value> = held.iter().filter(|c| of_subject(c)).cloned().collect();
    if mine.contains(credential) || current(&mine, &new.subject, ctx).is_some_and(|cur| !new.supersedes(&cur)) {
        return true;
    }
    held.retain(|c| !of_subject(c));
    held.push(credential.clone());
    true
}

/// The subject a delegation names, unverified.
pub fn subject_of(credential: &Value) -> Option<String> {
    let p: Value = serde_json::from_slice(&b64::decode(credential["payload"].as_str()?)?).ok()?;
    p["subject"].as_str().map(String::from)
}

/// Whether an identity that revoked a device with `reason` MUST replace its key agreement key; with any other reason,
/// registered or not, it SHOULD.
///
/// Spec: §7.3 "After a device is revoked", §7.4 (2.0, spec-gap 236).
pub fn must_replace_after(reason: &str) -> bool {
    matches!(reason, "lost" | "compromised")
}

/// Where a DID's key agreement key came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Source {
    /// Its DID document's `keyAgreement` method.
    Document,
    /// Its current key agreement delegation.
    Delegation,
    /// The `#ka` key of the `did:dsip`'s key record.
    Record,
}

impl Source {
    fn name(self) -> &'static str {
        match self {
            Source::Document => "document",
            Source::Delegation => "delegation",
            Source::Record => "record",
        }
    }
}

/// The key agreement key of `did`, in this order: its document's X-Wing `keyAgreement` JWK (`document`; a JWK of
/// another type or `alg` is ignored), else its current delegation's, one that has expired included, else for a
/// `did:dsip` the `#ka` key of its key record, when the verifier holds one; none for a DID with none of them.
///
/// Spec: §7.3, §7.2, §10.4 rule 3.
pub fn recipient_key(did: &str, document: Option<&Value>, delegations: &[Value], ctx: &Context) -> Option<(Source, Vec<u8>)> {
    if let Some(k) = document.and_then(|jwk| jwk_public(jwk, "X-Wing", KA_PUB_LEN)) {
        return Some((Source::Document, k));
    }
    if let Some(cur) = current(delegations, did, ctx) {
        return Some((Source::Delegation, cur.public));
    }
    dsip_core::did::record_ka_public(did, ctx.resolver, &ctx.key_records).map(|k| (Source::Record, k))
}

/// Run a `key-agreement/` vector: its actual expectation object.
pub fn run_vector(v: &Value) -> Value {
    let resolver = Context::resolver_from_vector(&v["context"]);
    let ctx = Context::from_vector(&v["context"], &resolver);
    let i = &v["input"];
    match i["check"].as_str() {
        Some("delegation") => match verify(&i["delegation"], &ctx, i["subject"].as_str()) {
            Ok(d) => json!({"verdict": "accept", "subject": d.subject, "key": d.key, "expires_at": d.expires_at}),
            Err(code) => json!({"verdict": "reject", "code": code}),
        },
        Some("recipient-key") => {
            let dels: Vec<Value> = i["delegations"].as_array().cloned().unwrap_or_default();
            match recipient_key(i["did"].as_str().unwrap_or_default(), i.get("document_key_agreement"), &dels, &ctx) {
                Some((src, k)) => json!({"verdict": "accept", "source": src.name(), "key": b64::encode(&k)}),
                None => json!({"verdict": "accept", "source": "none"}),
            }
        }
        Some("after-revocation") => {
            let new_key = if must_replace_after(i["reason"].as_str().unwrap_or_default()) { "must" } else { "should" };
            json!({"verdict": "accept", "new_key": new_key})
        }
        Some("own-key") => {
            // M§12.4 (2.0, spec-gap 251): the object has passed its schema; what is held was verified when it was taken
            let held = i.get("held").and_then(|h| {
                Some(KeyAgreement { due: serde_json::from_value(h.get("unaccounted").cloned().unwrap_or(json!({}))).ok()?, ..KeyAgreement::from_object(h)? })
            });
            let (mut now_held, Some(offered)) = (held, KeyAgreement::from_object(&i["offered"])) else {
                return json!({"verdict": "error", "detail": "offered is not a key-agreement-key object"});
            };
            match own_key_agreement::adopt(&mut now_held, offered, i["identity"].as_str().unwrap_or_default(), &resolver, &ctx.key_records, ctx.now) {
                Ok(_) => now_held.map_or(Value::Null, |k| {
                    json!({"verdict": "accept", "current": b64::encode(&k.secret), "issued_at": k.issued_at(),
                           "older": k.retired.iter().map(|s| b64::encode(s)).collect::<Vec<_>>(), "withheld": k.withheld, "unaccounted": k.due})
                }),
                Err(code) => json!({"verdict": "reject", "code": code}),
            }
        }
        Some("own-key-send") => {
            let withheld = serde_json::from_value(i["withheld"].clone()).unwrap_or_default();
            let leaves = i["leaves"].as_array().into_iter().flatten().map(|l| (l["device"].as_str().unwrap_or_default(), l["delegated_at"].as_i64()));
            json!({"verdict": "accept", "send": own_key_agreement::may_send(&withheld, leaves)})
        }
        other => json!({"verdict": "error", "detail": format!("unknown key-agreement check {other:?}")}),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use dsip_core::envelope::{encode_payload, sign_presenting};
    use dsip_core::keys::KeyPair;

    #[test]
    fn one_delegation_per_subject_is_held_and_it_goes_on_counting_after_it_expired() {
        let id = KeyPair::from_seed([7; 32]);
        let now = 1_760_000_000;
        let give = |secret: u8, issued_at: i64, expires_at: i64| -> Value {
            let key = b64::encode(&dsip_core::hpke::xwing_public(&[secret; 32]));
            let p = json!({"type": "KeyAgreementDelegation", "subject": id.did(), "key": key, "issued_at": issued_at, "expires_at": expires_at});
            let env = sign_presenting(&encode_payload(&p), &id, &id.kid(), vec![], vec![id.record_b64()]);
            json!({"protected": env.protected, "payload": env.payload, "signature": env.signature})
        };
        let resolver = dsip_core::did::StaticResolver::default();
        let ctx = Context::new(now, &resolver);
        let (old, new) = (give(1, now - 200, now + 1000), give(2, now - 100, now - 50));
        let mut held = vec![];
        assert!(hold(&mut held, &old, &ctx));
        assert!(hold(&mut held, &new, &ctx), "an expired one still replaces an older one");
        assert_eq!(held, vec![new.clone()]);
        assert!(hold(&mut held, &old, &ctx), "it verifies");
        assert_eq!(held, vec![new], "and the older one never comes back");
        assert!(!hold(&mut held, &give(3, now + 301, now + 1000), &ctx), "one from the future is not held");
        assert!(must_replace_after("lost") && must_replace_after("compromised") && !must_replace_after("superseded"));
    }
}
