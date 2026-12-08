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
    if now >= expires_at {
        return Err("expired");
    }
    Ok(KeyAgreementDelegation { subject: who, key, public, issued_at, expires_at })
}

/// Of the delegations that verify for `subject`, the current one: the greatest `issued_at`, ties to the smaller `key`.
///
/// Spec: §7.3.
pub fn current(delegations: &[Value], subject: &str, ctx: &Context) -> Option<KeyAgreementDelegation> {
    delegations
        .iter()
        .filter_map(|d| verify(d, ctx, Some(subject)).ok())
        .min_by(|a, b| b.issued_at.cmp(&a.issued_at).then_with(|| a.key.cmp(&b.key)))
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
/// another type or `alg` is ignored), else its current delegation's, else for a `did:dsip` the `#ka` key of its key
/// record, when the verifier holds one; none for a DID with none of them.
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
        other => json!({"verdict": "error", "detail": format!("unknown key-agreement check {other:?}")}),
    }
}
