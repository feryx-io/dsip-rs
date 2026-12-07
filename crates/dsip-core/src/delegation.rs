//! Device delegation credentials.
//!
//! Spec: §7.4 — a DID document or credential states that a device DID may act
//! for a subject DID with listed capabilities between `issued_at` and
//! `expires_at`. Session messages are signed by device keys, so every verifier
//! needs this check.
//!
//! Impl (spec-gap 8): a delegation is a DSIP-JOSE envelope over the
//! `DeviceDelegation` object, signed *directly* by a key of the subject (no
//! chains). Verifiers accept delegations from a local store and from the
//! envelope protected header's optional `delegations` array.

use serde_json::Value;

use crate::did::KeyRecords;
use crate::envelope::{verify_raw_with, Context, Envelope};
use crate::wire::parse_payload;
use crate::verdict::{RejectCode, Verdict};

/// The capability a device needs to sign session messages.
pub const SIGNALING_CAPABILITY: &str = "dsip.signaling";

/// The capability an MLS leaf's delegation needs, and the one that brings `mls_key` with it.
///
/// Spec: §7.4, M§6.2.
pub const MESSAGING_CAPABILITY: &str = "dsip.messaging";

/// Length of an ML-DSA-44 public key, what `mls_key` names.
///
/// Spec: §7.4, M§6.1.
pub const MLS_KEY_LEN: usize = 1312;

/// Build the `DeviceDelegation` payload (§7.4 shape). `mls_key` is the device's ML-DSA-44 MLS leaf key: it is
/// written when the capabilities hold `dsip.messaging` and left out otherwise, as §7.4 requires, so a caller that
/// grants messaging MUST pass it.
pub fn delegation_payload(subject: &str, device: &str, issued_at: i64, expires_at: i64, capabilities: &[&str], mls_key: Option<&[u8]>) -> Value {
    let mut p = serde_json::json!({
        "type": "DeviceDelegation",
        "subject": subject,
        "device": device,
        "capabilities": capabilities,
    });
    if let (true, Some(k)) = (capabilities.contains(&MESSAGING_CAPABILITY), mls_key) {
        p["mls_key"] = Value::String(crate::b64::encode(k));
    }
    p["issued_at"] = issued_at.into();
    p["expires_at"] = expires_at.into();
    p
}

/// Issue a device delegation: `issuer` signs under `kid` (its own `#sig` kid for a `did:dsip` subject, a document
/// method's for a `did:web` one). For a `did:dsip` subject the delegation carries the subject's key record in its
/// own header, so that whoever is presented the delegation can verify it (§7.2). `mls_key` is the device's ML-DSA-44
/// key, required with `dsip.messaging`.
///
/// Spec: §7.4, §7.2.
#[allow(clippy::too_many_arguments)]
pub fn issue(
    issuer: &crate::keys::KeyPair,
    kid: &str,
    subject: &str,
    device: &str,
    capabilities: &[&str],
    mls_key: Option<&[u8]>,
    issued_at: i64,
    expires_at: i64,
) -> Envelope {
    let payload = delegation_payload(subject, device, issued_at, expires_at, capabilities, mls_key);
    let keys = if subject == issuer.did() { vec![issuer.record_b64()] } else { vec![] };
    crate::envelope::sign_presenting(&crate::envelope::encode_payload(&payload), issuer, kid, vec![], keys)
}

/// The `mls_key` rule: on a delegation whose `capabilities` hold `dsip.messaging`, `mls_key` is the unpadded
/// base64url of 1,312 bytes; on any other there is no `mls_key`. One that breaks the rule is no delegation,
/// whatever it is used for.
///
/// Spec: §7.4 (2.0, spec-gap 203).
pub fn mls_key_rule_holds(p: &Value) -> bool {
    let messaging = p.get("capabilities").and_then(Value::as_array).is_some_and(|c| c.iter().any(|x| x == MESSAGING_CAPABILITY));
    match p.get("mls_key") {
        None => !messaging,
        Some(k) => {
            messaging
                && k.as_str().is_some_and(|k| {
                    // the one spelling of 1,312 bytes: 1,750 characters, the last holding no stray bits
                    k.len() == 1750 && crate::b64::decode(k).is_some_and(|raw| raw.len() == MLS_KEY_LEN && crate::b64::encode(&raw) == k)
                })
        }
    }
}

/// The `mls_key` a delegation names, without verifying it; use it on a delegation already verified.
///
/// Spec: §7.4, M§6.2.
pub fn mls_key(deleg: &Envelope) -> Option<Vec<u8>> {
    let p: Value = serde_json::from_slice(&crate::b64::decode(&deleg.payload)?).ok()?;
    crate::b64::decode(p.get("mls_key")?.as_str()?)
}

/// Build the `delegation-revocation` payload (§7.4, v0.8; spec-gap 57). Signed directly by a key of `subject`, it
/// revokes every delegation of `device` for `subject` issued at or before `revoked_at`; `reason` is a
/// `dsip-revocation-reason` token. Impl: the envelope is valid for 300 s (the replay window): the record is a
/// credential verified by signature and subject (§7.4), so its envelope window only bounds its delivery.
pub fn revocation_payload(dsip: Value, id: &str, subject: &str, device: &str, revoked_at: i64, reason: &str, issued_at: i64) -> Value {
    serde_json::json!({
        "dsip": dsip,
        "type": "delegation-revocation",
        "id": id,
        "from": subject,
        "subject": subject,
        "device": device,
        "revoked_at": revoked_at,
        "reason": reason,
        "issued_at": issued_at,
        "expires_at": issued_at + 300,
    })
}

/// `(subject, device)` named by a delegation envelope, without verifying it. The payload is read by the one parse
/// there is (§10.3): one that parse refuses (a float, not an object) names nothing.
///
/// Spec: §7.4 (spec-gap 207).
pub fn names(deleg: &Envelope) -> Option<(String, String)> {
    names_of_payload(&deleg.payload)
}

fn names_of_payload(payload_b64: &str) -> Option<(String, String)> {
    let p = parse_payload(&crate::b64::decode(payload_b64)?, false).ok()?;
    Some((p.get("subject")?.as_str()?.to_string(), p.get("device")?.as_str()?.to_string()))
}

/// The capabilities a delegation names, without verifying it (empty if it cannot be decoded); use it on a delegation
/// already verified.
///
/// Spec: §7.4; Recording Profile C§5 (a member reads `dsip.record` from a leaf's delegation).
pub fn capabilities(deleg: &Envelope) -> Vec<String> {
    let Some(raw) = crate::b64::decode(&deleg.payload) else { return vec![] };
    let Ok(p) = serde_json::from_slice::<Value>(&raw) else { return vec![] };
    p["capabilities"].as_array().into_iter().flatten().filter_map(|c| c.as_str().map(String::from)).collect()
}

/// Verify that `deleg` authorizes `device` to act for `subject` at `ctx.now`.
///
/// Spec: §7.4. Checks, in order: envelope validity (signature over bytes), `type`/`subject`/`device` match, signer
/// is the subject itself, and the `mls_key` rule (`delegation-invalid`); `dsip.signaling` present
/// (`delegation-capability`); `issued_at ≤ now < expires_at` (`delegation-expired`); no revocation covers it
/// (`delegation-revoked`). A malformed member fails the check that reads it.
/// §7.5 — a delegation signed by a key the subject's document no longer lists fails the
/// first check ("device list update" is implied by rotation; vector
/// `envelope/rotated-did-web-old-key-delegation-rejected`).
pub fn verify_delegation(deleg: &Envelope, subject: &str, device: &str, ctx: &Context) -> Verdict {
    verify_delegation_for(deleg, subject, device, SIGNALING_CAPABILITY, ctx)
}

/// [`verify_delegation`] requiring an arbitrary capability instead of `dsip.signaling`.
///
/// Spec: §7.4; Messaging Profile M§6.2 — an MLS leaf requires `dsip.messaging` (spec-gap 39).
pub fn verify_delegation_for(deleg: &Envelope, subject: &str, device: &str, capability: &str, ctx: &Context) -> Verdict {
    verify_delegation_at(deleg, subject, device, capability, ctx, &KeyRecords::new(), ctx.now)
}

/// [`verify_delegation_for`] with the key records of whatever carries the delegation (§7.2) and the clock its time
/// is judged at (a hint's own `issued_at`, DHT Hints Profile §4; otherwise the receiver's).
pub fn verify_delegation_at(
    deleg: &Envelope,
    subject: &str,
    device: &str,
    capability: &str,
    ctx: &Context,
    carried: &KeyRecords,
    now: i64,
) -> Verdict {
    let ver = match verify_raw_with(deleg, ctx, carried, false) {
        Ok(v) => v,
        Err(v) => return Verdict::reject(RejectCode::DelegationInvalid).detail(format!("{:?}", v.code)),
    };
    let p = &ver.payload;
    let s = |k: &str| p.get(k).and_then(Value::as_str);
    if s("type") != Some("DeviceDelegation") || s("subject") != Some(subject) || s("device") != Some(device)
        || ver.signer_did != subject
        || !mls_key_rule_holds(p)
    {
        return Verdict::reject(RejectCode::DelegationInvalid);
    }
    let has_cap = p
        .get("capabilities")
        .and_then(Value::as_array)
        .is_some_and(|c| c.iter().any(|x| x == capability));
    if !has_cap {
        return Verdict::reject(RejectCode::DelegationCapability);
    }
    let issued_at = match (p.get("issued_at").and_then(Value::as_i64), p.get("expires_at").and_then(Value::as_i64)) {
        (Some(ia), Some(ea)) if ia <= now && now < ea => ia,
        _ => return Verdict::reject(RejectCode::DelegationExpired),
    };
    if revocations_for(subject, ctx).iter().any(|r| revokes(r, subject, device, issued_at, ctx, carried)) {
        return Verdict::reject(RejectCode::DelegationRevoked);
    }
    Verdict::accept()
}

/// Every revocation a verifier can see for `subject`: those it holds and those the subject's DID document publishes,
/// each as the envelope object or its compact text.
///
/// Spec: v0.8 draft (spec-gap 57); §8.1 — the document is authoritative. Impl: a validly signed revocation only
/// removes authority, so a held one counts as well.
pub fn revocations_for(subject: &str, ctx: &Context) -> Vec<Envelope> {
    let mut out = ctx.revocations.clone();
    if let Some(doc) = ctx.resolver.resolve(subject) {
        out.extend(doc.delegation_revocations.iter().filter_map(Envelope::from_either));
    }
    out
}

/// Whether a `delegation-revocation` revokes `device`'s delegation for `subject` issued at `delegation_issued_at`.
/// `carried` is the key records of the envelope being verified (§7.2); a revocation whose signature cannot be
/// checked is ignored.
///
/// Spec: v0.8 draft (spec-gap 57) — signed directly by a key of the subject, `from` = `subject`, covering delegations
/// issued at or before `revoked_at`. The record is a credential: no delivery window applies.
pub fn revokes(rev: &Envelope, subject: &str, device: &str, delegation_issued_at: i64, ctx: &Context, carried: &KeyRecords) -> bool {
    let Ok(ver) = verify_raw_with(rev, ctx, carried, false) else { return false };
    let p = &ver.payload;
    p["type"] == "delegation-revocation"
        && p["subject"] == subject
        && p["from"] == subject
        && ver.signer_did == subject
        && p["device"] == device
        && p["revoked_at"].as_i64().is_some_and(|t| delegation_issued_at <= t)
}

/// The delegations a binding may use, and what they are verified with.
///
/// Spec: §7.4 — those the receiver holds, those in the protected header, and for a hint the one in its bundle.
#[derive(Debug, Clone, Copy)]
pub struct Candidates<'c> {
    /// Delegations the receiver holds.
    pub held: &'c [Envelope],
    /// The protected header's `delegations`, as received.
    pub header: &'c [Value],
    /// Delegations presented beside the envelope (a hint's bundle).
    pub beside: &'c [Envelope],
    /// Key records the envelope or its bundle presents (§7.2): they serve the delegations and revocations too.
    pub carried: &'c KeyRecords,
    /// The clock a delegation's time is judged at.
    pub now: i64,
}

/// §7.4's checks in the order [`verify_delegation`] makes them: a later failure means more of the delegation held.
const FAILURE_ORDER: [RejectCode; 4] =
    [RejectCode::DelegationInvalid, RejectCode::DelegationCapability, RejectCode::DelegationExpired, RejectCode::DelegationRevoked];

/// Is `device` authorized to act for `subject`? Direct when equal; otherwise via a delegation that names the pair.
///
/// Spec: §7.4, §10.2 (`kid` resolves to the `from` DID or a valid delegation). A delegation that names another
/// pair, cannot be read, or is not an object links nothing: with no candidate the verdict is `signer-mismatch`.
/// Impl (spec-gap 207): one candidate that passes binds, wherever it sits; when none does, the verdict is the
/// result latest in the order of the checks, so neither the order of a store nor a forged candidate decides it.
pub fn check_binding(subject: &str, device: &str, candidates: &Candidates, ctx: &Context) -> Verdict {
    check_binding_for(subject, device, SIGNALING_CAPABILITY, candidates, ctx)
}

/// [`check_binding`] by a delegation that carries `capability` in place of `dsip.signaling`.
///
/// Spec: §7.4; M§14.2 — the adder a `welcome-origin` names is bound by a delegation for `dsip.messaging`.
pub fn check_binding_for(subject: &str, device: &str, capability: &str, candidates: &Candidates, ctx: &Context) -> Verdict {
    if subject == device {
        return Verdict::accept();
    }
    let names_pair = |payload: &str| names_of_payload(payload).is_some_and(|(s, d)| s == subject && d == device);
    let mut furthest: Option<Verdict> = None;
    let mut consider = |v: Verdict| {
        let rank = |v: &Verdict| FAILURE_ORDER.iter().position(|c| Some(*c) == v.code).unwrap_or(0);
        if furthest.as_ref().is_none_or(|f| rank(&v) > rank(f)) {
            furthest = Some(v);
        }
    };
    let check = |d: &Envelope| verify_delegation_at(d, subject, device, capability, ctx, candidates.carried, candidates.now);
    for d in candidates.held.iter().chain(candidates.beside) {
        if !names_pair(&d.payload) {
            continue;
        }
        let v = check(d);
        if v.ok() {
            return v;
        }
        consider(v);
    }
    for raw in candidates.header {
        // an object whose payload names the pair is a candidate even when it is not envelope-shaped: it then fails
        if !raw.is_object() || !raw.get("payload").and_then(Value::as_str).is_some_and(names_pair) {
            continue;
        }
        let v = match Envelope::from_value(raw) {
            Ok(d) => check(&d),
            Err(_) => Verdict::reject(RejectCode::DelegationInvalid),
        };
        if v.ok() {
            return v;
        }
        consider(v);
    }
    furthest.unwrap_or_else(|| Verdict::reject(RejectCode::SignerMismatch))
}
