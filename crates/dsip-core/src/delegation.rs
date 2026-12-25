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

/// D-Delegation: the longest a device delegation lasts, `expires_at` − `issued_at`, in seconds (30 days).
///
/// Spec: §7.4 "Lifetime" (2.0, spec-gap 231) — `expires_at` MUST NOT be greater than `issued_at` + D-Delegation; an
/// issuer stays within it, and a verifier refuses one that does not ([`lifetime_rule_holds`]).
pub const DELEGATION_MAX_LIFETIME_S: i64 = 2_592_000;

/// The `expires_at` of a delegation issued at `issued_at` for the longest §7.4 allows.
///
/// Spec: §7.4 "Lifetime" (2.0, spec-gap 231).
pub fn longest_expiry(issued_at: i64) -> i64 {
    issued_at.saturating_add(DELEGATION_MAX_LIFETIME_S)
}

/// When a delegation with these times is due for renewal: half its lifetime after `issued_at`.
///
/// Spec: §7.4 "Lifetime" (2.0, spec-gap 231) — an identity renews a delegation it means to keep before it expires;
/// at half its lifetime is RECOMMENDED.
pub fn renewal_due_at(issued_at: i64, expires_at: i64) -> i64 {
    issued_at.saturating_add(expires_at.saturating_sub(issued_at) / 2)
}

/// From when a device that cannot renew its delegation itself tells its user that it runs out: its last week.
///
/// Spec: M§12.3 (2.0, spec-gap 256) — a device that holds no controller key and has had no renewal by the last week of
/// its delegation SHOULD tell its user that a device holding the key has to come online.
/// Impl: not before half its lifetime, when no sibling would have renewed it yet: a delegation issued for less than two
/// weeks.
pub fn renewal_warning_at(issued_at: i64, expires_at: i64) -> i64 {
    renewal_due_at(issued_at, expires_at).max(expires_at.saturating_sub(604_800))
}

/// `(issued_at, expires_at)` of a delegation, without verifying it; `None` when either is not an integer.
///
/// Spec: §7.4.
pub fn times(deleg: &Envelope) -> Option<(i64, i64)> {
    let p = parse_payload(&crate::b64::decode(&deleg.payload)?, false).ok()?;
    Some((p.get("issued_at")?.as_i64()?, p.get("expires_at")?.as_i64()?))
}

/// The lifetime rule: a delegation whose `issued_at` and `expires_at` are integers lasts at most D-Delegation
/// ([`DELEGATION_MAX_LIFETIME_S`]). One that lasts longer is no delegation, whatever the clock says and whatever it is
/// used for. A delegation whose times are not integers, or whose `expires_at` is not after its `issued_at`, keeps the
/// rule: its times fail `delegation-expired`.
///
/// Spec: §7.4 "Lifetime" (2.0, spec-gap 231).
pub fn lifetime_rule_holds(p: &Value) -> bool {
    let int = |k: &str| p.get(k).and_then(|v| v.as_i64().map(i128::from).or_else(|| v.as_u64().map(i128::from)));
    match (int("issued_at"), int("expires_at")) {
        (Some(issued), Some(expires)) => expires <= issued + i128::from(DELEGATION_MAX_LIFETIME_S),
        _ => true,
    }
}

/// Whether a verifier holds a delegation to the lifetime rule of §7.4.
///
/// Spec: §7.4 "Lifetime" (2.0, spec-gap 231) — a delegation that lasts longer than D-Delegation fails
/// `delegation-invalid` wherever a delegation is verified.
/// Impl (DSIP spec-gap 231): `Optional` is a deployment transition setting. Clients released before the rule issued
/// delegations that last a year. A service (relay, mailbox, hints node, push gateway) set to it can be upgraded before
/// the clients it serves, and a client set to it still calls and writes to people who have not updated theirs. Without
/// it a client refuses what a member of a conversation says, and the commit that renews the member's leaf with it: the
/// conversation then stays apart after both have updated. What a component issues itself keeps the bound either way.
/// `Required`, the default, is the rule of the spec; `Optional` goes once the clients in use issue within the bound.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum DelegationLifetime {
    /// A delegation that lasts longer than D-Delegation is refused (§7.4).
    #[default]
    Required,
    /// A delegation that lasts longer than D-Delegation is judged as it was before the rule, and counted.
    Optional,
}

impl std::str::FromStr for DelegationLifetime {
    type Err = String;

    fn from_str(s: &str) -> Result<DelegationLifetime, String> {
        match s {
            "required" => Ok(DelegationLifetime::Required),
            "optional" => Ok(DelegationLifetime::Optional),
            other => Err(format!("`{other}` is neither `required` nor `optional`")),
        }
    }
}

impl std::fmt::Display for DelegationLifetime {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            DelegationLifetime::Required => "required",
            DelegationLifetime::Optional => "optional",
        })
    }
}

/// How a verifier applies the lifetime rule: the mode, and a hook told of each delegation over the bound that
/// [`DelegationLifetime::Optional`] let through.
///
/// Spec: §7.4 "Lifetime" (2.0, spec-gap 231).
/// Impl (DSIP spec-gap 231): a transition setting, see [`DelegationLifetime`]. The default is the rule of the spec.
#[derive(Clone, Default)]
pub struct LifetimePolicy {
    /// Whether a delegation over the bound is refused.
    pub mode: DelegationLifetime,
    /// Called for each delegation over the bound that was let through.
    pub seen: Option<std::sync::Arc<dyn Fn() + Send + Sync>>,
}

impl std::fmt::Debug for LifetimePolicy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LifetimePolicy").field("mode", &self.mode).field("seen", &self.seen.is_some()).finish()
    }
}

impl From<DelegationLifetime> for LifetimePolicy {
    /// The policy of a mode, with nobody told of what `Optional` lets through.
    fn from(mode: DelegationLifetime) -> LifetimePolicy {
        LifetimePolicy { mode, seen: None }
    }
}

impl LifetimePolicy {
    /// The policy of `mode`, counting what `Optional` lets through in `seen` (see [`LongDelegations`]).
    pub fn counting(mode: DelegationLifetime, seen: impl Fn() + Send + Sync + 'static) -> LifetimePolicy {
        LifetimePolicy { mode, seen: Some(std::sync::Arc::new(seen)) }
    }

    /// The policy a service runs with: under `Optional`, `line` is called with the count so far for the first
    /// delegation over the bound that is let through and then at most once in [`LongDelegations::LOG_EVERY_S`]
    /// seconds of `now`, to write one log line.
    pub fn reporting(mode: DelegationLifetime, now: impl Fn() -> i64 + Send + Sync + 'static, line: impl Fn(u64) + Send + Sync + 'static) -> LifetimePolicy {
        let seen = LongDelegations::default();
        LifetimePolicy::counting(mode, move || {
            if let Some(total) = seen.note(now()) {
                line(total);
            }
        })
    }

    /// Does the delegation payload `p` pass the lifetime rule under this policy? Under `Optional` one over the bound
    /// passes and is reported to the hook.
    ///
    /// Spec: §7.4 "Lifetime" (2.0, spec-gap 231).
    pub fn admits(&self, p: &Value) -> bool {
        if lifetime_rule_holds(p) {
            return true;
        }
        if self.mode == DelegationLifetime::Required {
            return false;
        }
        if let Some(seen) = &self.seen {
            seen();
        }
        true
    }
}

/// A count of the delegations over the bound a service let through, and when it last said so: what a rate-limited
/// log line needs. Time comes in as an argument.
///
/// Spec: none (infrastructure).
/// Impl (DSIP spec-gap 231): part of the transition setting [`DelegationLifetime::Optional`].
#[derive(Debug, Default)]
pub struct LongDelegations {
    count: std::sync::atomic::AtomicU64,
    /// The second after which the next line is due (0: none written yet).
    next: std::sync::atomic::AtomicI64,
}

impl LongDelegations {
    /// Seconds between two log lines.
    pub const LOG_EVERY_S: i64 = 60;

    /// Count one more. Returns the total when a log line is due: on the first, and then at most once in
    /// [`LongDelegations::LOG_EVERY_S`].
    pub fn note(&self, now: i64) -> Option<u64> {
        use std::sync::atomic::Ordering::Relaxed;
        let total = self.count.fetch_add(1, Relaxed) + 1;
        let next = self.next.load(Relaxed);
        (now >= next && self.next.compare_exchange(next, now + Self::LOG_EVERY_S, Relaxed, Relaxed).is_ok()).then_some(total)
    }

    /// How many were counted.
    pub fn total(&self) -> u64 {
        self.count.load(std::sync::atomic::Ordering::Relaxed)
    }
}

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

/// The renewal of `held` that `issuer`, a key of its subject, issues at `now` under `kid`: the same subject, device,
/// capabilities and `mls_key`, for D-Delegation, the longest. `None` when `held` names no one, or was issued at `now` or
/// later: a renewal is newer than what it renews and never issued ahead of the clock.
///
/// Spec: §7.4 "Lifetime"; M§12.3 "What" (2.0, spec-gap 256).
/// Impl: `issued_at` is a minute before `now`, as for every delegation issued here, so that a device whose clock is
/// a little behind finds it live; less when `held` was issued since.
pub fn renewal_of(held: &Envelope, issuer: &crate::keys::KeyPair, kid: &str, now: i64) -> Option<Envelope> {
    let (subject, device) = names(held)?;
    let (issued, _) = times(held)?;
    if issued >= now {
        return None;
    }
    let caps = capabilities(held);
    let caps: Vec<&str> = caps.iter().map(String::as_str).collect();
    let at = (now - 60).max(issued + 1);
    Some(issue(issuer, kid, &subject, &device, &caps, mls_key(held).as_deref(), at, longest_expiry(at)))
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
    let p = parse_payload(&crate::b64::decode(&deleg.payload)?, false).ok()?;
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
/// there is (§10.3): one that parse refuses (a number that is no wire-format integer, not an object) names nothing.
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
    let Ok(p) = parse_payload(&raw, false) else { return vec![] };
    p["capabilities"].as_array().into_iter().flatten().filter_map(|c| c.as_str().map(String::from)).collect()
}

/// Verify that `deleg` authorizes `device` to act for `subject` at `ctx.now`.
///
/// Spec: §7.4. Checks, in order: envelope validity (signature over bytes), `type`/`subject`/`device` match, signer
/// is the subject itself, the `mls_key` rule and then the lifetime rule ([`lifetime_rule_holds`], 2.0, spec-gap 231;
/// under `ctx.delegation_lifetime`), neither reading the clock (`delegation-invalid`); `dsip.signaling` present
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
    verify_delegation_shown(deleg, subject, device, capability, ctx, carried, now, &[])
}

/// [`verify_delegation_at`] with `shown`, the revocations presented with the envelope being verified (in its
/// protected header, or in the credential bundles held for a hint's subject): they count like those the receiver
/// holds and those the subject's document publishes.
///
/// Spec: §7.4 "Presented alongside" (2.0, spec-gap 232).
#[allow(clippy::too_many_arguments)]
pub fn verify_delegation_shown(
    deleg: &Envelope,
    subject: &str,
    device: &str,
    capability: &str,
    ctx: &Context,
    carried: &KeyRecords,
    now: i64,
    shown: &[Envelope],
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
        || !ctx.delegation_lifetime.admits(p)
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
    if revocations_for(subject, ctx).iter().chain(shown).any(|r| revokes(r, subject, device, issued_at, ctx, carried)) {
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
    let covers = |r: Revocation| r.subject == subject && r.device == device && delegation_issued_at <= r.revoked_at;
    // what it says first: only one that would cover the delegation is worth its signature's verification
    revocation_unchecked(rev).is_some_and(covers) && revocation_of(rev, ctx, carried).is_some_and(covers)
}

/// What a verified `delegation-revocation` says.
///
/// Spec: §7.4.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Revocation {
    /// The identity that revoked, and signed the record.
    pub subject: String,
    /// The device whose delegations it covers.
    pub device: String,
    /// It covers the delegations issued at or before this instant.
    pub revoked_at: i64,
}

/// `rev` as a `delegation-revocation` by its subject: its signature verifies with the documents and key records
/// the receiver holds and with `carried` (the key records of the envelope or bundle it came with, §7.2), it is
/// signed directly by a key of its `subject`, its `from` is that subject, and it names a `device` and a
/// `revoked_at`. `None` for anything else: such a record revokes nothing and is ignored.
///
/// Spec: §7.4 (v0.8, spec-gap 57), and "Presented alongside" (2.0, spec-gap 232) — a record that does not verify as
/// a revocation by its subject is ignored, not a failure.
pub fn revocation_of(rev: &Envelope, ctx: &Context, carried: &KeyRecords) -> Option<Revocation> {
    let ver = verify_raw_with(rev, ctx, carried, false).ok()?;
    let p = &ver.payload;
    let subject = p["subject"].as_str()?;
    if p["type"] != "delegation-revocation" || p["from"] != subject || ver.signer_did != subject {
        return None;
    }
    Some(Revocation { subject: subject.to_string(), device: p["device"].as_str()?.to_string(), revoked_at: p["revoked_at"].as_i64()? })
}

/// What a `delegation-revocation` says, read from its payload without verifying it: for records verified already
/// (`crate::envelope::Verified::revocations`, a store's own).
///
/// Spec: §7.4.
pub fn revocation_unchecked(rev: &Envelope) -> Option<Revocation> {
    let p = parse_payload(&crate::b64::decode(&rev.payload)?, false).ok()?;
    if p["type"] != "delegation-revocation" {
        return None;
    }
    Some(Revocation { subject: p["subject"].as_str()?.to_string(), device: p["device"].as_str()?.to_string(), revoked_at: p["revoked_at"].as_i64()? })
}

/// Until when a component holds a revocation: its `revoked_at` and D-Delegation, when nothing it covers can be live.
///
/// Spec: §7.4, §12.9 "What survives a restart" (2.0, spec-gap 235).
/// Impl (DSIP spec-gap 235): a component that lets longer delegations through ([`DelegationLifetime::Optional`]) holds it
/// as long as the ones issued before the bound could last, 366 days.
pub fn held_until(revoked_at: i64, mode: DelegationLifetime) -> i64 {
    revoked_at.saturating_add(match mode {
        DelegationLifetime::Required => DELEGATION_MAX_LIFETIME_S,
        DelegationLifetime::Optional => 366 * 86_400,
    })
}

/// Drop from `held` the revocations no longer held at `now` ([`held_until`]), and anything that is no revocation.
/// Whether one went.
///
/// Spec: §12.9 "What survives a restart" (2.0, spec-gap 235).
pub fn forget_ended(held: &mut Vec<Envelope>, now: i64, mode: DelegationLifetime) -> bool {
    let before = held.len();
    held.retain(|r| revocation_unchecked(r).is_some_and(|r| held_until(r.revoked_at, mode) > now));
    held.len() != before
}

/// The most revocations of one subject a component holds of those handed to it (a frame at a relay, `mailbox-config`
/// at a mailbox, the host at an endpoint). Impl (DSIP spec-gap 235): past it the one with the earliest `revoked_at`
/// gives way.
pub const HANDED_REVOCATIONS_PER_SUBJECT: usize = 64;

/// Hold `rev`, a verified revocation handed to this component, in `held`, at most [`HANDED_REVOCATIONS_PER_SUBJECT`] of
/// its subject and until [`held_until`]. Whether it is newly held.
///
/// Spec: §7.4 (the receiver "holds it for every later verification"), §12.9 (2.0, spec-gap 235).
pub fn keep_handed(held: &mut Vec<Envelope>, rev: &Envelope, now: i64, mode: DelegationLifetime) -> bool {
    keep(held, rev, HANDED_REVOCATIONS_PER_SUBJECT, now, mode).is_some()
}

/// Hold `r` in `held`, at most `most` of its subject: what it says, when it is newly held.
fn keep(held: &mut Vec<Envelope>, r: &Envelope, most: usize, now: i64, mode: DelegationLifetime) -> Option<Revocation> {
    let rev = revocation_unchecked(r).filter(|rev| held_until(rev.revoked_at, mode) > now)?;
    if held.contains(r) {
        return None;
    }
    let of: Vec<(i64, usize)> = held
        .iter()
        .enumerate()
        .filter_map(|(i, h)| revocation_unchecked(h).filter(|h| h.subject == rev.subject).map(|h| (h.revoked_at, i)))
        .collect();
    if of.len() >= most {
        let &(oldest, at) = of.iter().min()?;
        if oldest >= rev.revoked_at {
            return None;
        }
        held.remove(at);
    }
    held.push(r.clone());
    Some(rev)
}

/// The most revocations of one subject a receiver keeps from what envelopes presented ([`keep_presented`]).
///
/// Impl (DSIP spec-gap 232): §7.4 "Presented alongside" sets no number. Eight is twice what one header carries; past
/// it the one with the earliest `revoked_at` goes.
pub const KEPT_REVOCATIONS_PER_SUBJECT: usize = 8;

/// Keep, in `held`, the revocations an envelope presented that verified (`crate::envelope::Verified::revocations`),
/// of the subjects `dealt_with` accepts, at most [`KEPT_REVOCATIONS_PER_SUBJECT`] of one subject (those with the
/// latest `revoked_at`). Returns the ones newly kept: the receiver ends the links they cover.
///
/// Spec: §7.4 "Presented alongside" (2.0, spec-gap 232) — those that verify count for the envelope's own
/// verification, and a receiver SHOULD keep them, for the subjects it has dealings with, for every later one (a link
/// made from a delegation they cover ends).
/// Impl (DSIP spec-gap 232): which subjects a receiver has dealings with is the receiver's to say (`dealt_with`); the
/// section names none.
pub fn keep_presented(held: &mut Vec<Envelope>, presented: &[Envelope], dealt_with: &dyn Fn(&str) -> bool, now: i64, mode: DelegationLifetime) -> Vec<Revocation> {
    presented
        .iter()
        .filter(|r| revocation_unchecked(r).is_some_and(|rev| dealt_with(&rev.subject)))
        .filter_map(|r| keep(held, r, KEPT_REVOCATIONS_PER_SUBJECT, now, mode))
        .collect()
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
    /// Revocations presented with the envelope (its header's `revocations`, a hint's held bundles'): they count
    /// like those the receiver holds (§7.4 "Presented alongside"; 2.0, spec-gap 232).
    pub shown: &'c [Envelope],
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
    match binding_until_for(subject, device, capability, candidates, ctx) {
        Ok(_) => Verdict::accept(),
        Err(v) => v,
    }
}

/// [`check_binding`], and how long the link it found lasts: the `expires_at` of the delegation that binds `device`
/// to `subject`, or `None` when the two are equal (a DID acts for itself with no delegation, and that has no end).
///
/// Spec: §7.4 "What a delegation made lasts as long as the delegation" (2.0, spec-gap 234) — a verifier that acts on
/// the link after the envelope that showed it keeps, with the link, the `expires_at` of the delegation it verified.
/// Impl (DSIP spec-gap 234): when several candidates pass (a device presents its renewal beside the delegation it
/// replaces, or the receiver holds one and the header carries another), the link lasts as long as the one that ends
/// last: each of them was verified, and each alone would make the link.
pub fn binding_until(subject: &str, device: &str, candidates: &Candidates, ctx: &Context) -> Result<Option<i64>, Verdict> {
    binding_until_for(subject, device, SIGNALING_CAPABILITY, candidates, ctx)
}

/// [`binding_until`] by a delegation that carries `capability` in place of `dsip.signaling`.
///
/// Spec: §7.4 (2.0, spec-gap 234).
pub fn binding_until_for(subject: &str, device: &str, capability: &str, candidates: &Candidates, ctx: &Context) -> Result<Option<i64>, Verdict> {
    if subject == device {
        return Ok(None);
    }
    let names_pair = |payload: &str| names_of_payload(payload).is_some_and(|(s, d)| s == subject && d == device);
    let mut furthest: Option<Verdict> = None;
    let mut until: Option<i64> = None;
    let mut consider = |v: Verdict, d: Option<&Envelope>| {
        if v.ok() {
            // a delegation that passed has an integer `expires_at` (the validity check read it)
            let end = d.and_then(times).map_or(candidates.now, |(_, expires_at)| expires_at);
            until = until.max(Some(end));
            return;
        }
        let rank = |v: &Verdict| FAILURE_ORDER.iter().position(|c| Some(*c) == v.code).unwrap_or(0);
        if furthest.as_ref().is_none_or(|f| rank(&v) > rank(f)) {
            furthest = Some(v);
        }
    };
    let check = |d: &Envelope| verify_delegation_shown(d, subject, device, capability, ctx, candidates.carried, candidates.now, candidates.shown);
    for d in candidates.held.iter().chain(candidates.beside) {
        if names_pair(&d.payload) {
            consider(check(d), Some(d));
        }
    }
    for raw in candidates.header {
        // an object whose payload names the pair is a candidate even when it is not envelope-shaped: it then fails
        if !raw.is_object() || !raw.get("payload").and_then(Value::as_str).is_some_and(names_pair) {
            continue;
        }
        match Envelope::from_value(raw) {
            Ok(d) => consider(check(&d), Some(&d)),
            Err(_) => consider(Verdict::reject(RejectCode::DelegationInvalid), None),
        }
    }
    match until {
        Some(end) => Ok(Some(end)),
        None => Err(furthest.unwrap_or_else(|| Verdict::reject(RejectCode::SignerMismatch))),
    }
}

#[cfg(test)]
mod lifetime_tests {
    use super::*;
    use crate::did::StaticResolver;
    use crate::keys::KeyPair;

    const NOW: i64 = 1_800_000_000;

    fn delegated(issued_at: i64, expires_at: i64) -> (KeyPair, KeyPair, Envelope) {
        let (identity, device) = (KeyPair::from_seed([1; 32]), KeyPair::from_seed([2; 32]));
        let d = issue(&identity, &identity.kid(), &identity.did(), &device.did(), &[SIGNALING_CAPABILITY], None, issued_at, expires_at);
        (identity, device, d)
    }

    #[test]
    fn a_delegation_lasts_d_delegation_at_most() {
        // §7.4 "Lifetime" (2.0, spec-gap 231)
        let resolver = StaticResolver::default();
        let ctx = Context::new(NOW, &resolver);
        let issued = NOW - 60;
        let (identity, device, at_the_cap) = delegated(issued, issued + DELEGATION_MAX_LIFETIME_S);
        assert!(verify_delegation(&at_the_cap, &identity.did(), &device.did(), &ctx).ok(), "exactly D-Delegation is allowed");
        assert_eq!(longest_expiry(issued), issued + 2_592_000);
        let (_, _, over) = delegated(issued, issued + DELEGATION_MAX_LIFETIME_S + 1);
        assert_eq!(verify_delegation(&over, &identity.did(), &device.did(), &ctx).code, Some(RejectCode::DelegationInvalid), "one second more is no delegation");
        let (_, _, a_year) = delegated(issued, issued + 365 * 86_400);
        assert_eq!(verify_delegation(&a_year, &identity.did(), &device.did(), &ctx).code, Some(RejectCode::DelegationInvalid));
        // with no clock: one that has also run out, or is not yet valid, is still `delegation-invalid`
        let (_, _, long_ago) = delegated(NOW - 400 * 86_400, NOW - 86_400);
        assert_eq!(verify_delegation(&long_ago, &identity.did(), &device.did(), &ctx).code, Some(RejectCode::DelegationInvalid));
        // before the capability
        assert_eq!(verify_delegation_for(&a_year, &identity.did(), &device.did(), "dsip.record", &ctx).code, Some(RejectCode::DelegationInvalid));
        // one that ends before it starts is left to `delegation-expired`
        let (_, _, backwards) = delegated(issued, issued - 1);
        assert_eq!(verify_delegation(&backwards, &identity.did(), &device.did(), &ctx).code, Some(RejectCode::DelegationExpired));
    }

    #[test]
    fn the_rule_reads_integers_only() {
        let p = |issued: Value, expires: Value| serde_json::json!({"issued_at": issued, "expires_at": expires});
        assert!(lifetime_rule_holds(&p(0.into(), 2_592_000.into())));
        assert!(!lifetime_rule_holds(&p(0.into(), 2_592_001.into())));
        assert!(lifetime_rule_holds(&p("0".into(), 9_999_999_999i64.into())), "times that are not integers are `delegation-expired`'s");
        assert!(lifetime_rule_holds(&serde_json::json!({"expires_at": 9_999_999_999i64})));
        assert!(lifetime_rule_holds(&p(10.into(), 5.into())));
        // no overflow at the ends of the range
        assert!(!lifetime_rule_holds(&p(i64::MIN.into(), i64::MAX.into())));
        assert!(!lifetime_rule_holds(&p(0.into(), u64::MAX.into())));
        assert!(lifetime_rule_holds(&p(i64::MAX.into(), i64::MIN.into())));
    }

    #[test]
    fn a_service_in_transition_takes_a_longer_delegation_and_counts_it() {
        // Impl (DSIP spec-gap 231): the transition setting
        let resolver = StaticResolver::default();
        let issued = NOW - 60;
        let (identity, device, a_year) = delegated(issued, issued + 365 * 86_400);
        let seen = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0));
        let counter = std::sync::Arc::clone(&seen);
        let mut ctx = Context::new(NOW, &resolver);
        ctx.delegation_lifetime = LifetimePolicy::counting(DelegationLifetime::Optional, move || {
            counter.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        });
        assert!(verify_delegation(&a_year, &identity.did(), &device.did(), &ctx).ok(), "optional: judged as before the rule");
        assert_eq!(seen.load(std::sync::atomic::Ordering::Relaxed), 1);
        // the rest of §7.4 is as ever: the capability, the clock
        assert_eq!(verify_delegation_for(&a_year, &identity.did(), &device.did(), "dsip.record", &ctx).code, Some(RejectCode::DelegationCapability));
        let later = Context { now: issued + 366 * 86_400, delegation_lifetime: ctx.delegation_lifetime.clone(), ..Context::new(0, &resolver) };
        assert_eq!(verify_delegation(&a_year, &identity.did(), &device.did(), &later).code, Some(RejectCode::DelegationExpired));
        // one within the bound is not counted
        let (_, _, within) = delegated(issued, issued + DELEGATION_MAX_LIFETIME_S);
        let before = seen.load(std::sync::atomic::Ordering::Relaxed);
        assert!(verify_delegation(&within, &identity.did(), &device.did(), &ctx).ok());
        assert_eq!(seen.load(std::sync::atomic::Ordering::Relaxed), before);
        // required, the default, with a hook: refused and not counted
        ctx.delegation_lifetime.mode = DelegationLifetime::Required;
        assert_eq!(verify_delegation(&a_year, &identity.did(), &device.did(), &ctx).code, Some(RejectCode::DelegationInvalid));
        assert_eq!(seen.load(std::sync::atomic::Ordering::Relaxed), before);
        assert_eq!("optional".parse::<DelegationLifetime>(), Ok(DelegationLifetime::Optional));
        assert_eq!("required".parse::<DelegationLifetime>(), Ok(DelegationLifetime::Required));
        assert!("sometimes".parse::<DelegationLifetime>().is_err());
        assert_eq!(DelegationLifetime::default().to_string(), "required");
    }

    #[test]
    fn the_log_line_is_rate_limited() {
        let seen = LongDelegations::default();
        assert_eq!(seen.note(1_000), Some(1), "the first is said");
        assert_eq!(seen.note(1_001), None);
        assert_eq!(seen.note(1_059), None);
        assert_eq!(seen.note(1_060), Some(4), "then once a minute, with the count so far");
        assert_eq!(seen.total(), 4);
    }

    #[test]
    fn renewal_is_due_at_half_a_delegations_lifetime() {
        assert_eq!(renewal_due_at(1_000, 1_000 + DELEGATION_MAX_LIFETIME_S), 1_000 + 1_296_000);
        assert_eq!(renewal_due_at(1_000, 1_000 + 7 * 86_400), 1_000 + 302_400);
        // M§12.3 (2.0, spec-gap 256): the warning of a device that cannot renew
        assert_eq!(renewal_warning_at(1_000, 1_000 + DELEGATION_MAX_LIFETIME_S), 1_000 + 23 * 86_400);
        assert_eq!(renewal_warning_at(1_000, 1_000 + 4 * 86_400), 1_000 + 2 * 86_400, "a short one: at half its lifetime");
        let (_, _, d) = delegated(NOW - 60, longest_expiry(NOW - 60));
        assert_eq!(times(&d), Some((NOW - 60, NOW - 60 + DELEGATION_MAX_LIFETIME_S)));
    }
}

#[cfg(test)]
mod presented_tests {
    use super::*;
    use crate::keys::KeyPair;

    const NOW: i64 = 1_800_000_000;

    fn revocation(identity: &KeyPair, device: &str, revoked_at: i64) -> Envelope {
        let dsip = serde_json::json!({"core": "2.0", "min_core": "2.0", "profiles": [], "extensions": [], "critical": []});
        let id = crate::ulid::Ulid::generate_at(revoked_at as u64 * 1000).to_string();
        crate::envelope::sign(&revocation_payload(dsip, &id, &identity.did(), device, revoked_at, "lost", revoked_at), identity, &identity.kid())
    }

    #[test]
    fn presented_revocations_are_kept_for_the_subjects_dealt_with_and_at_most_eight_of_one() {
        // §7.4 "Presented alongside" (2.0, spec-gap 232); Impl: the per-subject bound
        let (alice, mallory) = (KeyPair::from_seed([1; 32]), KeyPair::from_seed([3; 32]));
        let mut held = vec![];
        let ours: Vec<Envelope> = (0..KEPT_REVOCATIONS_PER_SUBJECT as i64).map(|n| revocation(&alice, &format!("did:dsip:d{n}"), NOW + n)).collect();
        let kept = keep_presented(&mut held, &ours, &|s| s == alice.did(), NOW, DelegationLifetime::Required);
        assert_eq!(kept.len(), KEPT_REVOCATIONS_PER_SUBJECT);
        assert!(keep_presented(&mut held, &ours, &|_| true, NOW, DelegationLifetime::Required).is_empty(), "each is kept once");
        // another subject, not dealt with: not kept
        assert!(keep_presented(&mut held, &[revocation(&mallory, "did:dsip:m", NOW)], &|s| s == alice.did(), NOW, DelegationLifetime::Required).is_empty());
        // a ninth of Alice's: kept only when it is newer than the oldest, which goes
        assert!(keep_presented(&mut held, &[revocation(&alice, "did:dsip:old", NOW - 1)], &|_| true, NOW, DelegationLifetime::Required).is_empty());
        let newest = revocation(&alice, "did:dsip:new", NOW + 100);
        assert_eq!(keep_presented(&mut held, std::slice::from_ref(&newest), &|_| true, NOW, DelegationLifetime::Required)[0].device, "did:dsip:new");
        assert_eq!(held.len(), KEPT_REVOCATIONS_PER_SUBJECT);
        assert!(!held.contains(&ours[0]) && held.contains(&newest));
    }

    #[test]
    fn a_revocation_is_held_until_nothing_it_covers_can_be_live() {
        let alice = KeyPair::generate();
        let (day, end) = (86_400, NOW + DELEGATION_MAX_LIFETIME_S);
        let r = revocation(&alice, "did:dsip:d", NOW);
        let mut held = vec![];
        assert!(keep_handed(&mut held, &r, NOW, DelegationLifetime::Required));
        assert!(!keep_handed(&mut held, &r, NOW, DelegationLifetime::Required), "held once");
        assert!(!forget_ended(&mut held, end - 1, DelegationLifetime::Required));
        assert!(!forget_ended(&mut held, end + 300 * day, DelegationLifetime::Optional), "a longer delegation may be live");
        assert!(forget_ended(&mut held, end, DelegationLifetime::Required) && held.is_empty());
        assert!(!keep_handed(&mut held, &r, end, DelegationLifetime::Required), "and it is not taken again");
        for n in 0..70 {
            keep_handed(&mut held, &revocation(&alice, &format!("did:dsip:d{n}"), NOW + n), NOW, DelegationLifetime::Required);
        }
        assert_eq!(held.len(), HANDED_REVOCATIONS_PER_SUBJECT);
        assert_eq!(revocation_unchecked(&held[0]).unwrap().revoked_at, NOW + 6, "the earliest gave way");
    }

    /// §10.3 (2.0, spec-gap 247): what the one parse refuses is read by nobody, whichever member is asked for.
    #[test]
    fn a_credential_with_a_number_no_payload_holds_names_nothing() {
        let env = |payload: String| Envelope { protected: String::new(), payload: crate::b64::encode(payload.as_bytes()), signature: String::new() };
        let deleg = |n: &str| env(format!(r#"{{"type":"DeviceDelegation","subject":"did:web:a.example","device":"did:web:d.example","capabilities":["dsip.signaling"],"mls_key":"AAAA","issued_at":1,"expires_at":2,"x":{n}}}"#));
        let rev = |n: &str| env(format!(r#"{{"type":"delegation-revocation","subject":"did:web:a.example","device":"did:web:d.example","revoked_at":1,"x":{n}}}"#));
        let good = deleg("9007199254740991");
        assert!(names(&good).is_some() && times(&good).is_some() && mls_key(&good).is_some() && capabilities(&good).len() == 1);
        assert!(revocation_unchecked(&rev("-9007199254740991")).is_some());
        for n in ["9007199254740992", "-9007199254740992", "1.0", "1e3", "-0"] {
            let bad = deleg(n);
            assert!(names(&bad).is_none() && times(&bad).is_none() && mls_key(&bad).is_none() && capabilities(&bad).is_empty(), "{n}");
            assert!(revocation_unchecked(&rev(n)).is_none(), "{n}");
        }
    }
}
