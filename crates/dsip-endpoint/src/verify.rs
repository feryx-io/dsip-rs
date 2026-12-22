//! Inbound frame verification shared by endpoints and relays.
//!
//! Spec: §10.2 (verify over bytes, then decode), §12.9 (replay window and id
//! deduplication), §13.2 (size cap on receive). Runs the full stage 1–14
//! pipeline from `dsip-core` and `dsip-schema` and returns the verified
//! payload together with the registry effects.

use std::collections::HashMap;

use dsip_core::did::Resolver;
use dsip_core::envelope::{self, Context, Envelope, Verified};
use dsip_core::{Verdict, REPLAY_WINDOW_S};
use dsip_schema::{check_payload, SemanticContext};

/// Ids seen within the replay window, each with the time it may be forgotten.
///
/// Spec: §12.9 — "Message id values MUST be tracked for deduplication within the window."
/// Impl (spec-gap 31): an `introduction` is accepted until its `expires_at` (up to
/// 604,800 s), so its id is tracked until then instead of for the 300 s window.
#[derive(Debug, Default)]
pub struct SeenIds {
    ids: HashMap<String, i64>,
}

impl SeenIds {
    /// Forget ids whose tracking period has ended.
    pub fn sweep(&mut self, now: i64) {
        self.ids.retain(|_, forget_at| *forget_at >= now);
    }

    /// Record an id as seen at `now`, tracked for the replay window or until
    /// `track_until`, whichever is later.
    pub fn insert(&mut self, id: &str, now: i64, track_until: i64) {
        self.ids.insert(id.to_string(), track_until.max(now + REPLAY_WINDOW_S));
    }

    /// Every tracked id with the time it may be forgotten, for a service that keeps them across a restart.
    ///
    /// Impl (spec-gap 59): a restarted service that forgot its seen ids would accept a replay of a frame from
    /// before the restart that is still inside the window.
    pub fn entries(&self) -> Vec<(String, i64)> {
        let mut v: Vec<(String, i64)> = self.ids.iter().map(|(k, t)| (k.clone(), *t)).collect();
        v.sort();
        v
    }

    /// Ids restored from [`SeenIds::entries`].
    pub fn from_entries(entries: Vec<(String, i64)>) -> SeenIds {
        SeenIds { ids: entries.into_iter().collect() }
    }

    /// The set view used by the verification context.
    pub fn set(&self) -> std::collections::HashSet<String> {
        self.ids.keys().cloned().collect()
    }
}

/// A verified inbound frame.
#[derive(Debug)]
pub struct Inbound {
    /// Envelope as received.
    pub envelope: Envelope,
    /// The exact frame text (forwarded unchanged by relays).
    pub frame: String,
    /// Verification output.
    pub verified: Verified,
    /// Stage 12–14 verdict (accept; carries `effective`/`warnings`).
    pub semantic: Verdict,
    /// The fields of the payload that arrived sealed and were opened here (§10.4); empty for a payload in clear.
    pub sealed: Vec<String>,
}

/// Verify one text frame end to end.
///
/// `sem` supplies `sent_hello_id` / `offer` / etc. On success the id is
/// recorded in `seen`.
pub fn verify_frame(
    frame: &str,
    now: i64,
    resolver: &dyn Resolver,
    delegations: &[Envelope],
    seen: &mut SeenIds,
    sem: &SemanticContext,
) -> Result<Inbound, Verdict> {
    verify_frame_with(frame, now, resolver, delegations, &[], seen, sem)
}

/// [`verify_frame`] with the `delegation-revocation` records this receiver holds (§7.4, v0.8): a presented
/// delegation they cover fails `delegation-revoked`, after signature, capability and validity.
pub fn verify_frame_with(
    frame: &str,
    now: i64,
    resolver: &dyn Resolver,
    delegations: &[Envelope],
    revocations: &[Envelope],
    seen: &mut SeenIds,
    sem: &SemanticContext,
) -> Result<Inbound, Verdict> {
    let envelope = Envelope::from_frame(frame)?;
    seen.sweep(now);
    let mut ctx = Context::new(now, resolver);
    ctx.delegations = delegations.to_vec();
    ctx.revocations = revocations.to_vec();
    ctx.seen_ids = seen.set();
    ctx.supported = sem.supported.clone();
    // §10.2 (stage 7b): a receiver that states who it is acts only on what is addressed to it
    ctx.addressed_as = sem.addressed_as.clone();
    // §7.4 "Lifetime" (2.0, spec-gap 231): the rule, unless a service in transition says otherwise
    ctx.delegation_lifetime = sem.delegation_lifetime.clone();
    let mut verified = envelope::verify(&envelope, &ctx, Some(frame))?;
    let mut sem = sem.clone();
    sem.encoded_size = Some(frame.len());
    let semantic = check_payload(&verified.payload, &sem);
    if !semantic.ok() {
        return Err(semantic);
    }
    // §10.4: the addressee works on the opened body (stage 12b already accepted it; the signature covered `sealed`)
    let mut sealed = vec![];
    if let (Some(sk), false, true) = (sem.unseal_key, sem.router, verified.payload.get("sealed").is_some()) {
        if let Ok((opened, fields)) = dsip_schema::sealed::open(&verified.payload, &sk) {
            verified.payload = opened;
            sealed = fields;
        }
    }
    let p = &verified.payload;
    // Impl (spec-gap 31): held introductions stay replay-tracked until they expire.
    let track_until = if verified.msg_type() == "introduction" { p["expires_at"].as_i64().unwrap_or(now) } else { now };
    seen.insert(p["id"].as_str().unwrap_or(""), now, track_until);
    Ok(Inbound { envelope, frame: frame.to_string(), verified, semantic, sealed })
}

/// Verify a frame carrying a companion profile's message, which the core schemas do not know: stages 1–11 (envelope,
/// signature, binding, replay window, dedup, ULID) and the replay tracking, then nothing more. The caller applies the
/// profile's own checks (for the Wake Profile, `dsip_wake::check_register`).
///
///
/// `addressed_as` is who the receiver is (stage 7b, §10.2): a profile message is for the service it is sent to, and
/// one addressed to another is `misdirected` before the replay stages, so its id is not remembered.
/// `delegation_lifetime` is how the lifetime rule of §7.4 is applied (2.0, spec-gap 231): the default is the rule.
///
/// Spec: §10.2, §12.9, §13.2; §11.4 (a 1.x profile adds message types the core pipeline does not schema-check).
pub fn verify_profile_frame(
    frame: &str,
    now: i64,
    resolver: &dyn Resolver,
    revocations: &[Envelope],
    seen: &mut SeenIds,
    addressed_as: Option<&[String]>,
    delegation_lifetime: &dsip_core::delegation::LifetimePolicy,
) -> Result<Inbound, Verdict> {
    let envelope = Envelope::from_frame(frame)?;
    seen.sweep(now);
    let mut ctx = Context::new(now, resolver);
    ctx.revocations = revocations.to_vec();
    ctx.seen_ids = seen.set();
    ctx.addressed_as = addressed_as.map(<[String]>::to_vec);
    ctx.delegation_lifetime = delegation_lifetime.clone();
    let verified = envelope::verify(&envelope, &ctx, Some(frame))?;
    seen.insert(verified.payload["id"].as_str().unwrap_or(""), now, now);
    Ok(Inbound { envelope, frame: frame.to_string(), verified, semantic: Verdict::accept(), sealed: vec![] })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn introduction_ids_outlive_the_replay_window() {
        let mut seen = SeenIds::default();
        seen.insert("invite", 1_000, 1_000);
        seen.insert("intro", 1_000, 1_000 + 604_800);
        seen.sweep(1_000 + REPLAY_WINDOW_S + 1);
        assert!(!seen.set().contains("invite"));
        assert!(seen.set().contains("intro"));
        seen.sweep(1_000 + 604_800 + 1);
        assert!(seen.set().is_empty());
    }
}
