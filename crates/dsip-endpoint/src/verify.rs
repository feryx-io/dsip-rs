//! Inbound frame verification shared by endpoints and relays.
//!
//! Spec: §10.2 (verify over bytes, then decode), §12.9 (replay window and id
//! deduplication), §13.2 (size cap on receive). Runs the full stage 1–14
//! pipeline from `dsip-core` and `dsip-schema` and returns the verified
//! payload together with the registry effects.

use std::collections::{BTreeMap, HashMap};

use dsip_core::did::Resolver;
use dsip_core::envelope::{self, Context, Envelope, SeenStore, Verified};
use dsip_core::{Verdict, REPLAY_WINDOW_S};
use dsip_schema::{check_payload, SemanticContext};

/// Ids seen within the replay window, each with the time it may be forgotten.
///
/// Spec: §12.9 — "Message id values MUST be tracked for deduplication within the window."
/// Impl (spec-gap 31): an `introduction` is accepted until its `expires_at` (up to
/// 604,800 s), so its id is tracked until then instead of for the 300 s window. So is a `grant`'s (2.0, spec-gap 254).
///
/// §12.9 "What survives a restart" (2.0, spec-gap 235): the ids outlast a restart. A service with a store writes what
/// [`SeenIds::take_new`] gives it and starts again with [`SeenIds::from_entries`]; one without a store starts with
/// [`SeenIds::starting_at`] and refuses, for the window, what was issued before its start.
#[derive(Debug, Default)]
pub struct SeenIds {
    ids: HashMap<String, i64>,
    /// The ids by the time each may be forgotten, so that [`SeenIds::sweep`] looks at those due and no others.
    due: BTreeMap<i64, Vec<String>>,
    /// The ids recorded since [`SeenIds::take_new`]; `None` while nobody asked for them.
    new: Option<Vec<(String, i64)>>,
    /// When a component that keeps no ids across a restart started.
    started: Option<i64>,
}

impl SeenIds {
    /// No ids, for a component that started at `now` and does not keep them across a restart: for the replay window
    /// after `now`, every envelope whose `issued_at` is before it is refused `replay-window`.
    ///
    /// Spec: §12.9 (2.0, spec-gap 235: the alternative to keeping the replay ids).
    pub fn starting_at(now: i64) -> SeenIds {
        SeenIds { started: Some(now), ..SeenIds::default() }
    }

    /// From `now` on, be as [`SeenIds::starting_at`]: the ids kept before this start could not be read.
    pub fn start_again_at(&mut self, now: i64) {
        self.started = Some(now);
    }

    /// Whether an envelope issued at `issued_at` is refused because it is from before this component's start.
    pub fn before_start(&self, issued_at: i64, now: i64) -> bool {
        self.started.is_some_and(|s| issued_at < s && now < s + REPLAY_WINDOW_S)
    }

    /// Start keeping the ids recorded from now on for [`SeenIds::take_new`].
    pub fn follow_new(&mut self) {
        self.new.get_or_insert_default();
    }

    /// The ids recorded since the last call, each with the time it may be forgotten; empty without
    /// [`SeenIds::follow_new`].
    pub fn take_new(&mut self) -> Vec<(String, i64)> {
        self.new.as_mut().map(std::mem::take).unwrap_or_default()
    }

    /// Forget ids whose tracking period has ended.
    pub fn sweep(&mut self, now: i64) {
        while let Some(first) = self.due.first_entry().filter(|e| *e.key() < now) {
            let (at, ids) = first.remove_entry();
            for id in ids {
                // one recorded again since is due later
                if self.ids.get(&id) == Some(&at) {
                    self.ids.remove(&id);
                }
            }
        }
    }

    /// Record an id as seen at `now`, tracked for the replay window or until
    /// `track_until`, whichever is later.
    pub fn insert(&mut self, id: &str, now: i64, track_until: i64) {
        let forget_at = track_until.max(now + REPLAY_WINDOW_S);
        self.track(id.to_string(), forget_at);
        if let Some(new) = &mut self.new {
            new.push((id.to_string(), forget_at));
        }
    }

    fn track(&mut self, id: String, forget_at: i64) {
        if self.ids.insert(id.clone(), forget_at) != Some(forget_at) {
            self.due.entry(forget_at).or_default().push(id);
        }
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
        let mut seen = SeenIds::default();
        seen.restore(entries);
        seen
    }

    /// Add ids restored from [`SeenIds::entries`].
    pub fn restore(&mut self, entries: Vec<(String, i64)>) {
        for (id, forget_at) in entries {
            self.track(id, forget_at);
        }
    }

    /// Whether `id` is tracked: the envelope that carries it again is a duplicate (§12.9).
    pub fn contains(&self, id: &str) -> bool {
        self.ids.contains_key(id)
    }

    /// How many ids are tracked.
    pub fn len(&self) -> usize {
        self.ids.len()
    }

    /// Whether no id is tracked.
    pub fn is_empty(&self) -> bool {
        self.ids.is_empty()
    }

    /// The ids as a set; a verification context asks the store itself ([`Context::seen`]).
    pub fn set(&self) -> std::collections::HashSet<String> {
        self.ids.keys().cloned().collect()
    }
}

impl SeenStore for SeenIds {
    fn contains(&self, id: &str) -> bool {
        SeenIds::contains(self, id)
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
    ctx.seen = Some(&*seen);
    ctx.supported = sem.supported.clone();
    // §10.2 (stage 7b): a receiver that states who it is acts only on what is addressed to it
    ctx.addressed_as = sem.addressed_as.clone();
    // §7.4 "Lifetime" (2.0, spec-gap 231): the rule, unless a component in transition says otherwise
    ctx.delegation_lifetime = sem.delegation_lifetime.clone();
    let mut verified = envelope::verify(&envelope, &ctx, Some(frame))?;
    not_before_start(&verified, seen, now)?;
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
    // §12.9 (spec-gaps 31, 254): what is held for an offline recipient stays replay-tracked until it expires.
    let track_until = if matches!(verified.msg_type(), "introduction" | "grant") { p["expires_at"].as_i64().unwrap_or(now) } else { now };
    seen.insert(p["id"].as_str().unwrap_or(""), now, track_until);
    Ok(Inbound { envelope, frame: frame.to_string(), verified, semantic, sealed })
}

/// §12.9 (2.0, spec-gap 235): a component that keeps no replay ids refuses what was issued before it started.
fn not_before_start(verified: &Verified, seen: &SeenIds, now: i64) -> Result<(), Verdict> {
    match verified.payload["issued_at"].as_i64() {
        Some(at) if seen.before_start(at, now) => Err(Verdict::reject(dsip_core::RejectCode::ReplayWindow)),
        _ => Ok(()),
    }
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
    ctx.seen = Some(&*seen);
    ctx.addressed_as = addressed_as.map(<[String]>::to_vec);
    ctx.delegation_lifetime = delegation_lifetime.clone();
    let verified = envelope::verify(&envelope, &ctx, Some(frame))?;
    not_before_start(&verified, seen, now)?;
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

    #[test]
    fn an_id_recorded_again_is_kept_until_the_later_time() {
        let mut seen = SeenIds::default();
        seen.insert("a", 1_000, 1_000);
        seen.insert("a", 1_100, 1_100);
        seen.sweep(1_000 + REPLAY_WINDOW_S + 1);
        assert!(seen.contains("a"));
        seen.sweep(1_100 + REPLAY_WINDOW_S);
        assert!(seen.contains("a"), "until that time has passed");
        seen.sweep(1_100 + REPLAY_WINDOW_S + 1);
        assert!(seen.is_empty() && seen.due.is_empty());
    }

    #[test]
    fn what_was_issued_before_the_start_is_refused_for_the_window() {
        let seen = SeenIds::starting_at(1_000);
        assert!(seen.before_start(999, 1_000));
        assert!(seen.before_start(999, 1_000 + REPLAY_WINDOW_S - 1));
        assert!(!seen.before_start(1_000, 1_000), "issued in the second of the start");
        assert!(!seen.before_start(999, 1_000 + REPLAY_WINDOW_S), "the window of §12.9 decides from here");
        assert!(!SeenIds::default().before_start(0, 1_000), "a component that keeps its ids has no start");
    }

    #[test]
    fn new_ids_are_given_once_to_a_service_that_keeps_them() {
        let mut seen = SeenIds::from_entries(vec![("old".into(), 1_100)]);
        seen.insert("unfollowed", 1_000, 1_000);
        assert!(seen.take_new().is_empty());
        seen.follow_new();
        seen.insert("a", 1_000, 1_000);
        seen.insert("intro", 1_000, 9_000);
        assert_eq!(seen.take_new(), vec![("a".to_string(), 1_000 + REPLAY_WINDOW_S), ("intro".to_string(), 9_000)]);
        assert!(seen.take_new().is_empty());
        assert!(seen.set().contains("old"));
    }
}
