//! The `delegation-revocation` records the relay holds, by subject, and which of them changed since the store last took
//! them.
//!
//! Spec: §7.4 (a revocation handed to the relay or presented alongside counts in every later verification), §12.9 "What
//! survives a restart" (2.0, spec-gap 235).

use std::collections::{BTreeMap, BTreeSet};

use dsip_core::delegation::{self, DelegationLifetime, Revocation};
use dsip_core::envelope::{Envelope, ProtectedHeader};

/// How many records the relay holds of all subjects together, about 55 MB. Impl (DSIP spec-gap 235): at the bound a
/// record of a subject that has none here is not kept, and those held stay; the binding it covers still ends.
pub(crate) const REVOCATIONS_HELD: usize = 10_000;

/// The records held (§7.4).
#[derive(Default)]
pub(crate) struct Revocations {
    held: BTreeMap<String, Vec<Envelope>>,
    count: usize,
    /// Subjects whose records changed since [`Revocations::take_changes`].
    changed: BTreeSet<String>,
    mode: DelegationLifetime,
}

impl Revocations {
    /// Those the store held, without the ones that have ended.
    pub(crate) fn restored(rows: Vec<(String, Vec<Envelope>)>, now: i64, mode: DelegationLifetime) -> Revocations {
        let count = rows.iter().map(|(_, of)| of.len()).sum();
        let mut out = Revocations { held: rows.into_iter().collect(), count, changed: BTreeSet::new(), mode };
        out.forget_ended(now);
        out
    }

    /// How many are held.
    pub(crate) fn len(&self) -> usize {
        self.count
    }

    /// Those of `subject`.
    pub(crate) fn of(&self, subject: &str) -> Vec<Envelope> {
        self.held.get(subject).cloned().unwrap_or_default()
    }

    /// Those that can count when `env` is verified: of the subjects of the delegations it presents.
    pub(crate) fn about(&self, env: &Envelope) -> Vec<Envelope> {
        let header = dsip_core::b64::decode(&env.protected).and_then(|raw| ProtectedHeader::parse(&raw).ok());
        let subjects: BTreeSet<String> = header
            .iter()
            .flat_map(|h| &h.delegations)
            .filter_map(|d| delegation::names(&Envelope::from_value(d).ok()?))
            .map(|(subject, _)| subject)
            .collect();
        subjects.iter().flat_map(|s| self.of(s)).collect()
    }

    /// [`Revocations::about`] the envelope in `frame`.
    pub(crate) fn about_frame(&self, frame: &str) -> Vec<Envelope> {
        Envelope::from_frame(frame).map(|e| self.about(&e)).unwrap_or_default()
    }

    /// Hold `rev`, a record its subject signed that was handed to the relay as a frame. Whether it is newly held.
    pub(crate) fn hand(&mut self, rev: &Envelope, now: i64) -> bool {
        let mode = self.mode;
        let Some(r) = delegation::revocation_unchecked(rev) else { return false };
        self.with(&r.subject, |of| delegation::keep_handed(of, rev, now, mode)).unwrap_or(false)
    }

    /// Hold those of `presented` whose subject `dealt_with` accepts ([`delegation::keep_presented`]). Returns the ones
    /// newly held.
    pub(crate) fn present(&mut self, presented: &[Envelope], dealt_with: &dyn Fn(&str) -> bool, now: i64) -> Vec<Revocation> {
        let mode = self.mode;
        let mut kept = vec![];
        for p in presented {
            let Some(r) = delegation::revocation_unchecked(p) else { continue };
            kept.extend(self.with(&r.subject, |of| delegation::keep_presented(of, std::slice::from_ref(p), dealt_with, now, mode)).unwrap_or_default());
        }
        kept
    }

    /// Change what is held of `subject` with `f`; `None` at [`REVOCATIONS_HELD`] for a subject with none.
    fn with<T>(&mut self, subject: &str, f: impl FnOnce(&mut Vec<Envelope>) -> T) -> Option<T> {
        if self.count >= REVOCATIONS_HELD && !self.held.contains_key(subject) {
            tracing::warn!("{REVOCATIONS_HELD} revocations held: one of {subject} is not kept");
            return None;
        }
        let of = self.held.entry(subject.to_string()).or_default();
        let before = of.clone();
        let out = f(of);
        self.count = self.count + of.len() - before.len();
        if *of != before {
            self.changed.insert(subject.to_string());
        }
        if of.is_empty() {
            self.held.remove(subject);
        }
        Some(out)
    }

    /// Drop those no longer held at `now` ([`delegation::held_until`]).
    pub(crate) fn forget_ended(&mut self, now: i64) {
        let Revocations { held, count, changed, mode } = self;
        held.retain(|subject, of| {
            let before = of.len();
            if delegation::forget_ended(of, now, *mode) {
                *count -= before - of.len();
                changed.insert(subject.clone());
            }
            !of.is_empty()
        });
    }

    /// The subjects whose records changed since this was last asked.
    pub(crate) fn take_changes(&mut self) -> BTreeSet<String> {
        std::mem::take(&mut self.changed)
    }
}
