//! Which credential bundles a node keeps for a subject: the decision, apart from where the bundles are stored.
//!
//! Spec: DHT Hints Profile §4 "Which bundles a node keeps" (2.0, spec-gap 244) — the bundle a held, unexpired hint
//! names is kept, whatever else arrives; one that no held hint names is provisional: kept [`T_BUNDLE_S`] from when it
//! was put or stopped being named, at most [`MAX_PROVISIONAL_BUNDLES`] a subject, the one provisional longest going
//! first.
//!
//! The record store ([`crate::store::DiskStore`]) loads a subject's [`SubjectBundles`], applies what happened and
//! writes back what changed; the conformance runner drives the same type ([`run_vector`]). Time comes in as an
//! argument, and what is due is worked out from it, so the answer does not depend on when a store was last tidied.

use std::collections::BTreeMap;

use serde_json::{json, Value};

/// T-Bundle: how long a node keeps a bundle that no held hint names, in seconds.
///
/// Spec: DHT Hints Profile §4 (2.0, spec-gap 244).
pub const T_BUNDLE_S: i64 = 300;

/// The most provisional bundles a node holds for one subject. The named one is not counted.
///
/// Spec: DHT Hints Profile §4 (2.0, spec-gap 244).
pub const MAX_PROVISIONAL_BUNDLES: usize = 4;

/// One bundle held for a subject.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Kept {
    /// What identifies the bundle (the store: its overlay key).
    pub bundle: Vec<u8>,
    /// Its place in the order of puts: higher than that of every bundle of the subject held when it was put.
    pub order: u64,
    /// While no hint has named it, when it was put; after, when it last stopped being named. Not read while it is named.
    pub since: i64,
    /// The `expires_at` of the held hint that names it, if one does.
    pub named_until: Option<i64>,
}

impl Kept {
    /// The first instant the bundle is no longer wanted, if nothing else happens.
    pub fn wanted_until(&self) -> i64 {
        self.named_until.unwrap_or(self.since).saturating_add(T_BUNDLE_S)
    }
}

/// The bundles a node holds for one subject.
///
/// Spec: DHT Hints Profile §4 "Which bundles a node keeps" (2.0, spec-gap 244).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SubjectBundles {
    kept: Vec<Kept>,
}

impl SubjectBundles {
    /// The state a store wrote down.
    pub fn from_kept(kept: Vec<Kept>) -> SubjectBundles {
        SubjectBundles { kept }
    }

    /// The bundles held, as of the last operation.
    pub fn kept(&self) -> &[Kept] {
        &self.kept
    }

    /// Whether `bundle` is held, as of the last operation.
    pub fn holds(&self, bundle: &[u8]) -> bool {
        self.kept.iter().any(|k| k.bundle == bundle)
    }

    /// Bring the state to `now`: a bundle whose hint has expired is provisional from that `expires_at`, and what is
    /// due or past the bound is dropped.
    ///
    /// Impl: a bundle provisional since a time after `now` (the node's clock was set back) counts from `now`, so it
    /// is not kept for the length of the step.
    pub fn settle(&mut self, now: i64) {
        for k in &mut self.kept {
            // §12.9: `expires_at` is the first instant the hint is not valid
            if let Some(until) = k.named_until.filter(|until| *until <= now) {
                k.named_until = None;
                k.since = until;
            }
            k.since = k.since.min(now);
        }
        self.make_room();
        self.kept.retain(|k| k.named_until.is_some() || k.wanted_until() > now);
    }

    /// `bundle`, which passed its check, was put at `now`. Putting one that is held changes nothing.
    pub fn put(&mut self, bundle: &[u8], now: i64) {
        self.settle(now);
        if self.holds(bundle) {
            return;
        }
        let order = self.kept.iter().map(|k| k.order).max().unwrap_or(0) + 1;
        self.kept.push(Kept { bundle: bundle.to_vec(), order, since: now, named_until: None });
        self.make_room();
    }

    /// A hint that verified arrived at `now`, naming `bundle` (`None`: a hint that needs none, a `did:web` subject's
    /// signed by a key of its document) until `expires_at`. Whether the node stores it: when the bundle is held and
    /// the hint has not expired. It then takes the place of the subject's hint, and the bundle that one named is
    /// provisional from `now`.
    pub fn put_hint(&mut self, bundle: Option<&[u8]>, expires_at: i64, now: i64) -> bool {
        self.settle(now);
        if expires_at <= now || bundle.is_some_and(|b| !self.holds(b)) {
            return false;
        }
        for k in &mut self.kept {
            if bundle == Some(k.bundle.as_slice()) {
                k.named_until = Some(expires_at);
            } else if k.named_until.take().is_some() {
                k.since = now;
            }
        }
        self.make_room();
        true
    }

    /// The node no longer holds the subject's hint, from `now`: the bundle it named is provisional.
    pub fn drop_hint(&mut self, now: i64) {
        self.settle(now);
        for k in &mut self.kept {
            if k.named_until.take().is_some() {
                k.since = now;
            }
        }
        self.make_room();
    }

    /// The node no longer holds `bundle`, from `now`.
    pub fn remove(&mut self, bundle: &[u8], now: i64) {
        self.settle(now);
        self.kept.retain(|k| k.bundle != bundle);
    }

    /// Drop the bundles provisional longest past the bound; of two as old, the one put first.
    fn make_room(&mut self) {
        while self.kept.iter().filter(|k| k.named_until.is_none()).count() > MAX_PROVISIONAL_BUNDLES {
            let oldest = (0..self.kept.len())
                .filter(|&i| self.kept[i].named_until.is_none())
                .min_by(|&a, &b| {
                    let key = |i: usize| (self.kept[i].since, self.kept[i].order, &self.kept[i].bundle);
                    key(a).cmp(&key(b))
                });
            if let Some(i) = oldest {
                self.kept.remove(i);
            }
        }
    }
}

/// Run a conformance vector of kind `dht` with `check: "bundle-store"`: a trace of puts, hints and time, and after
/// each step the bundles held.
///
/// Spec: DHT Hints Profile §4 (2.0, spec-gap 244); vectors README, kind `dht`, "Which bundles a node keeps".
pub fn run_vector(v: &Value) -> Value {
    let mut now = v["context"]["now"].as_i64().unwrap_or(0);
    let mut subjects: BTreeMap<String, SubjectBundles> = BTreeMap::new();
    let mut steps = vec![];
    for step in v["input"]["steps"].as_array().into_iter().flatten() {
        let mut out = json!({});
        if let Some(s) = step["advance"].as_i64() {
            now += s;
        } else if let (Some(subject), Some(name)) = (step["put_bundle"]["subject"].as_str(), step["put_bundle"]["name"].as_str()) {
            subjects.entry(subject.into()).or_default().put(name.as_bytes(), now);
        } else if let (Some(subject), Some(name), Some(expires_at)) =
            (step["put_hint"]["subject"].as_str(), step["put_hint"]["credentials"].as_str(), step["put_hint"]["expires_at"].as_i64())
        {
            out["stored"] = subjects.entry(subject.into()).or_default().put_hint(Some(name.as_bytes()), expires_at, now).into();
        } else {
            return json!({"error": format!("unknown step {step}")});
        }
        let mut held = serde_json::Map::new();
        for (subject, of) in &mut subjects {
            of.settle(now);
            // UTF-8 bytes sort as their code points do
            let mut names: Vec<&[u8]> = of.kept().iter().map(|k| k.bundle.as_slice()).collect();
            names.sort();
            if !names.is_empty() {
                held.insert(subject.clone(), names.iter().map(|n| String::from_utf8_lossy(n)).collect());
            }
        }
        out["held"] = held.into();
        steps.push(out);
    }
    json!({"verdict": "accept", "steps": steps})
}

#[cfg(test)]
mod tests {
    use super::*;

    fn names(s: &SubjectBundles) -> String {
        let mut n: Vec<&str> = s.kept().iter().map(|k| std::str::from_utf8(&k.bundle).unwrap()).collect();
        n.sort();
        n.concat()
    }

    fn put_all(s: &mut SubjectBundles, bundles: &str, now: i64) {
        for b in bundles.chars() {
            s.put(b.to_string().as_bytes(), now);
        }
    }

    #[test]
    fn a_hint_dropped_before_it_expires_leaves_its_bundle_provisional_from_then() {
        let mut s = SubjectBundles::default();
        put_all(&mut s, "a", 0);
        assert!(s.put_hint(Some(b"a"), 3600, 0));
        s.drop_hint(1000);
        s.settle(1299);
        assert_eq!(names(&s), "a");
        s.settle(1300);
        assert_eq!(names(&s), "");
        // one dropped after it expired: from its expiry
        put_all(&mut s, "a", 2000);
        assert!(s.put_hint(Some(b"a"), 2100, 2000));
        s.drop_hint(2300);
        s.settle(2400);
        assert_eq!(names(&s), "");
    }

    #[test]
    fn a_hint_that_names_no_bundle_takes_the_place_of_one_that_does() {
        let mut s = SubjectBundles::default();
        put_all(&mut s, "a", 0);
        assert!(s.put_hint(Some(b"a"), 3600, 0));
        assert!(!s.put_hint(None, 500, 500), "expired: not stored, and nothing changes");
        assert!(s.put_hint(None, 3600, 1000));
        s.settle(1300);
        assert_eq!(names(&s), "");
    }

    #[test]
    fn with_the_clock_set_back_a_bundle_is_kept_no_longer_than_its_time() {
        let mut s = SubjectBundles::default();
        put_all(&mut s, "a", 1_000_000);
        s.settle(0);
        assert_eq!(names(&s), "a");
        s.settle(300);
        assert_eq!(names(&s), "");
    }

    #[test]
    fn settling_late_gives_what_settling_each_second_gives() {
        // the store works out what is due when it is asked; nothing depends on having been asked in between
        for (hint_ends, last) in [(100, 101), (100, 250), (100, 399), (100, 400), (299, 300), (299, 598), (299, 599), (310, 311)] {
            let mut often = SubjectBundles::default();
            put_all(&mut often, "a", 0);
            assert!(often.put_hint(Some(b"a"), hint_ends, 0));
            put_all(&mut often, "b", 1);
            put_all(&mut often, "cde", 50);
            let mut late = often.clone();
            for t in 51..=last {
                often.settle(t);
            }
            late.settle(last);
            assert_eq!(often, late, "hint ends {hint_ends}, asked at {last}");
        }
    }
}
