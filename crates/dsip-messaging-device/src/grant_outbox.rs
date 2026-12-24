//! The grants this identity issued that are on their way to the grantee's mailbox: a renewal, a changed share or card.
//! What a mailbox could not store is deposited again, as a message is.
//!
//! Spec: M§4.4 (2.0, spec-gap 241: a grant that follows a held one is refused `mailbox.quota-exceeded` like a message),
//! M§9.3 (a refusal for storage: "the sender keeps it pending and retries"; no `accepted`, the same again), M§14.1 (the
//! deposit), §13.2 (the backoff); core §19.4 "Validity of a grant's delivery" (2.0, spec-gap 254: up to 7 days).
//!
//! Impl: a grant is tried until its own `expires_at`, past which every mailbox refuses it: the host is told, and issues
//! another. The wait doubles as §13.2's does, but past 60 s goes on to an hour ([`RETRY_MAX_S`]): a mailbox that is away
//! for days is asked about 170 times a week, not 10,000. At most [`GRANTS_KEPT`] are kept.
//!
//! Impl: what the owner no longer means is not sent. A grant leaves when one that follows it (core §19.4: its `session`
//! names it) is queued for the same grantee, when the owner withdraws it, and when its grantee is blocked. The one that
//! follows a grant that never arrived names one the grantee does not hold: its mailbox takes it as first contact, and
//! the grantee holds it all the same.
//!
//! Impl (DSIP spec-gap 236): of two grants to one grantee that follow the same message, only the later is sent. When the
//! identity's key agreement key changes while a grant is still here, the one that follows it carries other keys and
//! another audience tag (P§12.5), and names the grant the grantee holds, not the one here.

use std::collections::BTreeMap;

use dsip_messaging::client::HUB_RETRY_INITIAL_S;
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// The longest wait between two deposits of one grant, in seconds, unless the mailbox asks for more. Impl.
pub const RETRY_MAX_S: i64 = 3_600;

/// How many grants are kept: past it the one that expires first is given up. Impl: one is some 15 KB of the device's
/// state, and a contact has one here at a time.
pub const GRANTS_KEPT: usize = 256;

/// How many grants [`GrantOutbox::due`] gives at once, each being a connection of its own. Impl.
const DUE_AT_ONCE: usize = 8;

/// A grant to deposit, or one given up.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Outgoing {
    /// The grantee identity.
    pub to: String,
    /// The signed grant, compact.
    pub grant: String,
    /// Its `expires_at`.
    until: i64,
    /// Deposits made.
    #[serde(default)]
    attempts: u32,
    /// When the next is due.
    next_at: i64,
    /// The last deposit had no answer.
    #[serde(default)]
    unanswered: bool,
}

/// What the answer to a deposit makes of the grant.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Delivery {
    /// `accepted`: the mailbox has it.
    Accepted,
    /// Not stored, or not answered: kept, and due again.
    Kept,
    /// Refused for good, with the reason.
    Refused(String),
}

/// The grants not yet accepted, by the grant's id. Kept with the device's state.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct GrantOutbox {
    #[serde(default)]
    grants: BTreeMap<String, Outgoing>,
}

fn payload(grant: &str) -> Option<Value> {
    grant.split('.').nth(1).and_then(dsip_core::b64::decode).and_then(|b| serde_json::from_slice(&b).ok())
}

impl GrantOutbox {
    /// Keep `grant` for `to`, due at once, in place of the one it follows. Whether it is a grant that can still be
    /// deposited at `now`.
    pub fn queue(&mut self, to: &str, grant: &str, now: i64) -> bool {
        let Some(p) = payload(grant).filter(|p| p["type"] == "grant") else { return false };
        let (Some(id), Some(until)) = (p["id"].as_str(), p["expires_at"].as_i64()) else { return false };
        if until <= now {
            return false;
        }
        if let Some(followed) = p["session"].as_str().filter(|s| *s != id && self.grants.get(*s).is_some_and(|g| g.to == to)) {
            self.grants.remove(followed);
        }
        let same = |k: &String, g: &Outgoing| g.to == to && k.as_str() < id && p["session"].is_string() && payload(&g.grant).is_some_and(|q| q["session"] == p["session"]);
        self.grants.retain(|k, g| !same(k, g)); // a grant's id is a ULID: the lesser is the earlier
        self.grants.entry(id.to_string()).or_insert(Outgoing { to: to.to_string(), grant: grant.to_string(), until, attempts: 0, next_at: now, unanswered: false });
        if self.grants.values().filter(|g| now < g.until).count() > GRANTS_KEPT {
            // given up like one that expired: the next `undelivered` says so
            let first = self.grants.iter_mut().filter(|(k, g)| now < g.until && k.as_str() != id).min_by_key(|(_, g)| g.until);
            if let Some((_, g)) = first {
                g.until = now;
            }
        }
        true
    }

    /// The owner withdrew grant `id` (core §19.4): it is not sent any more. Whether it was kept.
    pub fn withdraw(&mut self, id: &str) -> bool {
        self.grants.remove(id).is_some()
    }

    /// No grant to `to` is sent any more: the owner withdrew them all, or blocked it. How many were kept.
    pub fn withdraw_to(&mut self, to: &str) -> usize {
        let before = self.grants.len();
        self.grants.retain(|_, g| g.to != to);
        before - self.grants.len()
    }

    /// The grantees of the grants kept.
    pub fn grantees(&self) -> impl Iterator<Item = &String> {
        self.grants.values().map(|g| &g.to)
    }

    /// This device is connected again: what its last deposit got no answer for may have failed for want of its own
    /// connection, and is due at once. The backoff goes on from where it was.
    pub fn connected(&mut self, now: i64) {
        self.grants.values_mut().filter(|g| g.unanswered).for_each(|g| g.next_at = g.next_at.min(now));
    }

    /// The grants due at `now`, those due longest first, some at a time.
    pub fn due(&self, now: i64) -> Vec<Outgoing> {
        let mut due: Vec<&Outgoing> = self.grants.values().filter(|g| g.next_at <= now && now < g.until).collect();
        due.sort_by_key(|g| g.next_at);
        due.into_iter().take(DUE_AT_ONCE).cloned().collect()
    }

    /// The grants that expired without an `accepted`, or gave way to others at the bound, taken out.
    pub fn undelivered(&mut self, now: i64) -> Vec<Outgoing> {
        let (over, kept) = std::mem::take(&mut self.grants).into_iter().partition(|(_, g)| g.until <= now);
        self.grants = kept;
        over.into_values().collect()
    }

    /// The mailbox answered the deposit of `grant` with `answer` (its payload), or not at all (`None`).
    ///
    /// Spec: M§9.3, §13.2 (1 s, doubling, and no sooner than `retry_after`), §19.4 (`policy.rate-limited` with
    /// `retry_after`). Impl: at most [`RETRY_MAX_S`], and when the next falls past the grant's end, once more in its last
    /// second. A grant that lives for days waits out a limit that says when it ends; one that does not say is final.
    pub fn answered(&mut self, grant: &str, answer: Option<&Value>, now: i64) -> Delivery {
        let id = payload(grant).and_then(|p| p["id"].as_str().map(String::from)).unwrap_or_default();
        let reason = answer.map(|a| a["reason"].as_str().unwrap_or("").to_string());
        if answer.is_some_and(|a| a["type"] == "accepted") {
            self.grants.remove(&id);
            return Delivery::Accepted;
        }
        let after = answer.and_then(|a| a["retry_after"].as_i64());
        let limited = |r: &str| r == "policy.rate-limited" && after.is_some();
        if let Some(reason) = reason.filter(|r| !crate::messenger::is_outage(r) && !limited(r)) {
            self.grants.remove(&id);
            return Delivery::Refused(reason);
        }
        if let Some(g) = self.grants.get_mut(&id) {
            let backoff = (HUB_RETRY_INITIAL_S << g.attempts.min(12)).min(RETRY_MAX_S);
            g.attempts = g.attempts.saturating_add(1);
            g.unanswered = answer.is_none();
            let next = now.saturating_add(backoff.max(after.unwrap_or(0)));
            g.next_at = if now < g.until - 1 { next.min(g.until - 1) } else { g.until };
        }
        Delivery::Kept
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const NOW: i64 = 1_790_000_000;

    fn following(id: &str, session: &str, valid_s: i64) -> String {
        format!("e30.{}.AA", dsip_core::b64::encode(json!({"type": "grant", "id": id, "session": session, "expires_at": NOW + valid_s}).to_string().as_bytes()))
    }

    fn grant(id: &str) -> String {
        following(id, &format!("introduction {id}"), 30)
    }

    #[test]
    fn a_grant_refused_at_the_quota_is_kept_and_tried_again() {
        let mut o = GrantOutbox::default();
        assert!(o.queue("did:dsip:a", &grant("g"), NOW) && !o.queue("did:dsip:a", &grant("late"), NOW + 30));
        assert!(!o.queue("did:dsip:a", "not.a.grant", NOW));
        let full = json!({"type": "error", "reason": "mailbox.quota-exceeded"});
        let (mut now, mut waits) = (NOW, vec![]);
        while let Some(g) = o.due(now).pop() {
            assert_eq!(o.answered(&g.grant, Some(&full), now), Delivery::Kept);
            o = serde_json::from_value(serde_json::to_value(&o).unwrap()).unwrap();
            let next = (now + 1..NOW + 40).find(|t| !o.due(*t).is_empty()).unwrap_or(now);
            waits.push(next - now);
            now = next;
        }
        assert_eq!(waits, [1, 2, 4, 8, 14, 0], "the last in the grant's last second");
        assert!(o.undelivered(NOW + 29).is_empty());
        assert_eq!(o.undelivered(NOW + 30)[0].to, "did:dsip:a");
        assert!(o.undelivered(NOW + 30).is_empty());
    }

    #[test]
    fn what_the_answer_makes_of_it() {
        let mut o = GrantOutbox::default();
        for id in ["a", "b", "c", "d"] {
            o.queue("did:dsip:a", &grant(id), NOW);
        }
        assert_eq!(o.answered(&grant("a"), Some(&json!({"type": "accepted"})), NOW), Delivery::Accepted);
        assert_eq!(o.answered(&grant("b"), Some(&json!({"type": "error", "reason": "policy.rate-limited"})), NOW), Delivery::Refused("policy.rate-limited".into()));
        assert_eq!(o.answered(&grant("c"), None, NOW), Delivery::Kept);
        assert_eq!(o.answered(&grant("d"), Some(&json!({"type": "error", "reason": "mailbox.quota-exceeded", "retry_after": 10})), NOW), Delivery::Kept);
        o.queue("did:dsip:a", &grant("e"), NOW);
        assert_eq!(o.answered(&grant("e"), Some(&json!({"type": "error", "reason": "policy.rate-limited", "retry_after": 20})), NOW), Delivery::Kept);
        assert_eq!(o.due(NOW + 1).len(), 1);
        assert_eq!((o.due(NOW + 9).len(), o.due(NOW + 10).len(), o.due(NOW + 20).len()), (1, 2, 3));
    }

    #[test]
    fn a_grant_for_a_mailbox_that_is_away_is_tried_for_seven_days() {
        let mut o = GrantOutbox::default();
        let week = following("g", "i", 604_800);
        assert!(o.queue("did:dsip:a", &week, NOW));
        let (mut now, mut waits) = (NOW, vec![]);
        loop {
            assert_eq!(o.due(now).len(), 1);
            assert_eq!(o.answered(&week, None, now), Delivery::Kept);
            o = serde_json::from_value(serde_json::to_value(&o).unwrap()).unwrap();
            let next = o.grants["g"].next_at;
            assert!(o.undelivered(next.min(NOW + 604_799)).is_empty());
            if next >= NOW + 604_800 {
                break;
            }
            waits.push(next - now);
            now = next;
        }
        assert_eq!(waits[..13], [1, 2, 4, 8, 16, 32, 64, 128, 256, 512, 1024, 2048, 3600]);
        assert_eq!((now, waits.len() < 200), (NOW + 604_799, true), "last in its last second, {} deposits", waits.len());
        assert_eq!(o.undelivered(NOW + 604_800).len(), 1);
    }

    #[test]
    fn what_was_not_answered_is_due_when_the_device_is_connected_again() {
        let mut o = GrantOutbox::default();
        for id in ["away", "full"] {
            o.queue("did:dsip:a", &following(id, id, 604_800), NOW);
        }
        let full = json!({"type": "error", "reason": "mailbox.quota-exceeded", "retry_after": 600});
        o.answered(&following("full", "full", 604_800), Some(&full), NOW);
        for _ in 0..12 {
            o.answered(&following("away", "away", 604_800), None, NOW);
        }
        assert!(o.due(NOW + 60).is_empty());
        o.connected(NOW + 60);
        assert_eq!(o.due(NOW + 60).iter().map(|g| g.grant.clone()).collect::<Vec<_>>(), [following("away", "away", 604_800)]);
        o.answered(&following("away", "away", 604_800), None, NOW + 60);
        assert_eq!(o.grants["away"].next_at, NOW + 60 + 3600, "the backoff goes on");
    }

    #[test]
    fn what_the_owner_no_longer_means_is_not_sent() {
        let mut o = GrantOutbox::default();
        let to = |o: &GrantOutbox| o.due(NOW).iter().map(|g| payload(&g.grant).unwrap()["id"].as_str().unwrap().to_string()).collect::<Vec<_>>();
        o.queue("did:dsip:a", &grant("first"), NOW);
        o.queue("did:dsip:b", &grant("other"), NOW);
        // another grantee's grant that names it, and one that names itself, replace nothing
        o.queue("did:dsip:c", &following("stray", "first", 30), NOW);
        o.queue("did:dsip:c", &following("self", "self", 30), NOW);
        assert_eq!(to(&o), ["first", "other", "self", "stray"]);
        o.queue("did:dsip:a", &following("second", "first", 30), NOW);
        o.queue("did:dsip:a", &following("third", "second", 30), NOW);
        assert_eq!(to(&o), ["other", "self", "stray", "third"]);
        assert!(o.withdraw("third") && !o.withdraw("third"));
        assert_eq!((o.withdraw_to("did:dsip:c"), o.withdraw_to("did:dsip:c")), (2, 0));
        assert_eq!(to(&o), ["other"]);
        assert!(o.undelivered(NOW + 29).is_empty(), "nothing is said of them");
    }

    #[test]
    fn of_two_grants_that_follow_the_same_one_the_later_is_sent() {
        let mut o = GrantOutbox::default();
        // the key agreement key changed twice before the first of the two was delivered: both follow the grant held
        o.queue("did:dsip:a", &following("1", "held", 30), NOW);
        o.queue("did:dsip:b", &following("0", "held", 30), NOW);
        o.queue("did:dsip:a", &following("2", "held", 30), NOW);
        assert_eq!(o.grants.keys().collect::<Vec<_>>(), ["0", "2"], "another grantee's stays");
        o.queue("did:dsip:a", &following("2", "held", 30), NOW);
        assert_eq!(o.grants.len(), 2, "said again it is the same");
    }

    #[test]
    fn past_the_bound_the_one_that_expires_first_gives_way() {
        let mut o = GrantOutbox::default();
        o.queue("did:dsip:short", &following("short", "i", 60), NOW);
        for n in 0..GRANTS_KEPT {
            assert!(o.queue("did:dsip:a", &following(&format!("g{n}"), &format!("i{n}"), 604_800), NOW));
        }
        assert_eq!(o.undelivered(NOW).iter().map(|g| g.to.as_str()).collect::<Vec<_>>(), ["did:dsip:short"]);
        assert_eq!((o.grants.len(), o.due(NOW).len()), (GRANTS_KEPT, DUE_AT_ONCE));
    }
}
