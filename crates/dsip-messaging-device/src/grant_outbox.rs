//! The grants this identity issued that are on their way to the grantee's mailbox: a renewal, a changed share or card.
//! What a mailbox could not store is deposited again, as a message is.
//!
//! Spec: M§4.4 (2.0, spec-gap 241: a grant that follows a held one is refused `mailbox.quota-exceeded` like a message),
//! M§9.3 (a refusal for storage: "the sender keeps it pending and retries"; no `accepted`, the same again), M§14.1 (the
//! deposit), §13.2 (the backoff).
//!
//! Impl: a grant is tried until its own `expires_at`: a mailbox verifies it fresh at the deposit, so past that instant the
//! same envelope is refused by any of them. The host is told, and issues another.

use std::collections::BTreeMap;

use dsip_messaging::client::{HUB_RETRY_INITIAL_S, HUB_RETRY_MAX_S};
use serde::{Deserialize, Serialize};
use serde_json::Value;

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
    /// Keep `grant` for `to`, due at once. Whether it is a grant that can still be deposited at `now`.
    pub fn queue(&mut self, to: &str, grant: &str, now: i64) -> bool {
        let Some(p) = payload(grant).filter(|p| p["type"] == "grant") else { return false };
        let (Some(id), Some(until)) = (p["id"].as_str(), p["expires_at"].as_i64()) else { return false };
        if until <= now {
            return false;
        }
        self.grants.entry(id.to_string()).or_insert(Outgoing { to: to.to_string(), grant: grant.to_string(), until, attempts: 0, next_at: now });
        true
    }

    /// The grants due at `now`, the oldest first.
    pub fn due(&self, now: i64) -> Vec<Outgoing> {
        self.grants.values().filter(|g| g.next_at <= now && now < g.until).cloned().collect()
    }

    /// The grants that expired without an `accepted`, taken out.
    pub fn undelivered(&mut self, now: i64) -> Vec<Outgoing> {
        let (over, kept) = std::mem::take(&mut self.grants).into_iter().partition(|(_, g)| g.until <= now);
        self.grants = kept;
        over.into_values().collect()
    }

    /// The mailbox answered the deposit of `grant` with `answer` (its payload), or not at all (`None`).
    ///
    /// Spec: M§9.3, §13.2 (1 s, doubling, at most 60 s, and no sooner than `retry_after`). Impl: when that falls past the
    /// grant's end, once more in its last second.
    pub fn answered(&mut self, grant: &str, answer: Option<&Value>, now: i64) -> Delivery {
        let id = payload(grant).and_then(|p| p["id"].as_str().map(String::from)).unwrap_or_default();
        let reason = answer.map(|a| a["reason"].as_str().unwrap_or("").to_string());
        if answer.is_some_and(|a| a["type"] == "accepted") {
            self.grants.remove(&id);
            return Delivery::Accepted;
        }
        if let Some(reason) = reason.filter(|r| !crate::messenger::is_outage(r)) {
            self.grants.remove(&id);
            return Delivery::Refused(reason);
        }
        if let Some(g) = self.grants.get_mut(&id) {
            let backoff = (HUB_RETRY_INITIAL_S << g.attempts.min(6)).min(HUB_RETRY_MAX_S);
            g.attempts += 1;
            let next = now + backoff.max(answer.and_then(|a| a["retry_after"].as_i64()).unwrap_or(0));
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

    fn grant(id: &str) -> String {
        format!("e30.{}.AA", dsip_core::b64::encode(json!({"type": "grant", "id": id, "expires_at": NOW + 30}).to_string().as_bytes()))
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
        assert_eq!(o.due(NOW + 1).len(), 1);
        assert_eq!((o.due(NOW + 9).len(), o.due(NOW + 10).len()), (1, 2));
    }
}
