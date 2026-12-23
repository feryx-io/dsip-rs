//! The grants this identity holds, as its mailbox is told of them: which ones the mailbox does not know, and when to
//! list them.
//!
//! Spec: M§5.7 (2.0, spec-gap 241) — the mailbox enters the answer to an entry of `introductions` itself, and "a device
//! lists every other grant it comes to hold"; M§14.1 (a grant that follows a listed one is not counted as first
//! contact); core §19.4 (a grant that follows a grant names it in `session`).
//!
//! Impl: every grant held is listed, once, also one the mailbox has entered, which "it need not": the device cannot tell
//! for certain which those are (a mailbox may have dropped the entry, or never accepted the introduction's). An id has
//! one entry however often it is listed; one listed after its follower reached the mailbox is entered anew, beside the
//! follower, for the same identity. One that a later grant held follows is not listed any more.
//!
//! Impl: a list goes in a `mailbox-config` of its own, one at a time. A mailbox from before `grants_held` refuses the
//! whole message (`schema-invalid`), and then nothing else the device configures is refused with it.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

/// How many grants one `mailbox-config` lists.
///
/// Spec: M§5.7 (2.0, spec-gap 241).
pub const GRANTS_LISTED_MAX: usize = 256;

/// How long after a mailbox refused a list the next one is sent, in seconds.
///
/// Impl: a day. A mailbox that does not take `grants_held` is sent one list a day until it is updated, and the grants
/// that follow one held are first contact there meanwhile, as they were.
pub const GRANTS_RETRY_S: i64 = 86_400;

/// The bytes of identities one list names at most, so that it stays well under the envelope cap (§13.2) when they are
/// long ones (a composite `did:key` is over 2 KB). Impl.
const LIST_BYTES: usize = 131_072;

/// One grant held.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct Entry {
    /// The identity that issued it.
    from: String,
    /// Its `valid_until`: past it the entry goes.
    until: i64,
    /// Whether the mailbox accepted the list naming it.
    known: bool,
    /// A grant that follows it is held: it is not listed any more, and not taken for a new one when it is said again.
    #[serde(default)]
    followed: bool,
}

/// The grants held, by id, and what the mailbox knows of them. Kept with the device's state.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct HeldGrants {
    #[serde(default)]
    grants: BTreeMap<String, Entry>,
    /// When the mailbox last refused a list.
    #[serde(default)]
    refused_at: Option<i64>,
}

impl HeldGrants {
    /// Hold `compact`, a signed grant `from` issued, whichever way it came. One held already is not listed again, nor is
    /// the grant that it follows. Something that is not a grant with an id is passed over: it could not be listed.
    pub fn hold(&mut self, from: &str, compact: &str) {
        let payload: Option<Value> = compact.split('.').nth(1).and_then(dsip_core::b64::decode).and_then(|b| serde_json::from_slice(&b).ok());
        let Some(p) = payload.filter(|p| p["type"] == "grant") else { return };
        let (Some(id), Some(until)) = (p["id"].as_str().and_then(dsip_core::ulid::Ulid::parse), p["valid_until"].as_i64()) else { return };
        if let Some(g) = p["session"].as_str().filter(|s| *s != id.as_str()).and_then(|s| self.grants.get_mut(s)).filter(|g| g.from == from) {
            g.followed = true;
        }
        self.grants.entry(id.as_str().to_string()).or_insert(Entry { from: from.to_string(), until, known: false, followed: false });
    }

    /// The mailbox knows none of the grants held: it lost what it held, released this identity, or is another one.
    pub fn forgotten(&mut self) {
        self.grants.values_mut().for_each(|g| g.known = false);
        self.refused_at = None;
    }

    /// The next list for the mailbox at `now`, the oldest grants first: the ids, and the `grants_held` member. `None`
    /// when it was told of every live grant held, or refused a list less than [`GRANTS_RETRY_S`] ago.
    pub fn next_list(&mut self, now: i64) -> Option<(Vec<String>, Value)> {
        self.grants.retain(|_, g| g.until > now);
        // a clock set back does not hold a list off for longer
        if self.refused_at.is_some_and(|at| (at..at + GRANTS_RETRY_S).contains(&now)) {
            return None;
        }
        let mut bytes = 0;
        let list: Vec<(&String, &Entry)> = self
            .grants
            .iter()
            .filter(|(_, g)| !g.known && !g.followed)
            .take(GRANTS_LISTED_MAX)
            .take_while(|(_, g)| {
                let first = bytes == 0;
                bytes += g.from.len();
                first || bytes <= LIST_BYTES
            })
            .collect();
        if list.is_empty() {
            return None;
        }
        let ids = list.iter().map(|(id, _)| id.to_string()).collect();
        Some((ids, list.iter().map(|(id, g)| json!({"id": id, "from": g.from})).collect()))
    }

    /// The mailbox accepted the list naming `ids`.
    pub fn listed(&mut self, ids: &[String]) {
        for id in ids {
            if let Some(g) = self.grants.get_mut(id) {
                g.known = true;
            }
        }
        self.refused_at = None;
    }

    /// The mailbox refused a list at `now`.
    pub fn refused(&mut self, now: i64) {
        self.refused_at = Some(now);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: i64 = 1_790_000_000;

    fn id(n: usize) -> String {
        let mut rand = [0; 10];
        rand[8..].copy_from_slice(&(n as u16).to_be_bytes());
        dsip_core::ulid::Ulid::from_parts(NOW as u64 * 1000, rand).as_str().to_string()
    }

    fn grant(id: &str, session: &str, until: i64) -> String {
        let p = json!({"type": "grant", "id": id, "session": session, "valid_until": until});
        format!("e30.{}.AA", dsip_core::b64::encode(p.to_string().as_bytes()))
    }

    #[test]
    fn a_long_list_is_split_and_each_part_is_listed_once() {
        let mut h = HeldGrants::default();
        for n in 0..600 {
            h.hold("did:dsip:a", &grant(&id(n), "x", NOW + 60));
        }
        let mut sizes = vec![];
        while let Some((ids, member)) = h.next_list(NOW) {
            assert_eq!(member.as_array().unwrap().len(), ids.len());
            assert_eq!(ids[0], id(sizes.iter().sum()), "the oldest first");
            sizes.push(ids.len());
            h.listed(&ids);
        }
        assert_eq!(sizes, [256, 256, 88]);
        // held again, nothing is new; expired, nothing is left even for a mailbox that lost them
        h.hold("did:dsip:a", &grant(&id(1), "x", NOW + 60));
        assert!(h.next_list(NOW).is_none());
        h.forgotten();
        assert_eq!(h.next_list(NOW).unwrap().0.len(), 256);
        assert!(h.next_list(NOW + 60).is_none());
    }

    #[test]
    fn long_identities_make_shorter_lists() {
        let mut h = HeldGrants::default();
        let long = format!("did:key:z{}", "a".repeat(50_000));
        for n in 0..5 {
            h.hold(&long, &grant(&id(n), "x", NOW + 60));
        }
        assert_eq!(h.next_list(NOW).unwrap().0.len(), 2);
    }

    #[test]
    fn a_grant_that_follows_one_held_replaces_it() {
        let mut h = HeldGrants::default();
        h.hold("did:dsip:a", &grant(&id(1), "x", NOW + 60));
        // another identity's grant naming it replaces nothing
        h.hold("did:dsip:b", &grant(&id(2), &id(1), NOW + 60));
        assert_eq!(h.next_list(NOW).unwrap().0, [id(1), id(2)]);
        h.hold("did:dsip:a", &grant(&id(3), &id(1), NOW + 60));
        assert_eq!(h.next_list(NOW).unwrap().0, [id(2), id(3)]);
        h.listed(&[id(2), id(3)]);
        assert!(h.next_list(NOW).is_none());
        // the followed ones said again, as by a calling engine that was not given the last: nothing new
        h.hold("did:dsip:a", &grant(&id(1), "x", NOW + 60));
        h.hold("did:dsip:a", &grant(&id(3), &id(1), NOW + 60));
        assert!(h.next_list(NOW).is_none());
        // not grants with an id: passed over
        for junk in ["", "a.b.c", &grant("01HZINVITEABC", "x", NOW + 60)] {
            h.hold("did:dsip:a", junk);
        }
        assert!(h.next_list(NOW).is_none());
    }

    #[test]
    fn a_refused_list_waits_a_day() {
        let mut h = HeldGrants::default();
        h.hold("did:dsip:a", &grant(&id(1), "x", NOW + 10 * GRANTS_RETRY_S));
        h.refused(NOW);
        let mut h: HeldGrants = serde_json::from_value(serde_json::to_value(&h).unwrap()).unwrap();
        assert!(h.next_list(NOW + GRANTS_RETRY_S - 1).is_none());
        assert!(h.next_list(NOW + GRANTS_RETRY_S).is_some());
        assert!(h.next_list(NOW - 1).is_some(), "a clock set back does not hold it off");
        // another mailbox is asked at once
        h.forgotten();
        assert!(h.next_list(NOW).is_some());
    }
}
