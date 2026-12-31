//! The grants this identity holds, and those it gave and withdrew, as its mailbox is told of them: which ones the mailbox
//! does not know, and when to list them.
//!
//! Spec: M§5.7 (2.0, spec-gap 241) — the mailbox enters the answer to an entry of `introductions` itself, and "a device
//! lists every other grant it comes to hold"; M§14.1 (a grant that follows a listed one is not counted as first
//! contact); core §19.4 (a grant that follows a grant names it in `session`).
//!
//! Impl: every solicited grant held is listed, once, also one the mailbox has entered, which "it need not": the device cannot tell
//! for certain which those are (a mailbox may have dropped the entry, or never accepted the introduction's). An id has
//! one entry however often it is listed; one listed after its follower reached the mailbox is entered anew, beside the
//! follower, for the same identity. One that a later grant held follows is not listed any more.
//!
//! Spec: M§5.7 (2.0, spec-gap 240) — a device "SHOULD NOT list one that came unsolicited from an identity its user has not
//! dealt with [...] the list is bounded, and grants from many strangers would put the owner's contacts out of it. It lists
//! such a grant when the user does deal with that identity." Such a grant is held as any other and waits here.
//!
//! Impl: solicited is a grant that came by the calling side when this device did not hold it, or that follows a listed or
//! solicited one of the same identity. One that came through the mailbox is taken for unsolicited, whatever it names: the
//! answer to an introduction of this device's is from an identity dealt with, and the mailbox enters it itself. One in a
//! state that does not say counts as unsolicited too, unless the mailbox has it already.
//!
//! `dropped_contacts` (M§5.7) goes the same way: when the user blocks an identity the mailbox is told to drop its entries,
//! and nothing of a blocked identity is listed.
//!
//! Spec: M§5.7 `revoked_grants` — "the mailbox MUST refuse authorization by them from then on": a grant withdrawn at the
//! relay alone still admits its holder here, to the KeyPackages and into a group (M§14.2), until its `valid_until`. It is
//! said first, and a refusal of the other lists does not hold it up.
//!
//! Impl: a list goes in a `mailbox-config` of its own, one at a time. A mailbox from before `grants_held` refuses the
//! whole message (`schema-invalid`), and then nothing else the device configures is refused with it.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

/// How many grants one `mailbox-config` lists, and how many identities one drops.
///
/// Spec: M§5.7 (2.0, spec-gap 241).
pub const GRANTS_LISTED_MAX: usize = 256;

/// How long after a mailbox refused a list the next one is sent, in seconds.
///
/// Impl: a day. A mailbox that does not take `grants_held` is sent one list a day until it is updated, and the grants
/// that follow one held are first contact there meanwhile, as they were.
pub const GRANTS_RETRY_S: i64 = 86_400;

/// How long after a mailbox refused a list of withdrawn grants it is sent again, in seconds.
///
/// Impl: an hour, not a day: `revoked_grants` is as old as the message, so a refusal is of the moment.
pub const REVOKED_RETRY_S: i64 = 3_600;

/// How many identities the user has dealt with are remembered: past it the one dealt with longest ago is forgotten. The
/// grants held from it by then stay solicited. Impl.
pub const DEALT_KEPT: usize = 4_096;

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
    /// It was asked for, or the user has dealt with its issuer: it may be listed.
    #[serde(default)]
    solicited: bool,
}

/// One grant withdrawn.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct Revoked {
    /// Until when the grant would have admitted: past it the entry goes.
    until: i64,
    /// Whether the mailbox accepted the list naming it.
    known: bool,
}

/// What one `mailbox-config` says of the grants held or withdrawn.
#[derive(Debug, Clone, PartialEq)]
pub enum Told {
    /// `grants_held`, with these ids.
    Listed(Vec<String>),
    /// `dropped_contacts`: these identities.
    Dropped(Vec<String>),
    /// `revoked_grants`, with these ids.
    Revoked(Vec<String>),
}

/// The grants held, by id, and what the mailbox knows of them. Kept with the device's state.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct HeldGrants {
    #[serde(default)]
    grants: BTreeMap<String, Entry>,
    /// When the mailbox last refused a list, or a drop.
    #[serde(default)]
    refused_at: Option<i64>,
    /// The blocked identities whose entries the mailbox has dropped.
    #[serde(default)]
    dropped: BTreeSet<String>,
    /// The identities the user has dealt with, the latest last; `None` in a state from before they were kept.
    #[serde(default)]
    dealt: Option<Vec<String>>,
    /// The grants this identity withdrew, by id.
    #[serde(default)]
    revoked: BTreeMap<String, Revoked>,
    /// When the mailbox last refused a list of those.
    #[serde(default)]
    revoked_refused_at: Option<i64>,
}

/// The first of `items` that go in one message: at most [`GRANTS_LISTED_MAX`], their identities (`of`) in [`LIST_BYTES`].
fn part<T>(items: impl Iterator<Item = T>, of: impl Fn(&T) -> usize) -> Vec<T> {
    let mut bytes = 0;
    items
        .take(GRANTS_LISTED_MAX)
        .take_while(|i| {
            let first = bytes == 0;
            bytes += of(i);
            first || bytes <= LIST_BYTES
        })
        .collect()
}

impl HeldGrants {
    /// Hold `compact`, a signed grant `from` issued, whichever way it came. One held already is not listed again, nor is
    /// the grant that it follows. Something that is not a grant with an id is passed over: it could not be listed.
    /// `solicited` says that it came some other way than through the mailbox, on the calling side's word; said of one that
    /// is held already it changes nothing, since the calling side may hold what the mailbox delivered.
    /// Whether it was held already.
    pub fn hold(&mut self, from: &str, compact: &str, solicited: bool) -> bool {
        let payload: Option<Value> = compact.split('.').nth(1).and_then(dsip_core::b64::decode).and_then(|b| serde_json::from_slice(&b).ok());
        let Some(p) = payload.filter(|p| p["type"] == "grant") else { return false };
        let (Some(id), Some(until)) = (p["id"].as_str().and_then(dsip_core::ulid::Ulid::parse), p["valid_until"].as_i64()) else { return false };
        let mut solicited = solicited || self.dealt.iter().flatten().any(|d| d == from);
        if let Some(g) = p["session"].as_str().filter(|s| *s != id.as_str()).and_then(|s| self.grants.get_mut(s)).filter(|g| g.from == from) {
            g.followed = true;
            solicited |= g.solicited || g.known; // M§5.7: what an existing contact sends
        }
        if self.grants.get(id.as_str()).is_some_and(|g| g.from == from) {
            return true;
        }
        self.grants.entry(id.as_str().to_string()).or_insert(Entry { from: from.to_string(), until, known: false, followed: false, solicited });
        false
    }

    /// The user has dealt with `identity`: what is held of it, and what it sends from here on, is listed.
    ///
    /// Spec: M§5.7 (2.0, spec-gap 240).
    pub fn dealt_with(&mut self, identity: &str) {
        let dealt = self.dealt.get_or_insert_default();
        if dealt.last().is_some_and(|d| d == identity) {
            return;
        }
        dealt.retain(|d| d != identity);
        dealt.push(identity.to_string());
        dealt.drain(..dealt.len().saturating_sub(DEALT_KEPT));
        self.grants.values_mut().filter(|g| g.from == identity).for_each(|g| g.solicited = true);
    }

    /// Whether the user has dealt with `identity` ([`HeldGrants::dealt_with`]).
    pub fn has_dealt_with(&self, identity: &str) -> bool {
        self.dealt.iter().flatten().any(|d| d == identity)
    }

    /// These grants, `(id, valid_until)` each, were withdrawn by this identity: the mailbox is told of each once. One said
    /// before changes nothing; a new one goes with the next message, also when the mailbox refused the last list. What is
    /// not a grant's id is passed over, as it would have the whole list refused.
    ///
    /// Spec: M§5.7 `revoked_grants`, core §19.4.
    pub fn revoked(&mut self, grants: &[(String, i64)]) {
        for (id, until) in grants {
            if dsip_core::ulid::Ulid::parse(id).is_some() && !self.revoked.contains_key(id) {
                self.revoked.insert(id.clone(), Revoked { until: *until, known: false });
                self.revoked_refused_at = None;
            }
        }
    }

    /// The identities these grants are from, and those the user has dealt with.
    pub fn identities(&self) -> impl Iterator<Item = &String> {
        self.grants.values().map(|g| &g.from).chain(self.dealt.iter().flatten())
    }

    /// Whether the state these came from says whom the user has dealt with; asked once, when it is loaded.
    pub fn knows_dealings(&self) -> bool {
        self.dealt.is_some()
    }

    /// The user's block list went from `before` to `now`. A newly blocked identity is dropped at the mailbox with the next
    /// message, also when it refused the last one; what is still held of one no longer blocked is listed again.
    pub fn blocked(&mut self, before: &BTreeSet<String>, now: &BTreeSet<String>) {
        for identity in before.difference(now) {
            self.dropped.remove(identity);
            self.grants.values_mut().filter(|g| g.from == *identity).for_each(|g| g.known = false);
        }
        if now.difference(before).next().is_some() {
            self.refused_at = None;
        }
    }

    /// The mailbox knows none of the grants held or withdrawn: it lost what it held, released this identity, or is another one.
    pub fn forgotten(&mut self) {
        self.grants.values_mut().for_each(|g| g.known = false);
        self.dropped.clear();
        self.refused_at = None;
        self.revoked.values_mut().for_each(|g| g.known = false);
        self.revoked_refused_at = None;
    }

    /// What to tell the mailbox next at `now`, and the `mailbox-config` member that says it: first the
    /// withdrawn grants it was not told of, then the `blocked` identities it has not dropped, then the solicited grants it does not know, the oldest first, none of a blocked identity.
    /// `None` when it was told of all of them, or refused one less than [`GRANTS_RETRY_S`]
    /// ([`REVOKED_RETRY_S`] for the withdrawn) ago.
    pub fn next(&mut self, blocked: &BTreeSet<String>, now: i64) -> Option<(Told, Value)> {
        self.grants.retain(|_, g| g.until > now);
        self.revoked.retain(|_, g| g.until > now);
        // a clock set back does not hold a list off for longer
        let waits = |refused: Option<i64>, retry: i64| refused.is_some_and(|at| (at..at + retry).contains(&now));
        if !waits(self.revoked_refused_at, REVOKED_RETRY_S) {
            let ids: Vec<String> = self.revoked.iter().filter(|(_, g)| !g.known).map(|(id, _)| id.clone()).take(GRANTS_LISTED_MAX).collect();
            if !ids.is_empty() {
                let member = json!({"revoked_grants": ids});
                return Some((Told::Revoked(ids), member));
            }
        }
        if waits(self.refused_at, GRANTS_RETRY_S) {
            return None;
        }
        let drop = part(blocked.difference(&self.dropped).cloned(), String::len);
        if !drop.is_empty() {
            let member = json!({"dropped_contacts": drop});
            return Some((Told::Dropped(drop), member));
        }
        let list = part(self.grants.iter().filter(|(_, g)| g.solicited && !g.known && !g.followed && !blocked.contains(&g.from)), |(_, g)| g.from.len());
        if list.is_empty() {
            return None;
        }
        let member = json!({"grants_held": list.iter().map(|(id, g)| json!({"id": id, "from": g.from})).collect::<Vec<_>>()});
        Some((Told::Listed(list.iter().map(|(id, _)| id.to_string()).collect()), member))
    }

    /// The mailbox accepted `told`, `blocked` being the block list now: an identity unblocked since is not taken for
    /// dropped, should it be blocked again.
    pub fn accepted(&mut self, told: Told, blocked: &BTreeSet<String>) {
        match told {
            Told::Listed(ids) => {
                for id in ids {
                    if let Some(g) = self.grants.get_mut(&id) {
                        g.known = true;
                    }
                }
            }
            Told::Dropped(identities) => self.dropped.extend(identities.into_iter().filter(|i| blocked.contains(i))),
            Told::Revoked(ids) => {
                for id in ids {
                    if let Some(g) = self.revoked.get_mut(&id) {
                        g.known = true;
                    }
                }
                self.revoked_refused_at = None;
                return; // it says nothing of whether the mailbox takes the other lists
            }
        }
        self.refused_at = None;
    }

    /// The mailbox refused a list, or a drop, at `now`.
    pub fn refused(&mut self, now: i64) {
        self.refused_at = Some(now);
    }

    /// The mailbox refused a list of withdrawn grants at `now`.
    pub fn revoked_refused(&mut self, now: i64) {
        self.revoked_refused_at = Some(now);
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

    /// The next list, with nobody blocked: its ids, and the member.
    fn next_list(h: &mut HeldGrants, now: i64) -> Option<(Vec<String>, Value)> {
        match h.next(&BTreeSet::new(), now)? {
            (Told::Listed(ids), member) => Some((ids, member["grants_held"].clone())),
            other => panic!("{other:?}"),
        }
    }

    fn listed(h: &mut HeldGrants, ids: &[String]) {
        h.accepted(Told::Listed(ids.to_vec()), &BTreeSet::new());
    }

    #[test]
    fn a_blocked_identity_is_dropped_once_and_listed_again_when_unblocked() {
        let of = |ids: &[&str]| ids.iter().map(|s| s.to_string()).collect::<BTreeSet<_>>();
        let (nobody, a) = (of(&[]), of(&["did:dsip:a"]));
        let mut h = HeldGrants::default();
        assert!(!h.hold("did:dsip:a", &grant(&id(1), "x", NOW + 9 * GRANTS_RETRY_S), true));
        h.hold("did:dsip:b", &grant(&id(2), "x", NOW + 9 * GRANTS_RETRY_S), true);
        assert!(h.hold("did:dsip:a", &grant(&id(1), "x", NOW + 9 * GRANTS_RETRY_S), true), "held already");
        listed(&mut h, &[id(1), id(2)]);
        h.refused(NOW);
        // said at once, though the mailbox refused something today; a second refusal waits
        h.blocked(&nobody, &a);
        let (told, member) = h.next(&a, NOW).unwrap();
        assert_eq!(member, json!({"dropped_contacts": ["did:dsip:a"]}));
        h.refused(NOW);
        assert!(h.next(&a, NOW + 1).is_none());
        assert_eq!(h.next(&a, NOW + GRANTS_RETRY_S).unwrap().0, told);
        h.accepted(told.clone(), &a);
        // what it sends while blocked is not listed, nor is anything of it at a mailbox that lost its state
        h.hold("did:dsip:a", &grant(&id(3), &id(1), NOW + 9 * GRANTS_RETRY_S), true);
        let mut h: HeldGrants = serde_json::from_value(serde_json::to_value(&h).unwrap()).unwrap();
        assert!(h.next(&a, NOW).is_none());
        h.forgotten();
        assert_eq!(h.next(&a, NOW).unwrap().0, told);
        h.accepted(told.clone(), &a);
        assert_eq!(h.next(&a, NOW).unwrap().0, Told::Listed(vec![id(2)]));
        listed(&mut h, &[id(2)]);
        // unblocked while a list or a drop is on its way: listed, and dropped again when blocked again
        h.blocked(&a, &nobody);
        h.accepted(told.clone(), &nobody);
        assert_eq!(next_list(&mut h, NOW).unwrap().0, [id(3)]);
        listed(&mut h, &[id(3)]);
        h.blocked(&nobody, &a);
        assert_eq!(h.next(&a, NOW).unwrap().0, told);
    }

    #[test]
    fn a_withdrawn_grant_is_said_first_and_once_whatever_else_was_refused() {
        let nobody = BTreeSet::new();
        let mut h = HeldGrants::default();
        h.hold("did:dsip:a", &grant(&id(1), "x", NOW + 9 * GRANTS_RETRY_S), true);
        h.refused(NOW);
        let withdrawn = [(id(5), NOW + 7_200), (id(6), NOW + 9 * GRANTS_RETRY_S), ("01HZINVITEABC".to_string(), NOW + 7_200)];
        h.revoked(&withdrawn);
        let (told, member) = h.next(&nobody, NOW).unwrap();
        assert_eq!(member, json!({"revoked_grants": [id(5), id(6)]}));
        // refused: again in an hour, or with the next one withdrawn; the same ones said again wait
        h.revoked_refused(NOW);
        h.revoked(&withdrawn);
        let mut h: HeldGrants = serde_json::from_value(serde_json::to_value(&h).unwrap()).unwrap();
        assert!(h.next(&nobody, NOW + REVOKED_RETRY_S - 1).is_none());
        assert_eq!(h.next(&nobody, NOW + REVOKED_RETRY_S).unwrap().0, told);
        h.revoked(&[(id(7), NOW + 7_200)]);
        let (told, _) = h.next(&nobody, NOW).unwrap();
        assert_eq!(told, Told::Revoked(vec![id(5), id(6), id(7)]));
        h.accepted(told, &nobody);
        h.revoked(&withdrawn);
        assert!(h.next(&nobody, NOW).is_none(), "said once; the other list still waits for its day");
        assert_eq!(next_list(&mut h, NOW + GRANTS_RETRY_S).unwrap().0, [id(1)]);
        // a mailbox that lost its state is told again, of those that would still admit
        h.forgotten();
        assert_eq!(h.next(&nobody, NOW + 7_200).unwrap().0, Told::Revoked(vec![id(6)]));
    }

    #[test]
    fn a_long_list_is_split_and_each_part_is_listed_once() {
        let mut h = HeldGrants::default();
        for n in 0..600 {
            h.hold("did:dsip:a", &grant(&id(n), "x", NOW + 60), true);
        }
        let mut sizes = vec![];
        while let Some((ids, member)) = next_list(&mut h, NOW) {
            assert_eq!(member.as_array().unwrap().len(), ids.len());
            assert_eq!(ids[0], id(sizes.iter().sum()), "the oldest first");
            sizes.push(ids.len());
            listed(&mut h, &ids);
        }
        assert_eq!(sizes, [256, 256, 88]);
        // held again, nothing is new; expired, nothing is left even for a mailbox that lost them
        h.hold("did:dsip:a", &grant(&id(1), "x", NOW + 60), true);
        assert!(next_list(&mut h, NOW).is_none());
        h.forgotten();
        assert_eq!(next_list(&mut h, NOW).unwrap().0.len(), 256);
        assert!(next_list(&mut h, NOW + 60).is_none());
    }

    #[test]
    fn long_identities_make_shorter_lists() {
        let mut h = HeldGrants::default();
        let long = format!("did:key:z{}", "a".repeat(50_000));
        for n in 0..5 {
            h.hold(&long, &grant(&id(n), "x", NOW + 60), true);
        }
        assert_eq!(next_list(&mut h, NOW).unwrap().0.len(), 2);
    }

    #[test]
    fn a_grant_that_follows_one_held_replaces_it() {
        let mut h = HeldGrants::default();
        h.hold("did:dsip:a", &grant(&id(1), "x", NOW + 60), true);
        // another identity's grant naming it replaces nothing
        h.hold("did:dsip:b", &grant(&id(2), &id(1), NOW + 60), true);
        assert_eq!(next_list(&mut h, NOW).unwrap().0, [id(1), id(2)]);
        h.hold("did:dsip:a", &grant(&id(3), &id(1), NOW + 60), true);
        assert_eq!(next_list(&mut h, NOW).unwrap().0, [id(2), id(3)]);
        listed(&mut h, &[id(2), id(3)]);
        assert!(next_list(&mut h, NOW).is_none());
        // the followed ones said again, as by a calling engine that was not given the last: nothing new
        h.hold("did:dsip:a", &grant(&id(1), "x", NOW + 60), true);
        h.hold("did:dsip:a", &grant(&id(3), &id(1), NOW + 60), true);
        assert!(next_list(&mut h, NOW).is_none());
        // not grants with an id: passed over
        for junk in ["", "a.b.c", &grant("01HZINVITEABC", "x", NOW + 60)] {
            h.hold("did:dsip:a", junk, true);
        }
        assert!(next_list(&mut h, NOW).is_none());
    }

    #[test]
    fn a_refused_list_waits_a_day() {
        let mut h = HeldGrants::default();
        h.hold("did:dsip:a", &grant(&id(1), "x", NOW + 10 * GRANTS_RETRY_S), true);
        h.refused(NOW);
        let mut h: HeldGrants = serde_json::from_value(serde_json::to_value(&h).unwrap()).unwrap();
        assert!(next_list(&mut h, NOW + GRANTS_RETRY_S - 1).is_none());
        assert!(next_list(&mut h, NOW + GRANTS_RETRY_S).is_some());
        assert!(next_list(&mut h, NOW - 1).is_some(), "a clock set back does not hold it off");
        // another mailbox is asked at once
        h.forgotten();
        assert!(next_list(&mut h, NOW).is_some());
    }

    #[test]
    fn a_strangers_grant_waits_until_the_user_deals_with_them() {
        let mut h = HeldGrants::default();
        for n in 0..600 {
            h.hold(&format!("did:dsip:s{n}"), &grant(&id(n), "x", NOW + 60), false);
        }
        h.hold("did:dsip:contact", &grant(&id(700), "x", NOW + 60), true);
        assert_eq!(next_list(&mut h, NOW).unwrap().0, [id(700)]);
        listed(&mut h, &[id(700)]);
        // what the calling side holds too is no more solicited for that; what follows a contact's is
        assert!(h.hold("did:dsip:s1", &grant(&id(1), "x", NOW + 60), true));
        h.hold("did:dsip:s1", &grant(&id(701), &id(1), NOW + 60), false);
        h.hold("did:dsip:s1", &grant(&id(702), &id(700), NOW + 60), false);
        h.hold("did:dsip:contact", &grant(&id(703), &id(700), NOW + 60), false);
        assert_eq!(next_list(&mut h, NOW).unwrap().0, [id(703)]);
        // dealt with: what is held, and what comes later, across a restart
        h.dealt_with("did:dsip:s2");
        let mut h: HeldGrants = serde_json::from_value(serde_json::to_value(&h).unwrap()).unwrap();
        assert!(h.knows_dealings());
        h.hold("did:dsip:s2", &grant(&id(704), "y", NOW + 60), false);
        assert_eq!(next_list(&mut h, NOW).unwrap().0, [id(2), id(703), id(704)]);
        // a mailbox that lost its list is told of these and no others
        h.forgotten();
        assert_eq!(next_list(&mut h, NOW).unwrap().0, [id(2), id(703), id(704)]);
        for n in 0..DEALT_KEPT + 5 {
            h.dealt_with(&format!("did:dsip:d{n}"));
        }
        assert_eq!(h.dealt.as_ref().unwrap().len(), DEALT_KEPT);
    }

    #[test]
    fn what_a_state_from_before_had_listed_stays_listed_and_the_rest_waits() {
        let mut h = HeldGrants::default();
        h.hold("did:dsip:a", &grant(&id(1), "x", NOW + 60), true);
        h.hold("did:dsip:b", &grant(&id(2), "x", NOW + 60), true);
        listed(&mut h, &[id(1)]);
        let mut v = serde_json::to_value(&h).unwrap();
        v.as_object_mut().unwrap().remove("dealt");
        for g in v["grants"].as_object_mut().unwrap().values_mut() {
            g.as_object_mut().unwrap().remove("solicited");
        }
        let mut h: HeldGrants = serde_json::from_value(v).unwrap();
        assert!(!h.knows_dealings() && next_list(&mut h, NOW).is_none());
        // the listed one's follower is a contact's
        h.hold("did:dsip:a", &grant(&id(3), &id(1), NOW + 60), false);
        assert_eq!(next_list(&mut h, NOW).unwrap().0, [id(3)]);
        h.dealt_with("did:dsip:b");
        assert_eq!(next_list(&mut h, NOW).unwrap().0, [id(2), id(3)]);
    }
}
