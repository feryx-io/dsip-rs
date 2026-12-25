//! The groups this service is the hub of: whom each is hosted for, and the payloads that wait for the members' mailboxes.
//!
//! Spec: M§6.5 (rule 5: a payload is held until every member's mailbox has it, `mls_retention_s` at the longest), M§4.4
//! (what is held for an identity is bounded).
//! Impl: the profile gives a quota for an identity's mailbox and none for a hub. A payload a hub holds is nobody's item yet,
//! so it is counted by itself: for the group, and for the identity the group is hosted for, the one whose device brought
//! it here ([`super::MailboxConfig::hub_quota_bytes`], [`super::MailboxConfig::hub_group_bytes`]).

use std::collections::{BTreeSet, HashMap, HashSet};

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::kept::KeptMap;
use crate::store::Item;

/// The key of a group's latest GroupInfo among its payloads, which has no `seq`.
pub(super) const LATEST: i64 = -1;
/// The key of an `ephemeral` payload, held only while it is handed on (M§11.2: never stored).
pub(super) const PASSING: i64 = -2;

/// A group hosted here.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(super) struct Hosted {
    /// Its `dsip_conversation`: the kind, and the hub reference welcomes carry.
    pub(super) conversation: Value,
    /// The identity it is hosted for. `None`: of a state from before this was kept, a group with no member served here.
    #[serde(rename = "for")]
    pub(super) owner: Option<String>,
}

/// What an identity has here as the one groups are hosted for.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(super) struct Used {
    pub(super) groups: usize,
    /// Groups that are over ([`Hosting::end`]), not among `groups`.
    pub(super) over: usize,
    pub(super) bytes: i64,
}

/// The groups, and the payloads by group and `seq`.
#[derive(Debug, Default)]
pub(super) struct Hosting {
    pub(super) groups: KeptMap<String, Hosted>,
    items: KeptMap<(String, i64), Item>,
    /// Bytes of payloads, by group.
    bytes: HashMap<String, i64>,
    by_owner: HashMap<String, Used>,
    over: HashSet<String>,
}

impl Hosting {
    /// Host `group`, or take what is said of it now in place of what was.
    pub(super) fn host(&mut self, group: &str, hosted: Hosted) {
        self.count_group(group, -1);
        self.over.remove(group);
        self.groups.insert(group.to_string(), hosted);
        self.count_group(group, 1);
    }

    /// Put in a group as it was saved.
    pub(super) fn load(&mut self, group: &str, hosted: Hosted) {
        self.groups.load(group.to_string(), hosted);
        self.count_group(group, 1);
    }

    pub(super) fn unhost(&mut self, group: &str) {
        self.count_group(group, -1);
        self.over.remove(group);
        self.groups.remove(group);
    }

    /// `group` is over here: it moved away or has no members, and nothing of it waits for anyone. It no longer counts among
    /// the groups of whom it is hosted for, and its latest GroupInfo goes, which only members are given. That it was here
    /// stays known: a deposit for one that moved is refused, and it may come back (M§7.4).
    pub(super) fn end(&mut self, group: &str) {
        if self.groups.contains_key(group) && !self.over.contains(group) {
            self.remove(group, LATEST);
            self.count_group(group, -1);
            self.over.insert(group.to_string());
            self.count_group(group, 1);
        }
    }

    fn count_group(&mut self, group: &str, by: i64) {
        let Some(owner) = self.groups.get(group).and_then(|h| h.owner.clone()) else { return };
        let bytes = self.group_bytes(group);
        let used = self.by_owner.entry(owner.clone()).or_default();
        let of = if self.over.contains(group) { &mut used.over } else { &mut used.groups };
        *of = of.saturating_add_signed(by as isize);
        used.bytes += by * bytes;
        if used.groups + used.over == 0 {
            self.by_owner.remove(&owner);
        }
    }

    fn count_bytes(&mut self, group: &str, by: i64) {
        let of = self.bytes.entry(group.to_string()).or_default();
        *of += by;
        if *of == 0 {
            self.bytes.remove(group);
        }
        if let Some(owner) = self.groups.get(group).and_then(|h| h.owner.as_ref()) {
            if let Some(used) = self.by_owner.get_mut(owner) {
                used.bytes += by;
            }
        }
    }

    pub(super) fn conversation(&self, group: &str) -> Option<&Value> {
        self.groups.get(group).map(|h| &h.conversation)
    }

    /// What is hosted for `identity`.
    pub(super) fn used(&self, identity: &str) -> Used {
        self.by_owner.get(identity).copied().unwrap_or_default()
    }

    /// Bytes of the payloads that wait in `group`.
    pub(super) fn group_bytes(&self, group: &str) -> i64 {
        self.bytes.get(group).copied().unwrap_or(0)
    }

    /// Bytes of every payload that waits.
    pub(super) fn total_bytes(&self) -> i64 {
        self.bytes.values().sum()
    }

    /// How many payloads wait.
    pub(super) fn len(&self) -> usize {
        self.items.len()
    }

    pub(super) fn get(&self, group: &str, seq: i64) -> Option<&Item> {
        self.items.get(&(group.to_string(), seq))
    }

    pub(super) fn insert(&mut self, group: &str, seq: i64, item: Item) {
        self.remove(group, seq);
        self.count_bytes(group, item.stored_bytes());
        if seq == PASSING {
            self.items.load((group.to_string(), seq), item);
        } else {
            self.items.insert((group.to_string(), seq), item);
        }
    }

    /// Put in a payload as it was saved.
    pub(super) fn load_item(&mut self, group: &str, seq: i64, item: Item) {
        self.count_bytes(group, item.stored_bytes());
        self.items.load((group.to_string(), seq), item);
    }

    pub(super) fn remove(&mut self, group: &str, seq: i64) {
        if let Some(item) = self.items.remove(&(group.to_string(), seq)) {
            self.count_bytes(group, -item.stored_bytes());
        }
    }

    /// Forget the payloads of `group` whose `seq` is queued for nobody.
    pub(super) fn keep_queued(&mut self, group: &str, queued: &BTreeSet<i64>) {
        let of = (group.to_string(), PASSING)..=(group.to_string(), i64::MAX);
        let gone: Vec<i64> = self.items.range(of).map(|((_, seq), _)| *seq).filter(|seq| *seq != LATEST && !queued.contains(seq)).collect();
        for seq in gone {
            self.remove(group, seq);
        }
    }

    /// Whether a payload that waits names the blob `sha256`.
    pub(super) fn names_blob(&self, sha256: &str) -> bool {
        self.items.values().any(|it| it.names_blob(sha256))
    }

    /// The payloads that changed since [`Hosting::saved`]; `None`: gone.
    pub(super) fn changes(&self) -> impl Iterator<Item = (&(String, i64), Option<&Item>)> {
        self.items.changes().filter(|((_, seq), _)| *seq != PASSING)
    }

    pub(super) fn saved(&mut self) {
        self.groups.saved();
        self.items.saved();
    }

    /// Every group and payload is to be saved: a state an earlier release wrote.
    pub(super) fn all_changed(&mut self) {
        for g in self.groups.keys().cloned().collect::<Vec<_>>() {
            self.groups.mark(&g);
        }
        for k in self.items.keys().cloned().collect::<Vec<_>>() {
            self.items.mark(&k);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn what_waits_is_counted_for_its_group_and_for_whom_the_group_is_hosted() {
        let item = |n: usize| Item::from_deposit(&json!({"class": "application", "mls": "x".repeat(n)}), "", 0);
        let base = item(0).stored_bytes();
        let hosted = |of: &str| Hosted { conversation: json!({}), owner: Some(of.into()) };
        let mut h = Hosting::default();
        for (g, of) in [("g1", "a"), ("g2", "a"), ("g3", "b")] {
            h.host(g, hosted(of));
            h.insert(g, 1, item(100));
        }
        h.insert("g1", 2, item(50));
        h.insert("g1", LATEST, item(10));
        h.insert("g1", LATEST, item(20)); // in place of the one before
        assert_eq!(h.group_bytes("g1"), 170 + 3 * base);
        assert_eq!(h.used("a"), Used { groups: 2, over: 0, bytes: 270 + 4 * base });
        h.keep_queued("g1", &BTreeSet::from([2]));
        assert_eq!((h.group_bytes("g1"), h.get("g1", 1).is_none(), h.get("g1", LATEST).is_some()), (70 + 2 * base, true, true));
        h.host("g1", hosted("b"));
        assert_eq!((h.used("a").groups, h.used("b")), (1, Used { groups: 2, over: 0, bytes: 170 + 3 * base }));
        h.unhost("g2");
        assert_eq!(h.used("a"), Used::default());
        // one that is over counts by itself, until it is hosted again
        h.insert("g3", LATEST, item(10));
        h.remove("g3", 1);
        h.end("g3");
        h.end("g3");
        assert_eq!((h.used("b"), h.group_bytes("g3")), (Used { groups: 1, over: 1, bytes: 70 + 2 * base }, 0));
        h.host("g3", hosted("b"));
        assert_eq!((h.used("b").groups, h.used("b").over), (2, 0));
        // one that only passes is not to be saved
        h.saved();
        h.insert("g1", PASSING, item(5));
        assert_eq!(h.changes().count(), 0);
    }
}
