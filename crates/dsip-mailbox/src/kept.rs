//! State that says by itself which of it changed: what the service saves after a frame is what the frame changed, and
//! nothing that was changed can be left out, since there is no other way to change it.
//!
//! Spec: none (infrastructure).

use std::borrow::Borrow;
use std::collections::{BTreeMap, BTreeSet};
use std::ops::{Deref, DerefMut};

/// One value. Taking it mutably marks it changed.
#[derive(Debug, Default)]
pub(crate) struct Kept<T> {
    value: T,
    changed: bool,
    /// Changed in a way that may wait to be saved ([`Kept::later`]).
    later: bool,
}

impl<T> Kept<T> {
    /// `value`, not saved yet.
    pub(crate) fn new(value: T) -> Kept<T> {
        Kept { value, changed: true, later: false }
    }

    /// The value, for a change nobody is told of: it is saved with the next one, or soon.
    pub(crate) fn later(&mut self) -> &mut T {
        self.later = true;
        &mut self.value
    }

    /// The value, for what a restart does again by itself (a clock brought to now): nothing to save.
    pub(crate) fn quietly(&mut self) -> &mut T {
        &mut self.value
    }

    /// Whether it has to be saved now.
    pub(crate) fn changed(&self) -> bool {
        self.changed
    }

    /// Whether there is anything to save, now or later.
    pub(crate) fn unsaved(&self) -> bool {
        self.changed || self.later
    }

    /// It is saved as it is.
    pub(crate) fn saved(&mut self) {
        (self.changed, self.later) = (false, false);
    }

    /// It is to be saved, whatever changed in it.
    pub(crate) fn mark(&mut self) {
        self.changed = true;
    }
}

impl<T> Deref for Kept<T> {
    type Target = T;
    fn deref(&self) -> &T {
        &self.value
    }
}

impl<T> DerefMut for Kept<T> {
    fn deref_mut(&mut self) -> &mut T {
        self.changed = true;
        &mut self.value
    }
}

/// A map saved entry by entry. Taking an entry mutably marks that entry changed.
#[derive(Debug)]
pub(crate) struct KeptMap<K: Ord + Clone, V> {
    map: BTreeMap<K, V>,
    changed: BTreeSet<K>,
}

impl<K: Ord + Clone, V> Default for KeptMap<K, V> {
    fn default() -> KeptMap<K, V> {
        KeptMap { map: BTreeMap::new(), changed: BTreeSet::new() }
    }
}

impl<K: Ord + Clone, V> Deref for KeptMap<K, V> {
    type Target = BTreeMap<K, V>;
    fn deref(&self) -> &BTreeMap<K, V> {
        &self.map
    }
}

impl<K: Ord + Clone, V> KeptMap<K, V> {
    pub(crate) fn insert(&mut self, k: K, v: V) -> Option<V> {
        self.changed.insert(k.clone());
        self.map.insert(k, v)
    }

    /// Put in what the store has already.
    pub(crate) fn load(&mut self, k: K, v: V) {
        self.map.insert(k, v);
    }

    pub(crate) fn remove<Q: Ord + ToOwned<Owned = K> + ?Sized>(&mut self, k: &Q) -> Option<V>
    where
        K: Borrow<Q>,
    {
        let v = self.map.remove(k)?;
        self.changed.insert(k.to_owned());
        Some(v)
    }

    pub(crate) fn get_mut(&mut self, k: &K) -> Option<&mut V> {
        let v = self.map.get_mut(k)?;
        self.changed.insert(k.clone());
        Some(v)
    }

    /// The entry, for what a restart does again by itself (a clock brought to now): nothing to save.
    pub(crate) fn quietly(&mut self, k: &K) -> Option<&mut V> {
        self.map.get_mut(k)
    }

    /// `k` has to be saved.
    pub(crate) fn mark(&mut self, k: &K) {
        self.changed.insert(k.clone());
    }

    /// Keep the entries `keep` accepts.
    pub(crate) fn retain(&mut self, mut keep: impl FnMut(&K, &V) -> bool) {
        let gone: Vec<K> = self.map.iter().filter(|(k, v)| !keep(k, v)).map(|(k, _)| k.clone()).collect();
        for k in &gone {
            self.remove(k);
        }
    }

    /// The entries that changed since [`KeptMap::saved`]; `None` for one that is gone.
    pub(crate) fn changes(&self) -> impl Iterator<Item = (&K, Option<&V>)> {
        self.changed.iter().map(|k| (k, self.map.get(k)))
    }

    /// The changes are saved.
    pub(crate) fn saved(&mut self) {
        self.changed.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_is_taken_to_be_changed_is_to_be_saved_and_what_is_read_is_not() {
        let mut v = Kept::new(1);
        assert!(v.changed());
        v.saved();
        assert_eq!((*v, v.unsaved()), (1, false));
        *v.quietly() = 2;
        assert!(!v.unsaved());
        *v.later() = 3;
        assert!(v.unsaved() && !v.changed());
        *v = 4;
        assert!(v.changed());

        let mut m: KeptMap<String, i32> = KeptMap::default();
        for k in ["a", "b", "c"] {
            m.insert(k.into(), 0);
        }
        m.saved();
        assert!(m.get("a").is_some() && m.iter().count() == 3 && m.changes().next().is_none());
        *m.quietly(&"a".into()).unwrap() = 1;
        assert!(m.get_mut(&"x".into()).is_none() && m.remove("x").is_none() && m.changes().next().is_none());
        *m.get_mut(&"b".into()).unwrap() = 5;
        m.retain(|k, _| k != "c");
        assert_eq!(m.changes().collect::<Vec<_>>(), [(&"b".to_string(), Some(&5)), (&"c".to_string(), None)]);
    }
}
