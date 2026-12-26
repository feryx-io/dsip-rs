//! The bytes behind the cursors.
//!
//! Spec: M§5.4 — `items` carries what was stored; the state machine owns cursors, retention and
//! ordering, so this is only the payload side of the same records. Impl (spec-gap 59): held in memory, and each
//! item written to the service's database when it is stored or dropped (`crate::db`), never the whole set again.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::kept::KeptMap;

pub use dsip_transport::files::write_atomically;

/// One stored item, as `items` will carry it (M§5.4).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Item {
    /// Deposit class.
    pub class: String,
    /// Group id (base64url).
    pub group: String,
    /// The service that deposited it.
    pub source: String,
    /// Hub sequence, for `handshake` and `application`.
    pub seq: Option<i64>,
    /// MLS bytes (base64url), when the class carries them.
    pub mls: Option<String>,
    /// Hub reference, on a `welcome`.
    pub hub: Option<Value>,
    /// Archive bytes (base64url), on an `archive`.
    pub archive: Option<String>,
    /// Archive key id.
    pub akid: Option<String>,
    /// When it was stored.
    pub stored_at: i64,
    /// On an `introduction` or `grant` deposit: the signed core envelope, compact (spec-gap 54).
    pub envelope: Option<String>,
    /// On an `ephemeral` deposit: the sealed activity (M§11.1).
    pub sealed: Option<String>,
    /// On an `ephemeral` deposit: the originating `expires_at`, carried unchanged (M§11.2, spec-gap 49).
    pub expires_at: Option<i64>,
    /// The ciphertext manifest of blobs the content references (M§5.2, M§8.4): no keys.
    pub blobs: Option<Value>,
    /// On a commit deposit to a hub: the Welcome for the identities it adds (M§5.2).
    pub welcome: Option<String>,
    /// On a commit deposit to a hub: the grants authorizing each add (M§14.2).
    pub grants: Option<Value>,
    /// On a commit deposit to a hub: the committer's `welcome-origin`, compact, forwarded as `origin` (M§14.2).
    pub origin: Option<String>,
    /// On a commit deposit to a hub whose Welcome left its ratchet tree out, on the `welcome` forwarded from it, and
    /// on a `group-info`: where the tree is, `{uri, sha256, size}` (M§6.4; 2.0, spec-gap 209).
    #[serde(default)]
    pub ratchet_tree_blob: Option<Value>,
}

impl Item {
    /// Bytes this record holds for its owner, counted against the quota (spec-gap 99): what the deposit carried, as
    /// stored, and [`Item::OVERHEAD`].
    pub fn stored_bytes(&self) -> i64 {
        let text = [&self.mls, &self.archive, &self.akid, &self.welcome, &self.sealed, &self.envelope, &self.origin];
        let values = [&self.hub, &self.blobs, &self.grants, &self.ratchet_tree_blob];
        let text: usize = text.iter().map(|f| f.as_deref().map_or(0, str::len)).sum();
        let values: usize = values.iter().filter_map(|v| v.as_ref()).map(|v| v.to_string().len()).sum();
        Self::OVERHEAD + (text + values) as i64
    }

    /// What a record costs besides what it carries: its class, group, source and times, and the machine's own record of it.
    pub const OVERHEAD: i64 = 512;

    /// Whether it names the blob `sha256`: as its ratchet tree (M§6.4), or in its manifest (M§8.4).
    pub fn names_blob(&self, sha256: &str) -> bool {
        self.ratchet_tree_blob.as_ref().is_some_and(|t| t["sha256"] == sha256)
            || self.blobs.as_ref().and_then(Value::as_array).into_iter().flatten().any(|b| b["sha256"] == sha256)
    }

    /// The `items[]` element for this record.
    pub fn to_value(&self, cursor: &str) -> Value {
        let mut v = json!({"cursor": cursor, "stored_at": self.stored_at, "class": self.class, "source": self.source});
        if !self.group.is_empty() {
            v["group"] = json!(self.group); // first-contact items have none (spec-gap 54)
        }
        if let Some(e) = &self.envelope {
            v["envelope"] = json!(e);
        }
        for (k, opt) in [("mls", &self.mls), ("archive", &self.archive), ("akid", &self.akid)] {
            if let Some(s) = opt {
                v[k] = json!(s);
            }
        }
        if let Some(seq) = self.seq {
            v["seq"] = json!(seq);
        }
        if let Some(b) = &self.blobs {
            v["blobs"] = b.clone();
        }
        if let Some(h) = &self.hub {
            v["hub"] = h.clone();
        }
        if let Some(t) = self.ratchet_tree_blob.as_ref().filter(|_| matches!(self.class.as_str(), "welcome" | "group-info")) {
            // M§5.4 (spec-gap 209): carried unchanged, or the device has a Welcome or a GroupInfo it cannot use
            // the service names its own copy once it has replicated the tree (M§8.4, spec-gap 210)
            v["ratchet_tree_blob"] = t.clone();
        }
        v
    }

    /// Build a record from a deposit payload.
    ///
    /// Impl (spec-gap 51): an `archive` item is filed under `ref_group` and carries `ref_seq` as its `seq`,
    /// because a device needs both before it can open the record (AAD `group_id ‖ seq`, M§12.2).
    pub fn from_deposit(p: &Value, source: &str, now: i64) -> Item {
        let s = |k: &str| p.get(k).and_then(Value::as_str).map(String::from);
        let archive = p["class"] == "archive";
        Item {
            class: s("class").unwrap_or_default(),
            group: if archive { s("ref_group") } else { s("group") }.unwrap_or_default(),
            source: source.to_string(),
            seq: if archive { p["ref_seq"].as_i64() } else { p.get("seq").and_then(Value::as_i64) },
            mls: s("mls"),
            hub: p.get("hub").cloned(),
            archive: s("archive"),
            akid: s("akid"),
            stored_at: now,
            blobs: p.get("blobs").cloned(),
            sealed: s("sealed"),
            envelope: s("envelope"),
            expires_at: p["expires_at"].as_i64(),
            welcome: s("welcome"),
            grants: p.get("grants").cloned(),
            origin: None,
            ratchet_tree_blob: p.get("ratchet_tree_blob").filter(|b| b.is_object()).cloned(),
        }
    }
}

/// The number a device's last-resort KeyPackage is kept under; its one-time ones count from 0.
const LAST_RESORT: i64 = -1;

/// What an upload of KeyPackages added ([`Store::add_key_packages`]).
#[derive(Debug)]
pub struct Added {
    /// The number of the first one-time KeyPackage.
    from: i64,
    /// With a new last-resort one, the one it took the place of.
    last: Option<Option<String>>,
    /// The one-time ones that gave way to it, by number.
    displaced: Vec<(i64, String)>,
    /// When those, and the last-resort one, end.
    ends: Vec<(i64, i64)>,
}

/// Cursor → item, plus the KeyPackage bytes the directory serves (M§5.5).
#[derive(Debug, Default)]
pub struct Store {
    items: HashMap<String, Item>,
    /// By device and number: the one-time ones in the order they came, and [`LAST_RESORT`].
    key_packages: KeptMap<(String, i64), String>,
    /// When each of them ends (M§5.5; 2.0, spec-gap 260); one that is not here has no end. Not saved: it is read from the
    /// KeyPackage again.
    ends: BTreeMap<(String, i64), i64>,
}

impl Store {
    /// The payloads a saved state held: `{items, key_packages, last_resort}`, the last two by device. The KeyPackages are
    /// to be saved, each by itself.
    pub fn from_saved(v: &Value) -> serde_json::Result<Store> {
        let packages: BTreeMap<String, Vec<String>> = serde_json::from_value(v["key_packages"].clone())?;
        let last: BTreeMap<String, String> = serde_json::from_value(v["last_resort"].clone())?;
        let mut store = Store { items: serde_json::from_value(v["items"].clone())?, ..Store::default() };
        for (device, list) in packages {
            store.add_key_packages(&device, list, None, None, usize::MAX);
        }
        for (device, bytes) in last {
            store.add_key_packages(&device, vec![], Some(bytes), None, usize::MAX);
        }
        Ok(store)
    }

    /// Put in a KeyPackage as it was saved ([`Store::key_package_changes`]).
    pub(crate) fn load_key_package(&mut self, device: &str, n: i64, bytes: String) {
        self.key_packages.load((device.to_string(), n), bytes);
    }

    /// The KeyPackages that changed since [`Store::key_packages_saved`], by device and number; `None`: gone.
    pub(crate) fn key_package_changes(&self) -> impl Iterator<Item = (&(String, i64), Option<&String>)> {
        self.key_packages.changes()
    }

    /// The changes are saved.
    pub(crate) fn key_packages_saved(&mut self) {
        self.key_packages.saved();
    }

    /// Every KeyPackage held, by device and number.
    pub(crate) fn key_package_numbers(&self) -> impl Iterator<Item = &(String, i64)> {
        self.key_packages.keys()
    }

    /// Record an item under the cursor the state machine assigned.
    pub fn put(&mut self, cursor: &str, item: Item) {
        self.items.insert(cursor.to_string(), item);
    }

    /// Forget one cursor (a deposit rolled back because its state could not be saved, spec-gap 99).
    pub fn remove(&mut self, cursor: &str) {
        self.items.remove(cursor);
    }

    /// The item at a cursor.
    pub fn get(&self, cursor: &str) -> Option<&Item> {
        self.items.get(cursor)
    }

    /// Forget the items whose cursor `live` no longer holds: a store loaded from a state file kept payloads its
    /// machine had dropped.
    pub fn retain(&mut self, live: impl Fn(&str) -> bool) {
        self.items.retain(|c, _| live(c));
    }

    /// Whether an item held here names the blob `sha256`: as its ratchet tree, or in its manifest.
    pub fn names_blob(&self, sha256: &str) -> bool {
        self.items.values().any(|it| it.names_blob(sha256))
    }

    /// Bytes of the KeyPackages held for `device`.
    pub fn key_package_bytes(&self, device: &str) -> usize {
        self.of(device).map(|(_, bytes)| bytes.len()).sum()
    }

    fn of(&self, device: &str) -> impl DoubleEndedIterator<Item = (&(String, i64), &String)> {
        self.key_packages.range((device.to_string(), LAST_RESORT)..=(device.to_string(), i64::MAX))
    }

    /// Add uploaded KeyPackages for a device, which end at `until`, and keep the newest `keep` of its one-time ones.
    /// Returns what [`Store::take_back_key_packages`] needs.
    ///
    /// Spec: M§5.5 "How long a KeyPackage is kept" (2.0, spec-gap 260) — past the bound the oldest give way to the new ones.
    pub fn add_key_packages(&mut self, device: &str, packages: Vec<String>, last_resort: Option<String>, until: Option<i64>, keep: usize) -> Added {
        let from = self.of(device).next_back().map_or(0, |((_, n), _)| n + 1);
        let new = packages.into_iter().enumerate().map(|(i, bytes)| (from + i as i64, bytes));
        let last = last_resort.is_some();
        let mut added = Added { from, last: None, displaced: vec![], ends: vec![] };
        for (n, bytes) in new.chain(last_resort.map(|lr| (LAST_RESORT, lr))) {
            let key = (device.to_string(), n);
            added.ends.extend(self.ends.remove(&key).map(|t| (n, t)));
            if let Some(t) = until {
                self.ends.insert(key.clone(), t);
            }
            let before = self.key_packages.insert(key, bytes);
            if last && n == LAST_RESORT {
                added.last = Some(before);
            }
        }
        for n in self.oldest_past(device, keep) {
            let (bytes, ends) = self.remove_key_package(device, n);
            added.ends.extend(ends.map(|t| (n, t)));
            added.displaced.extend(bytes.map(|b| (n, b)));
        }
        added
    }

    /// The upload that `added` is of did not happen: the device has the KeyPackages it had.
    pub fn take_back_key_packages(&mut self, device: &str, added: Added) {
        let new: Vec<i64> = self.of(device).map(|((_, n), _)| *n).filter(|n| *n >= added.from).collect();
        for n in new {
            self.remove_key_package(device, n);
        }
        if added.last.is_some() {
            self.remove_key_package(device, LAST_RESORT);
        }
        for (n, bytes) in added.displaced.into_iter().chain(added.last.flatten().map(|b| (LAST_RESORT, b))) {
            self.key_packages.insert((device.to_string(), n), bytes);
        }
        self.ends.extend(added.ends.into_iter().map(|(n, t)| ((device.to_string(), n), t)));
    }

    fn remove_key_package(&mut self, device: &str, n: i64) -> (Option<String>, Option<i64>) {
        let key = (device.to_string(), n);
        (self.key_packages.remove(&key), self.ends.remove(&key))
    }

    /// The numbers of the one-time KeyPackages of `device` that are older than its newest `keep`.
    fn oldest_past(&self, device: &str, keep: usize) -> Vec<i64> {
        let numbers: Vec<i64> = self.of(device).map(|((_, n), _)| *n).filter(|n| *n != LAST_RESORT).collect();
        numbers[..numbers.len().saturating_sub(keep)].to_vec()
    }

    /// Forget the KeyPackages that have ended at `now`, as the machine did.
    ///
    /// Spec: M§5.5 "How long a KeyPackage is kept" (2.0, spec-gap 260).
    pub(crate) fn drop_ended_key_packages(&mut self, now: i64) {
        let ended: Vec<(String, i64)> = self.ends.iter().filter(|(_, t)| **t <= now).map(|(k, _)| k.clone()).collect();
        for (device, n) in ended {
            self.remove_key_package(&device, n);
        }
    }

    /// Keep of each device as many one-time KeyPackages as `counted` says it has, the newest, and read when each one held
    /// ends: what the machine is to count ([`dsip_messaging::mailbox::Mailbox::key_packages_held`]).
    ///
    /// Spec: M§5.5 (a mailbox keeps at most a bounded number per device).
    /// Impl: up to 0.8.2 an upload was stored whole, whatever the machine counted of it, so a saved state may hold more than
    /// will ever be served. The newest stay: they carry the device's latest delegation, and expire last.
    #[allow(clippy::type_complexity)] // by device: the end of each one-time one, and that of the last-resort one if there is one
    pub(crate) fn keep_counted(&mut self, counted: impl Fn(&str) -> usize) -> Vec<(String, Vec<Option<i64>>, Option<Option<i64>>)> {
        let devices: BTreeSet<String> = self.key_packages.keys().map(|(device, _)| device.clone()).collect();
        let mut held = vec![];
        for device in devices {
            let over = self.oldest_past(&device, counted(&device));
            if !over.is_empty() {
                tracing::info!("{} KeyPackages of {device} are past what is counted and served: dropped", over.len());
            }
            for n in over {
                self.remove_key_package(&device, n);
            }
            let ends: BTreeMap<i64, Option<i64>> = self.of(&device)
                .map(|((_, n), bytes)| (*n, dsip_core::b64::decode(bytes).and_then(|b| dsip_mls::stored_key_package_end(&b))))
                .collect();
            self.ends.extend(ends.iter().filter_map(|(n, t)| Some(((device.clone(), *n), (*t)?))));
            let last = ends.get(&LAST_RESORT).copied();
            held.push((device, ends.into_iter().filter(|(n, _)| *n != LAST_RESORT).map(|(_, t)| t).collect(), last));
        }
        held
    }

    /// Forget the KeyPackages of a device that is no longer registered.
    pub fn drop_key_packages(&mut self, device: &str) {
        self.key_packages.retain(|(d, _), _| d != device);
        self.ends.retain(|(d, _), _| d != device);
    }

    /// Take the bytes for a serving decision the state machine made: `one-time` consumes, `last-resort` does not.
    pub fn take_key_package(&mut self, device: &str, kind: &str) -> Option<String> {
        if kind == "one-time" {
            let (_, first) = self.key_packages.range((device.to_string(), 0)..=(device.to_string(), i64::MAX)).next()?.0.clone();
            self.remove_key_package(device, first).0
        } else {
            self.key_packages.get(&(device.to_string(), LAST_RESORT)).cloned()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn key_packages_are_served_in_the_order_they_came_and_each_is_saved_by_itself() {
        let of = |v: Value| Store::from_saved(&json!({"items": {}, "key_packages": v, "last_resort": {"d": "last"}})).unwrap();
        let mut s = of(json!({"d": ["a", "b"], "e": ["x"]}));
        s.add_key_packages("d", vec!["c".into()], None, None, 100);
        s.key_packages_saved();
        assert_eq!([(); 4].map(|()| s.take_key_package("d", "one-time")), [Some("a".into()), Some("b".into()), Some("c".into()), None]);
        assert_eq!(s.key_package_changes().filter(|(_, v)| v.is_none()).count(), 3);
        assert_eq!((s.take_key_package("d", "last-resort"), s.take_key_package("e", "last-resort")), (Some("last".into()), None));
        assert_eq!(s.key_package_bytes("d"), 4);
        // an upload taken back leaves what was there
        for (packages, last) in [(vec!["n".to_string()], Some("other".to_string())), (vec!["n".into()], None)] {
            let added = s.add_key_packages("d", packages.clone(), last.clone(), Some(5), 1);
            s.take_back_key_packages("d", added);
            let added = s.add_key_packages("f", packages, last, None, 1);
            s.take_back_key_packages("f", added);
        }
        assert_eq!((s.key_package_bytes("d"), s.key_package_bytes("f")), (4, 0));
        assert_eq!(s.take_key_package("d", "last-resort"), Some("last".into()));
        s.drop_key_packages("d");
        assert_eq!((s.key_package_bytes("d"), s.key_package_bytes("e")), (0, 1));
    }

    #[test]
    fn of_more_key_packages_than_are_counted_the_newest_stay() {
        let v = json!({"items": {}, "key_packages": {"d": ["a", "b", "c", "d"], "e": ["x", "y"], "f": ["z"]}, "last_resort": {"d": "last"}});
        let mut s = Store::from_saved(&v).unwrap();
        s.key_packages_saved();
        s.keep_counted(|device| match device { "d" => 2, "e" => 5, _ => 0 });
        assert_eq!(s.key_package_changes().filter(|(_, v)| v.is_none()).count(), 3, "gone from what is saved too");
        assert_eq!([(); 3].map(|()| s.take_key_package("d", "one-time")), [Some("c".into()), Some("d".into()), None]);
        assert_eq!(s.take_key_package("d", "last-resort"), Some("last".into()));
        assert_eq!((s.key_package_bytes("e"), s.key_package_bytes("f")), (2, 0));
    }

    #[test]
    fn key_packages_end_and_the_oldest_give_way() {
        let mut s = Store::default();
        let two = |a: &str, b: &str| vec![a.to_string(), b.to_string()];
        s.add_key_packages("d", two("a", "b"), Some("l".into()), Some(10), 3);
        // what gave way comes back with its end when the upload that displaced it is taken back
        let added = s.add_key_packages("d", two("c", "e"), Some("m".into()), Some(20), 3);
        assert_eq!(s.key_package_bytes("d"), 4, "three and the last-resort one");
        s.take_back_key_packages("d", added);
        s.key_packages_saved();
        s.drop_ended_key_packages(9);
        assert_eq!((s.key_package_bytes("d"), s.key_package_changes().count()), (3, 0));
        s.add_key_packages("d", two("c", "e"), None, Some(20), 3);
        s.drop_ended_key_packages(10);
        assert_eq!((s.take_key_package("d", "last-resort"), s.take_key_package("d", "one-time")), (None, Some("c".into())));
        s.drop_ended_key_packages(20);
        assert_eq!((s.key_package_bytes("d"), s.ends.len()), (0, 0));
    }
}
