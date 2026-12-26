//! The bytes behind the cursors.
//!
//! Spec: M§5.4 — `items` carries what was stored; the state machine owns cursors, retention and
//! ordering, so this is only the payload side of the same records. Impl (spec-gap 59): held in memory, and each
//! item written to the service's database when it is stored or dropped (`crate::db`), never the whole set again.

use std::collections::{BTreeMap, HashMap};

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
}

/// Cursor → item, plus the KeyPackage bytes the directory serves (M§5.5).
#[derive(Debug, Default)]
pub struct Store {
    items: HashMap<String, Item>,
    /// By device and number: the one-time ones in the order they came, and [`LAST_RESORT`].
    key_packages: KeptMap<(String, i64), String>,
}

impl Store {
    /// The payloads a saved state held: `{items, key_packages, last_resort}`, the last two by device. The KeyPackages are
    /// to be saved, each by itself.
    pub fn from_saved(v: &Value) -> serde_json::Result<Store> {
        let packages: BTreeMap<String, Vec<String>> = serde_json::from_value(v["key_packages"].clone())?;
        let last: BTreeMap<String, String> = serde_json::from_value(v["last_resort"].clone())?;
        let mut store = Store { items: serde_json::from_value(v["items"].clone())?, ..Store::default() };
        for (device, list) in packages {
            store.add_key_packages(&device, list, None);
        }
        for (device, bytes) in last {
            store.add_key_packages(&device, vec![], Some(bytes));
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

    /// Add uploaded KeyPackages for a device. Returns what [`Store::take_back_key_packages`] needs.
    pub fn add_key_packages(&mut self, device: &str, packages: Vec<String>, last_resort: Option<String>) -> Added {
        let next = self.of(device).next_back().map_or(0, |((_, n), _)| n + 1);
        for (n, bytes) in packages.into_iter().enumerate() {
            self.key_packages.insert((device.to_string(), next + n as i64), bytes);
        }
        let last = last_resort.map(|lr| self.key_packages.insert((device.to_string(), LAST_RESORT), lr));
        Added { from: next, last }
    }

    /// The upload that `added` is of did not happen: the device has the KeyPackages it had.
    pub fn take_back_key_packages(&mut self, device: &str, added: Added) {
        self.key_packages.retain(|(d, n), _| d != device || *n < added.from);
        let key = (device.to_string(), LAST_RESORT);
        match added.last {
            None => {}
            Some(Some(before)) => drop(self.key_packages.insert(key, before)),
            Some(None) => drop(self.key_packages.remove(&key)),
        }
    }

    /// Keep of each device as many one-time KeyPackages as `counted` says it has, the newest.
    ///
    /// Spec: M§5.5 (a mailbox keeps at most a bounded number per device).
    /// Impl: up to 0.8.2 an upload was stored whole, whatever the machine counted of it, so a saved state may hold more than
    /// will ever be served. The newest stay: they carry the device's latest delegation, and expire last.
    pub(crate) fn keep_counted(&mut self, counted: impl Fn(&str) -> usize) {
        let mut held: BTreeMap<String, Vec<i64>> = BTreeMap::new();
        for (device, n) in self.key_packages.keys().filter(|(_, n)| *n != LAST_RESORT) {
            held.entry(device.clone()).or_default().push(*n);
        }
        for (device, numbers) in held {
            let over = numbers.len().saturating_sub(counted(&device));
            if over > 0 {
                tracing::info!("{over} KeyPackages of {device} are past what is counted and served: dropped");
            }
            for n in &numbers[..over] {
                self.key_packages.remove(&(device.clone(), *n));
            }
        }
    }

    /// Forget the KeyPackages of a device that is no longer registered.
    pub fn drop_key_packages(&mut self, device: &str) {
        self.key_packages.retain(|(d, _), _| d != device);
    }

    /// Take the bytes for a serving decision the state machine made: `one-time` consumes, `last-resort` does not.
    pub fn take_key_package(&mut self, device: &str, kind: &str) -> Option<String> {
        if kind == "one-time" {
            let first = self.key_packages.range((device.to_string(), 0)..=(device.to_string(), i64::MAX)).next()?.0.clone();
            self.key_packages.remove(&first)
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
        s.add_key_packages("d", vec!["c".into()], None);
        s.key_packages_saved();
        assert_eq!([(); 4].map(|()| s.take_key_package("d", "one-time")), [Some("a".into()), Some("b".into()), Some("c".into()), None]);
        assert_eq!(s.key_package_changes().filter(|(_, v)| v.is_none()).count(), 3);
        assert_eq!((s.take_key_package("d", "last-resort"), s.take_key_package("e", "last-resort")), (Some("last".into()), None));
        assert_eq!(s.key_package_bytes("d"), 4);
        // an upload taken back leaves what was there
        for (packages, last) in [(vec!["n".to_string()], Some("other".to_string())), (vec!["n".into()], None)] {
            let added = s.add_key_packages("d", packages.clone(), last.clone());
            s.take_back_key_packages("d", added);
            let added = s.add_key_packages("f", packages, last);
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
}
