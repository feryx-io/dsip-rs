//! The bytes behind the cursors.
//!
//! Spec: M§5.4 — `items` carries what was stored; the state machine owns cursors, retention and
//! ordering, so this is only the payload side of the same records. Impl (spec-gap 59): held in memory, and each
//! item written to the service's database when it is stored or dropped (`crate::db`), never the whole set again.

use std::collections::HashMap;
use std::io::Write as _;
use std::path::Path;

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

/// Replace `path` with `bytes` so that a crash leaves either the old file or the new one: write a sibling
/// temporary file, sync it, rename it over the target, and sync the directory.
///
/// Spec: none (infrastructure).
pub fn write_atomically(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let tmp = path.with_extension("tmp");
    {
        let mut f = std::fs::File::create(&tmp)?;
        f.write_all(bytes)?;
        f.sync_all()?;
    }
    std::fs::rename(&tmp, path)?;
    if let Some(dir) = path.parent() {
        if let Ok(d) = std::fs::File::open(dir) {
            let _ = d.sync_all();
        }
    }
    Ok(())
}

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
    /// Bytes this record holds for its owner, counted against the quota (spec-gap 99): the encoded payload fields
    /// as stored.
    pub fn stored_bytes(&self) -> i64 {
        [&self.mls, &self.archive, &self.welcome, &self.sealed, &self.envelope]
            .iter()
            .map(|f| f.as_deref().map_or(0, str::len) as i64)
            .sum()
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

/// Cursor → item, plus the KeyPackage bytes the directory serves (M§5.5).
#[derive(Debug, Default, Serialize, Deserialize)]
pub struct Store {
    items: HashMap<String, Item>,
    key_packages: HashMap<String, Vec<String>>,
    last_resort: HashMap<String, String>,
}

impl Store {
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

    /// Whether an item held here names the ratchet tree `sha256` in its `ratchet_tree_blob` (M§8.4, spec-gap 211).
    pub fn names_tree(&self, sha256: &str) -> bool {
        self.items.values().any(|it| it.ratchet_tree_blob.as_ref().is_some_and(|t| t["sha256"] == sha256))
    }

    /// Forget the items whose cursor `live` no longer holds: a store loaded from a state file kept payloads its
    /// machine had dropped.
    pub fn retain(&mut self, live: impl Fn(&str) -> bool) {
        self.items.retain(|c, _| live(c));
    }

    /// The KeyPackage bytes held, by device: `{key_packages, last_resort}` (written with the owner's machine).
    pub fn key_package_value(&self) -> Value {
        json!({"key_packages": self.key_packages, "last_resort": self.last_resort})
    }

    /// Add uploaded KeyPackages for a device.
    pub fn add_key_packages(&mut self, device: &str, packages: Vec<String>, last_resort: Option<String>) {
        self.key_packages.entry(device.to_string()).or_default().extend(packages);
        if let Some(lr) = last_resort {
            self.last_resort.insert(device.to_string(), lr);
        }
    }

    /// Take the bytes for a serving decision the state machine made: `one-time` consumes, `last-resort` does not.
    pub fn take_key_package(&mut self, device: &str, kind: &str) -> Option<String> {
        if kind == "one-time" {
            self.key_packages.get_mut(device).and_then(|v| if v.is_empty() { None } else { Some(v.remove(0)) })
        } else {
            self.last_resort.get(device).cloned()
        }
    }
}
