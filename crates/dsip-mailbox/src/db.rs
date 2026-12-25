//! The mailbox service's state on disk: one SQLite database, written per change (service-nodes plan S4).
//!
//! Spec: none (infrastructure).
//! Impl (spec-gap 59): `<state>/mailbox.sqlite`. `items` has one row per stored item (owner, cursor): the mailbox
//! machine's record of it and the payload (M§5.4), the bulk of the bytes, written when the item is stored and deleted
//! when the machine drops it, and not otherwise rewritten. `seen` has the ids of the replay window (§12.9) and
//! `digests` those of the MLS messages each hub has ordered (M§9.3), a row each, added and never changed. `parts` holds
//! the rest as JSON documents, each under a key of its own: `owner/<identity>` (the mailbox machine without its items),
//! `kp/<identity>/<device>/<n>` (one KeyPackage), `hub/<group>`, `view/<group>`, `group/<group>`,
//! `fanout/<group>/<seq>` (one payload waiting for a member's mailbox), `blob/<sha256>`, `hub_refs/<identity>`,
//! `replicate/<identity>/<sha256>`, `welcome/<id>`, `revocations/<identity>`, and a few single ones (the enrolment, the
//! drop box). A save names the documents that changed and writes those (a document whose text is as last written, by its
//! SHA-256, is not written again), in one transaction with the rows. The database runs in WAL mode with
//! `synchronous = FULL`, so a deposit is acknowledged only once it is durable (M§9; spec-gap 99).
//!
//! What earlier releases wrote is read: documents that held several of the above (`fanout`, `hub_refs`, `seen`, …, and
//! an owner's KeyPackages in its own document), which the first save replaces; and `mailbox-state.json`, from before the
//! database, which a mailbox imports once.

use std::collections::HashMap;
use std::path::Path;

use rusqlite::{params, Connection, OptionalExtension};
use serde_json::{json, Map, Value};
use sha2::{Digest as _, Sha256};

/// The service's database.
pub(crate) struct Db {
    conn: Connection,
    /// Each part's digest as last written.
    written: HashMap<String, [u8; 32]>,
}

/// One item row change in a save.
pub(crate) enum Row {
    /// An item stored: its owner, cursor, order `n`, the machine's record and the payload.
    Put { owner: String, cursor: String, n: i64, record: String, item: Option<String> },
    /// An item the machine dropped.
    Delete { owner: String, cursor: String },
}

/// The digest of an MLS message a hub ordered, with the `seq` it gave and when.
///
/// Spec: M§9.3 (the same bytes are answered with the original `seq`, for `mls_retention_s` at the least).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Ordered {
    pub(crate) group: String,
    pub(crate) digest: String,
    pub(crate) seq: i64,
    pub(crate) at: i64,
}

/// What a save writes.
#[derive(Default)]
pub(crate) struct Save {
    /// The documents that changed, by key ([`Db::part`]); `None`: gone, an owner's with its items.
    pub(crate) parts: Vec<(String, Option<String>)>,
    /// The items that changed.
    pub(crate) rows: Vec<Row>,
    /// Ids newly seen, each with the time it may be forgotten.
    pub(crate) seen: Vec<(String, i64)>,
    /// Forget the seen ids whose time came before this.
    pub(crate) forget_seen: Option<i64>,
    /// Messages newly ordered.
    pub(crate) ordered: Vec<Ordered>,
    /// Forget the messages ordered before this.
    pub(crate) forget_ordered: Option<i64>,
}

impl Save {
    /// Whether it writes nothing but, perhaps, ids seen.
    pub(crate) fn only_seen(&self) -> bool {
        self.parts.is_empty() && self.rows.is_empty() && self.forget_seen.is_none() && self.ordered.is_empty() && self.forget_ordered.is_none()
    }

    /// Whether there is nothing to write.
    pub(crate) fn is_empty(&self) -> bool {
        self.only_seen() && self.seen.is_empty()
    }
}

/// How the state [`Db::load`] assembles names the documents under one prefix: `<prefix>/`, an object by the rest of the
/// key. What an earlier release kept in one document has the name without the slash.
fn split(key: &str) -> Option<(&str, &str)> {
    let at = key.find('/')?;
    Some(key.split_at(at + 1))
}

fn digest(text: &str) -> [u8; 32] {
    Sha256::digest(text.as_bytes()).into()
}

impl Db {
    /// Open (or create) the database at `path`.
    pub(crate) fn open(path: &Path) -> rusqlite::Result<Db> {
        let conn = Connection::open(path)?;
        conn.pragma_update(None, "journal_mode", "WAL")?;
        conn.pragma_update(None, "synchronous", "FULL")?;
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS parts (key TEXT PRIMARY KEY, value TEXT NOT NULL);
             CREATE TABLE IF NOT EXISTS items (owner TEXT NOT NULL, cursor TEXT NOT NULL, n INTEGER NOT NULL,
                                               record TEXT NOT NULL, item TEXT, PRIMARY KEY (owner, cursor));
             CREATE TABLE IF NOT EXISTS seen (id TEXT PRIMARY KEY, until INTEGER NOT NULL) WITHOUT ROWID;
             CREATE TABLE IF NOT EXISTS digests (grp TEXT NOT NULL, digest TEXT NOT NULL, seq INTEGER NOT NULL, at INTEGER NOT NULL,
                                                 PRIMARY KEY (grp, digest)) WITHOUT ROWID;",
        )?;
        Ok(Db { conn, written: HashMap::new() })
    }

    /// Whether the database holds no state yet.
    pub(crate) fn is_empty(&self) -> rusqlite::Result<bool> {
        Ok(self.conn.query_row("SELECT key FROM parts LIMIT 1", [], |r| r.get::<_, String>(0)).optional()?.is_none())
    }

    /// The saved state, assembled in the shape `mailbox-state.json` had (format 2), so one restore reads both: the
    /// documents that are one to a key are under `<prefix>/` ([`split`]).
    pub(crate) fn load(&mut self) -> Result<Value, String> {
        let mut v = Map::new();
        let (mut owners, mut hubs, mut views) = (Map::new(), Map::new(), Map::new());
        {
            let mut q = self.conn.prepare("SELECT key, value FROM parts").map_err(|e| e.to_string())?;
            let rows = q.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))).map_err(|e| e.to_string())?;
            for row in rows {
                let (key, text) = row.map_err(|e| e.to_string())?;
                let value: Value = serde_json::from_str(&text).map_err(|e| format!("part {key}: {e}"))?;
                self.written.insert(key.clone(), digest(&text));
                match key.split_once('/') {
                    Some(("owner", id)) => {
                        // an earlier release kept the KeyPackages here
                        let or_none = |k: &str| value.get(k).filter(|v| v.is_object()).cloned().unwrap_or(json!({}));
                        let store = json!({"items": {}, "key_packages": or_none("key_packages"), "last_resort": or_none("last_resort")});
                        let mut mailbox = value["mailbox"].clone();
                        mailbox["items"] = json!([]);
                        owners.insert(id.to_string(), json!({"mailbox": mailbox, "store": store}));
                    }
                    Some(("hub", g)) => {
                        hubs.insert(g.to_string(), value);
                    }
                    Some(("view", g)) => {
                        views.insert(g.to_string(), value);
                    }
                    _ => match split(&key) {
                        Some((prefix, rest)) => {
                            v.entry(prefix).or_insert_with(|| json!({}))[rest] = value;
                        }
                        None => {
                            v.insert(key, value);
                        }
                    },
                }
            }
        }
        // the machine lists its items in the order it stored them (`n`)
        let mut q = self.conn.prepare("SELECT owner, cursor, record, item FROM items ORDER BY owner, n").map_err(|e| e.to_string())?;
        let rows = q
            .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, String>(2)?, r.get::<_, Option<String>>(3)?)))
            .map_err(|e| e.to_string())?;
        for row in rows {
            let (owner, cursor, record, item) = row.map_err(|e| e.to_string())?;
            let Some(o) = owners.get_mut(&owner) else {
                tracing::warn!("database: item {cursor} of {owner}, who has no mailbox here: skipped");
                continue;
            };
            let record: Value = serde_json::from_str(&record).map_err(|e| format!("item {owner} {cursor}: {e}"))?;
            if let Some(a) = o["mailbox"]["items"].as_array_mut() {
                a.push(record);
            }
            if let Some(text) = item {
                o["store"]["items"][&cursor] = serde_json::from_str(&text).map_err(|e| format!("item {owner} {cursor}: {e}"))?;
            }
        }
        let mut q = self.conn.prepare("SELECT id, until FROM seen").map_err(|e| e.to_string())?;
        let seen: rusqlite::Result<Vec<Value>> =
            q.query_map([], |r| Ok(json!([r.get::<_, String>(0)?, r.get::<_, i64>(1)?]))).and_then(Iterator::collect);
        v.insert("seen/".into(), Value::Array(seen.map_err(|e| e.to_string())?));
        v.insert("format".into(), json!(2));
        v.insert("owners".into(), Value::Object(owners));
        v.insert("hubs".into(), Value::Object(hubs));
        v.insert("views".into(), Value::Object(views));
        Ok(Value::Object(v))
    }

    /// The messages hubs ordered, as saved.
    pub(crate) fn ordered(&self) -> rusqlite::Result<Vec<Ordered>> {
        let mut q = self.conn.prepare("SELECT grp, digest, seq, at FROM digests")?;
        let rows = q.query_map([], |r| Ok(Ordered { group: r.get(0)?, digest: r.get(1)?, seq: r.get(2)?, at: r.get(3)? }))?;
        rows.collect()
    }

    /// `value` as the document `key` of a [`Save`]; `None` when it is what was last written.
    pub(crate) fn part(&self, key: String, value: &Value) -> Option<(String, Option<String>)> {
        let text = value.to_string();
        (self.written.get(&key) != Some(&digest(&text))).then_some((key, Some(text)))
    }

    /// Take the document `key` for one never written, whatever it says: it is to go, or did.
    pub(crate) fn forget(&mut self, key: &str) {
        self.written.remove(key);
    }

    /// Write a save in one transaction: all of it, or nothing. Returns the messages it forgot
    /// ([`Save::forget_ordered`]).
    pub(crate) fn write(&mut self, save: &Save) -> rusqlite::Result<Vec<Ordered>> {
        let mut written = Vec::with_capacity(save.parts.len());
        let mut forgotten = vec![];
        let tx = self.conn.transaction()?;
        for (key, text) in &save.parts {
            match text {
                Some(text) => {
                    tx.prepare_cached("INSERT OR REPLACE INTO parts (key, value) VALUES (?1, ?2)")?.execute(params![key, text])?;
                    written.push((key, Some(digest(text))));
                }
                None => {
                    tx.prepare_cached("DELETE FROM parts WHERE key = ?1")?.execute(params![key])?;
                    if let Some(("owner", id)) = key.split_once('/') {
                        tx.execute("DELETE FROM items WHERE owner = ?1", params![id])?;
                    }
                    written.push((key, None));
                }
            }
        }
        for row in &save.rows {
            match row {
                Row::Put { owner, cursor, n, record, item } => {
                    tx.prepare_cached("INSERT OR REPLACE INTO items (owner, cursor, n, record, item) VALUES (?1, ?2, ?3, ?4, ?5)")?
                        .execute(params![owner, cursor, n, record, item])?;
                }
                Row::Delete { owner, cursor } => {
                    tx.prepare_cached("DELETE FROM items WHERE owner = ?1 AND cursor = ?2")?.execute(params![owner, cursor])?;
                }
            }
        }
        for (id, until) in &save.seen {
            tx.prepare_cached("INSERT OR REPLACE INTO seen (id, until) VALUES (?1, ?2)")?.execute(params![id, until])?;
        }
        if let Some(t) = save.forget_seen {
            tx.execute("DELETE FROM seen WHERE until < ?1", params![t])?;
        }
        for o in &save.ordered {
            tx.prepare_cached("INSERT OR REPLACE INTO digests (grp, digest, seq, at) VALUES (?1, ?2, ?3, ?4)")?
                .execute(params![o.group, o.digest, o.seq, o.at])?;
        }
        if let Some(t) = save.forget_ordered {
            let mut q = tx.prepare("DELETE FROM digests WHERE at < ?1 RETURNING grp, digest, seq, at")?;
            let rows = q.query_map(params![t], |r| Ok(Ordered { group: r.get(0)?, digest: r.get(1)?, seq: r.get(2)?, at: r.get(3)? }))?;
            forgotten = rows.collect::<rusqlite::Result<_>>()?;
        }
        tx.commit()?;
        for (key, d) in written {
            match d {
                Some(d) => self.written.insert(key.clone(), d),
                None => self.written.remove(key),
            };
        }
        Ok(forgotten)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use dsip_messaging::mailbox::cursor;

    fn temp(name: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("dsip-mailbox-db-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    fn put(n: i64) -> Row {
        let record = json!({"cursor": cursor(n), "n": n, "class": "application", "group": "R1JPVVA", "seq": n, "size": 1024});
        let item = json!({"class": "application", "group": "R1JPVVA", "seq": n, "mls": "A".repeat(1024)});
        Row::Put { owner: "did:key:o".into(), cursor: cursor(n), n, record: record.to_string(), item: Some(item.to_string()) }
    }

    fn save(counter: i64, rows: Vec<Row>) -> Save {
        let owner = json!({"mailbox": {"counter": counter, "items": []}});
        Save { parts: vec![("owner/did:key:o".into(), Some(owner.to_string()))], rows, seen: vec![(format!("id{counter}"), counter)], ..Save::default() }
    }

    #[test]
    fn a_save_writes_rows_and_load_gives_them_back_in_order() {
        let dir = temp("roundtrip");
        let path = dir.join("mailbox.sqlite");
        {
            let mut db = Db::open(&path).unwrap();
            assert!(db.is_empty().unwrap());
            db.write(&save(3, vec![put(3), put(1), put(2)])).unwrap();
            db.write(&save(3, vec![Row::Delete { owner: "did:key:o".into(), cursor: cursor(1) }])).unwrap();
            assert!(db.part("owner/did:key:o".into(), &json!({"mailbox": {"counter": 3, "items": []}})).is_none());
            assert!(db.part("owner/did:key:o".into(), &json!({"mailbox": {"counter": 4, "items": []}})).is_some());
            // what a save does not name stays as it is
            let kp = vec![("kp/did:key:o/did:key:d/1".to_string(), Some(json!("bytes").to_string())), ("fanout/g/7".to_string(), Some(json!({}).to_string()))];
            db.write(&Save { parts: kp, ..Save::default() }).unwrap();
            db.write(&Save { parts: vec![("fanout/g/7".into(), None)], seen: vec![("id9".into(), 9)], forget_seen: Some(5), ..Save::default() }).unwrap();
        }
        let v = Db::open(&path).unwrap().load().unwrap();
        let o = &v["owners"]["did:key:o"];
        let cursors: Vec<&str> = o["mailbox"]["items"].as_array().unwrap().iter().map(|r| r["cursor"].as_str().unwrap()).collect();
        assert_eq!(cursors, [cursor(2), cursor(3)], "in the machine's order, without the dropped one");
        assert_eq!(o["store"]["items"].as_object().unwrap().len(), 2);
        assert_eq!(o["mailbox"]["counter"], 3);
        assert_eq!(v["seen/"], json!([["id9", 9]]));
        assert_eq!((&v["kp/"], &v["fanout/"]), (&json!({"did:key:o/did:key:d/1": "bytes"}), &Value::Null));
        // an owner whose part goes takes its items with it
        let mut db = Db::open(&path).unwrap();
        db.load().unwrap();
        db.write(&Save { parts: vec![("owner/did:key:o".into(), None)], ..Save::default() }).unwrap();
        let v = Db::open(&path).unwrap().load().unwrap();
        assert!(v["owners"].as_object().unwrap().is_empty());
        let rows: i64 = db.conn.query_row("SELECT COUNT(*) FROM items", [], |r| r.get(0)).unwrap();
        assert_eq!(rows, 0);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_messages_ordered_are_kept_until_they_are_old() {
        let dir = temp("ordered");
        let mut db = Db::open(&dir.join("mailbox.sqlite")).unwrap();
        let of = |d: &str, at: i64| Ordered { group: "g".into(), digest: d.into(), seq: at, at };
        db.write(&Save { ordered: vec![of("a", 1), of("b", 2)], ..Save::default() }).unwrap();
        assert_eq!(db.write(&Save { forget_ordered: Some(2), ..Save::default() }).unwrap(), [of("a", 1)]);
        assert_eq!(db.ordered().unwrap(), [of("b", 2)]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The load measurement (service-nodes plan S4): one deposit per save, as the service saves, with a 1 KB payload,
    /// at growing numbers of items held: the cost of a save does not grow with them.
    /// `cargo test -p dsip-mailbox --release --lib store_stress -- --ignored --nocapture`.
    #[test]
    #[ignore]
    fn store_stress() {
        let dir = temp("stress");
        let mut db = Db::open(&dir.join("mailbox.sqlite")).unwrap();
        let mut n = 0;
        for target in [1_000, 10_000, 100_000] {
            let (start, from) = (std::time::Instant::now(), n);
            while n < target {
                n += 1;
                db.write(&save(n, vec![put(n)])).unwrap();
            }
            let secs = start.elapsed().as_secs_f64();
            let bytes: u64 = ["mailbox.sqlite", "mailbox.sqlite-wal"].iter().filter_map(|f| std::fs::metadata(dir.join(f)).ok()).map(|m| m.len()).sum();
            println!("{target:>7} items held: {:>6.0} deposits/s over the last {:>6}, {:>5} bytes on disk per item",
                (n - from) as f64 / secs, n - from, bytes / n as u64);
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}
