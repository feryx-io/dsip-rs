//! A device's MLS state and its delivery state in one SQLite database.
//!
//! Spec: M§5.4 — `ack_through` covers only items a device has durably processed.
//!
//! Impl (spec-gap 44): OpenMLS writes group state through its storage provider as it processes a
//! message, and a device's ack cursor and seq positions must commit with it or not at all. Both live
//! in the same database, and [`SqliteProvider::atomically`] wraps one item's processing in a single
//! transaction; the OpenMLS SQLite provider opens no transactions of its own, so its writes join ours.
//! Group state is encoded as JSON.

use std::path::Path;
use std::cell::Cell;
use std::rc::Rc;

use openmls_rust_crypto::RustCrypto;
use openmls_sqlite_storage::{Codec, SqliteStorageProvider};
use openmls_traits::OpenMlsProvider;
use rusqlite::{Connection, OptionalExtension as _};
use serde_json::Value;

use crate::{err, MlsError};

/// The storage codec: serde JSON.
#[derive(Debug, Default)]
pub struct JsonCodec;

impl Codec for JsonCodec {
    type Error = serde_json::Error;

    fn to_vec<T: serde::Serialize>(value: &T) -> Result<Vec<u8>, Self::Error> {
        serde_json::to_vec(value)
    }

    fn from_slice<T: serde::de::DeserializeOwned>(slice: &[u8]) -> Result<T, Self::Error> {
        serde_json::from_slice(slice)
    }
}

/// The error of a transaction that SQLite ended by itself.
const ENDED: &str = "the database ended the transaction";

/// An OpenMLS provider whose storage is a SQLite file, plus a small key-value table for the
/// application's own durable state in the same database.
pub struct SqliteProvider {
    crypto: RustCrypto,
    storage: SqliteStorageProvider<JsonCodec, Rc<Connection>>,
    conn: Rc<Connection>,
    /// A transaction [`SqliteProvider::begin`] began is not ended yet.
    open: Cell<bool>,
}

/// Make the file at `path`, when there is none, and leave it to its owner alone.
#[cfg(unix)]
fn owner_only(path: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    if path == Path::new(":memory:") {
        return Ok(());
    }
    let file = std::fs::OpenOptions::new().write(true).create(true).truncate(false).mode(0o600).open(path)?;
    if file.metadata()?.permissions().mode() & 0o077 != 0 {
        file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
    }
    Ok(())
}

/// The folder's own access list decides, which in a user's profile is that user's.
#[cfg(not(unix))]
fn owner_only(_path: &Path) -> std::io::Result<()> {
    Ok(())
}

impl SqliteProvider {
    /// Open (or create) the database at `path` and run the OpenMLS migrations.
    ///
    /// Impl: it holds the device's keys and messages, so on Unix only its owner reads the file (SQLite gives its journal
    /// the same mode), and what is deleted from it is overwritten.
    pub fn open(path: &Path) -> Result<SqliteProvider, MlsError> {
        owner_only(path).map_err(err("open database"))?;
        let mut conn = Connection::open(path).map_err(err("open database"))?;
        conn.execute_batch("PRAGMA secure_delete = ON").map_err(err("secure_delete"))?;
        SqliteStorageProvider::<JsonCodec, &mut Connection>::new(&mut conn)
            .run_migrations()
            .map_err(err("openmls migrations"))?;
        conn.execute_batch("CREATE TABLE IF NOT EXISTS dsip_device_state (key TEXT PRIMARY KEY, value TEXT NOT NULL)")
            .map_err(err("state table"))?;
        let conn = Rc::new(conn);
        Ok(SqliteProvider { crypto: RustCrypto::default(), storage: SqliteStorageProvider::new(conn.clone()), conn, open: Cell::new(false) })
    }

    /// Another provider over the same open database.
    pub fn again(&self) -> SqliteProvider {
        SqliteProvider { crypto: RustCrypto::default(), storage: SqliteStorageProvider::new(self.conn.clone()), conn: self.conn.clone(), open: Cell::new(false) }
    }

    /// Begin a transaction that holds everything written until [`SqliteProvider::commit`] or [`SqliteProvider::rollback`],
    /// each [`SqliteProvider::atomically`] being a part of it.
    pub fn begin(&self) -> Result<(), MlsError> {
        self.conn.execute_batch("BEGIN IMMEDIATE").map_err(err("begin"))?;
        self.open.set(true);
        Ok(())
    }

    /// End the transaction [`SqliteProvider::begin`] began: all of it is kept, or, when this fails, none.
    pub fn commit(&self) -> Result<(), MlsError> {
        let ended = self.ended();
        self.open.set(false);
        if ended {
            return Err(MlsError(ENDED.into()));
        }
        self.conn.execute_batch("COMMIT").map_err(err("commit")).inspect_err(|_| self.undo())
    }

    /// End the transaction [`SqliteProvider::begin`] began: none of it is kept.
    pub fn rollback(&self) {
        self.open.set(false);
        self.undo();
    }

    /// SQLite ended the transaction there is by itself, as it may when the disk is full or cannot be written.
    fn ended(&self) -> bool {
        self.open.get() && self.conn.is_autocommit()
    }

    fn undo(&self) {
        if !self.conn.is_autocommit() {
            let _ = self.conn.execute_batch("ROLLBACK");
        }
    }

    /// Whether `e` is the database's failure (it is locked, the disk is full or cannot be written) and not that of what
    /// was done with it: the same may go well later.
    ///
    /// Impl: [`MlsError`] carries text, and OpenMLS hands its storage's errors on inside its own, so this reads the name
    /// `rusqlite` gives them. What SQLite would refuse again (a constraint, a value too big) is none.
    pub fn failed(&self, e: &MlsError) -> bool {
        let refused = ["ConstraintViolation", "TooBig", "TypeMismatch", "ApiMisuse", "ParameterOutOfRange"];
        e.0 == ENDED || self.ended() || (e.0.contains("SqliteFailure(") && !refused.iter().any(|r| e.0.contains(&format!("code: {r}"))))
    }

    /// Run `f` in one transaction: every MLS write and [`SqliteProvider::put_state`] inside it commits
    /// together, or, if `f` fails, none does. The caller must reload any in-memory `MlsGroup` after a
    /// failure, since OpenMLS's in-memory view may be ahead of the rolled-back database.
    ///
    /// Inside [`SqliteProvider::begin`] it is a part of that transaction: kept with it, or undone by itself.
    pub fn atomically<T>(&self, f: impl FnOnce() -> Result<T, MlsError>) -> Result<T, MlsError> {
        if !self.open.get() {
            self.conn.execute_batch("BEGIN IMMEDIATE").map_err(err("begin"))?;
            let done = f().and_then(|v| self.conn.execute_batch("COMMIT").map_err(err("commit")).map(|()| v));
            return done.inspect_err(|_| self.undo());
        }
        if self.ended() {
            return Err(MlsError(ENDED.into())); // what comes now would be kept without what came before it
        }
        self.conn.execute_batch("SAVEPOINT part").map_err(err("begin"))?;
        let done = f().and_then(|v| self.conn.execute_batch("RELEASE part").map_err(err("commit")).map(|()| v));
        done.inspect_err(|_| {
            if !self.ended() {
                let _ = self.conn.execute_batch("ROLLBACK TO part; RELEASE part");
            }
        })
    }

    /// Store an application state value under `key`.
    pub fn put_state(&self, key: &str, value: &Value) -> Result<(), MlsError> {
        self.conn
            .execute(
                "INSERT INTO dsip_device_state (key, value) VALUES (?1, ?2) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                (key, value.to_string()),
            )
            .map(|_| ())
            .map_err(err("put state"))
    }

    /// Every application state entry whose key starts with `prefix`, in key order.
    pub fn list_state(&self, prefix: &str) -> Result<Vec<(String, Value)>, MlsError> {
        let mut stmt = self.conn.prepare("SELECT key, value FROM dsip_device_state WHERE key >= ?1 ORDER BY key").map_err(err("list state"))?;
        let rows = stmt.query_map([prefix], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))).map_err(err("list state"))?;
        let mut out = vec![];
        for row in rows {
            let (k, v) = row.map_err(err("list state"))?;
            if !k.starts_with(prefix) {
                break;
            }
            out.push((k, serde_json::from_str(&v).map_err(err("state json"))?));
        }
        Ok(out)
    }

    /// The application state value under `key`, if stored.
    pub fn get_state(&self, key: &str) -> Result<Option<Value>, MlsError> {
        let text: Option<String> = self
            .conn
            .query_row("SELECT value FROM dsip_device_state WHERE key = ?1", [key], |r| r.get(0))
            .optional()
            .map_err(err("get state"))?;
        text.map(|t| serde_json::from_str(&t).map_err(err("state json"))).transpose()
    }
}

impl OpenMlsProvider for SqliteProvider {
    type CryptoProvider = RustCrypto;
    type RandProvider = RustCrypto;
    type StorageProvider = SqliteStorageProvider<JsonCodec, Rc<Connection>>;

    fn storage(&self) -> &Self::StorageProvider {
        &self.storage
    }

    fn crypto(&self) -> &Self::CryptoProvider {
        &self.crypto
    }

    fn rand(&self) -> &Self::RandProvider {
        &self.crypto
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(name: &str) -> (std::path::PathBuf, SqliteProvider) {
        let path = std::env::temp_dir().join(format!("dsip-mls-sqlite-{name}-{}.sqlite", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let p = SqliteProvider::open(&path).unwrap();
        p.conn.busy_timeout(std::time::Duration::from_millis(20)).unwrap();
        (path, p)
    }

    #[test]
    #[cfg(unix)]
    fn only_its_owner_reads_the_file_and_what_is_deleted_is_overwritten() {
        use std::os::unix::fs::PermissionsExt;
        let (path, p) = at("private");
        let mode = || std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(), 0o600);
        p.put_state("a", &serde_json::json!("a word nobody else has written")).unwrap();
        p.put_state("a", &serde_json::json!("x")).unwrap();
        drop(p);
        let bytes = std::fs::read(&path).unwrap();
        assert!(!bytes.windows(10).any(|w| w == b"a word nob"));
        // one from before is taken from the others
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        drop(SqliteProvider::open(&path).unwrap());
        assert_eq!(mode(), 0o600);
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn a_part_is_undone_by_itself_and_the_whole_with_all_its_parts() {
        let (path, p) = at("parts");
        let put = |k: &str| p.put_state(k, &serde_json::json!(1));
        p.begin().unwrap();
        p.atomically(|| put("a")).unwrap();
        let e = p.atomically(|| put("b").and_then(|()| Err::<(), _>(MlsError("no".into())))).unwrap_err();
        assert!(!p.failed(&e));
        p.commit().unwrap();
        p.begin().unwrap();
        p.atomically(|| put("c")).unwrap();
        p.rollback();
        assert_eq!(p.list_state("").unwrap().into_iter().map(|(k, _)| k).collect::<Vec<_>>(), ["a"]);
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn a_commit_that_fails_leaves_no_transaction_and_is_the_databases_failure() {
        let (path, p) = at("busy");
        p.put_state("a", &serde_json::json!(1)).unwrap();
        let other = Connection::open(&path).unwrap();
        let reading = |f: &dyn Fn() -> Result<(), MlsError>| {
            other.execute_batch("BEGIN; SELECT * FROM dsip_device_state").unwrap();
            let e = f().unwrap_err();
            assert!(p.failed(&e), "{e}");
            assert!(p.conn.is_autocommit());
            other.execute_batch("ROLLBACK").unwrap();
        };
        reading(&|| p.atomically(|| p.put_state("b", &serde_json::json!(1))));
        reading(&|| p.begin().and_then(|()| p.put_state("b", &serde_json::json!(1))).and_then(|()| p.commit()));
        p.atomically(|| p.put_state("c", &serde_json::json!(1))).unwrap();
        assert_eq!(p.get_state("b").unwrap(), None);
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn a_full_disk_is_the_databases_failure_and_a_constraint_is_not() {
        let (path, p) = at("full");
        let pages: i64 = p.conn.query_row("PRAGMA page_count", [], |r| r.get(0)).unwrap();
        p.conn.query_row(&format!("PRAGMA max_page_count = {pages}"), [], |_| Ok(())).unwrap();
        p.begin().unwrap();
        let big = serde_json::json!("x".repeat(200_000));
        let e = p.atomically(|| p.put_state("big", &big)).unwrap_err();
        assert!(p.failed(&e), "{e}");
        p.rollback();
        let e = p.conn.execute("INSERT INTO dsip_device_state (key, value) VALUES ('k', NULL)", []).map_err(err("put")).unwrap_err();
        assert!(!p.failed(&e), "{e}");
        std::fs::remove_file(path).unwrap();
    }
}
