//! The revocations a gateway holds: which waker may no longer wake which handle, and until when. They are on disk before
//! the device is answered, so a gateway that restarts refuses what it refused before.
//!
//! Spec: W§5.3 `wake-revoke` (2.0, spec-gap 243: kept until W-Registration after it came, "across a restart"), §12.9.
//! Impl: a redb file of two tables: `revoked`, by the SHA-256 of the wake key, of the handle and of the waker (zeros for
//! every waker), with the `until` of each; and `ends`, the same names by when they end, from which those that are over
//! are dropped. Every entry has the same size and names no handle and no waker.
//! Impl (the profile sets no bound): one wake key has at most [`PER_KEY`] live revocations and a gateway at most
//! [`KEPT`]. Repeating one moves its end; one for every waker of a handle takes the place of those that name one. A
//! revocation past a bound is refused (`transport.rate-limited`, with when a place comes free) and the ones held stay:
//! none is dropped before its time.

use std::path::Path;

use redb::{Database, ReadableTable, ReadableTableMetadata, TableDefinition};
use sha2::Digest as _;

use dsip_wake::Revocation;

/// How many live revocations one wake key can have. A wake key is made for one enrolment (W§3), whose handle is given to
/// a relay and a mailbox; a device that changes them more often than this within W-Registration revokes the handle for
/// every waker, which takes one place, and enrols again.
pub const PER_KEY: usize = 64;
/// How many revocations a gateway holds, of about 250 bytes each on disk.
pub const KEPT: u64 = 1_000_000;
/// How many that are over one write drops at most.
const DROPPED_AT_ONCE: usize = 10_000;
/// The part of the file held in memory.
const CACHE_BYTES: usize = 16 << 20;

/// The SHA-256 of the wake key, of the handle and of the waker.
type Name = [u8; 96];

const REVOKED: TableDefinition<&Name, i64> = TableDefinition::new("revoked");
const ENDS: TableDefinition<(i64, &Name), ()> = TableDefinition::new("ends");

/// Why the store failed. redb's errors are flattened to text: they are logged, never matched.
#[derive(Debug)]
pub struct StoreError(String);

impl std::fmt::Display for StoreError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "revocation store: {}", self.0)
    }
}

impl std::error::Error for StoreError {}

fn err(e: impl std::fmt::Display) -> StoreError {
    StoreError(e.to_string())
}

/// What became of a revocation ([`Revocations::keep`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Keeping {
    /// It is on disk.
    Kept,
    /// There is no place for it; one comes free in this many seconds.
    Full {
        /// Seconds.
        retry_after: i64,
    },
}

/// The revocations on disk ([`crate::GatewayConfig::revocations`]).
pub struct Revocations {
    db: Database,
    per_key: usize,
    kept: u64,
}

impl std::fmt::Debug for Revocations {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Revocations").finish_non_exhaustive()
    }
}

fn name(key: &str, handle: &str, waker: Option<&str>) -> Name {
    let mut n = [0u8; 96];
    n[..32].copy_from_slice(&sha2::Sha256::digest(key.as_bytes()));
    n[32..64].copy_from_slice(&sha2::Sha256::digest(handle.as_bytes()));
    if let Some(w) = waker {
        n[64..].copy_from_slice(&sha2::Sha256::digest(w.as_bytes()));
    }
    n
}

/// The first and the last name that begin with `prefix`.
fn under(prefix: &[u8]) -> (Name, Name) {
    let (mut first, mut last) = ([0u8; 96], [0xff; 96]);
    first[..prefix.len()].copy_from_slice(prefix);
    last[..prefix.len()].copy_from_slice(prefix);
    (first, last)
}

impl Revocations {
    /// Open the store at `path`, or make it when there is no such file. A file that is there and cannot be read is an
    /// error: a gateway that started without it would let through what a device ended (§12.9).
    pub fn open(path: &Path) -> Result<Revocations, StoreError> {
        let db = Database::builder().set_cache_size(CACHE_BYTES).create(path).map_err(err)?;
        let w = db.begin_write().map_err(err)?;
        w.open_table(REVOKED).map_err(err)?;
        w.open_table(ENDS).map_err(err)?;
        w.commit().map_err(err)?;
        let r = db.begin_read().map_err(err)?;
        for row in r.open_table(REVOKED).map_err(err)?.iter().map_err(err)? {
            row.map_err(err)?;
        }
        for row in r.open_table(ENDS).map_err(err)?.iter().map_err(err)? {
            row.map_err(err)?;
        }
        Ok(Revocations { db, per_key: PER_KEY, kept: KEPT })
    }

    /// How many are held, those that are over and not yet dropped included.
    pub fn held(&self) -> Result<u64, StoreError> {
        self.db.begin_read().map_err(err)?.open_table(REVOKED).map_err(err)?.len().map_err(err)
    }

    /// The `until` of the revocation held for the wake key `key`'s `handle` and exactly `waker` (`None`: every waker).
    pub fn until(&self, key: &str, handle: &str, waker: Option<&str>) -> Result<Option<i64>, StoreError> {
        let r = self.db.begin_read().map_err(err)?;
        let until = r.open_table(REVOKED).map_err(err)?.get(&name(key, handle, waker)).map_err(err)?.map(|v| v.value());
        Ok(until)
    }

    /// Keep `revocation`, which the wake key `key` sent and the gateway received at `now`, in one durable commit: once
    /// this returns [`Keeping::Kept`] it outlasts the process. Those that are over at `now` go. Blocks for a disk sync.
    ///
    /// Spec: W§5.3 (2.0, spec-gap 243).
    pub fn keep(&self, key: &str, revocation: &Revocation, now: i64) -> Result<Keeping, StoreError> {
        let this = name(key, &revocation.handle, revocation.waker.as_deref());
        let w = self.db.begin_write().map_err(err)?;
        let full = {
            let mut revoked = w.open_table(REVOKED).map_err(err)?;
            let mut ends = w.open_table(ENDS).map_err(err)?;
            let over: Vec<(i64, Name)> = ends
                .range(..(now.saturating_add(1), &[0u8; 96]))
                .map_err(err)?
                .take(DROPPED_AT_ONCE)
                .map(|row| row.map(|(k, _)| (k.value().0, *k.value().1)))
                .collect::<Result<_, _>>()
                .map_err(err)?;
            for (until, n) in &over {
                revoked.remove(n).map_err(err)?;
                ends.remove((*until, n)).map_err(err)?;
            }
            let of_key: Vec<(Name, i64)> = {
                let (first, last) = under(&this[..32]);
                let rows = revoked.range::<&Name>(&first..=&last).map_err(err)?;
                rows.map(|row| row.map(|(k, v)| (*k.value(), v.value()))).collect::<Result<_, _>>().map_err(err)?
            };
            // a clock set back does not shorten what was promised
            let held = of_key.iter().find(|(n, _)| *n == this).map(|(_, until)| *until);
            let until = held.map_or(revocation.until, |h| h.max(revocation.until));
            // one for every waker covers those of the handle that name one and end no later
            let replaced = |n: &Name, at: i64| *n == this || (revocation.waker.is_none() && n[..64] == this[..64] && at <= until);
            let (go, stay): (Vec<_>, Vec<_>) = of_key.into_iter().partition(|(n, at)| replaced(n, *at));
            for (n, at) in &go {
                revoked.remove(n).map_err(err)?;
                ends.remove((*at, n)).map_err(err)?;
            }
            let frees = if stay.len() >= self.per_key {
                stay.iter().map(|(_, at)| *at).min()
            } else if revoked.len().map_err(err)? >= self.kept {
                ends.first().map_err(err)?.map(|(k, _)| k.value().0)
            } else {
                None
            };
            if frees.is_none() {
                revoked.insert(&this, until).map_err(err)?;
                ends.insert((until, &this), ()).map_err(err)?;
            }
            frees
        };
        match full {
            Some(at) => {
                w.abort().map_err(err)?;
                Ok(Keeping::Full { retry_after: at.saturating_sub(now).max(1) })
            }
            None => {
                w.commit().map_err(err)?;
                Ok(Keeping::Kept)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Dir(std::path::PathBuf);

    impl Dir {
        fn new(tag: &str) -> Dir {
            let d = std::env::temp_dir().join(format!("dsip-push-revoked-{tag}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&d);
            std::fs::create_dir_all(&d).unwrap();
            Dir(d)
        }
        fn file(&self) -> std::path::PathBuf {
            self.0.join("revoked.redb")
        }
    }

    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn of(handle: &str, waker: Option<&str>, now: i64) -> Revocation {
        Revocation { handle: handle.into(), waker: waker.map(String::from), until: now + dsip_wake::W_REGISTRATION_S }
    }

    #[test]
    fn a_revocation_outlasts_the_process_and_ends_at_its_time() {
        let dir = Dir::new("restart");
        let life = dsip_wake::W_REGISTRATION_S;
        {
            let s = Revocations::open(&dir.file()).unwrap();
            assert_eq!(s.keep("k", &of("h", Some("relay"), 100), 100).unwrap(), Keeping::Kept);
        }
        let s = Revocations::open(&dir.file()).unwrap();
        assert_eq!(s.until("k", "h", Some("relay")).unwrap(), Some(100 + life));
        for (key, handle, waker) in [("k", "h", None), ("k", "h", Some("mailbox")), ("k", "h2", Some("relay")), ("k2", "h", Some("relay"))] {
            assert_eq!(s.until(key, handle, waker).unwrap(), None);
        }
        // a second before its end it is held; from its end the next write drops it
        s.keep("k2", &of("h2", None, 99 + life), 99 + life).unwrap();
        assert_eq!(s.held().unwrap(), 2);
        s.keep("k3", &of("h3", None, 100 + life), 100 + life).unwrap();
        assert_eq!((s.held().unwrap(), s.until("k", "h", Some("relay")).unwrap()), (2, None));
    }

    #[test]
    fn repeating_a_revocation_moves_its_end_and_takes_no_more_room() {
        let dir = Dir::new("repeat");
        let s = Revocations::open(&dir.file()).unwrap();
        for now in 0..200 {
            assert_eq!(s.keep("k", &of("h", Some("relay"), now), now).unwrap(), Keeping::Kept);
        }
        assert_eq!((s.held().unwrap(), s.until("k", "h", Some("relay")).unwrap()), (1, Some(199 + dsip_wake::W_REGISTRATION_S)));
        // a clock set back leaves the later end
        s.keep("k", &of("h", Some("relay"), 5), 5).unwrap();
        assert_eq!(s.until("k", "h", Some("relay")).unwrap(), Some(199 + dsip_wake::W_REGISTRATION_S));
    }

    #[test]
    fn a_wake_key_has_so_many_places_and_loses_none_it_holds() {
        let dir = Dir::new("bound");
        let s = Revocations::open(&dir.file()).unwrap();
        let life = dsip_wake::W_REGISTRATION_S;
        for i in 0..PER_KEY as i64 {
            assert_eq!(s.keep("k", &of("h", Some(&format!("w{i}")), i), i).unwrap(), Keeping::Kept);
        }
        let now = 1_000;
        assert_eq!(s.keep("k", &of("h", Some("one more"), now), now).unwrap(), Keeping::Full { retry_after: life - now });
        assert_eq!(s.keep("k", &of("h2", None, now), now).unwrap(), Keeping::Full { retry_after: life - now });
        assert_eq!((s.held().unwrap(), s.until("k", "h", Some("w0")).unwrap()), (PER_KEY as u64, Some(life)));
        // one it holds is repeated, another key is not concerned, and the whole handle takes the place of its wakers
        assert_eq!(s.keep("k", &of("h", Some("w0"), now), now).unwrap(), Keeping::Kept);
        assert_eq!(s.keep("k2", &of("h9", Some("w"), now), now).unwrap(), Keeping::Kept);
        assert_eq!(s.keep("k", &of("h", None, now), now).unwrap(), Keeping::Kept);
        assert_eq!((s.held().unwrap(), s.until("k", "h", None).unwrap()), (2, Some(now + life)));
        // a waker named after that ends later than the handle's: both are held
        assert_eq!(s.keep("k", &of("h", Some("w0"), now + 9), now + 9).unwrap(), Keeping::Kept);
        assert_eq!((s.held().unwrap(), s.until("k", "h", Some("w0")).unwrap()), (3, Some(now + 9 + life)));
    }

    #[test]
    fn a_full_store_refuses_and_keeps_what_it_has() {
        let dir = Dir::new("full");
        let s = Revocations { kept: 2, ..Revocations::open(&dir.file()).unwrap() };
        let life = dsip_wake::W_REGISTRATION_S;
        s.keep("k1", &of("h", None, 10), 10).unwrap();
        s.keep("k2", &of("h", None, 20), 20).unwrap();
        assert_eq!(s.keep("k3", &of("h", None, 30), 30).unwrap(), Keeping::Full { retry_after: life - 20 });
        assert_eq!(s.keep("k1", &of("h", None, 30), 30).unwrap(), Keeping::Kept);
        assert_eq!(s.keep("k3", &of("h", None, 20 + life), 20 + life).unwrap(), Keeping::Kept, "k2's is over");
    }

    #[test]
    fn a_file_that_is_not_a_store_is_an_error_and_stays_as_it_is() {
        let dir = Dir::new("unreadable");
        let junk = b"this is not a revocation store".repeat(400);
        std::fs::write(dir.file(), &junk).unwrap();
        assert!(Revocations::open(&dir.file()).is_err());
        assert_eq!(std::fs::read(dir.file()).unwrap(), junk);
    }
}
