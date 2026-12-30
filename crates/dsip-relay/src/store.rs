//! What the relay keeps on disk: its store-and-forward queue, so a restarted relay delivers what it held (service-nodes
//! plan S3), and what it holds in order to refuse something later.
//!
//! Spec: §13.3 (envelopes for a known, offline recipient are held until `min(expires_at, offline_retention_s)`; the
//! relay advertises `offline_retention_s`, and a queue lost on a restart would break that for every envelope in it).
//! Impl: a redb file. Two tables: `queue`, keyed by (recipient, arrival), holding the tracker's [`Queued`] entry and
//! the exact frame received (§10.2: forwarded as received, never re-serialized); and `known`, the recipients the
//! relay knows ([`Known`]), so a restart does not turn a known, offline recipient into an unknown one (§13.2
//! `transport.unknown-recipient`). Of the queues only those that changed are rewritten, and the known table by
//! difference; every write commits durably, since an envelope the relay accepted is one it promised to hold. The relay
//! groups the changes of the steps taken while a commit is under way into the next.
//!
//! §12.9 "What survives a restart" (2.0, spec-gap 235) adds these tables: `seen`, the ids tracked for replay, by when
//! each may be forgotten; `intro_rate`, the first-contact rate window (§19.4); `authority`, what the presence and
//! broadcast authority keeps ([`AuthorityRow`]); and `clock`, when the relay last said it was running, from which the
//! end of a binding that was live at the stop is taken (§13.3). A fifth,
//! `revocations`, has the `delegation-revocation` records held of each subject (§7.4). Every row has an end, and goes
//! with it.
//! Impl (DSIP spec-gap 235): a release that does not know these tables opens the file and leaves them alone; a later
//! one drops the rows whose time has passed meanwhile. A file without them opens with the tables empty.

use std::collections::{BTreeMap, HashMap};
use std::path::Path;
use std::sync::Mutex;

use redb::{Database, ReadableTable, ReadableTableMetadata, TableDefinition};
use serde::{Deserialize, Serialize};

use dsip_broadcast::authority::{Kept, KeptKey};
use dsip_core::envelope::Envelope;
use dsip_session::fork::{Known, Queued};

const QUEUE: TableDefinition<(&str, u64), &[u8]> = TableDefinition::new("queue");
const KNOWN: TableDefinition<&str, &[u8]> = TableDefinition::new("known");
const SEEN: TableDefinition<(i64, &str), ()> = TableDefinition::new("seen");
const INTRO_RATE: TableDefinition<&str, &[u8]> = TableDefinition::new("intro_rate");
const AUTHORITY: TableDefinition<&str, &[u8]> = TableDefinition::new("authority");
const REVOCATIONS: TableDefinition<&str, &[u8]> = TableDefinition::new("revocations");
const CLOCK: TableDefinition<&str, i64> = TableDefinition::new("clock");
const RUNNING: &str = "running";

/// How many replay ids the store keeps; past it the ones that would be forgotten first go. A relay that commits every
/// id takes far fewer than this in the 300 s window; the rest are introductions, tracked until they expire, which the
/// recipient's own deduplication also covers (§19.4).
pub const SEEN_KEPT: u64 = 1_000_000;

/// How many rows of the authority the store keeps; past it new ones are refused a place and logged.
pub const AUTHORITY_KEPT: u64 = 500_000;

/// Why the queue store failed. redb's errors are flattened to text: they are logged, never matched.
#[derive(Debug, thiserror::Error)]
#[error("relay queue store: {0}")]
pub struct StoreError(String);

impl From<tokio::task::JoinError> for StoreError {
    fn from(e: tokio::task::JoinError) -> StoreError {
        err(e)
    }
}

fn err(e: impl std::fmt::Display) -> StoreError {
    StoreError(e.to_string())
}

#[derive(Serialize, Deserialize)]
struct Entry {
    queued: Queued,
    frame: String,
}

/// What the store held when it was opened: the queues, the frames they deliver (by envelope id, with their
/// deadlines) and the known recipients.
#[derive(Debug, Default)]
pub struct Loaded {
    /// Queued envelopes by recipient.
    pub inbox: BTreeMap<String, Vec<Queued>>,
    /// The frame of each queued envelope, by envelope id, with its deadline.
    pub frames: HashMap<String, (String, i64)>,
    /// The recipients the relay knew.
    pub known: Vec<Known>,
    /// The replay ids, each with when it may be forgotten (§12.9).
    pub seen: Vec<(String, i64)>,
    /// The first-contact rate window (§19.4): key → the times of recent introductions.
    pub intro_rate: HashMap<String, Vec<i64>>,
    /// What the authority kept (§12.9).
    pub authority: Vec<AuthorityRow>,
    /// The `delegation-revocation` records held, by subject (§7.4).
    pub revocations: Vec<(String, Vec<Envelope>)>,
    /// When the relay last said it was running ([`Batch::running`]).
    pub running: Option<i64>,
}

/// One thing the authority keeps, with the signed frames its notifies carry for it (P§3, §22.3).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthorityRow {
    /// What the authority holds.
    pub kept: Kept,
    /// The signed `presence` or `publish` it came in.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub frame: Option<String>,
    /// The signed `provenance` statements about a publication.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub statements: Vec<String>,
}

/// What the relay's steps changed since the last write, written in one durable commit ([`QueueStore::write`]).
#[derive(Debug, Default)]
pub struct Batch<'a> {
    /// Each recipient whose queue changed, with its whole queue as the tracker now holds it; an absent or empty one is
    /// deleted.
    pub queues: Vec<(&'a str, Option<&'a Vec<Queued>>)>,
    /// The known recipients, when they may have changed.
    pub known: Option<&'a BTreeMap<String, Known>>,
    /// Replay ids recorded, each with when it may be forgotten.
    pub seen: &'a [(String, i64)],
    /// First-contact keys whose times changed; `None`: none is inside the window.
    pub intro_rate: Vec<(&'a str, Option<&'a Vec<i64>>)>,
    /// What the authority holds anew or no longer holds.
    pub authority: Vec<(&'a KeptKey, Option<AuthorityRow>)>,
    /// Each subject whose revocations changed, with all that are held of it; with none its row goes.
    pub revocations: Vec<(&'a str, &'a [Envelope])>,
    /// The relay is running at this instant: also drops the replay ids whose time has passed.
    pub running: Option<i64>,
}

/// The row a [`KeptKey`] names.
fn row(key: &KeptKey) -> Result<String, StoreError> {
    serde_json::to_string(&match key {
        KeptKey::Revocation(identity, grant) => vec!["revocation", identity, grant],
        KeptKey::Accepted(device, audience, false) => vec!["accepted", device, audience],
        KeptKey::Accepted(device, audience, true) => vec!["accepted-resting", device, audience],
        KeptKey::Record(subject, device, audience) => vec!["record", subject, device, audience],
        KeptKey::Resting(subject, device, audience) => vec!["resting", subject, device, audience],
        KeptKey::Publication(stream) => vec!["publication", stream],
    })
    .map_err(err)
}

/// The relay's queue on disk ([`crate::RelayConfig::queue_store`]).
pub struct QueueStore {
    db: Database,
    /// The known table as last written, to write only what changed.
    known: Mutex<BTreeMap<String, Known>>,
    /// Added to every write, to measure and test with a slow disk.
    #[cfg(test)]
    slowed: std::time::Duration,
    /// How many commits it made.
    #[cfg(test)]
    commits: std::sync::atomic::AtomicUsize,
}

impl std::fmt::Debug for QueueStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("QueueStore").finish_non_exhaustive()
    }
}

impl QueueStore {
    /// Open (or create) the store at `path`.
    pub fn open(path: &Path) -> Result<QueueStore, StoreError> {
        QueueStore::over(Database::create(path).map_err(err)?)
    }

    /// The store in `db`, with the tables a file does not have yet.
    pub(crate) fn over(db: Database) -> Result<QueueStore, StoreError> {
        let w = db.begin_write().map_err(err)?;
        w.open_table(QUEUE).map_err(err)?;
        w.open_table(KNOWN).map_err(err)?;
        w.open_table(SEEN).map_err(err)?;
        w.open_table(INTRO_RATE).map_err(err)?;
        w.open_table(AUTHORITY).map_err(err)?;
        w.open_table(REVOCATIONS).map_err(err)?;
        w.open_table(CLOCK).map_err(err)?;
        w.commit().map_err(err)?;
        Ok(QueueStore {
            db,
            known: Mutex::new(BTreeMap::new()),
            #[cfg(test)]
            slowed: std::time::Duration::ZERO,
            #[cfg(test)]
            commits: Default::default(),
        })
    }

    /// The same store on a disk whose commits take `by` longer.
    #[cfg(test)]
    pub(crate) fn slowed(self, by: std::time::Duration) -> QueueStore {
        QueueStore { slowed: by, ..self }
    }

    #[cfg(test)]
    pub(crate) fn commits(&self) -> usize {
        self.commits.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Everything the store holds. An entry that does not parse is skipped and logged.
    pub fn load(&self) -> Result<Loaded, StoreError> {
        let mut out = Loaded::default();
        let r = self.db.begin_read().map_err(err)?;
        for row in r.open_table(QUEUE).map_err(err)?.iter().map_err(err)? {
            let (k, v) = row.map_err(err)?;
            let (to, _) = k.value();
            match serde_json::from_slice::<Entry>(v.value()) {
                Ok(e) => {
                    out.frames.insert(e.queued.message.id.clone(), (e.frame, e.queued.deadline));
                    out.inbox.entry(to.to_string()).or_default().push(e.queued);
                }
                Err(e) => tracing::warn!("queue store: skipping an entry for {to}: {e}"),
            }
        }
        let mut mirror = BTreeMap::new();
        for row in r.open_table(KNOWN).map_err(err)?.iter().map_err(err)? {
            let (k, v) = row.map_err(err)?;
            match serde_json::from_slice::<Known>(v.value()) {
                Ok(known) => {
                    mirror.insert(known.who.clone(), known.clone());
                    out.known.push(known);
                }
                Err(e) => tracing::warn!("queue store: skipping known {}: {e}", k.value()),
            }
        }
        for row in r.open_table(SEEN).map_err(err)?.iter().map_err(err)? {
            let (k, _) = row.map_err(err)?;
            let (forget_at, id) = k.value();
            out.seen.push((id.to_string(), forget_at));
        }
        for row in r.open_table(INTRO_RATE).map_err(err)?.iter().map_err(err)? {
            let (k, v) = row.map_err(err)?;
            match serde_json::from_slice::<Vec<i64>>(v.value()) {
                Ok(times) => {
                    out.intro_rate.insert(k.value().to_string(), times);
                }
                Err(e) => tracing::warn!("queue store: skipping the introduction times of {}: {e}", k.value()),
            }
        }
        for row in r.open_table(AUTHORITY).map_err(err)?.iter().map_err(err)? {
            let (k, v) = row.map_err(err)?;
            match serde_json::from_slice::<AuthorityRow>(v.value()) {
                Ok(a) => out.authority.push(a),
                Err(e) => tracing::warn!("queue store: skipping {}: {e}", k.value()),
            }
        }
        for row in r.open_table(REVOCATIONS).map_err(err)?.iter().map_err(err)? {
            let (k, v) = row.map_err(err)?;
            match serde_json::from_slice::<Vec<String>>(v.value()) {
                Ok(of) => out.revocations.push((k.value().to_string(), of.iter().filter_map(|c| Envelope::from_compact(c)).collect())),
                Err(e) => tracing::error!("queue store: skipping the revocations of {}: {e}", k.value()),
            }
        }
        out.running = r.open_table(CLOCK).map_err(err)?.get(RUNNING).map_err(err)?.map(|v| v.value());
        if let Ok(mut m) = self.known.lock() {
            *m = mirror;
        }
        Ok(out)
    }

    /// Write `batch` in one durable commit: after a crash either all of it is there or none. Of the known recipients
    /// only those that changed since the last write are written. `frame` gives each queued envelope's frame by its id;
    /// an entry whose frame is not held is not written (it could not be delivered).
    pub fn write<'a>(&self, batch: Batch<'a>, frame: impl Fn(&str) -> Option<&'a str>) -> Result<(), StoreError> {
        let Batch { queues, known, seen, intro_rate, authority, revocations, running } = batch;
        #[cfg(test)]
        {
            std::thread::sleep(self.slowed);
            self.commits.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
        let mut mirror = self.known.lock().map_err(err)?;
        let w = self.db.begin_write().map_err(err)?;
        {
            let mut t = w.open_table(QUEUE).map_err(err)?;
            for (to, q) in queues {
                let old: Vec<u64> = t.range((to, 0)..=(to, u64::MAX)).map_err(err)?.filter_map(|r| r.ok()).map(|(k, _)| k.value().1).collect();
                for a in old {
                    t.remove((to, a)).map_err(err)?;
                }
                for e in q.into_iter().flatten() {
                    let Some(f) = frame(&e.message.id) else { continue };
                    let bytes = serde_json::to_vec(&Entry { queued: e.clone(), frame: f.to_string() }).map_err(err)?;
                    t.insert((to, e.arrival), bytes.as_slice()).map_err(err)?;
                }
            }
        }
        if let Some(now) = known {
            let mut t = w.open_table(KNOWN).map_err(err)?;
            for who in mirror.keys().filter(|w| !now.contains_key(*w)) {
                t.remove(who.as_str()).map_err(err)?;
            }
            for (who, k) in now.iter().filter(|(w, k)| mirror.get(*w) != Some(*k)) {
                t.insert(who.as_str(), serde_json::to_vec(k).map_err(err)?.as_slice()).map_err(err)?;
            }
        }
        if !seen.is_empty() || running.is_some() {
            let mut t = w.open_table(SEEN).map_err(err)?;
            for (id, forget_at) in seen {
                t.insert((*forget_at, id.as_str()), ()).map_err(err)?;
            }
            if let Some(now) = running {
                t.retain_in(..(now, ""), |_, _| false).map_err(err)?;
                let over = t.len().map_err(err)?.saturating_sub(SEEN_KEPT);
                if over > 0 {
                    tracing::warn!("queue store: more than {SEEN_KEPT} replay ids: the {over} to be forgotten first go now");
                    for _ in 0..over {
                        t.pop_first().map_err(err)?;
                    }
                }
                w.open_table(CLOCK).map_err(err)?.insert(RUNNING, now).map_err(err)?;
            }
        }
        if !intro_rate.is_empty() {
            let mut t = w.open_table(INTRO_RATE).map_err(err)?;
            for (key, times) in intro_rate {
                match times {
                    Some(times) => t.insert(key, serde_json::to_vec(times).map_err(err)?.as_slice()).map_err(err)?,
                    None => t.remove(key).map_err(err)?,
                };
            }
        }
        if !authority.is_empty() {
            let mut t = w.open_table(AUTHORITY).map_err(err)?;
            for (key, held) in authority {
                let key = row(key)?;
                match held {
                    Some(_) if t.len().map_err(err)? >= AUTHORITY_KEPT && t.get(key.as_str()).map_err(err)?.is_none() => {
                        tracing::warn!("queue store: {AUTHORITY_KEPT} rows of the authority kept: {key} would not outlast a restart");
                    }
                    Some(held) => {
                        t.insert(key.as_str(), serde_json::to_vec(&held).map_err(err)?.as_slice()).map_err(err)?;
                    }
                    None => {
                        t.remove(key.as_str()).map_err(err)?;
                    }
                }
            }
        }
        if !revocations.is_empty() {
            let mut t = w.open_table(REVOCATIONS).map_err(err)?;
            for (subject, of) in revocations {
                if of.is_empty() {
                    t.remove(subject).map_err(err)?;
                } else {
                    let compact: Vec<String> = of.iter().map(|r| format!("{}.{}.{}", r.protected, r.payload, r.signature)).collect();
                    t.insert(subject, serde_json::to_vec(&compact).map_err(err)?.as_slice()).map_err(err)?;
                }
            }
        }
        w.commit().map_err(err)?;
        if let Some(now) = known {
            *mirror = now.clone();
        }
        Ok(())
    }

    /// Whether `known` differs from what was last written.
    pub fn known_changed(&self, known: &BTreeMap<String, Known>) -> bool {
        self.known.lock().map_or(true, |m| *m != *known)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use dsip_session::Message;

    fn queued(id: &str, to: &str, arrival: u64) -> Queued {
        let message = Message { msg_type: "invite".into(), id: id.into(), from: "did:key:a".into(), to: Some(to.into()), ..Default::default() };
        Queued { message, deadline: 2_000_000_000, arrival }
    }

    #[test]
    fn queues_and_known_recipients_survive_reopening() {
        let dir = std::env::temp_dir().join(format!("dsip-relay-store-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("queue.redb");
        let _ = std::fs::remove_file(&path);
        let frames: HashMap<&str, &str> = [("i1", "frame-1"), ("i2", "frame-2"), ("i3", "frame-3")].into();
        let bob = vec![queued("i1", "did:key:bob", 1), queued("i3", "did:key:bob", 3)];
        let carol = vec![queued("i2", "did:key:carol", 2)];
        let known = |who: &str, last: Option<i64>| (who.to_string(), Known { who: who.into(), identity: None, last_bound: last });
        let mut k: BTreeMap<String, Known> = [known("did:key:bob", Some(10)), known("did:key:carol", None)].into();
        {
            let store = QueueStore::open(&path).unwrap();
            assert!(store.known_changed(&k));
            let queues = vec![("did:key:bob", Some(&bob)), ("did:key:carol", Some(&carol))];
            store.write(Batch { queues, known: Some(&k), ..Batch::default() }, |id| frames.get(id).copied()).unwrap();
            assert!(!store.known_changed(&k));
            // Carol's queue is flushed and Bob forgotten: only what changed is rewritten
            k.remove("did:key:bob");
            let queues = vec![("did:key:carol", None)];
            store.write(Batch { queues, known: Some(&k), ..Batch::default() }, |id| frames.get(id).copied()).unwrap();
        }
        let held = QueueStore::open(&path).unwrap().load().unwrap();
        assert_eq!(held.inbox.len(), 1);
        assert_eq!(held.inbox["did:key:bob"], bob);
        assert_eq!(held.frames["i3"], ("frame-3".to_string(), 2_000_000_000));
        assert!(!held.frames.contains_key("i2"));
        assert_eq!(held.known, vec![k["did:key:carol"].clone()]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_file_without_the_later_tables_opens_and_one_with_them_keeps_the_queue() {
        // the file as releases before DSIP spec-gap 235 wrote it: `queue` and `known` alone
        let dir = std::env::temp_dir().join(format!("dsip-relay-store-older-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("queue.redb");
        let _ = std::fs::remove_file(&path);
        let bob = queued("i1", "did:key:bob", 1);
        let known = Known { who: "did:key:bob".into(), identity: None, last_bound: Some(10) };
        {
            let db = Database::create(&path).unwrap();
            let w = db.begin_write().unwrap();
            let entry = serde_json::to_vec(&Entry { queued: bob.clone(), frame: "frame-1".into() }).unwrap();
            w.open_table(QUEUE).unwrap().insert(("did:key:bob", 1), entry.as_slice()).unwrap();
            w.open_table(KNOWN).unwrap().insert("did:key:bob", serde_json::to_vec(&known).unwrap().as_slice()).unwrap();
            w.commit().unwrap();
        }
        {
            let store = QueueStore::open(&path).unwrap();
            let held = store.load().unwrap();
            assert_eq!((held.inbox["did:key:bob"].clone(), held.known), (vec![bob.clone()], vec![known.clone()]));
            assert!(held.seen.is_empty() && held.intro_rate.is_empty() && held.authority.is_empty() && held.revocations.is_empty() && held.running.is_none());
            let seen = [("a".to_string(), 1_300), ("b".to_string(), 9_000)];
            store.write(Batch { seen: &seen, running: Some(1_000), ..Batch::default() }, |_| None).unwrap();
        }
        // what an older release reads is untouched
        let db = Database::create(&path).unwrap();
        let r = db.begin_read().unwrap();
        assert_eq!(r.open_table(QUEUE).unwrap().iter().unwrap().count(), 1);
        assert_eq!(r.open_table(KNOWN).unwrap().iter().unwrap().count(), 1);
        drop((r, db));
        // and the later rows go when their time has passed
        let store = QueueStore::open(&path).unwrap();
        assert_eq!(store.load().unwrap().seen.len(), 2);
        store.write(Batch { running: Some(1_301), ..Batch::default() }, |_| None).unwrap();
        let held = store.load().unwrap();
        assert_eq!((held.seen, held.running), (vec![("b".to_string(), 9_000)], Some(1_301)));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
