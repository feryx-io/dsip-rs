//! The overlay's record store on disk: a [`RecordStore`] for libp2p Kademlia backed by redb, so a node can hold far
//! more hints than fit in memory, and keeps them across restarts.
//!
//! Spec: DHT Reachability Hints Profile §4 — a node verifies a record before it stores, forwards or returns it. Every
//! record is verified on its way in (by the node, before [`RecordStore::put`]) and again on its way out
//! ([`RecordStore::get`]): one that no longer verifies — expired, or changed on disk — is not returned, and the node's
//! paced pass deletes it. A restart therefore needs no pass over everything held before the node serves.
//!
//! Impl: every write commits without durability ([`Durability::None`]: in the page cache, not yet on disk) and
//! [`DiskStore::flush`] makes them durable, once per maintenance tick: a crash loses at most that tick's stores, which
//! republishing restores. Measured on a disk: about 580 stores a second with a sync per store, far below what a node
//! holding a million records re-announces (about 830 a second over 20 minutes).
//!
//! Credential bundles (DHT Hints Profile §2.1, §3) are records of the same store: a bundle is the value whose
//! `sha2-256` multihash is its key, and a hint's key is its subject's, so the two cannot be mistaken. A hint is
//! verified with the bundle the store holds under the name the hint gives.
//!
//! Spec: DHT Hints Profile §4 "Which bundles a node keeps" (2.0, spec-gap 244) — the bundle the held, unexpired hint
//! names is kept; any other is provisional, for 300 s and at most four a subject. [`crate::bundles`] decides, and the
//! store keeps what it decides from: with each record it stores or removes it brings the subject's bundles up to date,
//! in the same transaction. A bundle past its time is not held, whenever the paced pass gets to deleting it: it is not
//! returned, no hint is verified with it, and putting it again puts it anew.
//! Impl: the `bundles` table keeps, per subject and bundle, the time until which the bundle is wanted, which is all an
//! earlier release (`v2026.12.20`) kept and all it reads; `bundle-state` beside it keeps the order of puts, since when
//! the bundle is provisional, and the expiry of the hint that names it. A `bundles` entry without a `bundle-state` that
//! agrees with it was written by such a release: the bundle is named when the held hint names it, and otherwise
//! provisional since that release last stored it (an hour before the entry's time). So a store moves to this release
//! and back without a conversion, and no pass over it is needed at start.
//! Spec: DHT Hints Profile §4 step 2 (2.0, spec-gap 232) — the revocations in every bundle held for a subject count
//! when a hint of that subject is verified, and the ones verified are kept (the `revocations` table) for as long as
//! a hint of the subject is held, so they outlast the bundle that brought them.
//! Impl: a bundle that carries revocations has them verified when it is stored, if a hint of its subject is held:
//! a provisional bundle may be gone before a hint of the subject is next verified.
//!
//! Spec: DHT Hints Profile §4 "A full store" (2.0, spec-gap 245) — the store is bounded in bytes, and at the bound it
//! sheds and does not refuse. [`crate::room`] keeps the books and says what goes first; the store keeps them in the
//! transaction of each change, so a put reads the first to go and nothing else.
//! Impl: a store written by an earlier release, or by a node of another id, has no such books: it is gone through once,
//! when it is opened. Where such a release wrote to a store that has them, and left as many records, the paced pass
//! puts each entry right ([`DiskStore::keep_books`]).
//! Impl: one put sheds at most `SHED_AT_ONCE` hints or bundles, and the paced pass goes on ([`DiskStore::trim`]): a
//! store far over a bound that was lowered comes down over a time, not in one put.
//!
//! Values are the hint's frame and nothing else, stored deflated behind a one-byte format tag: a
//! browser's device-signed hint is about 2.2 KB, which redb's 4 KB pages hold one to a page; deflated (about 1.4 KB)
//! two fit, and the store takes half the disk (measured: `examples/store_stress.rs`). libp2p's `publisher` and `expires` are not kept: a hint carries
//! its own `expires_at`, which is what decides. Provider records are not used by DSIP and stay in memory. A store opened without a path lives
//! in memory (short-lived clients). The records iterator ([`RecordStore::records`]) reads in batches, so walking a
//! large store holds one batch at a time; nothing in this node uses it — libp2p's own replication job, which would
//! copy every record into memory each run, is turned off and the node replicates with [`DiskStore::batch_after`].

// redb's error is large; it never leaves this module (each operation logs it and degrades), so it is not boxed
#![allow(clippy::result_large_err)]

use std::borrow::Cow;
use std::collections::VecDeque;
use std::path::Path;

use dsip_core::did::StaticResolver;
use dsip_core::envelope::{Context, Envelope};
use libp2p::kad::store::{Error, MemoryStore, RecordStore, Result};
use libp2p::kad::{ProviderRecord, Record, RecordKey};
use libp2p::PeerId;
use redb::{Database, Durability, ReadableTable, ReadableTableMetadata, TableDefinition};
use sha2::{Digest, Sha256};

use crate::bundles::{Kept, SubjectBundles};
use crate::room::{self, Books, Bounds, Entry, Kind, Order, Part, Totals};
use crate::record::{bundle_key, bundle_key_of_name, check_bundle_alone, evaluate_held, key_for, Evaluation, HeldBundles};

/// (key, frame) pairs read from the store.
type Pairs = Vec<(Vec<u8>, Vec<u8>)>;

/// key (the subject's multihash) → the hint's frame.
const RECORDS: TableDefinition<&[u8], &[u8]> = TableDefinition::new("records");
/// keys of the records this node publishes itself (posted to it, re-announced on its republish interval).
const HELD: TableDefinition<&[u8], ()> = TableDefinition::new("held");

/// (subject's key ‖ bundle's key) → the time until which the bundle is wanted ([`Kept::wanted_until`]).
const BUNDLES: TableDefinition<&[u8], i64> = TableDefinition::new("bundles");

/// The same key → [`Kept`]'s `since`, `order` and `named_until`; see the module documentation.
const BUNDLE_STATE: TableDefinition<&[u8], (i64, u64, Option<i64>)> = TableDefinition::new("bundle-state");

/// How long past its last store an earlier release (`v2026.12.20`) wanted a bundle.
const EARLIER_GRACE_S: i64 = 3600;

/// (subject's key ‖ SHA-256 of the record's frame) → a `delegation-revocation` of the subject, as its frame: the
/// ones this node verified in the bundles held for the subject, kept while a hint of the subject is held.
const REVOCATIONS: TableDefinition<&[u8], &[u8]> = TableDefinition::new("revocations");

/// The most revocations a node keeps for one subject. Impl: the profile sets no number; two bundles' worth for
/// each of the provisional bundles a subject may have here. Past it the one with the earliest `revoked_at` goes.
pub const MAX_REVOCATIONS_PER_SUBJECT: usize = 8;

/// What the store holds at a time: a bundle past its time is not among them, deleted or not.
struct HeldAt<'s>(&'s DiskStore, i64);

impl HeldBundles for HeldAt<'_> {
    fn named(&self, name: &str) -> Option<Vec<u8>> {
        self.0.bundle(name, self.1)
    }

    fn of_subject(&self, subject: &str) -> Vec<Vec<u8>> {
        self.0.bundles_of(subject, self.1)
    }
}

/// The bundles held for the subject whose key is `prefix`, as the tables have them (not brought up to any time), and
/// whether an entry was an earlier release's.
///
/// Impl: see the module documentation for how such an entry is read.
fn load(
    bundles: &impl ReadableTable<&'static [u8], i64>,
    state: &impl ReadableTable<&'static [u8], (i64, u64, Option<i64>)>,
    records: &impl ReadableTable<&'static [u8], &'static [u8]>,
    prefix: &[u8],
) -> std::result::Result<(SubjectBundles, bool), redb::Error> {
    let mut rows: Vec<(Vec<u8>, i64, Option<Kept>)> = vec![];
    for item in bundles.range::<&[u8]>(prefix..)? {
        let (k, until) = item?;
        let Some(bundle) = k.value().strip_prefix(prefix) else { break };
        let kept = state.get(k.value())?.map(|v| {
            let (since, order, named_until) = v.value();
            Kept { bundle: bundle.to_vec(), order, since, named_until }
        });
        rows.push((bundle.to_vec(), until.value(), kept.filter(|k| k.wanted_until() == until.value())));
    }
    let earlier = rows.iter().any(|(_, _, kept)| kept.is_none());
    if !earlier {
        return Ok((SubjectBundles::from_kept(rows.into_iter().filter_map(|(_, _, kept)| kept).collect()), false));
    }
    // the held hint says which one is named, also of the entries that agree: the earlier release may have moved the name
    let named = records.get(prefix)?.and_then(|v| decode(v.value())).and_then(|v| hint_names(&v)).and_then(|h| Some((h.bundle?, h.expires_at)));
    let kept = rows.into_iter().map(|(bundle, until, kept)| {
        let named_until = named.as_ref().filter(|(b, _)| *b == bundle).map(|(_, expires_at)| *expires_at);
        match kept {
            Some(k) if k.named_until.is_some() == named_until.is_some() => k,
            _ => Kept { bundle, order: 0, since: until.saturating_sub(EARLIER_GRACE_S), named_until },
        }
    });
    Ok((SubjectBundles::from_kept(kept.collect()), true))
}

/// The store's tables, open in a write.
struct Tables<'t> {
    records: redb::Table<'t, &'static [u8], &'static [u8]>,
    held: redb::Table<'t, &'static [u8], ()>,
    bundles: redb::Table<'t, &'static [u8], i64>,
    state: redb::Table<'t, &'static [u8], (i64, u64, Option<i64>)>,
    revocations: redb::Table<'t, &'static [u8], &'static [u8]>,
    books: Books<'t>,
    order: Order,
}

impl<'t> Tables<'t> {
    fn open(w: &'t redb::WriteTransaction, books: Books<'t>, order: Order) -> std::result::Result<Tables<'t>, redb::Error> {
        Ok(Tables {
            records: w.open_table(RECORDS)?,
            held: w.open_table(HELD)?,
            bundles: w.open_table(BUNDLES)?,
            state: w.open_table(BUNDLE_STATE)?,
            revocations: w.open_table(REVOCATIONS)?,
            books,
            order,
        })
    }

    /// Write the totals and let go of the transaction.
    fn close(self) -> std::result::Result<Totals, redb::Error> {
        self.books.close()
    }

    fn load(&self, prefix: &[u8]) -> std::result::Result<(SubjectBundles, bool), redb::Error> {
        load(&self.bundles, &self.state, &self.records, prefix)
    }

    /// Bring the tables from the state [`load`] gave (`before`) to `after`; `all` writes every entry, changed or not.
    /// A bundle that is gone goes with its record.
    fn save(&mut self, prefix: &[u8], before: &SubjectBundles, after: &SubjectBundles, all: bool) -> std::result::Result<(), redb::Error> {
        for k in before.kept().iter().filter(|k| !after.holds(&k.bundle)) {
            let index = [prefix, &k.bundle].concat();
            self.bundles.remove(index.as_slice())?;
            self.state.remove(index.as_slice())?;
            self.records.remove(k.bundle.as_slice())?;
            self.books.remove(&k.bundle)?;
        }
        for k in after.kept().iter().filter(|k| all || !before.kept().contains(k)) {
            let index = [prefix, &k.bundle].concat();
            self.bundles.insert(index.as_slice(), k.wanted_until())?;
            self.state.insert(index.as_slice(), (k.since, k.order, k.named_until))?;
            if let Some(stored) = self.records.get(k.bundle.as_slice())?.map(|v| v.value().len()) {
                self.books.set(&k.bundle, &bundle_entry(&self.order, prefix, k, stored))?;
            }
        }
        Ok(())
    }

    /// Take the record under `key` out: a hint `whole`, with the bundle it names, or without, and then that bundle is
    /// provisional from `now`; a bundle from its subject's.
    fn take(&mut self, key: &[u8], subject: &[u8], is_bundle: bool, whole: bool, now: i64) -> std::result::Result<(), redb::Error> {
        let (before, earlier) = self.load(subject)?;
        let mut after = before.clone();
        if is_bundle {
            after.remove(key, now);
        } else {
            let named: Vec<Vec<u8>> = before.kept().iter().filter(|k| k.named_until.is_some()).map(|k| k.bundle.clone()).collect();
            after.drop_hint(now);
            for bundle in named.iter().filter(|_| whole) {
                after.remove(bundle, now);
            }
            // the revocations kept of its subject go with it (Hints Profile §4 step 2: kept for as long as a
            // hint of the subject is held). The index begins with the hint's own key.
            let mut kept = vec![];
            for item in self.revocations.range::<&[u8]>(key..)? {
                let (k, _) = item?;
                if !k.value().starts_with(key) {
                    break;
                }
                kept.push(k.value().to_vec());
            }
            for k in kept {
                self.revocations.remove(k.as_slice())?;
            }
        }
        self.save(subject, &before, &after, earlier)?;
        self.held.remove(key)?;
        self.records.remove(key)?;
        self.books.remove(key)
    }

    /// Shed from `part` until it is within `bounds`, at most `most` hints or bundles: what is past its time, then the
    /// first in the order. `None` when `newcomer` is the first to go; else how many went.
    ///
    /// Spec: DHT Hints Profile §4 "A full store" (2.0, spec-gap 245).
    fn make_room(&mut self, part: Part, bounds: &Bounds, newcomer: Option<&[u8]>, most: usize, now: i64) -> std::result::Result<Option<u64>, redb::Error> {
        let mut shed = 0;
        while bounds.exceeded(part, self.books.totals[part as usize]) && (shed as usize) < most {
            let past = self.books.past(part, now)?;
            let whole = past.is_none();
            let Some(key) = (match past { Some(k) => Some(k), None => self.books.first_to_go(part)? }) else { break };
            if whole && newcomer == Some(key.as_slice()) {
                return Ok(None);
            }
            let Some(e) = self.books.get(&key)? else { break };
            self.take(&key, &e.subject, e.kind != Kind::Hint, whole, now)?;
            shed += 1;
        }
        Ok(Some(shed))
    }
}

/// The books' line for a bundle of the subject whose key is `subject`, stored in `stored` bytes.
fn bundle_entry(order: &Order, subject: &[u8], k: &Kept, stored: usize) -> Entry {
    let (kind, due) = if k.named_until.is_some() { (Kind::Named, i64::MAX) } else { (Kind::Loose, k.wanted_until()) };
    Entry { kind, bytes: room::takes(stored), due, rank: order.rank(subject, Some(&k.bundle), due), subject: subject.to_vec() }
}

/// The books' line for the hint under `key`, stored in `stored` bytes; without `names` it is no hint, and is past its
/// time.
fn hint_entry(order: &Order, key: &[u8], names: Option<&HintNames>, stored: usize) -> Entry {
    let due = names.map_or(0, |h| h.expires_at);
    Entry { kind: Kind::Hint, bytes: room::takes(stored), due, rank: order.rank(key, names.and_then(|h| h.bundle.as_deref()), due), subject: key.to_vec() }
}

/// The most hints or bundles one put sheds from each part of the store.
const SHED_AT_ONCE: usize = 64;

/// How much is written between two flushes at most, in bytes: redb uses the pages of what was shed or written over again
/// only after one, so the file is larger than its records by about twice this.
const FLUSH_AFTER: u64 = 64 << 20;

/// What a transaction writes besides its records, in bytes: the pages of every index that lead to the change. Measured
/// (`examples/store_stress.rs`, `--flush-every`).
const WRITTEN_BESIDES: u64 = 160 << 10;

/// What became of a record given to the store.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Placed {
    /// It is held now, and takes this many bytes, which are written; none when it was held, and only what it means for the
    /// bundles of its subject is new.
    Stored(u64),
    /// It was held already.
    Unchanged,
    /// The store is full, and what it was given comes before everything it holds in what goes first: it is not held.
    NoRoom,
}

/// The subject a hint frame's payload names, unchecked.
fn hint_subject(frame: &[u8]) -> Option<String> {
    let env: serde_json::Value = serde_json::from_slice(frame).ok()?;
    let raw = dsip_core::b64::decode(env.get("payload")?.as_str()?)?;
    serde_json::from_slice::<serde_json::Value>(&raw).ok()?.get("subject")?.as_str().map(String::from)
}

/// The subject a bundle's bytes name, unchecked.
fn bundle_subject(bundle: &[u8]) -> Option<String> {
    serde_json::from_slice::<serde_json::Value>(bundle).ok()?.get("subject")?.as_str().map(String::from)
}

/// What a hint's frame names.
struct HintNames {
    subject: String,
    /// Whether it names a bundle at all: a `did:web` subject's hint signed by a key of its document need not.
    names: bool,
    /// The overlay key of the bundle it names; `None` also when the name is not one.
    bundle: Option<Vec<u8>>,
    expires_at: i64,
}

/// What a hint's frame names, unchecked: the node verified it before storing it.
fn hint_names(frame: &[u8]) -> Option<HintNames> {
    let env = Envelope::from_frame(std::str::from_utf8(frame).ok()?).ok()?;
    let p: serde_json::Value = serde_json::from_slice(&dsip_core::b64::decode(&env.payload)?).ok()?;
    Some(HintNames {
        subject: p["subject"].as_str()?.to_string(),
        names: p.get("credentials").is_some(),
        bundle: p["credentials"].as_str().and_then(bundle_key_of_name),
        expires_at: p["expires_at"].as_i64()?,
    })
}

/// Records read per batch when walking the store.
const BATCH: usize = 512;

/// Default bound on the bytes a node's records take on disk (`[overlay] max_store_mb`): 4 GiB, about 100,000 hints with
/// their bundles.
pub const DEFAULT_MAX_BYTES: u64 = 4 << 30;

/// Default memory for the store's page cache (`[overlay] store_cache_mb`): what bounds a node's memory, whatever it holds.
pub const DEFAULT_CACHE_BYTES: usize = 256 * 1024 * 1024;

/// Largest value accepted, as libp2p's own store: a hint frame is at most 8,192 bytes and a credential bundle
/// 32,768 (DHT Hints Profile §2, §2.1).
pub const MAX_VALUE_BYTES: usize = 65 * 1024;

/// Stored value format: a tag byte, then the frame (0: as is; 1: deflated).
const RAW: u8 = 0;
const DEFLATED: u8 = 1;

/// A frame as stored: deflated when that is smaller, behind its tag.
fn encode(frame: &[u8]) -> Vec<u8> {
    use std::io::Write as _;
    let mut z = flate2::write::DeflateEncoder::new(vec![DEFLATED], flate2::Compression::default());
    if z.write_all(frame).is_ok() {
        if let Ok(out) = z.finish() {
            if out.len() < frame.len() + 1 {
                return out;
            }
        }
    }
    let mut out = Vec::with_capacity(frame.len() + 1);
    out.push(RAW);
    out.extend_from_slice(frame);
    out
}

/// The frame back from a stored value; `None` for a value this version cannot read.
fn decode(stored: &[u8]) -> Option<Vec<u8>> {
    use std::io::Read as _;
    match stored.split_first()? {
        (&RAW, rest) => Some(rest.to_vec()),
        (&DEFLATED, rest) => {
            let mut out = Vec::with_capacity(rest.len() * 2);
            flate2::read::DeflateDecoder::new(rest).take(MAX_VALUE_BYTES as u64).read_to_end(&mut out).ok()?;
            Some(out)
        }
        _ => None,
    }
}

/// A Kademlia record store on disk (or in memory), verifying what it returns.
pub struct DiskStore {
    db: Database,
    resolver: StaticResolver,
    /// How the lifetime rule of §7.4 is applied to what the store returns (2.0, spec-gap 231).
    lifetime: dsip_core::delegation::LifetimePolicy,
    bounds: Bounds,
    order: Order,
    totals: Totals,
    /// Hints and bundles shed since the store was opened.
    shed: u64,
    /// Bytes written since the last flush.
    unflushed: u64,
    providers: MemoryStore,
    /// Whether [`RecordStore::put`] takes a hint the rules refuse ([`DiskStore::set_unchecked`]).
    unchecked: bool,
    /// What [`RecordStore`]'s operations take as now.
    clock: crate::node::Clock,
}

fn db_err<E: std::fmt::Display>(e: E) -> String {
    e.to_string()
}

impl DiskStore {
    /// The same store applying the lifetime rule of §7.4 under `lifetime` to what it returns (2.0, spec-gap 231); a
    /// store opened without this refuses a bundle whose delegation lasts longer than D-Delegation.
    pub fn with_delegation_lifetime(mut self, lifetime: dsip_core::delegation::LifetimePolicy) -> DiskStore {
        self.lifetime = lifetime;
        self
    }

    /// The same store going by `clock`.
    pub(crate) fn with_clock(mut self, clock: crate::node::Clock) -> DiskStore {
        self.clock = clock;
        self
    }

    /// Open (or create) the store at `path`, or in memory without one. `bounds` says how much it holds, and `id` which
    /// hints go first when it is full: those farthest from it, or without one those nearest their `expires_at`.
    /// `cache_bytes` is the page cache's size: the store's memory, however much it holds.
    pub fn open(path: Option<&Path>, id: Option<PeerId>, resolver: StaticResolver, bounds: Bounds, cache_bytes: usize) -> crate::error::Result<DiskStore> {
        let order = Order::of(id.as_ref());
        let open = || -> std::result::Result<(Database, Totals), String> {
            let mut b = Database::builder();
            b.set_cache_size(cache_bytes);
            let db = match path {
                Some(p) => b.create(p).map_err(db_err)?,
                None => b.create_with_backend(redb::backends::InMemoryBackend::new()).map_err(db_err)?,
            };
            let w = db.begin_write().map_err(db_err)?;
            let totals = keep_all_books(&w, order).map_err(db_err)?;
            w.commit().map_err(db_err)?;
            Ok((db, totals))
        };
        let (db, totals) = open().map_err(|detail| crate::error::Error::Store {
            at: path.map(|p| p.display().to_string()).unwrap_or_else(|| "(memory)".into()),
            detail,
        })?;
        let providers = MemoryStore::new(id.unwrap_or_else(PeerId::random));
        Ok(DiskStore { db, resolver, lifetime: Default::default(), bounds, order, totals, shed: 0, unflushed: 0, providers, unchecked: false, clock: Default::default() })
    }

    /// Test-only, for [`crate::node::Handle::put_raw`]: whether a value is stored that is no hint this store would take
    /// (one that has expired, or whose bundle is not held). It names no bundle.
    pub(crate) fn set_unchecked(&mut self, unchecked: bool) {
        self.unchecked = unchecked;
    }

    /// Records held.
    pub fn len(&self) -> usize {
        self.totals.iter().map(|t| t.records as usize).sum()
    }

    /// Whether nothing is held.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// The bytes of disk the records held take.
    pub fn bytes(&self) -> u64 {
        self.totals.iter().map(|t| t.bytes).sum()
    }

    /// How much the store may hold.
    pub fn bounds(&self) -> Bounds {
        self.bounds
    }

    /// Hints and bundles shed since the store was opened, those past their time among them.
    pub fn shed(&self) -> u64 {
        self.shed
    }

    /// Whether the record `key` has a place here: a hint of the subject whose key is `subject` that names the bundle
    /// whose key is `bundle`, or that bundle. `false` when it is not held, the store has no room for it with its
    /// counterpart, and every hint held comes after it in what goes first. A node then need not verify it.
    ///
    /// Spec: DHT Hints Profile §4 "A full store" (2.0, spec-gap 245). Impl: a bundle is judged as the hint it is put
    /// for, so that those for hints that will find no place do not pass through the store either. In a store that sheds
    /// by expiry the answer is always `true`: the hint's comes with the hint.
    pub fn has_place(&self, key: &[u8], subject: &[u8], bundle: Option<&[u8]>, now: i64) -> bool {
        /// A hint and a bundle, as they mostly are.
        const PAIR: u64 = 42_000;
        let mut with = self.totals[Part::Pairs as usize];
        with.bytes += PAIR;
        with.records += 2;
        if self.order == Order::Expiry || !self.bounds.exceeded(Part::Pairs, with) {
            return true;
        }
        let read = || -> std::result::Result<bool, redb::Error> {
            let r = self.db.begin_read()?;
            Ok(room::entry(&r, key)?.is_some() || room::entry(&r, subject)?.is_some() || !room::would_go(&r, &self.order.rank(subject, bundle, 0), now)?)
        };
        read().unwrap_or(true)
    }

    /// Put the books right for the record `value` under `key`, where an earlier release has written it since they were
    /// made. The paced pass does this for each record it comes to.
    pub fn keep_books(&mut self, key: &[u8], value: &[u8]) {
        let right = || -> std::result::Result<Option<Entry>, redb::Error> {
            let r = self.db.begin_read()?;
            let records = r.open_table(RECORDS)?;
            let Some(stored) = records.get(key)?.map(|v| v.value().len()) else { return Ok(None) };
            let e = entry_of(&r.open_table(BUNDLES)?, &r.open_table(BUNDLE_STATE)?, &records, &self.order, key, value, stored)?;
            Ok(Some(e).filter(|e| !room::entry(&r, key).is_ok_and(|held| held.as_ref() == Some(e))))
        };
        if let Ok(Some(e)) = right() {
            self.write("putting the books right", |t| t.books.set(key, &e));
        }
    }

    /// Shed what is over the bound, a part of it: called with every tick of the paced pass.
    pub fn trim(&mut self, now: i64) {
        for part in [Part::Pairs, Part::Loose] {
            if self.bounds.exceeded(part, self.totals[part as usize]) {
                let bounds = self.bounds;
                if let Some(Some(n)) = self.write("shedding", |t| t.make_room(part, &bounds, None, 4 * SHED_AT_ONCE, now)) {
                    self.shed += n;
                }
            }
        }
    }

    /// Change the store in one transaction.
    fn write<T>(&mut self, what: &str, change: impl FnOnce(&mut Tables) -> std::result::Result<T, redb::Error>) -> Option<T> {
        let write = || -> std::result::Result<(T, Totals), redb::Error> {
            let mut w = self.db.begin_write()?;
            w.set_durability(Durability::None);
            let mut t = Tables::open(&w, Books::open(&w)?, self.order)?;
            let out = change(&mut t)?;
            let totals = t.close()?;
            w.commit()?;
            Ok((out, totals))
        };
        match write() {
            Ok((out, totals)) => {
                self.totals = totals;
                self.written(0);
                Some(out)
            }
            Err(e) => {
                tracing::warn!("record store: {what} failed: {e}");
                None
            }
        }
    }

    /// Up to `n` records after `cursor` in key order (from the start without one), unverified: the node's paced pass
    /// verifies each before re-announcing it, and deletes those that fail.
    pub fn batch_after(&self, cursor: Option<&[u8]>, n: usize) -> Pairs {
        let read = || -> std::result::Result<Pairs, redb::Error> {
            let r = self.db.begin_read()?;
            let t = r.open_table(RECORDS)?;
            let mut out = Vec::with_capacity(n.min(BATCH * 8));
            let iter = match cursor {
                Some(c) => t.range::<&[u8]>((std::ops::Bound::Excluded(c), std::ops::Bound::Unbounded))?,
                None => t.range::<&[u8]>(..)?,
            };
            for item in iter.take(n) {
                let (k, v) = item?;
                // a value this version cannot read is returned empty: it fails verification and the pass deletes it
                out.push((k.value().to_vec(), decode(v.value()).unwrap_or_default()));
            }
            Ok(out)
        };
        read().unwrap_or_else(|e| {
            tracing::warn!("record store: reading a batch failed: {e}");
            vec![]
        })
    }

    /// The frame held for `key`, unverified.
    pub fn raw(&self, key: &[u8]) -> Option<Vec<u8>> {
        let r = self.db.begin_read().ok()?;
        let t = r.open_table(RECORDS).ok()?;
        t.get(key).ok().flatten().and_then(|v| decode(v.value()))
    }

    /// The credential bundle named `name` (a hint's `credentials`), if held at `now`: bytes that hash to that name.
    ///
    /// Spec: DHT Hints Profile §2.1, §4 step 1; "Which bundles a node keeps" (2.0, spec-gap 244).
    pub fn bundle(&self, name: &str, now: i64) -> Option<Vec<u8>> {
        let key = bundle_key_of_name(name)?;
        self.raw(&key).filter(|b| bundle_key(b) == key && self.holds_bundle(&key, b, now))
    }

    /// The credential bundles held for `subject` at `now`: the one its hint names and at most
    /// [`crate::bundles::MAX_PROVISIONAL_BUNDLES`] more.
    ///
    /// Spec: DHT Hints Profile §4 step 2 (2.0, spec-gap 232) — the revocations of every bundle a node holds for a
    /// subject count when a hint of that subject is verified.
    pub fn bundles_of(&self, subject: &str, now: i64) -> Vec<Vec<u8>> {
        let held = self.held_at(&key_for(subject), now);
        held.kept().iter().filter_map(|k| self.raw(&k.bundle).filter(|b| bundle_key(b) == k.bundle)).collect()
    }

    /// The bundles held at `now` for the subject whose key is `prefix`.
    fn held_at(&self, prefix: &[u8], now: i64) -> SubjectBundles {
        let read = || -> std::result::Result<SubjectBundles, redb::Error> {
            let r = self.db.begin_read()?;
            Ok(load(&r.open_table(BUNDLES)?, &r.open_table(BUNDLE_STATE)?, &r.open_table(RECORDS)?, prefix)?.0)
        };
        let mut held = read().unwrap_or_else(|e| {
            tracing::warn!("record store: reading a subject's bundles failed: {e}");
            SubjectBundles::default()
        });
        held.settle(now);
        held
    }

    /// Whether the bundle `value` under `key` is held at `now`.
    fn holds_bundle(&self, key: &[u8], value: &[u8], now: i64) -> bool {
        bundle_subject(value).is_some_and(|subject| self.held_at(&key_for(&subject), now).holds(key))
    }

    /// The revocations of `subject` this node keeps: those it verified in the bundles it held for the subject.
    ///
    /// Spec: DHT Hints Profile §4 step 2 (2.0, spec-gap 232) — a node SHOULD keep the revocations it has verified
    /// for as long as it holds any hint of their subject.
    pub fn revocations_of(&self, subject: &str) -> Vec<Envelope> {
        self.kept_revocations(&key_for(subject)).into_iter().filter_map(|(_, frame)| Envelope::from_frame(&frame).ok()).collect()
    }

    /// The kept revocations under `prefix` (a subject's key): each index key and frame.
    fn kept_revocations(&self, prefix: &[u8]) -> Vec<(Vec<u8>, String)> {
        let read = || -> std::result::Result<Vec<(Vec<u8>, String)>, redb::Error> {
            let r = self.db.begin_read()?;
            let t = r.open_table(REVOCATIONS)?;
            let mut out = vec![];
            for item in t.range::<&[u8]>(prefix..)? {
                let (k, v) = item?;
                if !k.value().starts_with(prefix) {
                    break;
                }
                out.push((k.value().to_vec(), String::from_utf8_lossy(v.value()).into_owned()));
            }
            Ok(out)
        };
        read().unwrap_or_default()
    }

    /// Keep `revocations`, verified as `subject`'s, with what is kept for it already.
    fn keep_revocations(&self, subject: &str, revocations: &[Envelope]) {
        let prefix = key_for(subject);
        let held = self.kept_revocations(&prefix);
        let index = |frame: &str| [prefix.as_slice(), Sha256::digest(frame.as_bytes()).as_slice()].concat();
        let new: Vec<(Vec<u8>, String)> =
            revocations.iter().map(|r| r.frame()).map(|f| (index(&f), f)).filter(|(k, _)| !held.iter().any(|(h, _)| h == k)).collect();
        if new.is_empty() {
            return;
        }
        let revoked_at = |frame: &str| {
            Envelope::from_frame(frame)
                .ok()
                .and_then(|e| dsip_core::b64::decode(&e.payload))
                .and_then(|raw| serde_json::from_slice::<serde_json::Value>(&raw).ok())
                .and_then(|p| p.get("revoked_at")?.as_i64())
                .unwrap_or(0)
        };
        let mut all: Vec<(i64, Vec<u8>, String)> = held.into_iter().chain(new.iter().cloned()).map(|(k, f)| (revoked_at(&f), k, f)).collect();
        all.sort();
        let drop = all.len().saturating_sub(MAX_REVOCATIONS_PER_SUBJECT);
        let write = || -> std::result::Result<(), redb::Error> {
            let mut w = self.db.begin_write()?;
            w.set_durability(Durability::None);
            {
                let mut t = w.open_table(REVOCATIONS)?;
                for (i, (_, k, f)) in all.iter().enumerate() {
                    if i < drop {
                        t.remove(k.as_slice())?;
                    } else if new.iter().any(|(n, _)| n == k) {
                        t.insert(k.as_slice(), f.as_bytes())?;
                    }
                }
            }
            w.commit()?;
            Ok(())
        };
        if let Err(e) = write() {
            tracing::warn!("record store: keeping a revocation failed: {e}");
        }
    }

    /// Verify a hint frame with the bundles this store holds, against `existing` (§8.3): with the bundle it names,
    /// and with the revocations of every bundle held for its subject and those kept of it. The revocations the
    /// evaluation verified are kept from then on, when the hint is accepted or a hint of the subject is held.
    ///
    /// Spec: DHT Hints Profile §4 (step 2: 2.0, spec-gap 232).
    pub fn evaluate(&self, frame: &str, ctx: &Context, existing: Option<&Envelope>) -> Evaluation {
        let Some(subject) = hint_subject(frame.as_bytes()) else { return evaluate_held(frame, ctx, existing, &HeldAt(self, ctx.now)) };
        let kept = self.revocations_of(&subject);
        let ev = if kept.is_empty() {
            evaluate_held(frame, ctx, existing, &HeldAt(self, ctx.now))
        } else {
            // the node's own held revocations are verified with the records the hint is verified with
            let with = Context {
                now: ctx.now,
                resolver: ctx.resolver,
                delegations: ctx.delegations.clone(),
                seen_ids: ctx.seen_ids.clone(),
                seen: ctx.seen,
                supported: ctx.supported.clone(),
                revocations: ctx.revocations.iter().cloned().chain(kept).collect(),
                key_records: ctx.key_records.clone(),
                addressed_as: ctx.addressed_as.clone(),
                router: ctx.router,
                delegation_lifetime: ctx.delegation_lifetime.clone(),
            };
            evaluate_held(frame, &with, existing, &HeldAt(self, ctx.now))
        };
        if !ev.revocations.is_empty() && (ev.hint.is_some() || self.raw(&key_for(&subject)).is_some()) {
            self.keep_revocations(&subject, &ev.revocations);
        }
        ev
    }

    /// Whether the value held under `key` still verifies at `ctx.now`: a hint with its bundle, unexpired; a bundle
    /// by its hash and its §2.1 check, while it is held (see the module documentation).
    ///
    /// Spec: DHT Hints Profile §4.
    pub fn verifies(&self, key: &[u8], value: &[u8], ctx: &Context) -> bool {
        if bundle_key(value) == key {
            return check_bundle_alone(value, ctx).is_ok() && self.holds_bundle(key, value, ctx.now);
        }
        std::str::from_utf8(value).is_ok_and(|frame| self.evaluate(frame, ctx, None).hint.is_some_and(|h| key_for(&h.subject) == key))
    }

    /// [`RecordStore::get`], at `now`.
    pub(crate) fn get_at(&self, k: &RecordKey, now: i64) -> Option<Cow<'_, Record>> {
        let value = self.raw(k.as_ref())?;
        let ctx = self.context(now);
        if bundle_key(&value) == k.as_ref() {
            check_bundle_alone(&value, &ctx).ok()?;
            if !self.holds_bundle(k.as_ref(), &value, now) {
                return None;
            }
        } else {
            self.evaluate(&String::from_utf8_lossy(&value), &ctx, None).hint?;
        }
        Some(Cow::Owned(Record { key: k.clone(), value, publisher: None, expires: None }))
    }

    fn context(&self, now: i64) -> Context<'_> {
        let mut ctx = Context::new(now, &self.resolver);
        ctx.delegation_lifetime = self.lifetime.clone();
        ctx
    }

    /// [`RecordStore::put`], at `now`, which does not say whether there was room.
    #[cfg(test)]
    pub(crate) fn put_at(&mut self, r: Record, now: i64) -> Result<()> {
        self.place(r, now).map(|_| ())
    }

    /// Store a record given at `now`: the record, what storing it means for the bundles of its subject, and what goes
    /// to make room for it, in one transaction. A hint that has expired or whose bundle is not held is not stored
    /// (`Err`). What is held already and changes nothing is not written.
    ///
    /// Spec: DHT Hints Profile §4 (step 1; "Which bundles a node keeps", 2.0, spec-gap 244; "A full store", spec-gap
    /// 245).
    /// Impl: a hint there is no room for leaves its bundle as it was, provisional. A hint that takes the place of the
    /// subject's is no newcomer.
    pub fn place(&mut self, r: Record, now: i64) -> Result<Placed> {
        if r.value.len() >= MAX_VALUE_BYTES {
            return Err(Error::ValueTooLarge);
        }
        let key = r.key.as_ref();
        let bundle_of = (bundle_key(&r.value) == key).then(|| bundle_subject(&r.value)).flatten();
        let prefix = bundle_of.as_deref().map_or_else(|| key.to_vec(), key_for);
        let hint = if bundle_of.is_none() { hint_names(&r.value).filter(|h| key_for(&h.subject) == key) } else { None };
        // what became of it, whether the key is new, and how much was shed
        let write = || -> std::result::Result<Result<(Placed, bool, u64, Totals)>, redb::Error> {
            let mut w = self.db.begin_write()?;
            w.set_durability(Durability::None);
            let mut t = Tables::open(&w, Books::open(&w)?, self.order)?;
            let held = t.records.get(key)?.map(|v| decode(v.value()));
            let (before, earlier) = t.load(&prefix)?;
            let mut after = before.clone();
            if bundle_of.is_some() {
                after.put(key, now);
            } else {
                let stored = match &hint {
                    // a name that is none is a bundle nobody holds
                    Some(h) => after.put_hint(h.names.then(|| h.bundle.as_deref().unwrap_or_default()), h.expires_at, now),
                    None => false,
                };
                if !stored {
                    if hint.is_some() && !self.unchecked {
                        tracing::debug!("record store: a hint that has expired or whose bundle is not held is not stored");
                        return Ok(Err(Error::MaxRecords)); // libp2p has no nearer refusal
                    }
                    after.drop_hint(now);
                }
            }
            let same = held.as_ref().is_some_and(|v| v.as_deref() == Some(r.value.as_slice()));
            if same && after == before {
                return Ok(Ok((Placed::Unchanged, false, 0, self.totals)));
            }
            let stored = encode(&r.value);
            if !same {
                t.records.insert(key, stored.as_slice())?;
            }
            t.save(&prefix, &before, &after, earlier)?;
            if bundle_of.is_none() {
                t.books.set(key, &hint_entry(&self.order, key, hint.as_ref(), stored.len()))?;
            }
            let new = held.is_none();
            let mut shed = 0;
            for part in [Part::Pairs, Part::Loose] {
                match t.make_room(part, &self.bounds, new.then_some(key), SHED_AT_ONCE, now)? {
                    Some(n) => shed += n,
                    None => return Ok(Ok((Placed::NoRoom, false, 0, self.totals))), // nothing of this is kept
                }
            }
            let totals = t.close()?;
            w.commit()?;
            Ok(Ok((Placed::Stored(if same { 0 } else { room::takes(stored.len()) }), new, shed, totals)))
        };
        match write() {
            Ok(Ok((placed, new, shed, totals))) => {
                self.totals = totals;
                self.shed += shed;
                if new && bundle_of.is_some() {
                    self.keep_revocations_of(&prefix, &r.value, now);
                }
                if let Placed::Stored(bytes) = placed {
                    self.written(bytes);
                }
                Ok(placed)
            }
            Ok(Err(e)) => Err(e),
            Err(e) => {
                tracing::warn!("record store: storing a record failed: {e}");
                Err(Error::MaxRecords)
            }
        }
    }

    /// Verify and keep the revocations the bundle `value` brought, when a hint of its subject (whose key is `subject`)
    /// is held: [`DiskStore::evaluate`] keeps what it verifies.
    ///
    /// Spec: DHT Hints Profile §4 step 2 (2.0, spec-gap 232). Impl: see the module documentation.
    fn keep_revocations_of(&self, subject: &[u8], value: &[u8], now: i64) {
        let carries = serde_json::from_slice::<serde_json::Value>(value).is_ok_and(|b| b["revocations"].as_array().is_some_and(|r| !r.is_empty()));
        if let Some(hint) = carries.then(|| self.raw(subject)).flatten() {
            self.evaluate(&String::from_utf8_lossy(&hint), &self.context(now), None);
        }
    }

    /// [`RecordStore::remove`], at `now`: a bundle leaves its subject's, and the bundle a removed hint named is
    /// provisional from then.
    ///
    /// Spec: DHT Hints Profile §4 "Which bundles a node keeps" (2.0, spec-gap 244).
    pub(crate) fn remove_at(&mut self, k: &RecordKey, now: i64) {
        let key = k.as_ref();
        self.write("removing a record", |t| {
            let Some(removed) = t.records.get(key)?.map(|v| decode(v.value()).unwrap_or_default()) else { return Ok(()) };
            let bundle_of = (bundle_key(&removed) == key).then(|| bundle_subject(&removed)).flatten();
            let prefix = bundle_of.as_deref().map_or_else(|| key.to_vec(), key_for);
            t.take(key, &prefix, bundle_of.is_some(), false, now)
        });
    }

    /// Mark (or unmark) `key` as one this node publishes itself.
    pub fn set_held(&mut self, key: &[u8], held: bool) {
        let write = || -> std::result::Result<(), redb::Error> {
            let mut w = self.db.begin_write()?;
            w.set_durability(Durability::None);
            {
                let mut t = w.open_table(HELD)?;
                if held {
                    t.insert(key, ())?;
                } else {
                    t.remove(key)?;
                }
            }
            w.commit()?;
            Ok(())
        };
        if let Err(e) = write() {
            tracing::warn!("record store: marking a held record failed: {e}");
        }
    }

    /// The keys this node publishes itself.
    pub fn held_keys(&self) -> Vec<Vec<u8>> {
        let read = || -> std::result::Result<Vec<Vec<u8>>, redb::Error> {
            let r = self.db.begin_read()?;
            let t = r.open_table(HELD)?;
            let mut out = vec![];
            for item in t.range::<&[u8]>(..)? {
                out.push(item?.0.value().to_vec());
            }
            Ok(out)
        };
        read().unwrap_or_default()
    }

    /// Count `bytes` of records written in a transaction, and flush when enough was written.
    fn written(&mut self, bytes: u64) {
        self.unflushed += bytes + WRITTEN_BESIDES;
        if self.unflushed > FLUSH_AFTER {
            self.flush();
        }
    }

    /// Make every write since the last flush durable (an empty commit at full durability), and free the pages they
    /// replaced: redb frees pages only on a durable commit.
    pub fn flush(&mut self) {
        self.unflushed = 0;
        let write = || -> std::result::Result<(), redb::Error> {
            let mut w = self.db.begin_write()?;
            w.set_durability(Durability::Immediate);
            w.commit()?;
            Ok(())
        };
        if let Err(e) = write() {
            tracing::warn!("record store: flushing failed: {e}");
        }
    }

    /// Bytes the store's file occupies on disk (blocks allocated: the file is sparse, its length is larger).
    pub fn file_bytes(path: &Path) -> u64 {
        use std::os::unix::fs::MetadataExt as _;
        std::fs::metadata(path).map(|m| m.blocks() * 512).unwrap_or(0)
    }
}

/// The books' line for the record `value` under `key`, stored in `stored` bytes, as the other tables have it.
fn entry_of(
    bundles: &impl ReadableTable<&'static [u8], i64>,
    state: &impl ReadableTable<&'static [u8], (i64, u64, Option<i64>)>,
    records: &impl ReadableTable<&'static [u8], &'static [u8]>,
    order: &Order,
    key: &[u8],
    value: &[u8],
    stored: usize,
) -> std::result::Result<Entry, redb::Error> {
    if bundle_key(value) != key {
        return Ok(hint_entry(order, key, hint_names(value).filter(|h| key_for(&h.subject) == key).as_ref(), stored));
    }
    let subject = bundle_subject(value).map(|s| key_for(&s)).unwrap_or_default();
    let (held, _) = load(bundles, state, records, &subject)?;
    // one its subject's do not list is past its time
    let none = Kept { bundle: key.to_vec(), order: 0, since: -crate::bundles::T_BUNDLE_S, named_until: None };
    Ok(bundle_entry(order, &subject, held.kept().iter().find(|k| k.bundle == key).unwrap_or(&none), stored))
}

/// The totals of the books, which are made from the records first where they are missing, or not of these records or
/// this order.
fn keep_all_books(w: &redb::WriteTransaction, order: Order) -> std::result::Result<Totals, redb::Error> {
    let mut t = Tables::open(w, Books::open(w)?, order)?;
    if t.books.are_of(t.records.len()?, &order)? {
        return Ok(t.books.totals);
    }
    let n = t.records.len()?;
    let from = std::time::Instant::now();
    drop(t);
    t = Tables::open(w, Books::anew(w, &order)?, order)?;
    let mut cursor: Option<Vec<u8>> = None;
    loop {
        let mut batch = vec![];
        let start = cursor.as_deref().map_or(std::ops::Bound::Unbounded, std::ops::Bound::Excluded);
        for item in t.records.range::<&[u8]>((start, std::ops::Bound::Unbounded))?.take(BATCH) {
            let (k, v) = item?;
            batch.push((k.value().to_vec(), decode(v.value()).unwrap_or_default(), v.value().len()));
        }
        let Some((last, _, _)) = batch.last() else { break };
        cursor = Some(last.clone());
        for (key, value, stored) in batch {
            let e = entry_of(&t.bundles, &t.state, &t.records, &order, &key, &value, stored)?;
            t.books.set(&key, &e)?;
        }
    }
    if n > 0 {
        tracing::info!("record store: measured {n} record(s) once, in {:.1} s", from.elapsed().as_secs_f64());
    }
    t.close()
}

impl RecordStore for DiskStore {
    type RecordsIter<'a> = Records<'a>;
    type ProvidedIter<'a> = <MemoryStore as RecordStore>::ProvidedIter<'a>;

    /// Spec: DHT Hints Profile §4 — verified on the way out; one that no longer verifies is not returned. §3 — a
    /// bundle is returned when it hashes to its key and passes §2.1's check, while it is held.
    fn get(&self, k: &RecordKey) -> Option<Cow<'_, Record>> {
        self.get_at(k, self.clock.now())
    }

    fn put(&mut self, r: Record) -> Result<()> {
        // a record there is no room for was no error (Hints Profile §4 "A full store"), and libp2p puts it on the overlay
        self.place(r, self.clock.now()).map(|_| ())
    }

    fn remove(&mut self, k: &RecordKey) {
        self.remove_at(k, self.clock.now())
    }

    fn records(&self) -> Self::RecordsIter<'_> {
        Records { store: self, buf: VecDeque::new(), cursor: None, done: false }
    }

    fn add_provider(&mut self, record: ProviderRecord) -> Result<()> {
        self.providers.add_provider(record)
    }

    fn providers(&self, key: &RecordKey) -> Vec<ProviderRecord> {
        self.providers.providers(key)
    }

    fn provided(&self) -> Self::ProvidedIter<'_> {
        self.providers.provided()
    }

    fn remove_provider(&mut self, k: &RecordKey, p: &PeerId) {
        self.providers.remove_provider(k, p)
    }
}

/// Every record held, read a batch (512) at a time, unverified.
pub struct Records<'a> {
    store: &'a DiskStore,
    buf: VecDeque<(Vec<u8>, Vec<u8>)>, // one batch of `Pairs`
    cursor: Option<Vec<u8>>,
    done: bool,
}

impl<'a> Iterator for Records<'a> {
    type Item = Cow<'a, Record>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.buf.is_empty() && !self.done {
            let batch = self.store.batch_after(self.cursor.as_deref(), BATCH);
            self.done = batch.len() < BATCH;
            self.cursor = batch.last().map(|(k, _)| k.clone());
            self.buf.extend(batch);
        }
        let (k, v) = self.buf.pop_front()?;
        Some(Cow::Owned(Record { key: RecordKey::new(&k), value: v, publisher: None, expires: None }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::record::{bundle_bytes, bundle_name, hint_payload, key_for, sign_hint, Endpoint};
    use dsip_core::keys::KeyPair;

    /// A self-signed `did:dsip` hint, live for `ttl` seconds from `issued_at`, and the credential bundle it names
    /// (its key record): `(key, frame, bundle)`.
    fn hint(issued_at: i64, ttl: i64) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
        let kp = KeyPair::generate();
        let bundle = bundle_bytes(&kp.did(), &[kp.record_b64()], None, None);
        let p = hint_payload(&kp.did(), &kp.did(), &[Endpoint::signaling("wss://relay.example/dsip")], issued_at, ttl, Some(&bundle_name(&bundle)));
        (key_for(&kp.did()), sign_hint(&p, &kp).frame().into_bytes(), bundle)
    }

    fn rec(k: &[u8], v: &[u8]) -> Record {
        Record { key: RecordKey::new(&k), value: v.to_vec(), publisher: None, expires: None }
    }

    /// Store a hint's bundle under its own key (DHT Hints Profile §3), then the hint.
    fn put(s: &mut DiskStore, k: &[u8], v: &[u8], bundle: &[u8]) {
        s.put(rec(&bundle_key(bundle), bundle)).unwrap();
        s.put(rec(k, v)).unwrap();
    }

    fn open(path: Option<&Path>) -> DiskStore {
        bounded(path, Some(PeerId::random()), Bounds::default())
    }

    fn bounded(path: Option<&Path>, id: Option<PeerId>, bounds: Bounds) -> DiskStore {
        DiskStore::open(path, id, StaticResolver::default(), bounds, 16 << 20).unwrap()
    }

    /// A device of `identity` under a delegation issued a minute before `now`: the device, and its bundle carrying
    /// `revocations`.
    fn device_bundle(identity: &KeyPair, now: i64, revocations: &[dsip_core::envelope::Envelope]) -> (KeyPair, Vec<u8>) {
        let device = KeyPair::generate();
        let p = dsip_core::delegation::delegation_payload(&identity.did(), &device.did(), now - 60, now + 86_400, &["dsip.signaling"], None);
        let delegation = dsip_core::envelope::sign(&p, identity, &identity.kid());
        let keys = [identity.record_b64(), device.record_b64()];
        (device, crate::record::bundle_bytes_with(&identity.did(), &keys, Some(&delegation), None, revocations))
    }

    /// `device`'s hint for `identity`, naming `bundle`.
    fn device_hint(identity: &KeyPair, device: &KeyPair, bundle: &[u8], now: i64) -> String {
        let p = hint_payload(&identity.did(), &identity.did(), &[Endpoint::signaling("wss://relay.example/dsip")], now, 600, Some(&bundle_name(bundle)));
        sign_hint(&p, device).frame()
    }

    #[test]
    fn a_revocation_in_any_bundle_held_for_the_subject_refuses_a_hint_and_is_kept() {
        // Hints Profile §4 step 2 (2.0, spec-gap 232): the revocation travels in the bundle of the device that
        // remains; the revoked device's hint names its own bundle, which carries none, and is refused all the same
        let now = crate::node::now_s();
        let mut s = open(None);
        let identity = KeyPair::generate();
        let (lost, lost_bundle) = device_bundle(&identity, now, &[]);
        let dsip = dsip_core::version::version_block(&dsip_core::version::Supported::all_known(), &[]);
        let id = dsip_core::ulid::Ulid::generate().to_string();
        let rev = dsip_core::envelope::sign(&dsip_core::delegation::revocation_payload(dsip, &id, &identity.did(), &lost.did(), now, "lost", now), &identity, &identity.kid());
        let (kept, kept_bundle) = device_bundle(&identity, now, std::slice::from_ref(&rev));
        let resolver = StaticResolver::default();
        let ctx = Context::new(now, &resolver);
        s.put(rec(&bundle_key(&lost_bundle), &lost_bundle)).unwrap();

        // before the other bundle is held, the lost device's hint verifies
        assert!(s.evaluate(&device_hint(&identity, &lost, &lost_bundle, now), &ctx, None).hint.is_some());

        s.put(rec(&bundle_key(&kept_bundle), &kept_bundle)).unwrap();
        let ev = s.evaluate(&device_hint(&identity, &kept, &kept_bundle, now), &ctx, None);
        assert!(ev.hint.is_some(), "the remaining device's hint verifies: {:?}", ev.verdict);
        assert_eq!(ev.revocations, vec![rev.clone()]);
        s.put(rec(&key_for(&identity.did()), device_hint(&identity, &kept, &kept_bundle, now).as_bytes())).unwrap();
        assert_eq!(s.revocations_of(&identity.did()), vec![rev.clone()], "kept while a hint of the subject is held");

        let ev = s.evaluate(&device_hint(&identity, &lost, &lost_bundle, now), &ctx, None);
        assert_eq!(ev.verdict.code, Some(dsip_core::RejectCode::DelegationRevoked), "whichever bundle the hint names");

        // the bundle that brought it goes; the kept revocation still counts
        s.remove(&RecordKey::new(&bundle_key(&kept_bundle)));
        let ev = s.evaluate(&device_hint(&identity, &lost, &lost_bundle, now), &ctx, None);
        assert_eq!(ev.verdict.code, Some(dsip_core::RejectCode::DelegationRevoked), "the node's own kept revocation counts");
    }

    #[test]
    fn a_held_hint_is_returned_verified_and_one_that_no_longer_verifies_is_not() {
        let now = crate::node::now_s();
        let mut s = open(None);
        let (k, v, b) = hint(now, 600);
        put(&mut s, &k, &v, &b);
        assert_eq!(s.get(&RecordKey::new(&k)).unwrap().value, v);
        // its bundle is a record of its own, returned as its bytes
        assert_eq!(s.get(&RecordKey::new(&bundle_key(&b))).unwrap().value, b);
        // stored, and expired since: held, but not served
        let (k2, v2, b2) = hint(now - 700, 600);
        s.put_at(rec(&bundle_key(&b2), &b2), now - 700).unwrap();
        s.put_at(rec(&k2, &v2), now - 700).unwrap();
        assert!(s.get(&RecordKey::new(&k2)).is_none());
        // changed on disk (a flipped byte in the signature): not served
        let (k3, mut v3, b3) = hint(now, 600);
        let last = v3.len() - 3;
        v3[last] = if v3[last] == b'A' { b'B' } else { b'A' };
        put(&mut s, &k3, &v3, &b3);
        assert!(s.get(&RecordKey::new(&k3)).is_none());
        assert_eq!(s.len(), 6, "held until the paced pass deletes them: three hints and their bundles");
    }

    #[test]
    fn a_hint_is_not_served_without_the_bundle_it_names_and_a_bundle_only_under_its_hash() {
        // DHT Hints Profile §4 step 1, §3
        let now = crate::node::now_s();
        let mut s = open(None);
        let (k, v, b) = hint(now, 600);
        assert!(s.put(rec(&k, &v)).is_err(), "no bundle: not stored");
        s.set_unchecked(true);
        s.put(rec(&k, &v)).unwrap();
        s.set_unchecked(false);
        let ctx = Context::new(now, &s.resolver);
        assert_eq!(s.evaluate(&String::from_utf8_lossy(&v), &ctx, None).verdict.code, Some(dsip_core::RejectCode::CredentialsMissing));
        assert!(s.get(&RecordKey::new(&k)).is_none(), "no bundle: not served");
        s.put(rec(&bundle_key(&b), &b)).unwrap();
        assert!(s.get(&RecordKey::new(&k)).is_some(), "with its bundle it verifies");
        assert_eq!(s.bundle(&bundle_name(&b), now), Some(b.clone()));
        // bytes under a key they do not hash to are no bundle, and are read as a hint that does not verify
        let other = bundle_key(b"another");
        s.put(rec(&other, &b)).unwrap();
        assert!(s.get(&RecordKey::new(&other)).is_none());
    }

    /// `n` bundles of one identity, each different (another key agreement delegation), and its hint naming one of them.
    fn bundles(kp: &KeyPair, now: i64, n: u8) -> Vec<Vec<u8>> {
        (0..n)
            .map(|n| {
                let p = serde_json::json!({"type": "KeyAgreementDelegation", "subject": kp.did(),
                    "key": dsip_core::b64::encode(&dsip_core::hpke::xwing_public(&[n; 32])), "issued_at": now - 60, "expires_at": now + 86_400});
                let ka = dsip_core::envelope::sign_presenting(&dsip_core::envelope::encode_payload(&p), kp, &kp.kid(), vec![], vec![]);
                bundle_bytes(&kp.did(), &[kp.record_b64()], None, Some(&serde_json::to_value(ka).unwrap()))
            })
            .collect()
    }

    /// A hint of `identity` that `signer` issues at `at`, its id of that time too (§12.9).
    fn hint_at(identity: &KeyPair, signer: &KeyPair, bundle: &[u8], at: i64, ttl: i64) -> String {
        let id = dsip_core::ulid::Ulid::generate_at(at as u64 * 1000).to_string();
        let relay = [Endpoint::signaling("wss://relay.example/dsip")];
        let p = crate::record::hint_payload_with_id(&identity.did(), &identity.did(), &relay, at, ttl, Some(&bundle_name(bundle)), &id);
        sign_hint(&p, signer).frame()
    }

    fn naming(kp: &KeyPair, bundle: &[u8], at: i64, ttl: i64) -> Record {
        rec(&key_for(&kp.did()), hint_at(kp, kp, bundle, at, ttl).as_bytes())
    }

    /// Which of `of` are held at `now`, by index: the same from every way of asking.
    fn held(s: &DiskStore, kp: &KeyPair, of: &[Vec<u8>], now: i64) -> Vec<usize> {
        let held: Vec<usize> = (0..of.len()).filter(|&i| s.bundle(&bundle_name(&of[i]), now).is_some()).collect();
        let of_subject = s.bundles_of(&kp.did(), now);
        assert_eq!(of_subject.len(), held.len());
        for (i, b) in of.iter().enumerate() {
            let is = held.contains(&i);
            assert_eq!(of_subject.contains(b), is);
            assert_eq!(s.get_at(&RecordKey::new(&bundle_key(b)), now).is_some(), is);
            assert_eq!(s.verifies(&bundle_key(b), b, &Context::new(now, &s.resolver)), is);
        }
        held
    }

    #[test]
    fn a_bundle_no_hint_names_is_kept_300_seconds_whenever_it_is_deleted() {
        // DHT Hints Profile §4 (2.0, spec-gap 244); no paced pass runs here: what is due is judged by time
        let now = 1_790_000_000;
        let (kp, mut s) = (KeyPair::generate(), open(None));
        let of = bundles(&kp, now, 1);
        let b = || rec(&bundle_key(&of[0]), &of[0]);
        s.put_at(b(), now).unwrap();
        s.put_at(b(), now + 299).unwrap(); // again: renews nothing
        assert_eq!(held(&s, &kp, &of, now + 299), [0]);
        assert_eq!(held(&s, &kp, &of, now + 300), [] as [usize; 0]);
        assert_eq!(s.len(), 1, "on disk still");
        let late = naming(&kp, &of[0], now + 300, 3600);
        assert!(s.put_at(late.clone(), now + 300).is_err(), "a hint that names it has no bundle here");
        // put again after its time: anew
        s.put_at(b(), now + 300).unwrap();
        assert_eq!((held(&s, &kp, &of, now + 599), s.len()), (vec![0], 1));
        s.put_at(late, now + 301).unwrap();
        assert_eq!(held(&s, &kp, &of, now + 3899), [0], "named: kept while the hint lives");
        assert_eq!(held(&s, &kp, &of, now + 4199), [0], "and 300 s from its expiry");
        assert_eq!(held(&s, &kp, &of, now + 4200), [] as [usize; 0]);
    }

    #[test]
    fn a_named_bundle_stays_and_a_fifth_provisional_one_takes_the_oldests_place() {
        let now = 1_790_000_000;
        let (kp, mut s) = (KeyPair::generate(), open(None));
        let of = bundles(&kp, now, 7);
        s.put_at(rec(&bundle_key(&of[0]), &of[0]), now).unwrap();
        s.put_at(naming(&kp, &of[0], now, 3600), now).unwrap();
        for (i, b) in of.iter().enumerate().skip(1) {
            s.put_at(rec(&bundle_key(b), b), now + i as i64).unwrap();
        }
        assert_eq!(held(&s, &kp, &of, now + 6), [0, 3, 4, 5, 6]);
        assert_eq!(s.len(), 6, "the displaced ones are gone from the store: a hint and five bundles");
        // the hint removed before its time: its bundle is provisional from then, and makes a fifth
        s.remove_at(&RecordKey::new(&key_for(&kp.did())), now + 100);
        assert_eq!(held(&s, &kp, &of, now + 100), [0, 4, 5, 6]);
        assert_eq!(held(&s, &kp, &of, now + 399), [0]);
        assert_eq!(s.len(), 4);
        // a due one removed does not bring another back, and the count follows
        s.remove_at(&RecordKey::new(&bundle_key(&of[4])), now + 400);
        assert_eq!((held(&s, &kp, &of, now + 400), s.len()), (vec![], 0));
    }

    #[test]
    fn devices_that_publish_in_turn_do_not_lose_the_bundle_in_use() {
        let now = 1_790_000_000;
        let (kp, mut s) = (KeyPair::generate(), open(None));
        let of = bundles(&kp, now, 3);
        // each device: its hint, and where the node lacks the bundle, the bundle and the hint again
        for turn in 0..30 {
            let (b, at) = (&of[turn % 3], now + 200 * turn as i64);
            let hint = naming(&kp, b, at, 3600);
            if s.put_at(hint.clone(), at).is_err() {
                s.put_at(rec(&bundle_key(b), b), at).unwrap();
                s.put_at(hint, at).unwrap();
            }
            assert!(s.get_at(&RecordKey::new(&key_for(&kp.did())), at + 199).is_some());
        }
    }

    #[test]
    fn what_is_held_already_is_not_written_again() {
        let now = 1_790_000_000;
        let (kp, mut s) = (KeyPair::generate(), open(None));
        let of = bundles(&kp, now, 1);
        let hint = naming(&kp, &of[0], now, 3600);
        s.put_at(rec(&bundle_key(&of[0]), &of[0]), now).unwrap();
        s.put_at(hint.clone(), now).unwrap();
        let entries = |s: &DiskStore| {
            let r = s.db.begin_read().unwrap();
            let t = r.open_table(BUNDLE_STATE).unwrap();
            let v: Vec<_> = t.iter().unwrap().map(|i| i.unwrap().1.value()).collect();
            v
        };
        let before = entries(&s);
        s.put_at(rec(&bundle_key(&of[0]), &of[0]), now + 100).unwrap();
        s.put_at(hint, now + 100).unwrap();
        assert_eq!((entries(&s), s.len()), (before, 2));
    }

    #[test]
    fn a_revocation_outlasts_a_bundle_no_hint_ever_named() {
        // Hints Profile §4 step 2 (2.0, spec-gap 232): the bundle is provisional, gone after 300 s and with no hint of
        // the subject verified in between
        let now = 1_790_000_000;
        let mut s = open(None);
        let identity = KeyPair::generate();
        let (lost, lost_bundle) = device_bundle(&identity, now, &[]);
        let dsip = dsip_core::version::version_block(&dsip_core::version::Supported::all_known(), &[]);
        let id = dsip_core::ulid::Ulid::generate_at(now as u64 * 1000).to_string();
        let rev = dsip_core::envelope::sign(&dsip_core::delegation::revocation_payload(dsip, &id, &identity.did(), &lost.did(), now, "lost", now), &identity, &identity.kid());
        let (_, other) = device_bundle(&identity, now, std::slice::from_ref(&rev));
        let hint = rec(&key_for(&identity.did()), hint_at(&identity, &lost, &lost_bundle, now, 3600).as_bytes());
        s.put_at(rec(&bundle_key(&lost_bundle), &lost_bundle), now).unwrap();
        s.put_at(hint, now).unwrap();
        assert!(s.get_at(&RecordKey::new(&key_for(&identity.did())), now).is_some());
        s.put_at(rec(&bundle_key(&other), &other), now + 1).unwrap();
        assert_eq!(s.revocations_of(&identity.did()), vec![rev]);
        assert!(s.bundle(&bundle_name(&other), now + 301).is_none(), "the bundle that brought it is gone");
        assert!(s.get_at(&RecordKey::new(&key_for(&identity.did())), now + 301).is_none(), "and the revocation still counts");
    }

    fn scratch(name: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("dsip-store-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn the_order_of_puts_and_the_provisional_times_survive_a_restart() {
        let dir = scratch("order");
        let path = dir.join("records.redb");
        let now = 1_790_000_000;
        let kp = KeyPair::generate();
        // put in an order that is not that of their keys
        let mut of = bundles(&kp, now, 6);
        of.sort_by_key(|b| std::cmp::Reverse(bundle_key(b)));
        {
            let mut s = open(Some(&path));
            for b in &of[..4] {
                s.put_at(rec(&bundle_key(b), b), now).unwrap();
            }
        }
        {
            let mut s = open(Some(&path));
            assert_eq!(held(&s, &kp, &of, now + 10), [0, 1, 2, 3]);
            s.put_at(rec(&bundle_key(&of[4]), &of[4]), now).unwrap(); // at the same instant: the one put first goes
            assert_eq!(held(&s, &kp, &of, now + 10), [1, 2, 3, 4]);
            s.put_at(naming(&kp, &of[1], now + 20, 600), now + 20).unwrap();
        }
        let mut s = open(Some(&path));
        assert_eq!(s.len(), 5);
        assert_eq!(held(&s, &kp, &of, now + 299), [1, 2, 3, 4]);
        assert_eq!(held(&s, &kp, &of, now + 300), [1]);
        assert_eq!(held(&s, &kp, &of, now + 919), [1]);
        assert_eq!(held(&s, &kp, &of, now + 920), [] as [usize; 0]);
        s.put_at(rec(&bundle_key(&of[5]), &of[5]), now + 920).unwrap();
        assert_eq!(s.len(), 2, "what was due went with the next record of the subject; the expired hint waits for the pass");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Turn the store at `path` into what `v2026.12.20` writes: no `bundle-state`, and each bundle wanted until
    /// `wanted` says.
    fn as_the_earlier_release(path: &Path, wanted: &[(Vec<u8>, i64)]) {
        let db = Database::create(path).unwrap();
        let w = db.begin_write().unwrap();
        w.delete_table(BUNDLE_STATE).unwrap();
        {
            let mut t = w.open_table(BUNDLES).unwrap();
            for (index, until) in wanted {
                t.insert(index.as_slice(), until).unwrap();
            }
        }
        w.commit().unwrap();
    }

    #[test]
    fn a_store_an_earlier_release_wrote_opens_and_moves_back() {
        let dir = scratch("earlier");
        let path = dir.join("records.redb");
        let now = 1_790_000_000;
        let kp = KeyPair::generate();
        let of = bundles(&kp, now, 4);
        let index = |b: &[u8]| [key_for(&kp.did()), bundle_key(b)].concat();
        {
            let mut s = open(Some(&path));
            for b in &of[..3] {
                s.put_at(rec(&bundle_key(b), b), now).unwrap();
            }
            s.put_at(naming(&kp, &of[0], now, 3000), now).unwrap();
        }
        // 0: named, and put an hour's grace ago; 1: stored 100 s ago; 2: stored 1,000 s ago
        as_the_earlier_release(&path, &[(index(&of[0]), now + 3600), (index(&of[1]), now + 3500), (index(&of[2]), now + 2600)]);
        let mut s = open(Some(&path));
        assert_eq!(s.len(), 4);
        assert_eq!(held(&s, &kp, &of, now), [0, 1], "the named one, and the one stored within 300 s");
        assert_eq!(held(&s, &kp, &of, now + 200), [0]);
        assert_eq!(held(&s, &kp, &of, now + 3299), [0], "300 s past its hint's expiry");
        assert_eq!(held(&s, &kp, &of, now + 3300), [] as [usize; 0]);
        assert!(s.get_at(&RecordKey::new(&key_for(&kp.did())), now + 200).is_some(), "the hint is served");
        // the first write of the subject brings its entries over
        s.put_at(rec(&bundle_key(&of[3]), &of[3]), now + 10).unwrap();
        assert_eq!(held(&s, &kp, &of, now + 10), [0, 1, 3]);
        assert_eq!(s.len(), 4);

        // back at the earlier release: it reads `bundles` alone, whose times cover what this release holds
        let wanted = |s: &DiskStore, b: &[u8]| s.db.begin_read().unwrap().open_table(BUNDLES).unwrap().get(index(b).as_slice()).unwrap().map(|v| v.value());
        assert_eq!((wanted(&s, &of[0]), wanted(&s, &of[3])), (Some(now + 3300), Some(now + 310)));
        drop(s);
        // there a newer hint names 3 (wanted until it expires), and this release comes again: `bundle-state` still says 0
        {
            let db = Database::create(&path).unwrap();
            let w = db.begin_write().unwrap();
            w.open_table(RECORDS).unwrap().insert(key_for(&kp.did()).as_slice(), encode(&naming(&kp, &of[3], now + 20, 3600).value).as_slice()).unwrap();
            w.open_table(BUNDLES).unwrap().insert(index(&of[3]).as_slice(), now + 3620).unwrap();
            w.commit().unwrap();
        }
        let s = open(Some(&path));
        assert!(held(&s, &kp, &of, now + 3619).contains(&3));
        assert!(!held(&s, &kp, &of, now + 400).contains(&0), "named no longer");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Hints with their bundles, nearest `id` first.
    fn by_distance(id: PeerId, n: usize, at: i64) -> Vec<(Vec<u8>, Vec<u8>, Vec<u8>)> {
        use libp2p::kad::KBucketKey;
        let mut all: Vec<_> = (0..n).map(|_| hint(at, 600)).collect();
        let far = |key: Vec<u8>| KBucketKey::from(id).distance(&KBucketKey::new(key));
        all.sort_by_key(|(k, _, b)| far(k.clone()).min(far(bundle_key(b))));
        all
    }

    fn give(s: &mut DiskStore, (k, v, b): &(Vec<u8>, Vec<u8>, Vec<u8>), now: i64) -> (Placed, Result<Placed>) {
        (s.place(rec(&bundle_key(b), b), now).unwrap(), s.place(rec(k, v), now))
    }

    /// Which of `all` are held with their bundles; a hint is never held without.
    fn pairs(s: &DiskStore, all: &[(Vec<u8>, Vec<u8>, Vec<u8>)]) -> Vec<usize> {
        (0..all.len()).filter(|&i| s.raw(&all[i].0).is_some()).inspect(|&i| assert!(s.raw(&bundle_key(&all[i].2)).is_some())).collect()
    }

    /// The books say what the records are.
    fn balanced(s: &DiskStore) {
        let r = s.db.begin_read().unwrap();
        let (records, bundles, state) = (r.open_table(RECORDS).unwrap(), r.open_table(BUNDLES).unwrap(), r.open_table(BUNDLE_STATE).unwrap());
        let mut totals = Totals::default();
        for item in records.iter().unwrap() {
            let (k, v) = item.unwrap();
            let e = entry_of(&bundles, &state, &records, &s.order, k.value(), &decode(v.value()).unwrap(), v.value().len()).unwrap();
            assert_eq!(room::entry(&r, k.value()).unwrap().as_ref(), Some(&e));
            let t = &mut totals[usize::from(e.kind == Kind::Loose)];
            (t.bytes, t.records) = (t.bytes + e.bytes, t.records + 1);
        }
        assert_eq!(s.totals, totals);
    }

    /// Room for `n` hints with their bundles.
    fn for_pairs(n: usize) -> Bounds {
        Bounds { records: Some((2 * n * 16).div_ceil(15)), ..Default::default() }
    }

    #[test]
    fn a_full_store_sheds_the_hint_farthest_from_its_id_with_its_bundle() {
        // DHT Hints Profile §4 "A full store" (2.0, spec-gap 245)
        let (id, now) = (PeerId::random(), crate::node::now_s());
        let all = by_distance(id, 8, now);
        let mut s = bounded(None, Some(id), for_pairs(3));
        for i in [7, 1, 5] {
            assert!(matches!(give(&mut s, &all[i], now).1, Ok(Placed::Stored(_))));
        }
        balanced(&s);
        assert_eq!((pairs(&s, &all), s.shed()), (vec![1, 5, 7], 0));
        // a nearer one takes the farthest's place, a farther one finds none
        assert!(matches!(give(&mut s, &all[3], now).1, Ok(Placed::Stored(_))));
        assert_eq!((pairs(&s, &all), s.shed()), (vec![1, 3, 5], 1));
        assert!(s.raw(&bundle_key(&all[7].2)).is_none(), "its bundle went with it");
        let place = |i: usize| [&all[i].0, &bundle_key(&all[i].2)].map(|k| s.has_place(k, &all[i].0, Some(&bundle_key(&all[i].2)), now));
        assert_eq!([6, 4, 5].map(place), [[false; 2], [true; 2], [true; 2]]);
        assert!(matches!(give(&mut s, &all[6], now), (Placed::Stored(_), Ok(Placed::NoRoom))));
        assert_eq!((pairs(&s, &all), s.shed()), (vec![1, 3, 5], 1));
        assert!(s.bundle(&bundle_name(&all[6].2), now).is_some(), "the newcomer's bundle stays as it was: provisional");
        // what is held is replaced and put again as ever, the farthest too
        assert!(matches!(give(&mut s, &all[5], now), (Placed::Unchanged, Ok(Placed::Unchanged))));
        for i in [0, 2] {
            give(&mut s, &all[i], now).1.unwrap();
        }
        assert_eq!(pairs(&s, &all), [0, 1, 2]);
        balanced(&s);
    }

    #[test]
    fn a_node_near_the_bundles_key_keeps_the_pair_when_it_sheds() {
        // DHT Hints Profile §4 "A full store" (2.0, spec-gap 252): as far as the nearer of the two keys
        use libp2p::kad::KBucketKey;
        let now = crate::node::now_s();
        let mut all: Vec<_> = (0..24).map(|_| hint(now, 600)).collect();
        // a node whose id is nearest to the first one's bundle, and farther from its subject than from five others'
        let far = |id: PeerId, key: &[u8]| KBucketKey::from(id).distance(&KBucketKey::new(key.to_vec()));
        let id = std::iter::repeat_with(PeerId::random)
            .find(|&id| {
                all.sort_by_key(|(k, _, b)| far(id, k).min(far(id, &bundle_key(b))));
                all[1..].sort_by_key(|(k, _, _)| far(id, k));
                far(id, &all[5].0) < far(id, &all[0].0)
            })
            .unwrap();
        all.truncate(6);
        let (first_last, mut shed) = ((0..6).collect::<Vec<usize>>(), 0);
        for order in [first_last.clone(), first_last.into_iter().rev().collect()] {
            let mut s = bounded(None, Some(id), for_pairs(2));
            for i in order {
                let bundle = bundle_key(&all[i].2);
                if s.has_place(&all[i].0, &all[i].0, Some(&bundle), now) {
                    assert!(matches!(give(&mut s, &all[i], now).1, Ok(Placed::Stored(_))));
                }
            }
            let held = pairs(&s, &all);
            assert!(held.len() == 2 && held[0] == 0, "{held:?}");
            shed += s.shed();
            balanced(&s);
        }
        assert!(shed > 0, "coming last, it takes the place of one whose subject is nearer");
    }

    #[test]
    fn the_bound_is_in_bytes() {
        let (id, now) = (PeerId::random(), crate::node::now_s());
        let all = by_distance(id, 450, now);
        let mut s = bounded(None, Some(id), Bounds { bytes: room::MIN_STORE_BYTES, records: None });
        for p in all.iter().rev() {
            give(&mut s, p, now).1.unwrap();
            assert!(s.bytes() <= room::MIN_STORE_BYTES);
        }
        let held = pairs(&s, &all);
        assert!(held.len() > 100 && held.len() < 450, "{}", held.len());
        assert_eq!(held, (0..held.len()).collect::<Vec<_>>(), "the nearest ones");
        balanced(&s);
    }

    #[test]
    fn bundles_no_hint_names_take_no_hints_place() {
        // Impl: they have a sixteenth of the store for themselves
        let (id, now) = (PeerId::random(), crate::node::now_s());
        let all = by_distance(id, 40, now);
        let mut s = bounded(None, Some(id), for_pairs(4));
        for p in &all[30..34] {
            give(&mut s, p, now).1.unwrap();
        }
        // from the farthest to the nearest: each finds a place, and all of them together only that of four
        for (_, _, b) in all[..30].iter().rev() {
            assert!(matches!(s.place(rec(&bundle_key(b), b), now), Ok(Placed::Stored(_))));
        }
        assert_eq!(pairs(&s, &all), [30, 31, 32, 33]);
        let loose: Vec<usize> = (0..30).filter(|&i| s.bundle(&bundle_name(&all[i].2), now).is_some()).collect();
        assert_eq!(loose, [0, 1, 2, 3], "those of the nearest subjects");
        assert!(matches!(s.place(rec(&bundle_key(&all[39].2), &all[39].2), now), Ok(Placed::NoRoom)));
        // past their time they give way whatever their subject
        assert!(matches!(s.place(rec(&bundle_key(&all[39].2), &all[39].2), now + 300), Ok(Placed::Stored(_))));
        balanced(&s);
    }

    #[test]
    fn what_is_past_its_time_goes_first() {
        let (id, now) = (PeerId::random(), crate::node::now_s());
        let mut all = by_distance(id, 3, now);
        let (early, late) = (by_distance(id, 1, now - 500).remove(0), all.pop().unwrap());
        let mut s = bounded(None, Some(id), for_pairs(2));
        give(&mut s, &all[1], now).1.unwrap();
        give(&mut s, &early, now).1.unwrap();
        // expired at now + 100, however near it is
        assert!(matches!(give(&mut s, &late, now + 100).1, Ok(Placed::Stored(_))));
        assert!(s.raw(&early.0).is_none());
        assert!(s.raw(&all[1].0).is_some() && s.raw(&late.0).is_some());
        balanced(&s);
    }

    #[test]
    fn a_store_without_an_id_sheds_the_hint_nearest_its_end() {
        let now = crate::node::now_s();
        let all: Vec<_> = [300, 100, 400, 200, 50].iter().map(|ago| hint(now - ago, 600)).collect();
        let mut s = bounded(None, None, for_pairs(3));
        for p in &all[..4] {
            give(&mut s, p, now).1.unwrap();
        }
        assert_eq!(pairs(&s, &all), [0, 1, 3], "not the one that ends in 200 s");
        give(&mut s, &all[4], now).1.unwrap();
        assert_eq!(pairs(&s, &all), [1, 3, 4]);
        assert!(matches!(give(&mut s, &all[2], now).1, Ok(Placed::NoRoom)));
        balanced(&s);
    }

    #[test]
    fn the_books_survive_a_restart_and_are_made_anew_for_an_earlier_releases_store_or_another_id() {
        let dir = scratch("books");
        let path = dir.join("records.redb");
        let (id, now) = (PeerId::random(), crate::node::now_s());
        let all = by_distance(id, 6, now);
        let first = {
            let mut s = bounded(Some(&path), Some(id), for_pairs(4));
            for p in &all[2..] {
                give(&mut s, p, now).1.unwrap();
            }
            s.flush();
            s.totals
        };
        let second = {
            let mut s = bounded(Some(&path), Some(id), for_pairs(4));
            assert_eq!(s.totals, first);
            give(&mut s, &all[1], now).1.unwrap();
            assert_eq!(pairs(&s, &all), [1, 2, 3, 4]);
            balanced(&s);
            s.flush();
            s.totals
        };
        // as an earlier release leaves it: no books
        {
            let db = Database::create(&path).unwrap();
            let w = db.begin_write().unwrap();
            for t in ["room-order", "room-due"] {
                assert!(w.delete_table(TableDefinition::<&[u8], ()>::new(t)).unwrap());
            }
            w.delete_table(TableDefinition::<&[u8], &[u8]>::new("room-entries")).unwrap();
            w.commit().unwrap();
        }
        {
            let mut s = bounded(Some(&path), Some(id), for_pairs(4));
            assert_eq!(s.totals, second);
            balanced(&s);
            give(&mut s, &all[0], now).1.unwrap();
            assert_eq!(pairs(&s, &all), [0, 1, 2, 3]);
            s.flush();
        }
        // the same store under another id, and a smaller bound: it comes down with the next tick, by the new distance
        let other = PeerId::random();
        let mut s = bounded(Some(&path), Some(other), for_pairs(2));
        balanced(&s);
        s.trim(now);
        let mut near: Vec<usize> = (0..4).collect();
        near.sort_by_key(|&i| s.order.rank(&all[i].0, Some(&bundle_key(&all[i].2)), 0));
        near.truncate(2);
        near.sort();
        assert_eq!(pairs(&s, &all), near);
        balanced(&s);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn what_an_earlier_release_wrote_in_between_is_put_right_by_the_pass() {
        let dir = scratch("between");
        let path = dir.join("records.redb");
        let (id, now) = (PeerId::random(), 1_790_000_000);
        let kp = KeyPair::generate();
        let of = bundles(&kp, now, 1);
        {
            let mut s = bounded(Some(&path), Some(id), Bounds::default());
            s.put_at(rec(&bundle_key(&of[0]), &of[0]), now).unwrap();
            s.put_at(naming(&kp, &of[0], now, 600), now).unwrap();
            s.flush();
        }
        let key = key_for(&kp.did());
        let newer = naming(&kp, &of[0], now + 500, 3600);
        {
            let db = Database::create(&path).unwrap();
            let w = db.begin_write().unwrap();
            w.open_table(RECORDS).unwrap().insert(key.as_slice(), encode(&newer.value).as_slice()).unwrap();
            w.commit().unwrap();
        }
        let mut s = bounded(Some(&path), Some(id), Bounds::default());
        let due = |s: &DiskStore| room::entry(&s.db.begin_read().unwrap(), &key).unwrap().unwrap().due;
        assert_eq!(due(&s), now + 600, "as many records: not noticed at open");
        for (k, v) in s.batch_after(None, 10) {
            s.keep_books(&k, &v);
        }
        assert_eq!(due(&s), now + 4100);
        balanced(&s);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_store_survives_a_reopen_and_is_walked_in_batches() {
        let dir = std::env::temp_dir().join(format!("dsip-store-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("records.redb");
        let now = crate::node::now_s();
        let keys: Vec<Vec<u8>> = {
            let mut s = open(Some(&path));
            let mut keys = vec![];
            for _ in 0..550 {
                let (k, v, b) = hint(now, 600);
                put(&mut s, &k, &v, &b);
                keys.push(k);
                keys.push(bundle_key(&b));
            }
            s.set_held(&keys[0], true);
            keys
        };
        let s = open(Some(&path));
        assert_eq!(s.len(), 1100, "counted again at open: 550 hints and their bundles");
        assert_eq!(s.held_keys(), vec![keys[0].clone()]);
        // the iterator reads BATCH at a time and sees every record once, in key order
        let walked: Vec<Vec<u8>> = s.records().map(|r| r.key.to_vec()).collect();
        let mut sorted = keys.clone();
        sorted.sort();
        assert_eq!(walked, sorted);
        // a paced pass resumes after its cursor
        let first = s.batch_after(None, 700);
        let rest = s.batch_after(first.last().map(|(k, _)| k.as_slice()), 700);
        assert_eq!((first.len(), rest.len()), (700, 400));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
