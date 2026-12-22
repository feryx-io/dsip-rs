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
//! verified with the bundle the store holds under the name the hint gives. Spec: DHT Hints Profile §4 — a node keeps
//! a bundle for as long as it holds an unexpired hint that names it, and holds at most [`MAX_BUNDLES_PER_SUBJECT`]
//! for one subject, dropping the one named by the oldest hint.
//! Spec: DHT Hints Profile §4 step 2 (2.0, spec-gap 232) — the revocations in every bundle held for a subject count
//! when a hint of that subject is verified, and the ones verified are kept (the `revocations` table) for as long as
//! a hint of the subject is held, so they outlast the bundle that brought them.
//! Impl: the `bundles` table keeps, per subject and bundle, the time until which the bundle is wanted: the latest
//! `expires_at` of a stored hint that named it, and at least [`BUNDLE_GRACE_S`] after it was last stored, since a
//! publisher puts a bundle before the first hint that names it (§3) and a waker's next scheduled hint may follow the
//! last one's expiry (spec-gap 205 leaves that time open). The paced pass deletes a bundle past that time.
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

use crate::record::{bundle_key, bundle_key_of_name, check_bundle_alone, evaluate_held, key_for, Evaluation, HeldBundles};

/// (key, frame) pairs read from the store.
type Pairs = Vec<(Vec<u8>, Vec<u8>)>;

/// key (the subject's multihash) → the hint's frame.
const RECORDS: TableDefinition<&[u8], &[u8]> = TableDefinition::new("records");
/// keys of the records this node publishes itself (posted to it, re-announced on its republish interval).
const HELD: TableDefinition<&[u8], ()> = TableDefinition::new("held");

/// (subject's key ‖ bundle's key) → the time until which the bundle is wanted.
const BUNDLES: TableDefinition<&[u8], i64> = TableDefinition::new("bundles");

/// (subject's key ‖ SHA-256 of the record's frame) → a `delegation-revocation` of the subject, as its frame: the
/// ones this node verified in the bundles held for the subject, kept while a hint of the subject is held.
const REVOCATIONS: TableDefinition<&[u8], &[u8]> = TableDefinition::new("revocations");

/// The most revocations a node keeps for one subject. Impl: the profile sets no number; two bundles' worth for
/// each of the bundles a subject may have here. Past it the one with the earliest `revoked_at` goes.
pub const MAX_REVOCATIONS_PER_SUBJECT: usize = 8;

/// The most credential bundles a node holds for one subject.
///
/// Spec: DHT Hints Profile §4.
pub const MAX_BUNDLES_PER_SUBJECT: usize = 4;

/// How long a bundle is kept after it was last stored, when no unexpired hint names it: one hint lifetime.
///
/// Impl: see the module documentation (spec-gap 205 leaves the time open).
pub const BUNDLE_GRACE_S: i64 = dsip_core::HINT_MAX_VALIDITY_S;

impl HeldBundles for DiskStore {
    fn named(&self, name: &str) -> Option<Vec<u8>> {
        self.bundle(name)
    }

    fn of_subject(&self, subject: &str) -> Vec<Vec<u8>> {
        self.bundles_of(subject)
    }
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

/// `(subject, credentials, expires_at)` of a hint's frame, unchecked: the node verified it before storing it.
fn hint_names(frame: &[u8]) -> Option<(String, String, i64)> {
    let env = dsip_core::envelope::Envelope::from_frame(std::str::from_utf8(frame).ok()?).ok()?;
    let p: serde_json::Value = serde_json::from_slice(&dsip_core::b64::decode(&env.payload)?).ok()?;
    Some((p["subject"].as_str()?.to_string(), p["credentials"].as_str()?.to_string(), p["expires_at"].as_i64()?))
}

/// Records read per batch when walking the store.
const BATCH: usize = 512;

/// Default bound on the records a node holds (`[overlay] max_records`).
pub const DEFAULT_MAX_RECORDS: usize = 1_000_000;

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
    max_records: usize,
    count: usize,
    providers: MemoryStore,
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

    /// Open (or create) the store at `path`, or in memory without one. `max_records` bounds what it holds: a store
    /// at the bound refuses new keys (libp2p's `MaxRecords`), and replacing a held key is always allowed.
    /// `cache_bytes` is the page cache's size: the store's memory, however much it holds.
    pub fn open(path: Option<&Path>, local: PeerId, resolver: StaticResolver, max_records: usize, cache_bytes: usize) -> crate::error::Result<DiskStore> {
        let open = || -> std::result::Result<(Database, usize), String> {
            let mut b = Database::builder();
            b.set_cache_size(cache_bytes);
            let db = match path {
                Some(p) => b.create(p).map_err(db_err)?,
                None => b.create_with_backend(redb::backends::InMemoryBackend::new()).map_err(db_err)?,
            };
            let w = db.begin_write().map_err(db_err)?;
            let count = {
                let t = w.open_table(RECORDS).map_err(db_err)?;
                w.open_table(HELD).map_err(db_err)?;
                w.open_table(BUNDLES).map_err(db_err)?;
                w.open_table(REVOCATIONS).map_err(db_err)?;
                t.len().map_err(db_err)? as usize
            };
            w.commit().map_err(db_err)?;
            Ok((db, count))
        };
        let (db, count) = open().map_err(|detail| crate::error::Error::Store {
            at: path.map(|p| p.display().to_string()).unwrap_or_else(|| "(memory)".into()),
            detail,
        })?;
        Ok(DiskStore { db, resolver, lifetime: Default::default(), max_records, count, providers: MemoryStore::new(local) })
    }

    /// Records held.
    pub fn len(&self) -> usize {
        self.count
    }

    /// Whether nothing is held.
    pub fn is_empty(&self) -> bool {
        self.count == 0
    }

    /// The bound on records held.
    pub fn max_records(&self) -> usize {
        self.max_records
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

    /// The credential bundle named `name` (a hint's `credentials`), if held: bytes that hash to that name.
    ///
    /// Spec: DHT Hints Profile §2.1, §4 step 1.
    pub fn bundle(&self, name: &str) -> Option<Vec<u8>> {
        let key = bundle_key_of_name(name)?;
        self.raw(&key).filter(|b| bundle_key(b) == key)
    }

    /// The credential bundles held for `subject`, at most [`MAX_BUNDLES_PER_SUBJECT`].
    ///
    /// Spec: DHT Hints Profile §4 step 2 (2.0, spec-gap 232) — the revocations of every bundle a node holds for a
    /// subject count when a hint of that subject is verified.
    pub fn bundles_of(&self, subject: &str) -> Vec<Vec<u8>> {
        let prefix = key_for(subject);
        let read = || -> std::result::Result<Vec<Vec<u8>>, redb::Error> {
            let r = self.db.begin_read()?;
            let t = r.open_table(BUNDLES)?;
            let mut keys = vec![];
            for item in t.range::<&[u8]>(prefix.as_slice()..)? {
                let (k, _) = item?;
                if !k.value().starts_with(&prefix) {
                    break;
                }
                keys.push(k.value()[prefix.len()..].to_vec());
            }
            Ok(keys)
        };
        read().unwrap_or_default().into_iter().filter_map(|k| self.raw(&k).filter(|b| bundle_key(b) == k)).collect()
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
        let Some(subject) = hint_subject(frame.as_bytes()) else { return evaluate_held(frame, ctx, existing, self) };
        let kept = self.revocations_of(&subject);
        let ev = if kept.is_empty() {
            evaluate_held(frame, ctx, existing, self)
        } else {
            // the node's own held revocations are verified with the records the hint is verified with
            let with = Context {
                now: ctx.now,
                resolver: ctx.resolver,
                delegations: ctx.delegations.clone(),
                seen_ids: ctx.seen_ids.clone(),
                supported: ctx.supported.clone(),
                revocations: ctx.revocations.iter().cloned().chain(kept).collect(),
                key_records: ctx.key_records.clone(),
                addressed_as: ctx.addressed_as.clone(),
                router: ctx.router,
                delegation_lifetime: ctx.delegation_lifetime.clone(),
            };
            evaluate_held(frame, &with, existing, self)
        };
        if !ev.revocations.is_empty() && (ev.hint.is_some() || self.raw(&key_for(&subject)).is_some()) {
            self.keep_revocations(&subject, &ev.revocations);
        }
        ev
    }

    /// Whether the value held under `key` still verifies at `ctx.now`: a hint with its bundle, unexpired; a bundle
    /// by its hash and its §2.1 check, while it is wanted (see the module documentation).
    ///
    /// Spec: DHT Hints Profile §4.
    pub fn verifies(&self, key: &[u8], value: &[u8], ctx: &Context) -> bool {
        if bundle_key(value) == key {
            return check_bundle_alone(value, ctx).is_ok() && self.bundle_wanted(key, value, ctx.now);
        }
        std::str::from_utf8(value).is_ok_and(|frame| self.evaluate(frame, ctx, None).hint.is_some_and(|h| key_for(&h.subject) == key))
    }

    /// Whether `value` under `key` is a bundle that the unexpired hint held for its subject does not name: such a
    /// bundle is kept while it is wanted, and not re-announced.
    ///
    /// Impl: a node that re-announced every bundle it holds would renew it at its peers, and they at it, for ever;
    /// a bundle travels with the hints that name it (DHT Hints Profile §3: a publisher puts it again as it does its
    /// hints).
    pub fn is_idle_bundle(&self, key: &[u8], value: &[u8], now: i64) -> bool {
        if bundle_key(value) != key {
            return false;
        }
        let named = bundle_subject(value)
            .and_then(|subject| self.raw(&key_for(&subject)))
            .and_then(|hint| hint_names(&hint))
            .is_some_and(|(_, name, expires_at)| expires_at > now && bundle_key_of_name(&name).as_deref() == Some(key));
        !named
    }

    /// Whether the bundle `value` under `key` is still wanted at `now`.
    fn bundle_wanted(&self, key: &[u8], value: &[u8], now: i64) -> bool {
        let Some(subject) = bundle_subject(value) else { return false };
        let index = [key_for(&subject).as_slice(), key].concat();
        let read = || -> std::result::Result<Option<i64>, redb::Error> {
            let r = self.db.begin_read()?;
            Ok(r.open_table(BUNDLES)?.get(index.as_slice())?.map(|v| v.value()))
        };
        read().ok().flatten().is_some_and(|until| until > now)
    }

    /// Note in the bundle index what storing `value` under `key` means: a bundle is wanted for [`BUNDLE_GRACE_S`]
    /// more, and the bundle a hint names until that hint expires. The bundles a subject has past
    /// [`MAX_BUNDLES_PER_SUBJECT`] are dropped, the one wanted least long first (the one named by the oldest hint).
    ///
    /// Spec: DHT Hints Profile §4.
    fn note_bundle(&mut self, key: &[u8], value: &[u8]) {
        let (subject, bundle, until) = if bundle_key(value) == key {
            let Some(subject) = bundle_subject(value) else { return };
            (subject, key.to_vec(), crate::node::now_s() + BUNDLE_GRACE_S)
        } else {
            let Some((subject, name, expires_at)) = hint_names(value) else { return };
            let Some(bundle) = bundle_key_of_name(&name) else { return };
            (subject, bundle, expires_at)
        };
        let prefix = key_for(&subject);
        let index = [prefix.as_slice(), bundle.as_slice()].concat();
        let write = |db: &Database| -> std::result::Result<Vec<Vec<u8>>, redb::Error> {
            let mut w = db.begin_write()?;
            w.set_durability(Durability::None);
            let mut dropped = vec![];
            {
                let mut t = w.open_table(BUNDLES)?;
                let held = t.get(index.as_slice())?.map(|v| v.value());
                t.insert(index.as_slice(), held.map_or(until, |h| h.max(until)))?;
                let mut of: Vec<(i64, Vec<u8>)> = vec![];
                for item in t.range::<&[u8]>(prefix.as_slice()..)? {
                    let (k, v) = item?;
                    if !k.value().starts_with(&prefix) {
                        break;
                    }
                    // the one being noted stays: it is the newest, whatever its time says
                    if k.value() != index.as_slice() {
                        of.push((v.value(), k.value().to_vec()));
                    }
                }
                of.sort();
                while of.len() >= MAX_BUNDLES_PER_SUBJECT {
                    let (_, k) = of.remove(0);
                    t.remove(k.as_slice())?;
                    dropped.push(k[prefix.len()..].to_vec());
                }
            }
            w.commit()?;
            Ok(dropped)
        };
        match write(&self.db) {
            Ok(dropped) => {
                for k in dropped {
                    self.remove(&RecordKey::new(&k));
                }
            }
            Err(e) => tracing::warn!("record store: noting a bundle failed: {e}"),
        }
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

    /// Make every write since the last flush durable (an empty commit at full durability), and free the pages they
    /// replaced: redb frees pages only on a durable commit.
    pub fn flush(&mut self) {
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

impl RecordStore for DiskStore {
    type RecordsIter<'a> = Records<'a>;
    type ProvidedIter<'a> = <MemoryStore as RecordStore>::ProvidedIter<'a>;

    /// Spec: DHT Hints Profile §4 — verified on the way out; one that no longer verifies is not returned. §3 — a
    /// bundle is returned when it hashes to its key and passes §2.1's check.
    fn get(&self, k: &RecordKey) -> Option<Cow<'_, Record>> {
        let value = self.raw(k.as_ref())?;
        let mut ctx = Context::new(crate::node::now_s(), &self.resolver);
        ctx.delegation_lifetime = self.lifetime.clone();
        if bundle_key(&value) == k.as_ref() {
            check_bundle_alone(&value, &ctx).ok()?;
        } else {
            self.evaluate(&String::from_utf8_lossy(&value), &ctx, None).hint?;
        }
        Some(Cow::Owned(Record { key: k.clone(), value, publisher: None, expires: None }))
    }

    fn put(&mut self, r: Record) -> Result<()> {
        if r.value.len() >= MAX_VALUE_BYTES {
            return Err(Error::ValueTooLarge);
        }
        let key = r.key.as_ref();
        let write = |db: &Database, check_new: bool, at_bound: bool| -> std::result::Result<std::result::Result<bool, Error>, redb::Error> {
            let mut w = db.begin_write()?;
            w.set_durability(Durability::None);
            let new = {
                let mut t = w.open_table(RECORDS)?;
                let new = t.get(key)?.is_none();
                if check_new && new && at_bound {
                    return Ok(Err(Error::MaxRecords));
                }
                t.insert(key, encode(&r.value).as_slice())?;
                new
            };
            w.commit()?;
            Ok(Ok(new))
        };
        match write(&self.db, true, self.count >= self.max_records) {
            Ok(Ok(new)) => {
                self.count += usize::from(new);
                self.note_bundle(key, &r.value);
                Ok(())
            }
            Ok(Err(e)) => Err(e),
            Err(e) => {
                tracing::warn!("record store: storing a record failed: {e}");
                Err(Error::MaxRecords)
            }
        }
    }

    fn remove(&mut self, k: &RecordKey) {
        let write = || -> std::result::Result<bool, redb::Error> {
            let mut w = self.db.begin_write()?;
            w.set_durability(Durability::None);
            let gone = {
                let mut t = w.open_table(RECORDS)?;
                let removed = t.remove(k.as_ref())?.map(|v| decode(v.value()));
                w.open_table(HELD)?.remove(k.as_ref())?;
                // a bundle leaves the index with its record
                let value = removed.as_ref().and_then(|v| v.as_deref());
                if let Some(subject) = value.filter(|v| bundle_key(v) == k.as_ref()).and_then(bundle_subject) {
                    w.open_table(BUNDLES)?.remove([key_for(&subject).as_slice(), k.as_ref()].concat().as_slice())?;
                } else if value.is_some() {
                    // a hint: the revocations kept of its subject go with it (Hints Profile §4 step 2: kept for as
                    // long as a hint of the subject is held). The index begins with the hint's own key.
                    let mut t = w.open_table(REVOCATIONS)?;
                    let mut kept = vec![];
                    for item in t.range::<&[u8]>(k.as_ref()..)? {
                        let (key, _) = item?;
                        if !key.value().starts_with(k.as_ref()) {
                            break;
                        }
                        kept.push(key.value().to_vec());
                    }
                    for key in kept {
                        t.remove(key.as_slice())?;
                    }
                }
                removed.is_some()
            };
            w.commit()?;
            Ok(gone)
        };
        match write() {
            Ok(true) => self.count = self.count.saturating_sub(1),
            Ok(false) => {}
            Err(e) => tracing::warn!("record store: removing a record failed: {e}"),
        }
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
        let p = hint_payload(&kp.did(), &kp.did(), &[Endpoint::signaling("wss://relay.example/dsip")], issued_at, issued_at, ttl, Some(&bundle_name(&bundle)));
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

    fn open(path: Option<&Path>, max: usize) -> DiskStore {
        DiskStore::open(path, PeerId::random(), StaticResolver::default(), max, 16 << 20).unwrap()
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
        let p = hint_payload(&identity.did(), &identity.did(), &[Endpoint::signaling("wss://relay.example/dsip")], now, now, 600, Some(&bundle_name(bundle)));
        sign_hint(&p, device).frame()
    }

    #[test]
    fn a_revocation_in_any_bundle_held_for_the_subject_refuses_a_hint_and_is_kept() {
        // Hints Profile §4 step 2 (2.0, spec-gap 232): the revocation travels in the bundle of the device that
        // remains; the revoked device's hint names its own bundle, which carries none, and is refused all the same
        let now = crate::node::now_s();
        let mut s = open(None, 10);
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
        let mut s = open(None, 10);
        let (k, v, b) = hint(now, 600);
        put(&mut s, &k, &v, &b);
        assert_eq!(s.get(&RecordKey::new(&k)).unwrap().value, v);
        // its bundle is a record of its own, returned as its bytes
        assert_eq!(s.get(&RecordKey::new(&bundle_key(&b))).unwrap().value, b);
        // expired: held, but not served
        let (k2, v2, b2) = hint(now - 3600, 600);
        put(&mut s, &k2, &v2, &b2);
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
        let mut s = open(None, 10);
        let (k, v, b) = hint(now, 600);
        s.put(rec(&k, &v)).unwrap();
        let ctx = Context::new(now, &s.resolver);
        assert_eq!(s.evaluate(&String::from_utf8_lossy(&v), &ctx, None).verdict.code, Some(dsip_core::RejectCode::CredentialsMissing));
        assert!(s.get(&RecordKey::new(&k)).is_none(), "no bundle: not served");
        s.put(rec(&bundle_key(&b), &b)).unwrap();
        assert!(s.get(&RecordKey::new(&k)).is_some(), "with its bundle it verifies");
        assert_eq!(s.bundle(&bundle_name(&b)), Some(b.clone()));
        // bytes under a key they do not hash to are no bundle, and are read as a hint that does not verify
        let other = bundle_key(b"another");
        s.put(rec(&other, &b)).unwrap();
        assert!(s.get(&RecordKey::new(&other)).is_none());
        // a bundle is wanted while a stored hint names it, and for a grace after it was stored
        let ctx = Context::new(now, &s.resolver);
        assert!(s.verifies(&bundle_key(&b), &b, &ctx));
        assert!(!s.is_idle_bundle(&bundle_key(&b), &b, now), "the held hint names it");
        let later = Context::new(now + BUNDLE_GRACE_S + 1, &s.resolver);
        assert!(!s.verifies(&bundle_key(&b), &b, &later), "no longer wanted once its hint has expired and the grace has passed");
    }

    #[test]
    fn a_subject_holds_at_most_four_bundles() {
        // DHT Hints Profile §4: the one named by the oldest hint is dropped
        let mut s = open(None, 100);
        let kp = KeyPair::generate();
        let now = crate::node::now_s();
        let ka = |n: i64| {
            let p = serde_json::json!({"type": "KeyAgreementDelegation", "subject": kp.did(),
                "key": dsip_core::b64::encode(&dsip_core::hpke::xwing_public(&[n as u8; 32])), "issued_at": now - 60, "expires_at": now + 86_400});
            serde_json::to_value(dsip_core::envelope::sign_presenting(&dsip_core::envelope::encode_payload(&p), &kp, &kp.kid(), vec![], vec![])).unwrap()
        };
        let mut bundles = vec![];
        for n in 0..5i64 {
            // five bundles of one subject, each named by a hint that expires later than the one before
            let b = bundle_bytes(&kp.did(), &[kp.record_b64()], None, Some(&ka(n)));
            let at = now + n;
            let p = hint_payload(&kp.did(), &kp.did(), &[Endpoint::signaling("wss://relay.example/dsip")], at, at, 3600, Some(&bundle_name(&b)));
            put(&mut s, &key_for(&kp.did()), sign_hint(&p, &kp).frame().as_bytes(), &b);
            bundles.push(b);
        }
        assert!(s.bundle(&bundle_name(&bundles[0])).is_none(), "the bundle of the oldest hint went");
        for b in &bundles[1..] {
            assert!(s.bundle(&bundle_name(b)).is_some());
        }
        assert_eq!(s.len(), 5, "one hint and four bundles");
    }

    #[test]
    fn at_the_bound_a_new_key_is_refused_and_a_held_one_still_replaced() {
        let now = crate::node::now_s();
        let mut s = open(None, 2);
        let (a, va, _) = hint(now, 600);
        let (b, vb, _) = hint(now, 600);
        let (c, vc, _) = hint(now, 600);
        s.put(rec(&a, &va)).unwrap();
        s.put(rec(&b, &vb)).unwrap();
        assert!(matches!(s.put(rec(&c, &vc)), Err(Error::MaxRecords)));
        s.put(rec(&a, &vb)).unwrap(); // a replacement, not a new key
        assert_eq!(s.len(), 2);
        s.remove(&RecordKey::new(&a));
        assert_eq!(s.len(), 1);
        s.put(rec(&c, &vc)).unwrap();
        assert_eq!(s.len(), 2);
    }

    #[test]
    fn the_store_survives_a_reopen_and_is_walked_in_batches() {
        let dir = std::env::temp_dir().join(format!("dsip-store-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("records.redb");
        let now = crate::node::now_s();
        let keys: Vec<Vec<u8>> = {
            let mut s = open(Some(&path), 2000);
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
        let s = open(Some(&path), 5000);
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
