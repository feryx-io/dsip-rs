//! How much a node's record store may hold, what it holds, and what goes first when there is no more room.
//!
//! Spec: DHT Hints Profile §4 "A full store" (2.0, spec-gap 245) — the store is bounded in bytes; at the bound the hint
//! farthest from the node's own id goes, with the bundle it names, and a newcomer only when it is the farthest; a hint is
//! as far as the nearer of two keys, its own and that of the bundle it names (spec-gap 252); a node with no id sheds the hint nearest its `expires_at`.
//!
//! Spec: §4 (2.0, spec-gap 245) — "a bundle that no held hint names MUST NOT take the place of a hint and its bundle",
//! and "a node SHOULD keep a part of its bound for them". Impl: the bound has two parts, each for itself. Hints and the bundles they name have fifteen sixteenths; bundles no
//! held hint names have the last sixteenth ([`LOOSE_SHARE`]). A publisher puts a bundle before the hint that names it
//! (§3), so there must be room for one; and since any number of bundles can be made that no hint will ever name, none of
//! them may take the place of a hint and its bundle. Among themselves the unnamed ones go by the same order, each as the
//! hint it was put for.
//! Impl: what is past its time goes before anything that is not: it is only on disk until the paced pass comes by.
//!
//! The books: for every record an entry says what it is, what it takes, when it ends and where it comes in the order.
//! Two indexes over the entries give the first to end and the first to go without a look at anything else, and the
//! totals are kept with them; all of it changes in the transaction that changes the records.

// redb's own error, turned into a log line or the crate's where it leaves the store
#![allow(clippy::result_large_err)]

use redb::{ReadableTable, ReadableTableMetadata, Table, TableDefinition, WriteTransaction};
use sha2::{Digest, Sha256};

/// key → [`Entry`], encoded.
const ENTRIES: TableDefinition<&[u8], &[u8]> = TableDefinition::new("room-entries");
/// (part ‖ rank ‖ key) of every hint and every bundle no held hint names: the last of a part is the first to go.
const ORDER: TableDefinition<&[u8], ()> = TableDefinition::new("room-order");
/// (part ‖ due ‖ key) of the same: the first of a part is the first to end.
const DUE: TableDefinition<&[u8], ()> = TableDefinition::new("room-due");
/// "order": what the ranks were made with ([`Order::name`]); "pairs" and "loose": the totals of each part.
const BOOKS: TableDefinition<&str, &[u8]> = TableDefinition::new("room-books");

/// The share of the bound that bundles no held hint names may take: one part in this many.
pub const LOOSE_SHARE: u64 = 16;

/// The least a store is bounded at, in bytes: a smaller bound is taken as this one, which has room for a few unnamed
/// bundles of the largest size.
pub const MIN_STORE_BYTES: u64 = 4 << 20;

/// How much a store may hold.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Bounds {
    /// Bytes of disk its records take, by the pages the database gives them, at least [`MIN_STORE_BYTES`].
    pub bytes: u64,
    /// Records, hints and bundles alike, where an operator bounds those too.
    pub records: Option<usize>,
}

impl Default for Bounds {
    fn default() -> Self {
        Bounds { bytes: crate::store::DEFAULT_MAX_BYTES, records: None }
    }
}

/// The bytes of disk a record of `stored` bytes takes with its key and its places in the indexes.
///
/// Impl: redb gives a value that does not fit a 4 KB page beside others a leaf of its own, of a power of two pages, so
/// a hint takes 8 KB and a bundle 32 KB, whatever their exact lengths.
pub(crate) fn takes(stored: usize) -> u64 {
    const PAGE: usize = 4096;
    const INDEXES: usize = 512;
    let with_key = stored + 64;
    let leaf = if with_key <= PAGE / 2 { with_key } else { with_key.div_ceil(PAGE).next_power_of_two() * PAGE };
    (leaf + INDEXES) as u64
}

/// What a record is to the bound.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Kind {
    Hint,
    /// A bundle the held hint names: it comes and goes with the hint.
    Named,
    /// A bundle no held hint names.
    Loose,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Part {
    Pairs = 0,
    Loose = 1,
}

/// The books' line for one record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Entry {
    pub(crate) kind: Kind,
    pub(crate) bytes: u64,
    /// The first instant it is of no use (a named bundle: its hint says).
    pub(crate) due: i64,
    /// Its place in the order: the highest goes first.
    pub(crate) rank: [u8; 32],
    /// The key of its subject.
    pub(crate) subject: Vec<u8>,
}

impl Entry {
    fn part(&self) -> Part {
        if self.kind == Kind::Loose { Part::Loose } else { Part::Pairs }
    }

    fn encode(&self) -> Vec<u8> {
        let mut out = vec![self.kind as u8];
        out.extend_from_slice(&self.bytes.to_be_bytes());
        out.extend_from_slice(&self.due.to_be_bytes());
        out.extend_from_slice(&self.rank);
        out.extend_from_slice(&self.subject);
        out
    }

    fn decode(b: &[u8]) -> Option<Entry> {
        let kind = match b.first()? {
            0 => Kind::Hint,
            1 => Kind::Named,
            2 => Kind::Loose,
            _ => return None,
        };
        Some(Entry {
            kind,
            bytes: u64::from_be_bytes(b.get(1..9)?.try_into().ok()?),
            due: i64::from_be_bytes(b.get(9..17)?.try_into().ok()?),
            rank: b.get(17..49)?.try_into().ok()?,
            subject: b.get(49..)?.to_vec(),
        })
    }

    fn in_order(&self, key: &[u8]) -> Vec<u8> {
        [&[self.part() as u8], self.rank.as_slice(), key].concat()
    }

    fn in_due(&self, key: &[u8]) -> Vec<u8> {
        [&[self.part() as u8], self.due.max(0).to_be_bytes().as_slice(), key].concat()
    }
}

/// Which hint goes first.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Order {
    /// The one whose key is farthest from this node's id, as Kademlia has the distance: the exclusive or of the
    /// SHA-256 of each.
    Distance([u8; 32]),
    /// The one nearest its `expires_at`: a node that has no id.
    Expiry,
}

impl Order {
    pub(crate) fn of(id: Option<&libp2p::PeerId>) -> Order {
        id.map_or(Order::Expiry, |id| Order::Distance(Sha256::digest(id.to_bytes()).into()))
    }

    /// The rank of a hint whose subject's key is `subject`, that names the bundle whose key is `bundle` and ends at
    /// `due`, or of that bundle.
    ///
    /// Spec: DHT Hints Profile §4 "A full store" (2.0, spec-gap 252) — a hint is as far as the nearer of two keys, its
    /// own and that of the bundle it names. Impl: a bundle whose hint is still to come is as far as that hint will be.
    pub(crate) fn rank(&self, subject: &[u8], bundle: Option<&[u8]>, due: i64) -> [u8; 32] {
        let distance = |id: &[u8; 32], key: &[u8]| {
            let mut d: [u8; 32] = Sha256::digest(key).into();
            d.iter_mut().zip(id).for_each(|(d, id)| *d ^= id);
            d
        };
        match self {
            Order::Distance(id) => {
                let own = distance(id, subject);
                bundle.map_or(own, |b| own.min(distance(id, b)))
            }
            Order::Expiry => {
                let mut rank = [0; 32];
                rank[..8].copy_from_slice(&(!(due.max(0) as u64)).to_be_bytes());
                rank
            }
        }
    }

    fn name(&self) -> Vec<u8> {
        match self {
            // the number says how the rank of an id is made: another way, and an existing store is gone through again
            Order::Distance(id) => [b"2".as_slice(), id].concat(),
            Order::Expiry => b"expiry".to_vec(),
        }
    }
}

/// What a part of the store holds.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct Total {
    pub(crate) bytes: u64,
    pub(crate) records: u64,
}

/// What the store holds, by [`Part`].
pub(crate) type Totals = [Total; 2];

impl Bounds {
    /// What `part` may hold.
    pub(crate) fn part(&self, part: Part) -> Total {
        let bytes = self.bytes.max(MIN_STORE_BYTES);
        // a bound on records too small to divide leaves room for four unnamed bundles
        let records = self.records.map_or(u64::MAX, |n| n as u64);
        match part {
            Part::Pairs => Total { bytes: bytes - bytes / LOOSE_SHARE, records: records - records / LOOSE_SHARE },
            Part::Loose => Total { bytes: bytes / LOOSE_SHARE, records: (records / LOOSE_SHARE).max(4) },
        }
    }

    pub(crate) fn exceeded(&self, part: Part, held: Total) -> bool {
        let most = self.part(part);
        held.bytes > most.bytes || held.records > most.records
    }
}

type Done<T> = std::result::Result<T, redb::Error>;

/// The books, open in a transaction. [`Books::close`] writes the totals.
pub(crate) struct Books<'t> {
    entries: Table<'t, &'static [u8], &'static [u8]>,
    order: Table<'t, &'static [u8], ()>,
    due: Table<'t, &'static [u8], ()>,
    books: Table<'t, &'static str, &'static [u8]>,
    pub(crate) totals: Totals,
}

const PARTS: [&str; 2] = ["pairs", "loose"];

fn read_totals(books: &impl ReadableTable<&'static str, &'static [u8]>) -> Done<Option<Totals>> {
    let mut totals = Totals::default();
    for (part, name) in PARTS.iter().enumerate() {
        let Some(v) = books.get(name)? else { return Ok(None) };
        let read = |from: usize| Some(u64::from_be_bytes(v.value().get(from..from + 8)?.try_into().ok()?));
        let (Some(bytes), Some(records)) = (read(0), read(8)) else { return Ok(None) };
        totals[part] = Total { bytes, records };
    }
    Ok(Some(totals))
}

impl<'t> Books<'t> {
    pub(crate) fn open(w: &'t WriteTransaction) -> Done<Books<'t>> {
        let books = w.open_table(BOOKS)?;
        let totals = read_totals(&books)?.unwrap_or_default();
        Ok(Books { entries: w.open_table(ENTRIES)?, order: w.open_table(ORDER)?, due: w.open_table(DUE)?, books, totals })
    }

    /// Whether they are the books of `records` records kept in `order`.
    pub(crate) fn are_of(&self, records: u64, order: &Order) -> Done<bool> {
        let same = self.books.get("order")?.is_some_and(|v| v.value() == order.name());
        Ok(same && self.entries.len()? == records && self.totals.iter().map(|t| t.records).sum::<u64>() == records)
    }

    /// Empty books, to be kept in `order`.
    pub(crate) fn anew(w: &'t WriteTransaction, order: &Order) -> Done<Books<'t>> {
        w.delete_table(ENTRIES)?;
        w.delete_table(ORDER)?;
        w.delete_table(DUE)?;
        w.delete_table(BOOKS)?;
        let mut b = Books::open(w)?;
        b.books.insert("order", order.name().as_slice())?;
        Ok(b)
    }

    pub(crate) fn get(&self, key: &[u8]) -> Done<Option<Entry>> {
        Ok(self.entries.get(key)?.and_then(|v| Entry::decode(v.value())))
    }

    pub(crate) fn set(&mut self, key: &[u8], e: &Entry) -> Done<()> {
        if self.get(key)?.as_ref() == Some(e) {
            return Ok(());
        }
        self.remove(key)?;
        self.entries.insert(key, e.encode().as_slice())?;
        if e.kind != Kind::Named {
            self.order.insert(e.in_order(key).as_slice(), ())?;
            self.due.insert(e.in_due(key).as_slice(), ())?;
        }
        let t = &mut self.totals[e.part() as usize];
        *t = Total { bytes: t.bytes + e.bytes, records: t.records + 1 };
        Ok(())
    }

    pub(crate) fn remove(&mut self, key: &[u8]) -> Done<()> {
        if let Some(e) = self.get(key)? {
            self.entries.remove(key)?;
            self.order.remove(e.in_order(key).as_slice())?;
            self.due.remove(e.in_due(key).as_slice())?;
            let t = &mut self.totals[e.part() as usize];
            *t = Total { bytes: t.bytes.saturating_sub(e.bytes), records: t.records.saturating_sub(1) };
        }
        Ok(())
    }

    /// A record of `part` that was due by `now`.
    pub(crate) fn past(&self, part: Part, now: i64) -> Done<Option<Vec<u8>>> {
        first_due(&self.due, part, now)
    }

    /// The record of `part` that goes first.
    pub(crate) fn first_to_go(&self, part: Part) -> Done<Option<Vec<u8>>> {
        Ok(last_in_order(&self.order, part)?.map(|(_, key)| key))
    }

    pub(crate) fn close(mut self) -> Done<Totals> {
        for (part, name) in PARTS.iter().enumerate() {
            let t = self.totals[part];
            self.books.insert(name, [t.bytes.to_be_bytes(), t.records.to_be_bytes()].concat().as_slice())?;
        }
        Ok(self.totals)
    }
}

fn first_due(due: &impl ReadableTable<&'static [u8], ()>, part: Part, now: i64) -> Done<Option<Vec<u8>>> {
    let (from, to) = ([part as u8], [&[part as u8], now.max(0).saturating_add(1).to_be_bytes().as_slice()].concat());
    let first = due.range::<&[u8]>(from.as_slice()..to.as_slice())?.next().transpose()?.map(|(k, _)| k.value()[9..].to_vec());
    Ok(first)
}

fn last_in_order(order: &impl ReadableTable<&'static [u8], ()>, part: Part) -> Done<Option<([u8; 32], Vec<u8>)>> {
    let (from, to) = ([part as u8], [part as u8 + 1]);
    let last = order.range::<&[u8]>(from.as_slice()..to.as_slice())?.next_back().transpose()?;
    Ok(last.and_then(|(k, _)| Some((k.value().get(1..33)?.try_into().ok()?, k.value()[33..].to_vec()))))
}

/// Whether a hint of `rank` that is not held would be the first to go of a part with no room: nothing in it is past its
/// time at `now`, and nothing comes before it.
pub(crate) fn would_go(r: &redb::ReadTransaction, rank: &[u8; 32], now: i64) -> Done<bool> {
    if first_due(&r.open_table(DUE)?, Part::Pairs, now)?.is_some() {
        return Ok(false);
    }
    Ok(last_in_order(&r.open_table(ORDER)?, Part::Pairs)?.is_some_and(|(last, _)| last < *rank))
}

/// The books' line for `key`, outside a write.
pub(crate) fn entry(r: &redb::ReadTransaction, key: &[u8]) -> Done<Option<Entry>> {
    Ok(r.open_table(ENTRIES)?.get(key)?.and_then(|v| Entry::decode(v.value())))
}

#[cfg(test)]
mod tests {
    use super::*;
    use libp2p::kad::KBucketKey;
    use libp2p::PeerId;

    #[test]
    fn the_order_is_the_overlays_distance() {
        let id = PeerId::random();
        let order = Order::of(Some(&id));
        let mut keys: Vec<Vec<u8>> = (0..50u8).map(|i| vec![0x12, 0x20, i]).collect();
        keys.sort_by_key(|k| order.rank(k, None, 0));
        let mut by_libp2p = keys.clone();
        by_libp2p.sort_by_key(|k| KBucketKey::from(id).distance(&KBucketKey::new(k.clone())));
        assert_eq!(keys, by_libp2p);
        // and of two keys, the nearer one's (§4, spec-gap 252)
        let (near, far) = (keys[0].as_slice(), keys[49].as_slice());
        assert_eq!(order.rank(far, Some(near), 0), order.rank(near, None, 0));
        assert_eq!(order.rank(near, Some(far), 0), order.rank(near, None, 0));
    }

    #[test]
    fn without_an_id_the_nearest_its_end_goes_first() {
        let order = Order::of(None);
        assert!(order.rank(b"a", None, 100) > order.rank(b"b", None, 101));
    }

    #[test]
    fn an_entry_reads_back() {
        for kind in [Kind::Hint, Kind::Named, Kind::Loose] {
            let e = Entry { kind, bytes: 33_280, due: 1_790_000_000, rank: [7; 32], subject: vec![0x12, 0x20, 9] };
            assert_eq!(Entry::decode(&e.encode()), Some(e));
        }
    }
}
