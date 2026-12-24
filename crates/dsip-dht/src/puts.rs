//! Putting a hint on the overlay: every put DHT Hints Profile §3 asks for, in its order.
//!
//! Spec: DHT Hints Profile §3 "Where a record is put" (2.0, spec-gap 252) — the bundle the hint names at the nodes
//! closest to the bundle's key, and the hint, under its own key, at the nodes closest to that key and at those closest
//! to the bundle's. [`crate::record::puts`] says which these are.
//!
//! Impl: a Kademlia put is a lookup of the nodes closest to a key and then a request to each. One lookup is made for
//! each of the two keys, at once; the bundle's nodes are sent the bundle; when they have answered, or failed to, the
//! nodes of both lookups are sent the hint, each once. So the hint costs no lookup of its own beside the bundle, and in
//! an overlay of no more nodes than hold one record it is sent to the same nodes as if it were put once.
//! Impl: a lookup that ends by its timeout gives the nodes it had found.

use std::collections::{HashMap, HashSet};

use libp2p::kad::{self, QueryId, Quorum, Record, RecordKey};
use libp2p::PeerId;
use tokio::sync::oneshot;

use crate::error::{Error, Result};
use crate::node::{hex, published, PublishOutcome};
use crate::record::{bundle_key, puts, PutKind};
use crate::store::DiskStore;

type Kad = kad::Behaviour<DiskStore>;

/// The publisher that waits for a hint's puts.
pub(crate) struct Publisher {
    /// Our verdict on the hint.
    pub(crate) verdict: serde_json::Value,
    /// Whether this node holds the hint: its store may be full of nearer ones (§4 "A full store").
    pub(crate) held: bool,
    /// Where the outcome goes.
    pub(crate) reply: oneshot::Sender<Result<PublishOutcome>>,
}

/// What a query is for.
enum Step {
    /// The nodes closest to this key.
    Lookup(Vec<u8>),
    Bundle,
    Hint,
}

struct HintPut {
    key: Vec<u8>,
    frame: Vec<u8>,
    bundle: Option<Vec<u8>>,
    /// The key of the bundle the hint names, whether the bundle is at hand or not.
    beside: Option<Vec<u8>>,
    /// The nodes found closest to each key.
    found: HashMap<Vec<u8>, Vec<PeerId>>,
    /// Lookups still running.
    looking: usize,
    /// How many nodes the hint was sent to.
    sent: usize,
    publisher: Option<Publisher>,
}

/// The hints on their way to the overlay.
#[derive(Default)]
pub(crate) struct HintPuts {
    next: u64,
    running: HashMap<u64, HintPut>,
    queries: HashMap<QueryId, (u64, Step)>,
    unattended: usize,
    /// How many hints were put for a publisher since the start.
    pub(crate) published: u64,
}

impl HintPuts {
    /// How many are running that no publisher waits for.
    pub(crate) fn unattended(&self) -> usize {
        self.unattended
    }

    /// Put the hint `frame` of `subject`, naming the bundle `credentials`, which is `bundle` when it is at hand.
    pub(crate) fn start(&mut self, kad: &mut Kad, subject: &str, credentials: Option<&str>, frame: &str, bundle: Option<Vec<u8>>, publisher: Option<Publisher>) {
        let puts = puts(subject, credentials);
        let hint = puts.iter().find(|p| p.record == PutKind::Hint).expect("a hint is always put");
        let mut near: Vec<Vec<u8>> = puts.iter().map(|p| p.near.clone()).collect();
        near.sort();
        near.dedup();
        let id = self.next;
        self.next += 1;
        self.unattended += usize::from(publisher.is_none());
        self.running.insert(
            id,
            HintPut {
                key: hint.key.clone(),
                frame: frame.as_bytes().to_vec(),
                bundle,
                beside: puts.iter().find(|p| p.record == PutKind::Bundle).map(|p| p.key.clone()),
                found: HashMap::new(),
                looking: near.len(),
                sent: 0,
                publisher,
            },
        );
        for key in near {
            self.queries.insert(kad.get_closest_peers(key.clone()), (id, Step::Lookup(key)));
        }
    }

    /// A lookup ended with these nodes. Whether it was one of ours.
    pub(crate) fn looked_up(&mut self, kad: &mut Kad, query: &QueryId, nodes: Vec<PeerId>) -> bool {
        let Some((id, Step::Lookup(key))) = self.queries.remove(query) else { return false };
        let Some(put) = self.running.get_mut(&id) else { return true };
        put.found.insert(key, nodes);
        put.looking -= 1;
        if put.looking > 0 {
            return true;
        }
        // the bundle first, so that a node that is sent the hint can verify it
        let nodes = put.beside.as_ref().and_then(|k| put.found.get(k)).cloned().unwrap_or_default();
        match put.bundle.take() {
            Some(bundle) if !nodes.is_empty() => {
                let record = Record { key: RecordKey::new(&bundle_key(&bundle)), value: bundle, publisher: None, expires: None };
                self.queries.insert(kad.put_record_to(record, nodes.into_iter(), Quorum::All), (id, Step::Bundle));
            }
            _ => self.put_hint(kad, id),
        }
        true
    }

    /// A put ended, acknowledged by this many of the nodes it was sent to (`None`: by all). Whether it was one of ours.
    pub(crate) fn put(&mut self, kad: &mut Kad, query: &QueryId, acknowledged: Option<usize>) -> bool {
        match self.queries.remove(query) {
            // whether it succeeded or not: a put that fails does not stop the others
            Some((id, Step::Bundle)) => self.put_hint(kad, id),
            Some((id, _)) => {
                let sent = self.running.get(&id).map_or(0, |put| put.sent);
                self.finish(id, Ok(acknowledged.unwrap_or(sent)));
            }
            None => return false,
        }
        true
    }

    fn put_hint(&mut self, kad: &mut Kad, id: u64) {
        let Some(put) = self.running.get_mut(&id) else { return };
        // §8.3: a newer hint may have come while the bundle went out
        if kad.store_mut().raw(&put.key).is_some_and(|held| held != put.frame) {
            return self.finish(id, Err(Error::Superseded("a newer one came while it was put".into())));
        }
        let nodes: HashSet<PeerId> = put.found.values().flatten().copied().collect();
        if nodes.is_empty() {
            return self.finish(id, Ok(0));
        }
        put.sent = nodes.len();
        let record = Record { key: RecordKey::new(&put.key), value: put.frame.clone(), publisher: None, expires: None };
        self.queries.insert(kad.put_record_to(record, nodes.into_iter(), Quorum::All), (id, Step::Hint));
    }

    fn finish(&mut self, id: u64, acknowledged: Result<usize>) {
        let Some(put) = self.running.remove(&id) else { return };
        match put.publisher {
            Some(Publisher { verdict, held, reply }) => {
                self.published += 1;
                let _ = reply.send(acknowledged.and_then(|acknowledged| published(PublishOutcome { key: hex(&put.key), acknowledged, verdict, held })));
            }
            None => self.unattended -= 1,
        }
    }
}
