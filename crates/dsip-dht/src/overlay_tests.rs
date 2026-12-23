//! Overlays of more nodes than hold one record (20): the nodes closest to a hint's key and those closest to the key of
//! the bundle it names are then different nodes.
//!
//! Spec: DHT Hints Profile §3 "Where a record is put" (2.0, spec-gap 252), §4 "Which bundles a node keeps" (spec-gap 244).

use std::collections::HashSet;
use std::sync::atomic::Ordering;
use std::time::Duration;

use dsip_core::keys::KeyPair;
use libp2p::kad::{KBucketKey, K_VALUE};
use libp2p::PeerId;

use crate::bundles::T_BUNDLE_S;
use crate::node::{start_at, Clock, Handle, NodeConfig};
use crate::record::{bundle_bytes_with, bundle_key, bundle_name, hint_payload_with_id, key_for, sign_hint, Endpoint};

/// Enough that few nodes are closest to both keys, and that most are far from one of them.
const NODES: usize = 80;

/// Nodes of one process on one clock.
struct Overlay {
    nodes: Vec<(Handle, PeerId)>,
    clock: Clock,
}

impl Overlay {
    async fn start(n: usize, republish_interval: Duration) -> Overlay {
        let clock = Clock::default();
        let mut nodes: Vec<(Handle, PeerId)> = vec![];
        let mut known = vec![];
        for i in 0..n {
            let cfg = NodeConfig {
                bootstrap: known.iter().rev().step_by(7).take(4).cloned().collect(),
                republish_interval,
                maintain_interval: Duration::from_secs(3600),
                query_timeout: Duration::from_secs(10),
                store_cache_bytes: 1 << 20,
                ..Default::default()
            };
            let node = start_at(cfg, clock.clone()).await.unwrap();
            for _ in 0..100 {
                if let Some(a) = node.0.addrs().await.unwrap().first() {
                    known.push(a.clone());
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            assert_eq!(known.len(), i + 1, "node {i} listens");
            nodes.push(node);
        }
        // until the routing tables have stopped growing
        let (mut before, mut same) = (0, 0);
        for _ in 0..120 {
            tokio::time::sleep(Duration::from_millis(500)).await;
            let mut total = 0;
            for (h, _) in &nodes {
                total += h.stats().await.unwrap().routing_peers;
            }
            same = if total == before { same + 1 } else { 0 };
            before = total;
            if same == 4 {
                break;
            }
        }
        Overlay { nodes, clock }
    }

    fn now(&self) -> i64 {
        self.clock.now()
    }

    fn advance(&self, seconds: i64) {
        self.clock.ahead.fetch_add(seconds, Ordering::Relaxed);
    }

    /// The 20 nodes closest to a record key, of all there are.
    fn closest(&self, key: &[u8]) -> Vec<usize> {
        let target = KBucketKey::new(key.to_vec());
        let mut all: Vec<usize> = (0..self.nodes.len()).collect();
        all.sort_by_key(|&i| KBucketKey::from(self.nodes[i].1).distance(&target));
        all.truncate(K_VALUE.get());
        all
    }

    /// How many of `nodes` return a record for `key`.
    async fn serving(&self, nodes: &[usize], key: &[u8]) -> usize {
        let mut n = 0;
        for &i in nodes {
            n += usize::from(self.nodes[i].0.served(key.to_vec()).await.is_some());
        }
        n
    }

    async fn stop(self) {
        for (h, _) in &self.nodes {
            h.shutdown().await;
        }
    }
}

/// An identity's hint, with the bundle it names, and where each belongs.
struct Published {
    did: String,
    bundle: Vec<u8>,
    frame: String,
    /// The nodes closest to the hint's key, and to the bundle's.
    beside_hint: Vec<usize>,
    beside_bundle: Vec<usize>,
    /// A node that is in neither, to publish through, and the others, to read from.
    publisher: usize,
    readers: Vec<usize>,
}

impl Published {
    /// One whose two keys have no closest node in common.
    fn apart(o: &Overlay) -> Published {
        loop {
            let p = Published::new(o);
            if p.shared() == 0 {
                return p;
            }
        }
    }

    /// How many nodes are among the closest to both its keys.
    fn shared(&self) -> usize {
        self.beside_hint.iter().filter(|i| self.beside_bundle.contains(i)).count()
    }

    fn new(o: &Overlay) -> Published {
        let (identity, device, now) = (KeyPair::generate(), KeyPair::generate(), o.now());
        let d = dsip_core::delegation::issue(&identity, &identity.kid(), &identity.did(), &device.did(), &["dsip.signaling"], None, now - 7200, now + 86_400);
        let bundle = bundle_bytes_with(&identity.did(), &[identity.record_b64(), device.record_b64()], Some(&d), None, &[]);
        let id = dsip_core::ulid::Ulid::generate_at(now as u64 * 1000);
        let relay = [Endpoint::signaling("wss://relay.example/dsip")];
        let did = identity.did();
        let frame = sign_hint(&hint_payload_with_id(&did, &did, &relay, now, 3600, Some(&bundle_name(&bundle)), id.as_str()), &device).frame();
        let (beside_hint, beside_bundle) = (o.closest(&key_for(&did)), o.closest(&bundle_key(&bundle)));
        let involved: HashSet<usize> = beside_hint.iter().chain(&beside_bundle).copied().collect();
        let mut readers: Vec<usize> = (0..o.nodes.len()).filter(|i| !involved.contains(i)).collect();
        let publisher = readers.pop().expect("a node in neither");
        Published { did, bundle, frame, beside_hint, beside_bundle, publisher, readers }
    }

    /// As an HTTP client's hint goes out: the bundle, then the hint (DHT Hints Profile §10).
    async fn publish(&self, o: &Overlay) {
        let h = &o.nodes[self.publisher].0;
        h.publish_bundle(self.bundle.clone()).await.unwrap();
        h.publish(self.frame.clone()).await.unwrap();
    }

    async fn measure(&self, o: &Overlay, at: &str) -> Measured {
        let (hint, bundle) = (key_for(&self.did), bundle_key(&self.bundle));
        let readers: Vec<usize> = self.readers.iter().copied().step_by((self.readers.len() / 8).max(1)).take(8).collect();
        let (mut returned, mut found) = (0, 0);
        for &r in &readers {
            let got = o.nodes[r].0.get(self.did.clone()).await.unwrap();
            returned += usize::from(got.returned > 0);
            found += usize::from(got.winner.is_some());
        }
        let m = Measured {
            hint_beside_hint: o.serving(&self.beside_hint, &hint).await,
            hint_beside_bundle: o.serving(&self.beside_bundle, &hint).await,
            bundle_beside_bundle: o.serving(&self.beside_bundle, &bundle).await,
            readers: readers.len(),
            returned,
            found,
        };
        println!("{at}: {m:?} ({} nodes are closest to both keys)", self.shared());
        m
    }
}

/// Of the 20 nodes closest to each key, how many return the record; of the readers, which are among neither, how many
/// got the hint back at all and how many could verify it.
#[derive(Debug)]
struct Measured {
    hint_beside_hint: usize,
    hint_beside_bundle: usize,
    bundle_beside_bundle: usize,
    readers: usize,
    returned: usize,
    found: usize,
}

/// Publish each of `hints`, and measure it just after, once T-Bundle has passed, and just before the 1,200 s after which
/// a node has put again what it holds.
async fn over_a_period(o: &Overlay, hints: &[Published]) -> Vec<(String, Measured)> {
    for p in hints {
        p.publish(o).await;
    }
    // a node that was sent a hint and lacks its bundle asks the overlay for it
    tokio::time::sleep(Duration::from_secs(3)).await;
    let mut all = vec![];
    for (at, step) in [("just put", 0), ("after 301 s", T_BUNDLE_S + 1), ("after 1199 s", 1199 - T_BUNDLE_S - 1)] {
        o.advance(step);
        for (k, p) in hints.iter().enumerate() {
            let at = format!("hint {k}, {at}");
            all.push((at.clone(), p.measure(o, &at).await));
        }
    }
    all
}

/// A hint is found, and verifies, from anywhere until it expires: also after T-Bundle, when a node drops a bundle that
/// no hint it holds names, and before any node puts again what it holds (at most 1,200 s).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_hint_verifies_for_a_node_that_holds_neither_it_nor_its_bundle_until_it_is_put_again() {
    // nothing is put again while the test runs
    let o = Overlay::start(NODES, Duration::from_secs(36_000)).await;
    let hints: Vec<Published> = (0..4).map(|_| Published::apart(&o)).collect();
    let all = over_a_period(&o, &hints).await;
    o.stop().await;
    for (at, m) in all {
        assert_eq!((m.returned, m.found), (m.readers, m.readers), "{at}: every reader finds a hint that verifies: {m:?}");
        assert!(m.hint_beside_hint >= 18, "{at}: {m:?}");
        assert!(m.hint_beside_bundle >= 18 && m.bundle_beside_bundle >= 18, "{at}: the bundle's nodes hold it and what names it: {m:?}");
    }
}

fn from_env(name: &str, default: usize) -> usize {
    std::env::var(name).ok().and_then(|v| v.parse().ok()).unwrap_or(default)
}

/// The same of keys as they fall, for `OVERLAY_HINTS` hints among `OVERLAY_NODES` nodes: a measurement, printed.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "a measurement"]
async fn measure_keys_as_they_fall() {
    let o = Overlay::start(from_env("OVERLAY_NODES", NODES), Duration::from_secs(36_000)).await;
    let hints: Vec<Published> = (0..from_env("OVERLAY_HINTS", 20)).map(|_| Published::new(&o)).collect();
    let all = over_a_period(&o, &hints).await;
    o.stop().await;
    let apart = hints.iter().filter(|p| p.shared() == 0).count();
    for (k, chunk) in all.chunks(hints.len()).enumerate() {
        let (asked, found) = chunk.iter().fold((0, 0), |(a, f), (_, m)| (a + m.readers, f + m.found));
        let whole = chunk.iter().filter(|(_, m)| m.found == m.readers).count();
        println!("{}: {found} of {asked} lookups found a hint that verifies; {whole} of {} hints for every reader ({apart} with no node closest to both keys)",
                 ["just put", "after 301 s", "after 1199 s"][k], hints.len());
    }
}

/// What the overlay does over the first 2,400 s of a hint's life with every node putting again every 1,200 s, sped up
/// 30 times: a measurement, printed.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "a measurement of a minute and a half"]
async fn measure_a_hint_over_its_life_while_nodes_put_again() {
    const SPEED: i64 = 30;
    let o = Overlay::start(from_env("OVERLAY_NODES", NODES), Duration::from_secs(1200 / SPEED as u64)).await;
    let ticking = o.clock.clone();
    let tick = tokio::spawn(async move {
        loop {
            tokio::time::sleep(Duration::from_secs(1)).await;
            ticking.ahead.fetch_add(SPEED - 1, Ordering::Relaxed);
        }
    });
    let p = Published::apart(&o);
    let t0 = o.now();
    p.publish(&o).await;
    let (mut asked, mut found) = (0, 0);
    while o.now() - t0 < 2400 {
        let m = p.measure(&o, &format!("{:>4} s", o.now() - t0)).await;
        asked += m.readers;
        found += m.found;
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
    tick.abort();
    println!("{found} of {asked} lookups found a hint that verifies");
    o.stop().await;
    assert_eq!(found, asked);
}
