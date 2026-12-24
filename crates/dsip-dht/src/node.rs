//! A Kademlia node for the hints overlay.
//!
//! Spec: §8.3/§8.5 applied mechanically at the storage boundary — an inbound
//! PUT is stored only if [`crate::record::evaluate`] accepts it against
//! whatever this node already holds for the key; anything else is counted and
//! dropped (the poisoning path of plan §10.3). GETs return every record the
//! network offers and the caller ranks them with [`crate::record::select_held`].
//!
//! Spec: DHT Hints Profile §3, §4 (2.0, spec-gap 205) — a credential bundle is a record of its own under the hash of
//! its bytes, checked before it is stored or returned; a hint is verified with the bundle it names, and a node that
//! does not hold that bundle obtains it or does not store the hint.
//! Impl: a hint a peer PUTs whose bundle this node lacks is set aside while the node asks the overlay for the
//! bundle by its key (at most [`MAX_AWAITING`] such hints at a time, each for one query); it is verified when the
//! bundle arrives and dropped, without charging the peer, when it does not. A hint published through this node
//! ([`Handle::publish`]) is refused at once instead ([`Error::CredentialsMissing`]): its publisher holds the bundle
//! and gives it ([`Handle::publish_bundle`]).
//!
//! Spec: DHT Hints Profile §3 "Where a record is put" (2.0, spec-gap 252) — whoever puts a hint puts the bundle it
//! names at the nodes closest to the bundle's key, and then the hint at the nodes closest to its own key and at those
//! closest to the bundle's (`crate::puts`): here a hint published through this node, and every hint it holds, put
//! again while unexpired once per [`NodeConfig::republish_interval`], so replication survives churn. A bundle no hint
//! names is not put again (a node keeps one for 300 s, §4, spec-gap 244). Re-*signing* before `expires_at` is the
//! publisher's job (it holds the key), see the agent.
//! Impl: at most [`MAX_PUTTING_AGAIN`] hints are put again at a time; the others wait for their turn.
//!
//! Spec: DHT Hints Profile §4 "A full store" (2.0, spec-gap 245) — the store sheds what the node is least responsible
//! for ([`crate::room`]), and a node limits what it accepts from one peer in a period
//! ([`NodeConfig::accept_per_peer_bytes`]).
//! Impl: a record a peer PUTs that would be the first to go is dropped before it is verified, counted
//! ([`Stats::no_room`]) and not charged to the peer. A hint published here that finds no place is put on the overlay all
//! the same, and is refused ([`Error::NoRoom`]) only when no peer took it; a bundle published here is refused at once,
//! since no hint could be verified with it.
//! Housekeeping — redialing known peers when the routing table is empty,
//! ending bans, dropping expired records, saving peers and records — runs on
//! its own, shorter [`NodeConfig::maintain_interval`], so a long republish
//! interval neither delays rejoining nor risks state on a crash.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::time::Duration;

use crate::error::{Error, Result};
use futures_util::StreamExt;
use libp2p::kad::{self, store::RecordStore, QueryId, Quorum, Record, RecordKey};
use libp2p::swarm::{NetworkBehaviour, SwarmEvent};
use libp2p::{identify, identity, noise, tcp, yamux, Multiaddr, PeerId, StreamProtocol};
use serde::{Deserialize, Serialize};
use tokio::sync::{mpsc, oneshot};

use dsip_core::did::StaticResolver;
use dsip_core::delegation::LifetimePolicy;
use dsip_core::envelope::{Context, Envelope};

use crate::puts::{HintPuts, Publisher};
use crate::record::{bundle_key, bundle_key_of_name, check_bundle_alone, key_for, select_held, Hint};
use crate::room::Bounds;
use crate::store::{DiskStore, Placed};
use crate::PROTOCOL;

/// The most hints set aside at once while their credential bundles are fetched from the overlay.
pub const MAX_AWAITING: usize = 256;

/// The most hints a node is putting again at one time, each with its bundle.
///
/// Impl: what bounds the memory and the queries of a node that holds many hints or was given many to publish. A hint
/// takes two lookups and at most 60 requests; if that is about two seconds (an estimate), this is enough for the 415
/// hints a second of a node that holds a million records; where puts take longer, going round the store does too.
pub const MAX_PUTTING_AGAIN: usize = 1024;

/// The longest a node should leave between two puts of a hint it holds, in seconds: a third of a hint's longest
/// validity. A longer [`NodeConfig::republish_interval`] is used as it is given, with a warning at start.
///
/// Spec: DHT Hints Profile §3 "Where a record is put" (2.0, spec-gap 252).
pub const MAX_REPUBLISH_S: u64 = 1200;

/// Verification failures one peer may cause per [`REJECTION_WINDOW`] before its PUTs are dropped unverified.
///
/// Spec: DHT profile §4 — a node SHOULD count rejections per remote peer for rate limiting.
/// Impl: only verification failures count (signature, signer binding, schema, key); `expired`
/// and `replay-window` are what honest replication produces around a record's expiry, so they
/// never throttle a peer. Run 5 of the WAN campaign measured the unthrottled cost: 50 forged
/// PUTs/s took 3–6 % of a core on every honest node.
pub const REJECTION_BUDGET: u32 = 20;
/// The window [`REJECTION_BUDGET`] applies to.
pub const REJECTION_WINDOW: Duration = Duration::from_secs(60);

/// The period [`NodeConfig::accept_per_peer_bytes`] is over: that in which a node puts again all it holds (its default
/// [`NodeConfig::republish_interval`] in `dsip-node`).
pub const ACCEPT_WINDOW: Duration = Duration::from_secs(1200);

/// The default of [`NodeConfig::accept_per_peer_bytes`], in stores: this many times what the store may hold, and for a
/// store smaller than the default one as for that ([`crate::store::DEFAULT_MAX_BYTES`]).
///
/// Impl: what counts is what the peer's PUTs made the node store. Putting again what is held counts nothing, nor does
/// what finds no place. So the most an honest peer needs is to fill an empty store in one period; where it holds far
/// more than fits, what comes in is replaced by what is nearer, 1 + ln(M) stores in all for M times as much: four are
/// enough for a peer that holds twenty times what this node may, and for a small store the 16 GiB are enough whatever
/// the peer holds.
pub const ACCEPT_STORES: u64 = 4;

/// Whether a rejection code counts against the sending peer (see [`REJECTION_BUDGET`]).
fn counts_against_peer(code: &str) -> bool {
    !matches!(code, "expired" | "replay-window")
}

/// Node configuration.
pub struct NodeConfig {
    /// libp2p identity: the overlay's own Ed25519 key, unrelated to any DSIP key.
    pub keypair: identity::Keypair,
    /// Listen addresses.
    pub listen: Vec<Multiaddr>,
    /// Bootstrap peers (`/ip4/…/tcp/…/p2p/<PeerId>`).
    pub bootstrap: Vec<Multiaddr>,
    /// DID documents for `did:web` subjects/signers (hints for `did:dsip` need none: their bundles carry the key
    /// records).
    pub resolver: StaticResolver,
    /// How the lifetime rule of §7.4 is applied to a bundle's delegation (2.0, spec-gap 231). The default refuses one
    /// that lasts longer than D-Delegation.
    ///
    /// Impl (DSIP spec-gap 231): `Optional` is a transition setting for a deployed hints node, while clients released
    /// before the rule publish bundles whose delegation lasts a year (`dsip_core::delegation::DelegationLifetime`).
    pub delegation_lifetime: LifetimePolicy,
    /// How often each hint held is put again, with its bundle. Spec: DHT Hints Profile §3 — at least every
    /// [`MAX_REPUBLISH_S`].
    pub republish_interval: Duration,
    /// How often the node does its housekeeping and saves its peers and records.
    pub maintain_interval: Duration,
    /// Kademlia query timeout.
    pub query_timeout: Duration,
    /// Serve the overlay (Kademlia server mode). `false` for short-lived clients (`dsip resolve`,
    /// `call`, `answer`): they query and publish but never enter other nodes' routing tables.
    ///
    /// Impl: on the WAN testbed every CLI run joined in server mode and its dead PeerId stayed in
    /// the routing tables (7–17 entries in a 4-node overlay), so publishes and GETs spent their
    /// parallelism on peers that no longer exist.
    pub server: bool,
    /// Where learned peers are kept across restarts (one `/…/p2p/<PeerId>` multiaddr per line).
    ///
    /// Spec: DHT profile §3 — implementations SHOULD persist learned peers across restarts.
    /// Impl: read at start and dialed alongside `bootstrap`; rewritten every maintenance tick.
    /// On the WAN testbed a restarted bootstrap node with nothing to dial sat with an empty
    /// routing table for minutes, until another node happened to dial it.
    pub peers_file: Option<std::path::PathBuf>,
    /// Where held records are kept across restarts: one JSON line `{"frame", "republish"}` per record.
    ///
    /// Spec: DHT profile §4 — a record is verified at every hop, a node's own disk included.
    /// Impl: the record store before [`NodeConfig::records_db`]: read once at start, every line evaluated again
    /// (signature, expiry, §8.3 against what is already held) and what verifies imported into the store, then renamed
    /// `<name>.imported`. `republish` marks the records this node publishes itself.
    pub records_file: Option<std::path::PathBuf>,
    /// The record store's file ([`crate::store::DiskStore`]); without one the store lives in memory.
    pub records_db: Option<std::path::PathBuf>,
    /// The most bytes of disk the store's records take ([`crate::room::Bounds::bytes`]). At the bound the store sheds.
    ///
    /// Spec: DHT Hints Profile §4 "A full store" (2.0, spec-gap 245).
    pub max_store_bytes: u64,
    /// The most records the store holds too, if they are bounded: it sheds at this bound as at the one in bytes.
    pub max_records: Option<usize>,
    /// The most bytes the PUTs of one peer may make this node store in [`ACCEPT_WINDOW`]; past it they are dropped
    /// unverified until the window ends. `None`: [`ACCEPT_STORES`] times the store's bound, at least 16 GiB; `Some(0)`:
    /// no limit.
    ///
    /// Spec: DHT Hints Profile §4 "A full store" (2.0, spec-gap 245).
    pub accept_per_peer_bytes: Option<u64>,
    /// The store's page cache in bytes: what bounds the node's memory for records, however many it holds.
    pub store_cache_bytes: usize,
    /// Ban a peer for this long once it spends its [`REJECTION_BUDGET`] (0: only the budget's own window): its PUTs
    /// are dropped unverified for the whole ban and it leaves the routing table. Its connection is NOT closed.
    ///
    /// Spec: DHT profile §4 (rate limiting per remote peer).
    /// Impl: measured (`demos/dsip-node-flood-demo.sh`): closing a flooder's connection and refusing its PeerId cost
    /// 4× the CPU of keeping it, because the flooder redials and a PeerId is known only after the Noise handshake —
    /// every refused redial is a TCP accept plus a key exchange. Dropping its PUTs on the open connection is cheaper.
    pub ban_secs: u64,
    /// Also refuse a banned peer's IP, **before** the handshake ([`IpGate`]), and then close its connection: its redials
    /// cost a TCP accept and nothing more. A flooder can mint PeerIds for free, but not addresses; an IP ban also
    /// refuses honest peers behind the same address (NAT), so it is the operator's choice.
    pub ban_ip: bool,
}

impl Default for NodeConfig {
    fn default() -> Self {
        NodeConfig {
            keypair: identity::Keypair::generate_ed25519(),
            listen: vec!["/ip4/127.0.0.1/tcp/0".parse().expect("multiaddr")],
            bootstrap: vec![],
            resolver: StaticResolver::default(),
            delegation_lifetime: LifetimePolicy::default(),
            republish_interval: Duration::from_secs(60),
            maintain_interval: Duration::from_secs(60),
            query_timeout: Duration::from_secs(10),
            server: true,
            peers_file: None,
            records_file: None,
            records_db: None,
            max_store_bytes: crate::store::DEFAULT_MAX_BYTES,
            max_records: None,
            accept_per_peer_bytes: None,
            store_cache_bytes: crate::store::DEFAULT_CACHE_BYTES,
            ban_secs: 0,
            ban_ip: false,
        }
    }
}

/// Counters exposed for the findings report.
#[derive(Debug, Default, Clone, Serialize, Deserialize)]
pub struct Stats {
    /// Records currently held.
    pub stored: usize,
    /// Inbound PUTs accepted.
    pub puts_accepted: u64,
    /// Inbound PUTs rejected, by verdict code.
    pub puts_rejected: BTreeMap<String, u64>,
    /// Inbound PUTs that lost to an existing record (older seq / same-seq conflict).
    pub puts_superseded: u64,
    /// Peers in the routing table.
    pub routing_peers: usize,
    /// Successful outbound publishes.
    pub publishes: u64,
    /// GET queries issued.
    pub gets: u64,
    /// Peers banned since start.
    pub bans: u64,
    /// Peers banned now.
    pub banned: usize,
    /// Connections refused because they came from a banned IP.
    pub refused_connections: u64,
    /// Records the paced pass re-announced since start.
    #[serde(default)]
    pub replicated: u64,
    /// Records the paced pass deleted because they no longer verify (expired, or changed on disk).
    #[serde(default)]
    pub pruned: u64,
    /// The bound on records held (0: none).
    #[serde(default)]
    pub max_records: usize,
    /// The bytes of disk the records held take.
    #[serde(default)]
    pub bytes: u64,
    /// The bound on them.
    #[serde(default)]
    pub max_bytes: u64,
    /// Hints, each with its bundle, and unnamed bundles shed because the store was full.
    #[serde(default)]
    pub shed: u64,
    /// Records dropped on arrival because they come first in what a full store sheds.
    #[serde(default)]
    pub no_room: u64,
}

/// Result of a GET.
#[derive(Debug, Serialize, Deserialize)]
pub struct GetOutcome {
    /// Subject DID queried.
    pub did: String,
    /// Winning hint, if any verified.
    pub winner: Option<Hint>,
    /// Every record returned, with its verdict (frame, verdict JSON).
    pub candidates: Vec<(String, serde_json::Value)>,
    /// Number of raw records the network returned.
    pub returned: usize,
    /// The credential bundles the returned records name, as their bytes, each checked (DHT Hints Profile §5, §10).
    #[serde(default)]
    pub credentials: Vec<String>,
}

/// Result of a publish.
#[derive(Debug, Serialize, Deserialize)]
pub struct PublishOutcome {
    /// Key (hex).
    pub key: String,
    /// Peers that acknowledged (0 when alone; the record is still held locally). A hint is sent to the peers closest
    /// to its key and to those closest to the key of the bundle it names, and each is counted once: up to 40.
    pub acknowledged: usize,
    /// Verdict of our own evaluation of the record before publishing.
    pub verdict: serde_json::Value,
    /// Whether this node holds it: a node whose store is full may have no place for it.
    #[serde(default)]
    pub held: bool,
}

enum Command {
    Publish(String, oneshot::Sender<Result<PublishOutcome>>),
    PublishBundle(Vec<u8>, oneshot::Sender<Result<PublishOutcome>>),
    Get(String, oneshot::Sender<Result<GetOutcome>>),
    /// Test-only: inject a record under an arbitrary DID's key without evaluating it (poisoning experiments).
    PutRaw(String, String, oneshot::Sender<Result<PublishOutcome>>),
    Addrs(oneshot::Sender<Vec<Multiaddr>>),
    Stats(oneshot::Sender<Stats>),
    /// The value this node returns to a peer that asks it for a key.
    #[cfg(test)]
    Served(Vec<u8>, oneshot::Sender<Option<Vec<u8>>>),
    Shutdown,
}

/// Handle to a running node.
#[derive(Clone)]
pub struct Handle {
    tx: mpsc::Sender<Command>,
}

impl Handle {
    /// Publish a signed hint frame.
    pub async fn publish(&self, frame: String) -> Result<PublishOutcome> {
        let (tx, rx) = oneshot::channel();
        self.tx.send(Command::Publish(frame, tx)).await.map_err(|_| Error::Stopped)?;
        rx.await.map_err(|_| Error::Stopped)?
    }

    /// Store a credential bundle and put it on the overlay under its own key, once it passes the §2.1 check
    /// ([`Error::Unverifiable`] otherwise). A publisher gives it before the first hint that names it.
    ///
    /// Spec: DHT Hints Profile §3, §10.
    pub async fn publish_bundle(&self, bundle: Vec<u8>) -> Result<PublishOutcome> {
        let (tx, rx) = oneshot::channel();
        self.tx.send(Command::PublishBundle(bundle, tx)).await.map_err(|_| Error::Stopped)?;
        rx.await.map_err(|_| Error::Stopped)?
    }

    /// Resolve hints for a DID.
    pub async fn get(&self, did: String) -> Result<GetOutcome> {
        let (tx, rx) = oneshot::channel();
        self.tx.send(Command::Get(did, tx)).await.map_err(|_| Error::Stopped)?;
        rx.await.map_err(|_| Error::Stopped)?
    }

    /// Test-only: put `frame` under `did`'s key with no verification. This is the attacker's
    /// tool for plan §10.3 poisoning runs; honest nodes never call it.
    pub async fn put_raw(&self, did: String, frame: String) -> Result<PublishOutcome> {
        let (tx, rx) = oneshot::channel();
        self.tx.send(Command::PutRaw(did, frame, tx)).await.map_err(|_| Error::Stopped)?;
        rx.await.map_err(|_| Error::Stopped)?
    }

    /// Listen addresses (with `/p2p/<PeerId>`).
    pub async fn addrs(&self) -> Result<Vec<Multiaddr>> {
        let (tx, rx) = oneshot::channel();
        self.tx.send(Command::Addrs(tx)).await.map_err(|_| Error::Stopped)?;
        rx.await.map_err(|_| Error::Stopped)
    }

    /// Counters.
    pub async fn stats(&self) -> Result<Stats> {
        let (tx, rx) = oneshot::channel();
        self.tx.send(Command::Stats(tx)).await.map_err(|_| Error::Stopped)?;
        rx.await.map_err(|_| Error::Stopped)
    }

    /// The value the node returns to a peer that asks it for `key`, if any.
    #[cfg(test)]
    pub(crate) async fn served(&self, key: Vec<u8>) -> Option<Vec<u8>> {
        let (tx, rx) = oneshot::channel();
        self.tx.send(Command::Served(key, tx)).await.ok()?;
        rx.await.ok()?
    }

    /// Stop the node.
    pub async fn shutdown(&self) {
        let _ = self.tx.send(Command::Shutdown).await;
    }
}

#[derive(NetworkBehaviour)]
struct Behaviour {
    kad: kad::Behaviour<DiskStore>,
    identify: identify::Behaviour,
    gate: IpGate,
}

struct PendingGet {
    did: String,
    frames: Vec<String>,
    /// The bundles the frames name: those held, and those the overlay returned.
    bundles: Vec<Vec<u8>>,
    /// Bundle queries still running for this GET.
    waiting: usize,
    reply: oneshot::Sender<Result<GetOutcome>>,
}

/// What a query for a credential bundle is for.
enum BundleQuery {
    /// A reader's GET (its hint query's id): the bundle goes to that GET's answer.
    Get(QueryId),
    /// A hint a peer PUT, set aside until its bundle is here.
    Put(Box<Record>, PeerId),
}

/// The subject of a hint's frame and the credential bundle it names, unverified.
fn names(frame: &str) -> Option<(String, Option<String>)> {
    let env = Envelope::from_frame(frame).ok()?;
    let p: serde_json::Value = serde_json::from_slice(&dsip_core::b64::decode(&env.payload)?).ok()?;
    Some((p["subject"].as_str()?.to_string(), p["credentials"].as_str().map(String::from)))
}

/// The name of the credential bundle a hint's frame names, unverified.
fn names_bundle(frame: &str) -> Option<String> {
    names(frame)?.1
}

/// Put `frame`, a hint this node holds and has verified, on the overlay again, with the bundle it names.
fn put_again(hints: &mut HintPuts, kad: &mut kad::Behaviour<DiskStore>, frame: &str, now: i64) {
    if let Some((subject, credentials)) = names(frame) {
        let bundle = credentials.as_deref().and_then(|name| kad.store_mut().bundle(name, now));
        hints.start(kad, &subject, credentials.as_deref(), frame, bundle, None);
    }
}

/// The outcome of a publish that ended: refused when the record is held nowhere.
pub(crate) fn published(p: PublishOutcome) -> Result<PublishOutcome> {
    if p.held || p.acknowledged > 0 { Ok(p) } else { Err(Error::NoRoom) }
}

struct PendingPut {
    key: String,
    held: bool,
    verdict: serde_json::Value,
    reply: oneshot::Sender<Result<PublishOutcome>>,
}

pub(crate) fn now_s() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0)
}

/// The time a node judges records by: the system's, and in this crate's tests that many seconds ahead of it.
#[derive(Debug, Clone, Default)]
pub(crate) struct Clock {
    #[cfg(test)]
    pub(crate) ahead: std::sync::Arc<std::sync::atomic::AtomicI64>,
}

impl Clock {
    pub(crate) fn now(&self) -> i64 {
        #[cfg(test)]
        return now_s() + self.ahead.load(std::sync::atomic::Ordering::Relaxed);
        #[cfg(not(test))]
        now_s()
    }
}

fn peer_of(addr: &Multiaddr) -> Option<PeerId> {
    addr.iter().find_map(|p| if let libp2p::multiaddr::Protocol::P2p(id) = p { Some(id) } else { None })
}

/// Start a node; returns its handle and the PeerId.
pub async fn start(cfg: NodeConfig) -> Result<(Handle, PeerId)> {
    start_at(cfg, Clock::default()).await
}

/// [`start`], by `clock`.
pub(crate) async fn start_at(cfg: NodeConfig, clock: Clock) -> Result<(Handle, PeerId)> {
    let peer_id = cfg.keypair.public().to_peer_id();
    let resolver = cfg.resolver.clone();
    let lifetime = cfg.delegation_lifetime.clone();
    let mut store = Some(
        DiskStore::open(cfg.records_db.as_deref(), Some(peer_id), cfg.resolver.clone(), Bounds { bytes: cfg.max_store_bytes, records: cfg.max_records }, cfg.store_cache_bytes)
            ?
            .with_delegation_lifetime(lifetime.clone())
            .with_clock(clock.clone()),
    );
    let mut swarm = libp2p::SwarmBuilder::with_existing_identity(cfg.keypair.clone())
        .with_tokio()
        .with_tcp(tcp::Config::default().nodelay(true), noise::Config::new, yamux::Config::default)
        .map_err(|e| Error::Swarm(e.to_string()))?
        .with_behaviour(|key| {
            let mut kcfg = kad::Config::new(StreamProtocol::new(PROTOCOL));
            // DHT Hints Profile §3: a response holds a bundle at its cap and its closer peers (libp2p's default is 16 KiB)
            kcfg.set_max_packet_size(crate::MAX_MESSAGE_BYTES);
            // Every inbound record is evaluated before it is stored (§8.3 at the storage boundary).
            kcfg.set_record_filtering(kad::StoreInserts::FilterBoth);
            kcfg.set_query_timeout(cfg.query_timeout);
            // No lifetime of libp2p's: a hint carries its own. With one, libp2p-kad 0.48 halves it for each node past
            // the 20th that it knows to be nearer to the record's key than itself, and acknowledges a record that
            // comes to nothing without storing it or saying so here. The nodes beside a hint's bundle are that far
            // from the hint's key in an overlay of a few dozen nodes, and must not refuse it (Hints Profile §3).
            kcfg.set_record_ttl(None);
            kcfg.set_publication_interval(None); // we re-announce ourselves (republish_interval)
            // libp2p's replication job copies every stored record into memory on each run: off. The node replicates
            // with its own paced pass over the store instead (the maintenance tick below).
            kcfg.set_replication_interval(None);
            let store = store.take().expect("built once");
            let mut kad = kad::Behaviour::with_config(key.public().to_peer_id(), store, kcfg);
            kad.set_mode(Some(if cfg.server { kad::Mode::Server } else { kad::Mode::Client }));
            let identify = identify::Behaviour::new(identify::Config::new(PROTOCOL.into(), key.public()));
            Behaviour { kad, identify, gate: IpGate::default() }
        })
        .map_err(|e| Error::Swarm(e.to_string()))?
        .with_swarm_config(|c| c.with_idle_connection_timeout(Duration::from_secs(300)))
        .build();

    for addr in &cfg.listen {
        swarm.listen_on(addr.clone()).map_err(|source| Error::Listen { addr: addr.to_string(), source })?;
    }
    // Configured bootstrap peers first, then the peers this node learned before its last restart.
    let mut known: Vec<Multiaddr> = cfg.bootstrap.clone();
    if let Some(f) = &cfg.peers_file {
        known.extend(read_peers(f).into_iter().filter(|a| !cfg.bootstrap.contains(a) && peer_of(a) != Some(peer_id)));
    }
    dial_known(&mut swarm, &known);
    let peers_file = cfg.peers_file.clone();
    let records_file = cfg.records_file.clone();
    // records kept before a restart, verified again before they are served or re-announced
    let mut restored_held: HashMap<Vec<u8>, (String, i64)> = HashMap::new();
    if let Some(f) = records_file.as_ref().filter(|f| f.exists()) {
        let ctx = context(clock.now(), &cfg.resolver, &cfg.delegation_lifetime);
        let (mut kept, mut dropped) = (0usize, 0usize);
        for line in std::fs::read_to_string(f).unwrap_or_default().lines() {
            let Ok(v) = serde_json::from_str::<serde_json::Value>(line) else { dropped += 1; continue };
            let frame = v["frame"].as_str().unwrap_or("").to_string();
            let Some(h) = swarm.behaviour_mut().kad.store_mut().evaluate(&frame, &ctx, None).hint else { dropped += 1; continue };
            let key = key_for(&h.subject);
            let existing = swarm.behaviour_mut().kad.store_mut().get(&RecordKey::new(&key))
                .and_then(|r| Envelope::from_frame(&String::from_utf8_lossy(&r.value)).ok());
            let ev = swarm.behaviour_mut().kad.store_mut().evaluate(&frame, &ctx, existing.as_ref());
            if !(ev.verdict.ok() && ev.winner == "input") {
                dropped += 1;
                continue;
            }
            let record = Record { key: RecordKey::new(&key), value: frame.clone().into_bytes(), publisher: None, expires: None };
            let _ = swarm.behaviour_mut().kad.store_mut().put(record);
            if v["republish"] == true {
                swarm.behaviour_mut().kad.store_mut().set_held(&key, true);
            }
            kept += 1;
        }
        if kept + dropped > 0 {
            tracing::info!("imported {kept} record(s) from {} into the record store, dropped {dropped} that no longer verify", f.display());
        }
        if cfg.records_db.is_some() {
            let _ = std::fs::rename(f, f.with_extension("jsonl.imported"));
        }
    }
    {
        let st = swarm.behaviour_mut().kad.store_mut();
        let ctx = context(clock.now(), &cfg.resolver, &cfg.delegation_lifetime);
        for key in st.held_keys() {
            let frame = st.raw(&key).map(|v| String::from_utf8_lossy(&v).into_owned()).unwrap_or_default();
            match st.evaluate(&frame, &ctx, None).hint {
                Some(h) => { restored_held.insert(key, (frame, h.expires_at)); }
                None => st.set_held(&key, false),
            }
        }
        if !st.is_empty() {
            tracing::info!("record store: {} record(s) held, {} published by this node; {} MB of {}", st.len(), restored_held.len(), st.bytes() >> 20, st.bounds().bytes >> 20);
        }
    }

    if cfg.republish_interval.as_secs() > MAX_REPUBLISH_S {
        tracing::warn!("what this node holds is put again every {} s: DHT Hints Profile §3 asks for {MAX_REPUBLISH_S} s or less", cfg.republish_interval.as_secs());
    }
    let (tx, mut rx) = mpsc::channel::<Command>(64);
    let republish_interval = cfg.republish_interval;
    let maintain_interval = cfg.maintain_interval;
    // the paced pass runs every second over the share of the store that is due, so a full pass takes one republish
    // interval and a node holding a million records goes over about 830 a second, not all of them in a burst
    const PASS_TICK: Duration = Duration::from_secs(1);
    let (ban_secs, ban_ip) = (cfg.ban_secs, cfg.ban_ip);
    let accept_per_peer = cfg.accept_per_peer_bytes.unwrap_or(cfg.max_store_bytes.max(crate::store::DEFAULT_MAX_BYTES).saturating_mul(ACCEPT_STORES));
    tokio::spawn(async move {
        let mut listen_addrs: Vec<Multiaddr> = vec![];
        let mut gets: HashMap<QueryId, PendingGet> = HashMap::new();
        let mut puts: HashMap<QueryId, PendingPut> = HashMap::new();
        // the hints being put, and the keys of those published here that are due to be put again
        let mut hints = HintPuts::default();
        let mut due: VecDeque<Vec<u8>> = VecDeque::new();
        // queries for credential bundles: what each is for
        let mut bundle_queries: HashMap<QueryId, BundleQuery> = HashMap::new();
        let mut held: HashMap<Vec<u8>, (String, i64)> = restored_held; // key → (frame, expires_at)
        let mut stats = Stats::default();
        // peer → (window start, verification failures in it)
        let mut rejections: HashMap<PeerId, (std::time::Instant, u32)> = HashMap::new();
        // peer → (window start, bytes its PUTs made this node store in it)
        let mut accepted: HashMap<PeerId, (std::time::Instant, u64)> = HashMap::new();
        // when the log last said that the store is full, and what had been shed and turned away by then
        let mut full_said: Option<(std::time::Instant, u64)> = None;
        // bans: peer → until; banned IPs (with `ban_ip`) → until; each connected peer's remote IP
        let mut bans: HashMap<PeerId, std::time::Instant> = HashMap::new();
        let mut peer_ips: HashMap<PeerId, std::net::IpAddr> = HashMap::new();
        let mut republish = tokio::time::interval(republish_interval);
        republish.tick().await;
        let mut maintain = tokio::time::interval(maintain_interval);
        maintain.tick().await;
        // where the paced pass resumes (the last key it re-announced; None: from the start)
        let mut cursor: Option<Vec<u8>> = None;
        let mut credit = 0f64;
        let mut last_pass = std::time::Instant::now();
        let mut pass = tokio::time::interval(PASS_TICK);
        pass.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        pass.tick().await;
        loop {
            while hints.unattended() < MAX_PUTTING_AGAIN {
                let Some(key) = due.pop_front() else { break };
                if let Some((frame, _)) = held.get(&key).filter(|(_, exp)| *exp > clock.now()) {
                    put_again(&mut hints, &mut swarm.behaviour_mut().kad, frame, clock.now());
                }
            }
            tokio::select! {
                event = swarm.select_next_some() => match event {
                    SwarmEvent::ConnectionEstablished { peer_id: remote, endpoint, connection_id, .. } => {
                        let ip = endpoint.get_remote_address().iter().find_map(|p| match p {
                            libp2p::multiaddr::Protocol::Ip4(a) => Some(std::net::IpAddr::V4(a)),
                            libp2p::multiaddr::Protocol::Ip6(a) => Some(std::net::IpAddr::V6(a)),
                            _ => None,
                        });
                        let _ = connection_id;
                        if let Some(ip) = ip {
                            peer_ips.insert(remote, ip);
                        }
                    }
                    SwarmEvent::NewListenAddr { address, .. } => {
                        let full = address.with(libp2p::multiaddr::Protocol::P2p(peer_id));
                        tracing::info!("listening on {full}");
                        listen_addrs.push(full);
                    }
                    SwarmEvent::Behaviour(BehaviourEvent::Identify(identify::Event::Received { peer_id, info, .. })) => {
                        if info.protocols.iter().any(|p| p.as_ref() == PROTOCOL) && !bans.contains_key(&peer_id) {
                            for a in routable(info.listen_addrs) {
                                swarm.behaviour_mut().kad.add_address(&peer_id, a);
                            }
                        }
                    }
                    SwarmEvent::Behaviour(BehaviourEvent::Kad(kad::Event::InboundRequest {
                        request: kad::InboundRequest::PutRecord { record: Some(record), source, .. } })) => {
                        let now = std::time::Instant::now();
                        if bans.get(&source).is_some_and(|until| *until > now) {
                            *stats.puts_rejected.entry("banned".into()).or_default() += 1;
                            continue;
                        }
                        if let Some((start, n)) = rejections.get(&source) {
                            if now.duration_since(*start) < REJECTION_WINDOW && *n >= REJECTION_BUDGET {
                                *stats.puts_rejected.entry("rate-limited".into()).or_default() += 1;
                                if ban_secs > 0 {
                                    // the budget is spent: drop its PUTs for the whole ban, stop routing through it
                                    let until = now + Duration::from_secs(ban_secs);
                                    bans.insert(source, until);
                                    swarm.behaviour_mut().kad.remove_peer(&source);
                                    stats.bans += 1;
                                    let ip = if ban_ip { peer_ips.get(&source).copied() } else { None };
                                    if let Some(ip) = ip {
                                        // its redials are now refused before the handshake: closing costs nothing more
                                        swarm.behaviour_mut().gate.ban(ip, until);
                                        let _ = swarm.disconnect_peer_id(source);
                                    }
                                    tracing::warn!("banned peer {source}{} for {ban_secs} s: {REJECTION_BUDGET} rejected PUTs in {} s",
                                                   ip.map(|i| format!(" and {i}")).unwrap_or_default(), REJECTION_WINDOW.as_secs());
                                }
                                continue;
                            }
                        }
                        if accept_per_peer > 0
                            && accepted.get(&source).is_some_and(|(start, n)| now.duration_since(*start) < ACCEPT_WINDOW && *n >= accept_per_peer)
                        {
                            *stats.puts_rejected.entry("accept-limit".into()).or_default() += 1;
                            continue;
                        }
                        // §4 "A full store": one that would be the first to go is not worth verifying
                        if let Some((subject, bundle)) = keys_of(&record) {
                            if !swarm.behaviour_mut().kad.store_mut().has_place(record.key.as_ref(), &subject, bundle.as_deref(), clock.now()) {
                                stats.no_room += 1;
                                continue;
                            }
                        }
                        let ctx = context(clock.now(), &resolver, &lifetime);
                        // DHT Hints Profile §3: a bundle is the value that hashes to its key, checked as §2.1 requires
                        if bundle_key(&record.value) == record.key.as_ref() {
                            match check_bundle_alone(&record.value, &ctx) {
                                Ok(_) => {
                                    let placed = swarm.behaviour_mut().kad.store_mut().place(record, clock.now());
                                    count_put(placed, source, &mut stats, &mut accepted);
                                }
                                Err(v) => {
                                    let code = v.code.map(|c| serde_json::to_value(c).unwrap().as_str().unwrap_or("?").to_string()).unwrap_or_default();
                                    tracing::warn!("rejected bundle PUT from {source}: {code}");
                                    charge(&mut rejections, source, now);
                                    *stats.puts_rejected.entry(code).or_default() += 1;
                                }
                            }
                            continue;
                        }
                        // §8.3 at the storage boundary: verify against the subject, compare with what we hold.
                        let frame = String::from_utf8_lossy(&record.value).into_owned();
                        let existing = swarm.behaviour_mut().kad.store_mut().get(&record.key)
                            .and_then(|r| Envelope::from_frame(&String::from_utf8_lossy(&r.value)).ok());
                        let ev = swarm.behaviour_mut().kad.store_mut().evaluate(&frame, &ctx, existing.as_ref());
                        if ev.verdict.code == Some(dsip_core::RejectCode::CredentialsMissing) {
                            // §4 step 1: obtain the bundle from the overlay by its key, and judge the hint when it is here
                            let wanted = names_bundle(&frame).as_deref().and_then(bundle_key_of_name);
                            let room = bundle_queries.values().filter(|q| matches!(q, BundleQuery::Put(..))).count() < MAX_AWAITING;
                            if let (Some(key), true) = (wanted, room) {
                                let qid = swarm.behaviour_mut().kad.get_record(RecordKey::new(&key));
                                bundle_queries.insert(qid, BundleQuery::Put(Box::new(record), source));
                                continue;
                            }
                        }
                        match (&ev.verdict.ok(), ev.winner, &ev.hint) {
                            (true, "input", Some(h)) => {
                                if record.key.as_ref() != key_for(&h.subject).as_slice() {
                                    *stats.puts_rejected.entry("key-mismatch".into()).or_default() += 1;
                                    tracing::warn!("rejected PUT from {source}: key does not match subject");
                                    charge(&mut rejections, source, now);
                                } else {
                                    let placed = swarm.behaviour_mut().kad.store_mut().place(record, clock.now());
                                    count_put(placed, source, &mut stats, &mut accepted);
                                }
                            }
                            (true, _, _) => { stats.puts_superseded += 1; }
                            (false, _, _) => {
                                let code = ev.verdict.code.map(|c| serde_json::to_value(c).unwrap().as_str().unwrap_or("?").to_string()).unwrap_or_default();
                                tracing::warn!("rejected PUT from {source}: {code}");
                                if counts_against_peer(&code) {
                                    charge(&mut rejections, source, now);
                                }
                                *stats.puts_rejected.entry(code).or_default() += 1;
                            }
                        }
                    }
                    SwarmEvent::Behaviour(BehaviourEvent::Kad(kad::Event::OutboundQueryProgressed { id, result, step, .. })) => {
                        match result {
                            kad::QueryResult::GetRecord(Ok(kad::GetRecordOk::FoundRecord(pr))) => {
                                if let Some(g) = gets.get_mut(&id) {
                                    g.frames.push(String::from_utf8_lossy(&pr.record.value).into_owned());
                                } else if bundle_queries.contains_key(&id) {
                                    // a bundle: bytes that hash to the key asked for and pass §2.1's check, or nothing
                                    let ctx = context(clock.now(), &resolver, &lifetime);
                                    let good = bundle_key(&pr.record.value) == pr.record.key.as_ref() && check_bundle_alone(&pr.record.value, &ctx).is_ok();
                                    if !good {
                                        continue;
                                    }
                                    match bundle_queries.remove(&id) {
                                        Some(BundleQuery::Get(get)) => {
                                            let done = gets.get_mut(&get).map(|g| {
                                                g.bundles.push(pr.record.value.clone());
                                                g.waiting = g.waiting.saturating_sub(1);
                                                g.waiting == 0
                                            });
                                            if done == Some(true) {
                                                if let Some(g) = gets.remove(&get) {
                                                    finish_get(g, &resolver, &lifetime, clock.now());
                                                }
                                            }
                                        }
                                        Some(BundleQuery::Put(hint, source)) => {
                                            if let Ok(Placed::Stored(bytes)) = swarm.behaviour_mut().kad.store_mut().place(pr.record.clone(), clock.now()) {
                                                count_accepted(&mut accepted, source, bytes);
                                            }
                                            // the hint that waited for it: §8.3 at the storage boundary, as any PUT
                                            let frame = String::from_utf8_lossy(&hint.value).into_owned();
                                            let existing = swarm.behaviour_mut().kad.store_mut().get(&hint.key)
                                                .and_then(|r| Envelope::from_frame(&String::from_utf8_lossy(&r.value)).ok());
                                            let ev = swarm.behaviour_mut().kad.store_mut().evaluate(&frame, &ctx, existing.as_ref());
                                            match (ev.verdict.ok(), ev.winner, &ev.hint) {
                                                (true, "input", Some(h)) if hint.key.as_ref() == key_for(&h.subject).as_slice() => {
                                                    let placed = swarm.behaviour_mut().kad.store_mut().place(*hint, clock.now());
                                                    count_put(placed, source, &mut stats, &mut accepted);
                                                }
                                                (true, "input", _) => {
                                                    *stats.puts_rejected.entry("key-mismatch".into()).or_default() += 1;
                                                    charge(&mut rejections, source, std::time::Instant::now());
                                                }
                                                (true, _, _) => { stats.puts_superseded += 1; }
                                                (false, _, _) => {
                                                    let code = ev.verdict.code.map(|c| serde_json::to_value(c).unwrap().as_str().unwrap_or("?").to_string()).unwrap_or_default();
                                                    tracing::warn!("rejected PUT from {source}: {code}");
                                                    if counts_against_peer(&code) {
                                                        charge(&mut rejections, source, std::time::Instant::now());
                                                    }
                                                    *stats.puts_rejected.entry(code).or_default() += 1;
                                                }
                                            }
                                        }
                                        None => {}
                                    }
                                    if let Some(mut q) = swarm.behaviour_mut().kad.query_mut(&id) {
                                        q.finish();
                                    }
                                }
                            }
                            kad::QueryResult::GetRecord(Ok(kad::GetRecordOk::FinishedWithNoAdditionalRecord { .. }))
                            | kad::QueryResult::GetRecord(Err(_)) => {
                                if step.last {
                                    if gets.contains_key(&id) {
                                        // DHT Hints Profile §5: each record is verified with the bundle it names; those
                                        // this node does not hold are asked of the overlay by their keys
                                        let g = gets.get_mut(&id).expect("checked");
                                        let mut names: Vec<String> = g.frames.iter().filter_map(|f| names_bundle(f)).collect();
                                        names.sort();
                                        names.dedup();
                                        let mut ask = vec![];
                                        for name in names {
                                            match swarm.behaviour_mut().kad.store_mut().bundle(&name, clock.now()) {
                                                Some(b) => g.bundles.push(b),
                                                None => ask.extend(bundle_key_of_name(&name)),
                                            }
                                        }
                                        g.waiting = ask.len();
                                        for key in ask {
                                            let qid = swarm.behaviour_mut().kad.get_record(RecordKey::new(&key));
                                            bundle_queries.insert(qid, BundleQuery::Get(id));
                                        }
                                        if g.waiting == 0 {
                                            if let Some(g) = gets.remove(&id) {
                                                finish_get(g, &resolver, &lifetime, clock.now());
                                            }
                                        }
                                    } else {
                                        match bundle_queries.remove(&id) {
                                            // the bundle is not to be had: the GET is answered with what there is
                                            Some(BundleQuery::Get(get)) => {
                                                let done = gets.get_mut(&get).map(|g| {
                                                    g.waiting = g.waiting.saturating_sub(1);
                                                    g.waiting == 0
                                                });
                                                if done == Some(true) {
                                                    if let Some(g) = gets.remove(&get) {
                                                        finish_get(g, &resolver, &lifetime, clock.now());
                                                    }
                                                }
                                            }
                                            // §4 step 1: a hint whose bundle cannot be obtained is not stored
                                            Some(BundleQuery::Put(..)) => {
                                                *stats.puts_rejected.entry("credentials-missing".into()).or_default() += 1;
                                            }
                                            None => {}
                                        }
                                    }
                                }
                            }
                            kad::QueryResult::GetClosestPeers(res) => {
                                let found = match res {
                                    Ok(ok) => ok.peers,
                                    Err(kad::GetClosestPeersError::Timeout { peers, .. }) => peers,
                                };
                                hints.looked_up(&mut swarm.behaviour_mut().kad, &id, found.into_iter().map(|p| p.peer_id).collect());
                            }
                            kad::QueryResult::PutRecord(res) => {
                                let acknowledged = match &res {
                                    Ok(_) => None, // by every node it was sent to
                                    Err(kad::PutRecordError::QuorumFailed { success, .. } | kad::PutRecordError::Timeout { success, .. }) => Some(success.len()),
                                };
                                if hints.put(&mut swarm.behaviour_mut().kad, &id, acknowledged) {
                                    continue;
                                }
                                if let Some(p) = puts.remove(&id) {
                                    // Quorum::All asks for K acknowledgements, so a small overlay
                                    // ends in QuorumFailed carrying exactly the peers that stored it.
                                    let acknowledged = acknowledged.unwrap_or(kad::K_VALUE.get());
                                    stats.publishes += 1;
                                    let _ = p.reply.send(published(PublishOutcome { key: p.key, acknowledged, verdict: p.verdict, held: p.held }));
                                }
                            }
                            _ => {}
                        }
                    }
                    _ => {}
                },
                cmd = rx.recv() => match cmd {
                    Some(Command::Publish(frame, reply)) => {
                        // §8.3 applies to our own publishes too: never replace a newer record we already hold.
                        let probe = Envelope::from_frame(&frame).ok()
                            .and_then(|e| serde_json::from_slice::<serde_json::Value>(&dsip_core::b64::decode(&e.payload)?).ok())
                            .and_then(|p| p.get("subject").and_then(|s| s.as_str()).map(key_for));
                        let existing = probe.as_ref().and_then(|k| swarm.behaviour_mut().kad.store_mut().get(&RecordKey::new(k))
                            .and_then(|r| Envelope::from_frame(&String::from_utf8_lossy(&r.value)).ok()));
                        let ctx = context(clock.now(), &resolver, &lifetime);
                        let ev = swarm.behaviour_mut().kad.store_mut().evaluate(&frame, &ctx, existing.as_ref());
                        let Some(h) = ev.hint.as_ref() else {
                            let _ = reply.send(Err(if ev.verdict.code == Some(dsip_core::RejectCode::CredentialsMissing) {
                                Error::CredentialsMissing
                            } else {
                                Error::Unverifiable(ev.to_expect().to_string())
                            }));
                            continue;
                        };
                        if ev.winner != "input" {
                            let _ = reply.send(Err(Error::Superseded(format!("{:?}", ev.conflict))));
                            continue;
                        }
                        let key = key_for(&h.subject);
                        let record = Record { key: RecordKey::new(&key), value: frame.clone().into_bytes(), publisher: None, expires: None };
                        let stored = swarm.behaviour_mut().kad.store_mut().place(record, clock.now());
                        let is_held = matches!(stored, Ok(Placed::Stored(_) | Placed::Unchanged));
                        stats.no_room += u64::from(matches!(stored, Ok(Placed::NoRoom)));
                        // the bundle is put with every hint that names it, before it (DHT Hints Profile §3)
                        let bundle = h.credentials.as_deref().and_then(|name| swarm.behaviour_mut().kad.store_mut().bundle(name, clock.now()));
                        if stored.is_err() && h.credentials.is_some() && bundle.is_none() {
                            // its bundle's time ended since the hint was verified a moment ago
                            let _ = reply.send(Err(Error::CredentialsMissing));
                            continue;
                        }
                        if is_held {
                            swarm.behaviour_mut().kad.store_mut().set_held(&key, true);
                            held.insert(key, (frame.clone(), h.expires_at));
                        }
                        let publisher = Publisher { verdict: ev.to_expect(), held: is_held, reply };
                        hints.start(&mut swarm.behaviour_mut().kad, &h.subject, h.credentials.as_deref(), &frame, bundle, Some(publisher));
                    }
                    Some(Command::PublishBundle(bundle, reply)) => {
                        let ctx = context(clock.now(), &resolver, &lifetime);
                        if let Err(v) = check_bundle_alone(&bundle, &ctx) {
                            let _ = reply.send(Err(Error::Unverifiable(v.to_expect().to_string())));
                            continue;
                        }
                        let key = bundle_key(&bundle);
                        let record = Record { key: RecordKey::new(&key), value: bundle, publisher: None, expires: None };
                        if !matches!(swarm.behaviour_mut().kad.store_mut().place(record.clone(), clock.now()), Ok(Placed::Stored(_) | Placed::Unchanged)) {
                            stats.no_room += 1;
                            let _ = reply.send(Err(Error::NoRoom));
                            continue;
                        }
                        // Impl: Quorum::All, not One. libp2p-kad ends a put as soon as its quorum is met,
                        // so with One the record reached only the first wave of closest peers (on the WAN
                        // testbed: 2 of 4 nodes, never the farthest). All waits for every closest peer.
                        match swarm.behaviour_mut().kad.put_record(record, Quorum::All) {
                            Ok(qid) => { puts.insert(qid, PendingPut { key: hex(&key), held: true, verdict: serde_json::json!({"verdict": "accept"}), reply }); }
                            Err(e) => { let _ = reply.send(Ok(PublishOutcome { key: hex(&key), acknowledged: 0, held: true, verdict: serde_json::json!({"stored_locally_only": e.to_string()}) })); }
                        }
                    }
                    Some(Command::PutRaw(did, frame, reply)) => {
                        let key = key_for(&did);
                        let record = Record { key: RecordKey::new(&key), value: frame.into_bytes(), publisher: None, expires: None };
                        swarm.behaviour_mut().kad.store_mut().set_unchecked(true);
                        let put = swarm.behaviour_mut().kad.put_record(record, Quorum::All); // which stores it here first
                        swarm.behaviour_mut().kad.store_mut().set_unchecked(false);
                        match put {
                            Ok(qid) => { puts.insert(qid, PendingPut { key: hex(&key), held: true, verdict: serde_json::json!({"raw": true}), reply }); }
                            Err(e) => { let _ = reply.send(Ok(PublishOutcome { key: hex(&key), acknowledged: 0, held: true, verdict: serde_json::json!({"raw": true, "stored_locally_only": e.to_string()}) })); }
                        }
                    }
                    Some(Command::Get(did, reply)) => {
                        stats.gets += 1;
                        let qid = swarm.behaviour_mut().kad.get_record(RecordKey::new(&key_for(&did)));
                        gets.insert(qid, PendingGet { did, frames: vec![], bundles: vec![], waiting: 0, reply });
                    }
                    Some(Command::Addrs(reply)) => { let _ = reply.send(listen_addrs.clone()); }
                    Some(Command::Stats(reply)) => {
                        let mut s = stats.clone();
                        s.publishes += hints.published;
                        s.stored = swarm.behaviour_mut().kad.store_mut().len();
                        let store = swarm.behaviour_mut().kad.store_mut();
                        s.max_records = store.bounds().records.unwrap_or(0);
                        (s.bytes, s.max_bytes, s.shed) = (store.bytes(), store.bounds().bytes, store.shed());
                        s.routing_peers = swarm.behaviour_mut().kad.kbuckets().map(|b| b.num_entries()).sum();
                        s.banned = bans.len();
                        s.refused_connections = swarm.behaviour().gate.refused;
                        let _ = reply.send(s);
                    }
                    #[cfg(test)]
                    Some(Command::Served(key, reply)) => {
                        let _ = reply.send(swarm.behaviour_mut().kad.store_mut().get(&RecordKey::new(&key)).map(|r| r.value.clone()));
                    }
                    Some(Command::Shutdown) | None => break,
                },
                _ = republish.tick() => {
                    // a hint published here that a newer one has replaced since (another device of the identity, through
                    // another node; §8.3) is this node's to publish no longer: putting it again would store it here in
                    // the newer one's place. The paced pass re-announces the newer one.
                    let replaced: Vec<Vec<u8>> = held.iter()
                        .filter(|(key, (frame, _))| swarm.behaviour_mut().kad.store_mut().raw(key).as_deref() != Some(frame.as_bytes()))
                        .map(|(key, _)| key.clone()).collect();
                    for key in replaced {
                        held.remove(&key);
                        swarm.behaviour_mut().kad.store_mut().set_held(&key, false);
                    }
                    // taken up at the top of the loop, as many at a time as there is room for
                    let waiting: std::collections::HashSet<Vec<u8>> = due.iter().cloned().collect();
                    due.extend(held.keys().filter(|key| !waiting.contains(*key)).cloned());
                }
                _ = pass.tick() => {
                    // The paced pass (spec DHT profile §4: verified before it is forwarded): the next share of the store
                    // is verified, and re-announced to the peers now closest to it, or deleted if it no longer verifies.
                    // A full pass takes one republish interval, one second's share in memory at a time; the
                    // maintenance tick makes what it wrote durable.
                    swarm.behaviour_mut().kad.store_mut().trim(clock.now());
                    // a fraction of a record carries over, so a small store keeps the same pace as a large one
                    let total = swarm.behaviour_mut().kad.store_mut().len();
                    let passed = last_pass.elapsed().as_secs_f64();
                    last_pass = std::time::Instant::now();
                    credit = (credit + total as f64 * passed / republish_interval.as_secs_f64().max(1.0)).min(total as f64);
                    // no more in memory at once than there can be puts of, a hint and its bundle each
                    let share = (credit.floor() as usize).min(2 * MAX_PUTTING_AGAIN);
                    if share == 0 {
                        continue;
                    }
                    let mut batch = swarm.behaviour_mut().kad.store_mut().batch_after(cursor.as_deref(), share);
                    if batch.is_empty() {
                        // the last share ended with the last record: from the start, now, or a store of two records
                        // would take half as long again to go round
                        cursor = None;
                        batch = swarm.behaviour_mut().kad.store_mut().batch_after(None, share);
                    }
                    let now = clock.now();
                    let ctx = context(now, &resolver, &lifetime);
                    for (key, value) in batch {
                        if hints.unattended() >= MAX_PUTTING_AGAIN {
                            break; // the pass goes on from here when there is room
                        }
                        cursor = Some(key.clone());
                        credit -= 1.0;
                        swarm.behaviour_mut().kad.store_mut().keep_books(&key, &value);
                        if held.contains_key(&key) {
                            continue; // put again on the republish tick
                        }
                        if !swarm.behaviour_mut().kad.store_mut().verifies(&key, &value, &ctx) {
                            swarm.behaviour_mut().kad.store_mut().remove(&RecordKey::new(&key));
                            stats.pruned += 1;
                            continue;
                        }
                        if bundle_key(&value) == key {
                            continue; // it is put with the hint that names it, and one no hint names is not put again
                        }
                        // DHT Hints Profile §3, §4 (2.0, spec-gaps 244, 252): the bundle just before the hint that names
                        // it, so that a peer which has dropped it, or never had it, holds it when the hint comes
                        let frame = String::from_utf8_lossy(&value).into_owned();
                        stats.replicated += 1 + u64::from(names_bundle(&frame).is_some());
                        put_again(&mut hints, &mut swarm.behaviour_mut().kad, &frame, now);
                    }
                }
                _ = maintain.tick() => {
                    let in_table: usize = swarm.behaviour_mut().kad.kbuckets().map(|b| b.num_entries()).sum();
                    if in_table == 0 {
                        // nobody in the routing table: dial everything this node has ever known (DHT profile §3)
                        dial_known(&mut swarm, &known);
                    } else if let Some(f) = &peers_file {
                        save_peers(f, &mut swarm);
                    }
                    let now = clock.now();
                    let lapsed: Vec<Vec<u8>> = held.iter().filter(|(_, (_, exp))| *exp <= now).map(|(k, _)| k.clone()).collect();
                    for k in lapsed {
                        held.remove(&k);
                        swarm.behaviour_mut().kad.store_mut().set_held(&k, false);
                    }
                    rejections.retain(|_, (start, _)| start.elapsed() < REJECTION_WINDOW);
                    accepted.retain(|_, (start, _)| start.elapsed() < ACCEPT_WINDOW);
                    // one line an hour while the store sheds, never one a record
                    let gone = swarm.behaviour_mut().kad.store_mut().shed() + stats.no_room;
                    if gone > full_said.map_or(0, |(_, n)| n) && full_said.is_none_or(|(at, _)| at.elapsed() >= Duration::from_secs(3600)) {
                        tracing::info!("the record store is full: {gone} hint(s) or bundle(s) shed or turned away so far, those farthest from this node (DHT Hints Profile §4)");
                        full_said = Some((std::time::Instant::now(), gone));
                    }
                    let t = std::time::Instant::now();
                    let expired: Vec<PeerId> = bans.iter().filter(|(_, until)| **until <= t).map(|(p, _)| *p).collect();
                    for p in expired {
                        bans.remove(&p);
                        tracing::info!("ban on {p} ended");
                    }
                    swarm.behaviour_mut().gate.expire(t);
                    swarm.behaviour_mut().kad.store_mut().flush();
                }
            }
        }
    });
    Ok((Handle { tx }, peer_id))
}

/// Refuses inbound connections from banned IPs **before** the transport upgrade: no Noise handshake, no streams.
///
/// Spec: DHT profile §4 (rate limiting per remote peer).
#[derive(Default)]
pub struct IpGate {
    banned: HashMap<std::net::IpAddr, std::time::Instant>,
    /// Inbound connections refused since start.
    pub refused: u64,
}

impl IpGate {
    fn ban(&mut self, ip: std::net::IpAddr, until: std::time::Instant) {
        self.banned.insert(ip, until);
    }

    fn expire(&mut self, now: std::time::Instant) {
        self.banned.retain(|_, until| *until > now);
    }
}

impl libp2p::swarm::NetworkBehaviour for IpGate {
    type ConnectionHandler = libp2p::swarm::dummy::ConnectionHandler;
    type ToSwarm = std::convert::Infallible;

    fn handle_pending_inbound_connection(
        &mut self,
        _: libp2p::swarm::ConnectionId,
        _: &Multiaddr,
        remote: &Multiaddr,
    ) -> std::result::Result<(), libp2p::swarm::ConnectionDenied> {
        let ip = remote.iter().find_map(|p| match p {
            libp2p::multiaddr::Protocol::Ip4(a) => Some(std::net::IpAddr::V4(a)),
            libp2p::multiaddr::Protocol::Ip6(a) => Some(std::net::IpAddr::V6(a)),
            _ => None,
        });
        match ip.and_then(|ip| self.banned.get(&ip)) {
            Some(until) if *until > std::time::Instant::now() => {
                self.refused += 1;
                Err(libp2p::swarm::ConnectionDenied::new(std::io::Error::other("banned address")))
            }
            _ => Ok(()),
        }
    }

    fn handle_established_inbound_connection(
        &mut self,
        _: libp2p::swarm::ConnectionId,
        _: PeerId,
        _: &Multiaddr,
        _: &Multiaddr,
    ) -> std::result::Result<libp2p::swarm::THandler<Self>, libp2p::swarm::ConnectionDenied> {
        Ok(libp2p::swarm::dummy::ConnectionHandler)
    }

    fn handle_established_outbound_connection(
        &mut self,
        _: libp2p::swarm::ConnectionId,
        _: PeerId,
        _: &Multiaddr,
        _: libp2p::core::Endpoint,
        _: libp2p::core::transport::PortUse,
    ) -> std::result::Result<libp2p::swarm::THandler<Self>, libp2p::swarm::ConnectionDenied> {
        Ok(libp2p::swarm::dummy::ConnectionHandler)
    }

    fn on_swarm_event(&mut self, _: libp2p::swarm::FromSwarm) {}

    fn on_connection_handler_event(
        &mut self,
        _: PeerId,
        _: libp2p::swarm::ConnectionId,
        event: libp2p::swarm::THandlerOutEvent<Self>,
    ) {
        match event {}
    }

    fn poll(
        &mut self,
        _: &mut std::task::Context<'_>,
    ) -> std::task::Poll<libp2p::swarm::ToSwarm<Self::ToSwarm, libp2p::swarm::THandlerInEvent<Self>>> {
        std::task::Poll::Pending
    }
}

/// Dial `addrs` (each `/…/p2p/<PeerId>`) and start a Kademlia bootstrap.
fn dial_known(swarm: &mut libp2p::Swarm<Behaviour>, addrs: &[Multiaddr]) {
    for addr in addrs {
        if let Some(peer) = peer_of(addr) {
            swarm.behaviour_mut().kad.add_address(&peer, addr.clone());
            let _ = swarm.dial(addr.clone());
        }
    }
    let _ = swarm.behaviour_mut().kad.bootstrap();
}

/// Peers saved by [`save_peers`]; a missing or unreadable file is an empty list.
fn read_peers(path: &std::path::Path) -> Vec<Multiaddr> {
    std::fs::read_to_string(path)
        .unwrap_or_default()
        .lines()
        .filter_map(|l| l.trim().parse::<Multiaddr>().ok())
        .filter(|a| peer_of(a).is_some())
        .collect()
}

/// Write every routing-table entry's routable addresses as `/…/p2p/<PeerId>` lines.
fn save_peers(path: &std::path::Path, swarm: &mut libp2p::Swarm<Behaviour>) {
    let mut lines = vec![];
    for bucket in swarm.behaviour_mut().kad.kbuckets() {
        for entry in bucket.iter() {
            let peer = *entry.node.key.preimage();
            for a in routable(entry.node.value.iter().cloned().collect()) {
                let full = if peer_of(&a).is_some() { a } else { a.with(libp2p::multiaddr::Protocol::P2p(peer)) };
                lines.push(full.to_string());
            }
        }
    }
    let tmp = path.with_extension("tmp");
    if std::fs::write(&tmp, lines.join("\n") + "\n").and_then(|_| std::fs::rename(&tmp, path)).is_err() {
        tracing::warn!("could not save peers to {}", path.display());
    }
}

/// The listen addresses worth routing to: a peer that advertises any non-loopback address
/// loses its loopback ones.
///
/// Impl: a node listening on 0.0.0.0 advertises 127.0.0.1 too (libp2p expands the wildcard,
/// loopback first). Once that sat in a routing table, a client on a host that runs its own
/// node dialed the loopback address, reached the wrong node, and libp2p gave up on the peer
/// (`WrongPeerId`): on the WAN testbed Bob's client on L2 never stored a hint on L3. A peer
/// that advertises only loopback (a localhost testnet) keeps it.
fn routable(addrs: Vec<Multiaddr>) -> Vec<Multiaddr> {
    let loopback = |a: &Multiaddr| {
        a.iter().any(|p| match p {
            libp2p::multiaddr::Protocol::Ip4(ip) => ip.is_loopback(),
            libp2p::multiaddr::Protocol::Ip6(ip) => ip.is_loopback(),
            _ => false,
        })
    };
    if addrs.iter().all(loopback) {
        addrs
    } else {
        addrs.into_iter().filter(|a| !loopback(a)).collect()
    }
}

/// Count one verification failure against `peer`, starting a fresh window when the last one has lapsed.
fn charge(rejections: &mut HashMap<PeerId, (std::time::Instant, u32)>, peer: PeerId, now: std::time::Instant) {
    let e = rejections.entry(peer).or_insert((now, 0));
    if now.duration_since(e.0) >= REJECTION_WINDOW {
        *e = (now, 0);
    }
    e.1 += 1;
    if e.1 == REJECTION_BUDGET {
        tracing::warn!("peer {peer} reached {REJECTION_BUDGET} rejected PUTs in {} s: dropping its PUTs unverified until the window ends",
                       REJECTION_WINDOW.as_secs());
    }
}

/// Count what `bytes` more its PUTs made this node store against what `peer` may.
fn count_accepted(accepted: &mut HashMap<PeerId, (std::time::Instant, u64)>, peer: PeerId, bytes: u64) {
    let now = std::time::Instant::now();
    let e = accepted.entry(peer).or_insert((now, 0));
    if now.duration_since(e.0) >= ACCEPT_WINDOW {
        *e = (now, 0);
    }
    e.1 = e.1.saturating_add(bytes);
}

/// Count what became of a record that `source` PUT and that verified.
fn count_put(placed: libp2p::kad::store::Result<Placed>, source: PeerId, stats: &mut Stats, accepted: &mut HashMap<PeerId, (std::time::Instant, u64)>) {
    match placed {
        Ok(Placed::NoRoom) => stats.no_room += 1,
        Ok(Placed::Stored(bytes)) => {
            stats.puts_accepted += 1;
            count_accepted(accepted, source, bytes);
        }
        _ => stats.puts_accepted += 1,
    }
}

/// The key of the subject of a hint or a bundle a peer PUT, and that of the bundle: the one it is, or the one it names.
/// Unverified.
fn keys_of(record: &Record) -> Option<(Vec<u8>, Option<Vec<u8>>)> {
    if bundle_key(&record.value) != record.key.as_ref() {
        let bundle = std::str::from_utf8(&record.value).ok().and_then(names_bundle).and_then(|name| bundle_key_of_name(&name));
        return Some((record.key.to_vec(), bundle));
    }
    let subject = serde_json::from_slice::<serde_json::Value>(&record.value).ok()?["subject"].as_str().map(key_for)?;
    Some((subject, Some(record.key.to_vec())))
}

/// A verification context at `now` under the node's lifetime policy (§7.4 "Lifetime", 2.0, spec-gap 231).
fn context<'r>(now: i64, resolver: &'r StaticResolver, lifetime: &LifetimePolicy) -> Context<'r> {
    let mut ctx = Context::new(now, resolver);
    ctx.delegation_lifetime = lifetime.clone();
    ctx
}

fn finish_get(g: PendingGet, resolver: &StaticResolver, lifetime: &LifetimePolicy, now: i64) {
    let ctx = context(now, resolver, lifetime);
    let returned = g.frames.len();
    // each record with the bundle it names, and the revocations of every bundle fetched (Hints Profile §4 step 2;
    // 2.0, spec-gap 232)
    let (winner, candidates) = select_held(&g.frames, &ctx, g.bundles.as_slice());
    let credentials = g.bundles.iter().filter_map(|b| String::from_utf8(b.clone()).ok()).collect();
    let _ = g.reply.send(Ok(GetOutcome { did: g.did, winner, candidates, returned, credentials }));
}

pub(crate) fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ma(s: &str) -> Multiaddr {
        s.parse().unwrap()
    }

    #[test]
    fn loopback_dropped_when_a_public_address_exists() {
        let got = routable(vec![ma("/ip4/127.0.0.1/tcp/4001"), ma("/ip4/139.162.109.138/tcp/4001"), ma("/ip6/::1/tcp/4001")]);
        assert_eq!(got, vec![ma("/ip4/139.162.109.138/tcp/4001")]);
    }

    #[test]
    fn loopback_only_peer_keeps_its_addresses() {
        let addrs = vec![ma("/ip4/127.0.0.1/tcp/4001")];
        assert_eq!(routable(addrs.clone()), addrs);
    }

    use crate::record::{bundle_bytes_with, bundle_name, hint_payload_with_id, sign_hint, Endpoint};
    use dsip_core::keys::KeyPair;

    /// A device of `identity` with its credential bundle.
    fn device(identity: &KeyPair) -> (KeyPair, Vec<u8>) {
        let (device, now) = (KeyPair::generate(), now_s());
        let d = dsip_core::delegation::issue(identity, &identity.kid(), &identity.did(), &device.did(), &["dsip.signaling"], None, now - 7200, now + 86_400);
        let bundle = bundle_bytes_with(&identity.did(), &[identity.record_b64(), device.record_b64()], Some(&d), None, &[]);
        (device, bundle)
    }

    fn hint(identity: &KeyPair, (device, bundle): &(KeyPair, Vec<u8>), at: i64, ttl: i64) -> String {
        let id = dsip_core::ulid::Ulid::generate_at(at as u64 * 1000);
        let relay = [Endpoint::signaling("wss://relay.example/dsip")];
        sign_hint(&hint_payload_with_id(&identity.did(), &identity.did(), &relay, at, ttl, Some(&bundle_name(bundle)), id.as_str()), device).frame()
    }

    fn rec(key: &[u8], value: &[u8]) -> Record {
        Record { key: RecordKey::new(&key), value: value.to_vec(), publisher: None, expires: None }
    }

    fn open(path: &std::path::Path) -> DiskStore {
        DiskStore::open(Some(path), Some(PeerId::random()), StaticResolver::default(), Bounds::default(), 4 << 20).unwrap()
    }

    fn scratch(name: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("dsip-node-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// A node on `db`, whose paced pass comes round every `republish_s`.
    async fn node(db: &std::path::Path, bootstrap: Vec<Multiaddr>, republish_s: u64) -> Handle {
        let cfg = NodeConfig {
            records_db: Some(db.into()),
            bootstrap,
            republish_interval: Duration::from_secs(republish_s),
            query_timeout: Duration::from_secs(3),
            ..Default::default()
        };
        start(cfg).await.unwrap().0
    }

    /// Stop a node and open its store: once the node's task has let go of it.
    async fn stopped(h: Handle, db: &std::path::Path) -> DiskStore {
        h.shutdown().await;
        for _ in 0..100 {
            if let Ok(s) = DiskStore::open(Some(db), Some(PeerId::random()), StaticResolver::default(), Bounds::default(), 4 << 20) {
                return s;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        panic!("the node did not let go of {}", db.display());
    }

    #[tokio::test]
    async fn a_node_keeps_the_named_bundle_and_drops_the_others_by_their_time_across_a_restart() {
        // DHT Hints Profile §4 (2.0, spec-gap 244)
        let dir = scratch("keeps");
        let db = dir.join("records.redb");
        let (alice, now) = (KeyPair::generate(), now_s());
        let devices: Vec<_> = (0..6).map(|_| device(&alice)).collect();
        // the pass comes round once an hour here: nothing below waits for it
        let h = node(&db, vec![], 3600).await;
        h.publish_bundle(devices[0].1.clone()).await.unwrap();
        h.publish(hint(&alice, &devices[0], now, 1800)).await.unwrap();
        for d in &devices[1..] {
            h.publish_bundle(d.1.clone()).await.unwrap();
        }
        assert_eq!(h.stats().await.unwrap().stored, 6, "the hint, its bundle, and four of the five others");
        assert!(matches!(h.publish(hint(&alice, &devices[1], now + 1, 1800)).await, Err(Error::CredentialsMissing)), "the first of them went");
        let got = h.get(alice.did()).await.unwrap();
        assert_eq!(got.winner.and_then(|w| w.credentials), Some(bundle_name(&devices[0].1)), "the named one is served whatever came after");

        // restarted, with what was put 299 s before now in the store, and what was put 300 s before
        let mut s = stopped(h, &db).await;
        let (bob, carol) = (KeyPair::generate(), KeyPair::generate());
        let (b, c) = (device(&bob), device(&carol));
        let now = now_s();
        s.put_at(rec(&bundle_key(&b.1), &b.1), now - 295).unwrap();
        s.put_at(rec(&bundle_key(&c.1), &c.1), now - 300).unwrap();
        s.flush();
        drop(s);
        let h = node(&db, vec![], 3600).await;
        assert!(h.get(alice.did()).await.unwrap().winner.is_some(), "still served");
        assert!(matches!(h.publish(hint(&carol, &c, now, 1800)).await, Err(Error::CredentialsMissing)), "its time ended: not used");
        assert_eq!(h.stats().await.unwrap().stored, 8, "though it is on disk until the pass");
        h.publish(hint(&bob, &b, now, 2)).await.expect("within its time: the hint names it");
        assert!(h.get(bob.did()).await.unwrap().winner.is_some());
        // the hint expires: the bundle is provisional from then, though it was put 300 s ago by now
        tokio::time::sleep(Duration::from_secs(6)).await;
        assert!(h.get(bob.did()).await.unwrap().winner.is_none());
        h.publish(hint(&bob, &b, now_s(), 1800)).await.expect("the next hint finds its bundle");
        // carol's publisher does what one does at 424
        h.publish_bundle(c.1.clone()).await.unwrap();
        h.publish(hint(&carol, &c, now_s(), 1800)).await.unwrap();
        h.shutdown().await;
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn the_paced_pass_deletes_what_is_past_its_time() {
        let dir = scratch("pass");
        let db = dir.join("records.redb");
        let (alice, bob, carol, now) = (KeyPair::generate(), KeyPair::generate(), KeyPair::generate(), now_s());
        let (a, b, late) = (device(&alice), device(&bob), device(&carol));
        {
            let mut s = open(&db);
            for d in [&a.1, &late.1] {
                s.put_at(rec(&bundle_key(d), d), now - 3000).unwrap();
            }
            s.put_at(rec(&key_for(&alice.did()), hint(&alice, &a, now - 3000, 3600).as_bytes()), now - 3000).unwrap();
            s.put_at(rec(&bundle_key(&b.1), &b.1), now).unwrap();
            s.flush();
            assert_eq!(s.len(), 4);
        }
        let h = node(&db, vec![], 2).await;
        tokio::time::sleep(Duration::from_secs(5)).await;
        let stats = h.stats().await.unwrap();
        let s = stopped(h, &db).await;
        let held = |s: &DiskStore, d: &(KeyPair, Vec<u8>)| s.raw(&bundle_key(&d.1)).is_some();
        assert_eq!((held(&s, &a), held(&s, &b), held(&s, &late)), (true, true, false), "{stats:?}");
        assert_eq!((stats.stored, stats.pruned), (3, 1));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn a_hint_reaches_a_peer_that_lacks_its_bundle_and_a_replaced_hint_is_not_put_again() {
        // §4 step 1: the bundle is obtained from the overlay. Two devices of one identity publish in turn, each
        // through its own node
        let dir = scratch("turns");
        let (da, db) = (dir.join("a.redb"), dir.join("b.redb"));
        let (alice, now) = (KeyPair::generate(), now_s());
        let (one, two) = (device(&alice), device(&alice));
        {
            // b held the first device's bundle, and its time is over
            let mut s = open(&db);
            s.put_at(rec(&bundle_key(&one.1), &one.1), now - 400).unwrap();
            s.flush();
        }
        let a = node(&da, vec![], 2).await;
        tokio::time::sleep(Duration::from_millis(300)).await;
        let b = node(&db, listening(&a).await, 2).await;
        for _ in 0..50 {
            if a.stats().await.unwrap().routing_peers > 0 && b.stats().await.unwrap().routing_peers > 0 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        a.publish_bundle(one.1.clone()).await.unwrap();
        a.publish(hint(&alice, &one, now, 1800)).await.unwrap();
        tokio::time::sleep(Duration::from_secs(1)).await;
        b.publish_bundle(two.1.clone()).await.unwrap();
        b.publish(hint(&alice, &two, now + 1, 1800)).await.unwrap();
        // both nodes re-announce several times over
        tokio::time::sleep(Duration::from_secs(6)).await;
        for (h, path) in [(a, &da), (b, &db)] {
            let s = stopped(h, path).await;
            let held = s.get_at(&RecordKey::new(&key_for(&alice.did())), now_s()).expect("a hint that verifies").value.clone();
            assert_eq!(names_bundle(&String::from_utf8_lossy(&held)), Some(bundle_name(&two.1)), "the newer hint is held in {}", path.display());
            assert_eq!(s.bundles_of(&alice.did(), now_s()).len(), 2, "its bundle, and the other device's within its 300 s");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn the_paced_pass_goes_round_a_small_store_once_an_interval() {
        // DHT Hints Profile §3 (2.0, spec-gap 252): what is held is put again at least every so often
        let dir = scratch("pace");
        let db = dir.join("records.redb");
        let (alice, now) = (KeyPair::generate(), now_s());
        let a = device(&alice);
        {
            let mut s = open(&db);
            s.put_at(rec(&bundle_key(&a.1), &a.1), now).unwrap();
            s.put_at(rec(&key_for(&alice.did()), hint(&alice, &a, now, 1800).as_bytes()), now).unwrap();
            s.flush();
        }
        let h = node(&db, vec![], 4).await;
        tokio::time::sleep(Duration::from_millis(13_500)).await;
        let stats = h.stats().await.unwrap();
        assert!(stats.replicated >= 6, "the hint and its bundle, three times in 13 s: {stats:?}");
        h.shutdown().await;
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn a_hint_that_a_newer_one_overtakes_on_its_way_out_is_not_put() {
        // §8.3: the bundle goes first (DHT Hints Profile §3), and meanwhile the held record may change
        let dir = scratch("overtaken");
        let (da, db) = (dir.join("a.redb"), dir.join("b.redb"));
        let (alice, now) = (KeyPair::generate(), now_s());
        let one = device(&alice);
        let a = node(&da, vec![], 3600).await;
        tokio::time::sleep(Duration::from_millis(300)).await;
        let b = node(&db, listening(&a).await, 3600).await;
        for _ in 0..50 {
            if a.stats().await.unwrap().routing_peers > 0 && b.stats().await.unwrap().routing_peers > 0 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        a.publish_bundle(one.1.clone()).await.unwrap();
        let newer = hint(&alice, &one, now + 1, 1800);
        let (first, second) = tokio::join!(a.publish(hint(&alice, &one, now, 1800)), a.publish(newer.clone()));
        assert!(matches!(first, Err(Error::Superseded(_))), "{first:?}");
        assert_eq!(second.unwrap().acknowledged, 1);
        tokio::time::sleep(Duration::from_millis(300)).await;
        for h in [&a, &b] {
            assert_eq!(h.served(key_for(&alice.did())).await.as_deref(), Some(newer.as_bytes()));
            h.shutdown().await;
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// `n` identities' devices with their bundles, nearest `id` first.
    fn by_distance(id: PeerId, n: usize) -> Vec<(KeyPair, (KeyPair, Vec<u8>))> {
        use libp2p::kad::KBucketKey;
        let mut all: Vec<_> = (0..n).map(|_| KeyPair::generate()).map(|k| { let d = device(&k); (k, d) }).collect();
        let far = |key: Vec<u8>| KBucketKey::from(id).distance(&KBucketKey::new(key));
        all.sort_by_key(|(k, d)| far(key_for(&k.did())).min(far(bundle_key(&d.1))));
        all
    }

    /// The node's addresses, once it listens: right after its start it may have none yet.
    async fn listening(h: &Handle) -> Vec<Multiaddr> {
        for _ in 0..50 {
            let addrs = h.addrs().await.unwrap();
            if !addrs.is_empty() {
                return addrs;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        panic!("the node does not listen");
    }

    async fn joined(a: &Handle, b: &Handle) {
        for _ in 0..50 {
            if a.stats().await.unwrap().routing_peers > 0 && b.stats().await.unwrap().routing_peers > 0 {
                return;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        panic!("the two nodes did not meet");
    }

    #[tokio::test]
    async fn a_full_node_sheds_and_what_finds_no_place_is_refused_only_when_nobody_took_it() {
        // DHT Hints Profile §4 "A full store" (2.0, spec-gap 245): room for two hints with their bundles
        let cfg = || NodeConfig { max_records: Some(5), republish_interval: Duration::from_secs(3600), ..Default::default() };
        let (full, id) = start(cfg()).await.unwrap();
        let (all, now) = (by_distance(id, 4), now_s());
        for i in [3, 1] {
            full.publish_bundle(all[i].1.1.clone()).await.unwrap();
            assert!(full.publish(hint(&all[i].0, &all[i].1, now, 1800)).await.unwrap().held);
        }
        // alone: the farthest gives way to a nearer one, and a farther one has no place anywhere
        full.publish_bundle(all[0].1.1.clone()).await.unwrap();
        assert!(full.publish(hint(&all[0].0, &all[0].1, now, 1800)).await.unwrap().held);
        full.publish_bundle(all[2].1.1.clone()).await.expect("there is room for a bundle whose hint is to come");
        let third = hint(&all[2].0, &all[2].1, now, 1800);
        assert!(matches!(full.publish(third.clone()).await, Err(Error::NoRoom)));
        let got = |i: usize| full.get(all[i].0.did());
        assert!(got(0).await.unwrap().winner.is_some() && got(1).await.unwrap().winner.is_some());
        assert!(got(2).await.unwrap().winner.is_none() && got(3).await.unwrap().winner.is_none());
        let stats = full.stats().await.unwrap();
        assert_eq!((stats.shed, stats.no_room), (1, 1), "{stats:?}");
        // with a peer: it goes to the peer
        let (other, _) = start(NodeConfig { bootstrap: listening(&full).await, ..Default::default() }).await.unwrap();
        joined(&full, &other).await;
        let out = full.publish(third).await.unwrap();
        assert_eq!((out.held, out.acknowledged), (false, 1));
        tokio::time::sleep(Duration::from_millis(500)).await;
        assert!(got(2).await.unwrap().winner.is_some(), "found through the peer");
        // what the peer puts that has no place is dropped before it is verified, and is nothing against the peer
        let far = &all[3];
        other.publish_bundle(far.1.1.clone()).await.unwrap();
        other.publish(hint(&far.0, &far.1, now + 1, 1800)).await.unwrap();
        tokio::time::sleep(Duration::from_millis(300)).await;
        let stats = full.stats().await.unwrap();
        assert!(stats.no_room >= 3 && stats.puts_rejected.is_empty(), "{stats:?}");
        full.shutdown().await;
        other.shutdown().await;
    }

    #[tokio::test]
    async fn one_peer_makes_a_node_store_only_so_much_in_a_period_and_putting_again_counts_nothing() {
        // DHT Hints Profile §4 "A full store" (2.0, spec-gap 245)
        let cfg = NodeConfig { accept_per_peer_bytes: Some(100_000), republish_interval: Duration::from_secs(3600), ..Default::default() };
        let (limited, _) = start(cfg).await.unwrap();
        let peer = |republish_s: u64| NodeConfig { republish_interval: Duration::from_secs(republish_s), ..Default::default() };
        let mut one = peer(1);
        one.bootstrap = listening(&limited).await;
        let (one, _) = start(one).await.unwrap();
        joined(&limited, &one).await;
        let now = now_s();
        let give = |h: Handle| async move {
            let k = KeyPair::generate();
            let d = device(&k);
            h.publish_bundle(d.1.clone()).await.unwrap();
            h.publish(hint(&k, &d, now, 1800)).await.unwrap();
        };
        give(one.clone()).await;
        // put again every second, and none of it counts
        tokio::time::sleep(Duration::from_secs(5)).await;
        let before = limited.stats().await.unwrap();
        assert!(before.puts_rejected.is_empty(), "{before:?}");
        for _ in 0..4 {
            give(one.clone()).await;
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
        let after = limited.stats().await.unwrap();
        assert!(after.stored >= 5 && after.stored < 10 && after.puts_rejected["accept-limit"] > 0, "{after:?}");
        // another peer has its own
        let mut two = peer(3600);
        two.bootstrap = listening(&limited).await;
        let (two, _) = start(two).await.unwrap();
        joined(&limited, &two).await;
        give(two.clone()).await;
        tokio::time::sleep(Duration::from_millis(500)).await;
        assert!(limited.stats().await.unwrap().stored >= after.stored + 2);
        for h in [limited, one, two] {
            h.shutdown().await;
        }
    }
}
