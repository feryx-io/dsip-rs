//! `dsip-relay` — the relay as a library: `hello` binding, routing, per-leg forking, store-and-forward, the presence
//! and broadcast authority. The `dsip-relay` binary is a thin host of [`RelayServer`]; an application embeds one the
//! same way, over TLS ([`RelayServer::serve_tls`]) or over any byte stream ([`RelayServer::accept`]).
//!
//! Spec: §13.2 (connection binding — the first envelope MUST be a verified
//! `hello`; the relay answers with its own signed `hello` echoing the client
//! id; unbound connections receive no session traffic and close after 10 s;
//! no silent drops on a live connection — refusals are signed `error`s; a client `hello` is accepted only at a URI
//! this relay serves, [`RelayConfig::serve_uris`], and with no `to` but this relay's DID — 2.0, spec-gap 219),
//! §10.2 ("Addressed to the receiver": what the relay acts on itself — [`ACTED_ON`], `wake-register`,
//! `hint-schedule` — is refused `transport.misdirected` when its `to` is another's; what it routes is not its to test),
//! §12.7 rules 3 and 6 (leg tracking, per-leg cancel, attempt outcome, legs
//! added mid-attempt — all via `dsip_session::Relay`), §13.3 (store-and-forward:
//! envelopes for known-but-offline recipients are held until
//! `min(expires_at, offline_retention_s)` and flushed on the next `hello`;
//! never-seen recipients get `transport.unknown-recipient` — spec-gap 17; what it holds outlasts a restart, and
//! without a [`RelayConfig::queue_store`] it holds nothing and says so — 2.0, spec-gap 235), §12.9 ("What survives a
//! restart": with that store the replay ids, the introduction rate window, the revocations it holds and what the authority
//! refuses by),
//! §19.4 (introductions: mandatory per-sender and per-inbox rate limits, of which only the sender's is answered; at the
//! inbox's, and at the per-recipient bound, the oldest one held gives way — 2.0, spec-gap 240; unknown
//! and offline recipients treated identically — Impl, spec-gap 14), §13.6
//! (service scope: open by default, private with [`RelayConfig::served`] — spec-gap 100), Presence Profile P§3 (a served
//! device's `presence` record goes to this relay's authority, and notify bodies carry the signed record), Wake Profile
//! W§4–W§6 (draft: with [`RelayConfig::wake`], `wake-register` and the wakes for held invites, for a device that asks so
//! only those whose caller's presented grant admits it (W§5.1 "Whose call"; 2.0, spec-gap 242) — [`wake`]; with
//! [`RelayConfig::hints`] too, `hint-schedule`: the hints devices leave are published at their times, W§4.5).
//!
//! What it holds and what it does for one sender, address, identity or device is bounded ([`limits`], [`RelayConfig`]):
//! §13.2 (`rate_limit`, answered `transport.rate-limited`), §13.3 "Bounded store".
//!
//! Envelopes are forwarded as the exact text frames received (§10.2: the
//! signature covers the bytes; a relay never re-serializes).

#![deny(missing_docs)]
#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::{Arc, Weak};
use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use serde_json::{json, Value};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpListener;
use tokio::sync::{mpsc, watch, Mutex, Notify};
use tokio_tungstenite::tungstenite::protocol::{frame::coding::CloseCode, CloseFrame};
use tokio_tungstenite::tungstenite::Message as WsMessage;
use tokio_tungstenite::WebSocketStream;

use dsip_core::did::StaticResolver;
use dsip_core::envelope::{sign, Envelope};
use dsip_core::delegation::{DelegationLifetime, LifetimePolicy};
use dsip_core::hello_uri::{HelloUriMode, Served};
use dsip_core::keys::KeyPair;
use dsip_core::ulid::Ulid;
use dsip_core::version::{version_block, Supported};
use dsip_broadcast::authority::{Kept, KeptKey};
use dsip_broadcast::Authority;
use dsip_session::fork::{Known, Queued, RelayAction, RelayEvent};
use dsip_session::{Emission, Message, Relay};
use dsip_transport::conn::ws_config;
use dsip_transport::resolver::{Fetches, Over, WebDocuments};
use dsip_transport::revocations::Revocations;
use dsip_transport::verify::{verify_frame_with, Inbound, SeenIds};
use dsip_transport::liveness::{Due, Liveness};
use dsip_transport::{now_s, HELLO_TIMEOUT_S};

mod error;
mod outbox;
mod status;

/// The admin commands the status port answers (`dsip-relay admin …`: `bindings`).
pub use status::ADMIN_COMMANDS;
/// The limits on what one device, address and identity may take ([`RelayConfig::rates`], [`RelayConfig::connections`]).
pub use dsip_transport::limits;
pub mod store;
pub mod wake;
pub mod www;

pub use error::{Error, Result};

use limits::{ConnectionLimits, Connections, Place, Rate, RateLimits, Rates};
use outbox::{Outbox, Outgoing, Stored, Unsent, Waiting};

/// How a relay behaves. The defaults are the binary's.
#[derive(Debug, Clone)]
pub struct RelayConfig {
    /// Introductions within [`RelayConfig::intro_window`] (§19.4 mandatory rate limit). Per sender identity: past it the
    /// sender is answered `policy.rate-limited`. Per recipient inbox: past it the oldest introduction held for that
    /// identity gives way to the new one, and nobody is told.
    pub intro_limit: usize,
    /// The introduction rate-limit window, seconds.
    pub intro_window: i64,
    /// T-Presence-Grace: seconds a device's presence record outlives its unbind (P§8: 0–300; 0 drops it at the unbind).
    pub presence_grace: i64,
    /// Identities whose presence anyone may watch: this relay's own policy for them (P§6 rule 4). Every other
    /// identity's presence is private (P§6, §9.2).
    pub presence_public: Vec<String>,
    /// Maximum queued envelopes per recipient (§13.3 store-and-forward boundary). At it a new envelope takes the place of
    /// the oldest introduction held for that recipient; with none held an introduction is dropped silently and anything
    /// else is refused.
    pub inbox_cap: usize,
    /// Maximum bytes of queued envelopes across all recipients; beyond it new envelopes for offline recipients are
    /// refused `transport.routing-refused` (§13.3).
    ///
    /// Impl: as many again may be held for attempts under way (the invites a device that binds meanwhile still gets,
    /// §12.7 rule 3, and the rejects an outcome is chosen from, rule 6), and as many for publications (§22).
    pub queue_budget_bytes: usize,
    /// How much of [`RelayConfig::queue_budget_bytes`], and of what is held for attempts and publications, may be from
    /// one sender identity; past it that sender is refused `transport.routing-refused` (an introduction is dropped
    /// silently, §19.4) and others are not. `None`: an eighth of the budget, at least 1 MiB; `Some(0)`: no such bound.
    pub queue_sender_bytes: Option<usize>,
    /// How many bytes may wait to be written to one bound device; past it the connection is closed and the device is not
    /// bound (§13.3 applies to what comes for it then). What a binding flushes from the store does not count here.
    /// 0: no bound.
    ///
    /// Impl: the default is more than a device with 500 presence subscriptions is sent at once when it comes back.
    pub send_queue_bytes: usize,
    /// How much a bound device may send (§13.2), advertised as `rate_limit`.
    pub rates: RateLimits,
    /// How many connections may be open at once.
    pub connections: ConnectionLimits,
    /// The identities a *private* relay serves (§13.6): only traffic to or from them is routed, held or published.
    /// `None`: an *open* relay that serves every identity that binds.
    pub served: Option<HashSet<String>>,
    /// Maximum seconds an envelope is held for an offline recipient (advertised as `offline_retention_s`). Without a
    /// [`RelayConfig::queue_store`] it is 0, whatever this says.
    pub offline_retention: i64,
    /// Fetch the `did:web` documents of identities binding here over HTTPS (§7.2, §8.1), after the documents given to
    /// [`RelayServer::new`]. `None`: only those documents (and `did:dsip`) verify.
    pub did_web: Option<Arc<WebDocuments>>,
    /// Where the relay keeps what outlasts a restart: the store-and-forward queue and the recipients it knows, so a
    /// restarted relay delivers what it held (§13.3), and what it holds in order to refuse something later (§12.9: the
    /// replay ids, the introduction rate window, revocations of delegations and of grants, and the last accepted
    /// presence records).
    ///
    /// Spec: §13.3 "What a relay holds outlasts a restart", §12.9 (2.0, spec-gap 235). `None`: the relay has nowhere
    /// durable, so it holds nothing for an offline recipient: it advertises `offline_retention_s: 0` and refuses such
    /// an envelope `transport.routing-refused` at once; and for 300 s after it starts it refuses every envelope issued
    /// before (`replay-window`). Routing between bound devices, forking and presence are as with a store.
    pub queue_store: Option<Arc<store::QueueStore>>,
    /// Wake sleeping devices through their push gateways (Wake Profile, draft): `wake-register` is answered and the
    /// relay advertises `wake` in its `hello`. `None`: neither.
    pub wake: Option<wake::WakeConfig>,
    /// Keep the hint schedules devices leave (`hint-schedule`, W§4.5) and publish each scheduled hint at its time
    /// through these hints nodes; the relay then says `hint_schedule` in its `wake` capability (W§4.4). Needs
    /// [`RelayConfig::wake`]. `None`: no schedules are kept.
    pub hints: Option<dsip_transport::hints::HintsClient>,
    /// How long a bound connection may be silent before it is pinged, and before it is closed as dead (§13.2).
    pub liveness: dsip_transport::liveness::LivenessConfig,
    /// The `wss` URIs this relay serves, as it is advertised (a DID document's `serviceEndpoint.uri`, a hint, a
    /// client's settings): a client `hello` is accepted only when its `uri` is one of them (§13.2, §20.5).
    ///
    /// Impl (DSIP spec-gap 219): empty, the relay cannot make the comparison: it logs a warning when it is made and
    /// accepts any `uri`. That is for the deployment transition (servers are upgraded before clients, and before
    /// every operator has named the URIs); a deployed relay names them.
    pub serve_uris: Vec<String>,
    /// Whether a client `hello` must carry `uri` (§13.2): `Required` by default.
    ///
    /// Impl (DSIP spec-gap 219): `Optional` accepts a `hello` with no `uri`, which is what clients released before
    /// the rule send; a `uri` that is carried is checked all the same. It exists so that relays can be upgraded
    /// before clients, and goes when the clients in use send `uri`.
    pub hello_uri: HelloUriMode,
    /// Whether a device delegation that lasts longer than D-Delegation (30 days) is refused (§7.4 "Lifetime", 2.0):
    /// `Required` by default.
    ///
    /// Impl (DSIP spec-gap 231): a transition setting. `Optional` judges such a delegation as before the rule, which
    /// is what clients released before it present (theirs last a year), and counts it in a rate-limited log line. It
    /// exists so that relays can be upgraded before clients, and goes when the clients in use issue within the bound.
    pub delegation_lifetime: DelegationLifetime,
}

impl Default for RelayConfig {
    fn default() -> RelayConfig {
        RelayConfig {
            intro_limit: 5,
            intro_window: 3600,
            presence_grace: dsip_broadcast::authority::PRESENCE_GRACE_S,
            presence_public: vec![],
            inbox_cap: 100,
            queue_budget_bytes: 67_108_864,
            queue_sender_bytes: None,
            send_queue_bytes: 33_554_432,
            rates: RateLimits::default(),
            connections: ConnectionLimits::default(),
            served: None,
            offline_retention: 86_400,
            did_web: None,
            queue_store: None,
            wake: None,
            hints: None,
            liveness: dsip_transport::liveness::LivenessConfig::default(),
            serve_uris: vec![],
            hello_uri: HelloUriMode::Required,
            delegation_lifetime: DelegationLifetime::Required,
        }
    }
}

/// The message types this relay acts on itself as an authority (§9.3, §22, P§3, P§7): it is their receiver, where
/// everything else it is sent is routed (§13.3). `wake-register` and `hint-schedule` (W§4) are its own too, on their
/// own path.
///
/// Spec: §10.2 ("Addressed to the receiver").
pub const ACTED_ON: &[&str] = &["publish", "unpublish", "subscribe", "provenance", "presence", "grant-revocation"];

/// A relay: the state every connection shares. Cheap to clone; clones share it.
#[derive(Clone)]
pub struct RelayServer {
    state: Arc<Mutex<State>>,
    did: String,
    /// The wakes to send, taken by the sender task [`RelayServer::spawn_clock`] starts.
    wake_rx: Arc<std::sync::Mutex<Option<mpsc::UnboundedReceiver<wake::Outgoing>>>>,
    /// Taken by the writer ([`write_batches`]) when it starts.
    dirty_rx: Arc<std::sync::Mutex<Option<mpsc::Receiver<()>>>>,
    /// [`RelayConfig::liveness`].
    liveness: dsip_transport::liveness::LivenessConfig,
    /// The connections open now ([`RelayConfig::connections`]).
    connections: Connections,
}

impl RelayServer {
    /// A relay signing as `key`, verifying `did:web` identities against the documents `resolver` holds, then those
    /// [`RelayConfig::did_web`] fetches (§8.1: without either only `did:dsip` identities can bind). Its clock does not run until [`RelayServer::spawn_clock`].
    pub fn new(key: KeyPair, resolver: StaticResolver, cfg: RelayConfig) -> RelayServer {
        let did = key.did();
        let liveness = cfg.liveness;
        let hello_served = Served { uris: cfg.serve_uris, mode: cfg.hello_uri };
        if hello_served.unconfigured() {
            // Impl (DSIP spec-gap 219): nothing to compare a hello's `uri` with
            tracing::warn!("no served URI is configured (--serve-uri): a hello is accepted whatever `uri` it names (§13.2)");
        }
        for u in hello_served.malformed() {
            tracing::warn!("served URI {u} is not wss://host[:port][/path]: no hello can name it (§13.2)");
        }
        if hello_served.mode == HelloUriMode::Optional {
            tracing::warn!("hello_uri is optional: a hello that names no `uri` is accepted (a transition setting, §13.2)");
        }
        if cfg.delegation_lifetime == DelegationLifetime::Optional {
            tracing::warn!("delegation_lifetime is optional: a device delegation that lasts longer than 30 days is accepted (a transition setting, §7.4)");
        }
        // Impl (DSIP spec-gap 231): what `Optional` lets through is counted, one line a minute at most
        let delegation_lifetime = LifetimePolicy::reporting(cfg.delegation_lifetime, now_s, |total| {
            tracing::warn!("accepted a device delegation that lasts longer than 30 days (delegation_lifetime = optional, §7.4): {total} so far")
        });
        let mut authority = Authority::new(now_s(), HashMap::new());
        authority.presence_grace = cfg.presence_grace;
        for d in &cfg.presence_public {
            authority.set_policy(d, "public", vec![]);
        }
        let now = now_s();
        // Impl (DSIP spec-gap 235): a store that cannot be read is no store. The relay runs as one with nowhere durable,
        // and says so to its clients, rather than hold envelopes on top of a file it could not read. The binary checks
        // the file first and does not start.
        let kept = cfg.queue_store.and_then(|store| match store.load() {
            Ok(held) => Some((store, held)),
            Err(e) => {
                tracing::error!("{e}: the store is not used, and this relay holds nothing for offline recipients (§13.3)");
                None
            }
        });
        let offline_retention = if kept.is_some() { cfg.offline_retention } else { 0 };
        authority.offline_retention = offline_retention; // §9.3, §13.3: one window for the relay and its authority (spec-gap 249)
        let mut tracker = Relay::with_retention(now, offline_retention);
        let mut frames = HashMap::new();
        let (mut seen, mut intro_log, mut intro_inbox) = (SeenIds::starting_at(now), HashMap::new(), HashMap::new());
        let (mut records, mut statements, mut presence_frames) = (HashMap::new(), HashMap::new(), HashMap::new());
        let (mut queue_store, mut unsaved, mut last_seen) = (None, Unsaved::default(), HashMap::new());
        let mut revocations = Revocations::restored(vec![], now, cfg.delegation_lifetime);
        match kept {
            None => tracing::warn!("no store: nothing is held for offline recipients, and offline_retention_s is 0 (§13.3)"),
            Some((store, held)) => {
                let n: usize = held.inbox.values().map(Vec::len).sum();
                tracing::info!("queue store: {n} envelopes held for {} recipients, {} recipients known", held.inbox.len(), held.known.len());
                // §9.3 (2.0, spec-gap 249): a target the authority has seen stays one across a restart, for the window
                // its recipient stays known (§13.3). Without this a watcher its grant admits (P§6) is refused
                // `policy.blocked`, as for a target that does not exist, until a device of the target binds again.
                let known = ended_at_the_stop(held.known, held.running, now);
                for k in &known {
                    if let Some(identity) = &k.identity {
                        authority.learn_identity(&k.who, identity);
                    }
                }
                authority.restore_seen(known.iter().filter_map(|k| Some((k.identity.as_ref().unwrap_or(&k.who).clone(), k.last_bound?))));
                last_seen = known.iter().filter(|k| k.identity.is_some()).map(|k| (k.who.clone(), now)).collect();
                tracker.restore(held.inbox, known);
                let mut held_frames = held.frames;
                for q in tracker.inbox.values().flatten() {
                    if let Some((frame, _)) = held_frames.remove(&q.message.id) {
                        let identity = tracker.devices.get(&q.message.from).unwrap_or(&q.message.from).clone();
                        frames.insert(q.message.id.clone(), HeldFrame { frame, identity });
                    }
                }
                // §12.9 (2.0, spec-gap 235): what this relay refuses by, for as long as it would have held it
                seen = SeenIds::from_entries(held.seen.into_iter().filter(|(_, forget_at)| *forget_at >= now).collect());
                seen.follow_new();
                (intro_inbox, intro_log) = held.intro_rate.into_iter().partition(|(key, _)| key.starts_with(TO));
                revocations = Revocations::restored(held.revocations, now, cfg.delegation_lifetime);
                authority.follow_changes();
                let (live, ended): (Vec<store::AuthorityRow>, Vec<_>) = held.authority.into_iter().partition(|r| r.kept.until() > now);
                unsaved.authority = ended.iter().map(|r| (r.kept.key(), None)).collect(); // their rows go with the next write
                for r in &live {
                    match &r.kept {
                        Kept::Record { record, .. } => {
                            if let Some(f) = &r.frame {
                                presence_frames.insert(record.id.clone(), f.clone());
                            }
                        }
                        Kept::Publication { publication, .. } => {
                            if let Some(f) = &r.frame {
                                records.insert(publication.publication.clone(), f.clone());
                            }
                            if !r.statements.is_empty() {
                                statements.insert(publication.publication.clone(), r.statements.clone());
                            }
                        }
                        Kept::Revocation { .. } | Kept::Accepted { .. } => {}
                    }
                }
                authority.restore(live.into_iter().map(|r| r.kept));
                queue_store = Some(store);
            }
        }
        let (wakes, wake_rx) = match cfg.wake {
            Some(w) => {
                let (w, rx) = wake::Wakes::new(w, now_s());
                (Some(w), Some(rx))
            }
            None => (None, None),
        };
        // P§13.2 (2.0, spec-gap 275): a resting record kept over the restart stays while its device can still be woken
        let mut wakes = wakes;
        authority.only_wakeable(wakes.as_mut().and_then(wake::Wakes::take_callable).unwrap_or_default());
        let (dirty, dirty_rx) = mpsc::channel(1);
        let connections = Connections::new(cfg.connections);
        let sender_bytes = cfg.queue_sender_bytes.unwrap_or_else(|| (cfg.queue_budget_bytes / 8).max(1 << 20));
        let state = State {
            wakes,
            hints: cfg.hints,
            hello_served,
            delegation_lifetime,
            key,
            supported: Supported::all_known(),
            resolver,
            web: cfg.did_web.clone(),
            seen,
            devices: HashMap::new(),
            bindings: 0,
            ending: vec![],
            unsent: Unsent::default(),
            send_queue_bytes: cfg.send_queue_bytes,
            rates: Rates::new(cfg.rates, tokio::time::Instant::now()),
            connections: connections.clone(),
            identities: HashMap::new(),
            bound_at: HashMap::new(),
            last_seen,
            tracker,
            queue_store,
            known_touched: false,
            unsaved,
            dirty,
            asked: 0,
            done: watch::Sender::new((0, true)),
            said_running: 0,
            store_failing: false,
            reject_frames: HashMap::new(),
            frames,
            intro_log,
            intro_inbox,
            intro_limit: cfg.intro_limit,
            intro_window: cfg.intro_window,
            inbox_cap: cfg.inbox_cap,
            queue_budget_bytes: cfg.queue_budget_bytes,
            sender_bytes,
            served: cfg.served,
            offline_retention,
            authority,
            records,
            statements,
            presence_frames,
            revocations,
            stats: status::Stats::new(now_s()),
        };
        RelayServer { state: Arc::new(Mutex::new(state)), did, wake_rx: Arc::new(std::sync::Mutex::new(wake_rx)),
                      dirty_rx: Arc::new(std::sync::Mutex::new(Some(dirty_rx))), liveness, connections }
    }

    /// The relay's DID: the `from` of its `hello` and the address of what it is the authority for.
    pub fn did(&self) -> &str {
        &self.did
    }

    /// When `device`'s binding ends with the delegation its latest `hello` presented; `None` when it is not bound,
    /// or bound as itself (a binding with no end of its own).
    ///
    /// Spec: §7.4, §13.2 (2.0, spec-gap 234).
    pub async fn binding_until(&self, device: &str) -> Option<i64> {
        self.state.lock().await.tracker.binding_until(device)
    }

    /// Start the writer of [`RelayConfig::queue_store`], once.
    fn spawn_writer(&self) {
        if let Some(rx) = self.dirty_rx.lock().ok().and_then(|mut r| r.take()) {
            tokio::spawn(write_batches(Arc::downgrade(&self.state), rx));
        }
    }

    /// Wait until everything that has changed so far is in [`RelayConfig::queue_store`]: `false` when it could not be
    /// written. A host that stops a relay on purpose waits for this last, and then the restart loses nothing (§13.3).
    /// Without a store there is nothing to wait for.
    pub async fn written(&self) -> bool {
        self.spawn_writer();
        let (mut done, asked) = {
            let mut st = self.state.lock().await;
            st.persist();
            (st.done.subscribe(), st.asked)
        };
        let ok = done.wait_for(|(upto, _)| *upto >= asked).await.is_ok_and(|d| d.1);
        ok
    }

    /// Run the relay's clock once a second, without traffic too: a leg that never answered expires with its invite
    /// and the initiator is told `transport.no-response` within a second of it (§12.7 rule 6, spec-gap 132).
    /// With [`RelayConfig::wake`] it also starts sending wakes to gateways, each on its own task (W§5.2).
    pub fn spawn_clock(&self) -> tokio::task::JoinHandle<()> {
        self.spawn_writer();
        if let Some(mut rx) = self.wake_rx.lock().ok().and_then(|mut r| r.take()) {
            let state = self.state.clone();
            tokio::spawn(async move {
                while let Some(out) = rx.recv().await {
                    let Some(client) = state.lock().await.wakes.as_ref().map(|w| w.client.clone()) else { return };
                    let state = state.clone();
                    tokio::spawn(async move {
                        if let Some(reason) = wake::send(&client, &out).await {
                            let mut st = state.lock().await;
                            let State { wakes, key, .. } = &mut *st;
                            if let Some(w) = wakes.as_mut() {
                                w.answered(&out.device, &reason, key, now_s());
                            }
                            st.wakeable_changed();
                        }
                    });
                }
            });
        }
        let state = self.state.clone();
        tokio::spawn(async move {
            let mut every = tokio::time::interval(Duration::from_secs(1));
            loop {
                every.tick().await;
                state.lock().await.advance();
            }
        })
    }

    /// Serve `GET /status` and `GET /metrics` on `addr`, plain HTTP (keep it on loopback).
    pub fn spawn_status(&self, addr: std::net::SocketAddr) -> tokio::task::JoinHandle<()> {
        let state = self.state.clone();
        tokio::spawn(async move {
            if let Err(e) = dsip_transport::status::serve(addr, move |p| status::render(state.clone(), p)).await {
                tracing::warn!("status port {addr}: {e}");
            }
        })
    }

    /// Accept connections on `listener` for ever: TLS, then a WebSocket upgrade served as a connection, or an HTTP
    /// request answered from `routes` (the browser client, `/config.json`, `/turn`, the hints proxy).
    pub async fn serve_tls(&self, listener: TcpListener, acceptor: tokio_rustls::TlsAcceptor, routes: Arc<www::Routes>) -> Result<()> {
        loop {
            // One connection that cannot be accepted (no descriptors left, a reset before accept) is not the
            // listener's end: the relay goes on serving the connections it has, and tries again.
            let (tcp, peer) = match listener.accept().await {
                Ok(c) => c,
                Err(e) => {
                    tracing::warn!("accepting a connection: {e}");
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    continue;
                }
            };
            // Impl: over a limit the connection is closed before TLS: there is nobody yet to give a reason to
            let Ok(place) = self.connections.enter(Some(peer.ip())) else { continue };
            let (acceptor, relay, routes) = (acceptor.clone(), self.clone(), routes.clone());
            tokio::spawn(async move {
                // The TLS handshake has the time a `hello` has (§13.2): a peer that opens and says nothing is closed.
                let tls = match tokio::time::timeout(Duration::from_secs(HELLO_TIMEOUT_S), acceptor.accept(tcp)).await {
                    Ok(r) => r,
                    Err(_) => Err(std::io::Error::new(std::io::ErrorKind::TimedOut, "no TLS handshake in time")),
                };
                match tls {
                    Ok(tls_stream) => match www::dispatch(tls_stream, &routes, peer.ip()).await {
                        Ok(www::First::WebSocket(stream)) => {
                            if let Err(e) = relay.accept_at(stream, &peer.to_string(), place).await {
                                tracing::info!("{peer}: {e}");
                            }
                        }
                        Ok(www::First::Served) => {}
                        Err(e) => tracing::info!("{peer}: {e}"),
                    },
                    Err(e) => {
                        relay.state.lock().await.stats.tls_failed();
                        tracing::info!("{peer}: TLS handshake failed: {e}");
                    }
                }
            });
        }
    }

    /// Serve one connection over `stream` (already through TLS, or an in-process pipe): the WebSocket upgrade, then
    /// [`RelayServer::connection`]. `peer` names it in log lines.
    ///
    /// Impl: no address is known here, so of [`RelayConfig::connections`] the total and the devices of an identity count.
    pub async fn accept<S: AsyncRead + AsyncWrite + Unpin>(&self, stream: S, peer: &str) -> Result<()> {
        let place = self.connections.enter(None).map_err(Error::LimitReached)?;
        self.accept_at(stream, peer, place).await
    }

    async fn accept_at<S: AsyncRead + AsyncWrite + Unpin>(&self, stream: S, peer: &str, place: Place) -> Result<()> {
        let upgrade = tokio_tungstenite::accept_async_with_config(stream, Some(ws_config()));
        let Ok(ws) = tokio::time::timeout(Duration::from_secs(HELLO_TIMEOUT_S), upgrade).await else {
            return Err(std::io::Error::new(std::io::ErrorKind::TimedOut, "no WebSocket upgrade in time").into());
        };
        self.serve(ws?, peer, place).await
    }
}

/// How often the store is told that the relay runs, seconds.
const RUNNING_EVERY_S: i64 = 60;

/// How many senders, and how many recipients, the introduction rate window follows at once.
///
/// Impl (DSIP spec-gap 240): past it an introduction from another sender is answered as over its limit, since it cannot be
/// counted and §19.4 makes the limit mandatory. That is the relay's bound, reached by senders alone, and says nothing of
/// any recipient. Another recipient's inbox is taken to be at its limit, which nobody is told.
const INTRO_KEYS: usize = 200_000;

/// What the introduction rate window calls a recipient identity, in the store too.
const TO: &str = "to:";

fn to_key(identity: &str) -> String {
    format!("{TO}{identity}")
}

/// What the introduction rate window calls a sender identity, in the store too.
fn from_key(identity: &str) -> String {
    format!("from:{identity}")
}

/// How long the relay waits for the far end to take a refusal or a Close frame before it drops the connection.
const CLOSE_WAIT: Duration = Duration::from_secs(5);

/// The `retry_after` of a `hello` refused for a connection limit, seconds: when another connection ends is not known.
const CONNECTIONS_RETRY_S: i64 = 60;

/// How long what no one asks for any more is kept: a publication that is over after its record expired, and which identity
/// a device that is no longer known here acted for (§9.3: its identity is a target this relay has seen), seconds.
const KEPT_AFTER_S: i64 = 86_400;

/// What a `hello` is told that would bind one device more for its identity than `max_devices_per_identity`.
const TOO_MANY_DEVICES: &str = "too many devices of this identity are bound here";

/// How many streams one publisher may have published here at once.
const PUBLICATIONS_PER_PUBLISHER: usize = 256;

/// How many provenance statements are kept for one publication.
const STATEMENTS_PER_PUBLICATION: usize = 16;

/// How many bytes of frames a publication and its statements may have together: a `notify` carries them in its body
/// (§9.3), encoded once more, beside the relay's own keys and signature, and is an envelope like any other (§13.2).
const PUBLICATION_FRAMES_MAX: usize = (dsip_core::WS_MAX_ENVELOPE_BYTES - 32_768) / 4 * 3;

/// How many presence records, each for an audience of its own (P§6), one device may have here.
const AUDIENCES_PER_DEVICE: usize = 128;

/// How many subscriptions one device may have here.
const SUBSCRIPTIONS_PER_DEVICE: usize = 1_000;

/// How many revoked grants this relay holds, of every identity together.
const GRANT_REVOCATIONS: usize = 200_000;

/// What changed and is not in the store yet, besides the known recipients. It is kept when a write fails, and written
/// with the next one.
#[derive(Default)]
struct Unsaved {
    /// Recipients whose queues changed.
    touched: BTreeSet<String>,
    /// The envelopes put in a queue: refused if they cannot be written.
    queued: Vec<JustQueued>,
    seen: Vec<(String, i64)>,
    intro: BTreeSet<String>,
    authority: BTreeMap<KeptKey, Option<Kept>>,
    /// Subjects whose revocations changed.
    revocations: BTreeSet<String>,
}

impl Unsaved {
    fn is_empty(&self) -> bool {
        self.touched.is_empty() && self.seen.is_empty() && self.intro.is_empty() && self.authority.is_empty() && self.revocations.is_empty()
    }

    /// What a write that failed did not keep: what changed since is newer. The envelopes it queued were refused.
    fn put_back(&mut self, failed: Unsaved) {
        self.touched.extend(failed.touched);
        self.seen.extend(failed.seen);
        self.intro.extend(failed.intro);
        self.revocations.extend(failed.revocations);
        for (k, held) in failed.authority {
            self.authority.entry(k).or_insert(held);
        }
    }
}

/// An envelope put in a queue and not written yet.
struct JustQueued {
    to: String,
    id: String,
    /// The bound device it came from, and whom that device is bound for.
    sender: String,
    identity: String,
    /// Its payload.
    message: Value,
}

/// One batch for the store, apart from the relay's state so that it is written without holding it.
struct Taken {
    queues: Vec<(String, Vec<Queued>)>,
    /// The frame of each envelope in `queues`, by its id.
    frames: HashMap<String, String>,
    known: Option<BTreeMap<String, Known>>,
    intro: Vec<(String, Option<Vec<i64>>)>,
    /// What the store keeps for each of `unsaved.authority`, in its order.
    rows: Vec<Option<store::AuthorityRow>>,
    revocations: Vec<(String, Vec<Envelope>)>,
    running: Option<i64>,
    /// [`State::asked`] when it was taken.
    asked: u64,
    unsaved: Unsaved,
}

impl Taken {
    fn write(&self, store: &store::QueueStore) -> std::result::Result<(), store::StoreError> {
        let batch = store::Batch {
            queues: self.queues.iter().map(|(to, q)| (to.as_str(), Some(q))).collect(),
            known: self.known.as_ref(),
            seen: &self.unsaved.seen,
            intro_rate: self.intro.iter().map(|(k, times)| (k.as_str(), times.as_ref())).collect(),
            authority: self.unsaved.authority.keys().zip(self.rows.iter().cloned()).collect(),
            revocations: self.revocations.iter().map(|(s, of)| (s.as_str(), of.as_slice())).collect(),
            running: self.running,
        };
        store.write(batch, |id| self.frames.get(id).map(String::as_str))
    }
}

/// The relay's writer: one durable commit at a time, off the relay's lock, each with everything that changed while the
/// one before it was under way. The cost of a commit is per batch, and no connection waits for it. It ends with the
/// relay.
///
/// Spec: §13.3 "What a relay holds outlasts a restart", §12.9 "What survives a restart" (2.0, spec-gap 235).
/// Impl (DSIP spec-gap 235): a frame is acted on before what it changed is written. A process that ends without
/// [`RelayServer::written`] (killed, or the power lost) loses what had not been committed: what changed since the commit
/// under way began, and that commit's own batch if it did not finish, so at most the last two commits' time. For replay
/// ids that is the ids of the frames of that time: one of those envelopes, sent again within its window after the
/// restart, is taken once more here, and its recipient, which tracks ids too, refuses it. A revocation of that time is
/// presented again by its identity's devices at their next `hello` (§7.4). An envelope for an offline recipient of that
/// time is lost with no word to its sender, as one in transit when the process ended is; one whose write failed is
/// refused ([`State::wrote`]).
async fn write_batches(state: Weak<Mutex<State>>, mut dirty: mpsc::Receiver<()>) {
    while dirty.recv().await.is_some() {
        let Some(st) = state.upgrade() else { return };
        let Some((store, taken)) = st.lock().await.take_batch() else { continue };
        drop(st);
        let taken = Arc::new(taken);
        let writing = taken.clone();
        let result = tokio::task::spawn_blocking(move || writing.write(&store)).await.unwrap_or_else(|e| Err(store::StoreError::from(e)));
        let (Some(st), Some(taken)) = (state.upgrade(), Arc::into_inner(taken)) else { return };
        st.lock().await.wrote(taken, result);
    }
}

/// The recipients as the store had them, with an end for each binding that was live when the relay stopped.
///
/// Spec: §13.3 (2.0, spec-gap 235): such a binding ended at the stop, and its retention window runs from there.
/// Impl (DSIP spec-gap 235): a process that was killed did not record its stop. The relay says it is running once a
/// minute, so the stop was within a minute after the last time it did: that end is taken, or the start if it is
/// earlier. It is never before the stop, so no recipient is forgotten before its window has run. A store that never
/// said so (an older release's) gives the start.
fn ended_at_the_stop(known: Vec<Known>, running: Option<i64>, now: i64) -> Vec<Known> {
    let end = running.map_or(now, |t| (t + RUNNING_EVERY_S).min(now));
    known.into_iter().map(|k| Known { last_bound: k.last_bound.or(Some(end)), ..k }).collect()
}

/// The frame of an envelope this relay holds, and the identity that sent it.
#[derive(Debug)]
struct HeldFrame {
    frame: String,
    identity: String,
}

struct State {
    /// Wake Profile (draft): registrations and the wakes for held invites; `None` without [`RelayConfig::wake`].
    wakes: Option<wake::Wakes>,
    /// Where scheduled hints are published (W§4.5); `None`: no schedules are kept.
    hints: Option<dsip_transport::hints::HintsClient>,
    /// The URIs a client `hello` may name, and whether it must name one (§13.2).
    hello_served: Served,
    /// How the lifetime rule of §7.4 is applied ([`RelayConfig::delegation_lifetime`]).
    delegation_lifetime: LifetimePolicy,
    key: KeyPair,
    supported: Supported,
    resolver: StaticResolver,
    web: Option<Arc<WebDocuments>>,
    seen: SeenIds,
    /// The bound devices, each with what waits to be written to it.
    devices: HashMap<String, Outbox>,
    /// How many bindings there have been: the latest one's [`Outbox::binding`].
    bindings: u64,
    /// Devices whose connection was cut off ([`State::cut_off`]) and that are still to be unbound, with what was not
    /// written to them.
    ending: Vec<(String, Vec<Waiting>)>,
    /// What came out of the store and is not written yet.
    unsent: Unsent,
    send_queue_bytes: usize,
    /// What each device and identity has sent lately (§13.2).
    rates: Rates,
    connections: Connections,
    identities: HashMap<String, HashSet<String>>,
    /// Each bound device's identity, the address it bound from and when (`dsip-relay admin bindings`).
    bound_at: HashMap<String, (String, String, i64)>,
    /// When each device the authority knows the identity of was last bound here, or was found in the store.
    last_seen: HashMap<String, i64>,
    tracker: Relay,
    queue_store: Option<Arc<store::QueueStore>>,
    /// Whether a binding began or ended, or the clock advanced, since the writer last took a batch (the known recipients
    /// may have changed).
    known_touched: bool,
    /// What else changed since then (§13.3, §12.9).
    unsaved: Unsaved,
    /// Tells the writer that there may be something to take ([`write_batches`]); it ends when this is dropped.
    dirty: mpsc::Sender<()>,
    /// How often [`State::persist`] was called, and up to which call the writer is done, with whether it could write.
    asked: u64,
    done: watch::Sender<(u64, bool)>,
    /// When the store was last told that the relay runs ([`store::Batch::running`]).
    said_running: i64,
    /// Whether the last write to the store failed: said once when it starts and once when it ends.
    store_failing: bool,
    /// Per (session, leg): the leg's reject frame, forwarded if chosen as the attempt outcome.
    reject_frames: HashMap<(String, String), HeldFrame>,
    /// By envelope id, the frames of what is queued, and of the invites a device that binds now would still be sent
    /// (§12.7 rule 3). What was delivered or refused is not here.
    frames: HashMap<String, HeldFrame>,
    /// §19.4 rate limiting: [`from_key`] of a sender identity → the times of its recent introductions.
    intro_log: HashMap<String, Vec<i64>>,
    /// Likewise, [`to_key`] of a recipient identity → the times of the introductions taken for it, the latest
    /// `intro_limit` of them.
    intro_inbox: HashMap<String, Vec<i64>>,
    intro_limit: usize,
    intro_window: i64,
    inbox_cap: usize,
    queue_budget_bytes: usize,
    /// How much of it one sender identity may take; 0: all of it.
    sender_bytes: usize,
    /// §13.6: the identities a private relay serves; `None` = open.
    served: Option<HashSet<String>>,
    offline_retention: i64,
    /// §9.3/§22: this relay is the authority for identities bound to it.
    authority: Authority,
    /// Publication record frames by publication id (notify bodies carry them for third-party verification).
    records: HashMap<String, String>,
    /// Provenance statement frames by publication id (statements reference a specific record, §22.3).
    statements: HashMap<String, Vec<String>>,
    /// The frames of the presence records the authority holds, by record id (P§3: notify bodies carry the signed record).
    presence_frames: HashMap<String, String>,
    /// `delegation-revocation` records handed to this relay (§7.4, v0.8; spec-gap 57): applied to every later
    /// `hello` and frame. A `did:dsip` identity has no document, so this is where its revocations reach the relay.
    /// They are in the store too, and outlast a restart (§12.9; 2.0, spec-gap 235).
    revocations: Revocations,
    /// Counters and the sessions followed for the status page (`--status-listen`).
    stats: status::Stats,
}

impl State {
    /// Act on authority emissions: sign and deliver notifies/rejects.
    fn apply_authority(&mut self, em: Vec<Value>) {
        for e in em {
            if let Some(send) = e.get("send") {
                let to = send["to"].as_str().unwrap_or("").to_string();
                let now = now_s();
                let mut p = json!({
                    "dsip": {"core": "2.0", "min_core": "2.0", "profiles": [dsip_broadcast::PROFILE], "extensions": [], "critical": []},
                    "type": send["type"], "id": Ulid::generate().as_str(), "from": self.key.did(), "to": to,
                    "issued_at": now, "expires_at": now + 30,
                });
                if send["type"] == "notify" {
                    let mut body = send["body"].clone();
                    // Impl (spec-gap 21): the record and provenance statements ride in the body so the
                    // subscriber can verify the publisher independently of this relay (§9.3 RECOMMENDED).
                    if let Some(pid) = body["publication"].as_str().map(String::from) {
                        if let Some(f) = self.records.get(&pid) {
                            body["record"] = f.clone().into();
                        }
                        if let Some(st) = self.statements.get(&pid) {
                            body["statements"] = json!(st);
                        }
                    }
                    // P§3: each presence record rides as the device's signed envelope beside its fields
                    if let Some(recs) = body.get_mut("records").and_then(Value::as_array_mut) {
                        for r in recs {
                            if let Some(f) = r["id"].as_str().and_then(|id| self.presence_frames.get(id)) {
                                r["frame"] = f.clone().into();
                            }
                        }
                    }
                    p["subscription"] = send["subscription"].clone();
                    p["seq"] = send["seq"].clone();
                    p["state"] = send["state"].clone();
                    if let Some(r) = send.get("reason") {
                        p["reason"] = r.clone();
                    }
                    p["body"] = body;
                } else if send["type"] == "error" {
                    // P§3: a refused presence record is answered in reply to it, with `retry_after` when rate-limited
                    for k in ["in_reply_to", "reason", "retry_after"] {
                        if let Some(v) = send.get(k) {
                            p[k] = v.clone();
                        }
                    }
                } else {
                    p["session"] = send["session"].clone();
                    p["reason"] = send["reason"].clone();
                }
                // Impl: what the authority refuses is counted and logged with the relay's own refusals, so an operator
                // sees it. §9.3's anti-enumeration is about what the subscriber is told, which this does not change.
                if matches!(send["type"].as_str(), Some("reject" | "error")) {
                    let reason = send["reason"].as_str().unwrap_or("");
                    let what = if send["type"] == "reject" { "subscribe" } else { "presence" };
                    self.stats.refused(reason, Some(what));
                    tracing::info!("{what} from {to} refused: {reason}");
                }
                let f = sign(&p, &self.key, &self.key.kid()).frame();
                self.deliver(&to, &f);
            } else {
                tracing::info!("authority: {e}");
            }
        }
    }

    /// P§6 (spec-gap 144): the grants a `subscribe` presents in `claims`, each verified as a credential (§19.4: its
    /// signature and its signer's delegation, now; not its delivery window) and summarised for the authority as
    /// `{type: dsip-grant, grant: {id, from, identity, to, scope, valid_until, presence_audience?}}`. One that does not
    /// verify is left out: it could not admit.
    fn presented_grants(&self, p: &Value) -> Value {
        Value::Array(self.verified_grants(p, None, dsip_core::grant::credential))
    }

    /// Whether `invite` presents, in `claims`, a grant that admits `caller` to `invited` (W§5.1 "Whose call"), judged with
    /// what this relay holds: nothing is fetched and nobody is asked. The grant's signer acts for `invited` by the
    /// delegation the grant itself presents, or because this relay knows it to: it is bound here for `invited`, or it
    /// holds a wake registration here made for it, under a delegation that has not ended.
    ///
    /// Spec: W§5.1 "Whose call" (2.0, spec-gap 242), §19.4, §7.4.
    fn caller_admitted(&self, invite: &Value, invited: &str, caller: &str) -> bool {
        let now = now_s();
        let known = |device: &str| {
            let bound = self.tracker.devices.get(device).is_some_and(|i| i == invited) && self.tracker.binding_until(device).is_some_and(|t| t > now);
            bound || self.wakes.as_ref().is_some_and(|w| w.acts_for(device, invited, now))
        };
        self.verified_grants(invite, Some(invited), |env, ctx| dsip_core::grant::credential_of(env, invited, ctx, known))
            .iter()
            .any(|c| dsip_wake::caller_admitted(caller, invited, &c["grant"], now, |id| self.authority.grant_revoked(invited, id)))
    }

    /// The grants `p` presents in `claims` that `verify` takes, each summarised as [`State::presented_grants`] says.
    /// `verify` is given the delegation revocations this relay holds: of `grantor` when it is known, else of the
    /// subjects of the delegations the grant presents.
    fn verified_grants(&self, p: &Value, grantor: Option<&str>, verify: impl Fn(&Envelope, &dsip_core::envelope::Context) -> Option<Value>) -> Vec<Value> {
        let resolver = Over(&self.resolver, self.web.as_deref());
        let mut ctx = dsip_core::envelope::Context::new(now_s(), &resolver);
        ctx.delegation_lifetime = self.delegation_lifetime.clone();
        p["claims"]
            .as_array()
            .into_iter()
            .flatten()
            .filter(|c| c["type"] == "dsip-grant")
            .filter_map(|c| {
                let env = dsip_core::envelope::Envelope::from_value(&c["grant"]).ok()?;
                ctx.revocations = grantor.map_or_else(|| self.revocations.about(&env), |i| self.revocations.of(i));
                let g = verify(&env, &ctx)?;
                let mut summary = json!({"id": g["id"], "verified": true, "from": g["from"], "identity": g["from"], "to": g["to"],
                                         "scope": g["scope"], "valid_until": g["valid_until"]});
                if let Some(a) = g.get("presence_audience") {
                    summary["presence_audience"] = a.clone();
                }
                Some(json!({"type": "dsip-grant", "grant": summary}))
            })
            .collect()
    }

    /// A refusal with a `retry_after`: whether, and in how many seconds, the sender may try again.
    ///
    /// Spec: §15 (`transport.rate-limited`), §19.4 (`policy.rate-limited`).
    fn error_frame_after(&mut self, to: &str, reason: &str, in_reply_to: Option<&str>, detail: Option<&str>, retry_after: i64) -> String {
        let mut p = self.error_payload(to, reason, in_reply_to, None, detail);
        p["retry_after"] = retry_after.into();
        sign(&p, &self.key, &self.key.kid()).frame()
    }

    fn error_frame(&mut self, to: &str, reason: &str, in_reply_to: Option<&str>, session: Option<&str>, detail: Option<&str>) -> String {
        let p = self.error_payload(to, reason, in_reply_to, session, detail);
        sign(&p, &self.key, &self.key.kid()).frame()
    }

    fn error_payload(&mut self, to: &str, reason: &str, in_reply_to: Option<&str>, session: Option<&str>, detail: Option<&str>) -> Value {
        self.stats.refused(reason, detail);
        let now = now_s();
        let mut p = json!({
            "dsip": version_block(&self.supported, &[]), "type": "error", "id": Ulid::generate().as_str(),
            "from": self.key.did(), "to": to, "reason": reason, "issued_at": now, "expires_at": now + 30,
        });
        if let Some(i) = in_reply_to {
            p["in_reply_to"] = i.into();
        }
        if let Some(s) = session {
            p["session"] = s.into();
        }
        if let Some(d) = detail {
            p["detail"] = d.into();
        }
        p
    }

    /// Refuse envelope `id` of bound `device`, `transport.routing-refused` with `why`.
    fn refuse(&mut self, device: &str, id: &str, why: &str) {
        let f = self.error_frame(device, "transport.routing-refused", Some(id), None, Some(why));
        self.deliver(device, &f);
    }

    /// Whether this relay serves `identity`: every identity for an open relay, the configured ones for a private one.
    ///
    /// Spec: §13.6.
    fn serves(&self, identity: &str) -> bool {
        self.served.as_ref().is_none_or(|s| s.contains(identity))
    }

    /// The identity behind a `to` that may name a device bound here.
    fn identity_of(&self, to: &str) -> String {
        self.tracker.devices.get(to).cloned().unwrap_or_else(|| to.to_string())
    }

    /// Why a private relay refuses this envelope, if it does (§13.6); `None` for an open relay or allowed traffic.
    /// Introductions refused here are dropped silently by the caller (§19.4).
    fn private_refusal(&self, t: &str, sender_identity: &str, to: &str, p: &Value) -> Option<&'static str> {
        self.served.as_ref()?;
        match t {
            // §9.3/§22: the relay is the authority only for the identities it serves
            "publish" | "unpublish" | "provenance" | "presence" if !self.serves(sender_identity) => Some("relay does not serve this identity"),
            "subscribe" if !self.serves(p["target"].as_str().unwrap_or("")) => Some("relay does not serve the target"),
            "publish" | "unpublish" | "provenance" | "subscribe" | "presence" => None,
            _ => {
                let recipient = self.identity_of(to);
                if !self.serves(&recipient) && !self.serves(sender_identity) {
                    Some("relay serves neither party")
                } else if !self.serves(&recipient) && self.tracker.legs_for(to).is_empty() {
                    Some("relay holds envelopes only for the identities it serves")
                } else {
                    None
                }
            }
        }
    }

    /// What a client `hello` is verified against, the first on a connection and any after it.
    ///
    /// Spec: §13.2, §20.5 (spec-gap 219) — the hello is for a URI this relay serves (stage 14), and names no server
    /// but this one in `to` (stage 7b). Either refusal is `transport.hello-rejected`, as for any hello.
    fn hello_context(&self) -> dsip_schema::SemanticContext {
        dsip_schema::SemanticContext {
            supported: self.supported.clone(),
            hello_uris: self.hello_served.hello_uris(),
            hello_uri_optional: self.hello_served.mode == HelloUriMode::Optional,
            addressed_as: Some(vec![self.key.did()]),
            delegation_lifetime: self.delegation_lifetime.clone(),
            ..Default::default()
        }
    }

    /// This relay's signed `hello`, answering the client `hello` whose id is `in_reply_to` (§13.2, §20.5).
    fn hello_frame(&self, in_reply_to: &str) -> String {
        let now = now_s();
        let mut hello = json!({
            "dsip": version_block(&self.supported, &[]), "type": "hello", "id": Ulid::generate().as_str(),
            "in_reply_to": in_reply_to, "from": self.key.did(),
            "capabilities": {"max_envelope_bytes": dsip_core::WS_MAX_ENVELOPE_BYTES,
                             // §13.3 (2.0, spec-gap 235): 0 without a store
                             // and then `store_and_forward` is false
                             "store_and_forward": self.offline_retention > 0,
                             "offline_retention_s": self.offline_retention,
                             // §19.4 (profile-card/1.0): this relay holds the larger introductions
                             "introduction_max_bytes": dsip_core::profile_card::INTRODUCTION_CARD_MAX_BYTES},
            "issued_at": now, "expires_at": now + 30,
        });
        if let Some(r) = self.rates.limits().advertised() {
            hello["capabilities"]["rate_limit"] = r; // what [`Rates`] enforces
        }
        if self.wakes.is_some() {
            // W§4.4: the profile and the kinds this relay sends
            hello["capabilities"]["wake"] = json!({"profiles": [dsip_wake::PROFILE], "kinds": wake::KINDS});
            if self.hints.is_some() {
                // W§4.4: this relay keeps hint schedules
                hello["capabilities"]["wake"]["hint_schedule"] = json!(true);
            }
            // P§13.2 (2.0, spec-gap 275): it keeps what a device leaves for its sleep, as it can wake it
            hello["capabilities"]["presence"] = json!({"resting": true});
        }
        let env: Envelope = sign(&hello, &self.key, &self.key.kid());
        env.frame()
    }

    /// A verified client `hello` on a connection already bound as `device` for `identity`: it replaces the binding,
    /// which from now on lasts as long as the delegation this `hello` presented, and is answered with the relay's
    /// `hello` like the first. This is how a device renews before its old delegation ends.
    ///
    /// Spec: §13.2 (a `hello` on an established connection replaces the prior binding), §7.4 (2.0, spec-gap 234).
    /// One that names another identity ends the binding for the earlier one, as if its connection had closed (2.0,
    /// spec-gap 250); then what is returned is the identity this connection is bound for from now on.
    /// Impl (DSIP spec-gap 234): the connection stays the same device's. A `hello` that verifies for another device is
    /// refused `transport.hello-rejected` and the binding stays as it was: every table here (the device's queue, its
    /// legs, its presence) is keyed by the device that bound.
    /// Impl: `max_devices_per_identity` holds for the other identity as for a connection that opens for it: beyond it the
    /// `hello` is refused `transport.rate-limited` with a `retry_after`, and the binding stays as it was.
    fn hello_again(&mut self, device: &str, identity: &str, inb: &Inbound, peer: &str) -> Option<String> {
        let id = inb.verified.payload["id"].as_str().unwrap_or("").to_string();
        if inb.verified.payload.get("in_reply_to").is_some() {
            // the server's form: this relay said hello to nobody on this connection
            let f = self.error_frame(device, "transport.routing-refused", Some(&id), None, Some("a hello that answers none"));
            self.deliver(device, &f);
            return None;
        }
        if inb.verified.signer_did != device {
            let f = self.error_frame(device, "transport.hello-rejected", Some(&id), None, Some("this connection is bound for another device"));
            self.deliver(device, &f);
            return None;
        }
        let other = (inb.verified.identity != identity).then(|| inb.verified.identity.clone());
        if let Some(other) = &other {
            if self.connections.one_more_device(self.others_of(other, device)).is_err() {
                let f = self.error_frame_after(device, "transport.rate-limited", Some(&id), Some(TOO_MANY_DEVICES), CONNECTIONS_RETRY_S);
                self.deliver(device, &f);
                return None;
            }
        }
        let identity = other.as_deref().unwrap_or(identity);
        let until = inb.verified.link_until;
        tracing::info!("{peer}: {device} said hello again: its binding now lasts until {}", until.map_or("it closes".to_string(), |t| t.to_string()));
        let hello = self.hello_frame(&id);
        self.deliver(device, &hello);
        self.advance();
        if other.is_some() {
            self.bound_for(device, identity, peer);
        }
        self.bind_and_flush(device, identity, until);
        if let Some(w) = self.wakes.as_mut() {
            w.delegation(device, identity, until); // §7.4, W§4.3: a registration follows the delegation presented now
        }
        if other.is_some() {
            let em = self.authority.advance_to(now_s()); // the window and the grace that begin run from now
            self.apply_authority(em);
            let em = self.authority.step(&dsip_broadcast::AuthorityEvent::Relay(dsip_broadcast::authority::Binding::Bind { device: device.to_string(), identity: identity.to_string() }));
            self.apply_authority(em);
        }
        other
    }

    /// `device` is bound for `identity` from now on, on the connection from `peer`, and for no other identity: what this
    /// relay lists of its bindings. The tracker and the authority end an earlier binding themselves.
    ///
    /// Spec: §13.2 "Connection model" (2.0, spec-gap 250).
    fn bound_for(&mut self, device: &str, identity: &str, peer: &str) {
        let now = now_s();
        let was = self.bound_at.insert(device.to_string(), (identity.to_string(), peer.to_string(), now));
        if let Some((was, ..)) = was.filter(|(was, ..)| was != identity) {
            tracing::info!("{peer}: {device} was bound for {was}, and is for {identity} now");
            self.no_longer_of(device, &was);
        }
        self.identities.entry(identity.to_string()).or_default().insert(device.to_string());
        self.last_seen.insert(device.to_string(), now);
    }

    /// How many devices other than `device` are bound for `identity`.
    fn others_of(&self, identity: &str, device: &str) -> usize {
        self.identities.get(identity).map_or(0, |d| d.iter().filter(|d| *d != device).count())
    }


    /// A `delegation-revocation` handed to this relay (§7.4, v0.8; spec-gap 57). The frame passed verification like
    /// any other; here its signer must be the subject itself (the semantic signer rule needs the kid, which the
    /// pipeline does not supply). Held for every later verification; the named device's binding ends at once (MUST,
    /// 2.0, spec-gap 234: the tracker unbinds it and says [`Emission::Unbound`], and its connection loop ends when
    /// its channel is dropped) and its next `hello` is refused (`transport.hello-rejected`, `delegation-revoked`). Impl (spec-gap 113): the record itself is the carriage, on any bound connection, not
    /// only the subject's own: a validly signed record can only remove authority, "so its source does not matter"
    /// (§7.4); nothing acknowledges it.
    fn revoke(&mut self, sender: &str, inb: &Inbound) {
        let p = &inb.verified.payload;
        let subject = p["subject"].as_str().unwrap_or("").to_string();
        let revoked = p["device"].as_str().unwrap_or("").to_string();
        if subject.is_empty() || revoked.is_empty() || inb.verified.signer_did != subject {
            let f = self.error_frame(sender, "transport.routing-refused", p["id"].as_str(), None, Some("revocation-signer-not-subject"));
            self.deliver(sender, &f);
            return;
        }
        tracing::info!("delegation of {revoked} revoked by {subject} ({})", p["reason"].as_str().unwrap_or(""));
        // whose device handed it over: the record itself is signed by its subject, whoever sends it
        let handed_by = self.tracker.devices.get(sender).cloned().unwrap_or_default();
        if self.keeps_revocations_of(&subject, &handed_by) {
            self.revocations.hand(&inb.envelope, now_s());
        } else {
            tracing::info!("{subject} is neither served nor bound here: its revocation is not kept");
        }
        self.revoked(&subject, &revoked);
    }

    /// Whether this relay keeps the revocations of `subject`, handed or presented by a device that acts for `sender`:
    /// the sender's identity, one with a device bound here, and one it is set to serve ([`RelayConfig::served`]).
    ///
    /// Spec: §12.9 "What survives a restart" (2.0, spec-gap 235) — a service keeps the revocations of the identities
    /// it serves or has bound, not every record handed to it.
    fn keeps_revocations_of(&self, subject: &str, sender: &str) -> bool {
        subject == sender || self.tracker.bindings.contains_key(subject) || self.served.as_ref().is_some_and(|s| s.contains(subject))
    }

    /// Keep the revocations a verified envelope presented in its header (`Verified::revocations`, each verified as
    /// its subject's), and end the binding of a device one of them covers, as for one handed here as a frame.
    ///
    /// Spec: §7.4 "Presented alongside" (2.0, spec-gap 232) — a receiver SHOULD keep them for every later
    /// verification, and a link made from a delegation they cover ends; §7.4 — a service handed a revocation for a
    /// device it has bound MUST end that binding at once. Impl (DSIP spec-gap 232): kept for the subjects
    /// [`State::keeps_revocations_of`] names, at most [`dsip_core::delegation::KEPT_REVOCATIONS_PER_SUBJECT`]
    /// of one.
    fn keep_presented(&mut self, inb: &Inbound) {
        let presented = &inb.verified.revocations;
        if presented.is_empty() {
            return;
        }
        let sender = inb.verified.identity.as_str();
        let subjects: HashSet<String> = presented
            .iter()
            .filter_map(dsip_core::delegation::revocation_unchecked)
            .map(|r| r.subject)
            .filter(|s| self.keeps_revocations_of(s, sender))
            .collect();
        for r in self.revocations.present(presented, &|s| subjects.contains(s), now_s()) {
            tracing::info!("delegation of {} revoked by {} (presented)", r.device, r.subject);
            self.revoked(&r.subject, &r.device);
        }
    }

    /// `subject` revoked `revoked`'s delegation, and this relay holds the record: the device's binding ends at once
    /// and its wake registration goes (§7.4, W§4.3).
    fn revoked(&mut self, subject: &str, revoked: &str) {
        let (subject, revoked) = (subject.to_string(), revoked.to_string());
        // §7.4: a revocation ends the subject's own delegation and nothing else. A record naming a device that acts
        // for another identity is kept, and changes nothing here: that device's binding and registration are its
        // own identity's to end.
        if self.tracker.devices.get(&revoked) == Some(&subject) {
            let em = self.tracker.step(&RelayEvent::Relay(RelayAction::Revoked { device: revoked.clone() }));
            self.known_touched = true;
            self.apply(em, None, None, "");
        }
        let State { wakes, key, .. } = self;
        if let Some(w) = wakes.as_mut().filter(|w| w.identity_of(&revoked) == Some(subject.as_str())) {
            w.revoked(&revoked, key, now_s()); // W§4.3
        }
        self.wakeable_changed();
    }

    /// Bytes of the envelopes held for offline recipients, those on their way to a device that bound included: from
    /// every sender, or `of` one identity.
    fn queued_bytes(&self, of: Option<&str>) -> usize {
        let queued = self.tracker.inbox.values().flatten().filter_map(|q| self.frames.get(&q.message.id));
        let queued: usize = queued.filter(|h| of.is_none_or(|i| h.identity == i)).map(|h| h.frame.len()).sum();
        queued + of.map_or_else(|| self.unsent.total(), |i| self.unsent.of(i))
    }

    /// Bytes of the invites held for attempts under way, which a device that binds now would be sent. From every sender, or
    /// `of` one identity.
    fn attempt_bytes(&self, of: Option<&str>) -> usize {
        let queued: HashSet<&str> = self.tracker.inbox.values().flatten().map(|q| q.message.id.as_str()).collect();
        let invites = self.frames.iter().filter(|(id, _)| !queued.contains(id.as_str())).map(|(_, h)| h);
        invites.filter(|h| of.is_none_or(|i| h.identity == i)).map(|h| h.frame.len()).sum()
    }

    /// Bytes of the rejects held for attempts under way, which an outcome is chosen from. From every sender, or `of` one
    /// identity.
    fn reject_bytes(&self, of: Option<&str>) -> usize {
        self.reject_frames.values().filter(|h| of.is_none_or(|i| h.identity == i)).map(|h| h.frame.len()).sum()
    }

    /// Bytes of the publications held and the statements about them: every publisher's, or `of` one.
    fn publication_bytes(&self, of: Option<&str>) -> usize {
        let held = self.authority.publications.values().filter(|p| of.is_none_or(|i| p.publisher == i));
        held.map(|p| self.frames_of_publication(&p.publication)).sum()
    }

    fn frames_of_publication(&self, id: &str) -> usize {
        self.records.get(id).map_or(0, String::len) + self.statements.get(id).into_iter().flatten().map(String::len).sum::<usize>()
    }

    /// Whether `size` more bytes fit in the budget where `held` says how many are held, of everyone and of `identity`, and
    /// if not, why.
    ///
    /// Spec: §13.3 "Bounded store". Impl (spec-gap 99): a relay holds this in memory, so what is counted is bytes, across
    /// all recipients. One sender identity gets a share, so that it cannot leave the others none.
    fn no_room(&self, held: impl Fn(Option<&str>) -> usize, identity: &str, size: usize) -> Option<&'static str> {
        if held(None) + size > self.queue_budget_bytes {
            tracing::warn!("queue budget of {} bytes reached", self.queue_budget_bytes);
            return Some("relay queue full");
        }
        (self.sender_bytes > 0 && held(Some(identity)) + size > self.sender_bytes).then_some("this sender's share of the relay queue is full")
    }

    /// Hand `frame` to bound `device`. `false`: it is not bound, or read so slowly that it is not any more.
    fn deliver(&mut self, device: &str, frame: &str) -> bool {
        if tracing::enabled!(tracing::Level::TRACE) {
            // What this relay can read of what it routes (§20.7; with §10.4 sealing, only the routing fields).
            if let Some(p) = Envelope::from_frame(frame).ok().and_then(|e| dsip_core::b64::decode(&e.payload)) {
                tracing::trace!("routed payload → {device}: {}", String::from_utf8_lossy(&p));
            }
        }
        let Some(out) = self.devices.get(device) else { return false };
        if out.takes(frame.len(), self.send_queue_bytes) {
            out.send(frame.to_string());
            return true;
        }
        self.cut_off(device);
        false
    }

    /// More waits for `device` than may ([`RelayConfig::send_queue_bytes`]), or its connection is gone: the connection ends
    /// now, and with it the binding, at the latest at the end of this step ([`State::end_bindings`]).
    ///
    /// Spec: §13.2 (what was handed to a connection is delivered or the connection fails).
    fn cut_off(&mut self, device: &str) {
        let Some(out) = self.devices.remove(device) else { return };
        tracing::info!("{} bytes wait for {device}, which does not read them: closing its connection", out.waiting());
        self.stats.cut_off();
        self.ending.push((device.to_string(), out.close()));
    }

    /// Unbind the devices that were cut off.
    fn end_bindings(&mut self) {
        while let Some((device, left)) = self.ending.pop() {
            self.unbind(&device);
            self.hold_again(&device, left);
        }
    }

    /// The binding of `device` is over: everything that says it is bound goes, and its connection, if it still has one,
    /// writes what waits and closes.
    ///
    /// Spec: §13.2, §13.3 (an envelope for it is held from now on), W§5.1 (it can be woken), P§3.
    fn unbind(&mut self, device: &str) {
        self.devices.remove(device);
        let Some((identity, _, _)) = self.bound_at.remove(device) else { return };
        self.no_longer_of(device, &identity);
        self.last_seen.insert(device.to_string(), now_s());
        let _ = self.tracker.step(&RelayEvent::Relay(RelayAction::Unbind { device: device.to_string(), identity: identity.clone() }));
        if let Some(w) = self.wakes.as_mut() {
            w.bound(device, false);
        }
        self.known_touched = true;
        // P§3: every device's unbind, not only the identity's last: its own record's grace starts from it
        let em = self.authority.step(&dsip_broadcast::AuthorityEvent::Relay(dsip_broadcast::authority::Binding::Unbind { device: device.to_string(), identity }));
        self.apply_authority(em);
    }

    /// `device` is not among the bound devices of `identity` any more.
    fn no_longer_of(&mut self, device: &str, identity: &str) {
        if let Some(set) = self.identities.get_mut(identity) {
            set.remove(device);
            if set.is_empty() {
                self.identities.remove(identity);
            }
        }
    }

    /// Bind `device` in the tracker, and send it what was held for it and its identity (§13.3) and the invites of the
    /// attempts under way (§12.7 rule 3).
    fn bind_and_flush(&mut self, device: &str, identity: &str, until: Option<i64>) {
        let queues = [identity, device].into_iter().filter_map(|to| self.tracker.inbox.get_key_value(to));
        let mut held: HashMap<String, (String, Queued)> =
            queues.flat_map(|(to, q)| q.iter().map(move |e| (e.message.id.clone(), (to.clone(), e.clone())))).collect();
        let em = self.tracker.step(&RelayEvent::Relay(RelayAction::Bind { device: device.to_string(), identity: identity.to_string(), until }));
        // the bind flushed both queues, and the device and its identity are known
        self.unsaved.touched.insert(identity.to_string());
        self.unsaved.touched.insert(device.to_string());
        self.known_touched = true;
        let mut rest = vec![];
        for e in em {
            let Emission::Deliver { msg_type, id: Some(id), .. } = &e else {
                rest.push(e);
                continue;
            };
            let Some((to, queued)) = held.remove(id) else {
                rest.push(e);
                continue;
            };
            if let Some(h) = self.frames.get(id) {
                tracing::info!("deliver stored {msg_type} {id} → {device}");
                let (frame, identity) = (h.frame.clone(), h.identity.clone());
                self.send_stored(device, frame, Stored { to, queued, identity });
            }
        }
        self.apply(rest, None, None, "");
    }

    /// Send `device` what was held for it; hold it again, in its old place, when the device is not bound any more.
    fn send_stored(&mut self, device: &str, frame: String, stored: Stored) {
        if let Some(out) = self.devices.get(device) {
            return out.send_stored(frame, stored, &self.unsent);
        }
        let Stored { to, queued, identity } = stored;
        let id = queued.message.id.clone();
        // Impl: the first device that binds takes an identity's queue (§13.3). When others of it are bound by now nothing
        // would flush that queue, and what this device did not get waits for it.
        let to = if self.tracker.legs_for(&to).is_empty() { to } else { device.to_string() };
        self.frames.insert(id, HeldFrame { frame, identity });
        let queue = self.tracker.inbox.entry(to.clone()).or_default();
        queue.insert(queue.partition_point(|e| e.arrival < queued.arrival), queued);
        self.unsaved.touched.insert(to);
    }

    /// What a connection of `device` ended without writing. What had been held for the device was promised to its sender
    /// and is held on; an envelope that was only passing through is lost with the connection, as one in transit is.
    ///
    /// Spec: §13.3 (held until delivered, or its deadline). Impl: an invite whose attempt is over meanwhile is not held
    /// again: its `cancel` went the way of what was passing through.
    fn hold_again(&mut self, device: &str, left: impl IntoIterator<Item = Waiting>) {
        let now = now_s();
        for w in left {
            let Some(stored) = w.stored().cloned() else { continue };
            let m = &stored.queued.message;
            if stored.queued.deadline > now && (m.msg_type != "invite" || self.tracker.undecided(&m.id)) {
                let frame = w.frame.clone();
                drop(w);
                self.send_stored(device, frame, stored);
            }
        }
    }

    /// A routed `frame` is for `device`, which has no connection here (a leg or the initiator of an attempt that is away):
    /// it is held for the device within the bounds, or refused to `sender`.
    ///
    /// Spec: §13.3 (an envelope for a known device that is offline is held), §13.2 (no silent drops).
    fn hold_for(&mut self, device: &str, frame: &str, sender: Option<&str>) {
        let Some(payload) = payload_of(frame) else { return };
        let Some(mut m) = Message::from_payload(&payload) else { return };
        m.to = Some(device.to_string());
        let sender = sender.unwrap_or(&m.from).to_string();
        let identity = self.identity_of(&sender);
        let full = self.tracker.inbox.get(device).is_some_and(|q| q.len() >= self.inbox_cap);
        let no_room = if full { Some("recipient inbox full") } else { self.no_room(|of| self.queued_bytes(of), &identity, frame.len()) };
        if let Some(why) = no_room.filter(|_| self.offline_retention > 0) {
            if m.msg_type != "introduction" {
                self.refuse(&sender, &m.id, why);
            }
            return;
        }
        for e in self.tracker.hold(&m) {
            match e {
                Emission::Queue { to, msg_type } => {
                    tracing::info!("queued {msg_type} for {to} (§13.3)");
                    self.frames.insert(m.id.clone(), HeldFrame { frame: frame.to_string(), identity: identity.clone() });
                    self.unsaved.queued.push(JustQueued { to: to.clone(), id: m.id.clone(), sender: sender.clone(), identity: identity.clone(), message: payload.clone() });
                    self.unsaved.touched.insert(to);
                }
                Emission::Send(e) => {
                    let f = self.error_frame(&sender, e.reason.as_deref().unwrap_or("transport.routing-refused"), Some(&m.id), None, None);
                    self.deliver(&sender, &f);
                }
                _ => {}
            }
        }
    }

    /// §19.4: the sender's own limit, a sliding window; returns seconds until a slot frees, or 0 if allowed (and records
    /// it).
    fn intro_rate(&mut self, sender: &str) -> i64 {
        let now = now_s();
        let key = from_key(sender);
        if self.intro_log.len() >= INTRO_KEYS && !self.intro_log.contains_key(&key) {
            return self.intro_window;
        }
        let log = self.intro_log.entry(key.clone()).or_default();
        log.retain(|t| *t + self.intro_window > now);
        if log.len() >= self.intro_limit {
            return log.first().map_or(self.intro_window, |t| t + self.intro_window - now);
        }
        log.push(now);
        self.unsaved.intro.insert(key);
        0
    }

    /// Whether the inbox of `identity` has had `intro_limit` introductions within the window.
    ///
    /// Spec: §19.4 (2.0, spec-gap 240) — this limit is never answered.
    fn inbox_at_limit(&self, identity: &str) -> bool {
        let now = now_s();
        match self.intro_inbox.get(&to_key(identity)) {
            Some(log) => log.iter().filter(|t| **t + self.intro_window > now).count() >= self.intro_limit,
            None => self.intro_limit == 0 || self.intro_inbox.len() >= INTRO_KEYS,
        }
    }

    /// An introduction for `identity` was taken: delivered to its bound devices, or held.
    ///
    /// Impl (DSIP spec-gap 240): both count toward the inbox's limit, as at a mailbox, which stores what it also pushes;
    /// one that this relay drops does not.
    fn inbox_took(&mut self, identity: &str) {
        let key = to_key(identity);
        if self.intro_inbox.len() >= INTRO_KEYS && !self.intro_inbox.contains_key(&key) {
            return;
        }
        let (now, window) = (now_s(), self.intro_window);
        let log = self.intro_inbox.entry(key.clone()).or_default();
        log.retain(|t| *t + window > now);
        log.push(now);
        log.drain(..log.len().saturating_sub(self.intro_limit)); // the latest `intro_limit` tell whether it is at its limit
        self.unsaved.intro.insert(key);
    }

    /// Whether an introduction to `to`, `size` bytes long, is taken; the one held longest for the same identity gives
    /// way to it when it has to.
    ///
    /// Spec: §19.4, §13.3 "Bounded store" (2.0, spec-gap 240) — at the inbox's limit and at the per-recipient bound the
    /// oldest introduction held gives way, and only an introduction does; with none held the limit bounds nothing, and
    /// the bound leaves no room; at the bound across recipients it is dropped. No sender is told any of this.
    /// Impl (DSIP spec-gap 240): the per-recipient bound is over what the identity's queue and its devices' queues hold
    /// together. The new one is dropped with nothing given up when it would not fit across recipients even in the place
    /// of the other. A `contact_token` changes nothing here: tokens are the recipient's endpoint's, and this relay cannot
    /// tell a valid one.
    fn room_for_introduction(&mut self, to: &str, sender_identity: &str, size: usize) -> bool {
        if !self.tracker.legs_for(to).is_empty() {
            return true; // delivered, not held
        }
        if self.offline_retention == 0 {
            return false; // §13.3: this relay holds nothing
        }
        let identity = self.tracker.inbox_identity(to).to_string();
        let full = self.tracker.held_for(&identity).count() >= self.inbox_cap;
        let oldest = self.tracker.oldest_introduction(&identity).map(|(queue, e)| (queue.to_string(), e.message.id.clone()));
        if full && oldest.is_none() {
            return false;
        }
        let gives_way = oldest.filter(|_| full || self.inbox_at_limit(&identity));
        if let Some(why) = self.no_room_beside(gives_way.as_ref().map(|(_, id)| id.as_str()), sender_identity, size) {
            tracing::info!("dropping an introduction: {why}");
            return false;
        }
        if let Some((queue, id)) = gives_way {
            self.gives_way(queue, &id);
        }
        true
    }

    /// Why `size` more bytes from `identity` are not queued, if they are not, once introduction `gives_way` has gone.
    fn no_room_beside(&self, gives_way: Option<&str>, identity: &str, size: usize) -> Option<&'static str> {
        let freed = gives_way.and_then(|id| self.frames.get(id));
        let held = |of: Option<&str>| {
            let freed = freed.filter(|h| of.is_none_or(|i| h.identity == i)).map_or(0, |h| h.frame.len());
            self.queued_bytes(of).saturating_sub(freed)
        };
        self.no_room(held, identity, size)
    }

    /// Introduction `id`, held in `queue`, gives way, and nobody is told (§19.4, §13.3).
    fn gives_way(&mut self, queue: String, id: &str) {
        tracing::info!("introduction {id} held for {queue} gives way (§19.4)");
        self.tracker.give_up(&queue, id);
        self.frames.remove(id);
        // the store loses it in the commit that writes the new one (or, if that fails, the next): it does not come back
        self.unsaved.touched.insert(queue);
    }

    /// The introduction held longest in the queue of `to`, when that queue is full: what makes room there for an envelope
    /// of any other type.
    ///
    /// Spec: §13.3 "Bounded store" (2.0, spec-gap 240) — "at the per-recipient bound any other envelope takes the place
    /// of the oldest introduction held for that recipient, silently, and is refused only when none is held".
    /// Impl (DSIP spec-gap 240): the bound for other envelopes is per queue, an identity's and each device's its own, so
    /// it is an introduction in the full queue that goes. One held for the same identity in another queue makes no room
    /// in this one, and stays.
    fn introduction_in_the_way(&self, to: &str) -> Option<String> {
        let queue = self.tracker.inbox.get(to).filter(|q| q.len() >= self.inbox_cap)?;
        let oldest = queue.iter().filter(|e| e.message.msg_type == "introduction").min_by_key(|e| e.arrival)?;
        Some(oldest.message.id.clone())
    }

    /// Advance the tracker's clock to now (expires queues) and forget what is not needed any more.
    fn tick(&mut self) -> Vec<Emission> {
        let now = now_s();
        self.stats.prune(now);
        let delta = now - self.tracker.now;
        if delta > 0 {
            let em = self.tracker.step(&RelayEvent::Advance { advance: delta });
            self.forget(now);
            self.known_touched = true;
            em
        } else {
            vec![]
        }
    }

    /// Advance the clock and act on what that emits: queue expiry, legs expiring with their invite and the attempt
    /// outcome that follows (§12.7 rule 6, spec-gap 132), what the relay forgets (spec-gap 131).
    fn advance(&mut self) {
        let em = self.tick();
        self.apply(em, None, None, "");
        // P§3, §22.1: presence records past expires_at or their unbind grace, and lapsed subscriptions, end with notifies
        let em = self.authority.advance_to(now_s());
        self.apply_authority(em);
        let State { wakes, key, .. } = self;
        if let Some(w) = wakes.as_mut() {
            w.settle(now_s(), key);
            // W§4.5: the scheduled hints whose time has come are published, off this lock
            let due = w.due_hints(now_s());
            if let (false, Some(client)) = (due.is_empty(), &self.hints) {
                tokio::spawn(dsip_transport::waker::publish_scheduled(client.clone(), due));
            }
        }
        self.wakeable_changed();
        self.persist();
    }

    /// This binary's own tables follow what the tracker and the authority still hold, at most once a second (spec-gap
    /// 131: the relay's memory follows live traffic): a frame is kept only while its envelope is queued or its invite may
    /// still go to a device that binds, a reject frame only while its attempt has no outcome (it is chosen from them), an
    /// introduction rate-limit key only while it has a time inside the window, a presence record's frame only while the
    /// authority holds the record, a publication record and its statements only while the publication is the stream's
    /// current one. None of that is observable. A publication that is over goes a day after its record expired, and the
    /// identity of a device that is not known here any more a day after it was last bound.
    ///
    /// Spec: none (infrastructure).
    /// Impl: which targets the authority has seen, and for how long, is §9.3's (2.0, spec-gap 249) and the authority's own
    /// to forget; the day here is only for whom a device acted for.
    fn forget(&mut self, now: i64) {
        let tracker = &self.tracker;
        self.revocations.forget_ended(now); // §12.9
        self.reject_frames.retain(|(sid, _), _| tracker.undecided(sid));
        let queued: HashSet<&str> = tracker.inbox.values().flatten().map(|q| q.message.id.as_str()).collect();
        self.frames.retain(|id, _| queued.contains(id.as_str()) || tracker.may_add_legs(id));
        let (devices, authority) = (&self.devices, &mut self.authority);
        self.last_seen.retain(|device, t| {
            let keep = *t + KEPT_AFTER_S >= now || devices.contains_key(device) || tracker.devices.contains_key(device);
            if !keep {
                authority.forget_identity(device);
            }
            keep
        });
        authority.forget_publications(now - KEPT_AFTER_S);
        let held: HashSet<&str> = authority.record_ids().collect();
        self.presence_frames.retain(|id, _| held.contains(id.as_str()));
        let window = self.intro_window;
        let unsaved = &mut self.unsaved;
        for logs in [&mut self.intro_log, &mut self.intro_inbox] {
            logs.retain(|key, log| {
                log.retain(|t| *t + window > now);
                if log.is_empty() {
                    unsaved.intro.insert(key.clone());
                }
                !log.is_empty()
            });
        }
        unsaved.seen.retain(|(_, forget_at)| *forget_at > now);
        let current: HashSet<&str> = self.authority.publications.values().map(|p| p.publication.as_str()).collect();
        self.records.retain(|id, _| current.contains(id.as_str()));
        self.statements.retain(|id, _| current.contains(id.as_str()));
    }

    /// Something may have changed that a restart must not lose: the writer takes it with its next commit
    /// ([`write_batches`]). Called at the end of every step, with the bindings that ended in it; it neither writes nor
    /// waits.
    fn persist(&mut self) {
        self.end_bindings();
        if self.queue_store.is_some() {
            self.asked += 1;
            let _ = self.dirty.try_send(()); // full: the writer has not taken the one before, and takes both together
        }
    }

    /// Everything that changed since the last batch: the queues touched, after a binding change or a clock advance the
    /// known recipients, and what §12.9 keeps (the replay ids, the introduction times, what the authority holds, the
    /// revocations held).
    /// `None` when nothing did.
    fn take_batch(&mut self) -> Option<(Arc<store::QueueStore>, Taken)> {
        let store = self.queue_store.clone()?;
        self.unsaved.seen.extend(self.seen.take_new());
        self.unsaved.authority.extend(self.authority.take_changes());
        self.unsaved.revocations.extend(self.revocations.take_changes());
        let known = std::mem::take(&mut self.known_touched).then(|| self.tracker.known_recipients()).filter(|k| store.known_changed(k));
        let now = now_s();
        let running = Some(now).filter(|t| t - self.said_running >= RUNNING_EVERY_S);
        if known.is_none() && running.is_none() && self.unsaved.is_empty() {
            self.done.send_replace((self.asked, !self.store_failing));
            return None;
        }
        let unsaved = std::mem::take(&mut self.unsaved);
        let queues: Vec<(String, Vec<Queued>)> = unsaved.touched.iter().map(|to| (to.clone(), self.tracker.inbox.get(to).cloned().unwrap_or_default())).collect();
        let ids = queues.iter().flat_map(|(_, q)| q).map(|e| &e.message.id);
        let frames = ids.filter_map(|id| Some((id.clone(), self.frames.get(id)?.frame.clone()))).collect();
        let intro = unsaved.intro.iter().map(|k| (k.clone(), self.intro_log.get(k).or_else(|| self.intro_inbox.get(k)).cloned())).collect();
        let rows = unsaved.authority.values().map(|held| held.clone().map(|h| self.authority_row(h))).collect();
        let revocations = unsaved.revocations.iter().map(|s| (s.clone(), self.revocations.of(s))).collect();
        Some((store, Taken { queues, frames, known, intro, rows, revocations, running, asked: self.asked, unsaved }))
    }

    /// The outcome of a batch.
    ///
    /// Spec: §13.3 "What a relay holds outlasts a restart" (2.0, spec-gap 235). A write that fails is not silent: what
    /// the batch put in a queue is taken back and refused to its sender `transport.routing-refused`, as at any bound (an
    /// `introduction` is dropped silently, §19.4). Everything else that changed stays to be written with the next batch,
    /// at the latest a second later. An invite wakes devices (W§5.1) only once it is written.
    fn wrote(&mut self, taken: Taken, result: std::result::Result<(), store::StoreError>) {
        let ok = result.is_ok();
        match result {
            Ok(()) => {
                self.said_running = taken.running.unwrap_or(self.said_running);
                if std::mem::take(&mut self.store_failing) {
                    tracing::info!("queue store: writing again");
                }
                for q in taken.unsaved.queued.iter().filter(|q| q.message["type"] == "invite") {
                    self.wake_on("invite", &q.id, &q.to, &q.sender, &q.identity, &q.message);
                }
            }
            Err(e) => {
                if !std::mem::replace(&mut self.store_failing, true) {
                    tracing::error!("{e}: envelopes for offline recipients are refused until it can be written");
                }
                for q in &taken.unsaved.queued {
                    // one flushed to a device that bound meanwhile was delivered, and is not refused
                    if self.tracker.give_up(&q.to, &q.id) && q.message["type"] != "introduction" {
                        let f = self.error_frame(&q.sender, "transport.routing-refused", Some(&q.id), None, Some("relay cannot store"));
                        self.deliver(&q.sender, &f);
                    }
                }
                self.known_touched = true;
                self.unsaved.put_back(taken.unsaved);
            }
        }
        self.done.send_replace((taken.asked, ok));
    }

    /// What the store keeps for `kept`: with it, the signed frames this relay's notifies carry (P§3, §22.3).
    fn authority_row(&self, kept: Kept) -> store::AuthorityRow {
        let (frame, statements) = match &kept {
            Kept::Record { record, .. } => (self.presence_frames.get(&record.id).cloned(), vec![]),
            Kept::Publication { publication: p, .. } => {
                (self.records.get(&p.publication).cloned(), self.statements.get(&p.publication).cloned().unwrap_or_default())
            }
            Kept::Revocation { .. } | Kept::Accepted { .. } => (None, vec![]),
        };
        store::AuthorityRow { kept, frame, statements }
    }

    /// Act on tracker emissions for a frame that just arrived (or `None` on bind/advance).
    fn apply(&mut self, em: Vec<Emission>, sender: Option<&str>, inbound: Option<&Inbound>, sid: &str) {
        for e in em {
            match e {
                Emission::Deliver { leg, msg_type, id, .. } => {
                    // The frame in hand, or the invite of an attempt under way for a leg added to it (§12.7 rule 3)
                    let in_hand = inbound.filter(|inb| id.as_deref().is_none_or(|id| inb.verified.payload["id"] == id));
                    let stored = || id.as_ref().and_then(|id| self.frames.get(id)).map(|h| h.frame.clone());
                    let Some(frame) = in_hand.map(|inb| inb.frame.clone()).or_else(stored) else {
                        if msg_type == "invite" {
                            // not kept, for want of room: this device is sent nothing, and the attempt does not wait for it
                            let em = self.tracker.step(&RelayEvent::Relay(RelayAction::LegExpired { session: id.unwrap_or_else(|| sid.to_string()), leg }));
                            self.apply(em, None, None, sid);
                        }
                        continue;
                    };
                    tracing::info!("{msg_type} {} → leg {leg}", id.as_deref().unwrap_or(sid));
                    if !self.deliver(&leg, &frame) {
                        self.hold_for(&leg, &frame, in_hand.and(sender));
                    }
                }
                Emission::Forward { msg_type, from, session, .. } => {
                    // the emission names its attempt: an outcome reached on a clock advance has no frame in hand
                    let sid = session.as_str();
                    let Some(initiator) = self.tracker.attempt_initiator(sid).map(String::from) else { continue };
                    let frame = if msg_type == "reject" {
                        // §12.7 rule 6: forward the most informative leg's reject as the attempt outcome
                        let reject = self.reject_frames.remove(&(sid.to_string(), from.clone())).map(|h| h.frame);
                        if reject.is_some() {
                            tracing::info!("attempt {sid} outcome: reject from {from}");
                            self.stats.attempt_failed(sid, "reject");
                        }
                        reject
                    } else {
                        inbound.map(|inb| inb.frame.clone())
                    };
                    if let Some(f) = frame.filter(|f| !self.deliver(&initiator, f)) {
                        self.hold_for(&initiator, &f, Some(&from));
                    }
                }
                Emission::Queue { to, msg_type } => {
                    tracing::info!("queued {msg_type} for {to} (§13.3)");
                    if let (Some(sender), Some(inb)) = (sender, inbound) {
                        let message = inb.verified.payload.clone();
                        let id = message["id"].as_str().unwrap_or("").to_string();
                        // whom the sender is bound for: the message need not say it (§13.2)
                        let identity = self.tracker.devices.get(sender).cloned().unwrap_or_else(|| sender.to_string());
                        self.unsaved.queued.push(JustQueued { to: to.clone(), id, sender: sender.to_string(), identity, message });
                    }
                    self.unsaved.touched.insert(to);
                }
                Emission::Dequeue { to, msg_type, why } => {
                    tracing::info!("dequeued {msg_type} for {to}: {why}");
                    self.unsaved.touched.insert(to);
                }
                Emission::Send(m) if m.msg_type == "error" => {
                    // The relay's own signed error. Usually it answers the sender of the frame in hand; the attempt
                    // outcome `transport.no-response` (§12.7 rule 6, spec-gap 76) goes to the initiator and may come
                    // from a timer, with no frame in hand at all.
                    let to = if m.to.is_empty() { sender.map(String::from) } else { Some(m.to.clone()) };
                    if let Some(to) = to {
                        let reason = m.reason.as_deref().unwrap_or("transport.routing-refused");
                        let f = self.error_frame(&to, reason, m.in_reply_to.as_deref(), m.session.as_deref(), None);
                        if reason == "transport.no-response" {
                            let sid = m.session.as_deref().unwrap_or(sid);
                            tracing::info!("attempt {sid} outcome: no leg responded");
                            self.stats.attempt_failed(sid, "no-response");
                        }
                        self.deliver(&to, &f);
                    }
                }
                Emission::Unbound { device, identity, why } => {
                    // §7.4, §13.2 (2.0, spec-gap 234): the binding ended with the delegation behind it. The tracker
                    // has unbound the device, and here the rest of the binding goes; dropping its outbox ends its
                    // connection loop, which closes the socket. The device binds again with a `hello` that presents a
                    // delegation that verifies.
                    if self.devices.contains_key(&device) {
                        tracing::info!("closed the binding of {device} for {identity}: {why}");
                    }
                    self.unbind(&device);
                }
                Emission::Drop(why) => tracing::info!("dropped on {sid}: {why}"),
                _ => {}
            }
        }
    }

    /// Route one verified frame from `sender` (a bound device) acting for `sender_identity`.
    fn route(&mut self, sender: &str, sender_identity: &str, inbound: &Inbound) {
        let p = &inbound.verified.payload;
        let t = inbound.verified.msg_type().to_string();
        let id = p["id"].as_str().unwrap_or("").to_string();
        let to = p["to"].as_str().unwrap_or("").to_string();
        let Some(msg) = Message::from_payload(p) else { return };
        let sid = msg.session_id().to_string();
        self.advance();
        self.stats.frame_in(&t);

        if t == "invite" {
            // §13.2: the advertised `invites_per_minute`
            let wait = self.rates.invite(sender, sender_identity, tokio::time::Instant::now());
            if wait > 0 {
                let f = self.error_frame_after(sender, "transport.rate-limited", Some(&id), Some("too many invites a minute"), wait);
                self.deliver(sender, &f);
                return;
            }
        }
        if t == "introduction" {
            // §19.4: relays MUST rate-limit introductions per sender identity and per recipient inbox. The sender's own
            // limit is the only one answered (2.0, spec-gap 240); the inbox's bounds what is held, below.
            let wait = self.intro_rate(sender_identity);
            if wait > 0 {
                let f = self.error_frame_after(sender, "policy.rate-limited", Some(&id), None, wait);
                self.deliver(sender, &f);
                return;
            }
        }
        // §13.6 private relay: only traffic to or from a served identity, and nothing held for anyone else.
        if let Some(refusal) = self.private_refusal(&t, sender_identity, &to, p) {
            tracing::info!("private relay: refusing {t} from {sender_identity} for {to}: {refusal}");
            if t != "introduction" {
                let f = self.error_frame(sender, "transport.routing-refused", Some(&id), None, Some(refusal));
                self.deliver(sender, &f);
            }
            return;
        }
        let size = inbound.frame.len();
        if !ACTED_ON.contains(&t.as_str()) {
            // A device this is for that reads too slowly to take it is unbound first, so that it is held for the device
            // (§13.3) rather than lost with the connection.
            let initiator = self.tracker.attempt_initiator(&sid).map(String::from);
            for d in self.tracker.legs_for(&to).into_iter().chain(initiator) {
                if self.devices.get(&d).is_some_and(|out| !out.takes(size, self.send_queue_bytes)) {
                    self.cut_off(&d);
                }
            }
            self.end_bindings();
        }
        if t == "introduction" {
            if !self.room_for_introduction(&to, sender_identity, size) {
                return; // §19.4: silently, as from a recipient that ignores it
            }
            let identity = self.tracker.inbox_identity(&to).to_string();
            self.inbox_took(&identity);
        }
        // A cancel for an invite still queued for this recipient only shrinks the queue (§12.11): neither bound
        // below refuses it.
        let shrinks_queue = t == "cancel"
            && self.tracker.inbox.get(&to).is_some_and(|q| q.iter().any(|m| m.message.msg_type == "invite" && m.message.id == sid));
        // Inbox cap (§13.3 boundary): refuse when the recipient's queue is full and holds no introduction, which gives way
        // once this envelope is in the queue, below. An introduction has made room above, and is not refused.
        let bounded = !shrinks_queue && t != "introduction" && self.tracker.legs_for(&to).is_empty();
        let in_the_way = self.introduction_in_the_way(&to).filter(|_| bounded);
        if bounded && in_the_way.is_none() && self.tracker.inbox.get(&to).map(|q| q.len()).unwrap_or(0) >= self.inbox_cap {
            let f = self.error_frame(sender, "transport.routing-refused", Some(&id), None, Some("recipient inbox full"));
            self.deliver(sender, &f);
            return;
        }
        // Memory budget across all recipients, and this sender's share of it (§13.3: refuse, never drop silently). An
        // introduction was dropped silently above, so a full relay reveals nothing (§19.4).
        if bounded && !ACTED_ON.contains(&t.as_str()) && self.offline_retention > 0 {
            if let Some(why) = self.no_room_beside(in_the_way.as_deref(), sender_identity, size) {
                return self.refuse(sender, &id, why);
            }
        }
        // An attempt's frames are kept while it is under way: the invite for a device that binds meanwhile (§12.7 rule 3),
        // whether or not this relay holds anything for offline recipients, and a leg's reject, which may become the
        // outcome (rule 6). Each has a budget of its own.
        // Impl: an invite past its budget still goes to the devices that are bound, and is only not kept: what others hold
        // here must not stop a call to somebody who is there. A device that binds meanwhile is then no leg of it.
        let keep_invite = t == "invite" && (bounded || self.no_room(|of| self.attempt_bytes(of), sender_identity, size).is_none());
        let may_be_outcome = t == "reject" && self.tracker.outcome_may_come_from(&sid, sender);
        if may_be_outcome {
            if let Some(why) = self.no_room(|of| self.reject_bytes(of), sender_identity, size) {
                return self.refuse(sender, &id, why);
            }
        }
        let held = || HeldFrame { frame: inbound.frame.clone(), identity: sender_identity.to_string() };
        if may_be_outcome {
            self.reject_frames.insert((sid.clone(), sender.to_string()), held());
        }
        if ACTED_ON.contains(&t.as_str()) {
            // §9.3/§22: addressed to this relay as the target's authority (publish/unpublish carry no `to`);
            // P§3: a device publishes its presence record to the relay it binds to; P§7: and revokes its grants there.
            // §10.2: one that names another receiver was refused `transport.misdirected` at stage 7b, before it was
            // remembered. What is left here names none.
            if matches!(t.as_str(), "subscribe" | "presence" | "grant-revocation") && to != self.key.did() {
                let why = format!("{t} must address this relay");
                let why = why.as_str();
                let f = self.error_frame(sender, "transport.routing-refused", Some(&id), None, Some(why));
                self.deliver(sender, &f);
                return;
            }
            if let Some(why) = self.authority_is_full(&t, sender, sender_identity, p, size) {
                return self.refuse(sender, &id, why);
            }
            let mut m = p.clone();
            m["from"] = sender.into();
            if t == "subscribe" {
                m["claims"] = self.presented_grants(p);
                m["profiles"] = p["dsip"]["profiles"].clone(); // P§12.6: whether it reads sealed records
            }
            self.authority.learn_identity(sender, sender_identity);
            let em = self.authority.advance_to(now_s());
            self.apply_authority(em);
            if t == "grant-revocation" && self.authority.revocations_held() >= GRANT_REVOCATIONS
                && !self.authority.grant_revoked(sender_identity, p["grant"].as_str().unwrap_or(""))
            {
                self.authority.make_room_for_revocation();
            }
            let em = self.authority.recv_value(&m);
            // the signed frame is kept only of what the authority took, and before the notifies that carry it are made
            let frame = || inbound.frame.clone();
            match t.as_str() {
                "presence" if self.authority.record_ids().any(|r| r == id) => {
                    self.presence_frames.insert(id, frame());
                }
                "publish" if em.iter().any(|e| e.get("publication").is_some()) => {
                    self.records.insert(id, frame());
                }
                "provenance" if em.iter().any(|e| e.get("provenance").is_some()) => {
                    self.statements.entry(p["original_publication"].as_str().unwrap_or("").to_string()).or_default().push(frame());
                }
                _ => {}
            }
            self.apply_authority(em);
            return;
        }
        let to_identity = self.identity_of(&to);
        self.stats.observe(&t, &sid, sender_identity, &to_identity, now_s());
        let em = self.tracker.step(&RelayEvent::Recv { recv: msg });
        // §13.3: only an envelope that was put in the queue takes a place there (one for a recipient this relay does not
        // know is refused, whatever strangers sent that recipient)
        if let Some(introduction) = in_the_way.filter(|_| em.iter().any(|e| matches!(e, Emission::Queue { to: queue, .. } if *queue == to))) {
            self.gives_way(to.clone(), &introduction);
        }
        let queued = em.iter().any(|e| matches!(e, Emission::Queue { .. }));
        if queued || (keep_invite && self.tracker.may_add_legs(&id)) {
            self.frames.insert(id.clone(), held());
        }
        self.apply(em, Some(sender), Some(inbound), &sid);
        // an invite put in a queue wakes nobody until it is written ([`State::wrote`])
        if t != "invite" || self.unsaved.queued.last().is_none_or(|q| q.id != id) {
            self.wake_on(&t, &sid, &to, sender, sender_identity, p);
        }
    }

    /// Why the authority takes no more of this from `sender`, if it does not: what it keeps for one publisher, publication
    /// or device, and in all, is bounded.
    ///
    /// Spec: §13.2 (the relay's own signed refusal), §9.3, §22, P§3. Impl: the profiles name no bound and no reason token
    /// for one, so the answer is `transport.routing-refused` with a `detail`, as at the bounds of §13.3. It says nothing of
    /// the target. A renewal, a termination and a record that replaces another are taken at the bound.
    fn authority_is_full(&self, t: &str, sender: &str, sender_identity: &str, p: &Value, size: usize) -> Option<&'static str> {
        let field = |k: &str| p[k].as_str().unwrap_or("");
        let a = &self.authority;
        match t {
            "publish" => {
                let replaced = a.publications.get(field("stream_id"));
                if replaced.is_none() && a.publications.values().filter(|x| x.publisher == sender_identity).count() >= PUBLICATIONS_PER_PUBLISHER {
                    return Some("too many publications of this publisher");
                }
                if size > PUBLICATION_FRAMES_MAX {
                    return Some("no notify could carry this publication");
                }
                let gone = replaced.map_or(0, |x| self.frames_of_publication(&x.publication));
                self.no_room(|of| self.publication_bytes(of).saturating_sub(gone), sender_identity, size)
            }
            "provenance" => {
                let publication = field("original_publication");
                if self.statements.get(publication).map_or(0, Vec::len) >= STATEMENTS_PER_PUBLICATION
                    || self.frames_of_publication(publication) + size > PUBLICATION_FRAMES_MAX
                {
                    return Some("too many statements about this publication");
                }
                (self.publication_bytes(None) + size > self.queue_budget_bytes).then_some("relay queue full")
            }
            "presence" => {
                let audience = field("audience");
                // P§13.2: resting records are kept beside the ordinary ones, and bounded beside them
                let held: Vec<&str> = if p["resting"] == true { a.resting_audiences_of(sender).collect() } else { a.audiences_of(sender).collect() };
                (!held.contains(&audience) && held.len() >= AUDIENCES_PER_DEVICE).then_some("too many presence records of this device")
            }
            "subscribe" => {
                let own = || a.subscriptions.values().filter(|s| s.device == sender);
                let events: Vec<&str> = p["events"].as_array().into_iter().flatten().filter_map(Value::as_str).collect();
                let new = p["expires_in"] != 0 && !own().any(|s| s.target == field("target") && s.events == events);
                (new && own().count() >= SUBSCRIPTIONS_PER_DEVICE).then_some("too many subscriptions of this device")
            }
            // Impl: past the bound the identity that holds most gives one up ([`Authority::make_room_for_revocation`]); only
            // when none has two is there no room
            "grant-revocation" => {
                (a.revocations_held() >= GRANT_REVOCATIONS && !a.grant_revoked(sender_identity, field("grant")) && !a.revocation_can_give_way())
                    .then_some("this relay holds too many revocations")
            }
            _ => None,
        }
    }

    /// W§5.1: an invite this relay now holds (an attempt, or a queued envelope) wakes the registered devices it is
    /// held for; an initiator's `cancel` ends the call it woke them for. A device registered `callers: granted` is woken
    /// only when the invite presents a grant that admits its caller ("Whose call"; 2.0, spec-gap 242), which is
    /// verified only when such a device could be woken. Otherwise it is held and delivered as any other, and its caller
    /// is told nothing.
    fn wake_on(&mut self, t: &str, sid: &str, to: &str, sender: &str, sender_identity: &str, p: &Value) {
        let held = t == "invite"
            && (self.tracker.attempt_initiator(sid).is_some()
                || self.tracker.inbox.get(to).is_some_and(|q| q.iter().any(|m| m.message.msg_type == "invite" && m.message.id == sid)));
        let Some(w) = self.wakes.as_ref() else { return };
        let devices = if held { w.devices_for(to) } else { vec![] };
        let admitted = held && w.asks_who_calls(now_s(), sid, &devices) && {
            // `to` names the identity, or one registered device of it
            let invited = w.identity_of(to).unwrap_or(to);
            self.caller_admitted(p, invited, sender_identity)
        };
        let State { wakes, key, .. } = self;
        let Some(w) = wakes.as_mut() else { return };
        if held {
            let caller = wake::Caller { device: sender, identity: sender_identity, admitted };
            w.hold(now_s(), sid, &devices, p["expires_at"].as_i64().unwrap_or(0), caller, key);
        } else if t == "cancel" {
            w.drop_invite(now_s(), sid, key);
        }
    }

    /// A `wake-register` from bound `device` of `identity` (W§4.2): verified by stages 1–11 here, the profile's checks
    /// by [`wake::Wakes::register`], answered `wake-accepted` or a signed `error`.
    fn wake_register(&mut self, device: &str, identity: &str, frame: &str) {
        let now = now_s();
        let verdict = {
            let State { resolver, web, seen, revocations, key, delegation_lifetime, .. } = &mut *self;
            let own = [key.did()];
            dsip_transport::verify::verify_profile_frame(frame, now, &Over(resolver, web.as_deref()), &revocations.about_frame(frame), seen, Some(&own), delegation_lifetime)
        };
        let inb = match verdict {
            Ok(inb) => inb,
            Err(v) => {
                let code = v.to_expect()["code"].as_str().unwrap_or("rejected").to_string();
                // §10.2: one addressed to another receiver is answered `transport.misdirected`, in reply to it
                let answers = (v.code == Some(dsip_core::RejectCode::Misdirected)).then(|| claimed_id(frame)).flatten();
                let f = self.error_frame(device, v.reason.unwrap_or("transport.routing-refused"), answers.as_deref(), None, Some(&code));
                self.deliver(device, &f);
                return;
            }
        };
        let p = &inb.verified.payload;
        let id = p["id"].as_str().unwrap_or("").to_string();
        if inb.verified.signer_did != device || p["to"] != self.key.did() {
            let f = self.error_frame(device, "transport.routing-refused", Some(&id), None, Some("wake-register is from the bound device to this relay"));
            self.deliver(device, &f);
            return;
        }
        let relay = self.key.did();
        // §7.4, W§4.3: the registration lasts as long as the delegation the device is bound under
        let until = self.tracker.binding_until(device);
        let Some(w) = self.wakes.as_mut() else { return };
        match w.register(p, device, identity, &relay, until, now) {
            Ok(()) => {
                let a = dsip_wake::accepted_message(&relay, device, &id, None, now);
                let f = sign(&a, &self.key, &self.key.kid()).frame();
                self.deliver(device, &f);
                self.wakeable_changed();
            }
            Err(reason) => {
                let f = self.error_frame(device, reason, Some(&id), None, None);
                self.deliver(device, &f);
            }
        }
    }

    /// Tell the authority which devices can be woken for a call, if a registration was taken or ended: it holds resting
    /// records for these alone.
    ///
    /// Spec: P§13.2 (2.0, spec-gap 275); W§4.3.
    fn wakeable_changed(&mut self) {
        if let Some(devices) = self.wakes.as_mut().and_then(wake::Wakes::take_callable) {
            let em = self.authority.advance_to(now_s());
            self.apply_authority(em);
            let em = self.authority.only_wakeable(devices);
            self.apply_authority(em);
        }
    }
}

impl State {
    /// A `hint-schedule` from bound `device` of `identity` (W§4.5): verified by stages 1–11 here, the profile's checks
    /// by [`wake::Wakes::schedule`] under the documents and revocations this relay verifies with, answered
    /// `wake-accepted` or a signed `error`. A relay with no hints node keeps none and says so (it did not advertise
    /// `hint_schedule`, W§4.4).
    fn hint_schedule(&mut self, device: &str, identity: &str, frame: &str) {
        let now = now_s();
        let verdict = {
            let State { resolver, web, seen, revocations, key, delegation_lifetime, .. } = &mut *self;
            let own = [key.did()];
            dsip_transport::verify::verify_profile_frame(frame, now, &Over(resolver, web.as_deref()), &revocations.about_frame(frame), seen, Some(&own), delegation_lifetime)
        };
        let inb = match verdict {
            Ok(inb) => inb,
            Err(v) => {
                let code = v.to_expect()["code"].as_str().unwrap_or("rejected").to_string();
                // §10.2: one addressed to another receiver is answered `transport.misdirected`, in reply to it
                let answers = (v.code == Some(dsip_core::RejectCode::Misdirected)).then(|| claimed_id(frame)).flatten();
                let f = self.error_frame(device, v.reason.unwrap_or("transport.routing-refused"), answers.as_deref(), None, Some(&code));
                self.deliver(device, &f);
                return;
            }
        };
        let p = &inb.verified.payload;
        let id = p["id"].as_str().unwrap_or("").to_string();
        let refused = if inb.verified.signer_did != device || p["to"] != self.key.did() {
            Some("hint-schedule is from the bound device to this relay")
        } else if self.hints.is_none() {
            Some("this relay keeps no hint schedules")
        } else {
            None
        };
        if let Some(why) = refused {
            let f = self.error_frame(device, "transport.routing-refused", Some(&id), None, Some(why));
            self.deliver(device, &f);
            return;
        }
        let kept = {
            let State { resolver, web, revocations, wakes, delegation_lifetime, .. } = &mut *self;
            let Some(w) = wakes.as_mut() else { return };
            let over = Over(resolver, web.as_deref());
            let mut ctx = dsip_core::envelope::Context::new(now, &over);
            ctx.revocations = revocations.of(identity); // every hint of a schedule is the identity's (W§4.5)
            ctx.delegation_lifetime = delegation_lifetime.clone();
            w.schedule(p, device, identity, &ctx)
        };
        let relay = self.key.did();
        let f = match kept {
            Ok(_) => sign(&dsip_wake::accepted_message(&relay, device, &id, None, now), &self.key, &self.key.kid()).frame(),
            Err(reason) => self.error_frame(device, reason, Some(&id), None, None),
        };
        self.deliver(device, &f);
    }
}

/// A frame's payload, unverified: read by the one parse of a payload, so that what is chosen or answered by it before the
/// signature is checked is what verification reads. `None` for a text that is no envelope or no payload.
///
/// Spec: §10.2, §10.3 (2.0, spec-gap 255).
fn payload_of(frame: &str) -> Option<Value> {
    dsip_core::wire::parse_payload(&dsip_core::b64::decode(&Envelope::from_frame(frame).ok()?.payload)?, false).ok()
}

/// The `type` a frame's payload claims, before it is verified (to choose the verification path).
fn claimed_type(frame: &str) -> Option<String> {
    payload_of(frame)?["type"].as_str().map(String::from)
}

/// The `id` a frame's payload carries, for answering a frame whose signer was bound and which was then refused.
fn claimed_id(frame: &str) -> Option<String> {
    payload_of(frame)?["id"].as_str().map(String::from)
}

/// The grants an unverified `subscribe` frame presents in `claims`, as frames; empty for anything else. An `invite` may
/// present one too, but nothing is fetched for it: the relay judges it with what it holds (W§5.1 "Whose call").
fn presented_grant_frames(frame: &str) -> Vec<String> {
    let Some(p) = payload_of(frame) else { return vec![] };
    if p["type"] != "subscribe" {
        return vec![];
    }
    p["claims"].as_array().into_iter().flatten().filter(|c| c["type"] == "dsip-grant").map(|c| c["grant"].to_string()).collect()
}

impl RelayServer {
    /// Fetch the `did:web` documents `frame` names that the relay does not hold, before it is verified under the
    /// lock (a fetch must not hold it): the signer, its delegations' issuers, and for a `subscribe` the signers of the
    /// grants it presents (P§6); as far as `fetches` goes. Without [`RelayConfig::did_web`], nothing.
    async fn fetch_documents(&self, frame: &str, fetches: &mut Fetches) {
        let (web, dids) = {
            let st = self.state.lock().await;
            let Some(web) = st.web.clone() else { return };
            let mut dids = web.missing(frame, &st.resolver);
            for grant in presented_grant_frames(frame) {
                for d in web.missing(&grant, &st.resolver) {
                    if !dids.contains(&d) {
                        dids.push(d);
                    }
                }
            }
            (web, fetches.take(frame, dids, now_s()))
        };
        if !dids.is_empty() {
            web.fetch(&dids).await;
        }
    }

    /// Serve one WebSocket connection until it closes: its `hello` binds a device (§13.2), then every frame is verified
    /// and routed. `peer` names it in log lines.
    pub async fn connection<S: AsyncRead + AsyncWrite + Unpin>(&self, ws: WebSocketStream<S>, peer: &str) -> Result<()> {
        let place = self.connections.enter(None).map_err(Error::LimitReached)?;
        self.serve(ws, peer, place).await
    }

    async fn serve<S: AsyncRead + AsyncWrite + Unpin>(&self, mut ws: WebSocketStream<S>, peer: &str, mut place: Place) -> Result<()> {
        self.spawn_writer();

        // --- hello phase (§13.2): first envelope, within HELLO_TIMEOUT_S
        let first = match tokio::time::timeout(Duration::from_secs(HELLO_TIMEOUT_S), ws.next()).await {
            Ok(Some(Ok(WsMessage::Text(t)))) => t.to_string(),
            Ok(Some(Ok(_))) | Ok(None) => return Err(Error::NoHello),
            Ok(Some(Err(e))) => return Err(e.into()),
            Err(_) => {
                close(&mut ws, None).await;
                return Err(Error::HelloTimeout(HELLO_TIMEOUT_S));
            }
        };
        self.fetch_documents(&first, &mut Fetches::of_hello()).await;
        let bound = self.state.lock().await.bind(&first, peer, &mut place);
        let bound = match bound {
            Ok(b) => b,
            Err(refused) => {
                if let Some(f) = refused.answer {
                    let _ = tokio::time::timeout(CLOSE_WAIT, ws.send(WsMessage::Text(f.into()))).await;
                }
                close(&mut ws, refused.close).await;
                return Err(refused.why);
            }
        };

        // --- steady state: what waits is written while what comes is read, so that a far end which takes nothing does not
        // keep the relay from noticing that it is gone, and each write has a deadline of its own
        let (mut sink, mut stream) = ws.split();
        let ping = Notify::new();
        let mut writing: Option<Waiting> = None;
        let end = {
            // Impl: the deadline is §13.2's 90 s of silence: a connection that takes nothing for so long is as dead
            let deadline = self.liveness.dead_after;
            let write = async {
                loop {
                    let message = tokio::select! {
                        // the Ping first: a device that takes long over what waits for it is asked too, and can answer
                        biased;
                        _ = ping.notified() => WsMessage::Ping(Vec::new().into()),
                        next = bound.outgoing.next() => match next {
                            Some(w) => WsMessage::Text(writing.insert(w).frame.clone().into()),
                            // replaced (§13.2), revoked or expired (§7.4): the binding has moved on, close cleanly
                            None => return End::Finished,
                        },
                    };
                    match tokio::time::timeout(deadline, sink.send(message)).await {
                        Ok(Ok(())) => writing = None,
                        Ok(Err(e)) => return End::Failed(e.into()),
                        Err(_) => return End::NotRead,
                    }
                }
            };
            tokio::select! {
                end = write => end,
                end = self.read(&mut stream, &bound, peer, &ping) => end,
                _ = bound.outgoing.over() => End::NotRead,
            }
        };

        if matches!(end, End::TooFast) {
            // The far end may be reading all the same: what others sent it, and the refusals so far, are written first
            {
                let mut st = self.state.lock().await;
                st.unbind_if_ours(&bound);
                st.persist();
            }
            let rest = async {
                sink.flush().await?;
                writing = None;
                while let Some(w) = bound.outgoing.next().await {
                    sink.send(WsMessage::Text(writing.insert(w).frame.clone().into())).await?;
                    writing = None;
                }
                Ok::<_, tokio_tungstenite::tungstenite::Error>(())
            };
            let _ = tokio::time::timeout(CLOSE_WAIT, rest).await;
        }

        // Unbound first: the far end may take its time over the Close frame, or never take it.
        self.state.lock().await.connection_ended(&bound, peer, writing.into_iter());
        drop(place);
        let (code, reason, result) = match end {
            End::Gone => return Ok(()),
            End::Finished => {
                close(&mut sink, None).await;
                return Ok(());
            }
            End::Failed(e) => return Err(e),
            End::NotRead => (CloseCode::Policy, "what was sent is not read", Err(Error::NotRead)),
            End::TooFast => (CloseCode::Policy, "transport.rate-limited", Err(Error::TooFast)),
            End::NotText => (CloseCode::Unsupported, "text frames only", Ok(())),
            End::TooLarge => (CloseCode::Size, "transport.envelope-too-large", Ok(())), // §13.2: oversize → close 1009
        };
        close(&mut sink, Some(CloseFrame { code, reason: reason.into() })).await;
        result
    }

    /// Read and act on what a bound connection sends, until it is to end.
    async fn read<R>(&self, stream: &mut R, bound: &Bound, peer: &str, ping: &Notify) -> End
    where
        R: futures_util::Stream<Item = std::result::Result<WsMessage, tokio_tungstenite::tungstenite::Error>> + Unpin,
    {
        // §13.2: a connection silent for 30 s is pinged; one from which nothing comes for 90 s, not even a Pong, is
        // closed, so the binding of a device that vanished without closing ends (and it can be woken, W§5.1)
        let mut live = Liveness::new(self.liveness);
        let mut identity = bound.identity.clone();
        let mut fetches = Fetches::of_device(&bound.device);
        loop {
            let inbound = tokio::select! {
                _ = tokio::time::sleep(live.wait()) => {
                    match live.due() {
                        Due::Nothing => {}
                        Due::Ping => {
                            ping.notify_one();
                            live.pinged();
                        }
                        Due::Dead => {
                            tracing::info!("{peer}: silent for {} s: closed (§13.2)", self.liveness.dead_after.as_secs());
                            return End::Gone;
                        }
                    }
                    continue;
                }
                inbound = stream.next() => inbound,
            };
            if matches!(inbound, Some(Ok(_))) {
                live.heard();
            }
            match inbound {
                Some(Ok(WsMessage::Text(t))) => {
                    // §13.2: counted before anything is spent on it
                    match self.state.lock().await.within_rate(bound, &identity, &t) {
                        Rate::Within => {}
                        Rate::Over(_) => continue,
                        Rate::FarOver => {
                            tracing::info!("{peer}: {} goes on far beyond its rate limit: closed (§13.2)", bound.device);
                            return End::TooFast;
                        }
                    }
                    self.fetch_documents(&t, &mut fetches).await;
                    let mut st = self.state.lock().await;
                    if let Some(now_for) = st.received(bound, &identity, &t, peer) {
                        identity = now_for;
                    }
                    st.persist();
                }
                Some(Ok(WsMessage::Ping(_) | WsMessage::Pong(_))) => {} // the WebSocket answers a Ping itself
                Some(Ok(WsMessage::Close(_))) | None => return End::Gone,
                Some(Ok(_)) => return End::NotText,
                Some(Err(tokio_tungstenite::tungstenite::Error::Capacity(_))) => return End::TooLarge,
                Some(Err(e)) => return End::Failed(e.into()),
            }
        }
    }
}

/// Send a Close frame, for as long as [`CLOSE_WAIT`].
async fn close<W: futures_util::Sink<WsMessage> + Unpin>(ws: &mut W, frame: Option<CloseFrame>) {
    let _ = tokio::time::timeout(CLOSE_WAIT, ws.send(WsMessage::Close(frame))).await;
}

/// Why a bound connection ends.
enum End {
    /// The far end closed it, or is silent.
    Gone,
    /// The relay ended the binding, or a newer connection has it, and what waited is written.
    Finished,
    /// The far end does not read what it is sent.
    NotRead,
    /// It goes on far beyond its rate limit.
    TooFast,
    /// It sent something other than text.
    NotText,
    /// It sent more than an envelope may have.
    TooLarge,
    /// The WebSocket failed.
    Failed(Error),
}

/// A connection whose `hello` was accepted.
struct Bound {
    device: String,
    /// Whom the first `hello` bound it for; one said again may name another ([`State::received`]).
    identity: String,
    /// Its [`Outbox::binding`].
    binding: u64,
    outgoing: Outgoing,
}

/// A connection whose first envelope was refused: what it is told, how it is closed, and the error it ends with.
struct Refused {
    answer: Option<String>,
    close: Option<CloseFrame>,
    why: Error,
}

impl State {
    /// The first envelope of a connection: a client `hello` that verifies binds its device, is answered with the relay's
    /// `hello`, and gets what was held.
    ///
    /// Spec: §13.2, §13.3, §12.7 rule 3.
    /// Impl: a `hello` beyond the rate or a connection limit is refused `transport.rate-limited` with a `retry_after`, and
    /// the connection closed: the refusal says when to come back and nothing about the device's key or delegation, which
    /// `transport.hello-rejected` would.
    fn bind(&mut self, first: &str, peer: &str, place: &mut Place) -> std::result::Result<Bound, Box<Refused>> {
        let policy = |reason: String| Some(CloseFrame { code: CloseCode::Policy, reason: reason.into() });
        let sem = self.hello_context();
        let State { resolver, web, seen, revocations, .. } = &mut *self;
        let inb = match verify_frame_with(first, now_s(), &Over(resolver, web.as_deref()), &[], &revocations.about_frame(first), seen, &sem) {
            Ok(inb) => inb,
            Err(v) => {
                // We cannot address the sender before verification; close with the reason in the close frame: the
                // reason token and the verdict's code token as the vectors spell it (`delegation-revoked`, …).
                let code = v.to_expect()["code"].as_str().unwrap_or("rejected").to_string();
                self.stats.refused("transport.hello-rejected", Some(&code));
                let close = policy(format!("transport.hello-rejected: {code}"));
                return Err(Box::new(Refused { answer: None, close, why: Error::HelloRejected { code, detail: v.detail.unwrap_or_default() } }));
            }
        };
        let p = &inb.verified.payload;
        let hello_id = p["id"].as_str().unwrap_or("").to_string();
        let (device, identity) = (inb.verified.signer_did.clone(), inb.verified.identity.clone());
        if inb.verified.msg_type() != "hello" || p.get("in_reply_to").is_some() {
            let f = self.error_frame(&device, "transport.hello-required", Some(&hello_id), None, None);
            return Err(Box::new(Refused { answer: Some(f), close: None, why: Error::NotHello(inb.verified.msg_type().to_string()) }));
        }
        // §7.4 "Presented alongside" (2.0, spec-gap 232): the identity's revocations this hello presented
        self.keep_presented(&inb);
        self.persist();
        // §7.4, §13.2 (2.0, spec-gap 234): the binding lasts as long as the delegation this hello presented
        let until = inb.verified.link_until;

        // what is refused, and in how many seconds it may be tried again; `None`: refused without an answer
        let limited = match self.rates.envelope(&device, &identity, tokio::time::Instant::now()) {
            Rate::Over(wait) => Some(("too many envelopes a minute", Some(wait))),
            Rate::FarOver => Some(("too many envelopes a minute", None)),
            Rate::Within => {
                let others = self.others_of(&identity, &device);
                match self.connections.one_more_device(others).and_then(|()| place.bind()) {
                    Ok(()) => None,
                    Err("max_devices_per_identity") => Some((TOO_MANY_DEVICES, Some(CONNECTIONS_RETRY_S))),
                    Err(_) => Some(("too many connections from this address", Some(CONNECTIONS_RETRY_S))),
                }
            }
        };
        if let Some((detail, retry_after)) = limited {
            let answer = retry_after.map(|s| self.error_frame_after(&device, "transport.rate-limited", Some(&hello_id), Some(detail), s));
            return Err(Box::new(Refused { answer, close: policy("transport.rate-limited".into()), why: Error::LimitReached(detail) }));
        }

        // --- bind and answer with the relay hello
        self.bindings += 1;
        let binding = self.bindings;
        let (outbox, outgoing) = Outbox::new(binding);
        if let Some(old) = self.devices.insert(device.clone(), outbox) {
            // §13.2: a new verified hello from an already-bound device replaces the prior connection, and the relay
            // says so on it (spec-gap 158) so that its client does not reconnect and replace this one in turn. The
            // old connection sends what is queued, this last, then sees its queue end and closes.
            tracing::info!("{peer}: rebinding {device} (replacing prior connection)");
            old.send(self.error_frame(&device, "transport.replaced", None, None, Some("this device bound here on another connection")));
        }
        self.bound_for(&device, &identity, peer);
        let hello = self.hello_frame(&hello_id);
        self.deliver(&device, &hello);
        tracing::info!("{peer}: bound device {device} for identity {identity}");
        self.stats.bound();
        // §13.3: binding flushes the store-and-forward queues and adds this device as a leg to live attempts (§12.7 rule 3)
        self.advance();
        self.bind_and_flush(&device, &identity, until);
        if let Some(w) = self.wakes.as_mut() {
            w.bound(&device, true);
            w.delegation(&device, &identity, until); // §7.4, W§4.3: a registration follows the delegation presented now
        }
        let em = self.authority.advance_to(now_s());
        self.apply_authority(em);
        let em = self.authority.step(&dsip_broadcast::AuthorityEvent::Relay(dsip_broadcast::authority::Binding::Bind { device: device.clone(), identity: identity.clone() }));
        self.apply_authority(em);
        self.persist();
        Ok(Bound { device, identity, binding, outgoing })
    }

    /// A frame came on a bound connection: whether it may be looked at. One over the rate is answered here.
    ///
    /// Spec: §13.2 (`envelopes_per_minute`, `transport.rate-limited`; no silent drops on a live connection), §15.
    /// Impl: what is refused is not verified, so the answer names the `id` the frame claims, when it has the form of one,
    /// and no `session`: an endpoint that took the refusal for one of its session's would act on it (§12.8).
    fn within_rate(&mut self, bound: &Bound, identity: &str, frame: &str) -> Rate {
        let rate = self.rates.envelope(&bound.device, identity, tokio::time::Instant::now());
        if let Rate::Over(wait) = rate {
            let id = claimed_id(frame).filter(|id| Ulid::parse(id).is_some());
            let f = self.error_frame_after(&bound.device, "transport.rate-limited", id.as_deref(), Some("too many envelopes a minute"), wait);
            self.deliver(&bound.device, &f);
            self.persist();
        }
        rate
    }

    /// Verify and act on `frame` from a bound connection, which is for `identity` now. When the frame is a `hello` that
    /// changes that, the identity it is for from then on is returned (§13.2; 2.0, spec-gap 250).
    fn received(&mut self, bound: &Bound, identity: &str, frame: &str, peer: &str) -> Option<String> {
        let device = bound.device.as_str();
        let claimed = claimed_type(frame);
        let claimed = claimed.as_deref();
        // §13.2: a hello on an established connection is judged as the first one was
        let again = claimed == Some("hello");
        // A binding that ended while this connection was still read is not continued by it, nor is one that a newer
        // connection has replaced by a hello here.
        match self.devices.get(device) {
            None => return None,
            Some(out) if again && out.binding != bound.binding => return None,
            Some(_) => {}
        }
        if self.wakes.is_some() && claimed == Some("wake-register") {
            self.wake_register(device, identity, frame);
            return None;
        }
        if self.wakes.is_some() && claimed == Some("hint-schedule") {
            self.hint_schedule(device, identity, frame);
            return None;
        }
        // §10.2 (stage 7b): what the relay acts on itself is addressed to it; the rest it routes. The type is read
        // before verification to choose, and it is the verified payload's own.
        let acted_on = claimed.is_some_and(|c| ACTED_ON.contains(&c));
        let sem = if again {
            self.hello_context()
        } else {
            dsip_schema::SemanticContext {
                supported: self.supported.clone(),
                addressed_as: acted_on.then(|| vec![self.key.did()]),
                delegation_lifetime: self.delegation_lifetime.clone(),
                ..Default::default()
            }
        };
        let State { resolver, web, seen, revocations, .. } = &mut *self;
        match verify_frame_with(frame, now_s(), &Over(resolver, web.as_deref()), &[], &revocations.about_frame(frame), seen, &sem) {
            Ok(inb) => {
                // §7.4 "Presented alongside" (2.0, spec-gap 232): what the header presented counts
                self.keep_presented(&inb);
                if inb.verified.msg_type() == "hello" {
                    return self.hello_again(device, identity, &inb, peer);
                } else if inb.verified.msg_type() == "delegation-revocation" {
                    // signed by the identity key, not the bound device: handled before the signer check
                    self.revoke(device, &inb);
                } else if inb.verified.signer_did != device {
                    self.refuse(device, inb.verified.payload["id"].as_str().unwrap_or(""), "signer is not the bound device");
                } else {
                    self.route(device, identity, &inb);
                }
            }
            Err(v) => {
                // §13.2: no silent drops on a live connection
                // A verdict that names a reason token (e.g. `policy.subscription-lifetime`, §9.3 v0.7) is answered with
                // that token; otherwise the generic routing refusal.
                // The detail is the verdict's code token (`schema-invalid`, …) and its detail, as the vectors spell
                // them, so a client can show why its frame was refused.
                let expect = v.to_expect();
                let code = expect["code"].as_str().unwrap_or("rejected").to_string();
                let detail = match &v.detail {
                    Some(d) if !d.is_empty() => format!("{code}: {d}"),
                    _ => code,
                };
                // a refusal that follows the signer's binding (stage 7b) can name what it answers, and so can the
                // refusal of a hello sent again: the binding it would have replaced stays
                let misdirected = v.code == Some(dsip_core::RejectCode::Misdirected);
                let answers = (misdirected || again).then(|| claimed_id(frame)).flatten();
                let f = self.error_frame(device, v.reason.unwrap_or("transport.routing-refused"), answers.as_deref(), None, Some(&detail));
                self.deliver(device, &f);
            }
        }
        None
    }

    /// Unbind the device of `bound`, unless its binding has ended or a newer connection has it.
    ///
    /// Spec: §13.2 (a connection replaced by a newer hello leaves the binding to it).
    fn unbind_if_ours(&mut self, bound: &Bound) -> bool {
        let ours = self.devices.get(&bound.device).is_some_and(|out| out.binding == bound.binding);
        if ours {
            self.unbind(&bound.device);
        }
        ours
    }

    /// The connection of `bound` is over: the binding ends with it, unless a newer connection has it, and what was held for
    /// the device and not written is held on.
    ///
    /// Spec: §13.2, §13.3.
    fn connection_ended(&mut self, bound: &Bound, peer: &str, writing: impl Iterator<Item = Waiting>) {
        self.stats.unbound();
        let left = writing.chain(bound.outgoing.end());
        if self.unbind_if_ours(bound) {
            tracing::info!("{peer}: unbound {}", bound.device);
        } else if self.devices.contains_key(&bound.device) {
            tracing::info!("{peer}: replaced connection of {} closed", bound.device);
        } else {
            tracing::info!("{peer}: connection of {} closed after its binding", bound.device);
        }
        self.hold_again(&bound.device, left);
        self.persist();
    }
}

#[cfg(test)]
mod bounds_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use dsip_endpoint::{Core, CoreConfig, IdentityKeys};
    use dsip_transport::conn::{ConnectParams, Connection};
    use std::sync::atomic::{AtomicBool, Ordering};

    /// A store in memory whose writes fail while it is told so, as on a full disk.
    #[derive(Debug, Default)]
    struct Disk {
        mem: redb::backends::InMemoryBackend,
        full: Arc<AtomicBool>,
    }

    impl redb::StorageBackend for Disk {
        fn len(&self) -> std::io::Result<u64> {
            self.mem.len()
        }
        fn read(&self, offset: u64, len: usize) -> std::io::Result<Vec<u8>> {
            self.mem.read(offset, len)
        }
        fn set_len(&self, len: u64) -> std::io::Result<()> {
            self.mem.set_len(len)
        }
        fn sync_data(&self, eventual: bool) -> std::io::Result<()> {
            if self.full.load(Ordering::Relaxed) {
                return Err(std::io::Error::other("no space left on device"));
            }
            self.mem.sync_data(eventual)
        }
        fn write(&self, offset: u64, data: &[u8]) -> std::io::Result<()> {
            self.mem.write(offset, data)
        }
    }

    pub(super) fn keys(seed: u8) -> IdentityKeys {
        let (controller, device) = (KeyPair::from_seed([seed; 32]), KeyPair::from_seed([seed + 100; 32]));
        let now = now_s();
        let p = dsip_core::delegation::delegation_payload(&controller.did(), &device.did(), now - 60, now + 86_400, &["dsip.signaling"], Some(&device.mls_public()));
        IdentityKeys { identity: controller.did(), delegation: sign(&p, &controller, &controller.kid()), device, display_name: String::new() }
    }

    pub(super) async fn bind(relay: &RelayServer, k: &IdentityKeys) -> Connection {
        let (ours, theirs) = tokio::io::duplex(1 << 17);
        let r = relay.clone();
        tokio::spawn(async move {
            let _ = r.accept(theirs, "test").await;
        });
        let params = ConnectParams {
            url: "wss://relay.test/dsip".into(),
            tls: None,
            device: &k.device,
            on_behalf_of: Some(k.identity.clone()),
            delegations: vec![k.delegation.clone()],
            revocations: vec![],
            supported: Supported::all_known(),
        };
        Connection::over(ours, &params, &StaticResolver::default(), &mut SeenIds::default()).await.expect("bound")
    }

    #[test]
    fn a_binding_live_at_the_stop_ended_within_a_minute_of_the_last_sign_of_life() {
        let known = |last_bound| vec![Known { who: "did:key:bob".into(), identity: None, last_bound }];
        let end = |last_bound, running, now| ended_at_the_stop(known(last_bound), running, now)[0].last_bound;
        assert_eq!(end(Some(100), Some(5_000), 9_000), Some(100), "one that had ended keeps its time");
        assert_eq!(end(None, Some(5_000), 9_000), Some(5_060), "never before the stop, and not the start hours later");
        assert_eq!(end(None, Some(5_000), 5_010), Some(5_010));
        assert_eq!(end(None, None, 9_000), Some(9_000), "a store of an older release");
    }

    #[tokio::test]
    async fn an_envelope_that_cannot_be_written_is_refused_to_its_sender() {
        // §13.3 (2.0, spec-gap 235): a sender is told nothing when an envelope is held, so one that is not kept is refused
        let disk = Disk::default();
        let full = disk.full.clone();
        let store = Arc::new(store::QueueStore::over(redb::Database::builder().create_with_backend(disk).unwrap()).unwrap());
        let relay = RelayServer::new(KeyPair::generate(), StaticResolver::default(), RelayConfig { queue_store: Some(store), ..RelayConfig::default() });
        let (alice, bob) = (keys(1), keys(2));
        drop(bind(&relay, &bob).await);
        let mut a = bind(&relay, &alice).await;
        while !relay.state.lock().await.tracker.legs_for(&bob.identity).is_empty() {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let mut core = Core::new(alice, CoreConfig::default(), StaticResolver::default(), now_s());
        let mut note = || {
            let body = json!({"dsip": version_block(&Supported::all_known(), &[]), "type": "error", "to": bob.identity,
                              "session": Ulid::generate().as_str(), "reason": "session.unknown"});
            Envelope::from_frame(&core.sign_payload(body, now_s(), 300).unwrap()).unwrap()
        };
        let (held, lost) = (note(), note());
        a.send(&held).await.unwrap();
        while relay.state.lock().await.tracker.inbox.is_empty() {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(relay.written().await);
        full.store(true, Ordering::Relaxed);
        a.send(&lost).await.unwrap();
        let answer = tokio::time::timeout(Duration::from_secs(5), a.recv()).await.expect("answered").unwrap().unwrap();
        let p: Value = serde_json::from_slice(&dsip_core::b64::decode(&Envelope::from_frame(&answer).unwrap().payload).unwrap()).unwrap();
        assert_eq!((p["type"].as_str(), p["reason"].as_str(), p["detail"].as_str()), (Some("error"), Some("transport.routing-refused"), Some("relay cannot store")));
        assert_eq!(p["in_reply_to"].as_str(), claimed_id(&lost.frame()).as_deref());
        let st = relay.state.lock().await;
        assert_eq!(st.tracker.inbox[&bob.identity].len(), 1, "what was written before is still held, and only that");
        assert!(!st.unsaved.touched.is_empty() && !st.unsaved.seen.is_empty(), "what was not written waits for the next write");
    }

    #[tokio::test]
    async fn no_frame_waits_for_a_commit_and_those_that_come_meanwhile_share_the_next() {
        let slow = Duration::from_millis(250);
        let db = redb::Database::builder().create_with_backend(redb::backends::InMemoryBackend::new()).unwrap();
        let store = Arc::new(store::QueueStore::over(db).unwrap().slowed(slow));
        let relay = RelayServer::new(KeyPair::generate(), StaticResolver::default(), RelayConfig { queue_store: Some(store.clone()), ..RelayConfig::default() });
        let (alice, bob) = (keys(1), keys(2));
        let (mut a, mut b) = (bind(&relay, &alice).await, bind(&relay, &bob).await);
        let mut core = Core::new(alice, CoreConfig::default(), StaticResolver::default(), now_s());
        assert!(relay.written().await);
        let (start, before) = (std::time::Instant::now(), store.commits());
        for _ in 0..40 {
            let body = json!({"dsip": version_block(&Supported::all_known(), &[]), "type": "error", "to": bob.identity,
                              "session": Ulid::generate().as_str(), "reason": "session.unknown"});
            a.send(&Envelope::from_frame(&core.sign_payload(body, now_s(), 300).unwrap()).unwrap()).await.unwrap();
        }
        for _ in 0..40 {
            b.recv().await.unwrap().expect("a frame");
        }
        assert!(start.elapsed() < slow * 20, "forty frames wait for no commit of their own: {:?}", start.elapsed());
        assert!(relay.written().await);
        assert!(store.commits() - before < 20, "they share commits: {}", store.commits() - before);
        assert!(store.load().unwrap().seen.len() >= 42, "and every id is written: both hellos and the forty");
    }

    /// Frames a second through a relay whose commits take at least `sync`: `n` senders, each to a bound receiver of its
    /// own, `each` frames signed beforehand.
    async fn frames_per_second(n: u8, each: usize, sync: Duration, db: redb::Database) -> f64 {
        let store = Arc::new(store::QueueStore::over(db).unwrap().slowed(sync));
        let relay = RelayServer::new(KeyPair::generate(), StaticResolver::default(), RelayConfig { queue_store: Some(store), ..RelayConfig::default() });
        let clock = relay.spawn_clock();
        let mut pairs = vec![];
        for i in 0..n {
            let (from, to) = (keys(10 + i), keys(60 + i));
            let (tx, rx) = (bind(&relay, &from).await, bind(&relay, &to).await);
            let mut core = Core::new(from, CoreConfig::default(), StaticResolver::default(), now_s());
            let frames: Vec<Envelope> = (0..each)
                .map(|_| {
                    let body = json!({"dsip": version_block(&Supported::all_known(), &[]), "type": "error", "to": to.identity,
                                      "session": Ulid::generate().as_str(), "reason": "session.unknown"});
                    Envelope::from_frame(&core.sign_payload(body, now_s(), 300).unwrap()).unwrap()
                })
                .collect();
            pairs.push((tx, rx, frames));
        }
        let start = std::time::Instant::now();
        let mut tasks = vec![];
        for (mut tx, mut rx, frames) in pairs {
            tasks.push(tokio::spawn(async move {
                let send = async {
                    for f in &frames {
                        tx.send(f).await.unwrap();
                    }
                };
                let recv = async {
                    for _ in 0..each {
                        rx.recv().await.unwrap().expect("a frame");
                    }
                };
                tokio::join!(send, recv);
            }));
        }
        for t in tasks {
            t.await.unwrap();
        }
        let took = start.elapsed();
        clock.abort();
        f64::from(n) * each as f64 / took.as_secs_f64()
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    #[ignore = "a measurement: cargo test -p dsip-relay --lib throughput -- --ignored --nocapture"]
    async fn throughput() {
        for n in [1, 4, 16] {
            for ms in [0, 10] {
                let path = std::env::temp_dir().join(format!("dsip-relay-throughput-{}.redb", std::process::id()));
                let _ = std::fs::remove_file(&path);
                let fps = frames_per_second(n, 100, Duration::from_millis(ms), redb::Database::create(&path).unwrap()).await;
                let _ = std::fs::remove_file(&path);
                println!("{n} connections, {ms} ms added to each commit: {fps:.0} frames/s");
            }
        }
    }
}
