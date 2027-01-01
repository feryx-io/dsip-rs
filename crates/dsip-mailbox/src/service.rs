//! The mailbox/hub service as a library: [`MailboxServer`]. The `dsip-mailbox` binary parses flags and hosts one; an
//! application embeds one the same way, over TLS ([`MailboxServer::serve_tls`]) or over any byte stream
//! ([`MailboxServer::accept`]).
//!
//! Spec: M§4.3 (bind with `hello`, advertise mailbox capabilities), M§5 (the profile message set),
//! M§6.5–M§6.6 (hub ordering, fan-out, group registration), M§9.1 (deposit once, push to bound
//! devices), M§14.2 (first-contact authorization).
//!
//! Impl: every decision comes from `dsip_messaging::{mailbox::Mailbox, hub::Hub}` and, for commits,
//! `dsip_mls::HubView`; this module only moves bytes and keeps the payloads the cursors name.
//! One instance serves the owner identities it is configured with ([`MailboxConfig::owners`]) and, with
//! [`MailboxConfig::serve_any`] N, up to N more that enrol by binding with a verified `hello` — how a `did:dsip` identity with no
//! document comes to have a mailbox (spec-gap 115); it hubs the groups whose deposits name it. A member whose
//! identity has no document is reached through its DHT reachability hint's `DSIPMailbox` endpoint (M§4.2), looked
//! up on the hints nodes in [`MailboxConfig::hints_nodes`]. An owner
//! device's deposit for a group hubbed elsewhere is forwarded unchanged to the hub registered for that
//! group, and the hub's answer comes back on the same path (M§5.2, spec-gap 45); the hub takes the
//! acting identity of a forwarded deposit from the delegation in its header, since the connection it
//! arrived on belongs to a mailbox. Welcomes a hub fans out carry the adder's deposit as `origin`,
//! which the receiving mailbox verifies (M§14.2, spec-gap 46).
//!
//! Impl (spec-gap 59): everything but live connections is saved to `<state>/mailbox.sqlite` after each change
//! (`saved`: what changed and nothing else) and reloaded at startup — the machines' full state, the hub's public MLS
//! views, stored payloads and KeyPackages, fan-out payloads still queued, hub references, revocations and the seen-id
//! window. A restarted hub re-sends the
//! head of every unacknowledged fan-out queue at once, and after that any head left unacknowledged is re-sent with
//! backoff; a member mailbox acknowledges a redelivery as a duplicate.
//!
//! Spec: W§4.2, W§4.4, W§5.1 (Wake Profile, draft: with [`MailboxConfig::wake`], `wake-register` is answered, `wake`
//! is advertised, and an item stored for an identity wakes its registered devices that are not bound, `message`
//! coalesced). Impl (spec-gap 176): `wake-register` is an owner operation (M§4.1): an identity this service does not
//! serve enrols by it as by any other, or is refused `mailbox.not-served`.

mod admin;
mod blobs;
mod hosting;
mod saved;
mod status;

/// The admin commands the status port answers (`dsip-mailbox admin …`: `enrolments`, `release <did>`).
pub use admin::COMMANDS as ADMIN_COMMANDS;

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use serde_json::{json, Value};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::{mpsc, Mutex, MutexGuard};
use tokio_tungstenite::tungstenite::Message as WsMessage;

use dsip_core::envelope::{self, Context, Envelope};
use dsip_core::delegation::{DelegationLifetime, LifetimePolicy};
use dsip_core::hello_uri::{HelloUriMode, Served};
use dsip_core::keys::KeyPair;
use dsip_core::did::{DidDocument, Resolver, StaticResolver};
use dsip_core::version::Supported;
use crate::db::Db;
use crate::kept::{Kept, KeptMap};
use crate::outbox::{outbox, Outbox};
use crate::store::{Item, Store};
use crate::verify::{delegated_identity, verify_frame, Inbound, Rejection};
use crate::{http, wire, HELLO_TIMEOUT_S};
use blobs::Blobs;
use hosting::{Hosted, Hosting, LATEST, PASSING};
use dsip_messaging::client::select_mailbox;
use dsip_messaging::enrolment::Enrolment;
use dsip_messaging::hub::Hub;
use dsip_messaging::mailbox::Mailbox;
use dsip_mls::{digest, message_header, HubView};
use dsip_transport::conn::{ConnectParams, Connection};
use dsip_transport::limits::{ConnectionLimits, Connections, Place, Rate, RateLimits, Rates};
use dsip_transport::outbound::{Addresses, PrivateAddresses};
use dsip_transport::revocations::Revocations;
use dsip_transport::resolver::{Fetches, Over, WebDocuments};
use dsip_transport::liveness::{Due, Liveness, LivenessConfig};
use dsip_transport::verify::SeenIds;
use dsip_transport::waker::{Outgoing, WakeConfig, Wakes};
use dsip_transport::{now_s, tls};

/// The advertised `blob_endpoint` (M§4.3): the listen port on `host` (the first extra certificate host), else on the
/// listen address.
pub fn blob_endpoint(listen: &SocketAddr, host: Option<&str>) -> String {
    let port = listen.port();
    match host {
        Some(h) if h.contains(':') => format!("https://[{h}]:{port}/blobs"),
        Some(h) => format!("https://{h}:{port}/blobs"),
        None => format!("https://{listen}/blobs"),
    }
}

fn s_of(v: &Value) -> String {
    v.as_str().unwrap_or("").to_string()
}

/// The state file a mailbox kept before its database (imported once, then renamed `….imported`).
const STATE_FILE: &str = "mailbox-state.json";
/// The service's database (`crate::db`).
const DB_FILE: &str = "mailbox.sqlite";
/// `retry_after` on a deposit refused because the state could not be saved (spec-gap 99).
const SAVE_RETRY_AFTER_S: i64 = 60;
/// `retry_after` on a deposit refused because a member's DID document could not be had (M§6.2, spec-gap 269): when a fetch
/// that failed is made again.
const DOCUMENT_RETRY_AFTER_S: i64 = WebDocuments::RETRY_S as i64;
/// How long a resolution of a member's mailbox is used again for items with a `seq`, seconds: a member that moves
/// publishes a newer hint (§8.3), and its deliveries must follow it soon after.
///
/// Spec: M§6.5 rule 5 (2.0, spec-gap 230) — a hub MAY reuse a resolution for a short time (60 s at most is
/// RECOMMENDED) for items with a `seq`, which the gap rule recovers when one goes to a mailbox the member has left. A
/// `welcome` and a `group-info` have no `seq` and nothing recovers them: each is delivered on a resolution made for
/// that attempt ([`own_resolution`]).
const HINT_REUSE_S: i64 = 60;
/// Admission codes a device may have refused within [`ADMISSION_WINDOW_S`] before the rest are refused
/// `policy.rate-limited` unlooked-at (M§14.3, spec-gap 185). Codes are 128-bit random, so this only bounds the work.
const ADMISSION_REFUSALS: u32 = 5;
/// First-contact deposits an identity may bring in an hour that others signed. Impl: a device brings its own, and one of
/// another identity has no business here; this leaves room for a service that hands them on. The senders followed are a
/// table everyone shares ([`dsip_messaging::mailbox::SENDERS_FOLLOWED`]), and it takes two hundred such to fill it.
const CARRIED_PER_HOUR: u32 = 1_000;
/// The window of [`ADMISSION_REFUSALS`], seconds.
const ADMISSION_WINDOW_S: i64 = 600;
/// How many bytes of KeyPackages a device may have here (M§5.5). Impl: one is about 22 KB, 30 KB as it is stored
/// (base64url), and the machine keeps a hundred and a last-resort one: some 3 MB. This leaves a third more.
const KEY_PACKAGE_BYTES: usize = 4_194_304;
/// How many devices an identity may have registered (M§4.4). Impl: a device stays registered until it is revoked, so this
/// is every device a person ever added and did not revoke; past it a new one can say hello and sync, and has neither
/// KeyPackages here nor uploads.
const DEVICES_REGISTERED: usize = 1_024;
/// Seconds between checks for unacknowledged fan-out.
const RETRY_TICK_S: u64 = 2;
/// First and largest delay before re-sending a fan-out head that stays unacknowledged, seconds.
const RETRY_FIRST_S: i64 = 4;
const RETRY_MAX_S: i64 = 60;

/// What a handled message produces.
enum Out {
    /// To a bound device of the owner, if connected.
    Device(String, Envelope),
    /// To another identity's mailbox (federation, M§6.5 rule 5).
    Identity(String, Envelope),
}

/// What this service keeps for one served owner: its mailbox machine and the payloads behind its cursors.
struct Owned {
    mailbox: Kept<Mailbox>,
    store: Store,
}

struct Service {
    key: KeyPair,
    /// Owners from `--owner`, in order; the first is the one a format-1 saved state belongs to.
    configured: Vec<String>,
    /// `--serve-any`: how many identities may enrol beyond the configured owners (spec-gap 115).
    serve_any: Option<usize>,
    /// Whom this service serves beyond `configured`, and when each enrolment ends (M§4.1; spec-gaps 115, 130): the
    /// vector-pinned machine decides, this host acts on what it emits. Its entries are saved with the state.
    enrolment: Kept<Enrolment>,
    /// The blobs held here, and for whom (M§8.4; spec-gap 130).
    blobs: Blobs,
    /// The served owners' state, by identity.
    owned: BTreeMap<String, Owned>,
    /// The mailbox machine that answers for recipients this service does not serve: first contact for them is
    /// accepted and dropped exactly as a held one (§19.4 anti-enumeration), rate-limited the same way. It also counts
    /// each sender's first contact over the whole service.
    drop_box: Kept<Mailbox>,
    /// The `Mailbox::new` context every owner starts from (the operator's limits).
    mailbox_ctx: Value,
    /// Hints nodes asked for a `DSIPMailbox` hint when an identity has no document (M§4.2).
    hints_nodes: Vec<String>,
    /// Mailboxes found through hints, by identity: `(mailbox DID, uri, expires_at)` — a hint, re-looked-up when
    /// it expires (§8.1 rule 6: never authority).
    hinted: HashMap<String, (String, String, i64)>,
    resolver_files: Vec<PathBuf>,
    /// The documents of `resolver_files`, as last read.
    documents: std::sync::Mutex<Option<ReadDocuments>>,
    /// `did:web` documents fetched over HTTPS, after the files (§7.2, §8.1).
    web: Option<Arc<WebDocuments>>,
    ca: Option<PathBuf>,
    /// Which addresses the hosts others name may have ([`MailboxConfig::private_addresses`]).
    addresses: Addresses,
    seen: SeenIds,
    supported: Supported,
    hubs: BTreeMap<String, Kept<Hub>>,
    views: KeptMap<String, HubView>,
    /// Ratchet trees fetched for a `group-info` deposit about to be dispatched, by SHA-256, checked against the
    /// deposit's `ratchet_tree_blob` (M§6.4). Not saved.
    trees: HashMap<String, Vec<u8>>,
    /// The groups hubbed here and the payloads whose fan-out is still in flight.
    hosting: Hosting,
    /// Hub `{did, uri}` of each group registered for an owner, by owner, from its welcome or its `mailbox-config` (M§6.6):
    /// where that owner's deposits are forwarded.
    hub_refs: KeptMap<String, BTreeMap<String, Value>>,
    bound: HashMap<String, Outbox>,
    /// A device's second connection while its binding is still open (a KeyPackage fetch at its own mailbox, or a
    /// reconnection whose predecessor has not closed yet): answered on itself, and promoted to the binding when the
    /// first one closes.
    standby: HashMap<String, Outbox>,
    /// Each connected device → the `expires_at` of the delegation its latest `hello` presented (§7.4, M§4.3; 2.0,
    /// spec-gap 234): its connections are closed when the clock reaches it. A DID bound as itself has no entry.
    hello_until: HashMap<String, i64>,
    /// Each connected device → the identity it bound for: whose revocation ends its binding (§7.4). Not saved.
    bound_as: HashMap<String, String>,
    /// Connections to other mailboxes, by the member identity they were resolved for, or the hub ([`PeerTarget::key`]).
    peers: HashMap<String, Peer>,
    /// `delegation-revocation` records of the served identities, and of those that said hello here (spec-gap 57).
    revocations: Revocations,
    /// `https://…/blobs` as advertised (M§4.3).
    blob_endpoint: String,
    max_blob_bytes: i64,
    /// Each owner's quota, bytes (spec-gap 99).
    quota_bytes: i64,
    /// Where [`STATE_FILE`] lives.
    state_dir: PathBuf,
    db: Db,
    /// Ids seen, and subjects whose revocations changed, since the last save.
    unsaved_seen: Vec<(String, i64)>,
    unsaved_revocations: BTreeSet<String>,
    /// Documents of the database that are to go (`saved`).
    gone: Vec<String>,
    /// When what may wait was last saved, and when what has ended was last taken out.
    saved_later: i64,
    tidied: i64,
    /// Unacknowledged fan-out heads by (group, member identity, class): (seq, next retry at, current delay). A welcome
    /// has its own queue (spec-gap 66), so it is tracked apart from the identity's sequenced items.
    retry: HashMap<(String, String, String), (i64, i64, i64)>,
    /// Manifest blobs of newly stored items, waiting to be replicated, with the owner they were stored for (M§8.4
    /// rule 6, spec-gap 65).
    replicate: Vec<(String, Value)>,
    /// Blobs whose replication is still to be tried again, by owner and hash: `(entry, attempts so far, next attempt at)`
    /// (spec-gap 67).
    replicate_later: KeptMap<(String, String), (Value, i64, i64)>,
    /// Welcome deposits in flight, by deposit id: `(group, added identity, the commit's seq)` (spec-gap 66). A welcome
    /// carries no `seq` on the wire (M§5.2), so its acknowledgement is matched here to release the hub's queue.
    welcomes_sent: KeptMap<String, (String, String, i64)>,
    /// Fault injection: peer mailbox DID whose fan-out is dropped (`--drop-fanout-to`).
    drop_fanout_to: Option<String>,
    /// The URIs a client `hello` may name, and whether it must name one (§13.2).
    hello_served: Served,
    /// How the lifetime rule of §7.4 is applied ([`MailboxConfig::delegation_lifetime`]).
    delegation_lifetime: LifetimePolicy,
    /// `--release-idle` and `--mls-retention`, as the status page reports them.
    release_idle: bool,
    /// Refused admission codes per device: when its window began and how many (M§14.3: rate-limited, spec-gap 185).
    admission_refusals: HashMap<String, (i64, u32)>,
    mls_retention: i64,
    blob_retention: i64,
    /// Counters for the status page (`--status-listen`).
    stats: status::Stats,
    /// Wake Profile (draft): registrations and the `message` wakes; `None` without [`MailboxConfig::wake`].
    wakes: Option<Wakes>,
    /// [`MailboxConfig::liveness`].
    liveness: LivenessConfig,
    /// How fast each sender goes ([`MailboxConfig::rates`]).
    rates: Rates,
    limits: Limits,
    connections: Connections,
    /// The services that forward deposits of members of groups hubbed here, each until when ([`Service::frame_wait`]).
    carriers: HashMap<String, i64>,
}

/// The bounds of [`MailboxConfig`] that are applied as frames come.
#[derive(Debug, Clone, Copy)]
struct Limits {
    hub_for: HubFor,
    hub_groups: usize,
    group_devices: usize,
    hub_quota_bytes: i64,
    hub_group_bytes: i64,
    service_rate_factor: u32,
    key_package_fetches: u32,
    send_queue_bytes: usize,
}

/// The files of `resolver_files` as they were when they were read, and the documents in them.
struct ReadDocuments {
    files: Vec<Option<(std::time::SystemTime, u64)>>,
    documents: Arc<StaticResolver>,
}

/// A connection to a peer service, or on its way to one.
struct Peer {
    tx: mpsc::Sender<PeerMsg>,
    /// The identity served here it was opened for: whose deposit is forwarded, or whom the group is hosted for.
    by: String,
    /// To a hub, for the deposits of its groups' members here; else to a member's mailbox.
    hub: bool,
}

/// How many messages may wait for one peer. Impl: a hub sends a member one item of each group at a time, and the next once
/// that one is answered, so these are as many groups; what finds no room stays queued and is sent again.
const PEER_WAITING: usize = 256;
/// How long a service that forwarded a deposit of a member of a group hubbed here is taken for one that does, seconds.
const CARRIER_S: i64 = 3_600;
/// How many hubs, and how many members' mailboxes, may be connected to at once, and how many of either for one identity.
/// Impl: one that nothing is sent on is closed after [`PEER_IDLE`], so these are the ones in use within a minute. An
/// identity's are those of a group with the most devices a group may have, each in a mailbox of its own.
const PEERS: (usize, usize) = (4_096, 1_024);
/// How long a connection to a peer is kept with nothing on it.
const PEER_IDLE: Duration = Duration::from_secs(60);
/// How many deposits forwarded to one hub may wait for its answer.
const FORWARDS_WAITING: usize = 1_024;

/// What goes out on a connection to a peer service.
#[derive(Debug)]
enum PeerMsg {
    /// Hub fan-out we originate; its `accepted` releases the next queued item (M§6.5 rule 5).
    Fanout(Envelope),
    /// An owner device's deposit, forwarded unchanged; the answer goes back to that device (M§5.2).
    Forward(Envelope, String),
}

/// A compact envelope, `protected.payload.signature`.
fn compact(c: &str) -> Option<Envelope> {
    let mut parts = c.split('.');
    Some(Envelope { protected: parts.next()?.into(), payload: parts.next()?.into(), signature: parts.next()?.into() })
}

/// The `id` a frame's payload carries, for answering a frame refused after its signer was bound.
fn claimed_id(frame: &str) -> Option<String> {
    Envelope::from_frame(frame).ok().and_then(|e| wire::payload_of(&e)).and_then(|p| p["id"].as_str().map(String::from))
}

impl Service {
    /// What `envs` are verified with: of the ids seen and the revocations held, those that can count for them.
    fn ctx<'a>(&self, resolver: &'a Documents, envs: &[&Envelope]) -> Context<'a> {
        let mut ctx = Context::new(now_s(), resolver);
        // §7.4 "Lifetime" (2.0, spec-gap 231): the rule, or the transition setting [`MailboxConfig::delegation_lifetime`]
        ctx.delegation_lifetime = self.delegation_lifetime.clone();
        ctx.supported = self.supported.clone();
        for env in envs {
            if let Some(id) = wire::payload_of(env).and_then(|p| p["id"].as_str().map(String::from)).filter(|id| self.seen.contains(id)) {
                ctx.seen_ids.insert(id);
            }
            // spec-gap 57: revocations the owner sent are applied to every binding, beside those in DID documents
            ctx.revocations.extend(self.revocations.about(env));
        }
        ctx
    }

    /// [`Service::ctx`] for a credential, compact, that a message carries.
    fn ctx_of_credential<'a>(&self, resolver: &'a Documents, credential: &str) -> Context<'a> {
        let env = compact(credential);
        self.ctx(resolver, env.as_ref().as_slice())
    }

    /// What the leaves of a group are judged with: every revocation held, since whose the leaves are is known only once
    /// they are read.
    fn ctx_of_leaves<'a>(&self, resolver: &'a Documents) -> Context<'a> {
        let mut ctx = self.ctx(resolver, &[]);
        ctx.revocations = self.revocations.all();
        ctx
    }

    /// One more frame, or upload, of `device` for `identity`.
    ///
    /// Spec: M§14.3 (a mailbox and a hub limit each sending identity).
    fn rate(&mut self, device: &str, identity: &str) -> Rate {
        self.rates.envelope(device, identity, tokio::time::Instant::now())
    }

    /// Re-send fan-out heads nobody has acknowledged (M§6.5 rule 5, spec-gap 59): all of them at once after a restart,
    /// then each head that stays unacknowledged, with doubling delay. Our own owner's queue is filled in-process and
    /// never waits.
    fn retry_fanout(&mut self, service: &Arc<Mutex<Service>>, restarted: bool) {
        let now = now_s();
        // spec-gap 119: each hub's clock follows ours; a member that acknowledged nothing for mls_retention_s loses its
        // queues here (the payloads go with the next persist), and nothing more is retried for it until new items come
        for (group, h) in self.hubs.iter_mut() {
            let behind = now - h.now();
            if behind <= 0 {
                continue;
            }
            for e in h.quietly().step(&json!({"advance": behind})) {
                if let Some(d) = e.get("dropped") {
                    h.mark();
                    tracing::info!("hub of {group}: {} acknowledged nothing for mls_retention_s: dropped its queue (seqs {}, welcomes {}); \
                        a returning device re-joins by external commit (spec-gap 119)", s_of(&d["identity"]), d["pending"], d["welcomes"]);
                }
            }
        }
        let heads: Vec<(String, Value)> =
            self.hubs.iter().flat_map(|(g, h)| h.resend_heads().into_iter().map(move |e| (g.clone(), e))).collect();
        let mut live = std::collections::HashSet::new();
        for (group, e) in heads {
            let (to, seq) = (e["fanout"]["to"].as_str().unwrap_or("").to_string(), e["fanout"]["seq"].as_i64().unwrap_or(-1));
            let class = e["fanout"]["class"].as_str().unwrap_or("").to_string();
            let key = (group.clone(), to.clone(), class.clone());
            live.insert(key.clone());
            let due = match self.retry.get(&key) {
                _ if restarted => Some(RETRY_FIRST_S),
                Some((s, at, delay)) if *s == seq => (now >= *at).then_some((delay * 2).min(RETRY_MAX_S)),
                _ => {
                    self.retry.insert(key.clone(), (seq, now + RETRY_FIRST_S, RETRY_FIRST_S)); // just sent: wait before retrying
                    None
                }
            };
            let Some(delay) = due else { continue };
            self.retry.insert(key, (seq, now + delay, delay));
            tracing::info!("re-sending {} seq {seq} in {group} to {to}", if class == "welcome" { "welcome" } else { "fan-out" });
            for out in self.hub_out(&group, vec![e], now) {
                match out {
                    Out::Identity(id, env) => federate(service, self, &id, env),
                    Out::Device(..) => {}
                }
            }
        }
        self.retry.retain(|k, _| live.contains(k));
    }

    /// Advance the mailbox machine's clock to `now`. It keeps its own (timers: §19.4 holds, M§6.6 pending groups, the
    /// M§7.4 handover wait), advanced before every message and on the retry tick, and catching up from the saved clock
    /// after a restart.
    fn catch_up(&mut self, now: i64) {
        for owner in self.owned.keys().cloned().collect::<Vec<_>>() {
            let behind = now - self.owned[&owner].mailbox.now();
            if behind > 0 {
                let Owned { mailbox, store } = self.owned.get_mut(&owner).expect("owner");
                let emissions = mailbox.quietly().step(&json!({"advance": behind}));
                if !emissions.is_empty() || !mailbox.changes().1.is_empty() {
                    mailbox.mark(); // a clock brought to now is nothing to save
                }
                store.drop_ended_key_packages(mailbox.now());
                self.close_bindings(&emissions);
                let outs = self.mailbox_out(&owner, emissions, now);
                self.send_local(outs);
            }
        }
        self.end_expired_bindings(now);
        let behind = now - self.drop_box.now();
        if behind > 0 {
            self.drop_box.quietly().step(&json!({"advance": behind}));
        }
        let behind = now - self.enrolment.now();
        if behind > 0 {
            self.advance_enrolments(behind);
        }
        let Service { wakes, key, .. } = self;
        if let Some(w) = wakes.as_mut() {
            w.settle(now, key); // W§4.3: registrations at their expires_at
        }
    }

    /// End the enrolments whose release has waited its time (M§4.1; 2.0, spec-gap 237) and, with `--release-idle`, those of
    /// identities with no registered device (spec-gap 130).
    fn advance_enrolments(&mut self, seconds: i64) {
        let ended = self.enrolment.quietly().advance(seconds);
        if !ended.is_empty() {
            self.enrolment.mark();
        }
        for e in ended {
            if let Some(id) = e["released"]["identity"].as_str() {
                self.end_enrolment(id, e["released"]["cause"].as_str().unwrap_or_default());
            }
        }
    }

    /// End the connections of `identity`'s devices other than `device`: each binds again, and the `hello` it gets then
    /// says whether a release waits.
    ///
    /// Spec: M§4.3, M§5.7 (2.0, spec-gap 237) — the mailbox's `hello` is how the identity's other devices learn of a release
    /// in time to cancel it, and nothing else carries `release_at`.
    /// Impl: a device can stay bound for longer than T-Release, and no `hello` would reach it before the deletion. So the
    /// connections are ended when a release begins to wait, and when it is cancelled, or the others would go on showing
    /// it. What was on its way is delivered again on the next binding (M§5.4, M§9.3).
    fn rebind_siblings(&self, identity: &str, device: &str) {
        for d in self.bound_as.iter().filter(|(d, of)| of.as_str() == identity && d.as_str() != device).map(|(d, _)| d) {
            for tx in [self.bound.get(d), self.standby.get(d)].into_iter().flatten() {
                tx.close();
            }
        }
    }

    /// Close the bindings a mailbox machine said to close (`close {device, reason}`): a revoked device's (M§12.4,
    /// spec-gap 57), or one whose delegation ran out while it was bound live (M§4.3, §7.4; 2.0, spec-gap 234).
    fn close_bindings(&mut self, emissions: &[Value]) {
        for c in emissions.iter().filter_map(|x| x.get("close")) {
            let d = c["device"].as_str().unwrap_or("");
            if let Some(tx) = self.bound.remove(d) {
                tx.close();
                match c["reason"].as_str() {
                    Some("delegation-revoked") => tracing::info!("closed the binding of revoked device {d}"),
                    reason => tracing::info!("closed the binding of {d}: {}", reason.unwrap_or("")),
                }
                if let Some(w) = self.wakes.as_mut() {
                    w.bound(d, false); // W§5.1: a device that is not bound can be woken
                }
            }
        }
    }

    /// Close every connection of a device whose delegation, the one its latest `hello` presented, has ended by
    /// `now`: the binding itself and a second connection beside it, live or not, of an owner's device or of any
    /// other. The device binds again with a `hello` that presents a delegation that verifies.
    ///
    /// Spec: §7.4 "What a delegation made lasts as long as the delegation" (2.0, spec-gap 234 — "a service ends the
    /// binding as it does for a revocation"), M§4.3. The machine closes a live binding and refuses the device's
    /// owner operations ([`Mailbox`]); a connection that never synced live is a binding too (§13.2), and ends here.
    fn end_expired_bindings(&mut self, now: i64) {
        let ended: Vec<String> = self.hello_until.iter().filter(|(_, until)| **until <= now).map(|(d, _)| d.clone()).collect();
        for d in ended {
            self.hello_until.remove(&d);
            let mut closed = 0;
            for tx in [self.bound.remove(&d), self.standby.remove(&d)].into_iter().flatten() {
                tx.close();
                closed += 1;
            }
            if closed > 0 {
                tracing::info!("closed the binding of {d}: delegation-expired");
                if let Some(w) = self.wakes.as_mut() {
                    w.bound(&d, false); // W§5.1
                }
            }
        }
    }

    /// Keep the revocations a verified envelope presented in its header (`Verified::revocations`, each verified as its
    /// subject's), for an identity this mailbox serves, the sender's own (`sender`, the identity it acts for) and one
    /// a device bound here acts for; and end, at once, the binding of a device one of them covers.
    ///
    /// Spec: §7.4 "Presented alongside" (2.0, spec-gap 232) — a receiver SHOULD keep them for every later
    /// verification, and a link made from a delegation they cover ends; §7.4 — a service that is handed a revocation
    /// for a device it has bound MUST end that binding at once. Impl (DSIP spec-gap 232): the subjects kept for are
    /// these, at most [`dsip_core::delegation::KEPT_REVOCATIONS_PER_SUBJECT`] of one.
    fn keep_presented(&mut self, presented: &[Envelope], sender: &str, now: i64) {
        if presented.is_empty() {
            return;
        }
        let subjects: BTreeSet<String> = presented
            .iter()
            .filter_map(dsip_core::delegation::revocation_unchecked)
            .map(|r| r.subject)
            .filter(|s| s == sender || self.serves(s) || self.bound_as.values().any(|b| b == s))
            .collect();
        let kept = self.revocations.present(presented, &|s| subjects.contains(s), now);
        for r in kept {
            tracing::info!("delegation of {} revoked by {} (presented)", r.device, r.subject);
            self.end_revoked(&r.device, &r.subject, now);
        }
    }

    /// End what `device` has here as a device of `subject`, whose revocation of it is held: every connection it has, live or
    /// not, what links it to the identity, and its wake registration. It is told nothing, and its next `hello` is refused.
    ///
    /// Spec: §7.4 (a service that is handed a revocation for a device it has bound MUST end that binding at once), M§12.4,
    /// W§4.3.
    fn end_revoked(&mut self, device: &str, subject: &str, now: i64) {
        if self.bound_as.get(device).is_some_and(|of| of == subject) {
            self.hello_until.remove(device);
            self.bound_as.remove(device);
            for tx in [self.bound.remove(device), self.standby.remove(device)].into_iter().flatten() {
                tx.close();
            }
            if let Some(o) = self.owned.get_mut(subject) {
                o.mailbox.quietly().step(&json!({"unbind": {"device": device}}));
            }
            tracing::info!("closed the binding of {device}: delegation-revoked");
        }
        let Service { wakes, key, .. } = self;
        if let Some(w) = wakes.as_mut().filter(|w| w.identity_of(device) == Some(subject)) {
            w.revoked(device, key, now);
        }
    }

    /// The delegation `device` bound with, for `identity`, lasts until the end its latest `hello` gave: said to the
    /// identity's mailbox machine when the identity is served, which then closes the device's live binding and
    /// refuses its owner operations from that instant (M§4.3, §7.4; 2.0, spec-gap 234).
    fn link(&mut self, identity: &str, device: &str) {
        let Some(until) = self.hello_until.get(device).copied() else { return };
        if let Some(o) = self.owned.get_mut(identity) {
            if o.mailbox.delegation_until(device) != Some(until) {
                o.mailbox.step(&json!({"delegation": {"device": device, "until": until}}));
            }
        }
    }

    /// The capabilities this service's `hello` to a device of `identity` advertises (M§4.3, W§4.4).
    fn hello_capabilities(&self, identity: &str) -> Value {
        let hub = true;
        let mut caps = wire::mailbox_capabilities(hub, &self.blob_endpoint, self.max_blob_bytes);
        // M§4.3 (spec-gap 185): how an identity not served comes to be
        caps["mailbox"]["enrolment"] = json!(self.enrolment_mode());
        if let Some(at) = self.enrolment.release_at(identity) {
            // M§4.3 (2.0, spec-gap 237): a release of this identity waits, and this is when it takes effect
            caps["mailbox"]["release_at"] = json!(at);
        }
        if self.wakes.is_some() {
            // W§4.4: the profile and the kinds this mailbox sends
            caps["wake"] = json!({"profiles": [dsip_wake::PROFILE], "kinds": WAKE_KINDS});
            if !self.hints_nodes.is_empty() {
                // W§4.4, W§4.5: it keeps hint schedules, having nodes to publish them on
                caps["wake"]["hint_schedule"] = json!(true);
            }
        }
        caps
    }

    /// Whether this service serves `identity`: configured, or enrolled (spec-gap 115).
    fn serves(&self, identity: &str) -> bool {
        self.owned.contains_key(identity)
    }

    /// The owner's mailbox machine, created from the operator's context if it is served for the first time.
    fn ensure_owner(&mut self, identity: &str) -> &mut Owned {
        if !self.owned.contains_key(identity) {
            let mut ctx = self.mailbox_ctx.clone();
            ctx["now"] = json!(now_s());
            ctx["owner"] = json!(identity);
            ctx["serves"] = json!([identity]);
            self.owned.insert(identity.to_string(), Owned { mailbox: Kept::new(Mailbox::new(&ctx)), store: Store::default() });
            self.requota(identity);
        }
        self.owned.get_mut(identity).expect("owner")
    }

    /// An owner operation (`sync`, `key-packages`, `mailbox-config`) on a verified binding: an identity this service
    /// does not serve enrols while the operator's bound has room, as the vector-pinned [`Enrolment`] decides (M§4.1,
    /// spec-gaps 115, 130), and its device is registered. Returns the refusal to send instead of handling the operation
    /// (`mailbox.not-served`), or `None`. A service identity (bound as itself) is not an owner and never enrols: what it
    /// asks as one is refused so too. `admission` is a `mailbox-config`'s code, where the mailbox enrols by
    /// code (M§4.1, spec-gap 185); a device refused too many codes is refused `policy.rate-limited` for a while
    /// without its code being looked at (M§14.3).
    fn owner_op(&mut self, identity: &str, device: &str, id: &str, admission: Option<&str>, now: i64) -> Option<Vec<Out>> {
        if self.serves(identity) {
            // M§4.4: the device is on a verified binding of a served identity. One that bound before another device of
            // the identity enrolled it was not registered at its hello, so it is registered here.
            self.register(identity, device);
            return None;
        }
        if identity == device {
            // M§4.1: enrolling takes a device bound for an identity
            return Some(vec![Out::Device(device.to_string(), wire::error(&self.key, device, now, Some(id), "mailbox.not-served", None))]);
        }
        if admission.is_some() && self.admission_limited(device, now) {
            tracing::warn!("admission codes from {device} rate-limited (M§14.3)");
            let refused = vec![json!({"error": {"to": device, "in_reply_to": id, "reason": "policy.rate-limited"}})];
            return Some(self.mailbox_out(identity, refused, now));
        }
        let emissions = self.enrolment.owner_op_admitted(identity, device, id, admission);
        if emissions.iter().any(|e| e.get("enrolled").is_some()) {
            self.ensure_owner(identity);
            self.register(identity, device);
            tracing::info!("enrolled {identity} (serve-any {}/{}{})", self.enrolment.entries().len(), self.serve_any.unwrap_or(0),
                if admission.is_some() && self.enrolment.admits_by_code() { ", by admission code" } else { "" });
            return None;
        }
        let reason = emissions.iter().find_map(|e| e["error"]["reason"].as_str()).unwrap_or_default().to_string();
        if reason == "mailbox.admission-refused" {
            let r = self.admission_refusals.entry(device.to_string()).or_insert((now, 0));
            r.1 += 1;
        }
        tracing::info!("not serving {identity}: {reason}, serve-any {}/{} (M§4.1)", self.enrolment.entries().len(), self.serve_any.unwrap_or(0));
        Some(self.mailbox_out(identity, emissions, now))
    }

    /// Whether `device` has had more codes refused than [`ADMISSION_REFUSALS`] within [`ADMISSION_WINDOW_S`] (M§14.3).
    fn admission_limited(&mut self, device: &str, now: i64) -> bool {
        self.admission_refusals.retain(|_, (since, _)| now - *since < ADMISSION_WINDOW_S);
        self.admission_refusals.get(device).is_some_and(|(_, n)| *n >= ADMISSION_REFUSALS)
    }

    /// How the mailbox's `hello` says identities come to be served (M§4.3 `enrolment`, spec-gap 185).
    fn enrolment_mode(&self) -> &'static str {
        match self.serve_any {
            Some(n) if n > 0 && self.enrolment.admits_by_code() => "admission",
            Some(n) if n > 0 => "open",
            _ => "closed",
        }
    }

    /// Register `device` as one of the served `identity`'s devices (M§4.4), if it is not already.
    fn register(&mut self, identity: &str, device: &str) {
        let Some(o) = self.owned.get_mut(identity) else { return };
        if !o.mailbox.devices().iter().any(|d| d == device) {
            if o.mailbox.devices().len() >= DEVICES_REGISTERED {
                tracing::warn!("{identity} has {DEVICES_REGISTERED} devices registered: {device} is not");
                return;
            }
            let mut devices: Vec<String> = o.mailbox.devices().to_vec();
            devices.push(device.to_string());
            o.mailbox.register_devices(&devices);
        }
        // M§4.3 (2.0, spec-gap 234): with how long the delegation it bound with lasts
        self.link(identity, device);
    }

    /// End an identity's enrolment (M§4.1, spec-gap 130): delete everything held for it — its mailbox machine and
    /// store, the blobs only it had, its pending replications — and close its devices' bindings. Its place in the
    /// bound is already free in [`Enrolment`].
    fn end_enrolment(&mut self, identity: &str, cause: &str) {
        let gone = self.owned.remove(identity);
        for (device, n) in gone.iter().flat_map(|o| o.store.key_package_numbers()) {
            self.gone.push(format!("kp/{identity}/{device}/{n}"));
        }
        let devices = gone.map(|o| o.mailbox.devices().to_vec()).unwrap_or_default();
        for d in &devices {
            if let Some(tx) = self.bound.remove(d) {
                tx.close();
            }
            if let Some(tx) = self.standby.remove(d) {
                tx.close();
            }
        }
        let deleted = self.blobs.release(identity);
        self.gone.push(format!("owner/{identity}"));
        self.hub_refs.remove(&identity.to_string());
        self.replicate_later.retain(|(owner, _), _| owner != identity);
        self.replicate.retain(|(owner, _)| owner != identity);
        let Service { wakes, key, .. } = self;
        if let Some(w) = wakes.as_mut() {
            w.forget_identity(identity, key, now_s()); // W§4.3: its devices are no longer registered devices (M§4.4)
        }
        tracing::info!("released {identity} ({cause}): deleted its mailbox, {deleted} blob(s), closed {} binding(s)", devices.len());
        self.persist();
    }

    /// Whose inbox first contact for `to` goes to: the served identity `to` is, or the one it is a registered device of
    /// (M§4.4), so that both spellings are counted and held together. Anyone else is `to` itself.
    ///
    /// Spec: §19.4 "Rate limits", M§14.1 (2.0, spec-gap 240) — "first contact `to` a device registered here for a served
    /// identity is held in that identity's inbox". A device this mailbox has not registered is nobody it serves: such a
    /// deposit is accepted and not held.
    fn inbox_of(&self, to: &str) -> String {
        if self.serves(to) {
            return to.to_string();
        }
        self.owned.iter().find(|(_, o)| o.mailbox.devices().iter().any(|d| d == to)).map_or(to, |(identity, _)| identity).to_string()
    }

    /// Send what is addressed to bound devices of our owner; nothing else arises outside a connection handler.
    fn send_local(&self, outs: Vec<Out>) {
        for out in outs {
            if let Out::Device(to, env) = out {
                if let Some(tx) = self.bound.get(&to) {
                    tx.send(env.frame());
                }
            }
        }
    }

    /// What the service verifies with. Impl: the files are read again when their time or size changed; one written in the
    /// last two seconds is read each time, since it may be written again within its clock's grain.
    fn resolver(&self) -> Documents {
        let files: Vec<_> = self.resolver_files.iter().map(|f| std::fs::metadata(f).ok().and_then(|m| Some((m.modified().ok()?, m.len())))).collect();
        let mut read = self.documents.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(r) = read.as_ref().filter(|r| r.files == files) {
            return Documents { files: r.documents.clone(), web: self.web.clone() };
        }
        let mut documents = StaticResolver::default();
        for f in &self.resolver_files {
            let Ok(text) = std::fs::read_to_string(f) else { continue };
            let Ok(v) = serde_json::from_str::<Value>(&text) else { continue };
            if v.get("id").is_some() {
                if let Ok(doc) = serde_json::from_value(v) {
                    documents.insert(doc);
                }
            }
        }
        let documents = Arc::new(documents);
        let settled = files.iter().flatten().all(|(at, _)| at.elapsed().is_ok_and(|t| t >= Duration::from_secs(2)));
        *read = settled.then(|| ReadDocuments { files, documents: documents.clone() });
        Documents { files: documents, web: self.web.clone() }
    }

    /// An item as `items` carries it, with blobs this mailbox holds named at its own blob endpoint (M§8.4 rule 6).
    fn item_value(&self, owner: &str, it: &Item, cursor: &str) -> Value {
        let mut v = it.to_value(cursor);
        if let Some(manifest) = v.get("blobs").cloned() {
            let stored: Vec<Value> = manifest.as_array().into_iter().flatten()
                .filter_map(|e| e["sha256"].as_str())
                .filter(|h| is_sha256(h) && self.blobs.has_for(h, owner))
                .map(|h| json!(h)).collect();
            v["blobs"] = dsip_messaging::mailbox::items_blobs(&json!({"blob_endpoint": self.blob_endpoint, "stored": stored,
                "manifest": manifest}))["blobs"].clone();
        }
        if let Some(tree) = v.get("ratchet_tree_blob").cloned() {
            // M§5.4, M§8.4 (2.0, spec-gap 210): a ratchet tree held here is named here, so the device fetches its own mailbox
            let stored: Vec<Value> = tree["sha256"].as_str()
                .filter(|h| is_sha256(h) && self.blobs.has_for(h, owner))
                .map(|h| json!(h)).into_iter().collect();
            let named = dsip_messaging::mailbox::items_blobs(&json!({"blob_endpoint": self.blob_endpoint, "stored": stored,
                "manifest": [tree]}));
            v["ratchet_tree_blob"] = named["blobs"][0].clone();
        }
        v
    }

    /// Mailbox emissions of `owner`'s machine → envelopes (M§5.3, M§5.4, M§5.5).
    fn mailbox_out(&mut self, owner: &str, emissions: Vec<Value>, now: i64) -> Vec<Out> {
        let mut out = vec![];
        for e in emissions {
            let (kind, body) = e.as_object().and_then(|m| m.iter().next()).map(|(k, v)| (k.clone(), v.clone())).unwrap_or_default();
            let to = body["to"].as_str().unwrap_or("").to_string();
            match kind.as_str() {
                "accepted" => {
                    let mut extra = json!({});
                    for k in ["cursor", "duplicate", "seq"] {
                        if let Some(v) = body.get(k) {
                            extra[k] = v.clone();
                        }
                    }
                    let env = wire::accepted(&self.key, &to, now, body["in_reply_to"].as_str().unwrap_or(""), extra);
                    out.push(Out::Device(to, env));
                }
                "handover_expired" => {
                    // spec-gap 71: the old hub never delivered its last items; the new hub is admitted regardless and
                    // the owner's devices treat the missing seqs as a gap (M§6.5)
                    tracing::info!("handover wait expired for group {}: admitting the new hub without the old hub {}'s seqs {}",
                        body["group"], body["hub"], body["missing"]);
                }
                "error" => {
                    let mut fields = json!({"reason": body["reason"]});
                    for k in ["in_reply_to", "retry_after"] {
                        if let Some(v) = body.get(k) {
                            fields[k] = v.clone(); // §19.4: policy.rate-limited carries retry_after
                        }
                    }
                    out.push(Out::Device(to.clone(), wire::message(&self.key, "error", &to, now, wire::TTL_S, fields)));
                }
                "items" => {
                    let list: Vec<Value> = body["cursors"]
                        .as_array()
                        .into_iter()
                        .flatten()
                        .filter_map(|c| c.as_str())
                        .filter_map(|c| self.owned.get(owner).and_then(|o| o.store.get(c)).map(|it| self.item_value(owner, it, c)))
                        .collect();
                    let env = wire::fit_items(list, body["next"].clone(), |items, next| {
                        wire::items(&self.key, &to, now, body["in_reply_to"].as_str(), items, next)
                    });
                    out.push(Out::Device(to, env));
                }
                "push" => {
                    if let Some(c) = body["cursor"].as_str() {
                        if let Some(it) = self.owned.get(owner).and_then(|o| o.store.get(c)) {
                            let item = self.item_value(owner, it, c);
                            let sent = wire::within_limits(&item);
                            let env = wire::items(&self.key, &to, now, None, vec![item], Value::Null);
                            // M§5.4 (2.0, spec-gap 258): one the device could not read is left out here as in a page
                            if sent && env.frame().len() <= dsip_core::WS_MAX_ENVELOPE_BYTES {
                                out.push(Out::Device(to, env));
                            } else {
                                tracing::info!("item {c} of {owner} is over the limits of an envelope: not sent");
                            }
                        }
                    }
                }
                "key_packages" => {
                    let mut packages = vec![];
                    let mut last_resort = None;
                    for (device, kind) in body["devices"].as_object().into_iter().flatten() {
                        let Some(o) = self.owned.get_mut(owner) else { continue };
                        if let Some(bytes) = o.store.take_key_package(device, kind.as_str().unwrap_or("")) {
                            if kind == "last-resort" {
                                last_resort = Some(bytes);
                            } else {
                                packages.push(json!(bytes));
                            }
                        }
                    }
                    let mut fields = json!({"in_reply_to": body["in_reply_to"], "subject": owner, "key_packages": packages});
                    if let Some(lr) = last_resort {
                        fields["last_resort"] = json!(lr);
                    }
                    out.push(Out::Device(to.clone(), wire::message(&self.key, "key-packages", &to, now, wire::TTL_S, fields)));
                }
                _ => {}
            }
        }
        out
    }

    /// Hub emissions → envelopes, with fan-out routed locally or federated (M§6.5 rule 5).
    fn hub_out(&mut self, group: &str, emissions: Vec<Value>, now: i64) -> Vec<Out> {
        let mut out = vec![];
        let batch_seq = emissions.iter().find_map(|e| e.get("accepted").and_then(|a| a.get("seq")).and_then(Value::as_i64));
        for e in emissions {
            let (kind, body) = e.as_object().and_then(|m| m.iter().next()).map(|(k, v)| (k.clone(), v.clone())).unwrap_or_default();
            let to = body["to"].as_str().unwrap_or("").to_string();
            match kind.as_str() {
                "accepted" => {
                    let mut extra = json!({"group": group});
                    for k in ["seq", "duplicate"] {
                        if let Some(v) = body.get(k) {
                            extra[k] = v.clone();
                        }
                    }
                    out.push(Out::Device(to.clone(), wire::accepted(&self.key, &to, now, body["in_reply_to"].as_str().unwrap_or(""), extra)));
                }
                "error" => {
                    let env = wire::error(&self.key, &to, now, body["in_reply_to"].as_str(), body["reason"].as_str().unwrap_or(""), None);
                    out.push(Out::Device(to, env));
                }
                "fanout" if body["class"] == "welcome" => {
                    // M§6.5 rule 5, M§14.2: the welcome the commit carried, with the grants and the
                    // committer's `origin`, so the new member's mailbox can verify the adder.
                    let seq = body["seq"].as_i64().or(batch_seq);
                    let Some(item) = seq.and_then(|s| self.hosting.get(group, s).cloned()) else { continue };
                    let Some(welcome) = item.welcome else { continue };
                    let mut fields = json!({"recipient": to, "mls": welcome,
                        "hub": self.hosting.conversation(group).map(|c| c["hub"].clone()).unwrap_or(Value::Null)});
                    if let Some(pred) = self.hosting.conversation(group).and_then(|c| c["successor_of"].as_str()) {
                        fields["successor_of"] = json!(pred); // M§7.5: for the receiving device's check; a mailbox gives it no weight
                    }
                    if let Some(g) = item.grants {
                        fields["grants"] = g;
                    }
                    if let Some(o) = item.origin {
                        fields["origin"] = json!(o);
                    }
                    if let Some(t) = item.ratchet_tree_blob {
                        // M§6.4 (spec-gap 209): the Welcome left its tree out; where it is goes with the welcome
                        fields["ratchet_tree_blob"] = t;
                    }
                    if let Some(s) = seq {
                        // spec-gap 83: the adding commit's seq — where the new member starts counting the group
                        fields["seq"] = json!(s);
                    }
                    let env = wire::deposit(&self.key, "", now, group, "welcome", fields);
                    if let (Some(id), Some(seq)) = (wire::payload_of(&env).and_then(|p| p["id"].as_str().map(String::from)), seq) {
                        // Impl: the latest delivery is the one whose answer counts; a hub resends a welcome until one is
                        let sent = (group.to_string(), to.clone(), seq);
                        self.welcomes_sent.retain(|_, w| *w != sent);
                        self.welcomes_sent.insert(id, sent);
                    }
                    out.push(Out::Identity(to, env));
                }
                "forward" if body["class"] == "ephemeral" => {
                    // M§11.2: never stored, no seq, no accepted; the envelope never outlives the originating
                    // deposit (spec-gap 49), so an expired activity is dropped here.
                    let Some(item) = self.hosting.get(group, PASSING).cloned() else { continue };
                    let (Some(sealed), Some(exp)) = (item.sealed, item.expires_at) else { continue };
                    if exp <= now {
                        continue;
                    }
                    let fields = json!({"recipient": to, "group": group, "class": "ephemeral", "sealed": sealed});
                    out.push(Out::Identity(to, wire::message(&self.key, "deposit", "", now, exp - now, fields)));
                }
                "fanout" | "forward" => {
                    let class = body["class"].as_str().unwrap_or("application").to_string();
                    let seq = body["seq"].as_i64();
                    let item = match seq.and_then(|s| self.hosting.get(group, s).cloned()) {
                        Some(i) => i,
                        None => match self.hosting.get(group, LATEST).cloned() {
                            Some(i) => i, // group-info: the latest
                            None => continue,
                        },
                    };
                    let mut fields = json!({"recipient": to, "class": class});
                    if let Some(s) = seq {
                        fields["seq"] = json!(s);
                    }
                    for (k, v) in [("mls", &item.mls), ("archive", &item.archive)] {
                        if let Some(s) = v {
                            fields[k] = json!(s);
                        }
                    }
                    if let Some(h) = &item.hub {
                        fields["hub"] = h.clone();
                    }
                    if let Some(b) = &item.blobs {
                        fields["blobs"] = b.clone();
                    }
                    if let Some(t) = item.ratchet_tree_blob.as_ref().filter(|_| class == "group-info" && item.class == "group-info") {
                        fields["ratchet_tree_blob"] = t.clone(); // M§6.4 (spec-gap 209): a GroupInfo without its tree
                    }
                    out.push(Out::Identity(to, wire::deposit(&self.key, "", now, group, &class, fields)));
                }
                _ => {}
            }
        }
        out
    }

    /// Ephemeral pushes (no cursor) become `items` carrying the sealed activity and its originating expiry.
    ///
    /// Spec: M§11.2. Impl (spec-gap 49): the pushed item is `{class, group, source, sealed, expires_at}`.
    fn ephemeral_pushes(&self, emissions: &[Value], dep: &Value, source: &str, now: i64) -> Vec<Out> {
        let exp = dep["expires_at"].as_i64().unwrap_or(0);
        let Some(sealed) = dep["sealed"].as_str() else { return vec![] };
        emissions
            .iter()
            .filter_map(|e| e.get("push"))
            .filter(|p| p["class"] == "ephemeral" && exp > now)
            .map(|p| {
                let to = p["to"].as_str().unwrap_or("").to_string();
                let item = json!({"class": "ephemeral", "group": dep["group"], "source": source, "sealed": sealed, "expires_at": exp});
                let env = wire::message(&self.key, "items", &to, now, exp - now, json!({"items": [item], "next": null}));
                Out::Device(to, env)
            })
            .collect()
    }

    /// Record the payload behind whatever cursor `owner`'s machine just assigned. `answers` says of a `grant` that it answers
    /// an introduction the owner sent ([`Mailbox::answers_introduction`], asked before the machine consumed the entry).
    fn absorb(&mut self, owner: &str, emissions: &[Value], item: Item, answers: bool) {
        for e in emissions {
            if let Some(c) = e.get("accepted").and_then(|a| a.get("cursor")).and_then(Value::as_str) {
                if e["accepted"]["duplicate"] != json!(true) {
                    if item.class == "application" {
                        // M§8.4 rule 6: the blobs this item references are replicated after it is stored
                        let blobs = item.blobs.as_ref().and_then(Value::as_array).into_iter().flatten().cloned();
                        self.replicate.extend(blobs.map(|b| (owner.to_string(), b)));
                    }
                    if let Some(tree) = item.ratchet_tree_blob.as_ref().filter(|_| matches!(item.class.as_str(), "welcome" | "group-info")) {
                        // M§8.4 (2.0, spec-gap 210): the ratchet tree the item names is replicated as a manifest blob is
                        self.replicate.push((owner.to_string(), tree.clone()));
                    }
                    let class = item.class.clone();
                    if let Some(o) = self.owned.get_mut(owner) {
                        o.store.put(c, item.clone());
                    }
                    let Service { wakes, key, .. } = self;
                    if let Some(w) = wakes.as_mut() {
                        // W§5.1: `message`, coalesced, never for `ephemeral`; "Whose call" (2.0, spec-gap 242): a
                        // device that asks so sleeps through an introduction, and a grant "that answers no
                        // introduction its owner sent".
                        // Impl: a grant that follows a held grant, or is deposited again (M§5.7, spec-gap 241), answers
                        // no introduction, so it wakes no such device either, though it is solicited (M§14.1)
                        w.store(now_s(), owner, &class, answers, key);
                    }
                }
                return;
            }
        }
    }
}

/// The kinds a mailbox sends. Spec: W§4.4, W§5.1
const WAKE_KINDS: [&str; 1] = ["message"];

/// The `type` a frame's payload claims, before it is verified (to choose the verification path).
fn claimed_type(frame: &str) -> Option<String> {
    Envelope::from_frame(frame).ok().and_then(|e| wire::payload_of(&e)).and_then(|p| p["type"].as_str().map(String::from))
}

impl Service {
    /// A `wake-register` from bound `device` of `identity` (W§4.2): verified by stages 1–11 (the Messaging Profile's
    /// message rules do not apply to it), then as an owner operation (M§4.1; spec-gap 176), then the profile's checks
    /// by [`Wakes::register`]; answered `wake-accepted` or a signed `error`. Returns the frames for this connection.
    fn wake_register(&mut self, frame: &str, device: &str, identity: &str, resolver: &Documents, now: i64) -> Vec<String> {
        let verdict = Envelope::from_frame(frame).and_then(|env| {
            let ctx = self.ctx(resolver, &[&env]).addressed_as([self.key.did()]);
            envelope::verify(&env, &ctx, Some(frame))
        });
        let verified = match verdict {
            Ok(v) => v,
            Err(v) => {
                let code = v.code.and_then(|c| serde_json::to_value(c).ok()).and_then(|c| c.as_str().map(String::from)).unwrap_or_default();
                tracing::info!("refused wake-register from {device}: {code}");
                // §10.2: one addressed to another receiver is answered `transport.misdirected`, in reply to it
                let answers = (v.code == Some(dsip_core::RejectCode::Misdirected)).then(|| claimed_id(frame)).flatten();
                let env = wire::error(&self.key, device, now, answers.as_deref(), v.reason.unwrap_or("transport.routing-refused"), Some(&code));
                return vec![env.frame()];
            }
        };
        let p = &verified.payload;
        let id = p["id"].as_str().unwrap_or("").to_string();
        self.seen.insert(&id, now, now);
        self.stats.frame_in("wake-register");
        if verified.signer_did != device || p["to"] != self.key.did().as_str() {
            let env = wire::error(&self.key, device, now, Some(&id), "transport.routing-refused", Some("wake-register is from the bound device to this mailbox"));
            return vec![env.frame()];
        }
        if let Some(refused) = self.owner_op(identity, device, &id, None, now) {
            return refused.into_iter().map(|o| match o { Out::Device(_, e) | Out::Identity(_, e) => e.frame() }).collect();
        }
        let did = self.key.did();
        // §7.4, W§4.3: the registration lasts as long as the delegation the device said hello under
        let until = self.hello_until.get(device).copied();
        let Some(w) = self.wakes.as_mut() else { return vec![] };
        let env = match w.register(p, device, identity, &did, until, now) {
            Ok(()) => envelope::sign(&dsip_wake::accepted_message(&did, device, &id, None, now), &self.key, &self.key.kid()),
            Err(reason) => wire::error(&self.key, device, now, Some(&id), reason, None),
        };
        vec![env.frame()]
    }
}

impl Service {
    /// A `hint-schedule` from bound `device` of `identity` (W§4.5): verified by stages 1–11, then as an owner operation
    /// (M§4.1), then the profile's checks by [`Wakes::schedule`]; answered `wake-accepted` or a signed `error`. Returns
    /// the frames for this connection.
    fn hint_schedule(&mut self, frame: &str, device: &str, identity: &str, resolver: &Documents, now: i64) -> Vec<String> {
        let mut ctx = self.ctx(resolver, Envelope::from_frame(frame).ok().as_ref().as_slice()).addressed_as([self.key.did()]);
        // the hints in it are the device's own, under its identity's delegations
        ctx.revocations.extend(self.revocations.of(identity));
        let verified = match Envelope::from_frame(frame).and_then(|env| envelope::verify(&env, &ctx, Some(frame))) {
            Ok(v) => v,
            Err(v) => {
                let code = v.code.and_then(|c| serde_json::to_value(c).ok()).and_then(|c| c.as_str().map(String::from)).unwrap_or_default();
                tracing::info!("refused hint-schedule from {device}: {code}");
                let answers = (v.code == Some(dsip_core::RejectCode::Misdirected)).then(|| claimed_id(frame)).flatten();
                let env = wire::error(&self.key, device, now, answers.as_deref(), v.reason.unwrap_or("transport.routing-refused"), Some(&code));
                return vec![env.frame()];
            }
        };
        let p = &verified.payload;
        let id = p["id"].as_str().unwrap_or("").to_string();
        self.seen.insert(&id, now, now);
        self.stats.frame_in("hint-schedule");
        if verified.signer_did != device || p["to"] != self.key.did().as_str() {
            let env = wire::error(&self.key, device, now, Some(&id), "transport.routing-refused", Some("hint-schedule is from the bound device to this mailbox"));
            return vec![env.frame()];
        }
        if self.hints_nodes.is_empty() {
            // not advertised (W§4.4): there is nowhere to publish a hint
            let env = wire::error(&self.key, device, now, Some(&id), "transport.routing-refused", Some("this mailbox keeps no hint schedules"));
            return vec![env.frame()];
        }
        if let Some(refused) = self.owner_op(identity, device, &id, None, now) {
            return refused.into_iter().map(|o| match o { Out::Device(_, e) | Out::Identity(_, e) => e.frame() }).collect();
        }
        let did = self.key.did();
        let Some(w) = self.wakes.as_mut() else { return vec![] };
        let env = match w.schedule(p, device, identity, &ctx) {
            Ok(_) => envelope::sign(&dsip_wake::accepted_message(&did, device, &id, None, now), &self.key, &self.key.kid()),
            Err(reason) => wire::error(&self.key, device, now, Some(&id), reason, None),
        };
        vec![env.frame()]
    }
}

/// Publish scheduled hints whose time has come on the hints nodes (W§4.5 "Publishing"; Hints Profile §10): each is
/// the frame its device signed, posted as any publisher posts a hint. A node that does not take it is logged; the
/// device's next scheduled hint follows within the hint's lifetime.
async fn publish_scheduled(nodes: Vec<String>, ca: Option<PathBuf>, due: Vec<dsip_transport::waker::DueHint>) {
    let pem = ca.as_deref().and_then(|p| std::fs::read(p).ok());
    let Ok(client) = dsip_transport::hints::HintsClient::new(nodes, pem.as_deref()) else { return };
    dsip_transport::waker::publish_scheduled(client, due).await;
}

/// Verify a hub-forwarded welcome's `origin`: the adder device's signed `welcome-origin` for this group and this
/// Welcome (M§14.2; spec-gap 208). Returns what the mailbox machine checks: identity, group, `issued_at`.
fn origin_of(compact: &str, group: &str, mls: &str, ctx: &Context) -> Option<Value> {
    // Verified as a credential: it is presented after its own delivery, so the replay window does not apply;
    // the machine bounds its age against the hub deposit instead.
    match dsip_messaging::welcome_origin::verify(compact, group, mls, ctx) {
        Ok(o) => Some(json!({"identity": o.identity, "group": group, "issued_at": o.issued_at})),
        Err(code) => {
            tracing::info!("welcome for {group}: its origin proves nothing ({code})");
            None
        }
    }
}

fn grant_payload(compact: &str, ctx: &Context) -> Option<Value> {
    crate::verify::grant_credential(compact, ctx)
}

/// What a first-contact deposit carries, verified.
struct Carried {
    /// The identity its signer acts for.
    sender: String,
    /// The identity it is for.
    to: String,
    /// The envelope's own `expires_at`.
    expires_at: i64,
    /// Of a grant: its own `id`, and the introduction or the grant its `session` names (§19.4).
    grant: Option<(String, String)>,
}

/// Verify the signed envelope a first-contact deposit carries, fresh at deposit time (§19.4 pipeline: signature,
/// delegation binding, introduction validity, expiry, ULID), and the profile's introduction rules (M§14.1).
fn first_contact_envelope(kind: &str, compact: &str, ctx: &Context) -> std::result::Result<Carried, String> {
    let mut parts = compact.split('.');
    let mut next = || parts.next().unwrap_or("").to_string();
    let env = Envelope { protected: next(), payload: next(), signature: next() };
    let ver = envelope::verify(&env, ctx, None).map_err(|v| format!("{:?}", v.code))?;
    let p = &ver.payload;
    if p["type"] != kind {
        return Err(format!("carried {} is not a {kind}", p["type"]));
    }
    if kind == "introduction" {
        let v = dsip_messaging::first_contact::check_introduction(p);
        if v["verdict"] != "accept" {
            return Err(v["code"].as_str().unwrap_or("introduction").to_string());
        }
    }
    // a grant names the introduction it answers, or the grant it follows, in `session` (§19.4): what makes it solicited
    // (spec-gaps 81, 241)
    let grant = p["session"].as_str().filter(|_| kind == "grant").map(|session| (s_of(&p["id"]), session.to_string()));
    // §7.4: a grant a calling engine issues names its device in `from`; whose it is, is the identity the delegation in
    // its header binds that device to, as wherever a grant is checked (`dsip_core::grant`). The lists of M§5.7 name
    // identities, and the budgets of §19.4 are per sender identity
    let sender = match (kind, dsip_core::grant::credential(&env, ctx)) {
        ("grant", Some(g)) => s_of(&g["from"]),
        _ => ver.identity.clone(),
    };
    Ok(Carried { sender, to: s_of(&p["to"]), expires_at: p["expires_at"].as_i64().unwrap_or(0), grant })
}

/// How a mailbox service behaves. The defaults are the binary's.
#[derive(Debug, Clone)]
pub struct MailboxConfig {
    /// State directory: the service key, the saved state, blobs.
    pub state: PathBuf,
    /// Identities this mailbox serves (their DID documents, or their reachability hints, name this service).
    pub owners: Vec<String>,
    /// Serve up to this many further identities that enrol by binding with a verified `hello` (spec-gap 115).
    pub serve_any: Option<usize>,
    /// Hints nodes (`https://host:port`) asked for the `DSIPMailbox` hint of a member identity with no DID document
    /// (M§4.2).
    pub hints_nodes: Vec<String>,
    /// DID document files, re-read when resolving.
    pub resolver_files: Vec<PathBuf>,
    /// Fetch `did:web` documents over HTTPS (§7.2, §8.1), after [`MailboxConfig::resolver_files`]. `None`: only the
    /// files (and `did:dsip`) verify.
    pub did_web: Option<Arc<WebDocuments>>,
    /// Trust anchor for dialling peer mailboxes.
    pub ca: Option<PathBuf>,
    /// Admit policy (M§5.7): `grant` or `open`.
    pub admit: String,
    /// Introductions, and grants nobody asked for, within `intro_window` (§19.4). Per sender identity, over the whole
    /// service: past it the sender is answered `policy.rate-limited`. Per recipient inbox: past it the oldest held gives
    /// way to the new one, and nobody is told.
    pub intro_limit: usize,
    /// Rate-limit window for introductions, seconds (§19.4).
    pub intro_window: i64,
    /// Introductions, and grants nobody asked for, held per recipient inbox (§19.4): at it the oldest gives way to a new
    /// one.
    pub inbox_cap: usize,
    /// Largest blob accepted, bytes (M§4.3 `max_blob_bytes`).
    pub max_blob_bytes: i64,
    /// Each owner's storage quota, bytes (M§4.3 `quota_bytes`; spec-gap 99).
    pub quota_bytes: i64,
    /// How long a moved group's new hub is held off while the old hub's last items are missing, seconds (M§7.4;
    /// spec-gap 71).
    pub handover_wait: i64,
    /// How long a hub keeps fanning out to a member identity that acknowledges nothing, seconds (M§4.4
    /// `mls_retention_s`; spec-gap 119).
    pub mls_retention: i64,
    /// How long a ratchet tree is kept after a deposit last named it, when no stored item names it, seconds (M§8.4
    /// rule 8 `blob_retention_s`; 2.0, spec-gap 211).
    pub blob_retention: i64,
    /// End an enrolled identity's enrolment once none of its devices has bound within `mls_retention` (M§4.1;
    /// spec-gap 130).
    pub release_idle: bool,
    /// Enrol only by an admission code the operator issued (`dsip-mailbox admin admission-new`), within
    /// [`MailboxConfig::serve_any`] (M§4.1 "Admission codes", spec-gap 185).
    pub admission: bool,
    /// Fault injection for demos: never deliver hub fan-out to this peer mailbox.
    pub drop_fanout_to: Option<String>,
    /// The advertised `https://…/blobs` (M§4.3; [`blob_endpoint`]).
    pub blob_endpoint: String,
    /// Wake sleeping devices through their push gateways (Wake Profile, draft): `wake-register` is answered, the
    /// service advertises `wake` in its `hello`, and an item stored for an identity wakes its devices. `None`: neither.
    pub wake: Option<WakeConfig>,
    /// How long a bound connection may be silent before it is pinged, and before it is closed as dead (§13.2).
    pub liveness: LivenessConfig,
    /// The `wss` URIs this mailbox serves, as it is advertised (a `DSIPMailbox` service's `uri`, a hint, a client's
    /// settings): a client `hello` is accepted only when its `uri` is one of them (§13.2, §20.5, M§4.3).
    ///
    /// Impl (DSIP spec-gap 219): empty, the mailbox cannot make the comparison: it logs a warning at start and accepts
    /// any `uri`. That is for the deployment transition (servers are upgraded before clients, and before every
    /// operator has named the URIs); a deployed mailbox names them.
    pub serve_uris: Vec<String>,
    /// Whether a client `hello` must carry `uri` (§13.2): `Required` by default.
    ///
    /// Impl (DSIP spec-gap 219): `Optional` accepts a `hello` with no `uri`, which is what clients released before
    /// the rule send; a `uri` that is carried is checked all the same. It exists so that mailboxes can be upgraded
    /// before clients, and goes when the clients in use send `uri`.
    pub hello_uri: HelloUriMode,
    /// Whether a device delegation that lasts longer than D-Delegation (30 days) is refused (§7.4 "Lifetime", 2.0):
    /// `Required` by default.
    ///
    /// Impl (DSIP spec-gap 231): a transition setting. `Optional` judges such a delegation as before the rule, which
    /// is what clients released before it present (theirs last a year), and counts it in a rate-limited log line. It
    /// exists so that mailboxes can be upgraded before clients, and goes when the clients in use issue within the
    /// bound.
    pub delegation_lifetime: DelegationLifetime,
    /// Whom this service is a hub for.
    pub hub_for: HubFor,
    /// How many groups may be hubbed here for one identity, the one whose device brought the group here; past it the next
    /// is refused `mailbox.quota-exceeded`. 0: no limit.
    ///
    /// Impl: every direct conversation is a group, so this is a person's conversations begun from here, over years. One that
    /// moved to another hub, or has no members, does not count once nothing of it waits; there may be ten times as many.
    pub max_hub_groups_per_identity: usize,
    /// How many devices a group hubbed here may have; a group, or a commit, that would have more is refused
    /// `policy.blocked`. 0: no limit.
    ///
    /// Impl: each commit is checked against every leaf, and each message goes to every member's mailbox. 1,024 is a group
    /// of some three hundred people with three devices each. A group that is over it already goes on, and only shrinks.
    pub max_group_devices: usize,
    /// How many bytes may wait for members' mailboxes in the groups hubbed here for one identity; past it a deposit to one
    /// of them is refused `mailbox.quota-exceeded`, and the sender keeps it (M§9.3). 0: no limit.
    ///
    /// Impl: a payload waits only for members whose mailbox does not answer, `mls_retention` at the most, and is counted
    /// once however many it waits for. 1 GiB is some 200,000 messages of 5 KB.
    pub hub_quota_bytes: i64,
    /// The same for one group, so that one with a member that never answers does not use up what its identity's others
    /// have. An eighth more is left to commits, which is how such a member is removed. 0: no limit.
    pub hub_group_bytes: i64,
    /// How many bytes of blobs may be on disk, of all identities together; past it an upload is refused
    /// `mailbox.quota-exceeded` and nothing is copied from other mailboxes. 0: no limit.
    ///
    /// Impl: ten identities at the default quota. The quotas of the identities a service enrols are often more than its
    /// disk, and a full disk stops everything, so an operator sets this to what the disk has for blobs.
    pub blob_disk_bytes: i64,
    /// Whether the hosts that others name to this service, the mailboxes blobs and ratchet trees are fetched from and the
    /// hubs and mailboxes it connects to, may have private or loopback addresses. `None`: when [`MailboxConfig::ca`] is
    /// given, as on a private network. The hints nodes are the operator's own and may have any.
    pub private_addresses: Option<PrivateAddresses>,
    /// How much a bound device, and an identity, may send (M§14.3). `invites_per_minute` does not apply here.
    ///
    /// Spec: M§14.3 — "Mailboxes MUST rate-limit deposits and fetches per sending identity", "Hubs MUST rate-limit per
    /// member identity".
    /// Impl: past it a connection is read more slowly, and nothing is refused: a client takes a refusal other than
    /// `mailbox.quota-exceeded` and `mailbox.hub-unreachable` as final and gives the message up. The one that is refused,
    /// `mailbox.quota-exceeded` with `retry_after`, is a deposit another mailbox forwarded for a member that sends too much:
    /// that connection is not the member's, and its device deposits it again. The limit is above a relay's: a device that
    /// comes back archives every item it shows (M§12.2), thousands at once, and says nothing else until they are through.
    pub rates: RateLimits,
    /// How many devices' worth a hub may send whose groups identities here have joined: its connection carries what
    /// everyone in them says. So may a mailbox that forwards the deposits of members of groups hubbed here. 0: no limit.
    pub service_rate_factor: u32,
    /// How often in an hour one identity may fetch the KeyPackages of another (M§5.5); past it the fetch is refused
    /// `transport.rate-limited` with `retry_after`. Its own it may fetch as often as it likes. 0: no limit.
    ///
    /// Spec: M§5.5 ("MUST rate-limit fetches per requesting identity per target").
    /// Impl: one is needed for each group the other is added to, and for each again when it gets a new device.
    pub key_package_fetches_per_hour: u32,
    /// How many connections may be open at once.
    ///
    /// Impl: more bound ones from one address than at a relay: a hub of an earlier release keeps one for each of its
    /// members that is served here.
    pub connections: ConnectionLimits,
    /// How many bytes may wait to be written to one connection; past it the connection is closed, and the device gets
    /// what is stored when it syncs again (M§5.4). 0: no limit.
    pub send_queue_bytes: usize,
}

/// Whom a mailbox service is a hub for.
///
/// Spec: M§6.5, M§7.1 (a group's hub is a service its creator chose; a hub's policy of whom it serves is its operator's).
/// Impl: a group that is hosted already stays, whoever it is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, clap::ValueEnum)]
pub enum HubFor {
    /// The identities it serves: a group is brought here by a device of one of them, or moves here (M§7.4) and has one of
    /// them as a member, or it is refused `policy.blocked`.
    #[default]
    Served,
    /// Anyone: a service that is a hub for groups of other mailboxes' identities.
    Any,
}

impl MailboxConfig {
    /// The binary's defaults, keeping state in `state` and advertising `blob_endpoint`.
    pub fn new(state: PathBuf, blob_endpoint: String) -> MailboxConfig {
        MailboxConfig {
            state,
            owners: vec![],
            serve_any: None,
            hints_nodes: vec![],
            resolver_files: vec![],
            did_web: None,
            ca: None,
            admit: "grant".into(),
            intro_limit: 5,
            intro_window: 3600,
            inbox_cap: 16,
            max_blob_bytes: 16_777_216,
            quota_bytes: 10_737_418_240,
            handover_wait: dsip_messaging::mailbox::HANDOVER_WAIT_S,
            mls_retention: dsip_messaging::hub::MLS_RETENTION_S,
            blob_retention: dsip_messaging::mailbox::BLOB_RETENTION_S,
            release_idle: false,
            admission: false,
            drop_fanout_to: None,
            blob_endpoint,
            wake: None,
            liveness: LivenessConfig::default(),
            serve_uris: vec![],
            hello_uri: HelloUriMode::Required,
            delegation_lifetime: DelegationLifetime::Required,
            hub_for: HubFor::Served,
            max_hub_groups_per_identity: 2_000,
            max_group_devices: 1_024,
            hub_quota_bytes: 1_073_741_824,
            hub_group_bytes: 268_435_456,
            blob_disk_bytes: 107_374_182_400,
            private_addresses: None,
            rates: RateLimits { envelopes_per_minute: 3_000, invites_per_minute: 0, identity_factor: 4 },
            service_rate_factor: 20,
            key_package_fetches_per_hour: 120,
            connections: ConnectionLimits { bound_per_address: 10_000, ..ConnectionLimits::default() },
            send_queue_bytes: 33_554_432,
        }
    }
}

/// Why a mailbox could not start, or a connection ended.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// Reading or writing the state directory, or a socket, failed.
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    /// JSON that does not parse.
    #[error("json: {0}")]
    Json(#[from] serde_json::Error),
    /// The WebSocket failed.
    #[error("websocket: {0}")]
    Ws(Box<tokio_tungstenite::tungstenite::Error>),
    /// Dialling a peer mailbox failed.
    #[error(transparent)]
    Transport(#[from] dsip_transport::Error),
    /// A blob fetch or its client failed.
    #[error("http: {0}")]
    Http(#[from] reqwest::Error),
    /// The configuration cannot serve anyone.
    #[error("{0}")]
    Config(&'static str),
    /// Saved state that does not load.
    #[error("{what}: {why}")]
    State {
        /// What was being loaded.
        what: String,
        /// Why it failed.
        why: String,
    },
    /// A connection closed before its `hello`, or sent something else first.
    #[error("no hello")]
    NoHello,
    /// The first envelope verified but was not a `hello`.
    #[error("first envelope was {0}")]
    NotHello(String),
    /// The `hello` did not verify.
    #[error("hello rejected: {0}")]
    HelloRejected(String),
    /// The `hello`, or the connection before it, was over a connection limit ([`MailboxConfig::connections`]).
    #[error("limit reached: {0}")]
    LimitReached(&'static str),
    /// The far end did not take what was sent to it.
    #[error("what was sent is not read")]
    NotRead,
    /// A hub answers none of the deposits forwarded to it.
    #[error("the hub answers nothing")]
    NotAnswered,
    /// No mailbox could be found for a member identity (M§4.2).
    #[error("no mailbox found for {0}")]
    NoMailbox(String),
    /// Fan-out to a peer was dropped by fault injection.
    #[error("fan-out dropped")]
    FanoutDropped,
    /// A peer mailbox answered as another service.
    #[error("peer mailbox is {got} not {expected}")]
    WrongPeer {
        /// The DID it was dialled as.
        expected: String,
        /// The DID that answered.
        got: String,
    },
}

impl From<tokio_tungstenite::tungstenite::Error> for Error {
    fn from(e: tokio_tungstenite::tungstenite::Error) -> Error {
        Error::Ws(Box::new(e))
    }
}

/// A mailbox result.
pub type Result<T> = std::result::Result<T, Error>;

fn bad(what: &str, why: impl std::fmt::Display) -> Error {
    Error::State { what: what.into(), why: why.to_string() }
}

/// A mailbox and hub service: the state every connection shares. Cheap to clone; clones share it.
#[derive(Clone)]
pub struct MailboxServer {
    service: Arc<Mutex<Service>>,
    did: String,
    connections: Connections,
    /// The wakes to send, taken by the sender task [`MailboxServer::spawn_tasks`] starts.
    wake_rx: Arc<std::sync::Mutex<Option<mpsc::UnboundedReceiver<Outgoing>>>>,
}

impl MailboxServer {
    /// Open the service in `cfg.state`: its key (made on first use, and its DID written to `service.did`), then the
    /// saved state (spec-gap 59), or a fresh one for the configured owners. Its timers do not run until
    /// [`MailboxServer::spawn_tasks`].
    pub fn open(cfg: MailboxConfig) -> Result<MailboxServer> {
        if cfg.owners.is_empty() && cfg.serve_any.is_none() {
            return Err(Error::Config("a mailbox needs owners and/or serve_any"));
        }
        std::fs::create_dir_all(&cfg.state)?;
        let key_path = cfg.state.join("service.key");
        // Impl: the key is kept as the hex of its 128 secret bytes (`KeyPair::secret_hex`)
        let key = if key_path.exists() {
            KeyPair::from_hex(&std::fs::read_to_string(&key_path)?).ok_or_else(|| bad("service.key", "not a key"))?
        } else {
            let k = KeyPair::generate();
            std::fs::write(&key_path, k.secret_hex())?;
            k
        };
        std::fs::write(cfg.state.join("service.did"), key.did())?;
        let did = key.did();
        let mailbox_ctx = json!({"now": now_s(), "owner": "", "serves": [], "devices": [],
            "admit": cfg.admit, "intro_limit": cfg.intro_limit, "intro_window": cfg.intro_window, "inbox_cap": cfg.inbox_cap,
            "handover_wait": cfg.handover_wait, "quota_bytes": cfg.quota_bytes, "mls_retention_s": cfg.mls_retention});
        let hello_served = Served { uris: cfg.serve_uris.clone(), mode: cfg.hello_uri };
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
        let connections = Connections::new(cfg.connections);
        let mut st = Service {
            key,
            configured: cfg.owners.clone(),
            serve_any: cfg.serve_any,
            enrolment: Kept::new({
                let mut e = Enrolment::new(&json!({"now": now_s(), "configured": cfg.owners, "serve_any": cfg.serve_any.unwrap_or(0),
                    "expire_idle": cfg.release_idle, "mls_retention_s": cfg.mls_retention}));
                if cfg.admission {
                    e.require_admission();
                }
                e
            }),
            blobs: Blobs::open(cfg.state.join("blobs"), cfg.blob_disk_bytes)?,
            owned: BTreeMap::new(),
            drop_box: Kept::new(Mailbox::new(&mailbox_ctx)),
            mailbox_ctx,
            hints_nodes: cfg.hints_nodes,
            hinted: HashMap::new(),
            resolver_files: cfg.resolver_files,
            documents: std::sync::Mutex::default(),
            web: cfg.did_web,
            addresses: Addresses::of_service(cfg.private_addresses, cfg.ca.is_some()),
            ca: cfg.ca,
            seen: SeenIds::default(),
            supported: Supported::all_known(),
            hubs: BTreeMap::new(),
            views: KeptMap::default(),
            trees: HashMap::new(),
            hosting: Hosting::default(),
            hub_refs: KeptMap::default(),
            bound: HashMap::new(),
            standby: HashMap::new(),
            peers: HashMap::new(),
            hello_until: HashMap::new(),
            bound_as: HashMap::new(),
            revocations: Revocations::restored(vec![], now_s(), cfg.delegation_lifetime),
            blob_endpoint: cfg.blob_endpoint,
            max_blob_bytes: cfg.max_blob_bytes,
            quota_bytes: cfg.quota_bytes,
            state_dir: cfg.state.clone(),
            db: Db::open(&cfg.state.join(DB_FILE)).map_err(|e| bad(DB_FILE, e))?,
            unsaved_seen: vec![],
            unsaved_revocations: BTreeSet::new(),
            gone: vec![],
            saved_later: now_s(),
            tidied: now_s(),
            retry: HashMap::new(),
            replicate: vec![],
            replicate_later: KeptMap::default(),
            welcomes_sent: KeptMap::default(),
            drop_fanout_to: cfg.drop_fanout_to,
            hello_served,
            delegation_lifetime,
            release_idle: cfg.release_idle,
            admission_refusals: HashMap::new(),
            mls_retention: cfg.mls_retention,
            blob_retention: cfg.blob_retention,
            stats: status::Stats::new(now_s()),
            wakes: None,
            liveness: cfg.liveness,
            rates: Rates::new(cfg.rates, tokio::time::Instant::now()),
            carriers: HashMap::new(),
            limits: Limits {
                hub_for: cfg.hub_for,
                hub_groups: cfg.max_hub_groups_per_identity,
                group_devices: cfg.max_group_devices,
                hub_quota_bytes: cfg.hub_quota_bytes,
                hub_group_bytes: cfg.hub_group_bytes,
                service_rate_factor: cfg.service_rate_factor,
                key_package_fetches: cfg.key_package_fetches_per_hour,
                send_queue_bytes: cfg.send_queue_bytes,
            },
            connections: connections.clone(),
        };
        let wake_rx = cfg.wake.map(|w| {
            let (w, rx) = Wakes::new(w, now_s());
            st.wakes = Some(w);
            rx
        });
        let restored = st.restore()?;
        st.seen.follow_new();
        if restored {
            let items: usize = st.owned.values().map(|o| o.mailbox.snapshot()["items"].as_array().map_or(0, Vec::len)).sum();
            let devices: usize = st.owned.values().map(|o| o.mailbox.devices().len()).sum();
            tracing::info!("restored state: {} owner(s), {items} items, {} hubbed groups, {devices} registered devices",
                st.owned.len(), st.hubs.len());
            st.advance_enrolments(0); // what came due while the service was down, before any device binds
        } else {
            for id in st.configured.clone() {
                st.ensure_owner(&id);
            }
        }
        Ok(MailboxServer { service: Arc::new(Mutex::new(st)), did, connections, wake_rx: Arc::new(std::sync::Mutex::new(wake_rx)) })
    }

    /// The service's DID: the `from` of its `hello`.
    pub fn did(&self) -> &str {
        &self.did
    }

    /// Run an admin command, as `dsip-mailbox admin <command>` does on the status port ([`ADMIN_COMMANDS`]): for a
    /// program that embeds the mailbox, such as a sign-up service issuing admission codes (`admission-new` with
    /// `spec` = `USES[:DAYS]`, spec-gap 185). `write` is the command's POST.
    pub async fn admin(&self, command: &str, args: &[(&str, &str)], write: bool) -> Value {
        let args = args.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect();
        let mut st = self.service.lock().await;
        admin::answer(&mut st, command, &args, write, now_s())
    }

    /// Run the service's clock: re-send unacknowledged fan-out (at once for what was queued before a restart),
    /// release idle enrolments, and retry blob replication. With [`MailboxConfig::wake`] it also starts sending wakes
    /// to gateways, each on its own task (W§5.2).
    pub fn spawn_tasks(&self) -> tokio::task::JoinHandle<()> {
        if let Some(mut rx) = self.wake_rx.lock().ok().and_then(|mut r| r.take()) {
            let service = self.service.clone();
            tokio::spawn(async move {
                while let Some(out) = rx.recv().await {
                    let Some(client) = service.lock().await.wakes.as_ref().map(|w| w.client.clone()) else { return };
                    let service = service.clone();
                    tokio::spawn(async move {
                        if let Some(reason) = dsip_transport::waker::send(&client, &out).await {
                            let mut st = service.lock().await;
                            let Service { wakes, key, .. } = &mut *st;
                            if let Some(w) = wakes.as_mut() {
                                w.answered(&out.device, &reason, key, now_s()); // W§4.3
                            }
                        }
                    });
                }
            });
        }
        let service = self.service.clone();
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(std::time::Duration::from_secs(RETRY_TICK_S));
            let mut restarted = true; // the first tick runs at once: re-send whatever was queued before we stopped
            loop {
                tick.tick().await;
                let mut st = service.lock().await;
                let now = now_s();
                st.catch_up(now);
                st.retry_fanout(&service, restarted);
                st.drop_old_trees(now);
                st.sweep(now);
                // Impl: they stay in the store until their copy ends one way or the other, so a restart does not forget them
                let due: Vec<(String, Value, i64)> =
                    st.replicate_later.iter().filter(|(_, (_, _, at))| *at <= now).map(|((o, _), (e, n, _))| (o.clone(), e.clone(), *n)).collect();
                for (owner, entry, _) in &due {
                    // not again while this one is under way
                    if let Some(r) = st.replicate_later.quietly(&(owner.clone(), s_of(&entry["sha256"]))) {
                        r.2 = now + blobs::COPY_MOST_S;
                    }
                }
                st.save(true);
                // W§4.5: the scheduled hints whose time has come
                let hints = st.wakes.as_mut().map(|w| w.due_hints(now)).unwrap_or_default();
                if !hints.is_empty() {
                    tokio::spawn(publish_scheduled(st.hints_nodes.clone(), st.ca.clone(), hints));
                }
                drop(st);
                for (owner, entry, attempt) in due {
                    let service = service.clone();
                    tokio::spawn(async move { blobs::replicate_blob(service, owner, entry, attempt).await });
                }
                restarted = false;
            }
        })
    }

    /// What `/status` answers, for a host that embeds the service.
    ///
    /// Spec: none (infrastructure).
    pub async fn status(&self) -> Value {
        status::status(&*self.service.lock().await, now_s(), true)
    }

    /// Serve `GET /status` and `GET /metrics` on `addr`, plain HTTP (keep it on loopback).
    pub fn spawn_status(&self, addr: SocketAddr) -> tokio::task::JoinHandle<()> {
        let service = self.service.clone();
        tokio::spawn(async move {
            if let Err(e) = dsip_transport::status::serve(addr, move |p| status::render(service.clone(), p)).await {
                tracing::warn!("status port {addr}: {e}");
            }
        })
    }

    /// Accept connections on `listener` for ever: TLS, then a WebSocket served as a connection or a blob request.
    pub async fn serve_tls(&self, listener: tokio::net::TcpListener, acceptor: tokio_rustls::TlsAcceptor) -> Result<()> {
        loop {
            // One connection that cannot be accepted (no descriptors left, a reset before accept) is not the listener's end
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
            let (acceptor, server) = (acceptor.clone(), self.clone());
            tokio::spawn(async move {
                match in_time(acceptor.accept(tcp)).await.and_then(|r| r) {
                    Ok(tls) => {
                        if let Err(e) = server.accept_at(tls, place).await {
                            tracing::info!("{peer}: {e}");
                        }
                    }
                    Err(e) => {
                        server.service.lock().await.stats.tls_failed();
                        tracing::info!("{peer}: TLS handshake failed: {e}");
                    }
                }
            });
        }
    }

    /// Serve one connection over `stream` (already through TLS, or an in-process pipe): a WebSocket until it closes,
    /// or one blob request.
    ///
    /// Impl: no address is known here, so of [`MailboxConfig::connections`] the total and the devices of an identity count.
    pub async fn accept<S: AsyncRead + AsyncWrite + Unpin>(&self, stream: S) -> Result<()> {
        let place = self.connections.enter(None).map_err(Error::LimitReached)?;
        self.accept_at(stream, place).await
    }

    async fn accept_at<S: AsyncRead + AsyncWrite + Unpin>(&self, stream: S, place: Place) -> Result<()> {
        match in_time(http::classify(stream)).await?? {
            http::First::WebSocket(stream) => serve(stream, self.service.clone(), place).await,
            http::First::Http(req) => blobs::blob_request(req, self.service.clone()).await,
        }
    }
}

/// `step` of a connection's opening, given the time a `hello` has (§13.2): a peer that opens one and says nothing is closed.
async fn in_time<T>(step: impl std::future::Future<Output = T>) -> std::io::Result<T> {
    tokio::time::timeout(Duration::from_secs(HELLO_TIMEOUT_S), step).await.map_err(|_| std::io::ErrorKind::TimedOut.into())
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn hex_sha256(bytes: &[u8]) -> String {
    use sha2::Digest as _;
    hex(&sha2::Sha256::digest(bytes))
}

/// One client connection: `hello`, then profile messages until it closes (M§4.3).
async fn serve<S: AsyncRead + AsyncWrite + Unpin>(tls: http::Prefixed<S>, service: Arc<Mutex<Service>>, mut place: Place) -> Result<()> {
    let mut ws = in_time(tokio_tungstenite::accept_async_with_config(tls, Some(dsip_transport::conn::ws_config()))).await??;
    let first = match tokio::time::timeout(std::time::Duration::from_secs(HELLO_TIMEOUT_S), ws.next()).await {
        Ok(Some(Ok(WsMessage::Text(t)))) => t.to_string(),
        _ => return Err(Error::NoHello),
    };
    fetch_documents(&service, &first, &mut Fetches::of_hello()).await;
    let served = service.lock().await.hello_served.clone();
    // §13.2 (spec-gap 219): a hello that names a server in `to` names this one (stage 7b), and it is for a URI this
    // mailbox serves. Either refusal is `transport.hello-rejected`, answered and closed as for any hello.
    let (_, verdict, st) = verify(&service, &first, true).await;
    let verdict = verdict.and_then(|inb| {
        // anything but a client hello is refused below as not a hello
        let client_hello = inb.msg_type() == "hello" && inb.payload().get("in_reply_to").is_none();
        if !client_hello || served.admits(inb.payload()) {
            Ok(inb)
        } else {
            Err(Rejection { code: "hello-uri-not-served".into(), reason: Some("transport.hello-rejected".into()) })
        }
    });
    let answered = {
        let mut st = st;
        match verdict {
            Ok(inb) if inb.msg_type() != "hello" => return Err(Error::NotHello(inb.msg_type().to_string())),
            Ok(inb) => {
                let (device, identity) = (inb.device().to_string(), inb.identity().to_string());
                let others = st.bound_as.iter().filter(|(d, of)| **of == identity && **d != device).count();
                match st.connections.one_more_device(others).and_then(|()| place.bind()) {
                    // Impl: when another connection ends is not known; a minute
                    Err(limit) => Err((st.hello_refused(&first, "transport.rate-limited", limit, Some(60)), Error::LimitReached(limit))),
                    Ok(()) => {
                        // §7.4 "Presented alongside" (2.0, spec-gap 232): the identity's revocations this hello presented
                        st.keep_presented(&inb.verified.revocations, &identity, now_s());
                        let id = inb.payload()["id"].as_str().unwrap_or("").to_string();
                        st.catch_up(now_s()); // a release that is due takes effect before the hello, which then does not name it
                        let release_at = st.enrolment.release_at(&identity);
                        let env = wire::service_hello(&st.key, &id, now_s(), st.hello_capabilities(&identity));
                        st.seen.insert(&id, now_s(), now_s());
                        Ok((device, identity, env, inb.verified.link_until, release_at, st.revocations.about_frame(&first)))
                    }
                }
            }
            Err(r) => {
                tracing::info!("hello rejected: {r}");
                Err((st.hello_refused(&first, "transport.hello-rejected", &r.code, None), Error::HelloRejected(r.to_string())))
            }
        }
    };
    let (device, identity, hello_env, until, release_at, revoked) = match answered {
        Ok(a) => a,
        Err((env, why)) => {
            let _ = tokio::time::timeout(CLOSE_WAIT, ws.send(WsMessage::Text(env.frame().into()))).await;
            return Err(why);
        }
    };
    in_time(ws.send(WsMessage::Text(hello_env.frame().into()))).await??;
    tracing::info!("bound {device} (for {identity})");

    let (tx, outgoing, liveness);
    {
        let mut st = service.lock().await;
        if st.revocations.about_frame(&first) != revoked {
            // revoked while its hello was answered (M§12.4): it is not bound. One the revocation is not about comes again
            drop(st);
            tracing::info!("{device} is not bound: a revocation came");
            let _ = tokio::time::timeout(CLOSE_WAIT, ws.close(None)).await;
            return Err(Error::HelloRejected("delegation-revoked".into()));
        }
        liveness = st.liveness;
        (tx, outgoing) = outbox(st.limits.send_queue_bytes);
        st.stats.bound();
        // The clocks move on ticks and frames: bring them to now before the hello, or it is stamped up to a tick early
        // and an enrolment can be released as idle before its retention has run (M§4.1). Before the binding is
        // recorded, so an enrolment that did run out closes only the bindings it had.
        st.catch_up(now_s());
        // §7.4, M§4.3 (2.0, spec-gap 234): the binding lasts as long as the delegation this hello presented; a later
        // hello of the device replaces the end with its own
        match until {
            Some(until) => st.hello_until.insert(device.clone(), until),
            None => st.hello_until.remove(&device),
        };
        st.bound_as.insert(device.clone(), identity.clone());
        if let Some(w) = st.wakes.as_mut() {
            w.delegation(&device, &identity, until); // W§4.3: a registration follows the delegation presented now
        }
        // A device may hold a second, short-lived connection beside its binding (a KeyPackage fetch at its own mailbox):
        // that connection gets its replies on itself and changes nothing about the binding, its live push included.
        let second = st.bound.get(&device).is_some_and(|t| !t.is_closed());
        if second {
            st.standby.insert(device.clone(), tx.clone());
            st.link(&identity, &device);
        } else {
            // Every binding can be pushed to (its replies, and an enrolment later on this connection); only a served
            // identity's device is registered (M§4.4).
            st.bound.insert(device.clone(), tx.clone());
            if let Some(w) = st.wakes.as_mut() {
                w.bound(&device, true); // W§5.1: no wake while bound; the binding restarts the coalescing
            }
            if st.serves(&identity) {
                // M§4.4: a verified hello keeps the identity's device registered, and its enrolment alive (M§4.1)
                st.enrolment.later().hello(&identity);
                // M§5.4: live push belongs to a connection. A new binding starts not live, whatever an earlier
                // connection of this device asked for, until it syncs live; otherwise a push could jump its cursor past
                // items stored while it was away, which it would then never sync.
                st.ensure_owner(&identity).mailbox.quietly().step(&json!({"unbind": {"device": device}}));
                // The owner's registered devices are the ones that have bound (M§4.4), including before a restart.
                st.register(&identity, &device);
            }
        }
        if st.enrolment.release_at(&identity) != release_at {
            // M§4.3 (2.0, spec-gap 237): asked for, or cancelled, since the hello was made: the next one says so
            tx.close();
        }
        st.persist();
    }

    // What waits is written while what comes is read, so that a far end which takes nothing is noticed, and each write has a
    // deadline of its own. The binding ends however the connection does (a clean close, a send error, a dropped socket), so
    // the cleanup below always runs.
    let (mut sink, mut stream) = ws.split();
    let ping = tokio::sync::Notify::new();
    let write = async {
        loop {
            let message = tokio::select! {
                biased;
                _ = ping.notified() => WsMessage::Ping(Vec::new().into()),
                next = outgoing.next() => match next {
                    Some(frame) => WsMessage::Text(frame.into()),
                    // the binding was ended (M§12.4, spec-gap 57): what waited is written, close cleanly
                    None => return Ok(true),
                },
            };
            let len = message.len();
            // Impl: the deadline is §13.2's 90 s of silence: a connection that takes nothing for so long is as dead
            match tokio::time::timeout(liveness.dead_after, sink.send(message)).await {
                Ok(sent) => sent?,
                Err(_) => return Err(Error::NotRead),
            }
            outgoing.written(len);
        }
    };
    let read = async {
        // §13.2: a connection silent for 30 s is pinged; one from which nothing comes for 90 s, not even a Pong, is
        // closed. Without it the binding of a device that vanished without closing stays for ever: it is pushed to and
        // never woken (W§5.1: no wake while bound), and a later connection of the device ends as its standby.
        let mut live = Liveness::new(liveness);
        let mut fetches = Fetches::of_connection();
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
                            tracing::info!("{device}: silent for {} s: closed (§13.2)", liveness.dead_after.as_secs());
                            return Ok(false);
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
                    // M§14.3: past its rate the connection is read no faster than the rate ([`MailboxConfig::rates`])
                    loop {
                        let wait = service.lock().await.frame_wait(&device, &identity);
                        if wait == 0 {
                            break;
                        }
                        tokio::time::sleep(Duration::from_secs(wait.max(1) as u64)).await;
                    }
                    live.heard(); // the time it was made to wait is not its silence
                    if is_live_sync(&t) {
                        take_binding(&service, &device, &tx).await;
                    }
                    tx.answering();
                    tx.answer(handle(&service, t.to_string(), &device, &identity, &mut fetches).await);
                }
                Some(Ok(WsMessage::Close(_))) | None => return Ok(false),
                Some(Ok(_)) => {}
                Some(Err(e)) => return Err(e.into()),
            }
        }
    };
    let result: Result<bool> = tokio::select! {
        end = write => end,
        end = read => end,
        _ = outgoing.over() => Err(Error::NotRead),
    };
    // when too much waits there is nothing more to write either, and the writer may be the one to notice
    let result = if tx.not_read() { Err(Error::NotRead) } else { result };
    drop(outgoing); // nothing more is sent to it
    let mut st = service.lock().await;
    if matches!(result, Err(Error::NotRead)) {
        tracing::info!("{device}: what is sent to it is not read: closed");
        st.stats.cut_off();
    }
    if st.standby.get(&device).is_some_and(|t| t.same(&tx)) {
        st.standby.remove(&device); // a second connection ending changes nothing about the binding
    } else if st.bound.get(&device).is_some_and(|t| t.same(&tx)) {
        st.bound.remove(&device);
        if let Some(o) = st.owned.get_mut(&identity) {
            o.mailbox.quietly().step(&json!({"unbind": {"device": device}}));
        }
        tracing::info!("unbound {device}");
        // a connection that arrived while this one was still open becomes the binding: not live until it syncs (M§5.4)
        if let Some(next) = st.standby.remove(&device).filter(|t| !t.is_closed()) {
            st.bound.insert(device.clone(), next);
            tracing::info!("bound {device} again on its later connection");
        } else if let Some(w) = st.wakes.as_mut() {
            w.bound(&device, false);
        }
    }
    if !st.bound.contains_key(&device) && !st.standby.contains_key(&device) {
        st.hello_until.remove(&device); // no connection of the device is left to close
        st.bound_as.remove(&device);
    }
    drop(st);
    if result? {
        let _ = tokio::time::timeout(CLOSE_WAIT, sink.close()).await;
    }
    Ok(())
}

/// How long the far end may take over a refusal or a Close frame before the connection is dropped.
const CLOSE_WAIT: Duration = Duration::from_secs(5);

/// Verify `frame`, with `to_us` as one this service must be the receiver of: one addressed to another is then `misdirected`
/// (stage 7b), after its signer is bound and before the replay stages. Not for what the service routes (a `deposit` for
/// another hub, M§5.2). With the verdict, the documents it was reached with, and the service, locked since: who acts on
/// the verdict does so before anything can come that would change it, or looks at the revocations again.
///
/// Spec: §10.2 ("Addressed to the receiver").
/// Impl: the service is not locked meanwhile, so what the verdict rests on is looked at again after: a frame whose id was
/// seen, or whose sender was revoked, in between is judged again.
async fn verify<'a>(service: &'a Arc<Mutex<Service>>, frame: &str, to_us: bool) -> (Documents, std::result::Result<Inbound, Rejection>, MutexGuard<'a, Service>) {
    let env = Envelope::from_frame(frame).ok();
    let (resolver, first) = {
        let st = service.lock().await;
        (st.resolver(), st.judging(env.as_ref()))
    };
    let mut verdict = first.judge(frame, &resolver, to_us);
    let mut st = service.lock().await;
    let now = st.judging(env.as_ref());
    if now != first {
        verdict = now.judge(frame, &resolver, to_us);
    }
    if let Ok(inb) = &verdict {
        // seen from now on: the same frame on another connection is a duplicate
        st.seen.insert(inb.payload()["id"].as_str().unwrap_or(""), now_s(), now_s());
    }
    (resolver, verdict, st)
}

/// What a frame is judged with, besides the documents, taken out of the service so that it is not locked meanwhile.
struct Judging {
    me: String,
    /// The frame's id, when it was seen.
    seen: std::collections::HashSet<String>,
    /// Those held of the subjects its delegations name.
    revocations: Vec<Envelope>,
    supported: Supported,
    delegation_lifetime: LifetimePolicy,
}

impl PartialEq for Judging {
    /// The rest does not change while the service runs.
    fn eq(&self, other: &Judging) -> bool {
        (&self.seen, &self.revocations) == (&other.seen, &other.revocations)
    }
}

impl Judging {
    fn judge(&self, frame: &str, resolver: &Documents, to_us: bool) -> std::result::Result<Inbound, Rejection> {
        let mut ctx = Context::new(now_s(), resolver);
        ctx.seen_ids = self.seen.clone();
        ctx.revocations = self.revocations.clone();
        ctx.supported = self.supported.clone();
        ctx.delegation_lifetime = self.delegation_lifetime.clone();
        verify_frame(frame, &if to_us { ctx.addressed_as([self.me.clone()]) } else { ctx })
    }
}

impl Service {
    fn judging(&self, env: Option<&Envelope>) -> Judging {
        let documents = Documents { files: Arc::default(), web: None };
        let ctx = self.ctx(&documents, env.as_slice());
        Judging { me: self.key.did(), seen: ctx.seen_ids, revocations: ctx.revocations, supported: ctx.supported, delegation_lifetime: ctx.delegation_lifetime }
    }

    /// The identity a verified message acts for.
    ///
    /// Spec: §13.2: a device acts for the identity it bound as, not for the DID that signs each envelope (a profile message's
    /// `from` is the device, M§5.1). A deposit forwarded by a mailbox is signed by a device that did not bind here: it acts
    /// for the identity its header delegation proves (M§5.1, M§5.2).
    fn acting_identity(&self, inb: &Inbound, frame: &str, hello_device: &str, bound_identity: &str, resolver: &Documents) -> String {
        if inb.device() == hello_device {
            return bound_identity.to_string();
        }
        let env = Envelope::from_frame(frame).ok();
        delegated_identity(&inb.verified, &self.ctx(resolver, env.as_ref().as_slice())).unwrap_or_else(|| inb.device().to_string())
    }

    /// Whom a group `identity` brings here would be hosted for, or the reason and the detail it is refused with. `moves` when
    /// it moves here (`handover_seq`), and `members` has its identities once they are known.
    ///
    /// Spec: M§7.4 (any member may move a group to another hub).
    /// Impl: with [`HubFor::Served`], of what others bring only a group that moves here and has a member served here, since
    /// a refusal then leaves the group with no hub. Such groups have a count and a quota beside that member's own, which
    /// others so cannot use up. `policy.blocked` for a group this hub is not for: `mailbox.unknown-group` would say the hub
    /// does not know it yet, and a client goes on trying (M§7.4).
    fn hosts_for(&self, identity: &str, moves: bool, members: Option<&Value>) -> std::result::Result<String, (&'static str, &'static str)> {
        let owner = if self.serves(identity) || self.limits.hub_for == HubFor::Any {
            identity.to_string()
        } else {
            let mut of = members.and_then(Value::as_object).into_iter().flatten().map(|(m, _)| m);
            match of.find(|m| self.serves(m)) {
                Some(member) if moves => format!("moved here for {member}"),
                None if moves && members.is_none() => return Ok(String::new()),
                _ => return Err(("policy.blocked", "this hub is for groups of the identities it serves")),
            }
        };
        // Impl: a group that is over is no conversation any more and does not count; what the hub remembers of it stays
        // (M§7.4, M§9.3), so there is a number of those too, ten times the other
        let used = self.hosting.used(&owner);
        if self.limits.hub_groups > 0 && (used.groups >= self.limits.hub_groups || used.over >= self.limits.hub_groups.saturating_mul(10)) {
            return Err(("mailbox.quota-exceeded", "as many groups as this hub has for one identity"));
        }
        Ok(owner)
    }

    /// Whether a payload of `size` bytes may wait in `group`, beside those that do.
    fn may_wait(&self, group: &str, class: &str, size: i64) -> bool {
        // a commit has an eighth more: it is what removes the member the rest waits for
        let of = |bound: i64| if class == "handshake" { bound.saturating_add(bound / 8) } else { bound };
        let (one, all) = (of(self.limits.hub_group_bytes), of(self.limits.hub_quota_bytes));
        let owner = self.hosting.groups.get(group).and_then(|h| h.owner.as_deref());
        (one <= 0 || self.hosting.group_bytes(group) + size <= one)
            && (all <= 0 || owner.is_none_or(|o| self.hosting.used(o).bytes + size <= all))
    }

    /// A signed refusal of the hello in `frame`, answered like the service's own hello (core version block), so the client
    /// can read why (§13.2).
    fn hello_refused(&self, frame: &str, reason: &str, detail: &str, retry_after: Option<i64>) -> Envelope {
        let now = now_s();
        // Addressed from the rejected hello's own (unverified) fields: it is only ever sent back on this socket.
        let claimed = Envelope::from_frame(frame).ok().and_then(|e| wire::payload_of(&e)).unwrap_or_default();
        let mut body = json!({"dsip": {"core": "2.0", "min_core": "2.0", "profiles": [], "extensions": [], "critical": []},
            "type": "error", "id": wire::new_id(now), "from": self.key.did(), "to": claimed["from"],
            "reason": reason, "detail": detail, "issued_at": now, "expires_at": now + wire::TTL_S});
        if let Some(h) = claimed["id"].as_str() {
            body["in_reply_to"] = json!(h);
        }
        if let Some(s) = retry_after {
            body["retry_after"] = json!(s);
        }
        envelope::sign(&body, &self.key, &self.key.kid())
    }

    /// Seconds until the next frame of a connection is dealt with; 0: now, and it is counted.
    ///
    /// Spec: M§14.3. Impl: a hub sends what many people say, so one whose groups an identity here has joined may send
    /// [`MailboxConfig::service_rate_factor`] devices' worth. A service is a DID that bound as itself, and so is anyone who
    /// makes one: that no identity here knows it is looked at only when it is over a device's limit. So may another mailbox
    /// that forwards the deposits of members of a group hubbed here (M§5.2): each of those counts for its member already.
    fn frame_wait(&mut self, device: &str, identity: &str) -> i64 {
        let wait = match self.rate(device, identity) {
            Rate::Within => return 0,
            Rate::Over(wait) => wait,
            Rate::FarOver => 1,
        };
        let hub = identity == device
            && (self.carriers.contains_key(device) || self.hub_refs.values().any(|of| of.values().any(|h| h["did"] == device)));
        let most = self.rates.limits().envelopes_per_minute.saturating_mul(self.limits.service_rate_factor);
        if !hub {
            return wait;
        }
        self.rates.one_more(&format!("hub:{device}"), most, Duration::from_secs(60), tokio::time::Instant::now())
    }

    /// One more first-contact deposit that `identity` brings of another: 0, or the seconds until there is room for it.
    /// Spec: M§14.3 (deposits are limited per sending identity).
    fn carries_one_more(&mut self, identity: &str) -> i64 {
        self.rates.one_more(&format!("carried:{identity}"), CARRIED_PER_HOUR, Duration::from_secs(3600), tokio::time::Instant::now())
    }

    /// Forget what is no longer of use: endpoints that lapsed, connections that ended, welcomes nobody waits for.
    fn sweep(&mut self, now: i64) {
        self.hinted.retain(|_, (_, _, until)| *until > now);
        self.carriers.retain(|_, until| *until > now);
        self.peers.retain(|_, p| !p.tx.is_closed());
        let hubs = &self.hubs;
        self.welcomes_sent.retain(|_, (group, identity, seq)| hubs.get(group).is_some_and(|h| h.welcome_waits(identity, *seq)));
    }

    /// The machine of `recipient`, or for one not served here the one that answers in its place: it holds nothing for
    /// them, and what they ask changes nothing in it.
    fn step(&mut self, recipient: &str, event: &Value) -> Vec<Value> {
        match self.owned.get_mut(recipient) {
            Some(o) => o.mailbox.step(event),
            None => self.drop_box.quietly().step(event),
        }
    }

    /// The hub endpoint a welcome that `owner` accepted names: taken when the group is registered with that hub and none is
    /// known for it.
    ///
    /// Spec: M§6.6, M§7.4. Impl: whoever may add the owner to a group can send a welcome for one it is in already, so a
    /// welcome changes no endpoint. A new hub, or a new address of the same one, comes from the owner's devices, which have
    /// it from the group itself (`mailbox-config`).
    fn set_hub_ref_of_welcome(&mut self, owner: &str, group: &str, hub: &Value) {
        let registered = self.owned.get(owner).and_then(|o| o.mailbox.hub_of(group));
        let known = self.hub_refs.get(owner).and_then(|of| of.get(group)).and_then(|h| h["did"].as_str());
        if registered.is_some() && hub["did"].as_str() == registered && known != registered {
            self.set_hub_ref(owner, group, hub.clone());
        }
    }

    /// `device`'s message `id` is refused, since what it changed could not be saved; it may be sent again (M§9.3).
    fn not_saved(&self, device: &str, id: &str, now: i64) -> Out {
        tracing::warn!("refusing {id} of {device}: what it changes could not be saved");
        let fields = json!({"reason": "mailbox.quota-exceeded", "in_reply_to": id, "retry_after": SAVE_RETRY_AFTER_S});
        Out::Device(device.to_string(), wire::message(&self.key, "error", device, now, wire::TTL_S, fields))
    }

    /// The hub endpoints `owner` registered: `group`'s is `hub` from now on. Those of groups it left go.
    fn set_hub_ref(&mut self, owner: &str, group: &str, hub: Value) {
        let Some(o) = self.owned.get(owner) else { return };
        let mut refs = self.hub_refs.get(owner).cloned().unwrap_or_default();
        refs.retain(|g, _| o.mailbox.hub_of(g).is_some());
        if o.mailbox.hub_of(group).is_some() {
            refs.insert(group.to_string(), hub);
        }
        self.hub_refs.insert(owner.to_string(), refs);
    }
}

/// Whether a frame is a `sync` asking for live push (M§5.4). Only the shape is read here; `handle` verifies it.
fn is_live_sync(frame: &str) -> bool {
    Envelope::from_frame(frame).ok().and_then(|e| wire::payload_of(&e)).is_some_and(|p| p["type"] == "sync" && p["live"] == json!(true))
}

/// The connection that syncs live is the device's binding (M§5.4: live push belongs to a connection). A second
/// connection that does so (the device reloaded while its old connection was still closing) takes the binding at
/// once, and the old one becomes the standby, whose end changes nothing. A short-lived second connection that never
/// syncs (a KeyPackage fetch at its own mailbox) stays a standby. Without this, the old connection's end would mark
/// the device not live and hand the binding to a connection that had already synced, which would never be pushed to.
async fn take_binding(service: &Arc<Mutex<Service>>, device: &str, tx: &Outbox) {
    let mut st = service.lock().await;
    if !st.standby.get(device).is_some_and(|t| t.same(tx)) {
        return;
    }
    st.standby.remove(device);
    if let Some(old) = st.bound.insert(device.to_string(), tx.clone()).filter(|t| !t.is_closed()) {
        st.standby.insert(device.to_string(), old);
    }
    tracing::info!("bound {device} on its later connection, which synced live");
}

/// Verify one frame and run it through the state machines; returns frames for this connection.
async fn handle(service: &Arc<Mutex<Service>>, frame: String, sender: &str, bound_identity: &str, fetches: &mut Fetches) -> Vec<String> {
    fetch_documents(service, &frame, fetches).await;
    let now = now_s();
    let claimed = claimed_type(&frame);
    if matches!(claimed.as_deref(), Some("wake-register" | "hint-schedule")) {
        let mut st = service.lock().await;
        if st.wakes.is_some() {
            st.catch_up(now);
            let resolver = st.resolver();
            let replies = match claimed.as_deref() {
                Some("wake-register") => st.wake_register(&frame, sender, bound_identity, &resolver, now),
                _ => st.hint_schedule(&frame, sender, bound_identity, &resolver, now),
            };
            st.persist();
            return replies;
        }
    }
    // §10.2 (stage 7b): every message this service acts on is addressed to it. A `deposit` may be for another service, the
    // group's hub, to which this one forwards it unchanged (M§5.2): it is routed, and `dispatch` acts on a deposit only when
    // it is addressed here. The type is read before verification to choose, and it is the verified payload's own.
    let (resolver, verdict, mut st) = verify(service, &frame, claimed.as_deref() != Some("deposit")).await;
    st.catch_up(now);
    let inb = match verdict {
        Ok(i) => i,
        Err(r) => {
            tracing::info!("refused frame from {sender}: {r}");
            st.stats.refused(r.token(), &r.code);
            // a refusal that follows the signer's binding (stage 7b) names what it answers
            // Impl (DSIP spec-gap 227): so does one for size, which the message check makes of a frame whose
            // signature verified; a hub can only drop a fan-out it was told was refused (M§6.5 rule 5)
            // and so does the refusal of a hello said again (§13.2): the binding it would have replaced stays
            let again = claimed.as_deref() == Some("hello");
            let answers = (again || matches!(r.code.as_str(), "misdirected" | "object-too-large" | "deposit-too-large")).then(|| claimed_id(&frame)).flatten();
            let env = wire::error(&st.key, sender, now, answers.as_deref(), r.token(), Some(&r.code));
            return vec![env.frame()];
        }
    };
    let identity = st.acting_identity(&inb, &frame, sender, bound_identity, &resolver);
    if inb.device() != sender {
        // M§14.3: a deposit another mailbox forwarded for a member counts for that member, wherever it comes from
        let wait = match st.rate(inb.device(), &identity) {
            Rate::Within => 0,
            Rate::Over(wait) => wait,
            Rate::FarOver => 60,
        };
        if wait > 0 {
            tracing::info!("{} of {identity} sends too much through {sender}: refused", inb.device());
            // Impl: `transport.rate-limited` would say it better, and a device takes that as final and gives its message up;
            // this one it keeps and deposits again (M§9.3), as when its hub has no room
            st.stats.refused("mailbox.quota-exceeded", "");
            let fields = json!({"reason": "mailbox.quota-exceeded", "in_reply_to": inb.payload()["id"], "retry_after": wait,
                "detail": "sent too fast"});
            return vec![wire::message(&st.key, "error", inb.device(), now, wire::TTL_S, fields).frame()];
        }
        if inb.payload()["group"].as_str().and_then(|g| st.hubs.get(g)).is_some_and(|h| h.is_member(&identity, inb.device())) {
            st.carriers.insert(sender.to_string(), now + CARRIER_S);
        }
    }
    if let Some(blob) = tree_to_fetch(&st, &inb, &identity) {
        // M§6.4 (spec-gap 209): a GroupInfo for this hub came without its tree, which is not a blob held here. It is
        // fetched with the service unlocked, and kept for the dispatch below.
        let (client, places, max) = (blobs::client(st.ca.as_deref(), st.addresses), st.blobs.places.clone(), st.max_blob_bytes);
        let revoked = st.revocations.about_frame(&frame);
        drop(st);
        let fetched = match client {
            Some(client) => blobs::fetch_tree(&client, &places, &blob, max).await,
            None => None,
        };
        st = service.lock().await;
        if st.revocations.about_frame(&frame) != revoked {
            // it was verified before the fetch: revoked since, it does nothing here (M§12.4)
            st.stats.refused("policy.blocked", "delegation-revoked");
            return vec![wire::error(&st.key, inb.device(), now, inb.payload()["id"].as_str(), "policy.blocked", None).frame()];
        }
        if let Some(tree) = fetched {
            st.trees.insert(s_of(&blob["sha256"]), tree);
        }
    }
    let signer = inb.device().to_string();
    // §7.4 "Presented alongside" (2.0, spec-gap 232): what the frame's header presented, it was verified with
    st.keep_presented(&inb.verified.revocations, inb.identity(), now);
    st.stats.frame_in(inb.payload()["type"].as_str().unwrap_or(""));
    let mut outs = dispatch(service, &mut st, &inb, &frame, sender, bound_identity, identity.clone(), &resolver, now);
    if inb.msg_type() == "mailbox-config" && !st.persist() {
        // Impl: what it said stays in force, a revocation above all, and is written with the next save that succeeds. Said
        // again it changes nothing more, and is accepted once it is written
        let id = inb.payload()["id"].as_str().unwrap_or("");
        let accepts = |e: &Envelope| wire::payload_of(e).is_some_and(|p| p["type"] == "accepted" && p["in_reply_to"] == id);
        for out in &mut outs {
            if matches!(out, Out::Device(to, e) if *to == signer && accepts(e)) {
                *out = st.not_saved(&signer, id, now);
            }
        }
    }
    let sha = inb.payload()["ratchet_tree_blob"]["sha256"].as_str().filter(|s| is_sha256(s));
    if let Some(sha) = sha {
        st.trees.remove(sha); // one fetched for this deposit, if its dispatch did not come to use it
    }
    let envs: Vec<&Envelope> = outs.iter().map(|o| match o { Out::Device(_, e) | Out::Identity(_, e) => e }).collect();
    let refused = st.stats.refusals_in(&envs);
    if let Some(sha) = sha.filter(|_| !refused) {
        // M§8.4 (2.0, spec-gap 211): a tree is kept for `blob_retention_s` from the last deposit that named it. Whose word
        // it is: the identity that deposits, or the one served here that an item naming it is now stored for
        st.blobs.named_as_tree(sha, &identity, now);
        if let Some(recipient) = inb.payload()["recipient"].as_str() {
            st.blobs.named_as_tree(sha, recipient, now);
        }
    }
    let mut replies = vec![];
    for out in outs {
        match out {
            Out::Device(to, env) => {
                // A forwarded deposit's signer is not bound here: its answer returns on this connection (M§5.2).
                if to == sender || to == signer {
                    replies.push(env.frame());
                } else if let Some(tx) = st.bound.get(&to) {
                    tx.send(env.frame());
                }
            }
            Out::Identity(identity, env) => federate(service, &mut st, &identity, env),
        }
    }
    for (owner, entry) in std::mem::take(&mut st.replicate) {
        let service = service.clone();
        tokio::spawn(async move { blobs::replicate_blob(service, owner, entry, 1).await });
    }
    st.persist();
    replies
}

/// A blob name is a lowercase hex SHA-256 (M§5.6).
fn is_sha256(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Whether `bytes` are the blob a `{uri, sha256, size}` reference names.
fn is_blob(blob: &Value, bytes: &[u8]) -> bool {
    blob["size"].as_u64() == Some(bytes.len() as u64) && blob["sha256"].as_str() == Some(hex_sha256(bytes).as_str())
}

/// The ratchet tree a `ratchet_tree_blob` names, when it is a blob this mailbox holds: read and checked.
fn stored_tree(st: &Service, blob: &Value) -> Option<Vec<u8>> {
    let sha = blob["sha256"].as_str().filter(|s| is_sha256(s))?;
    std::fs::read(st.blobs.path(sha)).ok().filter(|bytes| is_blob(blob, bytes))
}

/// The `ratchet_tree_blob` of a `group-info` deposit for this hub whose GroupInfo carries no tree and whose blob is
/// not held here: it has to be fetched before the deposit is dispatched.
///
/// Spec: M§6.4 (2.0, spec-gap 209), M§6.5 rule 6.
/// Impl: nor is it fetched for a deposit the hub will refuse whatever the tree says: of a device that has no leaf in the
/// group, or of a group it would not host.
fn tree_to_fetch(st: &Service, inb: &Inbound, identity: &str) -> Option<Value> {
    let p = inb.payload();
    if p["type"] != "deposit" || p["class"] != "group-info" || p["to"].as_str() != Some(st.key.did().as_str()) {
        return None;
    }
    let blob = p.get("ratchet_tree_blob").filter(|b| b.is_object() && b["sha256"].as_str().is_some_and(is_sha256))?;
    let bytes = p["mls"].as_str().and_then(dsip_core::b64::decode)?;
    if dsip_mls::group_info_has_tree(&bytes) != Some(false) || blob["size"].as_i64().is_none_or(|s| s > st.max_blob_bytes) {
        return None;
    }
    let group = p["group"].as_str().unwrap_or("");
    let may = match st.hubs.get(group) {
        Some(h) => h.is_moved() || h.is_member(identity, inb.device()),
        None => st.hosts_for(identity, p["handover_seq"].is_i64(), None).is_ok(),
    };
    if !may || stored_tree(st, blob).is_some() {
        return None;
    }
    Some(blob.clone())
}

/// The ratchet tree for a `group-info` deposit that names one (M§6.4): the one fetched for it, a blob held here, or
/// the tree of the view this hub already keeps of the group when that is the tree the reference names.
///
/// Impl: the profile names only the `uri`; a tree this mailbox can already prove is the one named saves the fetch
/// (spec-gap 209).
fn deposited_tree(st: &mut Service, p: &Value, group: &str) -> Option<Vec<u8>> {
    let blob = p.get("ratchet_tree_blob").filter(|b| b.is_object())?;
    let fetched = blob["sha256"].as_str().and_then(|sha| st.trees.remove(sha));
    fetched
        .or_else(|| stored_tree(st, blob))
        .or_else(|| st.views.get(group).and_then(|v| v.ratchet_tree().ok()).filter(|t| is_blob(blob, t)))
}

/// Route one verified message to the right state machine (M§5, M§6.5, M§6.6).
#[allow(clippy::too_many_arguments)]
fn dispatch(
    service: &Arc<Mutex<Service>>,
    st: &mut Service,
    inb: &crate::verify::Inbound,
    frame: &str,
    hello_device: &str,
    bound_identity: &str,
    identity: String, // it acts for: [`Service::acting_identity`]
    resolver: &Documents,
    now: i64,
) -> Vec<Out> {
    let p = inb.payload().clone();
    let device = inb.device().to_string();
    let id = p["id"].as_str().unwrap_or("").to_string();
    match inb.msg_type() {
        "deposit" => {
            let class = p["class"].as_str().unwrap_or("");
            let group = p["group"].as_str().unwrap_or("").to_string();
            let mut item = Item::from_deposit(&p, &device, now);
            // §10.2: this service acts on a deposit addressed to it. One addressed to another service is not its to
            // act on, whatever it carries: it is forwarded to that service, the group's hub, or refused (M§5.2).
            let here = p["to"].as_str() == Some(st.key.did().as_str());
            if here && matches!(class, "introduction" | "grant") {
                // First contact (M§14.1, spec-gap 54): a signed introduction or grant for an identity, under §19.4's rules.
                let ctx = st.ctx_of_credential(resolver, p["envelope"].as_str().unwrap_or(""));
                let Carried { sender, to, expires_at, grant } = match first_contact_envelope(class, p["envelope"].as_str().unwrap_or(""), &ctx) {
                    Ok(v) => v,
                    Err(why) => {
                        tracing::info!("{class} refused: {why}");
                        return vec![Out::Device(device.clone(), wire::error(&st.key, &device, now, Some(&id), "policy.blocked", Some(&why)))];
                    }
                };
                if to != p["recipient"].as_str().unwrap_or("") {
                    return vec![Out::Device(device.clone(), wire::error(&st.key, &device, now, Some(&id), "policy.blocked", Some("recipient is not the envelope's to")))];
                }
                let to = st.inbox_of(&to);
                item.expires_at = Some(expires_at);
                // Impl (DSIP spec-gap 240): `token` is never set. An introduction with a `contact_token` its recipient
                // issued is outside the inbox's bounds where the holder can tell that the token is valid (§19.4), and
                // nothing tells this service: tokens are kept by the endpoint that issues them, and no `mailbox-config`
                // member lists them. One that bears a token is counted like any other.
                let mut event = json!({"first_contact": {"id": id, "from": device, "sender_identity": sender, "recipient": to,
                    "kind": class, "expires_at": expires_at, "size": item.stored_bytes()}});
                if let Some((grant, session)) = grant {
                    // M§5.7 (2.0, spec-gap 241): the grant's own id, not the deposit's, is what the next grant names
                    event["first_contact"]["grant"] = json!(grant);
                    event["first_contact"]["session"] = json!(session);
                }
                // §19.4: the sender's budget is the service's, whoever the recipient is (an introduction for an identity
                // not served here costs the same as one held): the drop box counts every first-contact deposit by its
                // sender and refuses `policy.rate-limited` first; the recipient's own machine then holds what it accepts.
                // That budget is the sender's own limit, so it is answered, and says nothing of any recipient. Nothing
                // is answered for the recipient's inbox, where the oldest held gives way (2.0, spec-gap 240): its row
                // goes in the transaction that writes the new one's ([`Service::persist`]).
                //
                // M§14.1 (spec-gaps 81, 239): a grant that answers an introduction the recipient listed, from the
                // identity it was sent to when the entry names one, is the reply the owner asked for: it is not
                // counted and not limited, here or at the owner's machine, which consumes the entry. So is a grant that
                // follows one the recipient holds, from the identity that issued it (2.0, spec-gap 241): its own id
                // takes the entry's place, in the owner's state, which is saved in one transaction with the item.
                let (solicited, answers) = st.owned.get(&to).map_or((false, false), |o| {
                    (o.mailbox.solicited(&event["first_contact"]), o.mailbox.answers_introduction(&event["first_contact"]))
                });
                let wait = if solicited || sender == identity || sender == device { 0 } else { st.carries_one_more(&identity) };
                if wait > 0 {
                    tracing::info!("{class} from {sender} refused: {identity} brings too many of others");
                    let fields = json!({"reason": "transport.rate-limited", "in_reply_to": id, "retry_after": wait});
                    return vec![Out::Device(device.clone(), wire::message(&st.key, "error", &device, now, wire::TTL_S, fields))];
                }
                let before = st.owned.get(&to).map(|o| Mailbox::clone(&o.mailbox));
                let gate = if solicited { vec![] } else { st.count_first_contact(&event) };
                let mut emissions = if gate.iter().any(|e| e.get("error").is_some()) || !st.serves(&to) {
                    gate
                } else {
                    st.step(&to, &event)
                };
                for e in &emissions {
                    match (e.get("accepted"), e.get("error")) {
                        (Some(a), _) if a.get("cursor").is_some() => tracing::info!("held {class} from {sender} for {to}"),
                        (Some(_), _) => tracing::info!("{class} from {sender} for {to} accepted, not held"),
                        (_, Some(err)) => tracing::info!("{class} from {sender} refused: {}", err["reason"]),
                        _ => {}
                    }
                }
                emissions = st.commit_first_contact(&to, &sender, !solicited, before, emissions, item, answers);
                // Spec: M§14.1 (2.0, spec-gap 240) — "the `accepted` that answers a first-contact deposit carries no
                // `cursor`, whether or not the deposit is held: a cursor would tell the two apart, and counts what the
                // owner receives". The machine's emission has one, for what is held.
                for a in emissions.iter_mut().filter_map(|e| e.get_mut("accepted")).filter_map(Value::as_object_mut) {
                    a.remove("cursor");
                }
                return st.mailbox_out(&to, emissions, now);
            }
            let recipient = s_of(&p["recipient"]);
            if here && class == "welcome" && st.serves(&recipient) {
                // M§14.2: the deposit carries a grant from each identity it adds; the one for this mailbox is its owner's
                let grant = p["grants"].as_array().into_iter().flatten().filter_map(Value::as_str)
                    .filter_map(|g| grant_payload(g, &st.ctx_of_credential(resolver, g))).find(|g| g["from"] == recipient.as_str()).unwrap_or(Value::Null);
                // spec-gap 66: the welcome's own bytes tell a retried delivery from a new invitation
                let w_digest = p["mls"].as_str().and_then(dsip_core::b64::decode).map(|b| digest(&b));
                let mut w = json!({"id": id, "from": device, "adder_identity": identity,
                    "recipient": recipient, "group": group, "hub": p["hub"]["did"], "grant": grant,
                    "successor_of": p["successor_of"], "digest": w_digest, "size": item.stored_bytes()});
                // A service-signed welcome (no delegation) came from a hub: only `origin` names the adder (M§14.2).
                if device == hello_device && bound_identity == device {
                    w["via_hub"] = json!(true);
                    w["issued_at"] = p["issued_at"].clone();
                    w.as_object_mut().expect("object").remove("adder_identity");
                    if let Some(o) = p["origin"].as_str().and_then(|o| origin_of(o, &group, p["mls"].as_str().unwrap_or(""), &st.ctx_of_credential(resolver, o))) {
                        w["origin"] = o;
                    }
                }
                let before = Mailbox::clone(&st.ensure_owner(&recipient).mailbox);
                let emissions = st.step(&recipient, &json!({"welcome": w}));
                if let Some(e) = emissions.iter().find_map(|e| e.get("error")) {
                    tracing::info!("welcome for {group} refused: {} (origin {})", e["reason"], w.get("origin").is_some());
                }
                let emissions = st.commit(&recipient, before, emissions, item);
                if emissions.iter().any(|e| e.get("accepted").is_some()) {
                    st.set_hub_ref_of_welcome(&recipient, &group, &p["hub"]);
                }
                return st.mailbox_out(&recipient, emissions, now);
            }
            if here && class == "archive" {
                // The owner is the depositing device's identity.
                let owner = identity.clone();
                if !st.serves(&owner) {
                    return vec![Out::Device(device.clone(), wire::error(&st.key, &device, now, Some(&id), "mailbox.not-served", None))];
                }
                let event = json!({"archive": {"id": id, "device": device, "ref_group": p["ref_group"], "ref_seq": p["ref_seq"],
                    "size": item.stored_bytes()}});
                let before = Mailbox::clone(&st.ensure_owner(&owner).mailbox);
                let emissions = st.step(&owner, &event);
                let emissions = st.commit(&owner, before, emissions, item);
                return st.mailbox_out(&owner, emissions, now);
            }
            if here && st.serves(&recipient) {
                // Fan-out from another hub for one of our owners.
                let event = json!({"hub_deposit": {"id": id, "from": identity, "recipient": recipient,
                    "group": group, "seq": p["seq"], "class": class, "expires_at": p["expires_at"], "size": item.stored_bytes()}});
                let before = Mailbox::clone(&st.ensure_owner(&recipient).mailbox);
                let emissions = st.step(&recipient, &event);
                let mut out = st.ephemeral_pushes(&emissions, &p, &identity, now);
                let emissions = st.commit(&recipient, before, emissions, item);
                if let Some(a) = emissions.iter().find_map(|e| e.get("accepted")) {
                    tracing::info!("stored fan-out {class} seq {} in {group} as {}{}", p["seq"], a["cursor"],
                        if a["duplicate"] == json!(true) { " (duplicate)" } else { "" });
                }
                out.extend(st.mailbox_out(&recipient, emissions, now));
                return out;
            }
            if here && !recipient.is_empty() {
                // M§4.1, M§6.5 rule 5: a delivery for an identity not served here (its enrolment ended) is refused, and the
                // hub keeps it for a later try. Not a deposit for a group: when this service is the group's hub too, its own
                // item would be answered as one it has already ordered, and so as delivered.
                return vec![Out::Device(device.clone(), wire::error(&st.key, &device, now, Some(&id), "transport.unknown-recipient", None))];
            }
            if !here {
                // Addressed to another service: forward to the group's hub, or refuse (M§5.2, spec-gap 45).
                let owner = identity.clone();
                let event = json!({"forward": {"id": id, "device": device, "identity": identity, "group": group, "to": p["to"]}});
                let emissions = st.step(&owner, &event);
                if emissions.iter().any(|e| e.get("forward").is_some()) {
                    let target = p["to"].as_str().unwrap_or("").to_string();
                    let uri = st.hub_refs.get(&owner).and_then(|of| of.get(&group)).filter(|h| h["did"] == target.as_str())
                        .and_then(|h| h["uri"].as_str()).map(String::from);
                    match (uri, Envelope::from_frame(frame)) {
                        (Some(uri), Ok(env)) => {
                            if peer_send(service, st, PeerTarget::Service { did: target, uri }, PeerMsg::Forward(env, device.clone()), &owner) {
                                return vec![];
                            }
                            // Impl: no room for it now is the same outage; the device tries again
                            let env = wire::error(&st.key, &device, now, Some(&id), "mailbox.hub-unreachable", Some("too many deposits wait for hubs"));
                            return vec![Out::Device(device, env)];
                        }
                        _ => {
                            // M§9.4 (spec-gap 72): no endpoint for the hub is the same outage as a failed dial
                            let env = wire::error(&st.key, &device, now, Some(&id), "mailbox.hub-unreachable", Some("no endpoint known for the hub"));
                            return vec![Out::Device(device, env)];
                        }
                    }
                }
                return st.mailbox_out(&owner, emissions, now);
            }
            let mut item = item;
            if class == "handshake" {
                // M§14.2 (spec-gap 208): the adder's `welcome-origin`, copied unchanged onto the welcome this hub forwards
                item.origin = p["origin"].as_str().map(String::from);
            }
            hub_deposit(st, &p, &device, &identity, item, resolver, now)
        }
        "sync" => {
            if let Some(refused) = st.owner_op(&identity, &device, &id, None, now) {
                return refused;
            }
            let mut e = json!({"id": id, "device": device, "since": p["since"], "live": p["live"] == json!(true)});
            if let Some(a) = p.get("ack_through") {
                e["ack_through"] = a.clone();
            }
            if let Some(l) = p.get("limit") {
                e["limit"] = l.clone();
            }
            let emissions = st.step(&identity, &json!({"sync": e}));
            let n = emissions.iter().find_map(|e| e["items"]["cursors"].as_array().map(Vec::len)).unwrap_or(0);
            tracing::info!("sync from {device} since {} live={}: {n} items", p["since"], p["live"] == json!(true));
            st.mailbox_out(&identity, emissions, now)
        }
        "key-packages" => {
            if let Some(refused) = st.owner_op(&identity, &device, &id, None, now) {
                return refused;
            }
            let packages: Vec<String> = p["key_packages"].as_array().into_iter().flatten().filter_map(Value::as_str).map(String::from).collect();
            let count = packages.len() as i64;
            let last = p["last_resort"].as_str().map(String::from);
            // Impl (M§4.4: what a mailbox keeps for its owner is bounded): more bytes than KeyPackages have are refused whole
            let new: usize = packages.iter().chain(last.as_ref()).map(String::len).sum();
            if st.owned.get(&identity).is_some_and(|o| o.store.key_package_bytes(&device) + new > KEY_PACKAGE_BYTES) {
                return vec![Out::Device(device.clone(), wire::error(&st.key, &device, now, Some(&id), "mailbox.quota-exceeded", None))];
            }
            // M§5.5: each is the device's, and its leaf authenticates (M§6.2); they end with the first of them that does
            let ends = {
                let ctx = st.ctx_of_leaves(resolver);
                let end = |kp: &String| {
                    let bytes = dsip_core::b64::decode(kp).ok_or_else(|| dsip_mls::MlsError("not base64url".into()))?;
                    dsip_mls::verify_uploaded_key_package(&bytes, &device, &identity, &ctx)
                };
                packages.iter().chain(last.as_ref()).map(end).collect::<std::result::Result<Vec<i64>, _>>()
            };
            let until = match ends {
                Ok(ends) => ends.into_iter().min(),
                Err(e) => {
                    tracing::info!("key-packages from {device} refused: {e}");
                    return vec![Out::Device(device.clone(), wire::error(&st.key, &device, now, Some(&id), "policy.blocked", Some("a KeyPackage does not verify")))];
                }
            };
            let mut event = json!({"kp_upload": {"id": id, "device": device, "count": count, "last_resort": last.is_some()}});
            if let Some(until) = until {
                event["kp_upload"]["until"] = json!(until);
            }
            let before = st.owned.get(&identity).map(|o| Mailbox::clone(&o.mailbox));
            let emissions = st.step(&identity, &event);
            let mut added = None;
            if let Some(o) = st.owned.get_mut(&identity).filter(|_| emissions.iter().any(|e| e.get("accepted").is_some())) {
                let keep = o.mailbox.one_time_key_packages(&device);
                added = Some(o.store.add_key_packages(&device, packages, last, until, keep));
            }
            if let Some(added) = added.filter(|_| !st.persist()) {
                // undone, not kept: the device sends the same ones again, and none of them may be handed out twice (M§5.5)
                if let (Some(o), Some(before)) = (st.owned.get_mut(&identity), before) {
                    *o.mailbox = before;
                    o.store.take_back_key_packages(&device, added);
                }
                return vec![st.not_saved(&device, &id, now)];
            }
            st.mailbox_out(&identity, emissions, now)
        }
        "key-package-fetch" => {
            let target = s_of(&p["target"]);
            if target != identity && st.serves(&target) {
                // M§5.5: per requesting identity per target; for one not served here there is nothing to fetch
                let key = format!("fetch:{identity} {target}");
                let most = st.limits.key_package_fetches;
                let wait = st.rates.one_more(&key, most, Duration::from_secs(3600), tokio::time::Instant::now());
                if wait > 0 {
                    tracing::info!("key-package-fetch from {identity} for {target}: more than {most} in an hour");
                    let fields = json!({"reason": "transport.rate-limited", "in_reply_to": id, "retry_after": wait});
                    return vec![Out::Device(device.clone(), wire::message(&st.key, "error", &device, now, wire::TTL_S, fields))];
                }
            }
            let grant = p["grant"].as_str().and_then(|g| grant_payload(g, &st.ctx_of_credential(resolver, g))).unwrap_or(Value::Null);
            tracing::info!("key-package-fetch from {identity} for {}: grant {}", p["target"],
                if p["grant"].is_null() { "none" } else if grant.is_null() { "presented, does not verify as the target's consent (M§14.2)" } else { "verified" });
            let mut event = json!({"kp_fetch": {"id": id, "from": device, "from_identity": identity,
                "target": p["target"], "grant": grant}});
            if let Some(g) = p.get("successor_of") {
                event["kp_fetch"]["successor_of"] = g.clone(); // M§7.5 (spec-gap 226): carried, and inert
            }
            let emissions = st.step(&target, &event);
            st.mailbox_out(&target, emissions, now)
        }
        "mailbox-config" => {
            // M§4.1, M§4.3 (2.0, spec-gaps 234, 237): a device whose delegation has ended asks nothing of the mailbox, a
            // release or its cancelling included. The machine below refuses any configuration of its; these are decided
            // before it is asked.
            let ended = st.owned.get(&identity).and_then(|o| o.mailbox.delegation_until(&device)).is_some_and(|until| until <= now);
            if p["release"] == json!(true) && identity != device && !ended {
                // M§4.1, M§5.7 (2.0, spec-gap 237): accepted, and everything held for the identity is deleted T-Release
                // later unless one of its devices cancels; the other fields are not applied
                let waited = st.enrolment.release_at(&identity);
                let emissions = st.enrolment.release(&identity, &device, &id);
                match st.enrolment.release_at(&identity) {
                    Some(at) if waited.is_none() => {
                        tracing::info!("release of {identity} asked by {device}: takes effect at {at} unless cancelled (M§4.1)");
                        st.rebind_siblings(&identity, &device);
                    }
                    Some(at) => tracing::info!("release of {identity} asked again by {device}: still takes effect at {at}"),
                    None => {}
                }
                return st.mailbox_out(&identity, emissions, now);
            }
            if p["release"] == json!(false) && identity != device && !ended && st.enrolment.release_at(&identity).is_some() {
                // M§5.7 (2.0, spec-gap 237): cancelled, by any device of the identity; the other fields are applied as
                // usual, and the `accepted` is the one that answers them (a message with a field that is refused was
                // refused whole, before it came here, and cancels nothing)
                st.enrolment.cancel_release(&identity, &device, &id, None);
                tracing::info!("release of {identity} cancelled by {device} (M§4.1)");
                st.rebind_siblings(&identity, &device);
            }
            // M§5.7: the code is only looked at for an identity the mailbox does not serve yet (spec-gap 185)
            if let Some(refused) = st.owner_op(&identity, &device, &id, p["admission"].as_str(), now) {
                return refused;
            }
            let mut e = json!({"id": id, "device": device});
            for k in ["mode", "admit", "groups", "revoked_grants", "introductions_sent", "introductions", "grants_held", "dropped_contacts"] {
                if let Some(v) = p.get(k) {
                    e[k] = v.clone();
                }
            }
            // spec-gap 57: revocations from the owner identity, each signed directly by one of its keys
            let mut revoked_devices = vec![];
            for c in p["revoked_delegations"].as_array().into_iter().flatten().filter_map(Value::as_str) {
                let Some(rev) = compact(c) else { continue };
                let ctx = st.ctx(resolver, &[&rev]);
                let device_of = envelope::verify_raw(&rev, &ctx, false).ok().and_then(|ver| {
                    let q = &ver.payload;
                    (q["type"] == "delegation-revocation" && q["subject"] == json!(identity) && q["from"] == json!(identity)
                        && ver.signer_did == identity && st.serves(&identity))
                        .then(|| q["device"].as_str().map(String::from))
                        .flatten()
                });
                match device_of {
                    Some(d) => {
                        tracing::info!("delegation of {d} revoked by {identity}");
                        st.revocations.hand_of_served(&rev, now);
                        revoked_devices.push(d);
                    }
                    None => tracing::info!("revocation refused: not signed by {identity}"),
                }
            }
            if !revoked_devices.is_empty() {
                e["revoked_devices"] = json!(&revoked_devices);
            }
            let emissions = st.step(&identity, &json!({"config": e}));
            if emissions.iter().any(|x| x.get("accepted").is_some()) {
                // M§7.4 (spec-gap 60): a group moved to another hub is forwarded to that hub's endpoint from now on
                for g in p["groups"].as_array().into_iter().flatten() {
                    if let (Some(group), Some(did)) = (g["group"].as_str(), g["hub"].as_str()) {
                        if let Some(uri) = g["hub_uri"].as_str() {
                            st.set_hub_ref(&identity, group, json!({"did": did, "uri": uri}));
                        }
                        if g.get("handover_seq").is_some() {
                            tracing::info!("group {group} moved to hub {did} after seq {}", g["handover_seq"]);
                        }
                    }
                }
                if let Some(o) = st.owned.get_mut(&identity) {
                    for d in &revoked_devices {
                        o.store.drop_key_packages(d); // as the machine did (M§12.4)
                    }
                }
            }
            st.close_bindings(&emissions);
            // the machine closes a device that synced live; a connection beside it, or one that did not, ends here
            for d in &revoked_devices {
                st.end_revoked(d, &identity, now);
            }
            st.mailbox_out(&identity, emissions, now)
        }
        "hello" => {
            // §13.2: a hello on an established connection replaces the prior binding. §7.4, M§4.3 (2.0, spec-gap
            // 234): this is how a device renews, and its access then lasts as long as the delegation this hello
            // presented. Judged as the first hello was: the server's form answers nothing here, and it is for a URI
            // this mailbox serves.
            // Impl (DSIP spec-gap 234): the connection stays the same device's for the same identity; a hello that
            // verifies for another is refused `transport.hello-rejected` and the binding stays as it was.
            let refused = |st: &Service, why: &str| vec![Out::Device(hello_device.to_string(), wire::error(&st.key, hello_device, now, Some(&id), "transport.hello-rejected", Some(why)))];
            if p.get("in_reply_to").is_some() || !st.hello_served.admits(&p) {
                return refused(st, "hello-uri-not-served");
            }
            if device != hello_device || inb.identity() != bound_identity {
                return refused(st, "this connection is bound for another device or identity");
            }
            match inb.verified.link_until {
                Some(until) => st.hello_until.insert(device.clone(), until),
                None => st.hello_until.remove(&device),
            };
            if let Some(w) = st.wakes.as_mut() {
                w.delegation(&device, bound_identity, inb.verified.link_until); // §7.4, W§4.3
            }
            if st.serves(bound_identity) {
                st.enrolment.later().hello(bound_identity);
                st.register(bound_identity, &device);
            }
            tracing::info!("{device} said hello again (for {bound_identity})");
            let env = wire::service_hello(&st.key, &id, now, st.hello_capabilities(bound_identity));
            vec![Out::Device(device, env)]
        }
        other => {
            tracing::info!("no handler for {other}");
            vec![]
        }
    }
}

/// One group's hub state as it was before a deposit (M§9.3, spec-gap 99).
struct HubSnapshot {
    hub: Option<Hub>,
    /// Of a deposit that may change it: a commit, a proposal, a GroupInfo.
    view: Option<Option<Vec<u8>>>,
    hosted: Option<Hosted>,
    /// The latest GroupInfo.
    latest: Option<Item>,
}

impl HubSnapshot {
    fn of(st: &mut Service, group: &str, class: &str) -> HubSnapshot {
        HubSnapshot {
            hub: st.hubs.get_mut(group).map(|h| h.quietly().checkpoint()),
            view: matches!(class, "handshake" | "group-info").then(|| st.views.get(group).map(HubView::save)),
            hosted: st.hosting.groups.get(group).cloned(),
            latest: st.hosting.get(group, LATEST).cloned(),
        }
    }

    /// Undo a deposit the hub refused, or whose state could not be saved: the hub machine, its public view (a commit
    /// is merged into it, and a proposal stored in it, on validation), the conversation, and the payload kept for
    /// fan-out.
    ///
    /// Spec: M§6.5 rule 2 (2.0, spec-gap 221) — a hub's view changes only by a commit it orders.
    fn restore(self, st: &mut Service, group: &str, seq: Option<i64>) {
        let g = group.to_string();
        match self.hub {
            Some(was) => {
                if let Some(h) = st.hubs.get_mut(group) {
                    h.roll_back(was);
                }
            }
            None => drop(st.hubs.remove(group)),
        };
        match self.view.map(|v| v.as_deref().map(HubView::load)) {
            None => {}
            Some(Some(Ok(v))) => drop(st.views.insert(g.clone(), v)),
            Some(_) => drop(st.views.remove(&g)),
        };
        if let Some(s) = seq {
            st.hosting.remove(group, s);
        }
        // the latest GroupInfo too: a commit that was ordered may have carried one (M§6.5 rule 1)
        match self.latest {
            Some(l) => st.hosting.insert(group, LATEST, l),
            None => st.hosting.remove(group, LATEST),
        };
        match self.hosted {
            Some(h) => st.hosting.host(group, h),
            None => st.hosting.unhost(group),
        };
    }
}

/// Hub path: bootstrap the public view from a GroupInfo, validate commits, sequence, fan out.
fn hub_deposit(
    st: &mut Service,
    p: &Value,
    device: &str,
    identity: &str,
    item: Item,
    resolver: &Documents,
    now: i64,
) -> Vec<Out> {
    let group = p["group"].as_str().unwrap_or("").to_string();
    let class = p["class"].as_str().unwrap_or("").to_string();
    let id = p["id"].as_str().unwrap_or("").to_string();
    let mls = p["mls"].as_str().unwrap_or("");
    let bytes = dsip_core::b64::decode(mls).unwrap_or_default();
    let ctx = if matches!(class.as_str(), "group-info" | "handshake") { st.ctx_of_leaves(resolver) } else { st.ctx(resolver, &[]) };
    let refuse = |st: &Service, reason: &str, why: &str, retry_after: Option<i64>| {
        tracing::info!("hub refused {class} from {identity} in {group}: {reason} ({why})");
        let mut fields = json!({"reason": reason, "in_reply_to": id, "detail": why});
        if let Some(s) = retry_after {
            fields["retry_after"] = json!(s);
        }
        vec![Out::Device(device.to_string(), wire::message(&st.key, "error", device, now, wire::TTL_S, fields))]
    };
    if !st.hubs.contains_key(&group) && class == "group-info" {
        if let Err((reason, why)) = st.hosts_for(identity, p["handover_seq"].is_i64(), None) {
            return refuse(st, reason, why, None);
        }
    }
    let item_digest = digest(&bytes);
    if let Some(h) = st.hubs.get(&group).filter(|_| matches!(class.as_str(), "handshake" | "application")) {
        // M§9.3: one the hub has ordered already is answered as such below, whatever waits
        if h.is_member(identity, device) && !h.has_ordered(&item_digest) && !st.may_wait(&group, &class, item.stored_bytes()) {
            return refuse(st, "mailbox.quota-exceeded", "too much waits for members' mailboxes", Some(SAVE_RETRY_AFTER_S));
        }
    }
    // Spec: M§9.3 (spec-gap 99) — what a deposit may change here, restored if it cannot be made durable
    let before = HubSnapshot::of(st, &group, &class);

    let mut returned = None;
    let mut read = Value::Null;
    if class == "group-info" {
        // Bootstrap the public view (M§6.5 rule 6), or compare with it (rule 1); the tree is in the GroupInfo, or the
        // blob it names (M§6.4).
        let tree = deposited_tree(st, p, &group);
        match HubView::from_group_info_with_tree(&bytes, tree.as_deref()) {
            Ok(view) if st.hubs.contains_key(&group) => {
                let hub = &st.hubs[&group];
                let of = dsip_core::b64::encode(view.group_id());
                if hub.is_moved() && p["handover_seq"].is_i64() && view.conversation().is_some_and(|c| c["hub"]["did"] == json!(st.key.did())) {
                    // spec-gap 128: a handover group-info whose GroupInfo names this hub again brings back a group that
                    // left; the hub machine gets its group, epoch and roster
                    read = json!({"group": of, "epoch": view.epoch(), "roster": view.roster(&ctx).unwrap_or(json!({}))});
                    returned = Some(view); // the hub's view once the hub accepts it
                } else {
                    // M§6.5 rule 1 (2.0, spec-gap 221): the GroupInfo is one of the group as this hub has it. MLS
                    // verified its signature against the signer's leaf and its tree against its tree hash; the hub
                    // machine compares group and epoch, and is given its own roster for the GroupInfo's when the
                    // tree hash and the confirmed transcript hash are the view's and the signer is the depositing
                    // device's leaf, authenticating (M§6.2), and no roster otherwise
                    let same = st.views.get(&group).is_some_and(|own| own.same_state(&view))
                        && view.group_info_signer(&ctx).as_deref() == Some(device);
                    read = json!({"group": of, "epoch": view.epoch(), "roster": if same { hub.snapshot()["roster"].clone() } else { json!({}) }});
                }
            }
            Ok(view) => {
                let conv = view.conversation().unwrap_or(Value::Null);
                if dsip_core::b64::encode(view.group_id()) != group {
                    // M§6.5 rule 1 (2.0, spec-gap 221): the first GroupInfo of a group, and one that brings a group
                    // here, is of the group the deposit names
                    tracing::info!("group-info for {group} is of another group — not hosting it");
                    let env = wire::error(&st.key, device, now, Some(&id), "mailbox.unknown-group", Some("the GroupInfo is of another group"));
                    return vec![Out::Device(device.to_string(), env)];
                }
                if conv["hub"]["did"] != json!(st.key.did()) {
                    // Impl (spec-gap 60): a hub hosts only a group whose dsip_conversation names it
                    tracing::info!("group-info for {group} names hub {} — not hosting it", conv["hub"]["did"]);
                    let env = wire::error(&st.key, device, now, Some(&id), "mailbox.unknown-group", Some("the group names another hub"));
                    return vec![Out::Device(device.to_string(), env)];
                }
                if !view.unresolved(&ctx).is_empty() {
                    return refuse(st, "mailbox.member-unresolved", "a member's DID document could not be had", Some(DOCUMENT_RETRY_AFTER_S));
                }
                let roster = view.roster(&ctx).unwrap_or(json!({}));
                let devices: usize = roster.as_object().into_iter().flatten().filter_map(|(_, of)| of.as_array()).map(Vec::len).sum();
                if st.limits.group_devices > 0 && devices > st.limits.group_devices {
                    return refuse(st, "policy.blocked", "more devices than a group may have at this hub", None);
                }
                let owner = match st.hosts_for(identity, p["handover_seq"].is_i64(), Some(&roster)) {
                    Ok(owner) => owner,
                    Err((reason, why)) => return refuse(st, reason, why, None),
                };
                let kind = conv["kind"].as_str().unwrap_or("direct");
                // M§7.4 (spec-gap 60): a group moved here continues the numbering its previous hub reached
                let next_seq = p["handover_seq"].as_i64().map_or(1, |h| h + 1);
                let mut ctx_hub = json!({"now": now, "kind": kind, "group": group, "epoch": view.epoch(), "roster": roster, "next_seq": next_seq,
                    "mls_retention_s": st.mailbox_ctx["mls_retention_s"]});
                if kind == "personal" {
                    // Impl (spec-gap 62): a personal group is hubbed at its owner's mailbox (M§7.1), so the owner — who may
                    // re-join it by external commit with no leaf left (M§6.8) — is the served identity that brought it here
                    ctx_hub["owner"] = json!(identity);
                }
                let hub = Hub::new(&ctx_hub);
                st.hubs.insert(group.clone(), Kept::new(hub));
                tracing::info!("hubbing {kind} group {group} from epoch {} at seq {next_seq}", view.epoch());
                read = json!({"group": group, "epoch": view.epoch(), "roster": roster});
                st.hosting.host(&group, Hosted { conversation: conv, owner: Some(owner) });
                st.views.insert(group.clone(), view);
            }
            // M§6.5 rule 1: a GroupInfo the hub cannot read is refused as one of another epoch (the machine is given no view)
            Err(e) => tracing::info!("group-info for {group} not read: {e}"),
        }
    }
    let Some(_) = st.hubs.get_mut(&group) else {
        let env = wire::error(&st.key, device, now, Some(&id), "mailbox.unknown-group", None);
        return vec![Out::Device(device.to_string(), env)];
    };
    if matches!(class.as_str(), "handshake" | "application") && !st.hubs[&group].is_moved() {
        // M§6.4 (2.0, spec-gap 223): a deposit is held to its class, the pinned `item-form`: a handshake is a
        // PublicMessage holding a proposal or a commit, an application message a PrivateMessage.
        // Impl: tested once the hub is known to host the group, before the hub machine's own refusals.
        let form = dsip_mls::item_form(&bytes);
        let v = dsip_messaging::checks::check_item_form(&json!({"at": "hub", "class": class, "wire": form.map(|f| f.0), "content": form.map(|f| f.1)}));
        if v["verdict"] != "accept" {
            tracing::info!("hub refused {class} from {identity} in {group}: {}", v["code"]);
            let env = wire::error(&st.key, device, now, Some(&id), "policy.blocked", None);
            return vec![Out::Device(device.to_string(), env)];
        }
    }
    let mut deposit = json!({"id": id, "device": device, "identity": identity, "class": class, "digest": item_digest});
    if class == "group-info" {
        deposit["view"] = read;
        if returned.is_some() {
            deposit["handover_seq"] = p["handover_seq"].clone();
        }
    }
    if let Ok((_, epoch, _)) = message_header(&bytes) {
        deposit["epoch"] = json!(epoch);
    }
    if class == "ephemeral" {
        deposit["expires_at"] = p["expires_at"].clone();
        deposit["digest"] = json!(id);
    }
    if class == "handshake" {
        let view = st.views.get_mut(&group);
        let commit = view.map(|v| v.observe_commit(&bytes, &ctx).unwrap_or(json!({"adds": [], "removes": [], "valid": false})));
        if let Some(c) = commit {
            if let Some(code) = c["code"].as_str() {
                // M§6.2 (2.0, spec-gap 222): the pinned `commit-leaves`; the hub machine refuses it `policy.blocked`
                tracing::info!("commit from {identity} in {group} fails {code}");
                if code == "commit-leaf-unresolved" && !st.hubs[&group].is_moved() {
                    // M§6.2 (2.0, spec-gap 269): nothing was merged and nothing is ordered; it may do later
                    return refuse(st, "mailbox.member-unresolved", "a member's DID document could not be had", Some(DOCUMENT_RETRY_AFTER_S));
                }
            }
            if c.get("adds").is_some() {
                deposit["commit"] = c;
            } else if c["proposal"] == json!(true) {
                // M§6.5 rule 2 (2.0, spec-gap 224): a standalone proposal's type and the leaf it names, read from
                // the PublicMessage; the hub machine sequences a leave and refuses any other `policy.blocked` (the
                // proposal the view stored to describe it is dropped with the refusal)
                deposit["proposal"] = json!({"type": c["type"], "target": c["target"]});
            }
        }
    }
    if let Some(c) = deposit.get("commit").filter(|c| st.limits.group_devices > 0 && c["adds"].as_array().is_some_and(|a| !a.is_empty())) {
        // counted as the commit leaves the group; one that adds nobody is let through, so that a group can shrink
        let after = st.hubs[&group].roster_after(c);
        let devices: usize = after.as_object().into_iter().flatten().filter_map(|(_, of)| of.as_array()).map(Vec::len).sum();
        if c["valid"] != json!(false) && devices > st.limits.group_devices {
            before.restore(st, &group, None);
            return refuse(st, "policy.blocked", "more devices than a group may have at this hub", None);
        }
    }
    let mut carried = None;
    if let Some(gi) = p.get("group_info").filter(|_| deposit.get("commit").is_some()) {
        // M§6.5 rule 1 (2.0, spec-gap 221): a GroupInfo on a commit is checked with the commit, by the tests a
        // deposited one meets, against the view as the commit leaves it (the commit, when valid, is merged into the
        // view by now). Its tree is its own or the one the commit's `ratchet_tree_blob` names (M§6.4). The hub machine
        // compares group and epoch, and is given the roster the commit leaves for the GroupInfo's when the tree hash
        // and the confirmed transcript hash are the view's and the signer is the committing device's leaf,
        // authenticating (M§6.2); no roster otherwise, and nothing for a GroupInfo that cannot be read
        let gi_bytes = gi.as_str().and_then(dsip_core::b64::decode).unwrap_or_default();
        let tree = deposited_tree(st, p, &group);
        let read = HubView::from_group_info_with_tree(&gi_bytes, tree.as_deref()).ok().map(|of| {
            let same = st.views.get(&group).is_some_and(|own| own.same_state(&of)) && of.group_info_signer(&ctx).as_deref() == Some(device);
            let roster = if same { st.hubs[&group].roster_after(&deposit["commit"]) } else { json!({}) };
            json!({"group": dsip_core::b64::encode(of.group_id()), "epoch": of.epoch(), "roster": roster})
        });
        if read.is_none() {
            tracing::info!("the group_info on a commit from {identity} in {group} was not read");
        }
        deposit["commit"]["group_info"] = read.unwrap_or(Value::Null);
        // what is kept and handed on if the commit is ordered: as a `group-info` deposit of it would be
        let tree_blob = p.get("ratchet_tree_blob").filter(|_| dsip_mls::group_info_has_tree(&gi_bytes) == Some(false));
        carried = Some(Item::from_deposit(&json!({"class": "group-info", "group": group, "mls": gi, "ratchet_tree_blob": tree_blob}), &item.source, now));
    }
    let hub = st.hubs.get_mut(&group).expect("hub");
    let emissions = hub.step(&json!({"deposit": deposit}));
    for e in &emissions {
        if let Some(err) = e.get("error") {
            tracing::info!("hub refused {class} from {identity}: {}", err["reason"]);
        }
    }
    let accepted = emissions.iter().filter_map(|e| e.get("accepted")).collect::<Vec<_>>();
    if emissions.iter().any(|e| e.get("error").is_some()) || (class == "handshake" && accepted.iter().all(|a| a["duplicate"] == json!(true))) {
        // M§6.5 rule 2 (2.0, spec-gap 221): a hub's view changes only by a commit it orders. A deposit it refuses, for
        // any reason, leaves the epoch, the tree, the pending proposals and the GroupInfo it keeps as they were (a
        // commit was merged into the view, and a proposal stored in it, to be described); so does one it already
        // ordered
        before.restore(st, &group, None);
        return st.hub_out(&group, emissions, now);
    }
    if let Some(view) = returned.filter(|_| !accepted.is_empty()) {
        tracing::info!("group {group} came back to this hub at seq {} (spec-gap 128)", deposit["handover_seq"].as_i64().unwrap_or(0) + 1);
        // Impl: it is hosted for whom it was
        let owner = st.hosting.groups.get(&group).and_then(|h| h.owner.clone());
        st.hosting.host(&group, Hosted { conversation: view.conversation().unwrap_or(Value::Null), owner });
        st.views.insert(group.clone(), view);
    }
    if let Some(c) = deposit.get("commit").filter(|c| c["moves_to"].is_string()) {
        if emissions.iter().any(|e| e.get("accepted").is_some()) {
            tracing::info!("group {group} moves to hub {}: ordered here, refused from now on", c["moves_to"]);
        }
    }
    if let Some(seq) = emissions.iter().find_map(|e| e.get("accepted").and_then(|a| a.get("seq"))) {
        tracing::info!("hub sequenced {class} seq {seq} from {identity} in {group}");
    }
    // Remember the payload so the fan-out can carry it: by seq, or as the latest of its class.
    let seq = emissions.iter().find_map(|e| e.get("accepted").and_then(|a| a.get("seq")).and_then(Value::as_i64));
    st.hosting.insert(&group, seq.unwrap_or(if class == "ephemeral" { PASSING } else { LATEST }), item);
    if let Some(gi) = carried.filter(|_| seq.is_some()) {
        // M§6.5 rule 1 (2.0, spec-gap 221): the carried GroupInfo of a commit the hub orders is the group's latest, and
        // is handed on after the commit
        tracing::info!("the group_info on the commit at seq {} in {group} is the group's latest", seq.unwrap_or(-1));
        st.hosting.insert(&group, LATEST, gi);
    }
    // M§9.3 (spec-gap 99): a newly accepted item is durable before anyone hears of it — the depositor's `accepted`
    // and the fan-out both wait for the write. If it fails, the deposit is undone and refused, and the sender
    // retries it (M§9.3) as if the hub had been unreachable.
    let stored = emissions.iter().filter_map(|e| e.get("accepted")).any(|a| a["duplicate"] != json!(true));
    if stored && !st.persist() {
        before.restore(st, &group, seq);
        tracing::warn!("refusing {class} {id} from {identity} in {group}: its state could not be saved");
        let fields = json!({"reason": "mailbox.quota-exceeded", "in_reply_to": id, "retry_after": SAVE_RETRY_AFTER_S});
        return vec![Out::Device(device.to_string(), wire::message(&st.key, "error", device, now, wire::TTL_S, fields))];
    }
    // Fan-out to member identities is routed once each one's mailbox is resolved (M§4.2): in-process when that
    // mailbox is this service, federated otherwise ([`peer_task`]).
    let outs = st.hub_out(&group, emissions, now);
    st.hosting.remove(&group, PASSING);
    outs
}

/// Deposit into a member identity's mailbox (M§6.5 rule 5), on the connection kept for that identity; the mailbox is
/// resolved when the connection is dialled: its DID document (M§4.2, authoritative), or for an identity with no
/// document its reachability hint's `DSIPMailbox` endpoint (M§4.2 `did:dsip`; §8.1 rule 6: a hint, never authority),
/// looked up on the hints nodes (DHT Hints Profile §10). The deposit is addressed to the resolved mailbox there —
/// or, when that mailbox is this service, taken in-process. An identity enrolled here (spec-gap 115) whose hint
/// names another mailbox is reached there: what it advertises decides, not where it once bound.
///
/// Spec: M§6.5 rule 5 (2.0, spec-gap 230) — that resolution is used again, for at most [`HINT_REUSE_S`], only for
/// items with a `seq`; a `welcome` and a `group-info` are each delivered on a resolution made when their turn comes
/// ([`peer_task`]).
fn federate(service: &Arc<Mutex<Service>>, st: &mut Service, identity: &str, env: Envelope) {
    let group = wire::payload_of(&env).map(|p| s_of(&p["group"])).unwrap_or_default();
    let by = st.hosting.groups.get(&group).and_then(|h| h.owner.clone()).unwrap_or_default();
    // what does not go now is still queued for the member, and sent again ([`Service::retry_fanout`])
    if !peer_send(service, st, PeerTarget::Identity(identity.to_string()), PeerMsg::Fanout(env), &by) {
        tracing::info!("fan-out in {group} to {identity} waits: too much is under way");
    }
}

/// Where a peer connection goes: a member identity whose mailbox is resolved when dialling, or a service already
/// known by DID and endpoint (the hub a group is registered with, M§6.6).
enum PeerTarget {
    Identity(String),
    Service { did: String, uri: String },
}

impl PeerTarget {
    /// The key the connection is kept under. A service's has the endpoint in it: where an owner says that a hub is holds
    /// for the connections of those who say the same.
    fn key(&self) -> String {
        match self {
            PeerTarget::Identity(id) => id.clone(),
            PeerTarget::Service { did, uri } => format!("{did} {uri}"),
        }
    }
}

/// What the mailbox verifies with: its document files, re-read each time (a host may rewrite them), then the
/// `did:web` documents it fetched.
///
/// Spec: §8.1 — the files answer first, as overrides; a fetched document within its TTL next; hints never.
struct Documents {
    files: Arc<StaticResolver>,
    web: Option<Arc<WebDocuments>>,
}

impl Resolver for Documents {
    fn resolve(&self, did: &str) -> Option<DidDocument> {
        Over(&*self.files, self.web.as_deref()).resolve(did)
    }
}

/// Fetch the `did:web` documents `frame` names that the mailbox does not hold, before it is verified under the lock
/// (a fetch must not hold it); as far as `fetches` goes. Without [`MailboxConfig::did_web`], nothing. Then those of the
/// members a group change in it needs (M§6.2, 2.0, spec-gap 269).
async fn fetch_documents(service: &Arc<Mutex<Service>>, frame: &str, fetches: &mut Fetches) {
    let (web, dids) = {
        let st = service.lock().await;
        let Some(web) = st.web.clone() else { return };
        let dids = web.missing(frame, &st.resolver());
        (web, fetches.take(frame, dids, now_s()))
    };
    if !dids.is_empty() {
        web.fetch(&dids).await;
    }
    let dids = {
        let mut st = service.lock().await;
        let dids = members_wanted(&mut st, frame).into_iter().filter(|did| web.needs(did, &st.resolver())).take(WebDocuments::PER_FRAME).collect();
        fetches.take(frame, dids, now_s())
    };
    if !dids.is_empty() {
        web.fetch(&dids).await;
    }
}

/// The identities whose DID documents the hub needs to judge the group change `frame` deposits, and does not hold.
///
/// Spec: M§6.2 "A leaf whose document is not held" (2.0, spec-gap 269) — the hub asks for them before it judges.
/// Impl: read before the frame is verified, which its own signer's documents were just fetched for. Only a commit MLS takes
/// for one of the group names anybody, and `fetches` bounds what a connection may ask for.
fn members_wanted(st: &mut Service, frame: &str) -> Vec<String> {
    let Some(p) = Envelope::from_frame(frame).ok().and_then(|e| wire::payload_of(&e)) else { return vec![] };
    let class = p["class"].as_str().unwrap_or("");
    if p["type"] != "deposit" || !matches!(class, "handshake" | "group-info") {
        return vec![];
    }
    let (group, bytes) = (p["group"].as_str().unwrap_or(""), p["mls"].as_str().and_then(dsip_core::b64::decode).unwrap_or_default());
    let resolver = st.resolver();
    let ctx = st.ctx_of_leaves(&resolver);
    match st.views.get(group) {
        Some(view) if class == "handshake" => view.documents_wanted(&bytes, &ctx),
        None if class == "group-info" => {
            let tree = p.get("ratchet_tree_blob").filter(|b| b.is_object()).and_then(|b| stored_tree(st, b));
            HubView::from_group_info_with_tree(&bytes, tree.as_deref()).map(|v| v.unresolved(&ctx)).unwrap_or_default()
        }
        _ => vec![],
    }
}

/// The `DSIPMailbox` entries an identity's DID document lists, if it has one held here.
fn document_mailboxes(identity: &str, resolver: &Documents) -> Option<Vec<Value>> {
    let doc = resolver.resolve(identity)?;
    Some(doc.service.iter().filter(|s| s.service_type == "DSIPMailbox").map(|s| s.service_endpoint.clone()).collect())
}

/// Resolve `identity`'s mailbox to `(mailbox DID, uri)`: the document's entries through the vector-pinned
/// `select_mailbox` (M§4.2); with no document, the hints nodes' records folded by §8.3 (`dsip_dht::record::select_held`)
/// and their `DSIPMailbox` endpoints offered as `hint_entries`; with neither, this mailbox when the identity is
/// enrolled here (its URI empty: it is not dialled). `None` when nothing usable is found.
///
/// Spec: M§6.5 rule 5 (2.0, spec-gap 230) — with `fresh` the resolution is made now: what an earlier one found and
/// this service remembers for [`HINT_REUSE_S`] is not read. What it finds is remembered for the items that may use it.
/// Impl: a `did:web` member's document is the one the service holds within the lifetime its operator set for fetched
/// documents (`--did-web-ttl`, §8.1), with `fresh` too: that lifetime is the document cache's, not this rule's.
async fn resolve_mailbox(service: &Arc<Mutex<Service>>, identity: &str, fresh: bool) -> Option<(String, String, bool)> {
    // M§4.2: the identity's own document first, fetched when it is a did:web the files do not hold.
    let web = {
        let st = service.lock().await;
        st.web.clone().filter(|w| w.needs(identity, &st.resolver()))
    };
    if let Some(web) = web {
        web.fetch(&[identity.to_string()]).await;
    }
    let (entries, nodes, ca, delegation_lifetime) = {
        let st = service.lock().await;
        let resolver = st.resolver();
        if let Some(cached) = st.hinted.get(identity).filter(|(_, _, exp)| !fresh && *exp > now_s()) {
            return Some((cached.0.clone(), cached.1.clone(), false));
        }
        (document_mailboxes(identity, &resolver), st.hints_nodes.clone(), st.ca.clone(), st.delegation_lifetime.clone())
    };
    let (source, entries) = match entries {
        Some(e) => ("document_entries", e),
        None => {
            // M§4.2: hints only for an identity with no document entry; every node's records through §8.3. A node
            // may be plain http (a local node, or one proxied elsewhere): the records are signed, the transport is not
            // what is trusted (§8.1 rule 6).
            let http = {
                let mut b = dsip_transport::tls::https().use_rustls_tls();
                if let Some(ca) = ca.as_deref() {
                    for cert in std::fs::read(ca).ok().and_then(|pem| reqwest::Certificate::from_pem_bundle(&pem).ok()).into_iter().flatten() {
                        b = b.add_root_certificate(cert);
                    }
                }
                b.build().ok()?
            };
            let mut frames: Vec<String> = vec![];
            // DHT Hints Profile §5, §10: the credential bundles the nodes return, each hint verified with the one it names
            let mut bundles: Vec<String> = vec![];
            for n in &nodes {
                let url = format!("{}/dsip/v1/hints/{}", n.trim_end_matches('/'), identity);
                match http.get(&url).send().await {
                    Ok(r) if r.status().as_u16() == 200 => {
                        let v: Value = r.json().await.unwrap_or(Value::Null);
                        for f in v["hints"].as_array().into_iter().flatten().filter_map(Value::as_str) {
                            if !frames.iter().any(|x| x == f) {
                                frames.push(f.to_string());
                            }
                        }
                        for b in v["credentials"].as_array().into_iter().flatten().filter_map(Value::as_str) {
                            if !bundles.iter().any(|x| x == b) {
                                bundles.push(b.to_string());
                            }
                        }
                    }
                    Ok(r) => tracing::info!("hints for {identity} at {n}: {}", r.status()),
                    Err(e) => tracing::info!("hints for {identity} at {n}: {e}"),
                }
            }
            let resolver = StaticResolver::default();
            let mut ctx = Context::new(now_s(), &resolver);
            ctx.delegation_lifetime = delegation_lifetime;
            // a bundle is found by hashing what was received, so a node cannot pass one off as another; the revocations
            // of every bundle returned count (Hints Profile §4 step 2; 2.0, spec-gap 232)
            let held: Vec<Vec<u8>> = bundles.iter().map(|b| b.clone().into_bytes()).collect();
            let (winner, _) = dsip_dht::record::select_held(&frames, &ctx, held.as_slice());
            let Some(hint) = winner.filter(|h| h.subject == identity) else {
                // Impl (DSIP spec-gap 196): an identity enrolled here (M§4.1) whose hint has lapsed is delivered to
                // here. A hint lives an hour and only a device re-signs it, so a sleeping phone has none: without
                // this nothing is stored for it, and it is never woken (W§5.1). A document or a live hint that names
                // another mailbox is followed first, above: an identity that moved away is not held back.
                let st = service.lock().await;
                if st.serves(identity) {
                    tracing::info!("no document and no verified hint for {identity}, which is enrolled here: delivered here");
                    return Some((st.key.did(), String::new(), false));
                }
                tracing::info!("no mailbox for {identity}: no document held and no verified hint on {} node(s)", nodes.len());
                return None;
            };
            let entries: Vec<Value> = hint.endpoints.iter().filter(|e| e.service() == "DSIPMailbox")
                .map(|e| { let mut v = json!(e); v.as_object_mut().map(|m| m.remove("service")); v }).collect();
            tracing::info!("hint for {identity}: {} DSIPMailbox endpoint(s), seq {}, signed by {} — a hint, not authority (§8.1)",
                entries.len(), hint.seq, hint.signer);
            let mut st = service.lock().await;
            if let Some(e) = entries.first() {
                st.hinted.insert(identity.to_string(), (s_of(&e["mailbox"]), s_of(&e["uri"]), hint.expires_at.min(now_s() + HINT_REUSE_S)));
            } else if st.serves(identity) {
                // Impl (DSIP spec-gap 196): a hint that names no mailbox says nothing of where the identity's mail
                // goes, as no hint does, so an identity enrolled here is delivered to here. A device signs such a
                // hint between binding its relay and binding its mailbox; a GroupInfo fanned out in that moment has
                // no seq and is not sent again, and without this the identity's next device finds nothing to join
                // its personal group from (M§6.8). Only that is delivered on such a hint (`true` below): the device may
                // equally be on its way to another mailbox, and what the hub sends again waits for the hint that says.
                tracing::info!("the hint for {identity}, which is enrolled here, names no mailbox: what is not sent again is delivered here");
                return Some((st.key.did(), String::new(), true));
            }
            ("hint_entries", entries)
        }
    };
    let choice = select_mailbox(&json!({source: entries}));
    let mailbox_did = choice["selected"].as_str().map(String::from)?;
    let uri = entries.iter().find(|e| e["mailbox"] == json!(mailbox_did)).and_then(|e| e["uri"].as_str()).unwrap_or_default().to_string();
    Some((mailbox_did, uri, false))
}

/// Send on the connection kept for `target`, dialling it first if needed, for `by` ([`Peer::by`]). False when there is no
/// room: too much waits for that peer, or too many are connected to.
fn peer_send(service: &Arc<Mutex<Service>>, st: &mut Service, target: PeerTarget, msg: PeerMsg, by: &str) -> bool {
    let k = target.key();
    if st.peers.get(&k).is_none_or(|p| p.tx.is_closed()) {
        let hub = matches!(target, PeerTarget::Service { .. });
        let open = |p: &&Peer| p.hub == hub && !p.tx.is_closed();
        let (all, of_one) = PEERS;
        if st.peers.values().filter(open).count() >= all || st.peers.values().filter(open).filter(|p| p.by == by).count() >= of_one {
            return false;
        }
        let (tx, rx) = mpsc::channel(PEER_WAITING);
        st.peers.insert(k.clone(), Peer { tx, by: by.to_string(), hub });
        let (key, ca, service2, name) = (st.key.clone(), st.ca.clone(), service.clone(), k.clone());
        tokio::spawn(async move {
            if let Err(e) = peer_task(key, ca, target, rx, service2).await {
                tracing::info!("connection for {name} ended: {e}");
            }
        });
    }
    st.peers.get(&k).is_some_and(|p| p.tx.try_send(msg).is_ok())
}

/// Whether a fan-out is delivered on a resolution of the member's mailbox made for it: a `welcome` or a `group-info`.
///
/// Spec: M§6.5 rule 5 (2.0, spec-gap 230) — neither has a `seq` in its group's order, and nothing recovers one that
/// goes to a mailbox the member has left.
/// Impl: an `ephemeral` fan-out has no `seq` either, and uses the resolution the connection was made on: it is
/// never stored and nothing is lost with it but itself (M§11.2).
fn own_resolution(env: &Envelope) -> bool {
    wire::payload_of(env).is_some_and(|p| p["type"] == "deposit" && matches!(p["class"].as_str(), Some("welcome" | "group-info")))
}

/// A member's mailbox as [`resolve_mailbox`] found it, with the fan-out it was resolved for.
type Moved = (Option<(String, String, bool)>, PeerMsg);

/// One outbound connection to the mailbox of `identity`: send deposits, feed acceptances back to the hub. When it
/// ends — no mailbox found, a dial that failed, or a connection lost — every deposit a device forwarded through it
/// and the hub never answered is answered `mailbox.hub-unreachable`, so the device keeps it pending (M§9.4,
/// spec-gap 72).
///
/// Spec: M§6.5 rule 5 (2.0, spec-gap 230) — the task of a member identity resolves the member's mailbox again when
/// it comes to a `welcome` or a `group-info` ([`own_resolution`]), reading nothing remembered, and delivers that
/// item where the resolution says: on as before when it names the same mailbox, otherwise in-process or on a new
/// connection, where the items after it follow. The items of one member stay in the order the hub sent them.
async fn peer_task(
    key: KeyPair,
    ca: Option<PathBuf>,
    target: PeerTarget,
    mut rx: mpsc::Receiver<PeerMsg>,
    service: Arc<Mutex<Service>>,
) -> Result<()> {
    // forwarded deposit id → the owner device waiting for the hub's answer (M§5.2)
    let mut forwarded: HashMap<String, String> = HashMap::new();
    let identity = target.key();
    // a member's mailbox is resolved, and resolved again for some items; a service is where it was said to be
    let member = matches!(target, PeerTarget::Identity(_));
    let mut resolved = match target {
        PeerTarget::Identity(id) => resolve_mailbox(&service, &id, false).await,
        PeerTarget::Service { did, uri } => Some((did, uri, false)),
    };
    // the fan-out `resolved` was made for (spec-gap 230): delivered first, on that resolution
    let mut carry: Option<PeerMsg> = None;
    let outcome = loop {
        let (step, moved) = peer_step(&key, ca.clone(), resolved, &mut rx, &mut forwarded, service.clone(), member, identity.clone(), &mut carry).await;
        match moved {
            // the item goes where its own resolution says, and what follows it there too
            Some((found, msg)) if step.is_ok() => (resolved, carry) = (found, Some(msg)),
            _ => break step,
        }
    };
    let mut lost: Vec<(String, String)> = forwarded.drain().collect();
    let mut st = service.lock().await;
    rx.close();
    let mut waiting = vec![];
    while let Ok(msg) = rx.try_recv() {
        match msg {
            PeerMsg::Forward(env, device) => {
                if let Some(id) = wire::payload_of(&env).and_then(|p| p["id"].as_str().map(String::from)) {
                    lost.push((id, device));
                }
            }
            // a GroupInfo is not queued by the hub, and what is waits less this way: on to the next connection. After a
            // failure it is as if it had been lost on the way: what is queued is sent again with the backoff
            PeerMsg::Fanout(env) if outcome.is_ok() => waiting.push(env),
            PeerMsg::Fanout(_) => {}
        }
    }
    for env in waiting {
        federate(&service, &mut st, &identity, env);
    }
    if !lost.is_empty() {
        let now = now_s();
        for (id, device) in lost {
            tracing::info!("hub of {identity} unreachable: answering {device}'s deposit {id} mailbox.hub-unreachable");
            if let Some(tx) = st.bound.get(&device) {
                let env = wire::error(&st.key, &device, now, Some(&id), "mailbox.hub-unreachable", Some("the group's hub could not be reached"));
                tx.send(env.frame());
            }
        }
    }
    outcome
}

/// [`peer_task`] on one resolution: in-process when `resolved` names this service, else on a connection to the
/// mailbox it names, until the task has nothing more to do there. `carry` is the fan-out the resolution was made
/// for, if any, delivered first. The second value says where a `welcome` or a `group-info` goes that a resolution
/// of its own sent elsewhere, or to the same place anew.
///
/// Spec: M§6.5 rule 5 (spec-gaps 116, 230).
#[allow(clippy::too_many_arguments)] // one step of the task, with what the task holds
async fn peer_step(
    key: &KeyPair,
    ca: Option<PathBuf>,
    resolved: Option<(String, String, bool)>,
    rx: &mut mpsc::Receiver<PeerMsg>,
    forwarded: &mut HashMap<String, String>,
    service: Arc<Mutex<Service>>,
    member: bool,
    identity: String,
    carry: &mut Option<PeerMsg>,
) -> (Result<()>, Option<Moved>) {
    let mut moved: Option<Moved> = None;
    let outcome = match resolved {
        Some((mailbox_did, _, unsent_only)) if mailbox_did == key.did() => {
            // The member's mailbox is this service: in-process (M§6.5 rule 5). The resolution is re-done when this
            // task ends: once its reuse bound has passed (spec-gap 116: HINT_REUSE_S from the resolution, however busy
            // the task — a member that moved away keeps sending through its old groups), or at once when this mailbox
            // refuses a delivery for the member (it registered the group elsewhere, or has moved on), so the hub
            // follows the hint.
            // Impl (DSIP spec-gap 196): on a hint that names no mailbox the task takes what is already waiting and
            // ends, and of that delivers only what the hub would not send again; the rest is left to the hub's retry,
            // which resolves anew, as it was before such a hint counted for anything.
            let reuse = if unsent_only { 0 } else { HINT_REUSE_S as u64 };
            let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(reuse);
            loop {
                let (msg, resolved_for_it) = match carry.take() {
                    Some(msg) => (msg, true),
                    None => {
                        let Ok(Some(msg)) = tokio::time::timeout_at(deadline, rx.recv()).await else { break };
                        (msg, false)
                    }
                };
                if member && !resolved_for_it && matches!(&msg, PeerMsg::Fanout(env) if own_resolution(env)) {
                    // M§6.5 rule 5 (2.0, spec-gap 230): a welcome or a group-info is not delivered here on the word
                    // of an earlier resolution, this mailbox's own included
                    moved = Some((resolve_mailbox(&service, &identity, true).await, msg));
                    break;
                }
                let mut st = service.lock().await;
                match msg {
                    PeerMsg::Fanout(env) => {
                        // Exactly what a remote mailbox would do with this deposit: addressed to this service, verified
                        // as a frame and dispatched — a welcome through M§14.2's authorization, a fan-out into the
                        // member's registration — and the answers read as the peer loop reads them (M§6.5 rule 5).
                        let now = now_s();
                        let mut dep = wire::payload_of(&env).unwrap_or_default();
                        let (group, class, id) = (s_of(&dep["group"]), s_of(&dep["class"]), s_of(&dep["id"]));
                        let seq = dep["seq"].as_i64().unwrap_or(-1);
                        if unsent_only && (seq >= 0 || class == "welcome") {
                            tracing::info!("{identity}'s hint names no mailbox: {class} seq {} in {group} waits for one that does (queued, retried)", dep["seq"]);
                            continue;
                        }
                        dep["to"] = json!(st.key.did());
                        let env = envelope::sign(&dep, &st.key, &st.key.kid());
                        if !wire::deliverable(&env) {
                            drop_undeliverable(&service, &mut st, &identity, &dep, now);
                            continue;
                        }
                        let frame = env.frame();
                        let resolver = st.resolver();
                        let me = st.key.did();
                        let inb = {
                            let ctx = st.ctx(&resolver, &[&env]);
                            match verify_frame(&frame, &ctx) {
                                Ok(i) => i,
                                Err(r) => {
                                    tracing::info!("our own fan-out {class} in {group} does not verify: {r}");
                                    if r.token() == "mailbox.object-too-large" && (seq >= 0 || class == "welcome") {
                                        // M§6.5 rule 5 (2.0, spec-gap 227): too large for this mailbox to take, now
                                        // and at every retry; dropped for that member
                                        let welcome_seq = if class == "welcome" { st.welcomes_sent.remove(&id).map(|(_, _, s)| s) } else { None };
                                        let more = st.hubs.get_mut(&group).map(|h| h.step(&too_large(&identity, &class, seq, welcome_seq))).unwrap_or_default();
                                        let outs = st.hub_out(&group, more, now);
                                        let (local, rest): (Vec<Out>, Vec<Out>) = outs.into_iter().partition(|o| matches!(o, Out::Device(..)));
                                        st.send_local(local);
                                        route_identities(&service, &mut st, rest);
                                        st.persist();
                                    }
                                    continue;
                                }
                            }
                        };
                        st.seen.insert(&id, now, now);
                        let outs = dispatch(&service, &mut st, &inb, &frame, &me, &me, me.clone(), &resolver, now);
                        let mut refused: Option<String> = None;
                        let mut more = vec![];
                        let (replies, rest): (Vec<Out>, Vec<Out>) = outs.into_iter().partition(|o| matches!(o, Out::Device(to, _) if *to == me));
                        for reply in replies {
                            let Out::Device(_, renv) = reply else { continue };
                            let Some(p) = wire::payload_of(&renv) else { continue };
                            if p["type"] == "error" && p["reason"] == "mailbox.object-too-large" && (seq >= 0 || class == "welcome") {
                                // M§6.5 rule 5 (2.0, spec-gap 227): this refusal is not retried; the hub drops the item
                                // for that member and its queue moves
                                tracing::info!("our own mailbox refused hub fan-out {class} seq {} in {group} as too large: dropped for {identity}", dep["seq"]);
                                let welcome_seq = if class == "welcome" { st.welcomes_sent.remove(&id).map(|(_, _, s)| s) } else { None };
                                if let Some(h) = st.hubs.get_mut(&group) {
                                    more.extend(h.step(&too_large(&identity, &class, seq, welcome_seq)));
                                }
                            } else if p["type"] == "error" {
                                refused = Some(s_of(&p["reason"]));
                                let queued = if seq >= 0 || class == "welcome" { " (queued, retried)" } else { "" };
                                tracing::info!("our own mailbox refused hub fan-out {class} seq {} in {group}: {}{queued}", dep["seq"], p["reason"]);
                            } else if p["type"] == "accepted" {
                                if p["duplicate"] == json!(true) {
                                    tracing::info!("our own mailbox already had {class} seq {} in {group}", dep["seq"]);
                                }
                                // spec-gap 66: a welcome carries no seq; its acknowledgement is matched by deposit id
                                let welcome_seq = if class == "welcome" { st.welcomes_sent.remove(&id).map(|(_, _, s)| s) } else { None };
                                if let Some(h) = st.hubs.get_mut(&group) {
                                    if let Some(s) = welcome_seq {
                                        more.extend(h.step(&json!({"ack": {"identity": identity, "seq": s, "class": "welcome"}})));
                                    }
                                    if seq >= 0 && class != "welcome" {
                                        more.extend(h.step(&json!({"ack": {"identity": identity, "seq": seq}})));
                                    }
                                }
                            }
                        }
                        let mut outs = rest;
                        outs.extend(st.hub_out(&group, more, now));
                        let (local, rest): (Vec<Out>, Vec<Out>) = outs.into_iter().partition(|o| matches!(o, Out::Device(..)));
                        st.send_local(local);
                        route_identities(&service, &mut st, rest);
                        st.persist();
                        if let Some(r) = refused {
                            // queued at the hub and retried: looked up again first, since the member may be served elsewhere
                            tracing::info!("{identity}'s delivery of {group} refused here ({r}): its mailbox is looked up again at the next delivery");
                            st.hinted.remove(&identity);
                            break;
                        }
                    }
                    PeerMsg::Forward(env, device) => {
                        if let Some(id) = wire::payload_of(&env).and_then(|p| p["id"].as_str().map(String::from)) {
                            forwarded.insert(id, device); // a forward to ourselves cannot arise; answered unreachable below
                        }
                    }
                }
            }
            Ok(())
        }
        Some((mailbox_did, uri, _)) => {
            let dropped = service.lock().await.drop_fanout_to.as_deref() == Some(mailbox_did.as_str());
            if dropped {
                tracing::info!("dropping fan-out to {mailbox_did} (fault injection: --drop-fanout-to)");
                Err(Error::FanoutDropped)
            } else {
                let member = member.then_some(identity.as_str());
                peer_run(key, ca, uri, &mailbox_did, rx, forwarded, &service, member, &identity, carry, &mut moved).await
            }
        }
        None => Err(Error::NoMailbox(identity.clone())),
    };
    (outcome, moved)
}

/// Deliver hub outs addressed to identities (M§6.5 rule 5): each through its resolved mailbox.
fn route_identities(service: &Arc<Mutex<Service>>, st: &mut Service, outs: Vec<Out>) {
    for out in outs {
        if let Out::Identity(to, env) = out {
            federate(service, st, &to, env);
        }
    }
}

/// The connection of [`peer_task`] to another mailbox, `mailbox_did` at `uri`. `member` is the member identity
/// whose mailbox that is, when it was resolved; `carry` a fan-out to send first, which that resolution was made for.
/// When a `welcome` or a `group-info` for the member resolves to another mailbox, the connection ends and `moved`
/// says where the item goes.
///
/// Spec: M§6.5 rule 5 (2.0, spec-gap 230).
#[allow(clippy::too_many_arguments)] // one connection, with what its task holds
async fn peer_run(
    key: &KeyPair,
    ca: Option<PathBuf>,
    uri: String,
    mailbox_did: &str,
    rx: &mut mpsc::Receiver<PeerMsg>,
    forwarded: &mut HashMap<String, String>,
    service: &Arc<Mutex<Service>>,
    member: Option<&str>,
    name: &str,
    carry: &mut Option<PeerMsg>,
    moved: &mut Option<Moved>,
) -> Result<()> {
    let addresses = service.lock().await.addresses;
    let tls = tls::client_config(ca.as_deref())?;
    let mut seen = SeenIds::default();
    let params = ConnectParams {
        url: uri,
        tls,
        device: key,
        on_behalf_of: None,
        delegations: vec![],
        revocations: vec![],
        supported: Supported::all_known(),
    };
    // The resolver is built and dropped inside the call: `&dyn Resolver` is not Send across awaits.
    let mut conn = {
        let resolver = StaticResolver::default();
        Connection::connect_to(addresses, &params, &resolver, &mut seen).await?
    };
    // deposit id → (group, recipient identity, seq): an `accepted` names only what it answers, but the
    // hub's fan-out queue is per identity (M§6.5 rule 5), so the recipient has to be remembered here.
    let mut inflight: HashMap<String, (String, String, i64)> = HashMap::new();
    if conn.relay.did != mailbox_did {
        return Err(Error::WrongPeer { expected: mailbox_did.to_string(), got: conn.relay.did.clone() });
    }
    tracing::info!("federating to {mailbox_did}");
    let mut last = tokio::time::Instant::now();
    loop {
        // answers that are still to come keep it longer, and not for ever
        let idle = if inflight.is_empty() && forwarded.is_empty() { PEER_IDLE } else { PEER_IDLE * 10 };
        let resolved_for_it = carry.is_some();
        tokio::select! {
            _ = tokio::time::sleep_until(last + idle) => {
                // nothing is put in the channel while the service is locked, nor after the entry is gone
                let mut st = service.lock().await;
                if rx.is_empty() {
                    st.peers.remove(name);
                    return Ok(());
                }
                last = tokio::time::Instant::now();
            }
            next = async { match carry.take() { Some(msg) => Some(msg), None => rx.recv().await } } => { last = tokio::time::Instant::now(); match next {
                Some(PeerMsg::Fanout(env)) => {
                    if let Some(identity) = member.filter(|_| !resolved_for_it && own_resolution(&env)) {
                        // M§6.5 rule 5 (2.0, spec-gap 230): a welcome or a group-info goes where a resolution made
                        // now says; on this connection when that is still the mailbox it reaches
                        let found = resolve_mailbox(service, identity, true).await;
                        if found.as_ref().map(|(did, _, _)| did.as_str()) != Some(mailbox_did) {
                            tracing::info!("{identity}'s mailbox is no longer {mailbox_did}: its deliveries follow it");
                            *moved = Some((found, PeerMsg::Fanout(env)));
                            return Ok(());
                        }
                    }
                    // The deposit is addressed to the peer mailbox: re-signed with the resolved `to` (M§5.2).
                    let mut env = env;
                    if let Some(mut p) = wire::payload_of(&env) {
                        if let (Some(id), Some(group), Some(to)) =
                            (p["id"].as_str(), p["group"].as_str(), p["recipient"].as_str())
                        {
                            // the latest delivery of an item is the one whose answer counts; one with no seq is not waited for
                            if let Some(seq) = p["seq"].as_i64().filter(|_| p["class"] != "welcome") {
                                let item = (group.to_string(), to.to_string(), seq);
                                inflight.retain(|_, sent| *sent != item);
                                inflight.insert(id.into(), item);
                            }
                        }
                        p["to"] = json!(mailbox_did);
                        env = envelope::sign(&p, key, &key.kid());
                        if !wire::deliverable(&env) {
                            inflight.remove(p["id"].as_str().unwrap_or(""));
                            let mut st = service.lock().await;
                            let to = s_of(&p["recipient"]);
                            drop_undeliverable(service, &mut st, &to, &p, now_s());
                            continue;
                        }
                    }
                    sent(conn.send(&env)).await?
                }
                Some(PeerMsg::Forward(env, device)) => {
                    if let Some(id) = awaited(&env) {
                        forwarded.insert(id, device);
                    }
                    if forwarded.len() > FORWARDS_WAITING {
                        // M§9.4: a hub that takes deposits and answers none is as good as away; each is answered so
                        return Err(Error::NotAnswered);
                    }
                    tracing::info!("forwarding a deposit to hub {mailbox_did}");
                    sent(conn.send(&env)).await?
                }
                None => break,
            } },
            frame = conn.recv() => match frame? {
                Some(text) => {
                    last = tokio::time::Instant::now();
                    let Ok(env) = Envelope::from_frame(&text) else { continue };
                    let Some(p) = wire::read_payload(&env) else { continue };
                    if let Some(device) = p["in_reply_to"].as_str().and_then(|id| forwarded.remove(id)) {
                        // The hub's answer to a forwarded deposit, passed through to the device (M§5.2).
                        let st = service.lock().await;
                        if let Some(tx) = st.bound.get(&device) {
                            tx.send(text.clone());
                        }
                        continue;
                    }
                    if p["type"] == "error" {
                        tracing::info!("{mailbox_did} refused our deposit: {} {}", p["reason"], p["detail"]);
                    }
                    if p["type"] == "error" && p["reason"] == "mailbox.object-too-large" {
                        // M§6.5 rule 5 (2.0, spec-gap 227): a fan-out refused as too large is not retried; the hub
                        // drops the item for that member and goes on to the next
                        let Some(id) = p["in_reply_to"].as_str() else { continue };
                        let mut st = service.lock().await;
                        let dropped = match st.welcomes_sent.remove(id) {
                            Some((group, identity, seq)) => Some((group, identity, "welcome", seq)),
                            None => inflight.remove(id).filter(|(_, _, seq)| *seq >= 0).map(|(group, identity, seq)| (group, identity, "", seq)),
                        };
                        if let Some((group, identity, class, seq)) = dropped {
                            tracing::info!("seq {seq} in {group} is dropped for {identity}: its mailbox cannot take it");
                            if let Some(hub) = st.hubs.get_mut(&group) {
                                let more = hub.step(&too_large(&identity, class, seq, (class == "welcome").then_some(seq)));
                                let outs = st.hub_out(&group, more, now_s());
                                route_identities(service, &mut st, outs);
                            }
                            st.persist();
                        }
                        continue;
                    }
                    if p["type"] == "accepted" {
                        // spec-gap 66: a welcome carries no seq, so its acknowledgement is matched by deposit id
                        if let Some(id) = p["in_reply_to"].as_str() {
                            let mut st = service.lock().await;
                            if let Some((group, identity, seq)) = st.welcomes_sent.remove(id) {
                                if let Some(hub) = st.hubs.get_mut(&group) {
                                    let more = hub.step(&json!({"ack": {"identity": identity, "seq": seq, "class": "welcome"}}));
                                    let outs = st.hub_out(&group, more, now_s());
                                    route_identities(service, &mut st, outs);
                                }
                                st.persist();
                                continue;
                            }
                        }
                        let Some((group, identity, seq)) = p["in_reply_to"].as_str().and_then(|id| inflight.remove(id)) else {
                            continue;
                        };
                        if seq < 0 {
                            continue; // group-info and ephemeral are not sequenced
                        }
                        let mut st = service.lock().await;
                        if p["duplicate"] == json!(true) {
                            tracing::info!("{mailbox_did} already had seq {seq} in {group}");
                        }
                        if let Some(hub) = st.hubs.get_mut(&group) {
                            let more = hub.step(&json!({"ack": {"identity": identity, "seq": seq}}));
                            // The ack may release the next queued item for that mailbox.
                            let outs = st.hub_out(&group, more, now_s());
                            route_identities(service, &mut st, outs);
                        }
                        st.persist();
                    }
                }
                None => break,
            },
        }
    }
    Ok(())
}

/// The id under which a hub answers the forwarded deposit `env`; `None` for an `ephemeral`, which it hands on and does not
/// answer.
///
/// Spec: M§11.2 (never sequenced, never stored: there is no `accepted`). Impl: a refusal of one is so not passed on.
fn awaited(env: &Envelope) -> Option<String> {
    wire::payload_of(env).filter(|p| p["class"] != "ephemeral").and_then(|p| p["id"].as_str().map(String::from))
}

/// `send` on a connection to a peer, given as long as a bound connection has to take a frame (§13.2: 90 s of silence).
async fn sent(send: impl std::future::Future<Output = dsip_transport::Result<()>>) -> Result<()> {
    match tokio::time::timeout(LivenessConfig::default().dead_after, send).await {
        Ok(done) => Ok(done?),
        Err(_) => Err(Error::NotRead),
    }
}

/// Drop the fan-out `dep` for the member `identity` alone: no envelope carries it to that member's mailbox, or none that
/// the mailbox would take, now or at a retry. The hub goes on to the next item; the member's devices find the gap in `seq`.
///
/// Spec: M§6.5 rule 5 (2.0, spec-gap 258).
fn drop_undeliverable(service: &Arc<Mutex<Service>>, st: &mut Service, identity: &str, dep: &Value, now: i64) {
    let (group, class, seq) = (s_of(&dep["group"]), s_of(&dep["class"]), dep["seq"].as_i64().unwrap_or(-1));
    tracing::info!("{class} seq {} in {group} fits no envelope to {identity}'s mailbox: dropped for that member", dep["seq"]);
    let welcome_seq = st.welcomes_sent.remove(dep["id"].as_str().unwrap_or("")).map(|(_, _, s)| s);
    if class != "welcome" && seq < 0 {
        return; // in no queue
    }
    let more = st.hubs.get_mut(&group).map(|h| h.step(&too_large(identity, &class, seq, welcome_seq))).unwrap_or_default();
    let outs = st.hub_out(&group, more, now);
    let (local, rest): (Vec<Out>, Vec<Out>) = outs.into_iter().partition(|o| matches!(o, Out::Device(..)));
    st.send_local(local);
    route_identities(service, st, rest);
    st.persist();
}

/// The hub event for a fan-out a member's mailbox refused `mailbox.object-too-large`: of the welcome queue when the
/// item was a welcome (`welcome_seq`, the seq of the commit that made it), else of the item queue at `seq`.
///
/// Spec: M§6.5 rule 5 (2.0, spec-gap 227).
fn too_large(identity: &str, class: &str, seq: i64, welcome_seq: Option<i64>) -> Value {
    match welcome_seq {
        Some(s) if class == "welcome" => json!({"refused": {"identity": identity, "seq": s, "class": "welcome", "reason": "mailbox.object-too-large"}}),
        // a welcome this hub has no record of sending names no queue: nothing is dropped
        _ if class == "welcome" => json!({"refused": {"identity": identity, "seq": null, "class": "welcome", "reason": "mailbox.object-too-large"}}),
        _ => json!({"refused": {"identity": identity, "seq": seq, "reason": "mailbox.object-too-large"}}),
    }
}

#[cfg(test)]
mod interleaved;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_fan_out_refused_as_too_large_is_dropped_for_that_member_and_its_queue_moves() {
        let mut hub = Hub::new(&json!({"now": 1000, "kind": "group", "epoch": 1, "roster": {"a": ["da"], "b": ["db"]}}));
        let app = |n: i64| json!({"deposit": {"id": format!("m{n}"), "device": "da", "identity": "a", "class": "application", "epoch": 1, "digest": format!("d{n}")}});
        hub.step(&app(1));
        hub.step(&app(2));
        // b's mailbox answers the fan-out of seq 1 `mailbox.object-too-large`: seq 1 is dropped for b, seq 2 goes out
        let out = hub.step(&too_large("b", "application", 1, None));
        assert_eq!(out, vec![json!({"skipped": {"identity": "b", "seq": 1, "class": "application"}}), json!({"fanout": {"to": "b", "seq": 2, "class": "application"}})]);
        assert_eq!(hub.snapshot()["pending"], json!({"a": [1, 2], "b": [2]}));
        // a refusal that names no queue head changes nothing: an item that is not the head, a welcome never sent
        assert!(hub.step(&too_large("a", "application", 2, None)).is_empty());
        assert!(hub.step(&too_large("a", "welcome", 1, None)).is_empty());
        assert_eq!(hub.snapshot()["pending"], json!({"a": [1, 2], "b": [2]}));
    }

    /// `n` items of `bytes` each, as `items` carries them (an MLS item's sealed bytes are base64url text).
    fn items_of(n: usize, bytes: usize) -> Vec<Value> {
        (1..=n).map(|i| json!({"cursor": format!("c:{i:016}"), "stored_at": 1_790_000_000, "class": "application",
                               "source": "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK",
                               "group": "MDFLNzQyU0cwMEhBWlpDS0MxMzFFQzBQR1M", "seq": i, "mls": "A".repeat(bytes)}))
            .collect()
    }

    fn build(key: &KeyPair) -> impl Fn(Vec<Value>, Value) -> Envelope + '_ {
        move |items, next| wire::items(key, "did:key:z6MktKcVRmk9oMmrUdeCnPAXYKCyhqUMetp3H8WK7CitqnMQ", 1_790_000_000,
                                       Some("01K742SG00NPM1814RWZ3GWQZW"), items, next)
    }

    fn page(env: &Envelope) -> Value {
        wire::payload_of(env).expect("payload")
    }

    /// The phone's case: 54 items, too many for one frame. Under 2.0 an MLS application message is 2.5 KB at the
    /// least (its ML-DSA-44 signature, M§6.1) and the frame cap 524,288 bytes: about 12,000 bytes each here.
    /// Spec: M§5.4, §13.2.
    #[test]
    fn a_page_too_big_for_one_frame_is_cut_at_the_cap_and_says_where_to_go_on() {
        let key = KeyPair::generate();
        let items = items_of(54, 12000);
        assert!(build(&key)(items.clone(), Value::Null).frame().len() > dsip_core::WS_MAX_ENVELOPE_BYTES, "the whole page must not fit");
        let env = wire::fit_items(items.clone(), Value::Null, build(&key));
        let p = page(&env);
        let k = p["items"].as_array().unwrap().len();
        assert!(env.frame().len() <= dsip_core::WS_MAX_ENVELOPE_BYTES);
        assert!((1..54).contains(&k));
        assert_eq!(p["items"].as_array().unwrap()[..], items[..k], "a prefix, in cursor order");
        assert_eq!(p["next"], items[k - 1]["cursor"], "next is the last cursor sent");
        assert!(build(&key)(items[..=k].to_vec(), Value::Null).frame().len() > dsip_core::WS_MAX_ENVELOPE_BYTES, "the longest prefix");
        assert_eq!(p["in_reply_to"], "01K742SG00NPM1814RWZ3GWQZW");
    }

    /// An item that fits no envelope, and one stored before M§5.1 gave its members a length, are left out: the page goes on
    /// with the next, and `next` still leads the device to the end.
    /// Spec: M§5.4 (2.0, spec-gap 258).
    #[test]
    fn an_item_that_no_envelope_carries_is_left_out_of_the_page() {
        let key = KeyPair::generate();
        let cursors = |p: &Value| p["items"].as_array().unwrap().iter().map(|i| i["cursor"].clone()).collect::<Vec<_>>();
        let (mut items, all) = (items_of(5, 500), items_of(5, 500));
        items[0]["mls"] = json!("A".repeat(400_000));
        items[2]["blobs"] = json!([{"uri": format!("https://b.example/{}", "a".repeat(2_048)), "sha256": "0".repeat(64), "size": 1}]);
        items[4]["mls"] = json!("A".repeat(400_000));
        let env = wire::fit_items(items.clone(), json!("c:0000000000000005"), build(&key));
        assert!(env.frame().len() <= dsip_core::WS_MAX_ENVELOPE_BYTES);
        assert_eq!(cursors(&page(&env)), [all[1]["cursor"].clone(), all[3]["cursor"].clone()], "the first and the third are gone, the last waits");
        assert_eq!(page(&env)["next"], all[3]["cursor"]);
        let last = page(&wire::fit_items(items[4..].to_vec(), Value::Null, build(&key)));
        assert!(cursors(&last).is_empty() && last["next"].is_null(), "nothing left to send, and the device is told so");
    }

    /// A deposit whose members have the lengths M§5.1 allows can be delivered; one longer, or over the frame cap, cannot.
    /// Spec: M§6.5 rule 5 (2.0, spec-gap 258).
    #[test]
    fn a_fan_out_that_no_envelope_carries_is_not_deliverable() {
        let key = KeyPair::generate();
        let to = key.did();
        let made = |mls: usize, uri: usize| {
            let blob = json!([{"uri": format!("https://b.example/{}", "a".repeat(uri)), "sha256": "0".repeat(64), "size": 1}]);
            wire::deposit(&key, &to, 1_790_000_000, "MDFLNzQyU0cwMEhBWlpDS0MxMzFFQzBQR1M", "application",
                          json!({"recipient": to, "seq": 1, "mls": "A".repeat(mls), "blobs": blob}))
        };
        assert!(wire::deliverable(&made(500, 100)));
        assert!(!wire::deliverable(&made(500, 2_048)), "a URI over the length");
        assert!(!wire::deliverable(&made(400_000, 100)), "a frame over the cap");
    }

    /// A page that fits goes as the machine made it, `next` included (a page `limit` cut short).
    #[test]
    fn a_page_that_fits_goes_unchanged() {
        let key = KeyPair::generate();
        let items = items_of(3, 500);
        let p = page(&wire::fit_items(items.clone(), json!("c:0000000000000003"), build(&key)));
        assert_eq!(p["items"].as_array().unwrap()[..], items[..]);
        assert_eq!(p["next"], "c:0000000000000003");
        let p = page(&wire::fit_items(items.clone(), Value::Null, build(&key)));
        assert_eq!(p["next"], Value::Null);
    }

    /// What the operator configures wins over what a state was saved under, for each owner, the drop box and the hubs;
    /// what the owner set stands.
    #[tokio::test]
    async fn a_restored_state_goes_by_the_configuration_and_by_the_owners_own_settings() {
        let dir = std::env::temp_dir().join(format!("dsip-mailbox-restored-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let owners = ["did:web:a.example", "did:web:b.example"];
        let machine = |owner: &str| Mailbox::new(&json!({"now": 1, "owner": owner, "serves": [owner]}));
        let mut a = machine(owners[0]);
        a.step(&json!({"config": {"id": "1", "device": "d", "admit": "open"}}));
        let store = json!({"items": {}, "key_packages": {}, "last_resort": {}});
        let state = json!({"format": 2, "drop_box": Mailbox::new(&json!({"now": 1})).full_state(), "enrolled": owners,
            "owners": {owners[0]: {"mailbox": a.full_state(), "store": store}, owners[1]: {"mailbox": machine(owners[1]).full_state(), "store": store}},
            "hubs": {"g": Hub::new(&json!({"now": 1, "kind": "group", "epoch": 1})).full_state()}});
        std::fs::write(dir.join(STATE_FILE), state.to_string()).unwrap();
        // the state file, then the database it was imported into
        for n in [7_i64, 8] {
            let mut cfg = MailboxConfig::new(dir.clone(), "https://mailbox.invalid/blobs".into());
            (cfg.serve_any, cfg.intro_limit, cfg.intro_window, cfg.inbox_cap) = (Some(4), n as usize, 100 * n, 10 * n as usize);
            (cfg.handover_wait, cfg.mls_retention) = (1000 * n, 10_000 * n);
            let server = MailboxServer::open(cfg).unwrap();
            let st = server.service.lock().await;
            let [a, b] = owners.map(|o| st.owned[o].mailbox.full_state());
            for m in [&a, &b, &st.drop_box.full_state()] {
                assert_eq!([&m["intro_limit"], &m["intro_window"], &m["inbox_cap"], &m["handover_wait"]], [n, 100 * n, 10 * n, 1000 * n].map(|x| json!(x)).each_ref());
            }
            assert_eq!((&a["admit"], &b["admit"]), (&json!("open"), &json!("grant")));
            assert_eq!(st.hubs["g"].full_state()["retention"], 10_000 * n);
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}
