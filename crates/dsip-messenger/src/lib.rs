//! `dsip-messenger` — a messaging device for native applications: the
//! [`dsip_messaging_device::messenger::Messenger`] (the [`Engine`], which decides everything the Messaging Profile asks
//! of a device) together with what a native host does around it: the `wss` connection to the device's mailbox and
//! its reconnects, requests that wait for their answers, KeyPackages fetched from other identities' mailboxes, blobs
//! fetched and retried, successor groups created when a hub is gone, and the state written after every step.
//!
//! The application implements [`Host`]: every [`Output`] reaches it in order, as it happens, with the engine to read
//! from. It drives the device with [`Messenger::recv`] (a frame from the mailbox, `None` while offline),
//! [`Messenger::on_frame`], [`Messenger::tick`] once a second, and [`Messenger::settle`] after anything that set
//! deposits going; it acts with the engine ([`Messenger::engine_mut`]) and sends what the engine returns
//! ([`Messenger::send_frames`]). dsip-msg is such a host. An attachment that is not fetched by itself waits for the user
//! ([`Output::BlobWaits`], [`Messenger::fetch_blob`]).
//!
//! Spec: M§4.2 (the mailbox is found in the DID document), M§4.3 (bind with `hello`; rebinding re-sends what the
//! last binding took with it, M§9.3), M§5.4–M§5.5 (sync, KeyPackage fetch), M§7.5 and M§9.4 (successors of a group
//! whose hub is gone, retried with backoff), M§6.4 (the ratchet tree of a group too large to inline it: uploaded
//! before the deposit that names it is sent, fetched for a welcome or an external join and tried again when nothing
//! is served; spec-gap 209), M§8.4 (blob fetch, verification, retries; spec-gap 106;
//! how much, from where and which of them without being asked for: [`Downloads`]), §13.2
//! (reconnect with exponential backoff and full jitter: 1 s, ×2, 60 s).
//!
//! M§4.2 discovery of another identity's mailbox, in §8.1's order: the DID document files, then the identity's
//! `did:web` document fetched ([`Messenger::with_did_web`]), then, for an identity with no document, its reachability
//! hint on the hints nodes ([`Messenger::with_hints`]); a hint is reused for [`HINT_REUSE_S`] at most. What an identity
//! says it supports is read in the same order ([`Messenger::peer_lists`], core §19.4).
//!
//! Impl: the state is written under the engine's keys (`messenger`, and `resume`, which the item transactions write
//! too, spec-gap 44) and one key of the host's ([`Config::host_key`]): the blob fetches still to retry, beside what
//! the host adds ([`Host::saved`]).

#![deny(missing_docs)]
#![forbid(unsafe_code)]

use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use serde_json::{json, Value};

use dsip_core::did::StaticResolver;
use dsip_core::envelope::Envelope;
use dsip_core::keys::KeyPair;
use dsip_core::version::Supported;
use dsip_messaging::wire;
use dsip_messaging_device::events::SuccessorDue;
use dsip_messaging_device::grant_outbox::Delivery;
pub use dsip_messaging_device::KeyAgreement;
use dsip_messaging_device::{blob, Event, Store, SuccessorGrants, TreeFetch, Ui};
use dsip_transport::conn::{ConnectParams, Connection};
use dsip_transport::now_s;
use dsip_transport::outbound::destination;
use dsip_transport::verify::SeenIds;

mod downloads;
mod error;

pub use dsip_messaging_device::messenger::Messenger as Engine;
pub use downloads::{time_for, Downloads, Start, CONCURRENT, PER_HOST};
use downloads::{Fetcher, Miss};
pub use error::{Error, Result};

/// Seconds a request waits for its answer.
pub const REQUEST_TIMEOUT_S: u64 = 20;
/// Seconds [`Messenger::settle`] waits at most.
pub const SETTLE_S: u64 = 60;
/// Seconds a mailbox found through a hint is used before the hint is looked up again: an identity that moves publishes
/// a newer hint (§8.3), and what is sent to it follows soon after (as the mailbox service does).
pub const HINT_REUSE_S: i64 = 60;

/// Who the device is and where its mailbox is.
pub struct Config {
    /// The identity DID.
    pub identity: String,
    /// The device key: signs everything on the wire.
    pub device: KeyPair,
    /// The identity's delegation to the device (§7.4), presented in every `hello`. It lasts 30 days at most (2.0,
    /// spec-gap 231): the host gives each renewal to [`Messenger::set_delegation`]. One that another device of the
    /// identity sent (M§12.3, spec-gap 256) the messenger takes itself, and holds here from then on.
    pub delegation: Envelope,
    /// The device's mailbox: `(DID, wss URI)` ([`mailbox_of`]).
    pub mailbox: (String, String),
    /// DID documents the device resolves from, re-read before each step: a revocation published since is seen (§8.1,
    /// spec-gap 57).
    pub resolver_files: Vec<PathBuf>,
    /// Trust anchor for the mailboxes and blob sources; native roots when `None`.
    pub ca: Option<PathBuf>,
    /// Where fetched blobs are written, decrypted.
    pub media_dir: PathBuf,
    /// The store key the host's state is written under.
    pub host_key: String,
}

/// A blob [`Messenger::upload_blob`] put at this identity's mailbox.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UploadedBlob {
    /// Where it is: `{blob_endpoint}/{sha256}`.
    pub uri: String,
    /// Hex SHA-256 of the stored bytes.
    pub sha256: String,
    /// Size of the stored bytes.
    pub size: u64,
    /// The single-use key, base64url.
    pub key: String,
    /// The plaintext's media type.
    pub content_type: String,
}

impl UploadedBlob {
    /// As a content object's builders take it ([`blob::attachment_content`], [`blob::audio_content`]).
    pub fn uploaded(&self) -> blob::Uploaded<'_> {
        blob::Uploaded { uri: &self.uri, sha256: &self.sha256, size: self.size, key: &self.key, content_type: &self.content_type }
    }
}

/// Something the application hears about, in the order it happened.
#[derive(Debug)]
#[non_exhaustive]
#[allow(clippy::large_enum_variant)] // an output is built once and handed over at once, as the engine's events are
pub enum Output {
    /// An event of the engine's, other than the frames and syncs the messenger sends itself.
    Event(Event),
    /// Bound to the mailbox.
    Connected {
        /// The identity.
        identity: String,
        /// The mailbox DID.
        mailbox: String,
    },
    /// The mailbox closed the connection; a redial is scheduled.
    Disconnected,
    /// The connection failed; a redial is scheduled.
    ConnectionError(String),
    /// A scheduled redial failed (§13.2).
    ReconnectFailed {
        /// Why.
        error: String,
        /// Seconds until the next attempt.
        wait_s: i64,
    },
    /// Something the messenger did failed (a frame not sent, a step's work).
    Error(String),
    /// A received content's blob, fetched, verified and decrypted (M§8.4 rule 7).
    Blob {
        /// The sender.
        sender: String,
        /// The content object.
        object: Value,
        /// The decrypted file.
        path: PathBuf,
        /// The plaintext's SHA-256.
        sha256: String,
        /// The source it came from.
        from: String,
    },
    /// No blob source had it yet: tried again later (spec-gap 106).
    BlobPending {
        /// The content id.
        id: String,
        /// The attempt that found nothing.
        attempt: i64,
        /// Seconds until the next.
        retry_in: i64,
    },
    /// One source refused or served other bytes.
    BlobSourceRejected {
        /// The source.
        uri: String,
        /// Why.
        why: String,
    },
    /// A received content's blob is not fetched before the user asks for it ([`Start::OwnMailbox`]): it is at a host
    /// that is none of the mailboxes in use, those have no copy of it, or nobody in the conversation is known. The host
    /// shows where it is and how large, and calls [`Messenger::fetch_blob`] with these when the user wants it. It is said
    /// once; the content stays in its thread.
    BlobWaits {
        /// The group it came in.
        group: String,
        /// The sender.
        sender: String,
        /// The content object.
        object: Value,
        /// The item's blob manifest (M§8.4).
        blobs: Value,
        /// The host the content names, with its port unless that is 443.
        host: String,
        /// The size the content declares, bytes as stored.
        size: u64,
    },
    /// A blob fetch was given up: what each source did came before it, as [`Output::BlobSourceRejected`].
    BlobGaveUp {
        /// The content id.
        id: Value,
        /// Why: `mismatch` (every source answered with something else, or is not one that is asked), `unavailable` (after
        /// the last attempt), `too-large: …` ([`Downloads::max_blob_bytes`]), `no blob key`, `not written: …`, or nothing.
        why: String,
    },
    /// A ratchet tree was served by nobody yet: fetched again later (M§6.4, as a content blob, spec-gap 106).
    TreePending {
        /// The group it is the tree of.
        group: String,
        /// The attempt that found nothing.
        attempt: i64,
        /// Seconds until the next.
        retry_in: i64,
    },
    /// The successor of a group whose hub is gone: one this device had converged on (M§7.5).
    SuccessorExists {
        /// The successor.
        group: String,
        /// The dead group.
        of: String,
    },
    /// The successor this device created (M§7.5).
    SuccessorCreated {
        /// The successor.
        group: String,
        /// The dead group.
        of: String,
    },
    /// The successor waits for grants: its creator holds none from these members of the dead group, and each was
    /// sent a sealed introduction naming it (M§7.5, spec-gap 226). It is created once they have granted, or after
    /// [`dsip_messaging_device::messenger::SUCCESSOR_WAIT_S`] with those that have; said again after it was created
    /// without some, which are added as they grant.
    SuccessorWaiting {
        /// The dead group.
        of: String,
        /// The members whose grant has not arrived.
        on: Vec<String>,
    },
    /// Members the successor this device created had been created without are being added to it: their grants
    /// arrived (M§7.5: "a member whose devices are all away is re-added when one returns").
    SuccessorAdding {
        /// The successor.
        group: String,
        /// The dead group.
        of: String,
        /// The members added.
        members: Vec<String>,
    },
    /// A grant given to [`Messenger::deposit_grant`] and kept was accepted by the grantee's mailbox on a later deposit. A
    /// host whose calling engine issued it says so there (`Phone::grant_delivered`), as when `deposit_grant` answers
    /// `true`: the next grant to that identity follows this one (core §19.4, P§12.5; spec-gap 236).
    GrantDelivered {
        /// The grantee.
        to: String,
        /// The signed grant.
        grant: String,
    },
    /// A grant given to [`Messenger::deposit_grant`] and kept is not going to be delivered: the grantee's mailbox refused
    /// it for good, or could not take it before its `expires_at`. The host issues another (M§9.3, spec-gap 241).
    GrantUndelivered {
        /// The grantee.
        to: String,
        /// The signed grant.
        grant: String,
        /// Why.
        error: String,
    },
    /// Creating the successor failed; it is retried with backoff and the items stay pending (M§9.4, spec-gap 72).
    SuccessorRetry {
        /// The dead group.
        of: String,
        /// Why.
        error: String,
    },
}

/// The application around a [`Messenger`].
#[allow(async_fn_in_trait)] // a host is driven on one task; its futures need not be `Send`
pub trait Host<S: Store> {
    /// One output, with the engine as it stands after it.
    async fn output(&mut self, engine: &Engine<S>, out: Output);

    /// What the host saves with the device's state, written under [`Config::host_key`] beside the messenger's own
    /// fields. Its object's keys are the host's; `pending_blobs` is the messenger's.
    fn saved(&self) -> Value {
        Value::Null
    }

    /// Whether the user knows `identity`, as a contact say, beside those the engine has seen them deal with
    /// ([`Engine::has_dealt_with`]): attachments in a conversation with it are fetched as they arrive
    /// ([`Start::OwnMailbox`]).
    fn knows(&self, _identity: &str) -> bool {
        false
    }

    /// A frame from the mailbox is about to be processed, with its payload.
    fn frame_in(&mut self, _engine: &Engine<S>, _payload: &Value) {}

    /// ... and it has been.
    fn frame_done(&mut self, _engine: &Engine<S>) {}
}

/// The purpose a successor's creator states to a member it holds no grant from (M§7.5, spec-gap 226); the dead group
/// is named beside it in the sealed plaintext.
const SUCCESSOR_PURPOSE: &str = "Re-forming a conversation whose mailbox service is gone";

/// Work an event asks for that needs the network, done after the frame or tick that asked for it.
enum Job {
    /// Fetch a received content's blob (M§8.4).
    Blob(Attachment),
    /// Create (or use) the successor of a group whose hub is gone (M§7.5, M§9.4).
    Successor(String),
    /// Deposit the grant this device gives a successor's creator of its own accord (M§7.5, spec-gap 226).
    Vouch { to: String, of: String, envelope: String },
    /// Fetch the ratchet tree a welcome or a GroupInfo names (M§6.4); `attempt` from 1.
    Tree { fetch: TreeFetch, attempt: i64 },
}

/// A received content whose blob is to be fetched, being fetched, or tried again later (spec-gap 106): kept with the
/// device's state as `{group, sender, object, blobs, attempt, next_at, asked}`.
struct Attachment {
    /// The group it came in; empty in a state from before it was kept.
    group: String,
    sender: String,
    object: Value,
    blobs: Value,
    /// From 1.
    attempt: i64,
    next_at: i64,
    /// The user asked for it: from every source.
    asked: bool,
    /// The sources being asked are all it has.
    fetched_all: bool,
}

impl Attachment {
    fn read(v: &Value) -> Attachment {
        let text = |k: &str| v[k].as_str().unwrap_or("").to_string();
        Attachment { group: text("group"), sender: text("sender"), object: v["object"].clone(), blobs: v["blobs"].clone(), attempt: v["attempt"].as_i64().unwrap_or(2),
                     next_at: v["next_at"].as_i64().unwrap_or(0), asked: v["asked"] == json!(true), fetched_all: false }
    }

    fn write(&self) -> Value {
        json!({"group": self.group, "sender": self.sender, "object": self.object, "blobs": self.blobs, "attempt": self.attempt, "next_at": self.next_at, "asked": self.asked})
    }

    /// Which content's it is: an id is the sender's to choose (M§8.5).
    fn key(&self) -> String {
        format!("{} {} {}", self.sender, self.object["id"], self.object["blob"]["sha256"])
    }

    fn waits(&self) -> Output {
        let blob = &self.object["blob"];
        let host = destination(blob["uri"].as_str().unwrap_or(""));
        Output::BlobWaits { group: self.group.clone(), sender: self.sender.clone(), object: self.object.clone(), blobs: self.blobs.clone(),
                            host: host.strip_suffix(":443").unwrap_or(&host).to_string(), size: blob["size"].as_u64().unwrap_or(0) }
    }
}

/// A download that ended, as its task leaves it.
enum Done {
    Blob(String, downloads::Got),
    Tree { fetch: TreeFetch, attempt: i64, got: std::result::Result<Vec<u8>, Miss> },
    Document(String, Option<dsip_core::did::DidDocument>),
}

/// How many DID documents the engine waits for are asked for at once.
const DOCUMENTS_AT_ONCE: usize = 4;

/// A messaging device: the engine, its mailbox connection, and the work it does on the network.
pub struct Messenger<S: Store> {
    m: Engine<S>,
    cfg: Config,
    tls: Option<Arc<rustls::ClientConfig>>,
    conn: Option<Connection>,
    /// Taken offline on purpose: the clock leaves it there until something connects again.
    held_offline: bool,
    /// The store failed while a frame was processed: the engine is ahead of what it holds until it is read again.
    behind: bool,
    /// Unexpected connection loss: redial at this time (§13.2 backoff).
    reconnect_at: Option<i64>,
    /// The current backoff ceiling, seconds (§13.2: initial 1, factor 2, max 60).
    reconnect_ceiling: i64,
    /// The delegation was renewed while bound, and the mailbox has not been told ([`Messenger::tick`]).
    hello_due: bool,
    /// The id of the `hello` said again on the connection and not answered yet.
    hello_sent: Option<String>,
    /// The id of the release sent on this connection, until it is refused or the mailbox's `hello` after it comes.
    release_sent: Option<String>,
    seen: SeenIds,
    /// Answers awaited by request id, taken off the connection before the engine sees them.
    replies: HashMap<String, Option<(Value, String)>>,
    jobs: Vec<Job>,
    /// Blob fetches to try again (spec-gap 106), persisted, as those of `jobs` and `downloading` are.
    pending_blobs: Vec<Attachment>,
    /// The attachments being fetched, by [`Attachment::key`].
    downloading: BTreeMap<String, Attachment>,
    downloads: tokio::task::JoinSet<Done>,
    bounds: Downloads,
    fetcher: Fetcher,
    /// Where our mailbox keeps blobs, as its `hello` last said (M§4.3).
    blob_endpoint: Option<String>,
    /// Ratchet tree fetches to try again (M§6.4): the fetch, its next attempt, and when. Not saved: the engine keeps
    /// what waits for a tree, and a restart asks it again.
    pending_trees: Vec<(TreeFetch, i64, i64)>,
    /// SHA-256 of the trees being fetched or waiting to be fetched again.
    trees_wanted: HashSet<String>,
    /// The identities whose DID documents the engine waits for: the attempt, and when it is made (`None`: under way).
    documents: HashMap<String, (i64, Option<i64>)>,
    /// Ids of the deposits whose ratchet tree could not be uploaded (M§6.4): the engine discarded them, and their
    /// frames are not sent.
    unsent: HashSet<String>,
    http: reqwest::Client,
    /// `did:web` documents fetched for discovery (§7.2), after the files.
    web: Option<Arc<dsip_transport::resolver::WebDocuments>>,
    /// The hints tier, for identities with no document (M§4.2, §8.1 rule 6).
    hints: Option<dsip_transport::hints::HintsClient>,
    /// Mailboxes found through hints: `(DID, URI, reuse until, the extensions the hint listed)`.
    hinted: HashMap<String, (String, String, i64, Vec<String>)>,
}

/// The documents in `files` (each a DID document as JSON; unreadable ones are skipped).
pub fn resolver(files: &[PathBuf]) -> StaticResolver {
    let mut r = StaticResolver::default();
    for f in files {
        if let Ok(text) = std::fs::read_to_string(f) {
            if let Ok(doc) = serde_json::from_str(&text) {
                r.insert(doc);
            }
        }
    }
    r
}

/// The mailbox an identity advertises, chosen by the profile's rules: `(DID, URI)`.
///
/// Spec: M§4.2.
pub fn mailbox_of(identity: &str, resolver: &StaticResolver) -> Result<(String, String)> {
    let doc = dsip_core::did::Resolver::resolve(resolver, identity).ok_or_else(|| Error::NoMailbox(format!("no document for {identity}")))?;
    let entries: Vec<Value> =
        doc.service.iter().filter(|s| s.service_type == "DSIPMailbox").map(|s| s.service_endpoint.clone()).collect();
    let choice = dsip_messaging::client::select_mailbox(&json!({"document_entries": entries}));
    let did = choice["selected"].as_str().ok_or_else(|| Error::NoMailbox(format!("no usable mailbox for {identity}: {choice}")))?.to_string();
    let uri = entries.iter().find(|e| e["mailbox"] == json!(did)).and_then(|e| e["uri"].as_str())
        .ok_or_else(|| Error::NoMailbox(format!("{identity}'s mailbox entry has no uri")))?
        .to_string();
    Ok((did, uri))
}

/// The DID document an identity serves (§7.2, as `did:web` does) to be reachable for messaging: its controller key as
/// `#key-1` (a `JsonWebKey` holding the composite key as an AKP JWK, §7.2), the X-Wing key sealed introductions are
/// encrypted to (M§6.9; core §7.3: the controller key's own key agreement key, never derived from its signing key),
/// and one `DSIPMailbox` service naming its mailbox (M§4.2).
///
/// Spec: §7.2, M§4.2, M§6.9.
pub fn did_document(identity: &str, controller: &KeyPair, mailbox_did: &str, mailbox_uri: &str) -> Value {
    json!({
        "keyAgreement": [{
            "id": format!("{identity}#key-agreement-1"), "type": "JsonWebKey", "controller": identity,
            "publicKeyJwk": dsip_core::did::jwk_ka(controller.ka_public()),
        }],
        "@context": ["https://www.w3.org/ns/did/v1", "https://w3id.org/security/suites/jws-2020/v1"],
        "id": identity,
        "verificationMethod": [{
            "id": format!("{identity}#key-1"), "type": "JsonWebKey", "controller": identity,
            "publicKeyJwk": dsip_core::did::jwk_sig(controller.public()),
        }],
        "authentication": [format!("{identity}#key-1")],
        "assertionMethod": [format!("{identity}#key-1")],
        "service": [{
            "id": format!("{identity}#dsip-mailbox"), "type": "DSIPMailbox",
            "serviceEndpoint": {
                "uri": mailbox_uri, "bindings": ["ws/2.0"], "mailbox": mailbox_did, "priority": 0,
                "profiles": [wire::PROFILE], "accepts": ["text", "audio", "image", "file"],
                "voicemail": {"max_duration_s": 180},
            },
        }],
    })
}

/// The identity JSON [`Engine::open`] takes: the identity, its device and controller keys (each as
/// [`KeyPair::secret_hex`], under the 1.0 member names `device_seed_hex` and `controller_seed_hex`), the delegation
/// to the device and a display name.
pub fn engine_identity(identity: &str, device: &KeyPair, controller: &KeyPair, delegation: &Envelope, display_name: &str) -> String {
    engine_identity_with(identity, device, Some(controller), delegation, display_name, None)
}

/// As [`engine_identity`], with the key agreement key the identity delegated and those it replaced (core §7.3,
/// spec-gaps 179, 236): sealed introductions open with them first. A device that joined without the identity key passes
/// no `controller`, and opens with them alone. The engine keeps them too, and the later state counts, so what another
/// device of the identity passed on is not lost with a host that stopped before it stored it
/// ([`Engine::key_agreement`]).
pub fn engine_identity_with(
    identity: &str,
    device: &KeyPair,
    controller: Option<&KeyPair>,
    delegation: &Envelope,
    display_name: &str,
    key_agreement: Option<&KeyAgreement>,
) -> String {
    let mut v = json!({"identity": identity, "device_seed_hex": device.secret_hex(), "delegation": delegation.frame(),
           "display_name": display_name});
    if let Some(c) = controller {
        v["controller_seed_hex"] = json!(c.secret_hex());
    }
    if let Some(ka) = key_agreement {
        v["key_agreement"] = json!(ka);
    }
    v.to_string()
}

/// HTTPS for a host's own uploads to its mailbox, trusting the same anchors as the `wss` connections (M§5.6: TLS as in
/// §13.2). It follows no redirect. What the messenger itself fetches and uploads is bounded apart ([`Downloads`]).
pub fn http_client(ca: Option<&std::path::Path>) -> Result<reqwest::Client> {
    let mut b = dsip_transport::tls::https().use_rustls_tls().https_only(true).redirect(reqwest::redirect::Policy::none());
    if let Some(ca) = ca {
        for cert in reqwest::Certificate::from_pem_bundle(&std::fs::read(ca)?)? {
            b = b.add_root_certificate(cert);
        }
    }
    Ok(b.build()?)
}

fn frame_id(frame: &str) -> String {
    Envelope::from_frame(frame).ok().and_then(|e| wire::payload_of(&e)).and_then(|p| p["id"].as_str().map(String::from)).unwrap_or_default()
}

fn envelope(frame: &str) -> Result<Envelope> {
    Envelope::from_frame(frame).map_err(|v| Error::Frame(format!("{:?}", v.code)))
}

/// Send one request on a connection to another identity's mailbox and return its answer, closing the connection.
/// [`Error::NoAnswer`] after [`REQUEST_TIMEOUT_S`], also when the connection itself is kept alive.
pub async fn peer_exchange(conn: &mut Connection, frame: &str) -> Result<Value> {
    let env = envelope(frame)?;
    let exchange = async {
        conn.send(&env).await?;
        conn.recv().await?.ok_or(Error::NoAnswer)
    };
    let reply = tokio::time::timeout(Duration::from_secs(REQUEST_TIMEOUT_S), exchange).await.map_err(|_| Error::NoAnswer)??;
    conn.close(tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode::Normal, "done").await;
    wire::read_payload(&envelope(&reply)?).ok_or_else(|| Error::Frame("an answer with no payload".into()))
}

/// A hint schedule on its way to the mailbox, message by message ([`Messenger::hint_schedule_part`]).
///
/// Spec: W§4.5.
pub struct ScheduleUpload {
    batches: std::collections::VecDeque<Vec<Value>>,
    bundle: Option<String>,
    begun: bool,
}

impl ScheduleUpload {
    /// `hints`, in the order of their times, with the credential bundle they name.
    pub fn new(hints: &[dsip_core::envelope::Envelope], credentials: Option<&dsip_transport::hints::Credentials>) -> ScheduleUpload {
        let bundle = credentials.map(|c| c.text.clone());
        ScheduleUpload { batches: dsip_wake::schedule_batches(hints, bundle.as_deref()).into(), bundle, begun: false }
    }

    /// How many messages are still to go.
    pub fn left(&self) -> usize {
        self.batches.len()
    }
}

impl<S: Store> Messenger<S> {
    /// A messenger around `engine`, not yet connected ([`Messenger::connect`]). `pending_blobs` is what
    /// [`Config::host_key`] held when the device last stopped.
    pub fn new(engine: Engine<S>, cfg: Config, pending_blobs: Vec<Value>) -> Result<Messenger<S>> {
        let tls = dsip_transport::tls::client_config(cfg.ca.as_deref())?;
        let http = http_client(cfg.ca.as_deref())?;
        let bounds = Downloads::default();
        let fetcher = Fetcher::new(&bounds, cfg.ca.as_deref())?;
        let pending_blobs = pending_blobs.iter().map(Attachment::read).collect();
        let mut mx = Messenger { m: engine, cfg, tls, conn: None, held_offline: false, behind: false, reconnect_at: None, reconnect_ceiling: 1, hello_due: false, hello_sent: None, release_sent: None,
                                 seen: SeenIds::default(), replies: HashMap::new(), jobs: vec![], pending_blobs, downloading: BTreeMap::new(), downloads: tokio::task::JoinSet::new(),
                                 bounds, fetcher, blob_endpoint: None,
                                 pending_trees: vec![], trees_wanted: HashSet::new(), documents: HashMap::new(), unsent: HashSet::new(), http,
                                 web: None, hints: None, hinted: HashMap::new() };
        mx.follow_delegation();
        mx.refresh_docs();
        mx.queue_trees(); // a welcome that waited for its tree when the device last stopped (M§6.4)
        Ok(mx)
    }

    /// Fetch the `did:web` documents of identities the files do not hold, to find their mailboxes (M§4.2, §7.2).
    pub fn with_did_web(mut self, web: Arc<dsip_transport::resolver::WebDocuments>) -> Messenger<S> {
        self.web = Some(web);
        self
    }

    /// Download within `bounds` instead of the default ones ([`Downloads::default`]).
    pub fn with_downloads(mut self, bounds: Downloads) -> Result<Messenger<S>> {
        self.fetcher = Fetcher::new(&bounds, self.cfg.ca.as_deref())?;
        self.bounds = bounds;
        Ok(self)
    }

    /// Look up the reachability hint of an identity with no document on these hints nodes (M§4.2, §8.1 rule 6).
    pub fn with_hints(mut self, hints: dsip_transport::hints::HintsClient) -> Messenger<S> {
        self.hints = Some(hints);
        self
    }

    /// The mailbox of `identity`, `(DID, URI)` (M§4.2): from its DID document (the files, then fetched when it is a
    /// `did:web`), else from its hint; a document's entries are never passed over for a hint (§8.1 rule 6).
    pub async fn discover_mailbox(&mut self, identity: &str) -> Result<(String, String)> {
        let files = resolver(&self.cfg.resolver_files);
        if let Some(d) = self.document_of(identity).await {
            let mut r = StaticResolver::default();
            r.insert(d);
            return mailbox_of(identity, &r);
        }
        let now = now_s();
        if let Some((did, uri, until, _)) = self.hinted.get(identity) {
            if *until > now {
                return Ok((did.clone(), uri.clone()));
            }
        }
        let hints = self.hints.as_ref().ok_or_else(|| Error::NoMailbox(format!("no document for {identity}, and no hints nodes")))?;
        let hint = hints.lookup(identity, &files, now).await.ok_or_else(|| {
            Error::NoMailbox(format!("no document for {identity}, and no verified hint on {} node(s)", hints.nodes().len()))
        })?;
        // DHT Hints Profile §5: the winner's bundle is where the subject's key record and key agreement delegation
        // are taken from; introductions to it are sealed to that key (core §7.3), else to its record's `#ka`
        for record in &hint.keys {
            self.m.hold_key_record(record);
        }
        if let Some(ka) = &hint.key_agreement {
            self.m.hold_key_agreement(ka, now);
        }
        let entries = dsip_transport::hints::mailbox_entries(&hint);
        let choice = dsip_messaging::client::select_mailbox(&json!({"hint_entries": entries}));
        let did = choice["selected"].as_str().ok_or_else(|| Error::NoMailbox(format!("{identity}'s hint names no usable mailbox: {choice}")))?.to_string();
        let uri = entries.iter().find(|e| e["mailbox"] == json!(did)).and_then(|e| e["uri"].as_str())
            .ok_or_else(|| Error::NoMailbox(format!("{identity}'s hinted mailbox has no uri")))?
            .to_string();
        self.hinted.insert(identity.to_string(), (did.clone(), uri.clone(), hint.expires_at.min(now + HINT_REUSE_S), hint.extensions.clone()));
        Ok((did, uri))
    }

    /// `identity`'s DID document: from the files, else, a `did:web`'s, fetched (§7.2) and held by the engine. `None` for an
    /// identity without one, whose hint says what a document would (§8.1 rule 6). A host reads in it what a hint's
    /// mailbox entry says of others: whether it takes voicemail (M§13.1).
    ///
    /// Spec: §7.2, §8.1.
    pub async fn document_of(&mut self, identity: &str) -> Option<dsip_core::did::DidDocument> {
        let files = resolver(&self.cfg.resolver_files);
        let mut doc = dsip_core::did::Resolver::resolve(&files, identity);
        if doc.is_none() && identity.starts_with("did:web:") {
            if let Some(web) = &self.web {
                web.fetch(&[identity.to_string()]).await;
                doc = web.held(identity);
                if let Some(d) = &doc {
                    self.m.add_document(d.clone()); // §7.4: its delegations verify against it
                }
            }
        }
        doc
    }

    /// Whether `identity` says it supports `extension`, in §8.1's order: its DID document's `dsipExtensions`, or, for
    /// an identity with no document, its verified, unexpired reachability hint's own `dsip.extensions` (the hint
    /// [`Messenger::discover_mailbox`] finds its mailbox in). A host asks before it sends what only a supporting
    /// identity is sent: a profile card on an introduction (`profile-card/1.0`).
    ///
    /// Spec: §19.4 (spec-gap 189), §8.1.
    pub async fn peer_lists(&mut self, identity: &str, extension: &str) -> bool {
        if let Some(d) = self.document_of(identity).await {
            return d.dsip_extensions.iter().any(|e| e == extension);
        }
        if self.discover_mailbox(identity).await.is_err() {
            return false;
        }
        let now = now_s();
        self.hinted.get(identity).is_some_and(|(_, _, until, listed)| *until > now && listed.iter().any(|e| e == extension))
    }

    /// The engine.
    pub fn engine(&self) -> &Engine<S> {
        &self.m
    }

    /// The engine, to act with; send what it returns ([`Messenger::send_frames`]).
    pub fn engine_mut(&mut self) -> &mut Engine<S> {
        &mut self.m
    }

    /// Who the device is and where its mailbox is.
    pub fn config(&self) -> &Config {
        &self.cfg
    }

    /// An HTTPS client for uploads of the host's own to its mailbox ([`http_client`]).
    pub fn http(&self) -> &reqwest::Client {
        &self.http
    }

    /// The connection to the mailbox, when bound.
    pub fn connection(&self) -> Option<&Connection> {
        self.conn.as_ref()
    }

    fn now() -> f64 {
        now_s() as f64
    }

    /// Seal `plain` under a fresh single-use key and upload it to this identity's mailbox, authorized by a signed
    /// `blob-put`: what an `audio`, `image` or `file` content object then carries (`blob`, with
    /// [`UploadedBlob::uploaded`]). Refused when the mailbox advertises a `max_blob_bytes` it exceeds.
    ///
    /// Spec: M§8.4 rules 1–2 (AES-256-GCM, `nonce ‖ ciphertext ‖ tag`, uploaded to the sender's own mailbox), M§5.6.
    pub async fn upload_blob(&mut self, plain: &[u8], content_type: &str) -> Result<UploadedBlob> {
        let caps = &self.conn.as_ref().ok_or(Error::Offline)?.relay.capabilities["mailbox"];
        let endpoint = caps["blob_endpoint"].as_str().ok_or_else(|| Error::Blob("the mailbox advertises no blob_endpoint".into()))?.to_string();
        let max = caps["max_blob_bytes"].as_u64();
        let key: [u8; 32] = rand::random();
        let nonce: [u8; 12] = rand::random();
        let sealed = blob::seal_blob(&key, &nonce, plain);
        if let Some(max) = max.filter(|m| sealed.bytes.len() as u64 > *m) {
            return Err(Error::Blob(format!("{} bytes sealed, over the mailbox's {max}", sealed.bytes.len())));
        }
        let uri = format!("{endpoint}/{}", sealed.sha256);
        let auth = self.m.blob_put(&sealed.sha256, sealed.bytes.len() as f64, Self::now());
        let size = sealed.bytes.len() as u64;
        let (status, answer) = self.fetcher.put(&uri, &format!("DSIP {auth}"), sealed.bytes).await.map_err(|e| Error::Blob(format!("upload: {e}")))?;
        let answer = Envelope::from_frame(&answer).ok().and_then(|e| wire::read_payload(&e)).unwrap_or_default();
        if !matches!(status, 200 | 201) || answer["type"] != "accepted" {
            return Err(Error::Blob(format!("upload refused: {status} {}", answer["reason"])));
        }
        Ok(UploadedBlob { uri, sha256: sealed.sha256, size, key: dsip_core::b64::encode(&key), content_type: content_type.to_string() })
    }

    /// Upload the ratchet trees the engine made for deposits it has just returned (M§6.4: a Welcome or a GroupInfo that
    /// would pass `MAX_MLS_BYTES` with its tree inline names the tree as a blob at this identity's mailbox), each
    /// authorized by a signed `blob-put` and not encrypted. The deposits whose tree could not be uploaded are kept
    /// in `unsent`: the engine has discarded them, and their frames are not sent.
    ///
    /// Spec: M§6.4 (2.0, spec-gap 209), M§5.6.
    /// Impl: one attempt. A commit whose tree does not upload is given up and surfaced, as a commit the hub refuses is;
    /// the application proposes the change again.
    async fn upload_trees(&mut self, host: &mut impl Host<S>) {
        for u in self.m.tree_uploads() {
            let bytes = dsip_core::b64::decode(&u.tree).unwrap_or_default();
            let auth = self.m.blob_put(&u.sha256, u.size as f64, Self::now());
            let outcome = match self.fetcher.put(&u.uri, &format!("DSIP {auth}"), bytes).await {
                Ok((status, answer)) => {
                    let answer = Envelope::from_frame(&answer).ok().and_then(|e| wire::read_payload(&e)).unwrap_or_default();
                    if matches!(status, 200 | 201) && answer["type"] == "accepted" { Ok(()) } else { Err(format!("{status} {}", answer["reason"])) }
                }
                Err(e) => Err(e),
            };
            match outcome {
                Ok(()) => self.m.tree_uploaded(&u.sha256),
                Err(why) => {
                    self.unsent.extend(u.deposits.iter().cloned());
                    for e in self.m.tree_upload_failed(&u.sha256, &why, Self::now()) {
                        host.output(&self.m, Output::Event(e)).await;
                    }
                }
            }
        }
    }

    /// Queue a fetch for every ratchet tree the engine waits for and is not being fetched already (M§6.4).
    fn queue_trees(&mut self) {
        for fetch in self.m.tree_fetches() {
            if self.trees_wanted.insert(fetch.sha256.clone()) {
                self.jobs.push(Job::Tree { fetch, attempt: 1 });
            }
        }
    }

    /// Ask for the DID documents the engine keeps items for, each by its method (§8.1), those that are due.
    ///
    /// Spec: M§6.2 "A leaf whose document is not held" (2.0, spec-gap 269) — asked for before the leaf is judged, and
    /// again with the backoff of a content blob's retries (M§8.4).
    /// Impl: without `did:web` fetching nothing is asked; a document may still come with the resolver files.
    fn fetch_documents(&mut self) {
        let wanted = self.m.documents_wanted();
        self.documents.retain(|did, _| wanted.contains(did));
        let Some(web) = &self.web else { return };
        let now = now_s();
        for did in wanted {
            if self.documents.values().filter(|(_, at)| at.is_none()).count() >= DOCUMENTS_AT_ONCE {
                return;
            }
            let (attempt, at) = self.documents.get(&did).copied().unwrap_or((1, Some(now)));
            if at.is_none_or(|at| at > now) {
                continue;
            }
            self.documents.insert(did.clone(), (attempt, None));
            let web = web.clone();
            self.downloads.spawn(async move {
                web.fetch(std::slice::from_ref(&did)).await;
                let doc = web.held(&did);
                Done::Document(did, doc)
            });
        }
    }

    /// A DID document the engine waits for was fetched, and what waited is processed; or it was not, and is asked for again.
    async fn document_done(&mut self, host: &mut impl Host<S>, did: String, doc: Option<dsip_core::did::DidDocument>) -> Result<()> {
        match doc {
            Some(doc) => {
                self.documents.remove(&did);
                self.m.add_document(doc);
                let out = self.m.tick(Self::now());
                self.handle(host, out).await?;
                self.save(host)
            }
            None => {
                if let Some((attempt, at)) = self.documents.get_mut(&did) {
                    *at = Some(now_s() + blob::retry_delay_s(*attempt));
                    *attempt += 1;
                }
                Ok(())
            }
        }
    }

    /// Queue the ratchet tree fetches that are due again.
    fn retry_trees(&mut self) {
        let now = now_s();
        let (due, later): (Vec<_>, Vec<_>) = std::mem::take(&mut self.pending_trees).into_iter().partition(|(_, _, at)| *at <= now);
        self.pending_trees = later;
        self.jobs.extend(due.into_iter().map(|(fetch, attempt, _)| Job::Tree { fetch, attempt }));
    }

    /// Begin to fetch the ratchet tree a welcome or a GroupInfo names. It is fetched without the user, whoever named it: there
    /// is no joining without it. One larger than [`Downloads::max_tree_bytes`] is given up at once.
    async fn tree_out(&mut self, host: &mut impl Host<S>, fetch: TreeFetch, attempt: i64) -> Result<()> {
        if fetch.size > self.bounds.max_tree_bytes {
            self.trees_wanted.remove(&fetch.sha256);
            let why = format!("too-large: {} bytes, over {}", fetch.size, self.bounds.max_tree_bytes);
            let out = self.m.tree_unavailable(&fetch.sha256, &why, Self::now());
            return self.handle(host, out).await;
        }
        let place = [Some(&self.cfg.mailbox.1), self.blob_endpoint.as_ref()];
        let home = place.into_iter().flatten().any(|o| destination(o) == destination(&fetch.uri));
        let fetcher = self.fetcher.clone();
        self.downloads.spawn(async move {
            let got = fetcher.get(&fetch.uri, home, fetch.size).await;
            Done::Tree { fetch, attempt, got }
        });
        Ok(())
    }

    /// Hand the engine the ratchet tree fetched, which it uses only when its SHA-256 and size are the reference's (M§6.4). A
    /// fetch that finds nothing is tried again as a content blob's is (M§8.4 "Fetching", spec-gap 106), and given up as
    /// that is.
    async fn tree_done(&mut self, host: &mut impl Host<S>, fetch: TreeFetch, attempt: i64, got: std::result::Result<Vec<u8>, Miss>) -> Result<()> {
        let out = match got {
            Ok(body) => {
                self.trees_wanted.remove(&fetch.sha256);
                self.m.tree_fetched(&fetch.sha256, &dsip_core::b64::encode(&body), Self::now())
            }
            Err(miss) => {
                let object = json!({"blob": {"sha256": fetch.sha256, "size": fetch.size}});
                let busy = matches!(miss, Miss::Busy); // not an attempt
                match blob::fetch_decision(&object, &[miss.tried(&fetch.uri)], if busy { 1 } else { attempt }) {
                    blob::Fetch::Retry => {
                        let retry_in = blob::retry_delay_s(attempt);
                        host.output(&self.m, Output::TreePending { group: fetch.group.clone(), attempt, retry_in }).await;
                        self.pending_trees.push((fetch, attempt + i64::from(!busy), now_s() + retry_in));
                        return Ok(());
                    }
                    blob::Fetch::GiveUp(why) => {
                        self.trees_wanted.remove(&fetch.sha256);
                        self.m.tree_unavailable(&fetch.sha256, &format!("{why} ({miss})"), Self::now())
                    }
                    blob::Fetch::Play(_) => vec![],
                }
            }
        };
        self.handle(host, out).await
    }

    /// Hold every DID document the device resolves from, as the files say now.
    pub fn refresh_docs(&mut self) {
        for f in &self.cfg.resolver_files {
            if let Ok(text) = std::fs::read_to_string(f) {
                if let Ok(doc) = serde_json::from_str(&text) {
                    self.m.add_document(doc);
                }
            }
        }
    }

    /// Write the engine's state and the host's, in one transaction (spec-gap 44).
    pub fn save(&self, host: &impl Host<S>) -> Result<()> {
        if self.behind {
            return Err(dsip_mls::MlsError("not written: the store failed, and was not read again since".into()).into());
        }
        let mut saved = match host.saved() {
            Value::Object(o) => Value::Object(o),
            _ => json!({}),
        };
        // what is not done is fetched again after a restart, whether it was begun or not
        let queued = self.jobs.iter().filter_map(|j| if let Job::Blob(b) = j { Some(b) } else { None });
        saved["pending_blobs"] = self.pending_blobs.iter().chain(self.downloading.values()).chain(queued).map(Attachment::write).collect();
        let db = self.m.store();
        db.atomically(|| {
            self.m.keep_state()?;
            db.put(&self.cfg.host_key, &saved)
        }).inspect_err(|_| self.m.state_not_kept())?;
        Ok(())
    }

    /// After the store failed: go back to what it holds ([`Engine::reopen`]).
    fn read_again(&mut self) -> Result<()> {
        if self.behind {
            self.m.reopen(Self::now())?;
            self.behind = false;
            self.refresh_docs();
        }
        Ok(())
    }

    /// Bind to the mailbox, unless bound: the `hello` (M§4.3), then what the binding that ended took with it, the same
    /// bytes (M§9.3). No sync until asked for.
    pub async fn connect(&mut self, host: &mut impl Host<S>) -> Result<()> {
        if self.conn.is_some() {
            return Ok(());
        }
        self.read_again()?;
        // §7.4: this device's own delegation is under its identity's key, and it checks its own leaf in a welcome as it
        // does the others' (M§6.2): a `did:web`'s is in its document. Fetched again at each connection, as a key replaced
        // there is found no other way
        let own = self.cfg.identity.clone();
        self.document_of(&own).await;
        // M§12.3 (2.0, spec-gap 256): a renewal kept until its time, which has come: this hello presents it
        self.take_kept_renewals(host).await;
        let params = ConnectParams {
            url: self.cfg.mailbox.1.clone(),
            tls: self.tls.clone(),
            device: &self.cfg.device,
            on_behalf_of: Some(self.cfg.identity.clone()),
            delegations: vec![self.cfg.delegation.clone()],
            revocations: self.m.presented_revocations(now_s()),
            supported: Supported::all_known(),
        };
        let conn = {
            let r = resolver(&self.cfg.resolver_files);
            Connection::connect(&params, &r, &mut self.seen).await?
        };
        if conn.relay.did != self.cfg.mailbox.0 {
            return Err(Error::WrongMailbox { expected: self.cfg.mailbox.0.clone(), got: conn.relay.did.clone() });
        }
        host.output(&self.m, Output::Connected { identity: self.cfg.identity.clone(), mailbox: self.cfg.mailbox.0.clone() }).await;
        // M§4.3: where this identity's blobs go, a ratchet tree among them (M§6.4)
        self.blob_endpoint = conn.relay.capabilities["mailbox"]["blob_endpoint"].as_str().map(String::from);
        self.m.set_blob_endpoint(self.blob_endpoint.clone());
        // M§4.3 (2.0, spec-gap 237): whether a release of this identity waits there
        let said = self.m.mailbox_hello(&conn.relay.capabilities, Self::now());
        self.conn = Some(conn);
        self.release_sent = None;
        // this binding was made under the delegation held now
        self.hello_due = false;
        self.hello_sent = None;
        self.held_offline = false;
        self.reconnect_at = None;
        self.reconnect_ceiling = 1;
        for e in said {
            host.output(&self.m, Output::Event(e)).await;
        }
        self.m.grants_reconnected(Self::now());
        let frames = self.m.rebind(Self::now());
        Box::pin(self.upload_trees(host)).await;
        for f in &frames {
            if self.unsent.remove(&frame_id(f)) {
                continue; // M§6.4: its ratchet tree could not be uploaded
            }
            self.conn.as_mut().ok_or(Error::Offline)?.send(&envelope(f)?).await?;
        }
        self.save(host)
    }

    /// Drop the connection and stay offline until [`Messenger::connect`] (what is pending goes at the next binding).
    pub fn go_offline(&mut self) {
        self.conn = None;
        self.held_offline = true;
    }

    /// Stay offline once the connection ends, without dropping it now. Not for a release: the mailbox serves this device
    /// until it takes effect, and [`Messenger::release`] sees to what follows.
    pub fn hold_offline(&mut self) {
        self.held_offline = true;
    }

    /// Ask our mailbox to release this identity, connecting first if need be: 604,800 s later it deletes everything it holds
    /// for the identity and closes the bindings of all its devices. Until then nothing changes for them, and any of them
    /// cancels it ([`Messenger::cancel_release`]). [`Ui::ReleaseWaiting`] says when it takes effect, here and on the
    /// identity's other devices ([`Engine::release_at`] keeps saying it); a refusal comes as [`Event::Error`]
    /// (`mailbox.not-enrolled`: the identity is configured there, and its operator ends it).
    ///
    /// Once it has taken effect the messenger stays offline until [`Messenger::connect`]: the sync after a redial would
    /// enrol the identity again.
    ///
    /// Spec: M§4.1 "Release", M§5.7 (2.0, spec-gap 237).
    /// Impl: `hello` is said again right after the request, since only the mailbox's `hello` says the time. A mailbox from
    /// before releases waited deletes at once and closes the connection before it answers; a connection that ends between
    /// the two is taken for that, and this device stays offline, as it did.
    pub async fn release(&mut self, host: &mut impl Host<S>) -> Result<()> {
        let frame = self.m.release(Self::now());
        self.send_frame(host, &frame).await?;
        self.release_sent = Some(frame_id(&frame));
        self.hello_again().await;
        self.save(host)
    }

    /// Cancel the release that waits for this identity at our mailbox, whichever of its devices asked for it, connecting
    /// first if need be. [`Ui::ReleaseOver`] says it is cancelled; [`Ui::ReleaseWaiting`] on a later binding, that it is not.
    ///
    /// Spec: M§4.1, M§5.7 (2.0, spec-gap 237).
    pub async fn cancel_release(&mut self, host: &mut impl Host<S>) -> Result<()> {
        let frame = self.m.cancel_release(Self::now());
        self.send_frame(host, &frame).await?;
        self.hello_again().await;
        Ok(())
    }

    /// The connection dropped without being asked to: schedule a redial (§13.2). None when it ended because the mailbox
    /// released this identity: the device stays offline until [`Messenger::connect`] (M§4.1; 2.0, spec-gap 237).
    pub fn lost_connection(&mut self) {
        self.conn = None;
        if self.release_sent.take().is_some() || self.m.release_due(Self::now()) {
            self.held_offline = true;
            return;
        }
        self.schedule_reconnect();
    }

    /// The host's word that the network is back: a redial that is waiting (§13.2's backoff) is due now, and the
    /// backoff begins again. Nothing changes while connected, or while held offline. [`Messenger::check_reconnect`]
    /// then dials.
    ///
    /// Impl: as `dsip_transport::agent::Hurry` for a relay: the backoff is for an endpoint that cannot know when its
    /// mailbox can be reached again.
    pub fn reconnect_now(&mut self) {
        if self.conn.is_none() && !self.held_offline && self.reconnect_at.is_some() {
            self.reconnect_at = Some(now_s());
            self.reconnect_ceiling = 1;
        }
    }

    fn schedule_reconnect(&mut self) -> i64 {
        let wait = (rand::random::<u64>() % (self.reconnect_ceiling as u64 + 1)) as i64;
        self.reconnect_at = Some(now_s() + wait);
        self.reconnect_ceiling = (self.reconnect_ceiling * 2).min(60);
        wait
    }

    /// The clock's redial: connect when due, then sync what arrived while away (M§5.4).
    pub async fn check_reconnect(&mut self, host: &mut impl Host<S>) -> Result<()> {
        match self.reconnect_at {
            Some(at) if self.conn.is_none() && !self.held_offline && now_s() >= at => {}
            _ => return Ok(()),
        }
        match self.connect(host).await {
            Ok(()) => self.sync(host, false).await,
            Err(e) => {
                let wait_s = self.schedule_reconnect();
                host.output(&self.m, Output::ReconnectFailed { error: e.to_string(), wait_s }).await;
                Ok(())
            }
        }
    }

    /// Send one frame to the mailbox, connecting first if need be.
    pub async fn send_frame(&mut self, host: &mut impl Host<S>, frame: &str) -> Result<()> {
        if self.conn.is_none() {
            Box::pin(self.connect(host)).await?;
        }
        // M§6.4: a deposit that names a ratchet tree goes after the tree is uploaded, and not at all if it is not
        // (boxed: every path that sends a frame carries this future)
        Box::pin(self.upload_trees(host)).await;
        if self.unsent.remove(&frame_id(frame)) {
            return Err(Error::Blob("the deposit's ratchet tree could not be uploaded; it was not sent".into()));
        }
        let env = envelope(frame)?;
        Ok(self.conn.as_mut().ok_or(Error::Offline)?.send(&env).await?)
    }

    /// Send each frame.
    pub async fn send_frames(&mut self, host: &mut impl Host<S>, frames: &[String]) -> Result<()> {
        for f in frames {
            self.send_frame(host, f).await?;
        }
        Ok(())
    }

    /// Sync (M§5.4); `live` keeps the mailbox pushing.
    pub async fn sync(&mut self, host: &mut impl Host<S>, live: bool) -> Result<()> {
        let frame = self.m.sync_frame(live, Self::now());
        self.send_frame(host, &frame).await
    }

    /// Send `frame`, a request to this device's own mailbox, and wait for its answer, processing every other frame as
    /// it comes.
    pub async fn request(&mut self, host: &mut impl Host<S>, frame: &str) -> Result<Value> {
        Ok(self.request_frame(host, frame).await?.0)
    }

    /// [`Messenger::request`], with the answer's frame as it came beside its payload, for a caller that verifies it.
    async fn request_frame(&mut self, host: &mut impl Host<S>, frame: &str) -> Result<(Value, String)> {
        let id = frame_id(frame);
        self.replies.insert(id.clone(), None);
        let answer = async {
            self.send_frame(host, frame).await?;
            let deadline = tokio::time::Instant::now() + Duration::from_secs(REQUEST_TIMEOUT_S);
            loop {
                if let Some(Some(p)) = self.replies.get(&id) {
                    return Ok(p.clone());
                }
                let conn = self.conn.as_mut().ok_or(Error::Offline)?;
                let frame = match tokio::time::timeout_at(deadline, conn.recv()).await.map_err(|_| Error::NoAnswer)? {
                    Err(dsip_transport::Error::PeerViolation(dsip_transport::conn::OVERSIZE_FRAME)) => {
                        self.m.too_large(); // M§5.4 (spec-gap 180), as in `received`
                        return Err(dsip_transport::Error::PeerViolation(dsip_transport::conn::OVERSIZE_FRAME).into());
                    }
                    r => r?.ok_or(Error::Closed)?,
                };
                self.on_frame(host, &frame).await;
            }
        }
        .await;
        self.replies.remove(&id);
        answer
    }

    /// What our mailbox said of waking devices in its `hello` (`{"profiles": ["wake/0.1"], "kinds": ["message"]}`), or
    /// `None` when it does not wake them, or this messenger is not connected: then it is sent no `wake-register`.
    /// Spec: W§4.4.
    pub fn mailbox_wake(&self) -> Option<&Value> {
        self.conn.as_ref().and_then(|c| c.relay.capabilities.get("wake"))
    }

    /// Register this device with our mailbox to be woken for messages (W§4.2; the mailbox's owner operation, spec-gap
    /// 176): `registration` is the device's signed `WakeRegistration` naming the mailbox, `kinds` the kinds wanted (none:
    /// every kind), `callers` whom the device is woken for: `None` (or [`dsip_wake::CALLERS_ANY`]) for every item stored,
    /// [`dsip_wake::CALLERS_GRANTED`] for all but introductions and grants that answer none of ours, which wait for the
    /// next sync (W§5.1 "Whose call"; 2.0, spec-gap 242). A mailbox from before `callers` refuses a registration that
    /// has it (`transport.routing-refused`). A mailbox seals no hint, so no seal key goes. Returns its verified answer:
    /// `Accepted`, or `Refused` with its reason. A handle revoked for this mailbox ([`Messenger::wake_stop`]) is not
    /// registered again: the mailbox takes it, and it ends at the first wake (W§5.3). Spec: W§4.2, W§4.3.
    pub async fn wake_register(&mut self, host: &mut impl Host<S>, registration: Value, kinds: Option<Vec<String>>, callers: Option<String>)
        -> Result<dsip_transport::wake::Answer> {
        let kinds: Option<Vec<&str>> = kinds.as_ref().map(|k| k.iter().map(String::as_str).collect());
        let msg = dsip_wake::register_message(&self.cfg.device.did(), &self.cfg.mailbox.0, &registration, None, kinds.as_deref(), callers.as_deref(), Self::now() as i64);
        self.wake_request(host, msg).await
    }

    /// End this device's registration at our mailbox (`remove: true`, W§4.2). The gateway is not told: a device that
    /// stops being woken by this mailbox ends it there too, with [`Messenger::wake_stop`].
    pub async fn wake_remove(&mut self, host: &mut impl Host<S>) -> Result<dsip_transport::wake::Answer> {
        let msg = dsip_wake::remove_message(&self.cfg.device.did(), &self.cfg.mailbox.0, Self::now() as i64);
        self.wake_request(host, msg).await
    }

    /// Stop being woken by our mailbox: `remove` to the mailbox (W§4.2) and, at the same time and whatever becomes of it,
    /// `wake-revoke` naming the mailbox to `gateway`, which issued `handle` to `wake_key` (W§5.3). With the mailbox out
    /// of reach the revocation is sent all the same. Another waker of the handle (a relay) keeps waking this device.
    ///
    /// The handle is not for this mailbox any more: a device that returns to it enrols again
    /// ([`dsip_transport::wake::enrol`]) and registers the new handle. To give a handle up altogether, revoke it for
    /// every waker with [`dsip_transport::wake::revoke`].
    ///
    /// Spec: W§5.3 (2.0, spec-gap 243: sent with `remove`, and when a `remove` is not acknowledged).
    pub async fn wake_stop(&mut self, host: &mut impl Host<S>, client: &dsip_transport::wake::WakeClient, gateway: &str,
                           wake_key: &dsip_core::keys::KeyPair, handle: &str) -> dsip_transport::wake::Stopped<Error> {
        let mailbox = self.cfg.mailbox.0.clone();
        let revoke = dsip_transport::wake::revoke(client, gateway, wake_key, handle, Some(&mailbox));
        let (removed, revoked) = tokio::join!(self.wake_remove(host), revoke);
        dsip_transport::wake::Stopped { removed, revoked }
    }

    /// Whether our mailbox keeps hint schedules (`hint_schedule` in its `wake` capability, W§4.4): then
    /// [`Messenger::hint_schedule`] may be sent to it.
    pub fn mailbox_keeps_schedules(&self) -> bool {
        self.mailbox_wake().is_some_and(|w| w["hint_schedule"] == serde_json::json!(true))
    }

    /// Leave `hints` with our mailbox, to be published at their times while this device sleeps (W§4.5): scheduled
    /// hints in the order of their times ([`dsip_transport::hints::schedule`]). They go in as many messages as the
    /// frame cap needs, the first with `replace`, so what the mailbox held for this device before is dropped, and
    /// with `credentials`, the credential bundle the hints name ([`dsip_transport::hints::credentials`]), which the
    /// mailbox keeps and publishes with them. No hints ends the schedule. Returns the mailbox's verified answer to
    /// the last message, or the first refusal.
    /// Spec: W§4.5 (2.0, spec-gap 205).
    pub async fn hint_schedule(&mut self, host: &mut impl Host<S>, hints: &[dsip_core::envelope::Envelope],
                               credentials: Option<&dsip_transport::hints::Credentials>) -> Result<dsip_transport::wake::Answer> {
        let mut upload = ScheduleUpload::new(hints, credentials);
        loop {
            if let Some(answer) = self.hint_schedule_part(host, &mut upload).await? {
                return Ok(answer);
            }
        }
    }

    /// Send the next message of `upload` and wait for the mailbox's answer: `None` while more are to go, then what
    /// [`Messenger::hint_schedule`] returns. A schedule of a week is some megabytes; a host that calls this between its
    /// other work has messages sent and received meanwhile. Given up part way, the mailbox keeps the hints it has.
    /// Spec: W§4.5.
    pub async fn hint_schedule_part(&mut self, host: &mut impl Host<S>, upload: &mut ScheduleUpload) -> Result<Option<dsip_transport::wake::Answer>> {
        let Some(batch) = upload.batches.pop_front() else {
            return Ok(Some(dsip_transport::wake::Answer::Accepted { handle: None }));
        };
        // Impl: the first message carries the bundle and replaces; the mailbox holds the bundle for the ones that follow
        let first = !std::mem::replace(&mut upload.begun, true);
        let bundle = upload.bundle.as_deref().filter(|_| first);
        let msg = dsip_wake::schedule_message(&self.cfg.device.did(), &self.cfg.mailbox.0, &batch, first, bundle, Self::now() as i64);
        let answer = self.wake_request(host, msg).await?;
        let over = upload.batches.is_empty() || !matches!(answer, dsip_transport::wake::Answer::Accepted { .. });
        Ok(over.then_some(answer))
    }

    async fn wake_request(&mut self, host: &mut impl Host<S>, msg: Value) -> Result<dsip_transport::wake::Answer> {
        let id = msg["id"].as_str().unwrap_or_default().to_string();
        let frame = dsip_core::envelope::sign(&msg, &self.cfg.device, &self.cfg.device.kid()).frame();
        let (_, answer) = self.request_frame(host, &frame).await?;
        let r = resolver(&self.cfg.resolver_files);
        Ok(dsip_transport::wake::read_reply(&self.cfg.mailbox.0, &r, &answer, &id, Self::now() as i64)?)
    }

    /// The next frame from the mailbox, or `None` for a closed connection; pending for ever while offline. Cancel-safe:
    /// a frame not yet returned stays on the connection.
    pub async fn recv(&mut self) -> Option<Result<Option<String>>> {
        match self.conn.as_mut() {
            Some(c) => Some(c.recv().await.map_err(Error::from)),
            None => std::future::pending().await,
        }
    }

    /// What [`Messenger::recv`] returned: a frame processed, or the connection's end handled.
    pub async fn received(&mut self, host: &mut impl Host<S>, r: Result<Option<String>>) {
        match r {
            Ok(Some(text)) => self.on_frame(host, &text).await,
            Ok(None) => {
                host.output(&self.m, Output::Disconnected).await;
                self.lost_connection();
            }
            Err(e) => {
                if matches!(e, Error::Transport(dsip_transport::Error::PeerViolation(dsip_transport::conn::OVERSIZE_FRAME))) {
                    // M§5.4 (spec-gap 180): the same sync would bring the same frame; the next asks for fewer items.
                    // Already at one, the redial's backoff (§13.2) is the wait before the same sync.
                    self.m.too_large();
                }
                host.output(&self.m, Output::ConnectionError(e.to_string())).await;
                self.lost_connection();
            }
        }
    }

    /// One frame from the mailbox: an answer a request waits for, or the engine's to process.
    pub async fn on_frame(&mut self, host: &mut impl Host<S>, frame: &str) {
        let p = Envelope::from_frame(frame).ok().and_then(|e| wire::read_payload(&e)).unwrap_or_default();
        if self.hello_sent.is_some() && p["in_reply_to"].as_str() == self.hello_sent.as_deref() && matches!(p["type"].as_str(), Some("hello" | "error")) {
            // §13.2, §20.5: the mailbox's answer to the hello said again is verified like its first; one that does
            // not verify, or a refusal, and the binding is made anew
            let sent = self.hello_sent.take().unwrap_or_default();
            let r = resolver(&self.cfg.resolver_files);
            self.release_sent = None; // it did not end the connection
            if !self.conn.as_mut().is_some_and(|c| c.hello_answer(frame, &sent, &r, &Supported::all_known())) {
                host.output(&self.m, Output::Disconnected).await;
                self.lost_connection();
                return;
            }
            // M§4.3 (2.0, spec-gap 237): whether a release waits, as this hello says it
            let said = self.conn.as_ref().map(|c| c.relay.capabilities.clone()).unwrap_or_default();
            let out = self.m.mailbox_hello(&said, Self::now());
            if !out.is_empty() {
                for e in out {
                    host.output(&self.m, Output::Event(e)).await;
                }
                if let Err(e) = self.save(host) {
                    host.output(&self.m, Output::Error(e.to_string())).await;
                }
            }
            return;
        }
        if p["type"] == "error" && self.release_sent.is_some() && p["in_reply_to"].as_str() == self.release_sent.as_deref() {
            self.release_sent = None; // refused: nothing ends
        }
        if let Some(slot) = p["in_reply_to"].as_str().and_then(|id| self.replies.get_mut(id)) {
            if slot.is_none() && p["type"] != "items" {
                *slot = Some((p, frame.to_string()));
                return;
            }
        }
        self.refresh_docs();
        host.frame_in(&self.m, &p);
        // written before anything of it is answered, acknowledged or shown (M§5.4, M§10.2)
        let out = self.m.inbound_kept(frame, Self::now());
        host.frame_done(&self.m);
        let out = match out {
            Ok(out) => out,
            Err(e) => {
                self.behind = true;
                host.output(&self.m, Output::Error(format!("a frame of the mailbox could not be stored, and is asked for again: {e}"))).await;
                let _ = self.read_again(); // else tried at the next connect
                host.output(&self.m, Output::Disconnected).await;
                self.lost_connection();
                return;
            }
        };
        if let Err(e) = self.handle(host, out).await {
            host.output(&self.m, Output::Error(e.to_string())).await;
        }
    }

    /// Hold `delegation`, the renewal of this device's delegation (its host issued it with the identity key, as
    /// `dsip_transport::identity::Identity::renew_delegation` does, or was given it): the next `hello` to the mailbox
    /// and to other identities' mailboxes presents it, and so does every deposit from now on. On its ticks the engine
    /// then uploads fresh KeyPackages and commits an Update in each group whose leaf of this device carries the
    /// delegation before ([`Engine::set_delegation`], [`Engine::leaves_to_renew`]). The host keeps the delegation with
    /// the identity it opens the engine from.
    ///
    /// While bound, the next [`Messenger::tick`] says `hello` again on the connection with the renewal, so that the
    /// device's access lasts as long as the new delegation and not only as long as the one it bound with.
    ///
    /// A host that follows its phone's delegation may hand over the one held already: nothing is done then.
    ///
    /// Spec: §7.4 "Lifetime" (2.0, spec-gap 231) and "What a delegation made lasts as long as the delegation" (2.0,
    /// spec-gap 234: a device renews by sending `hello` again with its new delegation); M§4.3; M§6.2 "Renewal".
    pub fn set_delegation(&mut self, delegation: Envelope) -> Result<()> {
        if delegation == self.cfg.delegation && delegation == *self.m.delegation() {
            return Ok(());
        }
        self.m.set_delegation(&delegation.frame())?;
        self.cfg.delegation = delegation;
        self.hello_due = self.conn.is_some();
        Ok(())
    }

    /// Present the delegation the engine holds, when it took a renewal from another device of the identity: in the next
    /// `hello`, which is said again on the connection there is.
    ///
    /// Spec: M§12.3 "After" (2.0, spec-gap 256).
    fn follow_delegation(&mut self) {
        if self.cfg.delegation != *self.m.delegation() {
            self.cfg.delegation = self.m.delegation().clone();
            self.hello_due = self.conn.is_some();
        }
    }

    /// Take a renewal that was ahead of this device's clock and is no longer ([`Engine::take_kept_renewals`]), bound or
    /// not: a delegation that ran out meanwhile binds nowhere.
    ///
    /// Spec: M§12.3 "Receiving" (2.0, spec-gap 256).
    async fn take_kept_renewals(&mut self, host: &mut impl Host<S>) {
        let out = self.m.take_kept_renewals(Self::now());
        if out.is_empty() {
            return;
        }
        self.follow_delegation();
        for e in out {
            host.output(&self.m, Output::Event(e)).await;
        }
        if let Err(e) = self.save(host) {
            host.output(&self.m, Output::Error(e.to_string())).await;
        }
    }

    /// Say `hello` again to the mailbox with the delegation held now (§7.4, §13.2; 2.0, spec-gap 234). A mailbox
    /// from before the rule does not answer, and the binding stays as it was.
    async fn hello_again(&mut self) {
        self.hello_due = false;
        let params = ConnectParams {
            url: self.cfg.mailbox.1.clone(),
            tls: self.tls.clone(),
            device: &self.cfg.device,
            on_behalf_of: Some(self.cfg.identity.clone()),
            delegations: vec![self.cfg.delegation.clone()],
            revocations: self.m.presented_revocations(now_s()),
            supported: Supported::all_known(),
        };
        let Some(conn) = self.conn.as_mut() else { return };
        match conn.hello_again(&params).await {
            Ok(id) => self.hello_sent = Some(id),
            Err(_) => self.lost_connection(),
        }
    }

    /// The engine's clock (M§9.4 retries and outages, M§10.3, M§11.2, M§6.5 gaps), and blob fetches that are due again
    /// (spec-gap 106); the engine's clock waits while there is no connection. Call once a second.
    pub async fn tick(&mut self, host: &mut impl Host<S>) {
        self.downloads_done(host).await;
        self.retry_grants(host).await;
        self.take_kept_renewals(host).await;
        if self.hello_due {
            self.hello_again().await;
        }
        if self.conn.is_some() {
            self.refresh_docs();
            self.retry_trees();
            self.fetch_documents();
            let out = self.m.tick(Self::now());
            if let Err(e) = self.handle(host, out).await {
                host.output(&self.m, Output::Error(e.to_string())).await;
            }
        }
    }

    /// Queue the blob fetches that are due again (spec-gap 106); they run at the next [`Messenger::settle`].
    pub fn retry_blobs(&mut self, host: &impl Host<S>) -> Result<()> {
        let now = now_s();
        let (due, later): (Vec<_>, Vec<_>) = std::mem::take(&mut self.pending_blobs).into_iter().partition(|p| p.next_at <= now);
        self.pending_blobs = later;
        if due.is_empty() {
            return Ok(());
        }
        self.jobs.extend(due.into_iter().map(Job::Blob));
        self.save(host)
    }

    /// Wait until what was set going is settled (every deposit answered), processing frames and the clock as they
    /// come, and running the work events asked for; at most [`SETTLE_S`], and not at all without a connection. Downloads are
    /// begun here and not waited for: what they came to is an output of a later call, or of [`Messenger::tick`].
    pub async fn settle(&mut self, host: &mut impl Host<S>) {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(SETTLE_S);
        // one clock for the whole wait: a sleep begun anew after every frame never ends while frames keep coming
        let mut clock = tokio::time::interval_at(tokio::time::Instant::now() + Duration::from_secs(1), Duration::from_secs(1));
        loop {
            self.downloads_done(host).await;
            self.run_jobs(host).await;
            if self.m.settled() || tokio::time::Instant::now() >= deadline {
                return;
            }
            let Some(conn) = self.conn.as_mut() else { return };
            tokio::select! {
                frame = conn.recv() => {
                    let r = frame.map_err(Error::from);
                    self.received(host, r).await;
                }
                Some(done) = self.downloads.join_next() => self.download_done(host, done).await,
                _ = clock.tick() => self.tick(host).await,
            }
        }
    }

    /// Act on what the engine emitted: frames to the mailbox, syncs, work queued, the rest to the host.
    ///
    /// A renewed delegation for another device is saved before it goes: whether another is sent depends on it (M§12.3
    /// "Once"; 2.0, spec-gap 256).
    pub async fn handle(&mut self, host: &mut impl Host<S>, out: Vec<Event>) -> Result<()> {
        self.follow_delegation();
        if out.iter().any(|e| matches!(e, Event::Ui(Ui::DelegationRenewalSent { .. }))) {
            self.save(host)?;
        }
        for e in out {
            match e {
                Event::Send { send } => {
                    if let Err(err) = self.send_frame(host, &send).await {
                        host.output(&self.m, Output::Error(err.to_string())).await;
                    }
                }
                Event::Sync { .. } => {
                    // spec-gap 58: a refused commit syncs past the winning one before anything is re-proposed
                    if let Err(err) = self.sync(host, false).await {
                        host.output(&self.m, Output::Error(err.to_string())).await;
                    }
                }
                Event::KeyPackages { .. } => {}
                e => {
                    match &e {
                        Event::Ui(Ui::Message { group, from, object, blobs, .. }) if object.get("blob").is_some() => {
                            // the item is committed; a fetch that finds nothing is tried again (spec-gap 106)
                            self.jobs.push(Job::Blob(Attachment { group: group.clone(), sender: from.clone(), object: object.clone(), blobs: blobs.clone(),
                                                                  attempt: 1, next_at: 0, asked: false, fetched_all: false }));
                        }
                        Event::SuccessorDue { successor_due: SuccessorDue { group, .. } } => self.jobs.push(Job::Successor(group.clone())),
                        Event::Ui(Ui::SuccessorVouched { to, of, envelope, .. }) => {
                            self.jobs.push(Job::Vouch { to: to.clone(), of: of.clone(), envelope: envelope.clone() });
                        }
                        Event::Ui(Ui::Granted { by, .. }) => {
                            // M§7.5 (spec-gap 226): a successor that waited for this member's grant is tried again
                            for dead in self.m.successors_waiting_on(by) {
                                if !self.jobs.iter().any(|j| matches!(j, Job::Successor(d) if *d == dead)) {
                                    self.jobs.push(Job::Successor(dead));
                                }
                            }
                        }
                        _ => {}
                    }
                    host.output(&self.m, Output::Event(e)).await;
                }
            }
        }
        self.queue_trees(); // M§6.4: a welcome, or an external join, that waits for its ratchet tree
        self.save(host)
    }

    async fn run_jobs(&mut self, host: &mut impl Host<S>) {
        self.queue_trees(); // M§6.4: an external join the application asked the engine for may wait for a tree
        while !self.jobs.is_empty() {
            let result = match self.jobs.remove(0) {
                Job::Blob(want) => {
                    self.blob_out(host, want).await;
                    self.save(host)
                }
                Job::Tree { fetch, attempt } => Box::pin(self.tree_out(host, fetch, attempt)).await,
                Job::Vouch { to, of, envelope } => {
                    let sent = self.deposit_first_contact(&to, "grant", &envelope).await;
                    if sent.is_err() {
                        // not delivered: the creator's next introduction naming the group is answered again
                        self.m.vouch_failed(&of, &to);
                    }
                    sent.map_err(|e| Error::Refused(format!("the grant to {to} for the successor of {of}: {e}"))).and_then(|()| self.save(host))
                }
                Job::Successor(dead) => match self.successor(host, &dead).await {
                    Ok(()) => Ok(()),
                    Err(e) => {
                        // M§9.4 (spec-gap 72): the hand-over is retried with the §13.2 backoff; the items stay pending
                        self.m.successor_failed(&dead);
                        host.output(&self.m, Output::SuccessorRetry { of: dead, error: e.to_string() }).await;
                        Ok(())
                    }
                },
            };
            if let Err(e) = result {
                host.output(&self.m, Output::Error(e.to_string())).await;
            }
        }
    }

    /// Create the successor of `dead`, whose hub is gone: same conversation, this mailbox as hub, the last known roster
    /// re-added (M§7.5); or use the one this device converged on. The pending items follow (M§9.4). The messenger does
    /// this itself when the engine says a successor is due.
    ///
    /// A mailbox gives `successor_of` no weight (M§7.5, spec-gap 226): a member this identity holds no live grant from
    /// is first sent a sealed introduction naming the dead group, which its device answers with a grant of its own
    /// accord. The successor is created when the engine says so ([`dsip_messaging_device::messenger::Messenger::successor_grants`]:
    /// every member has granted, or some have and the wait is over); until then [`Output::SuccessorWaiting`]. It is
    /// tried again when a grant arrives, and with the §13.2 backoff. Members it was created without are added when
    /// their grants arrive, by the same two triggers ([`Output::SuccessorAdding`]).
    pub async fn successor(&mut self, host: &mut impl Host<S>, dead: &str) -> Result<()> {
        let now = Self::now();
        if let Some(w) = self.m.successor(dead) {
            host.output(&self.m, Output::SuccessorExists { group: w.clone(), of: dead.into() }).await;
            let frames = self.m.create_successor(dead, &BTreeMap::new(), now)?;
            self.send_frames(host, &frames).await?;
            return self.successor_rest(host, dead, &w).await;
        }
        let grants = self.m.successor_grants(dead, now);
        let waiting = self.successor_ask(host, dead, &grants).await;
        if !grants.create {
            self.m.successor_failed(dead);
            self.save(host)?;
            host.output(&self.m, Output::SuccessorWaiting { of: dead.into(), on: waiting }).await;
            return Ok(());
        }
        let mut answers = BTreeMap::new();
        for peer in grants.granted {
            // M§7.5 (spec-gap 226): served on the terms of any fetch, with the grant held from the member
            let a = self.fetch_key_packages(host, &peer, Some(dead)).await.map_err(|e| Error::Refused(format!("{peer}'s KeyPackages: {e}")))?;
            answers.insert(peer, a);
        }
        let frames = self.m.create_successor(dead, &answers, Self::now())?;
        let gid = frames.first().and_then(|f| Envelope::from_frame(f).ok()).and_then(|e| wire::payload_of(&e))
            .and_then(|p| p["groups"][0]["group"].as_str().map(String::from)).unwrap_or_default();
        host.output(&self.m, Output::SuccessorCreated { group: gid, of: dead.into() }).await;
        let left_out = self.m.successor_grants(dead, Self::now()).left_out;
        if !left_out.is_empty() {
            // M§7.5: created without them; they are added as they grant, at the next attempt
            self.m.successor_failed(dead);
            host.output(&self.m, Output::SuccessorWaiting { of: dead.into(), on: left_out }).await;
        }
        self.save(host)?;
        self.send_frames(host, &frames).await
    }

    /// Send the members of `grants.ask` the sealed introduction naming `dead` (M§7.5, spec-gap 226): the members
    /// whose grant is waited for after that.
    async fn successor_ask(&mut self, host: &mut impl Host<S>, dead: &str, grants: &SuccessorGrants) -> Vec<String> {
        let mut waiting = grants.waiting.clone();
        for peer in &grants.ask {
            let made = self.m.introduce_successor(peer, dead, SUCCESSOR_PURPOSE, Self::now()).map_err(Error::from);
            let sent = match made {
                Ok(intro) => {
                    // M§14.1 (spec-gap 81): our own mailbox is told first, so the grant that answers is not rate-limited
                    let _ = self.send_frame(host, &intro.send).await;
                    self.deposit_first_contact(peer, "introduction", &intro.envelope).await
                }
                Err(e) => Err(e),
            };
            if let Err(e) = sent {
                self.m.successor_ask_failed(dead, peer);
                host.output(&self.m, Output::Error(format!("the introduction to {peer} for the successor of {dead}: {e}"))).await;
            }
            waiting.push(peer.clone());
        }
        waiting
    }

    /// The members the successor `group`, which this device created for `dead`, was created without (M§7.5): those
    /// whose grant is held now are fetched and added in one commit; the others are asked when they have not been.
    /// While any is left out it is tried again with the backoff. Nothing when nobody is left out, or when this
    /// device converged on another successor.
    async fn successor_rest(&mut self, host: &mut impl Host<S>, dead: &str, group: &str) -> Result<()> {
        let grants = self.m.successor_grants(dead, Self::now());
        if grants.left_out.is_empty() {
            return Ok(());
        }
        self.successor_ask(host, dead, &grants).await;
        let mut answers = BTreeMap::new();
        for peer in &grants.granted {
            match self.fetch_key_packages(host, peer, Some(dead)).await {
                Ok(a) => drop(answers.insert(peer.clone(), a)),
                Err(e) => host.output(&self.m, Output::Error(format!("{peer}'s KeyPackages for the successor of {dead}: {e}"))).await,
            }
        }
        self.m.successor_failed(dead); // until every member is in: the next attempt finds who is still left out
        if !answers.is_empty() {
            let members: Vec<String> = answers.keys().cloned().collect();
            match self.m.successor_add(dead, &answers, Self::now()) {
                Ok(frame) => {
                    host.output(&self.m, Output::SuccessorAdding { group: group.into(), of: dead.into(), members }).await;
                    self.save(host)?;
                    return self.send_frame(host, &frame).await;
                }
                Err(e) => host.output(&self.m, Output::Error(format!("adding {} to the successor of {dead}: {e}", members.join(", ")))).await,
            }
        }
        self.save(host)
    }

    /// Deposit `grant`, a signed grant this identity issued to `to` (a renewal, a changed share or card), at `to`'s
    /// mailbox. `true` once accepted. `false` when the mailbox could not be reached or could not store it
    /// (`mailbox.quota-exceeded`): it is kept with the device's state and deposited again on [`Messenger::tick`], with the
    /// §13.2 backoff (up to an hour), until its `expires_at`, up to 7 days; [`Output::GrantDelivered`] says when that
    /// succeeded and [`Output::GrantUndelivered`] when it did not. An error is
    /// final: a grant that ended, one to a blocked identity, or another refusal.
    ///
    /// A grant kept is not sent any more once another that follows it is given here, once the host says it was withdrawn
    /// ([`Messenger::withdraw_grant`], [`Messenger::withdraw_grants_to`]), or once its grantee is blocked.
    ///
    /// Spec: M§14.1, M§9.3, M§4.4 (2.0, spec-gap 241), core §19.4 "Validity of a grant's delivery" (spec-gap 254).
    pub async fn deposit_grant(&mut self, host: &impl Host<S>, to: &str, grant: &str) -> Result<bool> {
        if !self.m.queue_grant(to, grant, Self::now()) {
            return Err(Error::Refused("not a grant that can still be deposited".into()));
        }
        self.save(host)?; // before the deposit: a device that stops here deposits it again
        let delivery = self.try_grant(to, grant).await;
        self.save(host)?;
        match delivery {
            Delivery::Accepted => Ok(true),
            Delivery::Kept => Ok(false),
            Delivery::Refused(reason) => Err(Error::Refused(format!("grant refused: {reason}"))),
        }
    }

    /// The owner withdrew grant `id`: it is not deposited any more, if it was kept. Whether it was. The host says so for
    /// each grant it revokes. Spec: core §19.4.
    pub fn withdraw_grant(&mut self, host: &impl Host<S>, id: &str) -> Result<bool> {
        let kept = self.m.withdraw_grant(id);
        self.save(host).map(|()| kept)
    }

    /// The owner withdrew every grant to `identity`: none kept is deposited any more. How many there were.
    /// Spec: core §19.4.
    pub fn withdraw_grants_to(&mut self, host: &impl Host<S>, identity: &str) -> Result<usize> {
        let kept = self.m.withdraw_grants_to(identity);
        self.save(host).map(|()| kept)
    }

    /// One deposit of a queued grant, and what its answer made of it.
    async fn try_grant(&mut self, to: &str, grant: &str) -> Delivery {
        let answer = self.first_contact_answer(to, "grant", grant).await; // no mailbox found, or no answer: kept
        self.m.grant_answered(grant, answer.ok().as_ref(), Self::now())
    }

    /// Deposit the queued grants that are due again, and say which will not be delivered.
    async fn retry_grants(&mut self, host: &mut impl Host<S>) {
        let mut over: Vec<(String, String, String)> = self.m.grants_undelivered(Self::now()).into_iter()
            .map(|g| (g.to, g.grant, "not taken before it expired, or before newer ones needed its place".to_string())).collect();
        let due = self.m.grants_due(Self::now());
        if over.is_empty() && due.is_empty() {
            return;
        }
        let mut accepted = vec![];
        for g in due {
            match self.try_grant(&g.to, &g.grant).await {
                Delivery::Accepted => accepted.push(g),
                Delivery::Refused(reason) => over.push((g.to, g.grant, reason)),
                Delivery::Kept => {}
            }
        }
        if let Err(e) = self.save(host) {
            host.output(&self.m, Output::Error(e.to_string())).await;
        }
        for g in accepted {
            host.output(&self.m, Output::GrantDelivered { to: g.to, grant: g.grant }).await;
        }
        for (to, grant, error) in over {
            host.output(&self.m, Output::GrantUndelivered { to, grant, error }).await;
        }
    }

    /// Deposit an introduction or a grant (`class`) for `recipient` at its mailbox (M§14.1, spec-gap 54).
    async fn deposit_first_contact(&mut self, recipient: &str, class: &str, envelope: &str) -> Result<()> {
        let answer = self.first_contact_answer(recipient, class, envelope).await?;
        if answer["type"] != "accepted" {
            return Err(Error::Refused(format!("{class} refused: {}", answer["reason"])));
        }
        Ok(())
    }

    /// The payload `recipient`'s mailbox answers a first-contact deposit with.
    async fn first_contact_answer(&mut self, recipient: &str, class: &str, envelope: &str) -> Result<Value> {
        let mut conn = self.peer_connect(recipient).await?;
        let did = conn.relay.did.clone();
        let frame = self.m.first_contact_frame(&did, class, recipient, envelope, Self::now());
        peer_exchange(&mut conn, &frame).await
    }

    /// A short-lived connection to another identity's mailbox (M§5.5 fetch, M§14.1 first contact).
    pub async fn peer_connect(&mut self, identity: &str) -> Result<Connection> {
        let (did, uri) = self.discover_mailbox(identity).await?;
        let r = resolver(&self.cfg.resolver_files);
        let params = ConnectParams {
            url: uri,
            tls: self.tls.clone(),
            device: &self.cfg.device,
            on_behalf_of: Some(self.cfg.identity.clone()),
            delegations: vec![self.cfg.delegation.clone()],
            revocations: vec![],
            supported: Supported::all_known(),
        };
        let conn = Connection::connect(&params, &r, &mut self.seen).await?;
        if conn.relay.did != did {
            return Err(Error::WrongMailbox { expected: did, got: conn.relay.did.clone() });
        }
        Ok(conn)
    }

    /// The `key-packages` answer for `target` (M§5.5): from its mailbox, or this identity's own over the bound
    /// connection, so no second binding displaces it. `successor_of` names the dead group a successor is created for
    /// (M§7.5; a mailbox gives it no weight, spec-gap 226). A grant held from `target` is presented (M§14.2).
    pub async fn fetch_key_packages(&mut self, host: &mut impl Host<S>, target: &str, successor_of: Option<&str>) -> Result<Value> {
        let so = successor_of.map(String::from);
        let payload = if target == self.cfg.identity {
            let mailbox = self.cfg.mailbox.0.clone();
            let frame = self.m.fetch_frame(&mailbox, target, Self::now(), so);
            self.request(host, &frame).await?
        } else {
            let mut conn = self.peer_connect(target).await?;
            let did = conn.relay.did.clone();
            let frame = self.m.fetch_frame(&did, target, Self::now(), so);
            peer_exchange(&mut conn, &frame).await?
        };
        if payload["type"] != "key-packages" {
            return Err(Error::Refused(format!("key-package-fetch refused: {} {}", payload["type"], payload["reason"])));
        }
        Ok(payload)
    }

    /// Fetch the blob of a received content the user asks for, from every source it has: this identity's mailbox's copy
    /// first, then the content's own `uri`. What [`Output::BlobWaits`] named, or a content of a thread
    /// ([`Engine::thread`]; `blobs` may be null). It starts at the next [`Messenger::settle`], and ends as
    /// [`Output::Blob`] or [`Output::BlobGaveUp`], also across a restart. [`Downloads::max_blob_bytes`] and
    /// [`Downloads::addresses`] hold for it too.
    ///
    /// Spec: M§8.4 rules 5 to 7.
    pub fn fetch_blob(&mut self, group: &str, sender: &str, object: &Value, blobs: &Value) {
        let want = Attachment { group: group.into(), sender: sender.into(), object: object.clone(), blobs: blobs.clone(), attempt: 1, next_at: 0, asked: true, fetched_all: false };
        if let Some(under_way) = self.downloading.get_mut(&want.key()) {
            under_way.asked = true; // it goes on to the sources that waited, if those it asks have nothing
            return;
        }
        self.pending_blobs.retain(|p| p.key() != want.key());
        self.jobs.retain(|j| !matches!(j, Job::Blob(b) if b.key() == want.key()));
        self.jobs.push(Job::Blob(want));
    }

    /// How many downloads are under way: a host that is about to stop may wait for them, calling [`Messenger::tick`]. An
    /// attachment that is not done then is fetched again after the restart.
    pub fn downloads_under_way(&self) -> usize {
        self.downloads.len()
    }

    /// Delete the message `id` of the thread of `group` on this device, with its attachment's file; one waiting or being
    /// fetched is not fetched. Whether there was such a message. What the engine alone does is [`Engine::forget_message`].
    /// An error of the file's deletion comes after the message is gone.
    pub fn forget_message(&mut self, host: &impl Host<S>, group: &str, id: &str) -> Result<bool> {
        let gone = self.m.thread(group).into_iter().filter(|m| m["object"]["id"] == id).collect();
        let was = self.m.forget_message(group, id);
        let files = self.forget_files(gone);
        self.save(host)?;
        files?;
        Ok(was)
    }

    /// Delete every message of the thread of `group` on this device, as [`Messenger::forget_message`] does one. How many
    /// there were.
    pub fn forget_thread(&mut self, host: &impl Host<S>, group: &str) -> Result<usize> {
        let gone = self.m.thread(group);
        let were = self.m.forget_thread(group);
        let files = self.forget_files(gone);
        self.save(host)?;
        files?;
        Ok(were)
    }

    /// The attachments of the messages `gone`: their files deleted, their fetches given up. One under way ends by itself,
    /// and what it wrote is deleted then (`blob_done`). The first error, all of them having been tried.
    fn forget_files(&mut self, gone: Vec<Value>) -> std::io::Result<()> {
        let mut done = Ok(());
        for m in gone.iter().filter(|m| m["object"]["blob"].is_object()) {
            let text = |k: &str| m[k].as_str().unwrap_or("");
            let key = Attachment::read(&json!({"sender": m["sender"], "object": m["object"]})).key();
            self.pending_blobs.retain(|p| p.key() != key);
            self.jobs.retain(|j| !matches!(j, Job::Blob(b) if b.key() == key));
            self.downloading.remove(&key);
            let file = self.cfg.media_dir.join(blob::file_name(text("group"), text("sender"), &m["object"]));
            match std::fs::remove_file(&file) {
                Err(e) if e.kind() != std::io::ErrorKind::NotFound => done = done.and(Err(e)),
                _ => {}
            }
        }
        done
    }

    /// Whether the conversation of `group` has somebody known in it ([`Start::OwnMailbox`]).
    fn knows_somebody_in(&self, host: &impl Host<S>, group: &str) -> bool {
        let Some(c) = self.m.conversations(Self::now()).into_iter().find(|c| c.group == group || c.predecessors.iter().any(|p| p == group)) else {
            return false;
        };
        c.kind == "personal"
            || c.members.iter().any(|m| *m != self.cfg.identity && (self.m.has_dealt_with(m) || host.knows(m)))
            || self.m.thread(&c.group).iter().any(|x| x["mine"] == json!(true))
    }

    /// Begin a fetch of an attachment, or say that it waits for the user, or that it is not fetched at all.
    async fn blob_out(&mut self, host: &mut impl Host<S>, mut want: Attachment) {
        let give_up = |why: String| Output::BlobGaveUp { id: want.object["id"].clone(), why };
        let blob = &want.object["blob"];
        if blob["key"].as_str().and_then(dsip_core::b64::decode).is_none_or(|k| k.len() != 32) {
            return host.output(&self.m, give_up("no blob key".into())).await;
        }
        let size = blob["size"].as_u64().unwrap_or(0);
        if size > self.bounds.max_blob_bytes {
            return host.output(&self.m, give_up(format!("too-large: {size} bytes, over {}", self.bounds.max_blob_bytes))).await;
        }
        let ours = want.sender == self.cfg.identity; // another device of this identity sent it
        let unasked = !want.asked && self.bounds.start == Start::OwnMailbox;
        if unasked {
            // what is on its way counts as written
            let coming: u64 = self.downloading.values().filter_map(|d| d.object["blob"]["size"].as_u64()).sum();
            if size > self.bounds.unasked_blob_bytes
                || downloads::written_today(&self.cfg.media_dir).saturating_add(coming).saturating_add(size) > self.bounds.unasked_day_bytes
            {
                return host.output(&self.m, want.waits()).await;
            }
        }
        let known = !unasked || self.knows_somebody_in(host, &want.group);
        let own = std::iter::once(self.cfg.mailbox.1.clone()).chain(self.blob_endpoint.clone()).collect();
        let at = downloads::Place { own, blob_endpoint: self.blob_endpoint.clone(), known: known || ours };
        let (sources, others) = downloads::sources(self.bounds.start, want.asked, &want.object, &want.blobs, &at);
        if sources.is_empty() {
            if at.known && self.blob_endpoint.is_none() && self.conn.is_none() {
                // after a restart: the mailbox has not said yet where its copies are
                return self.pending_blobs.push(Attachment { next_at: now_s() + blob::retry_delay_s(1), ..want });
            }
            return host.output(&self.m, want.waits()).await;
        }
        let (fetcher, object, dir, key) = (self.fetcher.clone(), want.object.clone(), self.cfg.media_dir.clone(), want.key());
        let name = blob::file_name(&want.group, &want.sender, &object);
        want.fetched_all = !others;
        self.downloading.insert(key.clone(), want);
        self.downloads.spawn(async move { Done::Blob(key, downloads::attachment(fetcher, sources, object, dir, name).await) });
    }

    /// What an attachment's sources came to. One that found nothing is kept and tried again (spec-gap 106).
    async fn blob_done(&mut self, host: &mut impl Host<S>, key: &str, got: downloads::Got) -> Result<()> {
        let Some(mut want) = self.downloading.remove(key) else {
            // its message was deleted meanwhile
            if let Some(Ok((path, ..))) = got.opened {
                let _ = std::fs::remove_file(path);
            }
            return Ok(());
        };
        for (uri, why) in got.rejected {
            host.output(&self.m, Output::BlobSourceRejected { uri, why }).await;
        }
        let id = want.object["id"].clone();
        let gave_up = match got.opened {
            Some(Ok((path, sha256, from))) => {
                host.output(&self.m, Output::Blob { sender: want.sender, object: want.object, path, sha256, from }).await;
                return self.save(host);
            }
            Some(Err(why)) => format!("not written: {why}"),
            // M§8.4 "Fetching" (spec-gap 106): try again when a source had nothing to serve; never when all served other bytes
            // (one that found no place was not an attempt)
            None => match blob::fetch_decision(&want.object, &got.tried, if got.busy { 1 } else { want.attempt }) {
                blob::Fetch::Retry => {
                    let (attempt, retry_in) = (want.attempt, blob::retry_delay_s(want.attempt));
                    want.attempt += i64::from(!got.busy);
                    want.next_at = now_s() + retry_in;
                    host.output(&self.m, Output::BlobPending { id: id.as_str().unwrap_or("").to_string(), attempt, retry_in }).await;
                    self.pending_blobs.push(want);
                    return self.save(host);
                }
                blob::Fetch::GiveUp(reason) => reason,
                // a source served the content's size and hash but it did not decrypt: nothing to play
                blob::Fetch::Play(_) => String::new(),
            },
        };
        if !want.fetched_all {
            // the mailboxes in use have nothing of it: the source that is left is the user's to ask
            if want.asked {
                self.jobs.push(Job::Blob(Attachment { attempt: 1, ..want }));
            } else {
                host.output(&self.m, want.waits()).await;
            }
        } else {
            host.output(&self.m, Output::BlobGaveUp { id, why: gave_up }).await;
        }
        self.save(host)
    }

    /// Take up what the downloads that ended came to.
    async fn downloads_done(&mut self, host: &mut impl Host<S>) {
        while let Some(done) = self.downloads.try_join_next() {
            self.download_done(host, done).await;
        }
    }

    async fn download_done(&mut self, host: &mut impl Host<S>, done: std::result::Result<Done, tokio::task::JoinError>) {
        let result = match done {
            Ok(Done::Blob(key, got)) => self.blob_done(host, &key, got).await,
            Ok(Done::Tree { fetch, attempt, got }) => Box::pin(self.tree_done(host, fetch, attempt, got)).await,
            Ok(Done::Document(did, doc)) => Box::pin(self.document_done(host, did, doc)).await,
            Err(e) => Err(Error::Blob(format!("a download ended: {e}"))),
        };
        if let Err(e) = result {
            host.output(&self.m, Output::Error(e.to_string())).await;
        }
    }
}
