//! The messaging device, sans-I/O: this identity's device key under its delegation, its MLS groups and the state
//! the Messaging Profile asks a device to keep, emitting frames and typed [`Event`]s (dsip-rs B3a; its other inputs
//! and results are still JSON text until B3b). The host moves frames between it and the mailbox and keeps the clock. The browser (`dsip-wasm`) and dsip-msg are its hosts,
//! which set its timeouts and nothing else of its behaviour.
//!
//! Spec: M§4.2 (the mailbox a `did:dsip` identity names in its reachability hint; the peer's found the same way),
//! M§4.3 (bind with a verified `hello`; the delegation carries `dsip.messaging`), M§5.2–M§5.5 (`deposit`,
//! `accepted`, `sync`/`items`, `key-packages`/`key-package-fetch`), M§6.2 (every leaf authenticated), M§6.4 (wire
//! forms), M§6.5 (a commit is applied only on the hub's `accepted`; refusals as the vector-pinned `CommitRetry`
//! decides, spec-gap 58; seq gaps held by `GapTracker`, spec-gap 69), M§6.6 (`mailbox-config` `joined`/`left`),
//! M§6.7 (KeyPackages uploaded), M§7.1 (the personal group and the first archive key), M§7.2 (a direct
//! conversation: the peer's devices and our own in one commit, hubbed at our mailbox, the held grant presented),
//! M§8.1 (content objects checked before rendering), M§8.5 (seq dedup and the ack cursor — `Resume`, spec-gap 44),
//! M§9.2–M§9.3 (pending until `accepted`; the same bytes re-deposited), M§10.2 (delivered receipts decided per sync
//! batch by the vector-pinned `Client`), M§12.1 (the archive key, kept for the device that will read history),
//! M§14.2 (a grant presented to the peer's mailbox), M§8.4 and M§5.6 (a blob sealed under a single-use key, uploaded
//! with a signed `blob-put`, named with its key in the content and without it in the manifest; fetched from the
//! sources the pinned rule orders and verified before it is opened), M§8.2 (`audio` content), M§10.4 (`played`, under
//! the same opt-in as `read`), M§13.2–M§13.3 (voicemail as caller-recorded audio carrying the session; a callee
//! leg's call event to the personal group, collapsed by session, interleaved into the peer's timeline), M§9.4 (a hub
//! that stops answering: content kept pending and retried by the pinned outbox, and past the device's threshold handed
//! to a successor), M§7.5 (the successor created at this identity's mailbox, re-adding the dead group's roster;
//! a successor welcome checked and converged on by the pinned tracker), M§12.1–M§12.3 (archive keys, archive records written for what
//! is shown and read back as history by a device added later, every live key re-sent to a new sibling), M§10.3 and
//! M§10.5 (a read watermark per conversation, disclosed only with the opt-in, else to the personal group).
//!
//! Impl: MLS state lives in the host's [`Store`]: in the browser OpenMLS's memory storage, exported with the delivery
//! state in one `save()` that the host writes as one record after each step — the atomic commit of spec-gap 44 in a
//! browser; natively a SQLite database, where each item's MLS writes and delivery state commit in one transaction and
//! the host writes [`Messenger::state`] after each step. A reload restores both. Pending deposits (not yet `accepted`) are kept with their bytes and re-deposited on the next bind (M§9.3:
//! idempotent at the hub by digest). The no-answer timeout (M§9.4) is the host's to set: spec-gap 72 counts a deposit
//! with no answer as the hub unreachable without saying after how long.

use std::collections::{BTreeMap, BTreeSet, HashSet};

use serde_json::{json, Value};

use dsip_core::delegation::DelegationLifetime;
use dsip_core::did::StaticResolver;
use dsip_core::envelope::{Context, Envelope};
use dsip_core::keys::KeyPair;
use dsip_core::version::Supported;
use dsip_schema::own_key_agreement::{self, KeyAgreement};
use dsip_endpoint::hello::{client_hello_presenting, verify_relay_hello, RelayHello};
use dsip_endpoint::verify::SeenIds;
use dsip_endpoint::IdentityKeys;
use crate::commits::{self, Answer, Change, Synced};
use crate::grant_outbox::{Delivery, GrantOutbox, Outgoing};
use crate::held_grants::{HeldGrants, Told};
use crate::history::{self, Decision, Restored};
use crate::receipts::{self, Emission};
use crate::successors::{self, Converge, Create, Successors};
use crate::{archive, blob, calls, first_contact, key_packages, CallLog, process_in_epoch, recording, Deposit, Deposits, History, Inbound, MemoryStore, Outbox, Outcome,
    Receipts, Retry, Route};
use crate::Store;
use crate::events::{Event, HandedOver, NewRecorder, OpInfo, Rejected, SuccessorDue, Ui};
use crate::types::{Available, ArchiveKey, BlobRef, TreeFetch, TreeUpload, CallEnded, CallLeg, CallRecorded, Conversation, FetchDecision, Leaf, Granted, Hub, Introduction,
    KeyPackageDevice, Outage, ReceiptPolicy, RecordingAccepted, SealedBlob, Sent, SuccessorGrants};
use dsip_messaging::checks::{MAX_DEPOSIT_BYTES, MAX_DEPOSIT_LIST, MAX_MLS_BYTES};
use dsip_messaging::client::{registration_on_removal, GapTracker, MoveArrival, Resume};
use dsip_messaging::verify::verify_frame;

mod renewals;

use renewals::Renewals;
use dsip_messaging::mls_wire::{open, seal, SealUse};
use dsip_messaging::wire;
use dsip_mls::{authenticate_key_package, conversation_extension, digest, member_identity, Device, MlsError};
use openmls::prelude::tls_codec::Serialize as _;
use openmls::prelude::*;


fn b64(bytes: &[u8]) -> String {
    dsip_core::b64::encode(bytes)
}

fn unb64(v: &Value) -> Vec<u8> {
    v.as_str().and_then(dsip_core::b64::decode).unwrap_or_default()
}

/// The store key of the leaves a group's last merged commit replaced ([`crate::epoch_leaves`]).
///
/// Spec: M§6.5 rule 3 (2.0, spec-gap 223).
fn previous_leaves_key(gid: &str) -> String {
    format!("previous-leaves/{gid}")
}

fn s_of(v: &Value) -> String {
    v.as_str().unwrap_or("").to_string()
}

fn compact(e: &Envelope) -> String {
    format!("{}.{}.{}", e.protected, e.payload, e.signature)
}

/// Seconds before a deposit with no answer at all counts as the hub unreachable (M§9.4), until the host sets it.
///
/// Impl: spec-gap 72 sets no time; 60 s covers a slow mobile link (the browser's), dsip-msg sets 20.
const NO_ANSWER_S: i64 = 60;

/// One group this device is in.
struct Conv {
    group: MlsGroup,
    conversation: String,
    kind: String,
    /// `(did, uri)` of the hub.
    hub: (String, String),
    /// The other identity of a direct conversation, once known.
    peer: Option<String>,
    /// M§10 receipts for this conversation (vector-pinned).
    receipts: Receipts,
    /// The epoch this device joined at: items from before are history (M§12.3), not for this device's MLS state.
    joined_epoch: u64,
}

/// A join by external commit under way (M§6.8): the joined state, kept apart from the state this device holds for the
/// group until the hub the reference names answers `accepted`.
///
/// Spec: M§6.8 (2.0, spec-gap 220) — a device that holds state for the group keeps it until the join is complete.
struct Joining {
    /// The joined group's MLS state, in a store of its own.
    store: MemoryStore,
    /// The hub whose `accepted` completes the join, `(did, uri)`: the one the reference names.
    hub: (String, String),
    /// The epoch of the joined state.
    epoch: u64,
    /// The identities the GroupInfo's leaves add to the reference's roster, and those it lacks: rendered at the join.
    added: Vec<String>,
    removed: Vec<String>,
    /// Items of the joined epoch or later that arrived before the hub's answer: processed once the join is complete.
    items: Vec<Value>,
}

impl Joining {
    fn to_json(&self) -> Value {
        json!({"mls": self.store.mls_json(), "hub": {"did": self.hub.0, "uri": self.hub.1}, "epoch": self.epoch, "added": self.added,
               "removed": self.removed, "items": self.items})
    }

    fn from_json(v: &Value) -> Joining {
        Joining {
            store: MemoryStore::from_mls_json(&v["mls"]), hub: (s_of(&v["hub"]["did"]), s_of(&v["hub"]["uri"])), epoch: v["epoch"].as_u64().unwrap_or(0),
            added: serde_json::from_value(v["added"].clone()).unwrap_or_default(), removed: serde_json::from_value(v["removed"].clone()).unwrap_or_default(),
            items: v["items"].as_array().cloned().unwrap_or_default(),
        }
    }
}

/// How an external join started.
enum JoinStart {
    /// The external commit was deposited: the frame.
    Sent(String),
    /// The GroupInfo's ratchet tree is fetched first (M§6.4); the commit follows it.
    TreeWanted,
    /// DID documents of these identities are to be fetched first (M§6.2, spec-gap 269).
    DocumentsWanted(Vec<String>),
    /// The GroupInfo was refused (M§6.8): the event that says so. Nothing was joined and nothing changed.
    Refused(Box<Event>),
}

/// A welcome whose ratchet tree is a blob this device does not hold yet (M§6.4), and what arrived for its group
/// since: processed in order once the host hands the tree in.
#[derive(Clone, serde::Serialize, serde::Deserialize)]
struct TreeWait {
    /// The item's `ratchet_tree_blob`: `{uri, sha256, size}`.
    blob: Value,
    /// The welcome, then the group's handshake and application items after it, as they came.
    items: Vec<Value>,
}

/// What waits for DID documents this device does not hold (M§6.2, 2.0, spec-gap 269).
#[derive(Clone, serde::Serialize, serde::Deserialize)]
struct DocumentWait {
    /// The identities whose documents it waits for.
    identities: BTreeSet<String>,
    /// When the first item was kept.
    since: i64,
    /// The item that needs them, then the group's items after it, as they came; none for an external join. Each with
    /// `kept_at`.
    items: Vec<Value>,
}

/// An introduction or a grant that waits for DID documents this device does not hold.
///
/// Spec: M§14.1 (its signature and binding are verified), §8.1.
#[derive(Clone, serde::Serialize, serde::Deserialize)]
struct FirstContactWait {
    /// The identities whose documents it waits for.
    identities: BTreeSet<String>,
    /// When it was kept.
    since: i64,
    /// The item, as it came.
    item: Value,
}

/// The introductions and grants kept for documents at once: past it the oldest gives way (as at the inbox, §19.4).
const FIRST_CONTACT_WAITS_MAX: usize = 64;

/// The documents held, and for an identity in `given_up` that has none, an empty one: its leaves are then judged by the
/// keys this device kept.
///
/// Spec: M§6.2 "A leaf whose document is not held" (2.0, spec-gap 269), "For how long".
struct Judging<'a> {
    held: &'a StaticResolver,
    given_up: &'a BTreeSet<String>,
}

impl dsip_core::did::Resolver for Judging<'_> {
    fn resolve(&self, did: &str) -> Option<dsip_core::did::DidDocument> {
        self.held.resolve(did).or_else(|| self.given_up.contains(did).then(|| dsip_core::did::DidDocument { id: did.to_string(), ..Default::default() }))
    }

    fn key_record(&self, did: &str) -> Option<Vec<u8>> {
        self.held.key_record(did)
    }
}

/// A ratchet tree the host has still to upload (M§6.4), and the deposits that name it.
#[derive(Clone, Default)]
struct TreeOut {
    tree: Vec<u8>,
    /// Where it goes: `{blob_endpoint}/{sha256}`, as the deposits name it.
    uri: String,
    deposits: BTreeSet<String>,
}

/// How many uploaded trees are remembered, so a GroupInfo that follows its commit names the same blob without a second
/// upload.
const TREES_REMEMBERED: usize = 8;

/// Why an Add was not proposed as given ([`Messenger::propose_if_it_fits`]).
enum Fit {
    /// Refused for a reason that taking less would not change.
    Refused(Error),
    /// Its deposit does not fit a frame or the deposit budget, or its commit `MAX_MLS_BYTES`.
    TooLarge(Error),
}

/// A membership change this device proposes (M§6.5): re-proposed after a lost conflict while still needed.
#[derive(Clone)]
enum Op {
    /// Add `peer`'s devices (and our own others) from these TLS-serialized KeyPackages, with the grants that
    /// authorize the add (M§14.2). `device` names one device of our own identity when that is what is added (M§12.3).
    Add { peer: String, kps: Vec<Vec<u8>>, grants: Vec<String>, device: Option<String> },
    /// Join the group by external commit from the latest GroupInfo this identity's mailbox delivered (M§6.8).
    Rejoin,
    /// Commit the pending Remove proposals by which `identity` leaves (M§7.3 "Leaving", spec-gap 125).
    Leave { identity: String },
    /// Remove every leaf of another member identity (M§7.3: any member identity MAY remove another).
    Remove { identity: String },
    /// Move the group to another hub, `{did, uri}`: a commit changing `dsip_conversation.hub` and nothing else (M§7.4).
    MoveHub { hub: Value },
    /// Refresh this device's own leaf key material (post-compromise security).
    Update,
    /// Remove the leaves whose credential names `device`, whether or not they still authenticate (M§7.3, M§12.4:
    /// a revoked device's leaf no longer does, spec-gap 57). `rotate`: a new archive key follows the merge (M§12.4).
    RemoveDevice { device: String, rotate: bool },
}

/// A deposit awaiting the hub's answer, by deposit id (M§9.2).
#[derive(Clone)]
enum Pending {
    /// A commit staged in the group: merged on `accepted`, discarded on refusal (M§6.5). `fields` are the deposit's,
    /// re-deposited as the same MLS bytes when the answer is lost (M§9.3).
    Commit { gid: String, op: Option<Op>, fields: Value },
    /// A GroupInfo for the hub (M§6.5 rule 6); `then` is proposed once it is accepted.
    GroupInfo { gid: String, then: Option<Op> },
    /// An application message of this device's own, in the outbox until accepted (M§9.2).
    Application { gid: String, item: String },
    /// The archive key is sent to the personal group once its GroupInfo is accepted (M§7.1).
    PersonalReady { gid: String },
    /// A KeyPackage upload (M§5.5).
    KeyPackages { count: usize },
    /// A `mailbox-config` (M§6.6) with these fields.
    Config { fields: Value },
    /// An archive record deposited to our mailbox (M§12.2) with these fields; acknowledged, nothing else to do.
    Archive { fields: Value },
    /// A `mailbox-config` listing held grants, or dropping blocked contacts (M§5.7, spec-gap 241), and nothing else.
    HeldGrants { told: Told },
    /// A Remove proposal of this device's leave (M§7.3): sequenced by the hub, nothing to merge.
    Proposal { gid: String },
}

impl Op {
    /// What the commit does, for the host to say (no key material).
    fn describe(&self) -> OpInfo {
        match self {
            Op::Add { peer, device, kps, .. } => OpInfo::Add { peer: peer.clone(), device: device.clone(), devices: kps.len() },
            Op::Rejoin => OpInfo::Rejoin,
            Op::Leave { identity } => OpInfo::Leave { identity: identity.clone() },
            Op::Remove { identity } => OpInfo::Remove { identity: identity.clone() },
            Op::MoveHub { hub } => OpInfo::MoveHub { hub: hub.clone() },
            Op::Update => OpInfo::Update,
            Op::RemoveDevice { device, .. } => OpInfo::RemoveDevice { device: device.clone() },
        }
    }

    fn to_json(&self) -> Value {
        match self {
            Op::Add { peer, kps, grants, device } => {
                json!({"add": {"peer": peer, "kps": kps.iter().map(|k| b64(k)).collect::<Vec<_>>(), "grants": grants, "device": device}})
            }
            Op::Rejoin => json!("rejoin"),
            Op::Leave { identity } => json!({"leave": identity}),
            Op::Remove { identity } => json!({"remove": identity}),
            Op::MoveHub { hub } => json!({"move_hub": hub}),
            Op::Update => json!("update"),
            Op::RemoveDevice { device, rotate } => json!({"remove_device": device, "rotate": rotate}),
        }
    }

    fn from_json(v: &Value) -> Option<Op> {
        if v == "rejoin" {
            return Some(Op::Rejoin);
        }
        if v == "update" {
            return Some(Op::Update);
        }
        if let Some(d) = v.get("remove_device").and_then(Value::as_str) {
            return Some(Op::RemoveDevice { device: d.to_string(), rotate: v["rotate"].as_bool().unwrap_or(false) });
        }
        if let Some(i) = v.get("leave").and_then(Value::as_str) {
            return Some(Op::Leave { identity: i.to_string() });
        }
        if let Some(i) = v.get("remove").and_then(Value::as_str) {
            return Some(Op::Remove { identity: i.to_string() });
        }
        if let Some(h) = v.get("move_hub") {
            return Some(Op::MoveHub { hub: h.clone() });
        }
        let a = v.get("add")?;
        Some(Op::Add {
            peer: s_of(&a["peer"]),
            kps: a["kps"].as_array()?.iter().map(unb64).collect(),
            grants: serde_json::from_value(a["grants"].clone()).unwrap_or_default(),
            device: a["device"].as_str().map(String::from),
        })
    }
}

impl Pending {
    /// The group a deposit was for, if any.
    fn gid(&self) -> Option<&str> {
        match self {
            Pending::Commit { gid, .. } | Pending::GroupInfo { gid, .. } | Pending::Application { gid, .. } | Pending::PersonalReady { gid }
            | Pending::Proposal { gid } => Some(gid),
            Pending::KeyPackages { .. } | Pending::Config { .. } | Pending::HeldGrants { .. } | Pending::Archive { .. } => None,
        }
    }

    /// What survives a restart: everything but application items, which the outbox holds (M§9.2), and key package
    /// uploads and lists of held grants, made afresh.
    fn to_json(&self) -> Option<Value> {
        Some(match self {
            Pending::Commit { gid, op, fields } => json!({"commit": {"gid": gid, "op": op.as_ref().map(Op::to_json), "fields": fields}}),
            Pending::GroupInfo { gid, then } => json!({"group_info": {"gid": gid, "then": then.as_ref().map(Op::to_json)}}),
            Pending::PersonalReady { gid } => json!({"personal_ready": gid}),
            Pending::Config { fields } => json!({"config": fields}),
            Pending::Archive { fields } => json!({"archive": fields}),
            Pending::Application { .. } | Pending::KeyPackages { .. } | Pending::HeldGrants { .. } | Pending::Proposal { .. } => return None,
        })
    }

    fn from_json(v: &Value) -> Option<Pending> {
        let op = |o: &Value| if o.is_null() { None } else { Op::from_json(o) };
        if let Some(c) = v.get("commit") {
            return Some(Pending::Commit { gid: s_of(&c["gid"]), op: op(&c["op"]), fields: c["fields"].clone() });
        }
        if let Some(g) = v.get("group_info") {
            return Some(Pending::GroupInfo { gid: s_of(&g["gid"]), then: op(&g["then"]) });
        }
        if let Some(g) = v.get("personal_ready") {
            return Some(Pending::PersonalReady { gid: s_of(g) });
        }
        if let Some(f) = v.get("config") {
            return Some(Pending::Config { fields: f.clone() });
        }
        v.get("archive").map(|f| Pending::Archive { fields: f.clone() })
    }
}

/// A messaging device: this identity's device key under its delegation, its MLS groups, and the state the
/// Messaging Profile asks a device to keep (M§5.4, M§8.5). The host moves frames between it and the mailbox.
pub struct Messenger<S: Store = MemoryStore> {
    keys: IdentityKeys,
    /// The identity's delegated key agreement key and those it replaced, when it has one (core §7.3, spec-gaps 179, 236).
    key_agreement: Option<KeyAgreement>,
    /// The other X-Wing secrets of the identity held (32-byte seeds): a delegated one the host gave without its
    /// credential, then the identity key's own `#ka` (core §7.2, §7.3).
    other_secrets: Vec<[u8; 32]>,
    /// The key agreement key (its public half) last sent to, or taken from, the personal group.
    key_agreement_shared: Option<String>,
    /// The renewals of this identity's delegations: the key they are signed with when it is here, those sent, and those
    /// for this device whose time has not come (M§12.3; 2.0, spec-gap 256).
    renewals: Renewals,
    /// Verified key agreement delegations of other identities, from their hints (core §7.3): introductions to them are
    /// sealed to the key the current one names.
    key_agreements: Vec<Value>,
    mls: Device<S>,
    mailbox: (String, String),
    resolver: StaticResolver,
    /// How the lifetime rule of §7.4 is applied to other devices' delegations ([`Messenger::set_delegation_lifetime`]).
    delegation_lifetime: DelegationLifetime,
    /// The keys verified for identities through the documents held, and those an earlier document named (M§6.2,
    /// spec-gap 228).
    verified: crate::verified_keys::VerifiedKeys,
    seen: SeenIds,
    supported: Supported,
    /// Hello ids sent and not yet answered: one per connection being opened (§20.5 anti-splicing).
    hello_ids: BTreeSet<String>,
    /// This identity's `delegation-revocation` records, which a `hello` presents (§7.4). The host's to keep.
    revocations: Vec<Envelope>,
    counter: u64,
    convs: BTreeMap<String, Conv>,
    /// Content and receipts of the sync being processed, per group (M§10.2 decides per batch).
    batch: receipts::Batch,
    personal: Option<String>,
    resume: Resume,
    /// Digests of this device's own deposits: the hub fans them back and MLS cannot decrypt them (spec-gap 47).
    own: HashSet<String>,
    /// Deposits awaiting their answer, by deposit id: what each was, the hub it went to, when an application deposit
    /// went out (M§9.4), and those the group's new hub refused before it hosted the group, due again (spec-gap 129).
    pending: Deposits<Pending>,
    /// Application items not yet accepted, per group, oldest first: `{id, mls, obj}` (M§9.2).
    outbox: Outbox,
    /// The thread, every content object shown, in arrival order: `{group, key, sender, sender_device, object, seq, mine}`.
    messages: Vec<Value>,
    /// Object keys shown (M§8.5: the archive and MLS copies are one message).
    shown: BTreeSet<String>,
    /// Grants other identities issued to this one, by granter: compact envelopes (§19.4; presented at M§14.2).
    grants_held: BTreeMap<String, String>,
    /// Every grant held, by id, and whether this mailbox knows it (M§5.7 `grants_held`, spec-gap 241).
    held: HeldGrants,
    /// The grants issued that no mailbox of their grantee has accepted yet (M§9.3, spec-gap 241).
    grant_outbox: GrantOutbox,
    /// Archive keys by `akid`: `(key, created_at)` (M§12.1).
    archive_keys: BTreeMap<String, (Vec<u8>, i64)>,
    /// The latest GroupInfo per group (M§6.8), base64url: kept, and not acted on until this device joins from it.
    group_info: BTreeMap<String, String>,
    /// The newest `group-record` per group, by epoch (M§6.8, spec-gap 220): what this identity's devices wrote to the
    /// personal group, received there or restored from the archive, and this device's own.
    group_records: BTreeMap<String, BTreeMap<String, Value>>,
    /// Joins by external commit under way, by group (M§6.8).
    joining: BTreeMap<String, Joining>,
    /// Groups this device holds state for and re-joins (a seq gap that did not fill, M§6.5): the re-join is still
    /// needed after a lost conflict although the device is in the group.
    rejoin_held: BTreeSet<String>,
    /// Groups that went on without this device (a commit it could not process, a gap that did not fill), whose re-join waits
    /// for another GroupInfo than the one it has.
    ///
    /// Spec: M§6.5 "A commit a device cannot process" (2.0, spec-gap 261).
    left_behind: BTreeSet<String>,
    /// Call events of this identity's devices, in personal-group order, one per `session` (M§13.3, spec-gap 63).
    calls: CallLog,
    /// Seq gaps per group (M§6.5, spec-gap 69), and the items held behind them.
    gaps: BTreeMap<String, GapTracker>,
    held_items: BTreeMap<String, Vec<Value>>,
    /// Membership changes refused by the hub and waiting for a sync before re-proposal (spec-gap 58).
    retries: BTreeMap<String, (Retry, Op)>,
    /// The hub that answered a deposit `mailbox.unknown-group`, by group: after the sync, a different hub means the
    /// group moved (M§7.4 "A member that missed the move").
    unknown_at: BTreeMap<String, String>,
    /// Application items refused `mailbox.unknown-group`, by group, held until the sync shows whether the group moved:
    /// re-encrypted and re-sent to the new hub if it did, refused for good if not (M§7.4).
    moved_items: BTreeMap<String, Vec<String>>,
    /// M§7.4 (spec-gap 129): per group that moved, the vector-pinned wait for its new hub to host it, and the deposits
    /// it answered `mailbox.unknown-group` before then, due again at a time (the same bytes, M§9.3).
    arrivals: BTreeMap<String, MoveArrival>,
    /// Introductions delivered through the mailbox, by id (M§14.1: requests, never messages).
    requests: BTreeMap<String, Value>,
    /// M§7.5 (spec-gap 226): per dead group, the identities this device granted of its own accord.
    vouched: BTreeMap<String, BTreeSet<String>>,
    /// The owner's block list, by identity: no introduction from one of these is answered of the device's own accord.
    blocked: BTreeSet<String>,
    /// M§7.5 (spec-gap 226): per dead group this device re-forms, the members it sent a sealed introduction naming
    /// the group, with the introduction's `expires_at`.
    successor_asked: BTreeMap<String, BTreeMap<String, i64>>,
    /// M§7.5: per dead group this device re-forms, when its first introduction naming the group was made
    /// ([`SUCCESSOR_WAIT_S`] counts from it).
    successor_first_ask: BTreeMap<String, i64>,
    /// M§7.5: per dead group, the successor this device created without some members of the last roster, and those
    /// members ("a member whose devices are all away is re-added when one returns").
    successor_left_out: BTreeMap<String, LeftOut>,
    want_live: bool,
    gap_timeout: i64,
    /// History (M§12): archive keys and join epochs, what to archive, records held until their key arrives.
    history: History,
    /// Archive records under a key this device does not hold yet, by cursor, still sealed (M§12.3 step 5).
    held_archive: BTreeMap<String, Value>,
    /// Content and receipts opened from archive and waiting for their conversation to be joined (spec-gap 64).
    restored: Restored,
    /// M§10.5: whether read watermarks are disclosed to the conversation (opt-in) or kept in the personal group.
    read_disclosed: bool,
    /// What this device discloses (M§10.5, M§11): the receipts machine's policy, `{delivered, read, played, activity}`.
    policy: Value,
    /// M§7.5: the successor groups this device knows of and converged on (vector-pinned, spec-gap 61).
    successors: Successors,
    /// Objects of an abandoned group's outbox, by the group they go to: the dead group until its successor exists,
    /// then the successor until it holds its members (M§9.4: re-encrypted for the successor, spec-gap 72).
    handover: BTreeMap<String, Vec<Value>>,
    /// The mailbox this state was saved at; a different one at start is a move. Spec: M§4.1 "Moving to another
    /// mailbox" (v0.13, spec-gap 122): the device registers every group it is in at the new mailbox and syncs it from
    /// the start.
    moved_from: Option<String>,
    /// Whether this device's delegation carries `dsip.record` (C§5): a recorder device, receive-only, never in its
    /// identity's personal group; as a record-keeper it keeps the `call-record`s parties send it (C§9).
    recorder: bool,
    /// This device's call records not yet handed to the conversation with its record-keeper, oldest first (C§9: held
    /// until that conversation exists, spec-gap 123).
    records_held: Vec<Value>,
    /// TEST ONLY: a recorder device that sends content anyway, so members can be shown dropping it (C§5). Not saved.
    recorder_sends: bool,
    /// The recorder devices each conversation was last shown with (C§5): a change is rendered. Not saved: what a
    /// conversation is recorded by at start is in [`Messenger::conversations`].
    recording_seen: BTreeMap<String, BTreeSet<String>>,
    /// As a record-keeper: the records received, `{group, from, device, received_at, record}`, one per session leg.
    records: Vec<Value>,
    /// Recorder devices this identity accepted, by conversation id: this device's acceptances and its siblings', from
    /// the `recording-acceptance` objects in the personal group (C§5: the union).
    recording_accepted: BTreeMap<String, BTreeSet<String>>,
    /// Groups this identity is leaving (M§7.3): nothing is sent there and they are not listed; the device proposes its
    /// identity's removal again at each new epoch until a commit removes it.
    leaving: BTreeSet<String>,
    /// Each group's roster changes by identity, oldest first: `{seq, epoch, by, added, removed, left}` (M§7.3: every
    /// roster change rendered, attributed to the committing identity).
    roster_log: BTreeMap<String, Vec<Value>>,
    /// Object keys of the messages this device's user deleted ([`Messenger::forget_message`]): kept out of `shown`'s
    /// rebuild, so a copy from the archive or MLS is not shown again.
    forgotten: BTreeSet<String>,
    /// This identity's mailbox's `blob_endpoint` (M§4.3), where a ratchet tree too large to inline is uploaded (M§6.4),
    /// once the host has said it ([`Messenger::set_blob_endpoint`]). Not saved: said again at every binding.
    blob_endpoint: Option<String>,
    /// Ratchet trees for the host to upload, by SHA-256 (M§6.4, spec-gap 209).
    tree_uploads: BTreeMap<String, TreeOut>,
    /// SHA-256 of the trees last uploaded, oldest first.
    trees_uploaded: Vec<String>,
    /// Welcomes waiting for their ratchet tree, by group (M§6.4).
    tree_wait: BTreeMap<String, TreeWait>,
    /// Items kept until DID documents are held, by group (M§6.2, spec-gap 269).
    document_wait: BTreeMap<String, DocumentWait>,
    /// External joins that wait for DID documents, by group.
    join_documents: BTreeMap<String, DocumentWait>,
    /// Introductions and grants kept until DID documents are held, oldest first (M§14.1, spec-gap 274).
    first_contact_wait: Vec<FirstContactWait>,
    /// Identities whose documents were waited for in vain: judged without until one is held.
    given_up: BTreeSet<String>,
    /// Groups this device joins by external commit once the tree of their GroupInfo is fetched (M§6.4, M§6.8).
    rejoin_wait: BTreeSet<String>,
    /// Ratchet trees the host fetched, checked against their reference, by SHA-256, until used. Not saved.
    trees: BTreeMap<String, Vec<u8>>,
    /// The `ratchet_tree_blob` of each group's latest GroupInfo, when it came without its tree (M§6.4).
    group_info_tree: BTreeMap<String, Value>,
    /// The devices still to add to a group once the commit before them is accepted: what one commit could not carry
    /// (M§7.2 "What one commit can add"; 2.0, spec-gap 212).
    adds_waiting: BTreeMap<String, Op>,
    /// The epoch at which this device last proposed the removal of a leaf that is no longer live, by group and device
    /// (M§6.2, spec-gap 222): proposed once an epoch, so a removal the hub refuses is not made again until the group
    /// has moved on. Not saved.
    lapsed_proposed: BTreeMap<(String, String), u64>,
    /// The epoch at which this device last committed an Update to put its renewed delegation in its leaf, by group
    /// (M§6.2 "Renewal"): once an epoch, as a removal is. Not saved.
    renewal_proposed: BTreeMap<String, u64>,
    /// The delegation was renewed since KeyPackages were last made: fresh ones are uploaded once the device has caught
    /// up (M§5.5; a KeyPackage's leaf carries the delegation held when it was made).
    key_packages_due: bool,
    /// When [`Ui::DelegationExpiring`] was last said. Not saved.
    expiring_said: Option<i64>,
    /// Whether a sync has caught this device up with its mailbox since it last bound: until then the groups it holds
    /// may be behind, and it proposes no removal of a lapsed leaf. Not saved.
    caught_up: bool,
    /// The digest of the state last written ([`Messenger::keep_state`]).
    state_kept: std::cell::Cell<Option<String>>,
    /// When the release of this identity waiting at its mailbox takes effect, as the mailbox's last `hello` said it
    /// (M§4.3 `release_at`; 2.0, spec-gap 237).
    release_at: Option<i64>,
    /// This device asked for a release that no `hello` has said is over.
    release_asked: bool,
}

/// How far this device's clock may be behind its mailbox's when it judges whether a release is due.
///
/// Impl: the skew the replay window allows (§12.9).
const RELEASE_SKEW_S: i64 = 300;

fn is_due(at: i64, now: f64) -> bool {
    at - RELEASE_SKEW_S <= now as i64
}

impl Messenger<MemoryStore> {
    /// The browser's device: `identity_json` as returned by `create_identity`; `mailbox_did`/`mailbox_uri` this
    /// identity's mailbox (M§4.2: the operator's, from `config.json`, or the person's); `saved_json` what
    /// [`Messenger::save`] returned, or null for a fresh device.
    pub fn new(identity_json: &str, mailbox_did: &str, mailbox_uri: &str, saved_json: Option<String>, now: f64) -> Result<Messenger, Error> {
        let saved: Value = saved_json.and_then(|s| serde_json::from_str(&s).ok()).unwrap_or(Value::Null);
        // the MLS storage as saved: `{b64url key: b64url value}`
        let store = MemoryStore::from_mls_json(&saved["mls"]);
        Messenger::open(identity_json, mailbox_did, mailbox_uri, store, &saved["state"], now)
    }

    /// Everything to keep: the MLS storage and this device's delivery state, as one JSON record. The host writes it
    /// after every step that returned something (spec-gap 44: MLS state and delivery state committed together).
    pub fn save(&self) -> String {
        json!({"mls": self.mls.provider().mls_json(), "state": self.state()}).to_string()
    }
}

impl<S: Store> Messenger<S> {
    /// A device over `store`, which holds its MLS state, with the delivery state `state` that [`Messenger::state`]
    /// returned (null for a fresh device).
    pub fn open(identity_json: &str, mailbox_did: &str, mailbox_uri: &str, store: S, state: &Value, now: f64) -> Result<Messenger<S>, Error> {
        let id: Value = serde_json::from_str(identity_json).map_err(err)?;
        // Impl: a key is kept as the hex of its 128 secret bytes (`KeyPair::secret_hex`); the member keeps its 1.0
        // name, and one 32-byte seed is read too (`KeyPair::from_hex`)
        let device = KeyPair::from_hex(id["device_seed_hex"].as_str().unwrap_or("")).ok_or_else(|| Error::from("device_seed_hex is not a key"))?;
        let delegation = Envelope::from_frame(id["delegation"].as_str().unwrap_or("")).map_err(|v| Error::from(format!("{:?}", v.code)))?;
        let delegation = renewals::held_at_start(delegation, state);
        let keys = IdentityKeys {
            identity: id["identity"].as_str().unwrap_or("").to_string(),
            device: device.clone(),
            delegation: delegation.clone(),
            display_name: id["display_name"].as_str().unwrap_or("").to_string(),
        };
        let controller = id["controller_seed_hex"].as_str().and_then(KeyPair::from_hex);
        // Impl (spec-gap 236): both the host and this device keep the key agreement state; the later one counts, so that
        // a host that stopped before it stored what a sibling passed on finds it here
        let given: Option<KeyAgreement> = serde_json::from_value(id["key_agreement"].clone()).ok();
        let key_agreement = own_key_agreement::later(given, serde_json::from_value(state["key_agreement"].clone()).ok(), now as i64);
        let other_secrets: Vec<[u8; 32]> = id["key_agreement_secret_hex"]
            .as_str()
            .and_then(|h| unhex(h).ok())
            .into_iter()
            .chain(controller.as_ref().map(KeyPair::ka_seed))
            .collect();
        let mls = Device::with_provider(device, compact(&delegation), store);
        let st = state;
        let now_i = now as i64;
        let mut m = Messenger {
            keys,
            key_agreement,
            other_secrets,
            key_agreement_shared: st["key_agreement_shared"].as_str().map(String::from),
            renewals: Renewals::from_json(&st["renewals"], controller),
            key_agreements: st["key_agreements"].as_array().cloned().unwrap_or_default(),
            mls,
            mailbox: (mailbox_did.to_string(), mailbox_uri.to_string()),
            resolver: StaticResolver::default(),
            delegation_lifetime: DelegationLifetime::Required,
            verified: crate::verified_keys::VerifiedKeys::restore(&st["verified_keys"]),
            // §12.9 "What survives a restart" (2.0, spec-gap 235); a state saved before they were kept has none
            seen: SeenIds::from_entries(serde_json::from_value(st["seen"].clone()).unwrap_or_default()),
            supported: Supported::all_known(),
            hello_ids: BTreeSet::new(),
            revocations: vec![],
            counter: 0,
            convs: BTreeMap::new(),
            batch: receipts::Batch::default(),
            personal: st["personal"].as_str().map(String::from),
            resume: Resume::new(if st["resume"].is_object() { &st["resume"] } else { &Value::Null }),
            own: st["own"].as_array().into_iter().flatten().map(s_of).collect(),
            // M§9.3: deposits awaiting an answer are sent again at the next binding (redeposit_pending)
            pending: {
                let mut d = Deposits::new(NO_ANSWER_S);
                for (id, p) in st["pending"].as_object().into_iter().flatten() {
                    if let Some(p) = Pending::from_json(p) {
                        d.insert(id.clone(), p);
                    }
                }
                d
            },
            outbox: Outbox { items: serde_json::from_value(st["outbox"].clone()).unwrap_or_default(), ..Outbox::new(dsip_messaging::client::HUB_TIMEOUT_S) },
            // a key saved by the browser before the sender was in it (`conversation:id`) is made again (M§8.5)
            messages: st["messages"].as_array().cloned().unwrap_or_default().into_iter()
                .map(|mut m| { m["key"] = json!(history::object_key(&m["object"])); m }).collect(),
            shown: st["messages"].as_array().into_iter().flatten().map(|m| history::object_key(&m["object"]))
                .chain(st["forgotten"].as_array().into_iter().flatten().filter_map(|k| k.as_str().map(String::from))).collect(),
            grants_held: serde_json::from_value(st["grants_held"].clone()).unwrap_or_default(),
            held: HeldGrants::default(),
            grant_outbox: serde_json::from_value(st["grant_outbox"].clone()).unwrap_or_default(),
            archive_keys: st["archive_keys"].as_object().into_iter().flatten()
                .map(|(a, v)| (a.clone(), (unb64(&v["key"]), v["created_at"].as_i64().unwrap_or(0)))).collect(),
            group_info: serde_json::from_value(st["group_info"].clone()).unwrap_or_default(),
            // a state from before kept one record of a group and not who sent it: "" is that device
            group_records: st["group_records"].as_object().into_iter().flatten().map(|(g, held)| {
                let of = if held["epoch"].is_u64() { [(String::new(), held.clone())].into() } else { serde_json::from_value(held.clone()).unwrap_or_default() };
                (g.clone(), of)
            }).collect(),
            joining: st["joining"].as_object().into_iter().flatten().map(|(g, j)| (g.clone(), Joining::from_json(j))).collect(),
            rejoin_held: serde_json::from_value(st["rejoin_held"].clone()).unwrap_or_default(),
            left_behind: serde_json::from_value(st["left_behind"].clone()).unwrap_or_default(),
            calls: serde_json::from_value(st["calls"].clone()).unwrap_or_default(),
            gaps: BTreeMap::new(),
            held_items: serde_json::from_value(st["held_items"].clone()).unwrap_or_default(),
            retries: BTreeMap::new(),
            unknown_at: BTreeMap::new(),
            moved_items: BTreeMap::new(),
            arrivals: BTreeMap::new(),
            requests: serde_json::from_value(st["requests"].clone()).unwrap_or_default(),
            vouched: serde_json::from_value(st["vouched"].clone()).unwrap_or_default(),
            blocked: serde_json::from_value(st["blocked"].clone()).unwrap_or_default(),
            successor_asked: serde_json::from_value(st["successor_asked"].clone()).unwrap_or_default(),
            successor_first_ask: serde_json::from_value(st["successor_first_ask"].clone()).unwrap_or_default(),
            successor_left_out: serde_json::from_value(st["successor_left_out"].clone()).unwrap_or_default(),
            want_live: false,
            gap_timeout: dsip_messaging::client::GAP_TIMEOUT_S,
            history: History::default(),
            held_archive: serde_json::from_value(st["held_archive"].clone()).unwrap_or_default(),
            restored: Restored::from_items(st["restored"].as_array().cloned().unwrap_or_default()),
            read_disclosed: st["read_disclosed"].as_bool().unwrap_or(false),
            policy: st.get("policy").filter(|p| p.is_object()).cloned().unwrap_or_else(|| {
                let d = st["read_disclosed"].as_bool().unwrap_or(false);
                json!({"delivered": true, "read": d, "played": d})
            }),
            successors: serde_json::from_value(st["successors"].clone()).unwrap_or_default(),
            handover: serde_json::from_value(st["handover"].clone()).unwrap_or_default(),
            moved_from: st["mailbox"].as_str().filter(|d| *d != mailbox_did).map(String::from),
            recorder: dsip_core::delegation::capabilities(&delegation).iter().any(|c| c == "dsip.record"),
            records_held: st["records_held"].as_array().cloned().unwrap_or_default(),
            recorder_sends: false,
            recording_seen: BTreeMap::new(),
            records: st["records"].as_array().cloned().unwrap_or_default(),
            recording_accepted: serde_json::from_value(st["recording_accepted"].clone()).unwrap_or_default(),
            leaving: serde_json::from_value(st["leaving"].clone()).unwrap_or_default(),
            roster_log: serde_json::from_value(st["roster_log"].clone()).unwrap_or_default(),
            forgotten: serde_json::from_value(st["forgotten"].clone()).unwrap_or_default(),
            blob_endpoint: None,
            tree_uploads: st["tree_uploads"].as_object().into_iter().flatten()
                .map(|(sha, u)| (sha.clone(), TreeOut { tree: unb64(&u["tree"]), uri: s_of(&u["uri"]),
                                                        deposits: serde_json::from_value(u["deposits"].clone()).unwrap_or_default() }))
                .collect(),
            trees_uploaded: serde_json::from_value(st["trees_uploaded"].clone()).unwrap_or_default(),
            tree_wait: serde_json::from_value(st["tree_wait"].clone()).unwrap_or_default(),
            document_wait: serde_json::from_value(st["member_documents"]["items"].clone()).unwrap_or_default(),
            join_documents: serde_json::from_value(st["member_documents"]["joins"].clone()).unwrap_or_default(),
            first_contact_wait: serde_json::from_value(st["member_documents"]["first_contact"].clone()).unwrap_or_default(),
            given_up: serde_json::from_value(st["member_documents"]["given_up"].clone()).unwrap_or_default(),
            rejoin_wait: serde_json::from_value(st["rejoin_wait"].clone()).unwrap_or_default(),
            trees: BTreeMap::new(),
            group_info_tree: serde_json::from_value(st["group_info_tree"].clone()).unwrap_or_default(),
            adds_waiting: st["adds_waiting"].as_object().into_iter().flatten()
                .filter_map(|(g, op)| Some((g.clone(), Op::from_json(op)?))).collect(),
            lapsed_proposed: BTreeMap::new(),
            renewal_proposed: BTreeMap::new(),
            key_packages_due: st["key_packages_due"] == json!(true),
            expiring_said: None,
            caught_up: false,
            state_kept: Default::default(),
            // another mailbox's release is not this one's
            release_at: st["release_at"].as_i64().filter(|_| st["mailbox"] == mailbox_did),
            release_asked: st["release_asked"] == json!(true) && st["mailbox"] == mailbox_did,
        };
        // M§12.3 (2.0, spec-gap 256): a renewal whose item was processed when the device last stopped, before its host
        // had written the state: looked at on the next tick
        if let Some(w) = m.mls.provider().get(renewals::RECEIVED_KEY).ok().flatten().and_then(|v| serde_json::from_value::<renewals::Waiting>(v).ok()) {
            if dsip_messaging::delegation_renewal::follows(&m.keys.delegation, &w.delegation).is_ok() {
                m.renewals.wait(w);
            }
        }
        // core §7.3 "A sender never goes back" (2.0, spec-gap 236): what the held delegations verify with
        for r in st["key_records"].as_array().into_iter().flatten().filter_map(Value::as_str) {
            m.hold_key_record(r);
        }
        if let Some(t) = st["hub_timeout"].as_i64() {
            m.outbox.hub_timeout = t;
        }
        // M§6.8: an external commit is answered against the joined state kept with it; one saved without it has none
        let joining = &m.joining;
        let stale: Vec<String> = m.pending.iter().filter(|(_, p)| matches!(p, Pending::Commit { gid, op: Some(Op::Rejoin), .. } if !joining.contains_key(gid)))
            .map(|(id, _)| id.clone()).collect();
        for id in stale {
            m.pending.remove(&id);
        }
        // M§5.7 (2.0, spec-gap 241): a state from before they were listed says only whose grant each is; its mailbox
        // knows none of them
        match serde_json::from_value(st["held_grants"].clone()) {
            Ok(held) => m.held = held,
            Err(_) => {
                for (from, grant) in &m.grants_held {
                    m.held.hold(from, grant, false);
                }
            }
        }
        if m.moved_from.is_some() {
            m.held.forgotten();
            // spec-gap 122: the cursors were the old mailbox's; the new one delivers from its own beginning
            m.resume.cursor_invalid();
        }
        // M§9.4: an outage survives a restart; its first retry is due at once
        for (gid, down_since) in st["outages"].as_object().into_iter().flatten() {
            m.outbox.restore_outage(gid, down_since.as_i64(), now_i);
        }
        // the history machine from what this device holds: its keys and the epochs it joined at
        let keys = m.archive_keys.iter().map(|(a, (_, at))| (a.as_str(), *at));
        let joined = st["convs"].as_object().into_iter().flatten().map(|(g, c)| (g.as_str(), c["joined_epoch"].as_u64().unwrap_or(0)));
        m.history = History::new(keys, joined);
        // the groups: reloaded from the MLS storage by id, with what this device knew about each
        for (gid, c) in st["convs"].as_object().into_iter().flatten() {
            let Some(group) = m.mls.load_group(&dsip_core::b64::decode(gid).unwrap_or_default()).ok().flatten() else { continue };
            let conv = Conv {
                group,
                conversation: s_of(&c["conversation"]),
                kind: s_of(&c["kind"]),
                hub: (s_of(&c["hub"]["did"]), s_of(&c["hub"]["uri"])),
                peer: c["peer"].as_str().map(String::from),
                receipts: m.new_receipts(now_i),
                joined_epoch: c["joined_epoch"].as_u64().unwrap_or(0),
            };
            m.convs.insert(gid.clone(), conv);
        }
        // M§10: the content held is known to each conversation's receipts again, and what was booked for it
        m.rebuild_receipts(now_i);
        for (gid, c) in m.convs.iter_mut() {
            c.receipts.restore_marks(now_i, &st["convs"][gid]["marks"]);
        }
        m.prune_key_agreements(now_i);
        if !m.held.knows_dealings() {
            // M§5.7 (2.0, spec-gap 240): a state from before says only this of whom the user has dealt with
            let mine: BTreeSet<String> = m.messages.iter().filter(|x| x["mine"] == json!(true)).map(|x| s_of(&x["group"])).collect();
            let peers: Vec<String> = m.convs.iter().filter(|(g, c)| c.kind == "direct" && mine.contains(*g)).filter_map(|(_, c)| c.peer.clone()).collect();
            m.dealt_with(&peers);
        }
        m.gaps = crate::inbound::gaps_at_start(&m.held_items, &m.resume, m.gap_timeout, now_i);
        let _ = m.recording_changes(now_i); // what each conversation is recorded by at start is not a change
        Ok(m)
    }

    /// This device's delivery state, to keep with its MLS state after every step that returned something (spec-gap
    /// 44: the two committed together); [`Messenger::open`] takes it back.
    pub fn state(&self) -> Value {
        let convs: serde_json::Map<String, Value> = self.convs.iter().map(|(g, c)| (g.clone(), json!({
            "conversation": c.conversation, "kind": c.kind, "hub": {"did": c.hub.0, "uri": c.hub.1}, "peer": c.peer, "joined_epoch": c.joined_epoch,
            "marks": c.receipts.marks(),
        }))).collect();
        let archive: serde_json::Map<String, Value> = self.archive_keys.iter().map(|(a, (k, at))| (a.clone(), json!({"key": b64(k), "created_at": at}))).collect();
        let tree_uploads: serde_json::Map<String, Value> =
            self.tree_uploads.iter().map(|(sha, u)| (sha.clone(), json!({"tree": b64(&u.tree), "uri": u.uri, "deposits": u.deposits}))).collect();
        let adds_waiting: serde_json::Map<String, Value> = self.adds_waiting.iter().map(|(g, op)| (g.clone(), op.to_json())).collect();
        let member_documents = json!({"items": self.document_wait, "joins": self.join_documents, "given_up": self.given_up,
                                      "first_contact": self.first_contact_wait});
        let mut st = json!({
            "adds_waiting": adds_waiting,
            "tree_uploads": tree_uploads, "trees_uploaded": self.trees_uploaded,
            "member_documents": member_documents,
            "tree_wait": self.tree_wait, "rejoin_wait": self.rejoin_wait, "group_info_tree": self.group_info_tree,
            "convs": convs, "personal": self.personal, "resume": self.resume.snapshot(), "own": self.own, "outbox": self.outbox.items,
            "messages": self.messages, "grants_held": self.grants_held, "archive_keys": archive, "group_info": self.group_info,
            "vouched": self.vouched, "blocked": self.blocked, "successor_asked": self.successor_asked,
            "held_items": self.held_items, "requests": self.requests, "held_archive": self.held_archive, "restored": self.restored.items(),
            "read_disclosed": self.read_disclosed, "policy": self.policy, "calls": self.calls,
            "outages": self.outbox.outages.iter().filter(|(_, o)| o.is_down()).map(|(g, o)| (g.clone(), json!(o.down_since()))).collect::<serde_json::Map<_, _>>(),
            "hub_timeout": self.outbox.hub_timeout, "successors": self.successors, "handover": self.handover, "mailbox": self.mailbox.0,
            "pending": self.pending.iter().filter_map(|(id, p)| Some((id.clone(), p.to_json()?))).collect::<serde_json::Map<_, _>>(),
            "records_held": self.records_held, "records": self.records, "recording_accepted": self.recording_accepted, "leaving": self.leaving,
            "roster_log": self.roster_log, "forgotten": self.forgotten, "group_records": self.group_records, "rejoin_held": self.rejoin_held,
            "joining": self.joining.iter().map(|(g, j)| (g.clone(), j.to_json())).collect::<serde_json::Map<_, _>>(),
        });
        st["left_behind"] = json!(self.left_behind);
        // M§7.5: a successor waited for, and the members one was created without (set apart: `json!` takes no more keys)
        st["successor_first_ask"] = json!(self.successor_first_ask);
        st["successor_left_out"] = json!(self.successor_left_out);
        st["held_grants"] = json!(self.held);
        st["grant_outbox"] = json!(self.grant_outbox);
        // M§4.3 (2.0, spec-gap 237)
        st["release_at"] = json!(self.release_at);
        st["release_asked"] = json!(self.release_asked);
        // M§6.2 (2.0, spec-gap 228): the keys verified for the identities of this device's groups
        st["verified_keys"] = self.verified.snapshot(&self.group_identities());
        // §12.9 (2.0, spec-gap 235): the ids tracked for the replay window
        st["seen"] = json!(self.seen.entries());
        // core §7.3 (2.0, spec-gap 236): the identity's key agreement key, and the current delegation of each contact,
        // expired or not, for as long as anything else is kept about it
        st["key_agreement"] = json!(self.key_agreement);
        st["key_agreement_shared"] = json!(self.key_agreement_shared);
        // M§12.3 (2.0, spec-gap 256): the delegation held, which may have come from a sibling, and what is known of the
        // renewals sent and waiting
        st["delegation"] = json!(self.keys.delegation.frame());
        st["renewals"] = self.renewals.to_json();
        st["key_packages_due"] = json!(self.key_packages_due);
        let subjects: Vec<String> = self.key_agreements.iter().filter_map(dsip_schema::key_agreement::subject_of).collect();
        st["key_records"] = json!(subjects.iter().filter_map(|did| self.resolver.records().get_b64(did)).collect::<Vec<_>>());
        st["key_agreements"] = json!(self.key_agreements);
        st
    }

    /// Forget the held key agreement delegations that have expired and are of identities this device knows nothing else
    /// about; the others stay, expired or not.
    ///
    /// Spec: core §7.3 "A sender never goes back" (2.0, spec-gap 236).
    fn prune_key_agreements(&mut self, now: i64) {
        let mut known = self.group_identities();
        known.extend(self.grants_held.keys().cloned());
        known.extend(self.requests.values().filter_map(|r| r["from"].as_str().map(String::from)));
        known.extend(self.messages.iter().filter_map(|m| m["sender"].as_str().map(String::from)));
        known.extend(self.held.identities().chain(self.grant_outbox.grantees()).chain(&self.blocked).cloned());
        let ctx = Context::new(now, &self.resolver).with_delegation_lifetime(self.delegation_lifetime);
        self.key_agreements.retain(|c| {
            dsip_schema::key_agreement::subject_of(c).is_some_and(|s| known.contains(&s)) || dsip_schema::key_agreement::verify(c, &ctx, None).is_ok()
        });
    }

    /// The identity's key agreement key as this device holds it, with the secrets it replaced; none when the identity
    /// delegated none, or the host gave its secret alone.
    ///
    /// Spec: core §7.3 (spec-gap 179; 2.0, spec-gap 236).
    pub fn key_agreement(&self) -> Option<&KeyAgreement> {
        self.key_agreement.as_ref()
    }

    /// Every key agreement secret of the identity held, the current one first (core §7.3).
    fn key_agreement_secrets(&self) -> Vec<[u8; 32]> {
        self.key_agreement.iter().flat_map(KeyAgreement::secrets).chain(self.other_secrets.iter().copied()).collect()
    }

    /// The identity's key agreement key is `ka` from now on, as its host replaced it or was given it. What was sealed
    /// to the keys before still opens. When it replaced another, it goes to the identity's other messaging devices in
    /// the personal group, at once or as soon as no device it is withheld from has a leaf there
    /// ([`Messenger::remove_device`]); on its ticks this device looks again. One that is not later than the one held
    /// only adds its secrets, and the devices it excludes that the one held does not account for.
    ///
    /// Spec: core §7.3 "After a device is revoked", M§12.4 (2.0, spec-gap 236).
    pub fn set_key_agreement(&mut self, ka: KeyAgreement, now: f64) -> Vec<Event> {
        self.key_agreement = own_key_agreement::later(Some(ka), self.key_agreement.take(), now as i64);
        self.share_key_agreement(now as i64)
    }

    /// Send the identity's key agreement key to the personal group, when it replaced another, was not sent there yet,
    /// and no leaf of a device it is withheld from is left.
    ///
    /// Spec: core §7.3 "After a device is revoked"; M§12.4 "Sending" (2.0, spec-gap 251) — to the personal group and
    /// nowhere else, and only while no leaf there belongs to a device in `withheld` under a delegation its revocation
    /// covers, a lapsed one included.
    fn share_key_agreement(&mut self, now: i64) -> Vec<Event> {
        let (Some(ka), Some(personal)) = (&self.key_agreement, self.personal.clone()) else { return vec![] };
        let key = b64(&ka.public());
        let replaced = !ka.retired.is_empty() || !ka.withheld.is_empty();
        if !replaced || self.key_agreement_shared.as_ref() == Some(&key) || !self.may_share_key_agreement(&personal) {
            return vec![];
        }
        let obj = ka.to_object();
        match self.send_object(&personal, &obj, now) {
            Ok(f) => {
                self.key_agreement_shared = Some(key);
                vec![Event::send(f), Ui::KeyAgreementKeySent { group: personal }.into()]
            }
            // not a member yet, or a commit of its own on its way: looked at again on a tick
            Err(_) => vec![],
        }
    }

    /// Whether the key agreement key held may be sent to `personal` now ([`own_key_agreement::may_send`]).
    fn may_share_key_agreement(&self, personal: &str) -> bool {
        let (Some(ka), Some(c)) = (&self.key_agreement, self.convs.get(personal)) else { return false };
        own_key_agreement::may_send(&ka.withheld, commits::delegated_leaves(&c.group).iter().map(|(d, at)| (d.as_str(), *at)))
    }

    /// The revoked devices of this identity, by the key agreement state held, that still have a leaf in one of its
    /// groups: a host removes each ([`Messenger::remove_device`]), and once the personal group has none the key
    /// agreement key goes to the devices that stay.
    ///
    /// Spec: M§12.4, core §7.3 "After a device is revoked" (2.0, spec-gap 236).
    pub fn devices_to_remove(&self) -> Vec<String> {
        let Some(ka) = &self.key_agreement else { return vec![] };
        let leaves = self.convs.values().flat_map(|c| commits::delegated_leaves(&c.group));
        let found: std::collections::BTreeSet<String> =
            leaves.filter(|(d, at)| own_key_agreement::excluded(&ka.withheld, d, *at)).map(|(d, _)| d).collect();
        found.into_iter().collect()
    }

    /// Seconds a seq gap may stay open before the group counts as lost (M§6.5, spec-gap 69).
    pub fn set_gap_timeout(&mut self, seconds: i64) {
        self.gap_timeout = seconds;
        self.gaps.values_mut().for_each(|g| g.set_timeout(seconds));
    }

    /// Seconds after which a deposit with no answer at all counts as the hub unreachable (M§9.4, spec-gap 72), 60 unless
    /// set.
    pub fn set_no_answer_timeout(&mut self, seconds: i64) {
        self.pending.no_answer = seconds;
    }

    /// Whether this device's delegation carries `dsip.messaging` (M§4.3): without it the mailbox refuses the binding.
    pub fn delegation_ok(&self) -> bool {
        dsip_core::delegation::capabilities(&self.keys.delegation).iter().any(|c| c == "dsip.messaging")
    }

    /// The identity's mailbox `{did, uri}`.
    pub fn mailbox(&self) -> Hub {
        Hub { did: self.mailbox.0.clone(), uri: self.mailbox.1.clone() }
    }

    /// Grants held from others, `{identity: compact}` (from the calling engine's contact file, §19.4): what is
    /// presented to the peer's mailbox (M§14.2), beside grants that arrive through this mailbox. Each this device did not
    /// hold is listed at its mailbox, as [`Messenger::note_grants`] says.
    pub fn set_grants(&mut self, grants: &BTreeMap<String, String>) {
        for (k, v) in grants {
            self.held.hold(k, v, true);
            self.grants_held.insert(k.clone(), v.clone());
        }
    }

    /// Every grant the calling engine holds, `(identity, compact)` each, the oldest first: `Core::held_grants`, or the
    /// `grant_frames` of its contact file. [`Messenger::set_grants`] takes one from each identity; an identity may have
    /// given several, each followed by its own renewals and changes. This device lists them at its mailbox, beside those of
    /// identities the user has dealt with that arrive through it ([`Messenger::dealt_with`]), so that the grants that
    /// follow them are not counted there as first contact: once the device has caught up, on the next
    /// [`Messenger::tick`], at most 256 in a `mailbox-config` of their own, and again after the mailbox lost them or is
    /// another one. The host calls this at start and whenever the calling engine's grants change; one said before costs
    /// nothing.
    ///
    /// Spec: M§5.7 (2.0, spec-gap 241), M§14.1. Impl (spec-gap 240): one this device does not hold is taken for solicited,
    /// which every grant that came over the relay is. A calling engine told to hold what the mailbox delivered
    /// (`Core::hold_grant`) says that too: this device held it first, and its being said again changes nothing.
    pub fn note_grants(&mut self, grants: &[(String, String)]) {
        for (from, grant) in grants {
            self.held.hold(from, grant, true);
        }
    }

    /// The grants this identity withdrew and whose `valid_until` has not passed, `(id, valid_until)` each, every grant of a
    /// chain by itself: `Core::revoked_grants`, or the `grant_revocations` of its contact file. The mailbox is told of them
    /// (`mailbox-config` `revoked_grants`), before anything else this device lists there, on the next [`Messenger::tick`]
    /// once the device has caught up, and again after it lost them or is another one. From then on it refuses them: their
    /// holder takes no KeyPackage by them and adds this identity to no group (M§14.2). The host calls this at start and
    /// whenever a grant is withdrawn; one said before costs nothing.
    ///
    /// Spec: M§5.7 `revoked_grants` (the propagation of a revocation to the mailbox), core §19.4.
    pub fn note_revoked_grants(&mut self, grants: &[(String, i64)]) {
        self.held.revoked(grants);
    }

    /// The user has dealt with these identities on the calling side: a grant or an introduction was sent to each. Grants of
    /// theirs that came through the mailbox unasked are listed there from now on ([`Messenger::note_grants`]); until then
    /// a stranger's is held and not listed. What the user does through this device it knows itself: an introduction or a
    /// grant it makes or queues for them, a conversation it opens with them, content this identity sends in a direct one.
    /// The host calls this at start and whenever the calling engine issued a grant; said again it costs nothing.
    ///
    /// Spec: M§5.7 (2.0, spec-gap 240). Impl: what another device of this identity did is known here only by the content it
    /// sent; that device lists the grant. A grant this device gives a successor's creator of its own accord (M§7.5), or a
    /// conversation others added it to, is not the user's dealing.
    pub fn dealt_with(&mut self, identities: &[String]) {
        for identity in identities {
            self.held.dealt_with(identity);
        }
    }

    /// Whether the user has dealt with `identity`, as [`Messenger::dealt_with`] says it: an introduction or a grant to it, a
    /// conversation opened with it, something written to it.
    ///
    /// Spec: none (infrastructure).
    pub fn has_dealt_with(&self, identity: &str) -> bool {
        self.held.has_dealt_with(identity)
    }

    /// The `mailbox-config` that names the withdrawn grants this mailbox was not told of, drops the blocked contacts this mailbox has not dropped, or lists the held grants it does
    /// not know, if there are any, the device has caught up, and no such message is waiting for its answer.
    ///
    /// Spec: M§5.7 (2.0, spec-gap 241). Impl: after a sync was answered through to its end, not at the binding: by then
    /// the mailbox serves the identity, has said when it lost what it held, and has delivered the grants it stored.
    fn list_held_grants(&mut self, now: i64) -> Option<Event> {
        if !self.caught_up || self.pending.iter().any(|(_, p)| matches!(p, Pending::HeldGrants { .. })) {
            return None;
        }
        let (told, mut fields) = self.held.next(&self.blocked, now)?;
        fields["subject"] = json!(self.keys.identity);
        let env = wire::message(&self.keys.device, "mailbox-config", &self.mailbox.0, now, wire::TTL_S, fields);
        self.pending.insert(wire::payload_of(&env).map(|p| s_of(&p["id"])).unwrap_or_default(), Pending::HeldGrants { told });
        Some(Event::send(env.frame()))
    }

    /// The mailbox refused the list of held grants, of dropped contacts or of withdrawn grants it was sent: the next goes in a
    /// day ([`crate::held_grants::GRANTS_RETRY_S`]), one of withdrawn grants in an hour ([`crate::held_grants::REVOKED_RETRY_S`]). Impl: said as a drop, not a refusal: nothing the user did was refused.
    fn held_grants_refused(&mut self, told: &Told, reason: &str, now: i64) -> Event {
        let (what, retry) = match told {
            Told::Listed(_) => ("held grants", crate::held_grants::GRANTS_RETRY_S),
            Told::Dropped(_) => ("dropped contacts", crate::held_grants::GRANTS_RETRY_S),
            Told::Revoked(_) => ("withdrawn grants", crate::held_grants::REVOKED_RETRY_S),
        };
        match told {
            Told::Revoked(_) => self.held.revoked_refused(now),
            _ => self.held.refused(now),
        }
        Event::Drop { drop: format!("the list of {what} (M§5.7): {reason}; the next in {} h", retry / 3600) }
    }

    /// The signed grant held from `identity` (compact), as received through the mailbox or set with
    /// [`Messenger::set_grants`]: what a calling engine holds too, to present it where a grant admits (§19.4, P§6).
    pub fn grant_held(&self, identity: &str) -> Option<&str> {
        self.grants_held.get(identity).map(String::as_str)
    }

    /// M§10.5: disclose read watermarks to the conversation (`true`) or keep them in the personal group (`false`,
    /// the default). Applies to every conversation's receipts machine.
    pub fn set_read_disclosed(&mut self, disclosed: bool, now: f64) {
        if self.read_disclosed == disclosed {
            return;
        }
        self.read_disclosed = disclosed;
        self.policy["read"] = json!(disclosed);
        self.policy["played"] = json!(disclosed);
        self.rebuild_receipts(now as i64);
    }

    /// What this device discloses to other identities (M§10.5, M§11). A recorder discloses nothing (C§5).
    pub fn set_receipt_policy(&mut self, policy: ReceiptPolicy, now: f64) {
        self.policy = json!(policy);
        self.read_disclosed = policy.read;
        self.rebuild_receipts(now as i64);
    }

    /// The policy is the machine's construction (vector context): each conversation gets a fresh machine, and the
    /// content it had shown is restored into it as history (spec-gap 64: nothing is sent or archived again), with the
    /// receipts booked so far.
    fn rebuild_receipts(&mut self, now: i64) {
        let me = self.keys.identity.clone();
        let policy = self.policy.clone();
        for (gid, c) in self.convs.iter_mut() {
            let mut fresh = Receipts::new(&me, &policy, now);
            let items: Vec<Value> = self.messages.iter().filter(|m| m["group"] == *gid && m["seq"].is_i64())
                .map(|m| json!({"seq": m["seq"], "object": m["object"]})).collect();
            let _ = fresh.restore(now, items);
            fresh.restore_marks(now, &c.receipts.marks());
            c.receipts = fresh;
        }
    }

    /// The user has read a conversation through `content_id` (M§10.3): the receipts machine decides whether a
    /// watermark goes out, to the conversation or to the personal group (M§10.5), at most one per 5 s. Frames and
    /// events, as `inbound` returns them.
    pub fn read_through(&mut self, gid: &str, content_id: &str, now: f64) -> Vec<Event> {
        let now_i = now as i64;
        let Some(c) = self.convs.get_mut(gid) else { return vec![] };
        let emissions = c.receipts.read(now_i, &json!(content_id));
        self.receipt_sends(gid, emissions, now_i)
    }

    /// Advance every conversation's clock (M§10.3: a read held back by the 5 s interval goes out when it passes).
    pub fn tick(&mut self, now: f64) -> Vec<Event> {
        let now_i = now as i64;
        let mut out = self.take_kept_renewals(now);
        out.extend(self.advance_receipts(now_i));
        // M§9.4: a deposit with no answer at all counts as the hub unreachable
        for (_, p) in self.pending.silent(now_i) {
            if let Pending::Application { gid, item } = p {
                out.extend(self.hub_unreachable(&gid, &item, true, now_i));
            }
        }
        // M§7.4 (spec-gap 129): deposits the new hub refused before it hosted the group, due again
        for pending in self.pending.due(now_i) {
            out.extend(self.redeposit(pending, now_i));
        }
        for (gid, ems) in self.outbox.due(now_i) {
            out.extend(self.outage_emissions(&gid, ems, now_i));
        }
        // M§6.5 (spec-gap 69): a gap that has not filled in time makes this device re-join (M§6.8)
        out.extend(self.documents_due(now_i));
        let waiting: BTreeSet<String> = self.document_wait.keys().cloned().collect();
        for (gid, held) in self.delivery().gap_timeouts(&waiting, now_i) {
            out.push(Ui::GapTimeout { group: gid.clone(), held }.into());
            out.extend(self.rejoin(&gid, now_i));
        }
        out.extend(self.share_key_agreement(now_i));
        out.extend(self.remove_lapsed_leaves(now_i));
        out.extend(self.renew_own_leaves(now_i));
        out.extend(self.renew_siblings(now_i));
        out.extend(self.recording_changes(now_i));
        out.extend(self.list_held_grants(now_i));
        out
    }

    /// Hold `delegation` (an envelope frame) in place of this device's delegation: the renewal its host issued with
    /// the identity key, or was given. It must name this identity and this device and carry `dsip.messaging` with
    /// this device's `mls_key`. From now on every `hello`, deposit and leaf this device makes carries it; on its ticks
    /// the device then commits an Update in each group whose leaf of its own carries another, and uploads fresh
    /// KeyPackages ([`Messenger::leaves_to_renew`]). The host keeps the delegation with the identity it opens this
    /// device from.
    ///
    /// Spec: §7.4 "Lifetime" (2.0, spec-gap 231); M§6.2 "Renewal" — a device commits an Update carrying a renewed
    /// delegation before its current one expires.
    pub fn set_delegation(&mut self, delegation: &str) -> Result<(), Error> {
        let d = Envelope::from_frame(delegation).map_err(|v| Error::from(format!("{:?}", v.code)))?;
        if dsip_core::delegation::names(&d) != Some((self.keys.identity.clone(), self.keys.device.did())) {
            return Err(Error::from("the delegation names another identity or device"));
        }
        if !dsip_core::delegation::capabilities(&d).iter().any(|c| c == dsip_core::delegation::MESSAGING_CAPABILITY)
            || dsip_core::delegation::mls_key(&d) != Some(self.keys.device.mls_public())
        {
            return Err(Error::from("the delegation does not carry dsip.messaging for this device's MLS key (§7.4)"));
        }
        if compact(&d) == compact(&self.keys.delegation) {
            return Ok(());
        }
        self.hold_delegation(d);
        Ok(())
    }

    /// Whether another device's delegation that lasts longer than 30 days is accepted: refused, the rule, until this is
    /// called. `Optional` is for the time clients from before the rule are in use, whose delegations last a year. Without it
    /// what such a member of a group sends is refused and its item is done with (M§6.2, spec-gap 138), the commit that
    /// renews its leaf included, so the two stay apart after both have updated. The host sets it at every start, before
    /// anything else: it is not part of the state.
    ///
    /// Spec: §7.4 "Lifetime" (2.0, spec-gap 231).
    pub fn set_delegation_lifetime(&mut self, lifetime: DelegationLifetime) {
        self.delegation_lifetime = lifetime;
    }

    /// `(issued_at, expires_at)` of the delegation this device holds; `None` when they cannot be read.
    ///
    /// Spec: §7.4.
    pub fn delegation_times(&self) -> Option<(i64, i64)> {
        dsip_core::delegation::times(&self.keys.delegation)
    }

    /// The groups in which this device's own leaf carries another delegation than the one it holds, of the same
    /// identity: where an Update is still to be committed (M§6.2 "Renewal").
    ///
    /// Impl: a leaf whose delegation names another subject (the identity was re-homed since, §7.2) is not renewed
    /// this way: an Update does not move a leaf to another identity.
    pub fn leaves_to_renew(&self) -> Vec<String> {
        let held = compact(&self.keys.delegation);
        let names = dsip_core::delegation::names(&self.keys.delegation);
        let stale = |d: String| {
            let [protected, payload, signature] = d.split('.').collect::<Vec<_>>()[..] else { return false };
            let leaf = Envelope { protected: protected.into(), payload: payload.into(), signature: signature.into() };
            d != held && dsip_core::delegation::names(&leaf) == names
        };
        self.convs.iter().filter(|(_, c)| dsip_mls::own_leaf_delegation(&c.group).is_some_and(stale)).map(|(g, _)| g.clone()).collect()
    }

    /// Put a renewed delegation where this device's leaves carry the one before it: an Update commit in each group
    /// whose leaf of its own carries another delegation than the one held, and fresh KeyPackages once after a
    /// renewal. Also says, once a day, that the delegation held is past its renewal time or has run out.
    ///
    /// Spec: M§6.2 "Renewal" — a device MUST commit an Update carrying a renewed delegation before its current one
    /// expires; §7.4 "Lifetime" (2.0, spec-gap 231) — renewal at half a delegation's lifetime is RECOMMENDED.
    /// Impl: under the conditions a lapsed leaf is removed under ([`Messenger::remove_lapsed_leaves`]): caught up, the
    /// group not busy, once an epoch; this device's own leaf live, or run out (the late renewal a hub still orders). A recorder device commits nothing (C§5).
    /// Impl: "past its renewal time" is a day after half the delegation's lifetime on a device that holds its identity's
    /// controller key: its host renews at half. A device that does not hold it waits for a sibling's renewal, and says
    /// so from its delegation's last week on (M§12.3; 2.0, spec-gap 256).
    fn renew_own_leaves(&mut self, now: i64) -> Vec<Event> {
        let mut out = vec![];
        if let Some((issued, expires)) = self.delegation_times() {
            let from = if self.renewals.holds_key() {
                dsip_core::delegation::renewal_due_at(issued, expires).saturating_add(86_400)
            } else {
                dsip_core::delegation::renewal_warning_at(issued, expires)
            };
            if now >= from && self.expiring_said.is_none_or(|t| now - t >= 86_400) {
                self.expiring_said = Some(now);
                out.push(Ui::DelegationExpiring { expires_at: expires }.into());
            }
        }
        if self.recorder || !self.caught_up {
            return out;
        }
        if self.key_packages_due {
            // M§5.5: the KeyPackages at the mailbox carry the delegation before this one
            if let Ok(f) = self.key_packages_frame(2, now as f64) {
                self.key_packages_due = false;
                out.push(Event::send(f));
            }
        }
        let me = self.keys.device.did();
        self.renewal_proposed.retain(|g, _| self.convs.contains_key(g));
        let mut due = vec![];
        for gid in self.leaves_to_renew() {
            let Some(c) = self.convs.get(&gid) else { continue };
            let busy = self.leaving.contains(&gid) || self.joining.contains_key(&gid) || self.retries.contains_key(&gid) || self.adds_waiting.contains_key(&gid)
                || self.outbox.is_down(&gid) || self.successors.successor(&gid).is_some_and(|w| w != gid.as_str())
                || self.pending.iter().any(|(_, p)| matches!(p, Pending::Commit { gid: g, .. } if *g == gid));
            let epoch = c.group.epoch().as_u64();
            if busy || self.renewal_proposed.get(&gid) == Some(&epoch) {
                continue;
            }
            let ctx = Context::new(now, &self.resolver).with_delegation_lifetime(self.delegation_lifetime);
            // a hub orders a commit from a leaf that ran out when it replaces nothing but that leaf (the late renewal,
            // M§6.2); a revoked device's leaf is not renewed
            let renewable = dsip_mls::lapsed_leaves(&c.group, &ctx, self.verified.retired())
                .iter()
                .any(|l| l["device"] == json!(me) && (l["state"] == "live" || l["state"] == "expired"));
            if renewable {
                due.push((gid, epoch));
            }
        }
        for (gid, epoch) in due {
            self.renewal_proposed.insert(gid.clone(), epoch);
            match self.propose(&gid, &Op::Update, now) {
                Ok(f) => out.push(Event::send(f)),
                Err(e) => out.push(Event::refused(format!("renew this device's leaf in {gid}: {}", e.0))),
            }
        }
        out
    }

    /// Propose and commit the removal of leaves that are no longer live, one a group at a time: a leaf of a revoked
    /// device at once, a leaf whose delegation expired 7 days ago or more, and a leaf whose delegation is under a key
    /// its subject retired — at once when the rotation's reason is `compromised` or `lost`, otherwise 7 days or more
    /// after the rotation (the pinned `lapsed-leaf`; a leaf several of these apply to is removed when any says so).
    /// Run whenever the device processes a frame and on its tick, so a revocation or a rotation it has just come to
    /// hold is acted on then.
    ///
    /// Spec: M§6.2 (2.0, spec-gaps 222, 228) — a leaf that cannot authenticate still holds the group's keys; M§7.3 — any
    /// member may remove a leaf whose delegation no longer verifies. Several members may propose the same removal:
    /// the hub orders the first, and the others' is no longer needed after their sync (M§6.5, spec-gap 58).
    /// Impl: this device's own leaf is never removed this way, and nothing is proposed before a sync has caught the
    /// device up since it bound (what it holds may be behind: items of the leaf still wait at its mailbox, and
    /// another member may have removed it), while its own leaf is not live (the hub would refuse the commit), while
    /// a commit of its own is unanswered in the group, or in a group it is leaving, joining, or cannot reach. A
    /// removal is proposed once an epoch.
    fn remove_lapsed_leaves(&mut self, now: i64) -> Vec<Event> {
        let mut out = vec![];
        // M§6.2 (2.0, spec-gap 228): a key found gone from its subject's document is counted from now on, and the keys
        // of an identity no longer in any group of this device are let go
        self.verified.stamp(now);
        let members = self.group_identities();
        self.verified.forget_but(&members);
        if self.recorder || !self.caught_up {
            return out; // a recorder device is receive-only (C§5); a device not caught up waits
        }
        let me = self.keys.device.did();
        self.lapsed_proposed.retain(|(g, _), _| self.convs.contains_key(g));
        let mut due: Vec<(String, String)> = vec![];
        for (gid, c) in &self.convs {
            let busy = self.leaving.contains(gid) || self.joining.contains_key(gid) || self.retries.contains_key(gid) || self.adds_waiting.contains_key(gid)
                || self.outbox.is_down(gid) || self.successors.successor(gid).is_some_and(|w| w != gid.as_str())
                || self.pending.iter().any(|(_, p)| matches!(p, Pending::Commit { gid: g, .. } if g == gid));
            if busy {
                continue;
            }
            let ctx = Context::new(now, &self.resolver).with_delegation_lifetime(self.delegation_lifetime);
            let epoch = c.group.epoch().as_u64();
            let leaves = dsip_mls::lapsed_leaves(&c.group, &ctx, self.verified.retired());
            if !leaves.iter().any(|l| l["device"] == json!(me) && l["state"] == "live") {
                continue;
            }
            let lapsed = leaves.iter().filter(|l| l["device"] != json!(me)).find(|l| {
                dsip_messaging::checks::lapsed_leaf(l)["propose"] == json!(true)
                    && self.lapsed_proposed.get(&(gid.clone(), s_of(&l["device"]))) != Some(&epoch)
            });
            if let Some(l) = lapsed {
                due.push((gid.clone(), s_of(&l["device"])));
            }
        }
        for (gid, device) in due {
            let epoch = self.convs.get(&gid).map(|c| c.group.epoch().as_u64()).unwrap_or_default();
            self.lapsed_proposed.insert((gid.clone(), device.clone()), epoch);
            // M§12.4: a device that leaves the personal group takes the archive key with it; a new one follows
            let op = Op::RemoveDevice { device: device.clone(), rotate: self.personal.as_deref() == Some(gid.as_str()) };
            match self.propose(&gid, &op, now) {
                Ok(f) => out.push(Event::send(f)),
                Err(e) => out.push(Event::refused(format!("remove {device} from {gid}: {}", e.0))),
            }
        }
        out
    }

    /// This device's hub-outage threshold, seconds (M§9.4: the client's own; 24 h RECOMMENDED).
    pub fn set_hub_timeout(&mut self, seconds: f64) {
        self.outbox.hub_timeout = seconds as i64;
    }

    /// Groups whose hub is unreachable, by group (M§9.4).
    pub fn outages(&self) -> BTreeMap<String, Outage> {
        self.outbox.outages.iter().map(|(g, o)| (g.clone(), Outage { down_since: o.down_since(), pending: o.pending().len(),
            abandoned: o.is_abandoned(), successor: self.successors.successor(g).map(String::from) })).collect()
    }

    /// Create the successor of `dead` (M§7.5) once its hub has been unreachable past the threshold: a group for the
    /// same conversation hubbed at this identity's mailbox, `successor_of` naming the dead group, re-adding the dead
    /// group's last roster from `key_packages` (`{identity: key-packages answer}`, each fetched with the grant held
    /// from that member, M§7.5 spec-gap 226: [`Messenger::successor_grants`] says which are still to come). When this device already converged on a successor, that one is used. The pending items
    /// follow once the successor holds its members (M§9.4). Frames.
    ///
    /// A member of the last roster that `key_packages` has nothing usable for is left out (M§7.5: a successor may omit
    /// members) and remembered with the state: [`Messenger::successor_grants`] names it from then on, and
    /// [`Messenger::successor_add`] adds it.
    pub fn create_successor(&mut self, dead: &str, key_packages: &BTreeMap<String, Value>, now: f64) -> Result<Vec<String>, Error> {
        let now_i = now as i64;
        self.track_rosters();
        let me = self.keys.identity.clone();
        let peers = match self.successors.create(dead, &me) {
            Create::Use(w) => {
                let moved = self.handover.remove(dead).unwrap_or_default();
                self.handover.entry(w.clone()).or_default().extend(moved);
                let out = self.flush_handover(&w, now_i);
                return Ok(out.iter().filter_map(|e| e.frame().map(String::from)).collect());
            }
            Create::Refuse(why) => return Err(Error::from(format!("successor refused: {}", json!(why)))),
            Create::Create { peers } => peers,
        };
        let (conversation, kind) = self.convs.get(dead).map(|c| (c.conversation.clone(), c.kind.clone())).ok_or_else(|| Error::from("not a member of that group"))?;
        let mut kps = vec![];
        let mut grants = vec![];
        let mut left_out = BTreeSet::new();
        let mut first = None;
        for peer in &peers {
            let picked = key_packages.get(peer).map(|answer| self.pick_key_packages(peer, answer, now_i).unwrap_or_default()).unwrap_or_default();
            if picked.is_empty() {
                left_out.insert(peer.clone()); // M§7.5: omitted, and added when a device of it can be
                continue;
            }
            first.get_or_insert_with(|| peer.clone());
            kps.extend(picked);
            grants.extend(self.grants_held.get(peer).cloned());
        }
        let (gid, frames) = self.new_group_for(Some(conversation), &kind, Some(dead), now_i)?;
        let peer = self.convs.get(dead).and_then(|c| c.peer.clone());
        if let Some(c) = self.convs.get_mut(&gid) {
            c.peer = peer;
        }
        let decisions = self.successors.created(&gid, dead);
        self.successor_first_ask.remove(dead);
        if left_out.is_empty() {
            self.successor_asked.remove(dead);
        } else {
            // what the members left out were asked stays: they are not asked again while it lives
            if let Some(asked) = self.successor_asked.get_mut(dead) {
                asked.retain(|peer, _| left_out.contains(peer));
            }
            self.successor_left_out.insert(dead.to_string(), LeftOut { group: gid.clone(), members: left_out });
        }
        let moved = self.handover.remove(dead).unwrap_or_default();
        self.handover.entry(gid.clone()).or_default().extend(moved);
        if kind == "personal" {
            self.personal = Some(gid.clone());
            self.renewals.joined_here();
        }
        let op = (!kps.is_empty()).then(|| Op::Add { peer: first.unwrap_or_default(), kps, grants, device: None });
        let gi_id = frames.last().and_then(|f| Envelope::from_frame(f).ok()).and_then(|e| wire::payload_of(&e)).map(|p| s_of(&p["id"])).unwrap_or_default();
        self.pending.insert(gi_id, Pending::GroupInfo { gid: gid.clone(), then: op });
        if kind == "personal" {
            // M§12.1: the personal group's successor gets an archive key of its own, as a new personal group does
            self.pending.insert(format!("personal:{gid}"), Pending::PersonalReady { gid: gid.clone() });
        }
        let mut out: Vec<String> = frames;
        for d in decisions {
            if let Converge::Leave(g) = d {
                out.extend(self.leave_group(&g, now_i));
            }
        }
        Ok(out)
    }

    /// Where the successor of `dead` stands with the members it re-adds (M§7.5, spec-gap 226): a mailbox gives
    /// `successor_of` no weight, so each is fetched and welcomed with a live grant from it. Members this identity
    /// holds none from are in `ask` (send each a sealed introduction, [`Messenger::introduce_successor`]) or, once
    /// sent one that has not expired, in `waiting`; those it holds one from are in `granted`. `create` says whether
    /// to create the successor now, with the members of `granted`.
    ///
    /// Once this device has created the successor, the same over the members it was created without (`left_out`):
    /// those of `granted` are added with [`Messenger::successor_add`]. A member found in the successor is no longer
    /// left out. When the device is no longer in the successor it created, or converged on another one, nobody is
    /// left out any more and the list is forgotten.
    ///
    /// Impl: a successor is created once every member has granted, or 30 s after the first ask with at least one grant held; the rest are added as they grant (M§7.5 leaves when to create it to the creator; DSIP spec-gap 229).
    ///
    /// Impl (DSIP spec-gap 226): a grant counts as live while its `valid_until` is more than a minute ahead.
    pub fn successor_grants(&mut self, dead: &str, now: f64) -> SuccessorGrants {
        let now = now as i64;
        self.track_rosters();
        let mut out = SuccessorGrants::default();
        let created = self.successors.successor(dead).is_some();
        let peers: Vec<String> = if created {
            let Some(group) = self.successor_created(dead, now) else { return out };
            out.left_out = self.successor_left_out.get(dead).map(|l| l.members.iter().cloned().collect()).unwrap_or_default();
            if self.committing(&group) {
                return out; // one commit of this device's at a time in a group (M§6.5): asked again after it
            }
            out.left_out.clone()
        } else {
            self.successors.roster(dead).into_iter().flatten().filter(|p| **p != self.keys.identity).cloned().collect()
        };
        for peer in peers {
            if self.grant_live(&peer, now + 60) {
                out.granted.push(peer);
                continue;
            }
            let asked = self.successor_asked.get(dead).and_then(|a| a.get(&peer)).is_some_and(|until| *until > now);
            if asked { out.waiting.push(peer) } else { out.ask.push(peer) }
        }
        let waited = self.successor_first_ask.get(dead).is_some_and(|first| now >= first + SUCCESSOR_WAIT_S);
        out.create = !created && ((out.ask.is_empty() && out.waiting.is_empty()) || (waited && !out.granted.is_empty()));
        out
    }

    /// The successor of `dead` this device created without some members, while it is the one the device converged on
    /// and is in; the members now in it are no longer left out. Otherwise (M§7.5 "Converging": the device left it for
    /// a lower one, or nobody is left out any more) the list is forgotten.
    fn successor_created(&mut self, dead: &str, now: i64) -> Option<String> {
        let group = self.successor_left_out.get(dead)?.group.clone();
        let mine = self.successors.successor(dead) == Some(group.as_str()) && self.convs.contains_key(&group);
        let members = self.member_identities(&group, now);
        if let Some(l) = self.successor_left_out.get_mut(dead) {
            l.members.retain(|m| mine && !members.contains(m));
            if l.members.is_empty() {
                self.successor_left_out.remove(dead);
                self.successor_asked.remove(dead);
                return None;
            }
        }
        Some(group)
    }

    /// Whether a commit of this device's in `gid` is on its way or waits its turn (M§6.5): the group's GroupInfo
    /// with what follows it, a commit not answered yet, or the rest of an add made over several commits.
    fn committing(&self, gid: &str) -> bool {
        self.adds_waiting.contains_key(gid)
            || self.pending.iter().any(|(_, p)| matches!(p, Pending::Commit { gid: g, .. } | Pending::GroupInfo { gid: g, then: Some(_) } if g == gid))
    }

    /// Add members left out of the successor this device created for `dead` (M§7.5: "a member whose devices are all
    /// away is re-added when one returns"), from `key_packages` (`{identity: key-packages answer}`, each fetched with
    /// the grant held from that member): an ordinary Add commit in the successor, whose welcome the hub hands on with
    /// the group's `successor_of` as it did the first ones. Only members [`Messenger::successor_grants`] names as
    /// left out are added, and none that is in the successor already. The commit to deposit.
    pub fn successor_add(&mut self, dead: &str, key_packages: &BTreeMap<String, Value>, now: f64) -> Result<String, Error> {
        let now_i = now as i64;
        let group = self.successor_created(dead, now_i).ok_or_else(|| Error::from("no member is left out of a successor this device created for that group"))?;
        if self.committing(&group) {
            return Err(Error::from("a commit of this device's is on its way in the successor"));
        }
        let left: Vec<String> = self.successor_left_out.get(dead).map(|l| l.members.iter().cloned().collect()).unwrap_or_default();
        let mut kps = vec![];
        let mut grants = vec![];
        let mut first = None;
        for peer in left {
            let Some(answer) = key_packages.get(&peer) else { continue };
            let picked = self.pick_key_packages(&peer, answer, now_i).unwrap_or_default();
            if picked.is_empty() {
                continue;
            }
            kps.extend(picked);
            grants.extend(self.grants_held.get(&peer).cloned());
            first.get_or_insert(peer);
        }
        let peer = first.ok_or_else(|| Error::from("no KeyPackage of a member left out"))?;
        self.propose_add(&group, &Op::Add { peer, kps, grants, device: None }, now_i)
    }

    /// A sealed introduction to `target`, a member of the dead group `dead`, whose sealed plaintext names that group
    /// beside `purpose` (M§7.5, M§14.1, spec-gap 226): `target`'s device answers it with a grant of its own accord
    /// when this identity is in the last roster it holds for the group. As [`Messenger::introduce`] otherwise; the
    /// member is recorded as asked, until the introduction expires or [`Messenger::successor_ask_failed`].
    pub fn introduce_successor(&mut self, target: &str, dead: &str, purpose: &str, now: f64) -> Result<Introduction, Error> {
        let intro = self.introduce_sealing(target, purpose, false, None, Some(dead), now)?;
        self.successor_asked.entry(dead.to_string()).or_default().insert(target.to_string(), now as i64 + INTRODUCTION_TTL_S);
        self.successor_first_ask.entry(dead.to_string()).or_insert(now as i64);
        Ok(intro)
    }

    /// The introduction [`Messenger::introduce_successor`] made for `target` could not be deposited: it is asked again.
    pub fn successor_ask_failed(&mut self, dead: &str, target: &str) {
        if let Some(a) = self.successor_asked.get_mut(dead) {
            a.remove(target);
            if a.is_empty() {
                // nothing has gone out for this group after all: the wait starts with the first that does
                self.successor_first_ask.remove(dead);
            }
        }
    }

    /// The dead groups whose successor waits for a grant from `by` (M§7.5, spec-gap 226): not created yet and `by`
    /// was asked, or created by this device without `by`. A grant from it arrived, so the host tries each again.
    pub fn successors_waiting_on(&self, by: &str) -> Vec<String> {
        let mut out: Vec<String> = self.successor_asked.iter().filter(|(dead, a)| a.contains_key(by) && self.successors.successor(dead).is_none()).map(|(d, _)| d.clone()).collect();
        let more: Vec<String> = self.successor_left_out.iter().filter(|(dead, l)| l.members.contains(by) && !out.contains(dead)).map(|(d, _)| d.clone()).collect();
        out.extend(more);
        out
    }

    /// The grant [`Ui::SuccessorVouched`] carried for `to` could not be deposited: `to` is no longer recorded as
    /// vouched for the dead group `of`, so its next introduction naming it is answered again (M§7.5, spec-gap 226).
    pub fn vouch_failed(&mut self, of: &str, to: &str) {
        if let Some(v) = self.vouched.get_mut(of) {
            v.remove(to);
        }
    }

    /// The owner's block list, by identity (M§7.5, spec-gap 226: an introduction from a blocked identity is never
    /// answered of the device's own accord). Replaces the list held; the same list again changes nothing.
    ///
    /// The mailbox is told to drop the contacts newly blocked (`mailbox-config` `dropped_contacts`), on the next
    /// [`Messenger::tick`] once the device has caught up, and again until it accepted: what they send next is first contact
    /// there. Grants of a blocked identity are not listed; those still held when it is unblocked are, again. The host says
    /// the list on each of the identity's devices: one that was not told goes on listing.
    ///
    /// A grant queued for a blocked identity ([`Messenger::queue_grant`]) is not sent any more (Impl).
    ///
    /// Spec: M§5.7 (2.0, spec-gap 241).
    pub fn set_blocked(&mut self, identities: &[String]) {
        let now = identities.iter().cloned().collect();
        self.held.blocked(&self.blocked, &now);
        self.blocked = now;
        for identity in &self.blocked {
            self.grant_outbox.withdraw_to(identity);
        }
    }

    /// Whether a grant from `from` is held whose `valid_until` is after `at` (§19.4).
    fn grant_live(&self, from: &str, at: i64) -> bool {
        self.grants_held.get(from).is_some_and(|g| {
            let payload = g.split('.').nth(1).and_then(dsip_core::b64::decode);
            let payload: Option<Value> = payload.and_then(|b| serde_json::from_slice(&b).ok());
            payload.is_some_and(|p| p["valid_until"].as_i64().is_some_and(|until| until > at))
        })
    }

    /// The hand-over to a successor could not be done (the peers' KeyPackages could not be fetched, or their grants
    /// have not arrived), or is not complete (the successor was created without some members): retried with the
    /// §13.2 backoff (M§9.4, spec-gap 72).
    pub fn successor_failed(&mut self, dead: &str) {
        if let Some(o) = self.outbox.outages.get_mut(dead) {
            o.handover_failed();
        }
    }

    /// Add one device of this identity (M§12.3, M§6.7) to `gid` from its mailbox's `key-packages` answer (only the
    /// package of `device` is used): the commit to deposit. After the personal group's add is accepted, every live
    /// archive key is re-sent there ([`Messenger::resend_archive_keys`]). The groups to add it to, in order, are
    /// [`Messenger::groups_for_new_device`].
    pub fn add_device(&mut self, gid: &str, device: &str, payload: &Value, now: f64) -> Result<String, Error> {
        let now_i = now as i64;
        let ctx = self.ctx(now_i);
        let candidates = payload["key_packages"].as_array().cloned().unwrap_or_default().into_iter().chain(payload.get("last_resort").cloned());
        let mut kps = vec![];
        let mut seen = vec![];
        let mut recorder = false;
        for c in candidates {
            let bytes = unb64(&c);
            if let Ok((_, who)) = authenticate_key_package(&bytes, self.mls.provider(), &ctx) {
                seen.push(format!("{}#{}", who.identity, who.device));
                if who.identity == self.keys.identity && who.device == device {
                    recorder |= who.is_recorder();
                    kps.push(bytes);
                }
            }
        }
        if kps.is_empty() {
            return Err(Error::from(format!("no KeyPackage of device {device} in the answer (it holds: {})", seen.join(", "))));
        }
        if recorder && self.personal.as_deref() == Some(gid) {
            // Recording Profile C§5: a recorder device joins conversations only — never the personal group, so it holds
            // no archive key and records only what is sent while it is a visible member
            return Err(Error::from(format!("{device} is a recorder device: conversations only, never the personal group (C§5)")));
        }
        kps.truncate(1);
        let op = Op::Add { peer: self.keys.identity.clone(), kps, grants: vec![], device: Some(device.to_string()) };
        self.propose(gid, &op, now_i)
    }

    /// The groups a new device of this identity joins, in order: the personal group first (M§12.3 step 3), then
    /// every conversation it is not in yet (M§6.7); `[]` when it is everywhere already.
    pub fn groups_for_new_device(&self, device: &str, now: f64) -> Vec<String> {
        let ctx = Context::new(now as i64, &self.resolver).with_delegation_lifetime(self.delegation_lifetime);
        let in_group = |c: &Conv| c.group.members().any(|m| member_identity(&c.group, m.index, &ctx).ok().is_some_and(|w| w.device == device));
        let mut order: Vec<String> = vec![];
        if let Some(p) = &self.personal {
            if self.convs.get(p).is_some_and(|c| !in_group(c)) {
                order.push(p.clone());
            }
        }
        for (g, c) in &self.convs {
            if c.kind != "personal" && !in_group(c) {
                order.push(g.clone());
            }
        }
        order
    }

    /// M§12.3 step 3: every live archive key, as `archive-key` objects to the personal group, so a device just added
    /// can read the archive; and the identity's key agreement key when it replaced another, since the one the device was
    /// enrolled with may be the one before (core §7.3; 2.0, spec-gap 236). Frames to send.
    pub fn resend_archive_keys(&mut self, now: f64) -> Vec<String> {
        let now_i = now as i64;
        let Some(personal) = self.personal.clone() else { return vec![] };
        let keys: Vec<(String, Vec<u8>, i64)> = self.archive_keys.iter().map(|(a, (k, t))| (a.clone(), k.clone(), *t)).collect();
        let mut frames = vec![];
        for (akid, key, at) in keys {
            let obj = json!({"object": "archive-key", "akid": akid, "key": b64(&key), "created_at": at});
            if let Ok(f) = self.send_object(&personal, &obj, now_i) {
                frames.push(f);
            }
        }
        let again = self.key_agreement.as_ref().filter(|k| !k.retired.is_empty() || !k.withheld.is_empty()).filter(|_| self.may_share_key_agreement(&personal));
        if let Some((obj, key)) = again.map(|ka| (ka.to_object(), b64(&ka.public()))) {
            if let Ok(f) = self.send_object(&personal, &obj, now_i) {
                self.key_agreement_shared = Some(key);
                frames.push(f);
            }
        }
        frames
    }

    /// Archive keys this device holds, newest current (M§12.1).
    pub fn archive_keys(&self) -> Vec<ArchiveKey> {
        self.archive_keys.iter().map(|(a, (_, at))| ArchiveKey { akid: a.clone(), created_at: *at }).collect()
    }

    /// Groups this identity's mailbox delivered a GroupInfo for that this device is not in (M§6.8), the personal group
    /// first, each as its GroupInfo describes it: nothing of it is checked until the device joins
    /// ([`Messenger::external_join`]). `known` says whether this device holds a `group-record` for the group; without
    /// one only the identity's personal group can be joined (M§12.3; 2.0, spec-gap 220).
    pub fn available(&self) -> Vec<Available> {
        let mut out: Vec<Available> = self.group_info.iter().filter(|(g, _)| !self.convs.contains_key(*g)).filter_map(|(g, gi)| {
            let conv = dsip_mls::group_info_conversation(&unb64(&json!(gi)))?;
            Some(Available { group: g.clone(), conversation: s_of(&conv["conversation"]), kind: s_of(&conv["kind"]),
                             hub: serde_json::from_value(conv["hub"].clone()).unwrap_or_default(), known: self.record_of(g).is_some() })
        }).collect();
        out.sort_by_key(|c| c.kind != "personal");
        out
    }

    /// Join `gid` by external commit (M§6.8): a device of an identity that has a leaf there, or the identity's own
    /// personal group, with no sibling online to add it. The commit goes to the hub; a `commit-conflict` or
    /// `stale-epoch` refusal discards the joined state, syncs and joins again from the newer GroupInfo (the pinned
    /// `CommitRetry`, spec-gap 58). No archive key comes with it: history waits for a sibling (M§12.3).
    ///
    /// Before the commit is built the GroupInfo is checked against what this device knows of the group, the newest
    /// `group-record` a device of its identity wrote (the pinned `external-join-from`; 2.0, spec-gap 220): a GroupInfo
    /// that fails it is not joined from, and the event `join_refused` names the group and the code. With no record
    /// only the identity's personal group is joined. The join is complete, and `joined` said, when the hub the record
    /// names answers `accepted`. Events, as `inbound` returns them: the frame to send, or none while the GroupInfo's
    /// ratchet tree is fetched ([`Messenger::tree_fetches`]; the commit follows it, M§6.4).
    pub fn external_join(&mut self, gid: &str, now: f64) -> Result<Vec<Event>, Error> {
        if self.convs.contains_key(gid) {
            return Err(Error::from("this device is in that group already"));
        }
        if self.joining.contains_key(gid) {
            return Err(Error::from("this device is joining that group already"));
        }
        match self.external_commit(gid, now as i64)? {
            JoinStart::Sent(frame) => {
                self.retries.insert(gid.to_string(), (Retry::default(), Op::Rejoin));
                Ok(vec![Event::send(frame)])
            }
            JoinStart::TreeWanted => {
                self.retries.insert(gid.to_string(), (Retry::default(), Op::Rejoin));
                Ok(vec![])
            }
            JoinStart::DocumentsWanted(identities) => {
                self.retries.insert(gid.to_string(), (Retry::default(), Op::Rejoin));
                Ok(vec![Ui::DocumentsWanted { group: gid.to_string(), identities }.into()])
            }
            JoinStart::Refused(event) => Ok(vec![*event]),
        }
    }

    /// Start, or start again, the join of `gid` by external commit: the frame, or what stopped it. The retry state of
    /// the join is kept unless the GroupInfo was refused.
    fn start_join(&mut self, gid: &str, now: i64) -> Vec<Event> {
        match self.external_commit(gid, now) {
            Ok(JoinStart::Sent(frame)) => {
                self.retries.entry(gid.to_string()).or_insert_with(|| (Retry::default(), Op::Rejoin));
                vec![Event::send(frame)]
            }
            Ok(JoinStart::TreeWanted) => {
                self.retries.entry(gid.to_string()).or_insert_with(|| (Retry::default(), Op::Rejoin));
                vec![]
            }
            Ok(JoinStart::DocumentsWanted(identities)) => {
                self.retries.entry(gid.to_string()).or_insert_with(|| (Retry::default(), Op::Rejoin));
                vec![Ui::DocumentsWanted { group: gid.to_string(), identities }.into()]
            }
            Ok(JoinStart::Refused(event)) => {
                self.retries.remove(gid);
                self.rejoin_held.remove(gid);
                vec![*event]
            }
            Err(e) => {
                self.retries.remove(gid);
                vec![Event::Error { error: e.0, group: Some(gid.to_string()), reason: None, detail: None }]
            }
        }
    }

    /// The group `gid` went on without this device: it re-joins by external commit from the GroupInfo its mailbox gave it.
    /// When that is of no later epoch than the one this device holds, or it cannot be joined from, the next is waited for.
    ///
    /// Spec: M§6.5 "A commit a device cannot process" (2.0, spec-gap 261), M§6.8.
    fn follow_again(&mut self, gid: &str, now: i64) -> Vec<Event> {
        let Some(held) = self.convs.get(gid).map(|c| c.group.epoch().as_u64()) else {
            self.left_behind.remove(gid); // left or forgotten meanwhile
            return vec![];
        };
        self.left_behind.insert(gid.to_string());
        let info = self.group_info.get(gid).and_then(|g| dsip_mls::group_info_epoch(&unb64(&json!(g))));
        if info.is_none_or(|epoch| epoch <= held) {
            return vec![];
        }
        self.rejoin(gid, now)
    }

    /// Re-join a group this device holds state for. It waits for another GroupInfo when this one cannot be joined from.
    fn rejoin(&mut self, gid: &str, now: i64) -> Vec<Event> {
        self.rejoin_held.insert(gid.to_string());
        let out = self.start_join(gid, now);
        if self.joining.contains_key(gid) || self.rejoin_wait.contains(gid) || self.join_documents.contains_key(gid) {
            self.left_behind.remove(gid);
        } else {
            self.left_behind.insert(gid.to_string());
        }
        out
    }

    /// A callee leg of this device ended (M§13.3): whether it sends a `call-event` to the personal group, by the
    /// vector-pinned decision (spec-gap 63) — alerted here and not answered here, never `session.answered-elsewhere`;
    /// `declined` when this device ended it with `user.declined`, else `missed`. Frames to send (`[]` when none).
    pub fn call_ended(&mut self, leg: &CallLeg, now: f64) -> Result<Vec<String>, Error> {
        let r = self.call_ended_item(leg, now)?;
        Ok(if r.event.is_none() { vec![] } else { vec![r.send] })
    }

    /// [`Messenger::call_ended`] for a host that says what it did: the `call-event` sent (none when the decision is to
    /// send none), the outbox item it went out under (named by its `sent`), the frame (`""` while the hub is down), and
    /// whether it is the first entry for its session on this identity (spec-gap 63: a sibling may have reported the
    /// call first).
    ///
    /// Spec: M§13.3.
    pub fn call_ended_item(&mut self, leg: &CallLeg, now: f64) -> Result<CallEnded, Error> {
        let ended = calls::Ended { session: &leg.session, peer: &leg.peer, alerted: leg.alerted, answered_here: leg.answered_here,
            ended_by: &leg.ended_by, reason: &leg.reason };
        let Some(obj) = calls::call_event(&ended, now as i64) else {
            return Ok(CallEnded { event: None, item: None, send: String::new(), fresh: false });
        };
        let personal = self.personal.clone().ok_or_else(|| Error::from("no personal group yet"))?;
        let fresh = self.calls.record(&obj);
        let (item, send) = self.send_item(&personal, &obj, now as i64)?;
        Ok(CallEnded { event: Some(obj), item, send, fresh })
    }

    /// One leg's `call-record` for this identity's record-keeper `keeper` (C§9), built from what the host saw of the
    /// leg: `leg` is `{session, direction, peer, relay?, invited_at, answered, answered_at?, ended_by, reason?,
    /// media?, evidence?}`. The outcome is the pinned order (`call-record-outcome`); `answered_at` goes in exactly when
    /// it is `answered`; `ended_at` is now. A record the record-keeper would drop (`check: "object"`) is never sent.
    /// The record is held, then everything held goes to the conversation with `keeper` if it exists
    /// ([`Messenger::flush_records`]).
    ///
    /// Spec: C§9 (v0.13, spec-gaps 121 and 123).
    pub fn call_record(&mut self, keeper: &str, leg: &Value, now: f64) -> Result<CallRecorded, Error> {
        let record = calls::call_record(leg, &self.keys.device.did(), now as i64)
            .map_err(|code| Error::from(format!("call record not sent: {code}")))?;
        self.records_held.push(record.clone());
        let frames = self.flush_records(keeper, now)?;
        Ok(CallRecorded { record, frames })
    }

    /// This identity's profile card as it is now, sent to `peer` in the direct conversation with it: the frame to
    /// send, or `None` when this device shares no direct conversation with `peer` (the caller then sends the card on
    /// a grant that follows the grant, §19.4 "A changed card"). The caller sends it only to an identity that holds a
    /// live grant from this one, and only by its user's standing choice (§19.4 "Consent"): the messenger knows
    /// neither. A card §19.4 would have the receiver ignore is not sent.
    ///
    /// Spec: M§8.6 (spec-gap 193).
    pub fn send_card(&mut self, peer: &str, card: &Value, now: f64) -> Result<Option<String>, Error> {
        let Some(card) = dsip_core::profile_card::take_card(card) else {
            return Err(Error::from("not a profile card (§19.4)"));
        };
        let Some(gid) = self.convs.iter().find(|(_, c)| c.kind == "direct" && c.peer.as_deref() == Some(peer)).map(|(g, _)| g.clone()) else {
            return Ok(None);
        };
        let (gid, now) = (self.live(&gid), now as i64);
        let conversation = self.convs.get(&gid).map(|c| c.conversation.clone()).ok_or_else(|| Error::from("not a member of that group"))?;
        let obj = json!({"object": "profile-card", "id": self.fresh_id(now), "conversation": conversation, "sender": self.keys.identity,
            "sent_at": now, "profile": card});
        self.send_object(&gid, &obj, now).map(Some)
    }

    /// The card of a `profile-card` object from `sender` as this device takes it: only while it holds a grant from
    /// `sender` that has not expired, and only a card §19.4 does not ignore.
    ///
    /// Spec: M§8.6 "Receiving" (spec-gap 193).
    fn card_taken(&self, sender: &str, object: &Value, now: i64) -> Option<Value> {
        let live = self.grant_live(sender, now);
        live.then(|| dsip_core::profile_card::take_card(&object["profile"])).flatten()
    }

    /// The held call records, sent to the direct conversation with `keeper` when there is one (C§9: the record-keeper
    /// opens it, spec-gap 123); frames to send, `[]` while there is none.
    pub fn flush_records(&mut self, keeper: &str, now: f64) -> Result<Vec<String>, Error> {
        let Some(gid) = self.convs.iter().find(|(_, c)| c.kind == "direct" && c.peer.as_deref() == Some(keeper)).map(|(g, _)| g.clone()) else {
            return Ok(vec![]);
        };
        let gid = self.live(&gid);
        let mut frames = vec![];
        while let Some(rec) = self.records_held.first().cloned() {
            let f = self.send_object(&gid, &rec, now as i64)?;
            self.records_held.remove(0);
            if !f.is_empty() {
                frames.push(f);
            }
        }
        Ok(frames)
    }

    /// Leave the conversation `gid` for this identity (M§7.3 "Leaving", spec-gap 125): a Remove proposal for each of
    /// its leaves goes to the hub, another member commits them, and until then nothing is sent there and it is not
    /// listed. The personal group is never left. Returns the frames to send.
    pub fn leave(&mut self, gid: &str, now: f64) -> Result<Vec<Event>, Error> {
        let gid = self.live(gid);
        if !self.convs.contains_key(&gid) {
            return Err(Error::from("not a member of that group"));
        }
        if self.personal.as_deref() == Some(gid.as_str()) {
            return Err(Error::from("the personal group is not left (M§7.1)"));
        }
        self.leaving.insert(gid.clone());
        Ok(self.propose_leave(&gid, now as i64))
    }

    /// The Remove proposals for every leaf of this identity in `gid`, deposited: this device's own by `leave_group`
    /// (MLS lets a member propose, never commit, its own removal), a sibling's by `propose_remove_member`.
    fn propose_leave(&mut self, gid: &str, now: i64) -> Vec<Event> {
        let (provider, signer) = (self.mls.provider(), self.mls.signer());
        let me = self.keys.identity.clone();
        let mut bytes = vec![];
        let mut errors = vec![];
        if let Some(c) = self.convs.get_mut(gid) {
            let own = c.group.own_leaf_index();
            let mine = commits::identity_leaves(&c.group, &me);
            for idx in mine {
                let msg = if idx == own {
                    c.group.leave_group(provider, &signer).map_err(|e| format!("{e:?}"))
                } else {
                    c.group.propose_remove_member(provider, &signer, idx).map(|(m, _)| m).map_err(|e| format!("{e:?}"))
                };
                match msg.and_then(|m| m.tls_serialize_detached().map_err(|e| format!("{e:?}"))) {
                    Ok(b) => bytes.push(b),
                    Err(e) => errors.push(e),
                }
            }
        }
        let mut out: Vec<Event> = errors.into_iter().map(|e| Event::error(format!("leave proposal in {gid}: {e}"))).collect();
        for b in bytes {
            let frame = self.hub_deposit(gid, "handshake", json!({"mls": b64(&b)}), now);
            let id = Envelope::from_frame(&frame).ok().and_then(|e| wire::payload_of(&e)).map(|p| s_of(&p["id"])).unwrap_or_default();
            self.pending.insert(id, Pending::Proposal { gid: gid.to_string() });
            out.push(Event::send(frame));
        }
        out
    }

    /// The user accepted the recording of `gid` (C§5): every recorder now in it is accepted for this conversation, and
    /// a `recording-acceptance` goes to the personal group so this identity's other devices accept them too. Content
    /// may then be sent there. A recorder that joins later asks again.
    ///
    /// Spec: C§5 "Acceptance is the person's, not one device's".
    pub fn accept_recording(&mut self, gid: &str, now: f64) -> Result<RecordingAccepted, Error> {
        let now_i = now as i64;
        let gid = &self.live(gid);
        let conversation = self.convs.get(gid).map(|c| c.conversation.clone()).ok_or_else(|| Error::from("not a member of that group"))?;
        let rec = self.recording_of(&self.leaves_of(gid, now_i), &conversation);
        let devices: Vec<String> = rec["pending"].as_array().into_iter().flatten().filter_map(|r| r["device"].as_str().map(String::from)).collect();
        if devices.is_empty() {
            return Err(Error::from("no recorder to accept in this conversation"));
        }
        self.recording_accepted.entry(conversation.clone()).or_default().extend(devices.iter().cloned());
        let mut frames = vec![];
        if let Some(personal) = self.personal.clone() {
            let obj = json!({"object": "recording-acceptance", "conversation": conversation, "recorders": devices, "accepted_at": now_i});
            let f = self.send_object(&personal, &obj, now_i)?;
            if !f.is_empty() {
                frames.push(f);
            }
        }
        Ok(RecordingAccepted { accepted: devices, frames })
    }

    /// How many of this device's call records wait for the conversation with the record-keeper (C§9).
    pub fn held_records(&self) -> usize {
        self.records_held.len()
    }

    /// As a record-keeper: the records received (C§9), `[{group, from, device, received_at, record}]`.
    pub fn records(&self) -> &[Value] {
        &self.records
    }

    /// Whether this device is a recorder (its delegation carries `dsip.record`, C§5).
    pub fn is_recorder(&self) -> bool {
        self.recorder
    }

    /// The call log, one entry per session (M§13.3).
    pub fn calls(&self) -> &CallLog {
        &self.calls
    }

    /// One conversation's timeline (M§13.3, the pinned `peer_timeline`): its messages with this identity's call events
    /// for the peer interleaved — `{"call": {…}}` or the message as [`Messenger::thread`] gives it.
    pub fn timeline(&self, gid: &str) -> Vec<Value> {
        let thread = self.thread(gid);
        let peer = self.convs.get(gid).and_then(|c| c.peer.clone());
        let calls = peer.as_deref().map(|p| self.calls.with_peer(p)).unwrap_or_default();
        if calls.is_empty() {
            return thread;
        }
        let content: Vec<Value> = thread.iter().enumerate().map(|(i, m)| json!({"id": i.to_string(), "at": m["object"]["sent_at"]})).collect();
        let order = dsip_messaging::client::peer_timeline(&json!({"content": content, "calls": calls}));
        let out: Vec<Value> = order["timeline"].as_array().into_iter().flatten().filter_map(Value::as_str).filter_map(|e| {
            if let Some(i) = e.strip_prefix("content:") {
                i.parse::<usize>().ok().and_then(|i| thread.get(i).cloned())
            } else {
                let sess = e.strip_prefix("call:").unwrap_or("");
                calls.iter().find(|c| c["session"] == sess).map(|c| json!({"call": c}))
            }
        }).collect();
        out
    }

    /// Whether this device can send to `peer` (M§13.2 condition 2): a direct conversation exists, or a grant from them
    /// is held that would let one be created (M§14.2).
    pub fn can_send(&self, peer: &str) -> bool {
        self.convs.values().any(|c| c.kind == "direct" && c.peer.as_deref() == Some(peer)) || self.grants_held.contains_key(peer)
    }

    /// Seal a payload for upload (M§8.4 rule 1): a fresh single-use 32-byte key, AES-256-GCM, no AAD, stored as
    /// `nonce ‖ ciphertext ‖ tag`.
    pub fn seal_blob(&self, plain_b64: &str) -> SealedBlob {
        let plain = dsip_core::b64::decode(plain_b64).unwrap_or_default();
        let key: [u8; 32] = dsip_core::keys::random();
        let nonce: [u8; 12] = dsip_core::keys::random();
        let sealed = blob::seal_blob(&key, &nonce, &plain);
        SealedBlob { sealed: b64(&sealed.bytes), key: b64(&key), sha256: sealed.sha256, size: sealed.bytes.len() }
    }

    /// The `blob-put` that authorizes one upload of `sha256`/`size` to this identity's mailbox (M§5.6), as the compact
    /// envelope for `Authorization: DSIP …`, carrying the device's delegation (M§5.1).
    pub fn blob_put(&self, sha256: &str, size: f64, now: f64) -> String {
        let env = wire::message_delegated(&self.keys.device, vec![self.keys.delegation.clone()], "blob-put", &self.mailbox.0, now as i64,
            wire::TTL_S, json!({"sha256": sha256, "size": size as u64}));
        compact(&env)
    }

    /// An `audio` content object (M§8.2) for a blob already uploaded, `blob` from [`Messenger::seal_blob`] and the upload; `purpose` `voice-message` or `voicemail` (with `session`). The deposit
    /// carries the manifest without the key (M§8.4 rule 4). The frame to send.
    pub fn send_audio(&mut self, gid: &str, b: &BlobRef, duration_ms: f64, purpose: &str, session: Option<String>, now: f64) -> Result<String, Error> {
        let now_i = now as i64;
        let gid = &self.live(gid);
        let conversation = self.convs.get(gid).map(|c| c.conversation.clone()).ok_or_else(|| Error::from("not a member of that group"))?;
        self.may_send_content(gid, now_i)?;
        let id = self.fresh_id(now_i);
        let uploaded = blob::Uploaded { uri: &b.uri, sha256: &b.sha256, size: b.size, key: &b.key, content_type: &b.content_type };
        let obj = blob::audio_content(&id, &conversation, &self.keys.identity, now_i, purpose, duration_ms as i64, &uploaded, session.as_deref());
        self.send_object(gid, &obj, now_i)
    }

    /// Where to fetch a content's blob from, in order (M§8.4 rules 6–7, the pinned `blob_sources`): the manifest's copy
    /// at another `uri` for the same `sha256` and `size`, then the content's own. `object` is the content object,
    /// `manifest` the item's `blobs` (or null).
    pub fn blob_sources(&self, object: &Value, manifest: &Value) -> Vec<String> {
        blob::sources(object, manifest)
    }

    /// Open a fetched blob for a content object (M§8.4 rule 7): the size and SHA-256 must match the content's `blob`
    /// before it is decrypted under the key the content carries. The plaintext, base64url, or the refusal code.
    pub fn open_blob(&self, object: &Value, stored_b64: &str) -> Result<String, Error> {
        let stored = dsip_core::b64::decode(stored_b64).unwrap_or_default();
        let plain = blob::open(object, &stored).map_err(|c| Error::from(if c == "blob-key" { "blob key" } else { c }))?;
        Ok(b64(&plain))
    }

    /// One source's answer as the fetch decision takes it (`status` 0: not reached; `stored_b64`, bytes a 200 served
    /// that did not open, or empty) (M§8.4 rule 7, spec-gap 106).
    pub fn blob_tried(&self, uri: &str, status: u16, stored_b64: &str) -> blob::Tried {
        let stored = dsip_core::b64::decode(stored_b64).filter(|_| !stored_b64.is_empty());
        blob::tried(uri, status, stored.as_deref())
    }

    /// Seconds before fetch `attempt` is tried again (spec-gap 67's schedule: 4 s doubling, at most 60 s).
    pub fn blob_retry_delay_s(&self, attempt: f64) -> f64 {
        blob::retry_delay_s(attempt as i64) as f64
    }

    /// What a device does after its blob sources answered (the pinned `blob_fetch`, spec-gap 106).
    pub fn blob_fetch_decision(&self, object: &Value, tried: &[blob::Tried], attempt: f64) -> FetchDecision {
        blob::fetch_decision(object, tried, attempt as i64).into()
    }

    /// The user played an `audio` or `video` content (M§10.4): a `played` receipt under the same opt-in as `read`
    /// (M§10.5). Frames and events, as `inbound` returns them.
    pub fn played(&mut self, gid: &str, content_id: &str, now: f64) -> Vec<Event> {
        let now_i = now as i64;
        let Some(c) = self.convs.get_mut(gid) else { return vec![] };
        let emissions = c.receipts.play(now_i, content_id);
        self.receipt_sends(gid, emissions, now_i)
    }

    /// A DID document to hold (§8.1), for `did:web` peers: one the host resolved by the identity's method.
    ///
    /// Spec: M§6.2 "How a delegation stands" (2.0, spec-gap 228) — a signing key the document held before named and
    /// this one names no longer is kept as retired, for as long as this device holds a group the identity is in.
    /// Impl: the time such a key was first found gone is this device's next step with a clock (a frame processed, or
    /// its tick): this call has none.
    pub fn add_document(&mut self, doc: dsip_core::did::DidDocument) {
        self.verified.document(&doc);
        self.given_up.remove(&doc.id);
        self.resolver.insert(doc);
    }

    /// The identities whose DID documents this device needs to judge what it keeps, or to stop judging without: the
    /// host fetches each by its method (§8.1) and hands it in ([`Messenger::add_document`]), and tries again as for a
    /// content blob ([`Messenger::blob_retry_delay_s`]) for as long as it is listed. What waited is processed at the next
    /// [`Messenger::tick`], which also ends a wait that lasted too long. Kept with the state, so a host asks again
    /// after a restart.
    ///
    /// Spec: M§6.2 "A leaf whose document is not held" (2.0, spec-gap 269); M§14.1 (spec-gap 274): those an introduction
    /// or a grant is verified with.
    pub fn documents_wanted(&self) -> Vec<String> {
        let waits = self.document_wait.values().chain(self.join_documents.values()).flat_map(|w| &w.identities);
        let first_contact = self.first_contact_wait.iter().flat_map(|w| &w.identities);
        let all: BTreeSet<&String> = waits.chain(first_contact).chain(&self.given_up).collect();
        all.into_iter().filter(|did| dsip_core::did::Resolver::resolve(&self.resolver, did).is_none()).cloned().collect()
    }

    /// Process what waited for DID documents that are held now, and what waited for long enough.
    ///
    /// Spec: M§6.2 "A leaf whose document is not held" (2.0, spec-gap 269), the pinned `document-wait`.
    fn documents_due(&mut self, now: i64) -> Vec<Event> {
        let mut out = vec![];
        for joins in [false, true] {
            let waits = if joins { &self.join_documents } else { &self.document_wait };
            let mut due = vec![];
            for (gid, w) in waits {
                let missing: Vec<String> = w.identities.iter().filter(|d| dsip_core::did::Resolver::resolve(&self.resolver, d).is_none()).cloned().collect();
                let v = dsip_messaging::checks::document_wait(&json!({"since": w.since, "now": now, "resolved": missing.is_empty()}));
                match v["then"].as_str() {
                    Some("wait") => {}
                    Some("judge") => due.push((gid.clone(), missing)),
                    _ => due.push((gid.clone(), vec![])),
                }
            }
            for (gid, missing) in due {
                self.given_up.extend(missing);
                if joins {
                    self.join_documents.remove(&gid);
                    out.extend(self.rejoin_after_documents(&gid, now));
                    continue;
                }
                let Some(w) = self.document_wait.remove(&gid) else { continue };
                // the items were acknowledged when they were kept: the cursor stays where the mailbox's delivery reached
                let cursor = self.resume.snapshot()["cursor"].clone();
                for mut item in w.items {
                    item["cursor"] = cursor.clone();
                    match self.item(&item, now) {
                        Ok(more) => out.extend(more),
                        Err(e) => out.push(Event::error(format!("item of {gid}: {}", e.0))),
                    }
                }
            }
        }
        out.extend(self.first_contact_due(now));
        if !self.given_up.is_empty() {
            // somebody who is in no group here is waited for as anybody, the next time
            let mut there = self.group_identities();
            there.extend(self.join_documents.values().flat_map(|w| w.identities.iter().cloned()));
            self.given_up.retain(|did| there.contains(did));
        }
        if !out.is_empty() {
            out.extend(self.receipts_batch(now));
            out.extend(self.apply_restored(now));
            out.extend(self.recording_changes(now));
        }
        out
    }

    /// Judge the introductions and grants whose DID documents are held now, and those that waited for long enough.
    ///
    /// Spec: M§14.1 (spec-gap 274), the pinned `document-wait` (M§6.2).
    fn first_contact_due(&mut self, now: i64) -> Vec<Event> {
        let (mut due, mut later) = (vec![], vec![]);
        for w in std::mem::take(&mut self.first_contact_wait) {
            let resolved = w.identities.iter().all(|d| dsip_core::did::Resolver::resolve(&self.resolver, d).is_some());
            let v = dsip_messaging::checks::document_wait(&json!({"since": w.since, "now": now, "resolved": resolved}));
            if v["then"] == "wait" { later.push(w) } else { due.push(w) }
        }
        self.first_contact_wait = later;
        due.into_iter().flat_map(|w| self.first_contact_judged(&w.item, now)).collect()
    }

    /// Keep `item`, an introduction or a grant, when what is missing to verify it is a DID document: whether it was kept.
    ///
    /// Spec: M§14.1 (a device verifies what is delivered), §8.1, §10.2.
    /// Impl (spec-gap 274): it waits as a leaf does (M§6.2, spec-gap 269), and its document is asked for with the leaves'.
    /// One whose signature is wrong already, or that is over the cap, is not kept, and at most
    /// [`FIRST_CONTACT_WAITS_MAX`] are.
    fn first_contact_waits(&mut self, item: &Value, now: i64) -> bool {
        let compact = item["envelope"].as_str().unwrap_or("");
        if compact.len() > dsip_core::profile_card::introduction_cap_compact(compact) {
            return false;
        }
        let parts: Vec<&str> = compact.split('.').collect();
        let [protected, payload, signature] = parts[..] else { return false };
        let env = Envelope { protected: protected.into(), payload: payload.into(), signature: signature.into() };
        let identities: BTreeSet<String> = dsip_core::did::missing_web_dids(&env.frame(), &self.resolver).into_iter().collect();
        if identities.is_empty() {
            return false;
        }
        // delivered again while it waits: once is enough
        if !self.first_contact_wait.iter().any(|w| w.item["envelope"] == item["envelope"]) {
            if self.first_contact_wait.len() >= FIRST_CONTACT_WAITS_MAX {
                self.first_contact_wait.remove(0);
            }
            self.first_contact_wait.push(FirstContactWait { identities, since: now, item: item.clone() });
        }
        true
    }

    /// Start the external join that waited for DID documents: again for a group this device holds, else as asked.
    fn rejoin_after_documents(&mut self, gid: &str, now: i64) -> Vec<Event> {
        if self.convs.contains_key(gid) { self.rejoin(gid, now) } else { self.start_join(gid, now) }
    }

    /// Keep `item` of `gid` with what waits there, if anything does.
    fn keep_waiting(&mut self, gid: &str, item: &Value, now: i64) -> bool {
        let Some(w) = self.document_wait.get_mut(gid) else { return false };
        let mut kept = item.clone();
        if kept["kept_at"].as_i64().is_none() {
            kept["kept_at"] = json!(now);
        }
        w.items.push(kept);
        true
    }

    /// Hold a `key-rotation` record (§7.5), compact or JSON: whether it was taken. It says why and when an identity
    /// retired a key this device verified for it; it adds no key and changes no document.
    ///
    /// Spec: M§6.2 (2.0, spec-gap 228) — a leaf whose delegation is under a key retired as `compromised` or `lost` is
    /// proposed for removal at once, any other counted from the record's `issued_at`.
    pub fn hold_key_rotation(&mut self, record: &str) -> bool {
        Envelope::from_frame(record).is_ok_and(|r| self.verified.rotation(&r))
    }

    /// The identities that have a leaf in a group this device holds.
    fn group_identities(&self) -> BTreeSet<String> {
        self.convs.values().flat_map(|c| c.group.members().filter_map(|m| dsip_mls::leaf_subject(&c.group, m.index))).collect()
    }

    /// The client `hello` to send first on a connection to the mailbox dialled at `url`, which it names as its `uri`
    /// (§13.2, M§4.3); one per connection. It presents this identity's revocations ([`Messenger::set_revocations`]).
    pub fn hello_frame(&mut self, url: &str, now: f64) -> String {
        let id = self.fresh_id(now as i64);
        self.hello_ids.insert(id.clone());
        let revocations = self.presented_revocations(now as i64);
        client_hello_presenting(&self.keys, &self.supported, &id, url, now as i64, &revocations).frame()
    }

    /// This identity's `delegation-revocation` records the host holds, in place of those said before. Every `hello` from
    /// here on presents them, so that the mailbox ends the revoked devices' bindings and refuses their next. They are not
    /// part of [`Messenger::state`]: the host says them at each start, before the first `hello`.
    ///
    /// Spec: §7.4 "Presented alongside" (2.0, spec-gap 232), M§4.3.
    pub fn set_revocations(&mut self, held: Vec<Envelope>) {
        self.revocations = held;
    }

    /// Those of [`Messenger::set_revocations`] that a `hello` presents at `now` (`presentable_revocations`): none for an
    /// identity with a DID document, which publishes them there.
    ///
    /// Spec: §7.4 "Presented alongside" (2.0, spec-gap 232).
    pub fn presented_revocations(&self, now: i64) -> Vec<Envelope> {
        dsip_endpoint::core::presentable_revocations(&self.keys.identity, &self.revocations, now)
    }

    /// Hand the mailbox `revocation`, just made for a device of this identity: the `mailbox-config` that carries it, sent
    /// again at the next binding while it is not answered, after which the mailbox has ended that device's binding,
    /// registration and KeyPackages. It is held as [`Messenger::set_revocations`] holds the others.
    ///
    /// Spec: M§12.4, M§5.7 (`revoked_delegations`, spec-gap 57).
    pub fn revoke_device(&mut self, revocation: Envelope, now: f64) -> Event {
        let compact = format!("{}.{}.{}", revocation.protected, revocation.payload, revocation.signature);
        if !self.revocations.contains(&revocation) {
            self.revocations.push(revocation);
        }
        Event::send(self.config_env(json!({"subject": self.keys.identity, "revoked_delegations": [compact]}), now as i64).frame())
    }

    /// Verify a service's `hello` (must echo one of ours, §20.5): its DID and capabilities, or the reject code
    /// (`hello-not-ours` when it echoes none of ours).
    pub fn relay_hello(&mut self, frame: &str, now: f64) -> Result<RelayHello, String> {
        let answered = Envelope::from_frame(frame).ok().and_then(|e| wire::payload_of(&e)).map(|p| s_of(&p["in_reply_to"])).unwrap_or_default();
        if !self.hello_ids.remove(&answered) {
            return Err("hello-not-ours".into());
        }
        verify_relay_hello(frame, &answered, now as i64, &self.resolver, &mut self.seen, &self.supported)
            .map_err(|v| v.code.and_then(|c| serde_json::to_value(c).ok()).and_then(|c| c.as_str().map(String::from)).unwrap_or_default())
    }

    /// This identity's mailbox's `blob_endpoint` (M§4.3), as its `hello` advertised it (`capabilities.mailbox`): where
    /// the ratchet tree of a group too large to inline it is uploaded (M§6.4). The host says it at every binding.
    ///
    /// Impl: by saying it a host takes on the uploads ([`Messenger::tree_uploads`]). Until it does, a commit or a
    /// GroupInfo that needs its tree apart is refused here, with an error that says so, and nothing is deposited that
    /// names a blob nobody uploads.
    pub fn set_blob_endpoint(&mut self, endpoint: Option<String>) {
        self.blob_endpoint = endpoint;
    }

    /// The ratchet trees to upload before the deposits that name them are sent. A commit whose Welcome, or a GroupInfo
    /// that, would pass `MAX_MLS_BYTES` with its ratchet tree inline is made without it, and its deposit names the
    /// tree as `ratchet_tree_blob`, at this identity's mailbox ([`Messenger::set_blob_endpoint`]). The engine does no
    /// I/O: after every call that returned frames, the host `PUT`s each of these to its `uri`, authorized by
    /// [`Messenger::blob_put`], and then says [`Messenger::tree_uploaded`] — or [`Messenger::tree_upload_failed`],
    /// and does not send the frames of its `deposits`.
    ///
    /// Spec: M§6.4 (2.0, spec-gap 209), M§5.6.
    /// Impl: the blob is uploaded before the deposit goes, so nobody is handed a reference that serves nothing; the
    /// spec orders neither.
    pub fn tree_uploads(&self) -> Vec<TreeUpload> {
        self.tree_uploads.iter().map(|(sha, u)| TreeUpload {
            uri: u.uri.clone(), sha256: sha.clone(), size: u.tree.len(), tree: b64(&u.tree), deposits: u.deposits.iter().cloned().collect(),
        }).collect()
    }

    /// The host uploaded the ratchet tree `sha256` ([`Messenger::tree_uploads`]).
    pub fn tree_uploaded(&mut self, sha256: &str) {
        if self.tree_uploads.remove(sha256).is_some() {
            self.trees_uploaded.retain(|s| s != sha256);
            self.trees_uploaded.push(sha256.to_string());
            let extra = self.trees_uploaded.len().saturating_sub(TREES_REMEMBERED);
            self.trees_uploaded.drain(..extra);
        }
    }

    /// The host could not upload the ratchet tree `sha256`, and has not sent the deposits that name it: a commit among
    /// them is discarded (it never left the device), a GroupInfo is not deposited. Events, as `inbound` returns them.
    ///
    /// Spec: M§6.4, M§6.5 (a commit is applied only on the hub's `accepted`).
    pub fn tree_upload_failed(&mut self, sha256: &str, why: &str, now: f64) -> Vec<Event> {
        let _ = now;
        let mut out = vec![];
        let Some(u) = self.tree_uploads.remove(sha256) else { return out };
        for id in u.deposits {
            match self.pending.remove(&id) {
                Some(Pending::Commit { gid, .. }) => {
                    if let Some(c) = self.convs.get_mut(&gid) {
                        let _ = c.group.clear_pending_commit(self.mls.provider().storage());
                    }
                    self.retries.remove(&gid);
                    out.push(Event::Refused { refused: format!("commit: its ratchet tree could not be uploaded ({why})"), group: Some(gid), item: None, pending: None });
                }
                Some(Pending::GroupInfo { gid, .. }) => {
                    out.push(Event::Error { error: format!("group-info: its ratchet tree could not be uploaded ({why})"), group: Some(gid), reason: None, detail: None });
                }
                Some(other) => self.pending.insert(id, other),
                None => {}
            }
        }
        out
    }

    /// The ratchet trees to fetch: a welcome this device can use, or the GroupInfo of a group it is joining by external
    /// commit, came without its tree and names it as `ratchet_tree_blob` (`{uri, sha256, size}`). The host `GET`s each
    /// `uri` and hands the bytes to [`Messenger::tree_fetched`]; when nothing is served it tries again as for a content
    /// blob ([`Messenger::blob_fetch_decision`] over `{"blob": {sha256, size}}`, [`Messenger::blob_retry_delay_s`]),
    /// and says [`Messenger::tree_unavailable`] when that gives up. The list is kept with the state, so a host asks
    /// again after a restart.
    ///
    /// Spec: M§6.4 (2.0, spec-gap 209), M§8.4 "Fetching" (spec-gap 106).
    /// Impl: while a welcome waits, its group's later items are acknowledged, kept with the state and processed in
    /// order once joined; a welcome holding none of this device's KeyPackages asks for no tree (spec-gap 209).
    pub fn tree_fetches(&self) -> Vec<TreeFetch> {
        let welcomes = self.tree_wait.iter().map(|(g, w)| (g, &w.blob));
        let rejoins = self.rejoin_wait.iter().filter_map(|g| Some((g, self.group_info_tree.get(g)?)));
        let mut seen = BTreeSet::new();
        welcomes.chain(rejoins)
            .filter(|(_, b)| !self.trees.contains_key(b["sha256"].as_str().unwrap_or("")) && seen.insert(s_of(&b["sha256"])))
            .map(|(g, b)| TreeFetch { group: g.clone(), uri: s_of(&b["uri"]), sha256: s_of(&b["sha256"]), size: b["size"].as_u64().unwrap_or(0) })
            .collect()
    }

    /// The bytes a source served for the ratchet tree `sha256` (base64url). They are used only when their SHA-256 and
    /// size are the reference's; then the welcome that waited is joined and what arrived for its group since is
    /// processed, or the external commit is made. Other bytes are a mismatch, and what waited is given up. Frames and
    /// events, as `inbound` returns them.
    ///
    /// Spec: M§6.4 — the user of a Welcome or GroupInfo MUST verify the blob's `sha256` and `size` before giving the
    /// tree to MLS, which then checks it against the tree hash the GroupInfo signs.
    pub fn tree_fetched(&mut self, sha256: &str, tree_b64: &str, now: f64) -> Vec<Event> {
        let tree = dsip_core::b64::decode(tree_b64).unwrap_or_default();
        let wanted = self.tree_wait.values().map(|w| &w.blob).chain(self.rejoin_wait.iter().filter_map(|g| self.group_info_tree.get(g)))
            .find(|b| b["sha256"] == json!(sha256)).cloned();
        let Some(blob) = wanted else { return vec![] };
        if digest(&tree) != sha256 || blob["size"].as_u64() != Some(tree.len() as u64) {
            return self.tree_unavailable(sha256, "mismatch", now);
        }
        self.trees.insert(sha256.to_string(), tree);
        let now_i = now as i64;
        let mut out = vec![];
        let welcomes: Vec<String> = self.tree_wait.iter().filter(|(_, w)| w.blob["sha256"] == json!(sha256)).map(|(g, _)| g.clone()).collect();
        for gid in welcomes {
            let Some(w) = self.tree_wait.remove(&gid) else { continue };
            // the items were acknowledged when they were kept: the cursor stays where the mailbox's delivery reached
            let cursor = self.resume.snapshot()["cursor"].clone();
            for mut item in w.items {
                item["cursor"] = cursor.clone();
                match self.item(&item, now_i) {
                    Ok(more) => out.extend(more),
                    Err(e) => out.push(Event::error(format!("item of {gid}: {}", e.0))),
                }
            }
        }
        let rejoins: Vec<String> = self.rejoin_wait.iter().filter(|g| self.group_info_tree.get(*g).is_some_and(|b| b["sha256"] == json!(sha256))).cloned().collect();
        for gid in rejoins {
            self.rejoin_wait.remove(&gid);
            out.extend(self.start_join(&gid, now_i));
        }
        self.trees.remove(sha256);
        out.extend(self.receipts_batch(now_i));
        out.extend(self.apply_restored(now_i));
        out.extend(self.recording_changes(now_i));
        out
    }

    /// The ratchet tree `sha256` could not be had (`why`: `unavailable` after the last attempt, or `mismatch`): the
    /// welcome that waited for it is given up, as an item that cannot be processed, with what was kept behind it, and
    /// an external join that waited is not made. Events, as `inbound` returns them.
    ///
    /// Spec: M§6.4, M§8.4 "Fetching" (spec-gap 106: give up).
    /// Impl: the profile names the retry and not its end. What waited is dropped as an item that cannot be processed
    /// (as spec-gap 138); the device is then a leaf that never joined, recovered by an external join or a new Add
    /// (spec-gap 209).
    pub fn tree_unavailable(&mut self, sha256: &str, why: &str, now: f64) -> Vec<Event> {
        let _ = now;
        let mut out = vec![];
        self.trees.remove(sha256);
        let welcomes: Vec<String> = self.tree_wait.iter().filter(|(_, w)| w.blob["sha256"] == json!(sha256)).map(|(g, _)| g.clone()).collect();
        for gid in welcomes {
            self.tree_wait.remove(&gid);
            out.push(Ui::Unprocessable { class: "welcome".into(), cursor: None, why: format!("ratchet tree of {gid}: {why}") }.into());
        }
        let rejoins: Vec<String> = self.rejoin_wait.iter().filter(|g| self.group_info_tree.get(*g).is_some_and(|b| b["sha256"] == json!(sha256))).cloned().collect();
        for gid in rejoins {
            self.rejoin_wait.remove(&gid);
            self.retries.remove(&gid);
            self.rejoin_held.remove(&gid);
            out.push(Event::Error { error: format!("external join: the group's ratchet tree: {why}"), group: Some(gid), reason: None, detail: None });
        }
        out
    }

    /// Name `tree` as a `ratchet_tree_blob` at this identity's mailbox (M§6.4), and keep it for the host to upload
    /// unless it was uploaded lately.
    fn tree_blob(&mut self, tree: Vec<u8>) -> Result<Value, Error> {
        let endpoint = self.blob_endpoint.clone()
            .ok_or_else(|| Error::from("the group's ratchet tree must go as a blob (M§6.4), and the host has not said the mailbox's blob_endpoint"))?;
        let sha = digest(&tree);
        let uri = format!("{}/{sha}", endpoint.trim_end_matches('/'));
        let blob = json!({"uri": uri, "sha256": sha, "size": tree.len()});
        if !self.trees_uploaded.contains(&sha) {
            let out = self.tree_uploads.entry(sha).or_default();
            (out.tree, out.uri) = (tree, uri);
        }
        Ok(blob)
    }

    /// The mailbox sent a frame over the `ws/2.0` cap (§13.2), which the connection refused: the next `sync` asks for
    /// half as many items. Returns `true` when it already asked for one, so the mailbox is at fault and the device waits
    /// out the reconnection backoff before the same `sync`. The reduced `limit` is not saved: a restart drops it.
    ///
    /// Spec: M§5.4 (spec-gap 180).
    pub fn too_large(&mut self) -> bool {
        self.resume.too_large()
    }

    /// A `sync` for this identity's mailbox (M§5.4): `since`/`ack_through` from the durable state, `live` once asked.
    pub fn sync_frame(&mut self, live: bool, now: f64) -> String {
        self.want_live |= live;
        let mut fields = self.resume.sync_fields();
        fields["live"] = json!(self.want_live);
        wire::message(&self.keys.device, "sync", &self.mailbox.0, now as i64, wire::TTL_S, fields).frame()
    }

    /// A `key-packages` upload of `n` fresh KeyPackages and a last-resort one (M§5.5, M§6.7).
    pub fn key_packages_frame(&mut self, n: usize, now: f64) -> Result<String, Error> {
        let mut packages = vec![];
        for _ in 0..n {
            packages.push(json!(b64(&self.mls.key_package().map_err(|e| err(e.0))?)));
        }
        let last = b64(&self.mls.last_resort_key_package().map_err(|e| err(e.0))?);
        let env = wire::message(&self.keys.device, "key-packages", &self.mailbox.0, now as i64, wire::TTL_S,
            json!({"subject": self.keys.identity, "key_packages": packages, "last_resort": last}));
        self.pending.insert(wire::payload_of(&env).map(|p| s_of(&p["id"])).unwrap_or_default(), Pending::KeyPackages { count: n + 1 });
        Ok(env.frame())
    }

    /// What to send on a fresh binding: pending application items again (M§9.3, the same bytes), then a sync.
    pub fn on_bound(&mut self, now: f64) -> Vec<String> {
        let mut frames = self.rebind(now);
        frames.push(self.sync_frame(true, now));
        frames
    }

    /// [`Messenger::on_bound`] without the sync, for a host that syncs when its user asks: deposits whose answer the
    /// ended binding took with it, and the outbox's pending items, again (M§9.3: the same bytes).
    pub fn rebind(&mut self, now: f64) -> Vec<String> {
        let mut frames = vec![];
        self.caught_up = false; // until the next sync is answered through to its end
        let moved = self.moved_from.is_some();
        if let Some(old) = self.moved_from.take() {
            // spec-gap 122: a mailbox this identity moved to learns its groups, so hubs' fan-out is admitted (M§6.6)
            frames.extend(self.register_groups(now as i64));
            let _ = old;
        }
        frames.extend(self.redeposit_pending(moved, now as i64));
        for (gid, items) in self.outbox.items.clone() {
            if self.outbox.is_down(&gid) || self.outbox.is_abandoned(&gid) {
                continue; // M§9.4: the outage's own backoff re-deposits the head (tick)
            }
            for it in items {
                frames.push(self.deposit_item(&gid, &it, now as i64));
            }
        }
        frames
    }

    /// Deposits whose answer a binding that ended took with it, sent again under fresh envelopes: a GroupInfo as a new
    /// export, a commit as the same MLS bytes (the hub answers a duplicate digest with its seq, M§6.5), a
    /// `mailbox-config` or archive record with the same fields. Application items go again from the outbox.
    ///
    /// Spec: M§9.3; M§4.1 step 3 (v0.13, spec-gap 122): after a move the new mailbox's registration of every group
    /// supersedes a pending `mailbox-config` at the old one. Impl: an archive record goes to the new mailbox, the
    /// identity's mailbox now; key packages are uploaded afresh by the host at every binding.
    fn redeposit_pending(&mut self, moved: bool, now: i64) -> Vec<String> {
        let mut frames = vec![];
        for (id, p) in self.pending.iter().map(|(id, p)| (id.clone(), p.clone())).collect::<Vec<_>>() {
            let frame = match &p {
                Pending::GroupInfo { gid, .. } if self.convs.contains_key(gid) && !(self.outbox.is_down(gid) || self.outbox.is_abandoned(gid)) => {
                    self.group_info_frame(gid, now).ok()
                }
                Pending::Commit { gid, op: Some(Op::Rejoin), fields } => {
                    // M§6.8: the external commit again, to the hub the reference names
                    let hub = self.joining.get(gid).map(|j| j.hub.0.clone());
                    hub.map(|hub| self.deposit_at(&hub, gid, "handshake", fields.clone(), now))
                }
                Pending::Commit { gid, fields, .. } if self.convs.contains_key(gid) => Some(self.hub_deposit(gid, "handshake", fields.clone(), now)),
                Pending::Config { fields } if !moved => Some(wire::message(&self.keys.device, "mailbox-config", &self.mailbox.0, now, wire::TTL_S, fields.clone()).frame()),
                Pending::Archive { fields } => {
                    let gid = s_of(&fields["ref_group"]);
                    Some(wire::deposit_delegated(&self.keys.device, vec![self.keys.delegation.clone()], &self.mailbox.0, now, &gid, "archive", fields.clone()).frame())
                }
                Pending::GroupInfo { .. } | Pending::Commit { .. } | Pending::Config { .. } | Pending::KeyPackages { .. }
                | Pending::HeldGrants { .. } | Pending::Proposal { .. } => None, // held grants: listed once this binding has caught up
                Pending::Application { .. } | Pending::PersonalReady { .. } => continue,
            };
            self.pending.remove(&id);
            if let Some(f) = frame {
                let nid = Envelope::from_frame(&f).ok().and_then(|e| wire::payload_of(&e)).map(|p| s_of(&p["id"])).unwrap_or_default();
                self.pending.insert(nid, p);
                frames.push(f);
            }
        }
        frames
    }

    /// The `mailbox-config` that registers every group this device is in, for a mailbox that knows none of them (M§4.1
    /// step 1, M§6.6); `None` when it is in none.
    fn register_groups(&mut self, now: i64) -> Option<String> {
        let groups: Vec<Value> = self.convs.iter().map(|(g, c)| json!({"group": g, "state": "joined", "hub": c.hub.0, "hub_uri": c.hub.1})).collect();
        (!groups.is_empty()).then(|| self.config_env(json!({"subject": self.keys.identity, "groups": groups}), now).frame())
    }

    /// A `mailbox-config` to this device's mailbox (M§6.6), pending until answered.
    fn config_env(&mut self, fields: Value, now: i64) -> Envelope {
        let env = wire::message(&self.keys.device, "mailbox-config", &self.mailbox.0, now, wire::TTL_S, fields.clone());
        self.pending.insert(wire::payload_of(&env).map(|p| s_of(&p["id"])).unwrap_or_default(), Pending::Config { fields });
        env
    }

    /// Create this identity's personal group at its mailbox (M§7.1): the `mailbox-config` that registers it and the
    /// GroupInfo deposit; the first archive key follows once the hub holds the group (M§12.1). Frames to send.
    pub fn create_personal(&mut self, now: f64) -> Result<Vec<String>, Error> {
        if self.personal.is_some() {
            return Err(Error::from("this identity already has a personal group here"));
        }
        let (gid, frames) = self.new_group("personal", now as i64)?;
        self.personal = Some(gid.clone());
        self.renewals.joined_here();
        // the GroupInfo deposit is the last frame: its accepted leads to the archive key
        if let Some(id) = frames.last().and_then(|f| Envelope::from_frame(f).ok()).and_then(|e| wire::payload_of(&e)).map(|p| s_of(&p["id"])) {
            self.pending.insert(id, Pending::GroupInfo { gid: gid.clone(), then: None });
            self.pending.insert(format!("personal:{gid}"), Pending::PersonalReady { gid });
        }
        Ok(frames)
    }

    /// A `key-package-fetch` for `target` to send on a connection to `to_mailbox` (M§5.5), presenting the grant
    /// held from `target` if any (M§14.2).
    /// `successor_of` names the dead group a successor is created for; a mailbox gives it no weight (M§7.5,
    /// spec-gap 226).
    pub fn fetch_frame(&mut self, to_mailbox: &str, target: &str, now: f64, successor_of: Option<String>) -> String {
        let mut fields = json!({"target": target});
        if let Some(g) = successor_of {
            fields["successor_of"] = json!(g);
        }
        if let Some(g) = self.grants_held.get(target) {
            fields["grant"] = json!(g);
        }
        wire::message(&self.keys.device, "key-package-fetch", to_mailbox, now as i64, wire::TTL_S, fields).frame()
    }

    /// Create a direct conversation with `target` from its mailbox's `key-packages` answer (M§7.2): every device of
    /// the target the vector-pinned rule picks (C§5), plus this identity's own other devices from `own` (the
    /// same answer shape), in one commit once the group is hubbed. Returns the frames to send, or the refusal.
    pub fn create_direct(&mut self, target: &str, key_packages: &Value, own: Option<&Value>, now: f64) -> Result<Vec<String>, Error> {
        if let Some(gid) = self.convs.iter().find(|(_, c)| c.kind == "direct" && c.peer.as_deref() == Some(target)).map(|(g, _)| g.clone()) {
            return Err(Error::from(format!("a conversation with {target} exists: {gid}")));
        }
        let now_i = now as i64;
        let mut kps = self.pick_key_packages(target, key_packages, now_i)?;
        if let Some(own) = own {
            let me = self.keys.identity.clone();
            kps.extend(self.pick_key_packages(&me, own, now_i).unwrap_or_default());
        }
        let (gid, frames) = self.new_group("direct", now_i)?;
        if let Some(c) = self.convs.get_mut(&gid) {
            c.peer = Some(target.to_string());
        }
        self.held.dealt_with(target);
        let grants: Vec<String> = self.grants_held.get(target).cloned().into_iter().collect();
        let op = Op::Add { peer: target.to_string(), kps, grants, device: None };
        if let Some(id) = frames.last().and_then(|f| Envelope::from_frame(f).ok()).and_then(|e| wire::payload_of(&e)).map(|p| s_of(&p["id"])) {
            self.pending.insert(id, Pending::GroupInfo { gid, then: Some(op) });
        }
        Ok(frames)
    }

    /// Create a group conversation (M§7.3, `kind: group`) with the identities of `targets`, `{identity: its
    /// mailbox's key-packages answer}`, plus this identity's own other devices from `own`: every device
    /// the vector-pinned rule picks, added in one commit once the group is hubbed at this identity's mailbox, with the
    /// grants held from them (M§14.2). Returns the frames to send.
    pub fn create_group(&mut self, targets: &BTreeMap<String, Value>, own: Option<&Value>, now: f64) -> Result<Vec<String>, Error> {
        let now_i = now as i64;
        if targets.is_empty() {
            return Err(Error::from("a group needs at least one other identity"));
        }
        let (mut kps, mut grants) = (vec![], vec![]);
        for (target, answer) in targets {
            kps.extend(self.pick_key_packages(target, answer, now_i)?);
            grants.extend(self.grants_held.get(target).cloned());
        }
        if let Some(own) = own {
            let me = self.keys.identity.clone();
            kps.extend(self.pick_key_packages(&me, own, now_i).unwrap_or_default());
        }
        let (gid, frames) = self.new_group("group", now_i)?;
        targets.keys().for_each(|t| self.held.dealt_with(t));
        let peer = targets.keys().next().cloned().unwrap_or_default();
        let op = Op::Add { peer, kps, grants, device: None };
        if let Some(id) = frames.last().and_then(|f| Envelope::from_frame(f).ok()).and_then(|e| wire::payload_of(&e)).map(|p| s_of(&p["id"])) {
            self.pending.insert(id, Pending::GroupInfo { gid, then: Some(op) });
        }
        Ok(frames)
    }

    /// Add `target`'s devices to the group conversation `gid` from its mailbox's `key-packages` answer (M§7.3: any
    /// member identity MAY add another, holding its grant, M§14.2): the commit to deposit.
    pub fn add_member(&mut self, gid: &str, target: &str, key_packages: &Value, now: f64) -> Result<String, Error> {
        let now_i = now as i64;
        if self.member_identities(gid, now_i).iter().any(|i| i == target) {
            return Err(Error::from(format!("{target} is a member already")));
        }
        let kps = self.pick_key_packages(target, key_packages, now_i)?;
        let grants: Vec<String> = self.grants_held.get(target).cloned().into_iter().collect();
        self.held.dealt_with(target);
        self.propose_add(gid, &Op::Add { peer: target.to_string(), kps, grants, device: None }, now_i)
    }

    /// Remove the member identity `target` from the conversation `gid`, every leaf of it (M§7.3: any member identity
    /// MAY remove another; this identity leaves with [`Messenger::leave`] instead): the commit to deposit.
    pub fn remove_member(&mut self, gid: &str, target: &str, now: f64) -> Result<String, Error> {
        if target == self.keys.identity {
            return Err(Error::from("this identity leaves instead (M§7.3: no commit removes its committer)"));
        }
        if self.personal.as_deref() == Some(gid) {
            return Err(Error::from("the personal group holds this identity's devices only (M§7.1)"));
        }
        self.propose(gid, &Op::Remove { identity: target.to_string() }, now as i64)
    }

    /// Move the conversation `gid` to this identity's own mailbox as its hub (M§7.4: while the hub is alive, any member
    /// MAY move the group): the commit to deposit at the current hub. On `accepted` this device's mailbox follows and
    /// the new hub is bootstrapped with the GroupInfo and `handover_seq`.
    pub fn move_hub(&mut self, gid: &str, now: f64) -> Result<String, Error> {
        let (did, uri) = self.mailbox.clone();
        if self.convs.get(&self.live(gid)).is_some_and(|c| c.hub.0 == did) {
            return Err(Error::from("the conversation is already hubbed at this identity's mailbox"));
        }
        self.move_hub_to(gid, &did, &uri, now)
    }

    /// Move a conversation to the hub `did` at `uri` (M§7.4: a commit changing `dsip_conversation.hub` and nothing
    /// else, ordered by the old hub). The commit frame to send.
    pub fn move_hub_to(&mut self, gid: &str, did: &str, uri: &str, now: f64) -> Result<String, Error> {
        let gid = self.live(gid);
        let c = self.convs.get(&gid).ok_or_else(|| Error::from("not a member of that group"))?;
        if c.hub.0 == did {
            return Err(Error::from("the conversation is hubbed there already"));
        }
        self.propose(&gid, &Op::MoveHub { hub: json!({"did": did, "uri": uri}) }, now as i64)
    }

    /// Refresh this device's own leaf key material in `gid` (post-compromise security): an Update commit. The frame.
    pub fn rekey(&mut self, gid: &str, now: f64) -> Result<String, Error> {
        let gid = self.live(gid);
        if !self.convs.contains_key(&gid) {
            return Err(Error::from("not a member of that group"));
        }
        self.propose(&gid, &Op::Update, now as i64)
    }

    /// Remove another member's leaf whose delegation no longer verifies, by its credential (M§7.3, M§12.4: any member
    /// MAY). Refused while it still verifies: then only its own identity may remove it. The commit frame.
    pub fn remove_lapsed_leaf(&mut self, gid: &str, device: &str, now: f64) -> Result<String, Error> {
        let now = now as i64;
        let gid = self.live(gid);
        let ctx = Context::new(now, &self.resolver).with_delegation_lifetime(self.delegation_lifetime);
        let c = self.convs.get(&gid).ok_or_else(|| Error::from("not a member of that group"))?;
        let leaves = commits::device_leaves(&c.group, device);
        if leaves.is_empty() {
            return Err(Error::from("no leaf for that device"));
        }
        if leaves.iter().any(|l| member_identity(&c.group, *l, &ctx).is_ok()) {
            return Err(Error::from("the leaf's delegation still verifies: only its own identity may remove it (M§7.3)"));
        }
        self.propose(&gid, &Op::RemoveDevice { device: device.to_string(), rotate: false }, now)
    }

    /// Remove a device of this identity from every group it is in, by credential (a revoked device's leaf no longer
    /// authenticates, spec-gap 57), and rotate the archive key once the personal group no longer holds it (M§12.4).
    /// Frames to send: one commit per group (and the new archive key at once when the personal group never held it).
    pub fn remove_device(&mut self, device: &str, now: f64) -> Result<Vec<Event>, Error> {
        let now = now as i64;
        let personal = self.personal.clone().ok_or_else(|| Error::from("no personal group yet"))?;
        let groups: Vec<String> = self.convs.iter().filter(|(_, c)| !commits::device_leaves(&c.group, device).is_empty()).map(|(g, _)| g.clone()).collect();
        if groups.is_empty() {
            return Err(Error::from(format!("no group holds a leaf of {device}")));
        }
        let mut out = vec![];
        for gid in &groups {
            let op = Op::RemoveDevice { device: device.to_string(), rotate: *gid == personal };
            out.push(match self.propose(gid, &op, now) {
                Ok(f) => Event::send(f),
                Err(e) => Event::refused(format!("remove {device} from {gid}: {}", e.0)),
            });
        }
        if !groups.contains(&personal) {
            out.extend(self.new_archive_key(&personal, now));
        }
        Ok(out)
    }

    /// A fresh archive key, current from now on, sent to the personal group `personal` as an object (M§12.1).
    fn new_archive_key(&mut self, personal: &str, now: i64) -> Vec<Event> {
        let akid = self.fresh_id(now);
        let key: [u8; 32] = dsip_core::keys::random(); // 32 random bytes (M§12.1)
        self.archive_keys.insert(akid.clone(), (key.to_vec(), now));
        self.history.archive_key(&akid, now); // the current key, from now on
        let obj = json!({"object": "archive-key", "akid": akid, "key": b64(&key), "created_at": now});
        let mut out = vec![match self.send_object(personal, &obj, now) {
            Ok(f) => Event::send(f),
            Err(e) => Event::error(e.0),
        }];
        out.push(Ui::ArchiveKeyCreated { group: personal.to_string(), akid }.into());
        out
    }

    /// The roster changes of a conversation and its predecessors, oldest first: `[{group, seq, epoch, by, added,
    /// removed, left}]` (M§7.3: rendered, attributed to the committing identity).
    pub fn roster_log(&self, gid: &str) -> Vec<Value> {
        let groups = self.lineage(gid);
        self.roster_log.iter().filter(|(g, _)| groups.contains(*g))
            .flat_map(|(g, es)| es.iter().map(move |e| { let mut e = e.clone(); e["group"] = json!(g); e })).collect()
    }

    /// A text message to a conversation (M§8.1 `content`, kind `text`): the deposit to send, pending until the hub's
    /// `accepted` (M§9.2).
    pub fn send_text(&mut self, gid: &str, text: &str, now: f64) -> Result<String, Error> {
        let now_i = now as i64;
        let gid = &self.live(gid);
        let conversation = self.convs.get(gid).map(|c| c.conversation.clone()).ok_or_else(|| Error::from("not a member of that group"))?;
        self.may_send_content(gid, now_i)?;
        let obj = json!({"object": "content", "id": self.fresh_id(now_i), "conversation": conversation, "sender": self.keys.identity,
            "sent_at": now_i, "kind": "text", "purpose": "message", "content_type": "text/plain", "text": text});
        self.send_object(gid, &obj, now_i)
    }

    /// Send any object to `gid` as an application message (M§8): content is sent only where it may be (C§5, M§7.3).
    pub fn send(&mut self, gid: &str, obj: &Value, now: f64) -> Result<Sent, Error> {
        let now = now as i64;
        let gid = self.live(gid);
        if !self.convs.contains_key(&gid) {
            return Err(Error::from("not a member of that group"));
        }
        if !dsip_core::wire::holds_only_integers(obj) {
            // M§8.1, §10.3 (2.0, spec-gap 247): every member would refuse it
            return Err(Error::from("payload-float: the object holds a number that is not an integer from -(2^53-1) to 2^53-1"));
        }
        if obj["object"] == "content" {
            self.may_send_content(&gid, now)?;
        }
        let (item, send) = self.send_item(&gid, obj, now)?;
        Ok(Sent { item, send })
    }

    /// The conversations this device is in, not being left and not succeeded by one it is in (M§6.2, M§7.5, C§5).
    pub fn conversations(&self, now: f64) -> Vec<Conversation> {
        let ctx = Context::new(now as i64, &self.resolver).with_delegation_lifetime(self.delegation_lifetime);
        self.convs.iter().filter(|(g, _)| !self.leaving.contains(*g))
            .filter(|(g, _)| !self.successors.successor(g).is_some_and(|w| self.convs.contains_key(w) && w != g.as_str())).map(|(g, c)| {
            let leaves: Vec<_> = c.group.members().filter_map(|m| member_identity(&c.group, m.index, &ctx).ok()).collect();
            let every_leaf: Vec<Leaf> = dsip_mls::leaves(&c.group, &ctx).into_iter().filter_map(|l| serde_json::from_value(l).ok()).collect();
            let recording = self.recording_of(&leaves, &c.conversation);
            let mut members: Vec<String> = leaves.into_iter().map(|w| w.identity).collect();
            members.sort();
            members.dedup();
            Conversation { group: g.clone(), conversation: c.conversation.clone(), kind: c.kind.clone(), peer: c.peer.clone(), members, leaves: every_leaf,
                epoch: c.group.epoch().as_u64(), recorded: recording["recorded"] == json!(true),
                recorders: serde_json::from_value(recording["recorders"].clone()).unwrap_or_default(),
                may_send: recording["may_send"] == json!(true),
                recorders_pending: serde_json::from_value(recording["pending"].clone()).unwrap_or_default(),
                hub: Hub { did: c.hub.0.clone(), uri: c.hub.1.clone() }, pending: self.outbox.pending(g) + self.handover.get(g).map_or(0, Vec::len),
                hub_down: self.outbox.is_down(g), predecessors: self.lineage(g).into_iter().filter(|x| x != g).collect() }
        }).collect()
    }

    /// The thread of one group in `seq` order (M§8.5): `[{key, sender, sender_device, object, seq, mine, delivered,
    /// from_archive}]`; `read_through` of the whole thread is `{identity: content id}` (M§10.3), in
    /// [`Messenger::read_marks`].
    pub fn thread(&self, gid: &str) -> Vec<Value> {
        let snap = self.convs.get(gid).map(|c| c.receipts.snapshot()).unwrap_or(Value::Null);
        let groups = self.lineage(gid);
        let mut list: Vec<Value> = self.messages.iter().filter(|m| m["group"].as_str().is_some_and(|g| groups.contains(g))).map(|m| {
            let mut m = m.clone();
            m["delivered"] = snap["delivered"][s_of(&m["object"]["id"])].clone();
            m["played"] = snap["played"][s_of(&m["object"]["id"])].clone();
            m
        }).collect();
        // predecessors first, each in seq order (a successor's numbering starts afresh)
        let order: Vec<String> = { let mut v: Vec<String> = groups.iter().cloned().collect(); v.sort_by_key(|g| (g == gid, self.lineage(g).len())); v };
        list.sort_by_key(|m| (order.iter().position(|g| m["group"] == g.as_str()).unwrap_or(0), m["seq"].as_i64().unwrap_or(i64::MAX), s_of(&m["key"])));
        list
    }

    /// Delete the message `content_id` from `gid`'s thread on this device. Nothing is sent: the other members, and
    /// this identity's other devices, keep their copies. A copy arriving again (from the archive, or MLS) is not shown.
    /// Whether there was such a message. (M§8.5 and M§12 say what a device shows; what its user removes from it is
    /// the device's own business.)
    pub fn forget_message(&mut self, gid: &str, content_id: &str) -> bool {
        let groups = self.lineage(gid);
        self.forget(|m| m["group"].as_str().is_some_and(|g| groups.contains(g)) && m["object"]["id"] == content_id) > 0
    }

    /// Delete every message of `gid`'s thread (with its predecessors') on this device, as [`Messenger::forget_message`]
    /// does one; the conversation itself stays. How many there were.
    pub fn forget_thread(&mut self, gid: &str) -> usize {
        let groups = self.lineage(gid);
        self.forget(|m| m["group"].as_str().is_some_and(|g| groups.contains(g)))
    }

    fn forget(&mut self, which: impl Fn(&Value) -> bool) -> usize {
        let before = self.messages.len();
        let forgotten = &mut self.forgotten;
        self.messages.retain(|m| {
            let gone = which(m);
            if gone {
                forgotten.insert(history::object_key(&m["object"]));
            }
            !gone
        });
        before - self.messages.len()
    }

    /// Each identity's read watermark in a conversation, `{identity: content id}` (M§10.3; a sibling's undisclosed
    /// one reaches us through the personal group, M§10.5).
    pub fn read_marks(&self, gid: &str) -> Value {
        self.convs.get(gid).map(|c| c.receipts.snapshot()["read_through"].clone()).unwrap_or_else(|| json!({}))
    }

    /// How many messages of others in the group `gid` came after what this identity has read (M§10.3).
    ///
    /// Impl: what the identity sent it wrote having seen what came before, so its own last message counts as read
    /// through too; without that, everything held from before read watermarks were sent would be unread.
    pub fn unread(&self, gid: &str) -> usize {
        let Some(c) = self.convs.get(gid) else { return 0 };
        let mark = c.receipts.read_seq(&self.keys.identity).unwrap_or(i64::MIN);
        let here = || self.messages.iter().filter(|m| m["group"] == gid && m["object"]["object"] == "content").filter_map(|m| Some((m["seq"].as_i64()?, m)));
        let seen = here().filter(|(_, m)| m["mine"] == true).map(|(seq, _)| seq).max().unwrap_or(i64::MIN).max(mark);
        here().filter(|(seq, m)| *seq > seen && m["mine"] != true).count()
    }

    /// Introductions delivered through the mailbox and not yet answered (M§14.1), `{id: {from, purpose, sealed,
    /// expires_at, identity}}`; `identity` is the introduction's own (§19.4), its `display_name` a claim.
    pub fn requests(&self) -> &BTreeMap<String, Value> {
        &self.requests
    }

    /// The personal group's id, once created.
    pub fn personal(&self) -> Option<String> {
        self.personal.clone()
    }

    /// The store holding this device's MLS state, for a host that writes [`Messenger::state`] beside it (spec-gap 44).
    pub fn store(&self) -> &S {
        self.mls.provider()
    }

    /// Whether nothing this device did is still in flight: no deposit awaiting its answer or waiting to go again, no
    /// refused commit waiting for a sync, no item refused by a hub the group may have left (M§5.3, M§6.5, M§7.4). A
    /// host whose commands complete one at a time waits for this.
    pub fn settled(&self) -> bool {
        // the personal group's archive key waits for its GroupInfo's answer under a placeholder, never answered itself
        let waiting = self.pending.iter().any(|(_, p)| !matches!(p, Pending::PersonalReady { .. }));
        !waiting && self.pending.deferred() == 0 && self.retries.is_empty() && self.moved_items.is_empty()
    }

    /// The successor of `gid` this device converged on and is in (M§7.5), if any.
    pub fn successor(&self, gid: &str) -> Option<String> {
        self.successors.successor(gid).filter(|w| self.convs.contains_key(*w)).map(String::from)
    }

    /// One conversation's receipt state (M§10): what each identity has been delivered, read and played, and the
    /// activity shown, as the receipts machine keeps it; null for a group this device is not in.
    pub fn receipt_state(&self, gid: &str) -> Value {
        self.convs.get(gid).map(|c| c.receipts.snapshot()).unwrap_or(Value::Null)
    }

    /// The devices a mailbox's `key-packages` answer for `target` would add, as the vector-pinned rule picks them
    /// (M§5.5, M§6.2, C§5), or why none would be.
    pub fn key_package_devices(&self, target: &str, payload: &Value, now: f64) -> Result<Vec<KeyPackageDevice>, Error> {
        if payload["type"] != "key-packages" {
            return Err(Error::from(format!("key-package-fetch refused: {} {}", payload["reason"], payload["detail"])));
        }
        let me = key_packages::Me { identity: &self.keys.identity, device: &self.keys.device.did() };
        let picked = key_packages::select(payload, target, &me, "conversation", self.mls.provider(), &self.ctx(now as i64))
            .map_err(|why| Error::from(format!("no device of {target} to add: {why} (C§5)")))?;
        let ctx = self.ctx(now as i64);
        Ok(picked.iter().filter_map(|(bytes, _)| authenticate_key_package(bytes, self.mls.provider(), &ctx).ok())
            .map(|(_, w)| KeyPackageDevice { recorder: w.is_recorder(), device: w.device }).collect())
    }

    /// TEST ONLY: let this recorder device send content anyway (C§5 forbids it), so a demo can show members dropping
    /// it.
    pub fn set_recorder_sends(&mut self, on: bool) {
        self.recorder_sends = on;
    }

    /// [`Messenger::inbound`], and keep what it did: the MLS effects of the frame and the state after it
    /// ([`Messenger::keep_state`]) are written in one transaction, before the caller sends or shows anything of what is
    /// returned. When the store fails nothing of the frame is kept: this device is ahead of its store then, and goes on
    /// only after [`Messenger::reopen`], with a sync from where that is. The items come again; none was acknowledged.
    ///
    /// Spec: M§5.4 (an item is acknowledged once it is durably handled), M§10.2 (`delivered`: decrypted and stored).
    pub fn inbound_kept(&mut self, frame: &str, now: f64) -> Result<Vec<Event>, MlsError> {
        self.mls.provider().begin()?;
        let out = self.inbound(frame, now);
        let store = self.mls.provider();
        let failed = out.iter().find_map(|e| match e {
            Event::Error { error, .. } => Some(MlsError(error.clone())).filter(|e| store.failed(e)),
            _ => None,
        });
        let kept = match failed {
            Some(e) => Err(e),
            None => self.keep_state().and_then(|()| store.commit()),
        };
        if kept.is_err() {
            store.rollback();
            self.state_kept.set(None);
        }
        kept.map(|()| out)
    }

    /// Write [`Messenger::state`] under the keys a device is opened from (`messenger`, and `resume`, which the transaction
    /// of an item writes too), unless it is what was written last.
    pub fn keep_state(&self) -> Result<(), MlsError> {
        let st = self.state();
        let digest = dsip_mls::digest(st.to_string().as_bytes());
        if self.state_kept.take().as_ref() != Some(&digest) {
            let store = self.mls.provider();
            store.put("messenger", &st)?;
            store.put("resume", &st["resume"])?;
        }
        self.state_kept.set(Some(digest));
        Ok(())
    }

    /// What [`Messenger::keep_state`] wrote was not kept: the transaction around it failed.
    pub fn state_not_kept(&self) {
        self.state_kept.set(None);
    }

    /// Go back to what the store holds, as a device started again does, with the settings and documents this one was given.
    /// For a device whose store failed while it processed something ([`Messenger::inbound_kept`]).
    pub fn reopen(&mut self, now: f64) -> Result<(), Error> {
        let store = self.mls.provider().again().ok_or_else(|| Error::from("this store is opened by its host"))?;
        let state = store.get("messenger").map_err(|e| err(e.0))?.unwrap_or_default();
        let id = json!({"identity": self.keys.identity, "display_name": self.keys.display_name, "device_seed_hex": self.keys.device.secret_hex(),
                        "controller_seed_hex": self.renewals.controller().map(KeyPair::secret_hex), "delegation": self.keys.delegation.frame(),
                        "key_agreement": self.key_agreement});
        let mut m = Messenger::open(&id.to_string(), &self.mailbox.0, &self.mailbox.1, store, &state, now)?;
        if let Some(gid) = state["convs"].as_object().into_iter().flatten().map(|(g, _)| g).find(|g| !m.convs.contains_key(*g)) {
            if self.convs.contains_key(gid) {
                return Err(Error::from(format!("the group {gid} could not be read")));
            }
        }
        m.other_secrets = std::mem::take(&mut self.other_secrets);
        m.resolver = std::mem::take(&mut self.resolver);
        m.revocations = std::mem::take(&mut self.revocations);
        m.supported = self.supported.clone();
        m.delegation_lifetime = self.delegation_lifetime;
        m.blob_endpoint = self.blob_endpoint.take();
        m.pending.no_answer = self.pending.no_answer;
        m.outbox.hub_timeout = self.outbox.hub_timeout;
        (m.policy, m.read_disclosed) = (self.policy.clone(), self.read_disclosed);
        (m.want_live, m.recorder_sends, m.counter) = (self.want_live, self.recorder_sends, self.counter);
        m.set_gap_timeout(self.gap_timeout);
        *self = m;
        Ok(())
    }

    /// Process one frame from the mailbox. Returns the emissions: `{send: frame}` (to the mailbox), `{ui: …}`
    /// events, `{sync: true}` when a refused commit asks for one (spec-gap 58), `{refused: …}`, `{error: …}`.
    pub fn inbound(&mut self, frame: &str, now: f64) -> Vec<Event> {
        let now_i = now as i64;
        let mut out = vec![];
        self.seen.sweep(now_i);
        let inb = {
            // §10.2 (stage 7b; 2.0, spec-gap 219): a device acts only on what is addressed to it or to its identity;
            // anything else is dropped with no reply, reported as rejected (`misdirected`)
            let mut ctx = Context::new(now_i, &self.resolver).with_delegation_lifetime(self.delegation_lifetime).addressed_as([self.keys.device.did(), self.keys.identity.clone()]);
            ctx.seen = Some(&self.seen);
            ctx.supported = self.supported.clone();
            match verify_frame(frame, &ctx) {
                Ok(i) => i,
                Err(r) => return vec![Event::Rejected { rejected: Rejected { code: r.code, reason: r.reason } }],
            }
        };
        let p = inb.payload().clone();
        self.seen.insert(&s_of(&p["id"]), now_i, now_i);
        let answers_ours = p["in_reply_to"].as_str().is_some_and(|id| self.pending.contains(id));
        if inb.device() != self.mailbox.0 && !(matches!(inb.msg_type(), "key-packages" | "error") || (inb.msg_type() == "accepted" && answers_ours)) {
            // Everything on this binding is the mailbox's (M§4.1), except what it relays unchanged: a hub's `accepted`
            // or `error` to a deposit it forwarded (M§5.2), and a peer mailbox's answer to a key-package-fetch (M§5.5).
            out.push(Event::Drop { drop: format!("frame from {}, not the mailbox", inb.device()) });
            return out;
        }
        match inb.msg_type() {
            "items" => {
                for item in p["items"].as_array().into_iter().flatten() {
                    match self.item(item, now_i) {
                        Ok(more) => out.extend(more),
                        Err(e) => {
                            out.push(Event::error(format!("item {}: {}", item["cursor"], e.0)));
                            if self.mls.provider().failed(&e) {
                                return out; // not handled, so nothing after it is either (M§5.4)
                            }
                        }
                    }
                }
                out.extend(self.receipts_batch(now_i));
                out.extend(self.apply_restored(now_i));
                if p["next"].is_string() {
                    out.push(Event::send(self.sync_frame(false, now)));
                } else if p["in_reply_to"].is_string() {
                    // caught up: membership changes refused for a conflict are re-proposed while still needed, and what a
                    // moved group's old hub refused goes to the new one (M§7.4). Only the answer to a sync says so: a live
                    // push (no in_reply_to, M§5.4) can arrive first, from before the winning commit or the move
                    self.caught_up = true;
                    out.extend(self.after_sync(now_i));
                    out.extend(self.list_held_grants(now_i));
                }
            }
            "accepted" => out.extend(self.accepted(&p, inb.device(), now_i)),
            "error" if p["reason"] == "mailbox.cursor-invalid" => {
                // M§5.4: re-sync from null; seq positions make the redelivery collapse (M§8.5)
                self.resume.cursor_invalid();
                self.held.forgotten(); // the mailbox lost what it held: M§5.7, the grants held are listed again
                self.caught_up = false;
                // Impl (DSIP spec-gap 278, proposed): a mailbox that does not know a cursor it issued has nothing of this identity: the enrolment ended
                // and began afresh (M§4.1), or it lost its state. M§4.1 says for a move alone that the groups are
                // registered; without it here every delivery to them is refused (M§6.6). Before the sync, so what the hubs
                // still hold is admitted. A registration the mailbox does have stays as it is (M§5.7).
                out.extend(self.register_groups(now_i).map(Event::send));
                out.push(Ui::Resync.into());
                out.push(Event::send(self.sync_frame(false, now)));
            }
            "error" => out.extend(self.refused(&p, now_i)),
            "key-packages" => out.push(Event::KeyPackages { key_packages: p }),
            other => out.push(Event::Drop { drop: format!("no handler for {other}") }),
        }
        // M§6.2 (2.0, spec-gap 222): a leaf that is no longer live is removed, whatever this frame was
        out.extend(self.remove_lapsed_leaves(now_i));
        // M§6.2 "Renewal": a renewed delegation goes into this device's leaves
        out.extend(self.renew_own_leaves(now_i));
        // M§12.3 (2.0, spec-gap 256): and renewals for the identity's other devices go to the personal group
        out.extend(self.renew_siblings(now_i));
        out.extend(self.recording_changes(now_i));
        out
    }

    /// A fresh ULID (§12.9: timestamp-consistent with `now`).
    pub fn new_id(&mut self, now: f64) -> String {
        self.fresh_id(now as i64)
    }
}

impl<S: Store> Messenger<S> {
    fn fresh_id(&mut self, now: i64) -> String {
        self.counter += 1;
        dsip_core::ulid::Ulid::generate_at((now.max(0) as u64) * 1000 + self.counter % 1000).as_str().to_string()
    }

    fn ctx(&self, now: i64) -> Context<'_> {
        Context::new(now, &self.resolver).with_delegation_lifetime(self.delegation_lifetime)
    }

    /// The identity `device` is a device of, when a group this device is in has a leaf of it whose delegation verifies at
    /// `now` (M§6.2): an identity's own devices are together in its personal group (M§7.1).
    fn identity_of_leaf(&self, device: &str, now: i64) -> Option<String> {
        let ctx = self.ctx(now);
        self.convs.values().find_map(|c| {
            commits::device_leaves(&c.group, device).into_iter().find_map(|l| member_identity(&c.group, l, &ctx).ok()).map(|leaf| leaf.identity)
        })
    }

    fn new_receipts(&self, now: i64) -> Receipts {
        Receipts::new(&self.keys.identity, &self.policy, now)
    }


    /// Authenticate a `key-packages` answer and pick the devices to add for `target` (M§5.5, M§6.2, C§5).
    fn pick_key_packages(&self, target: &str, payload: &Value, now: i64) -> Result<Vec<Vec<u8>>, Error> {
        if payload["type"] != "key-packages" {
            return Err(Error::from(format!("key-package-fetch refused: {} {}", payload["reason"], payload["detail"])));
        }
        let me = key_packages::Me { identity: &self.keys.identity, device: &self.keys.device.did() };
        let picked = key_packages::select(payload, target, &me, "conversation", self.mls.provider(), &self.ctx(now))
            .map_err(|why| Error::from(format!("no device of {target} to add: {why} (C§5)")))?;
        Ok(picked.into_iter().map(|(bytes, _)| bytes).collect())
    }

    /// A group of `kind` hubbed at this identity's mailbox (M§6.5 rule 6, M§6.6): registered with `mailbox-config`,
    /// its GroupInfo deposited. Returns the group id and the frames, GroupInfo last.
    fn new_group(&mut self, kind: &str, now: i64) -> Result<(String, Vec<String>), Error> {
        self.new_group_for(None, kind, None, now)
    }

    /// As [`Self::new_group`], for an existing `conversation` and with `successor_of` (M§7.5).
    fn new_group_for(&mut self, conversation: Option<String>, kind: &str, successor_of: Option<&str>, now: i64) -> Result<(String, Vec<String>), Error> {
        let conversation = conversation.unwrap_or_else(|| self.fresh_id(now));
        let group_id = self.fresh_id(now).into_bytes();
        let conv = json!({"conversation": conversation, "kind": kind, "hub": {"did": self.mailbox.0, "uri": self.mailbox.1}, "successor_of": successor_of});
        let group = self.mls.create_group(&group_id, &serde_json::to_vec(&conv).map_err(err)?).map_err(|e| err(e.0))?;
        let gid = b64(group.group_id().as_slice());
        let epoch = group.epoch().as_u64();
        self.convs.insert(gid.clone(), Conv {
            group, conversation, kind: kind.to_string(), hub: (self.mailbox.0.clone(), self.mailbox.1.clone()), peer: None,
            receipts: self.new_receipts(now), joined_epoch: epoch,
        });
        let config = self.config_env(json!({"subject": self.keys.identity, "groups": [{"group": gid, "state": "joined", "hub": self.mailbox.0}]}), now);
        let gi = self.group_info_frame(&gid, now)?;
        Ok((gid, vec![config.frame(), gi]))
    }

    /// The GroupInfo deposit for the hub (M§6.5 rule 6).
    fn group_info_frame(&mut self, gid: &str, now: i64) -> Result<String, Error> {
        self.group_info_frame_at(gid, None, now)
    }

    /// As [`Self::group_info_frame`]; `handover_seq` bootstraps a group's new hub, which continues the numbering after
    /// the seq the old hub gave the moving commit (M§7.4).
    fn group_info_frame_at(&mut self, gid: &str, handover_seq: Option<i64>, now: i64) -> Result<String, Error> {
        let c = self.convs.get(gid).ok_or_else(|| Error::from("group"))?;
        let gi = c.group.export_group_info(self.mls.provider().crypto(), &self.mls.signer(), true).map_err(|e| err(format!("{e:?}")))?;
        let mut bytes = gi.tls_serialize_detached().map_err(|e| err(format!("{e:?}")))?;
        let mut tree = None;
        if bytes.len() > MAX_MLS_BYTES {
            // M§6.4 (spec-gap 209): the same rule as a Welcome's — the GroupInfo without its tree, the tree as a blob
            let gi = c.group.export_group_info(self.mls.provider().crypto(), &self.mls.signer(), false).map_err(|e| err(format!("{e:?}")))?;
            bytes = gi.tls_serialize_detached().map_err(|e| err(format!("{e:?}")))?;
            tree = Some(dsip_mls::ratchet_tree(&c.group).map_err(|e| err(e.0))?);
        }
        let mut fields = json!({"mls": b64(&bytes)});
        if let Some(t) = tree {
            fields["ratchet_tree_blob"] = self.tree_blob(t)?;
        }
        if let Some(h) = handover_seq {
            fields["handover_seq"] = json!(h);
        }
        Ok(self.hub_deposit(gid, "group-info", fields, now))
    }

    /// The group moved to `hub` (`{did, uri}`) by the commit at `seq`: deposits go there from now on, and this
    /// identity's mailbox is told, so it admits the new hub's fan-out and forwards to it (M§7.4 "Member mailboxes follow
    /// their owner's devices"). The same `did` at a new `uri` is not a move: no `handover_seq`, nothing logged.
    fn hub_moved(&mut self, gid: &str, hub: &Value, (seq, epoch): (i64, u64), by: &str, now: i64) -> Vec<Event> {
        let (did, uri) = (s_of(&hub["did"]), s_of(&hub["uri"]));
        let Some(c) = self.convs.get_mut(gid) else { return vec![] };
        let moved = c.hub.0 != did;
        c.hub = (did.clone(), uri.clone());
        let mut g = json!({"group": gid, "state": "joined", "hub": did});
        if uri.starts_with("wss://") {
            g["hub_uri"] = json!(uri);
        }
        let mut out = vec![];
        if moved {
            // spec-gap 129: until the new hub accepts a deposit, its mailbox.unknown-group means "not set up yet"
            let a = self.arrivals.entry(gid.to_string()).or_insert_with(|| MoveArrival::new(&json!({"now": now})));
            a.set_now(now);
            a.moved(&did);
            g["handover_seq"] = json!(seq);
            // rendered in the thread like a roster change, attributed to the committing identity
            let entry = json!({"seq": seq, "epoch": epoch, "by": by, "added": [], "removed": [], "left": [], "hub": did});
            self.roster_log.entry(gid.to_string()).or_default().push(entry);
            out.push(Ui::HubMoved { group: gid.to_string(), seq, epoch, by: by.to_string(), added: vec![], removed: vec![], left: vec![], hub: did }.into());
        }
        let env = self.config_env(json!({"subject": self.keys.identity, "groups": [g]}), now);
        out.insert(0, Event::send(env.frame()));
        out
    }

    /// A deposit to a group's hub through this device's mailbox, the delegation in the header (M§5.1, M§5.2).
    fn hub_deposit(&mut self, gid: &str, class: &str, fields: Value, now: i64) -> String {
        let hub = self.convs.get(gid).map(|c| c.hub.0.clone()).unwrap_or_default();
        self.deposit_at(&hub, gid, class, fields, now)
    }

    /// As [`Self::hub_deposit`], to the hub `hub`.
    fn deposit_at(&mut self, hub: &str, gid: &str, class: &str, fields: Value, now: i64) -> String {
        let hub = hub.to_string();
        if let Some(bytes) = fields["mls"].as_str().and_then(dsip_core::b64::decode) {
            self.own.insert(digest(&bytes));
        }
        let env = wire::deposit_delegated(&self.keys.device, vec![self.keys.delegation.clone()], &hub, now, gid, class, fields);
        if let Some(p) = wire::payload_of(&env) {
            if let Some(u) = p["ratchet_tree_blob"]["sha256"].as_str().and_then(|sha| self.tree_uploads.get_mut(sha)) {
                u.deposits.insert(s_of(&p["id"])); // M§6.4: sent once the host has uploaded the tree
            }
            self.pending.addressed(s_of(&p["id"]), hub);
        }
        env.frame()
    }

    /// [`Messenger::propose`] for an Add, taking as much of it as one commit can carry: the rest waits in
    /// `adds_waiting` and is committed once this commit is accepted. Any other op is proposed as it is.
    ///
    /// Spec: M§7.2 "What one commit can add" (2.0, spec-gap 212) — a commit's `mls` is bounded by `MAX_MLS_BYTES` and
    /// its deposit by the `ws/2.0` frame (§13.2); identities are added whole while they fit, in the order given; of
    /// one identity whose devices do not fit together the first that do are added, and the others are left to their
    /// own identity (M§6.8) unless it is this one, whose devices this device adds in further commits.
    /// Impl: what fits is found by building the commit and measuring its deposit; one that does not fit is dropped
    /// (it never left the device) and built again with less.
    fn propose_add(&mut self, gid: &str, op: &Op, now: i64) -> Result<String, Error> {
        let Op::Add { peer, kps, device, .. } = op else { return self.propose(gid, op, now) };
        // the KeyPackages by identity, in the order given
        let mut by_identity: Vec<(String, Vec<Vec<u8>>)> = vec![];
        {
            let ctx = Context::new(now, &self.resolver).with_delegation_lifetime(self.delegation_lifetime);
            for bytes in kps {
                let (_, who) = authenticate_key_package(bytes, self.mls.provider(), &ctx).map_err(|e| err(e.0))?;
                match by_identity.iter_mut().find(|(i, _)| *i == who.identity) {
                    Some((_, list)) => list.push(bytes.clone()),
                    None => by_identity.push((who.identity, vec![bytes.clone()])),
                }
            }
        }
        let me = self.keys.identity.clone();
        let make = |this: &Self, ids: &[(String, Vec<Vec<u8>>)]| -> Option<Op> {
            let first = ids.first()?;
            let named = ids.iter().any(|(i, _)| i == peer);
            Some(Op::Add {
                peer: if named { peer.clone() } else { first.0.clone() },
                kps: ids.iter().flat_map(|(_, k)| k.iter().cloned()).collect(),
                grants: ids.iter().filter_map(|(i, _)| this.grants_held.get(i).cloned()).collect(),
                device: device.clone().filter(|_| ids.len() == 1 && ids[0].0 == me),
            })
        };
        // no commit carries more KeyPackages than `MAX_MLS_BYTES` of them: do not build what cannot fit
        let mut take = by_identity.len();
        while take > 1 && by_identity[..take].iter().flat_map(|(_, k)| k).map(Vec::len).sum::<usize>() > MAX_MLS_BYTES {
            take -= 1;
        }
        let mut last = Error::from("nothing to add");
        while take >= 1 {
            let batch = make(self, &by_identity[..take]).ok_or_else(|| Error::from("nothing to add"))?;
            match self.propose_if_it_fits(gid, &batch, now) {
                Ok(frame) => {
                    match make(self, &by_identity[take..]) {
                        Some(rest) => self.adds_waiting.insert(gid.to_string(), rest),
                        None => self.adds_waiting.remove(gid),
                    };
                    return Ok(frame);
                }
                Err(Fit::Refused(e)) => return Err(e),
                Err(Fit::TooLarge(e)) => last = e,
            }
            take -= 1;
        }
        // one identity alone does not fit: the first of its devices that do
        let (identity, devices) = by_identity[0].clone();
        for n in (1..devices.len()).rev() {
            let batch = make(self, &[(identity.clone(), devices[..n].to_vec())]).ok_or_else(|| Error::from("nothing to add"))?;
            match self.propose_if_it_fits(gid, &batch, now) {
                Ok(frame) => {
                    // its own identity brings the others in (M§6.8); ours are this device's to add
                    let mut rest: Vec<(String, Vec<Vec<u8>>)> = vec![];
                    if identity == me {
                        rest.push((identity, devices[n..].to_vec()));
                    }
                    rest.extend(by_identity[1..].iter().cloned());
                    match make(self, &rest) {
                        Some(rest) => self.adds_waiting.insert(gid.to_string(), rest),
                        None => self.adds_waiting.remove(gid),
                    };
                    return Ok(frame);
                }
                Err(Fit::Refused(e)) => return Err(e),
                Err(Fit::TooLarge(e)) => last = e,
            }
        }
        Err(last)
    }

    /// [`Messenger::propose`], unless the deposit would pass the `ws/2.0` frame (§13.2), its commit or Welcome
    /// `MAX_MLS_BYTES` (M§5.2), or the deposit as a whole the deposit budget or its count of grants (M§5.1; 2.0,
    /// spec-gap 227): then the staged commit is dropped, which never left the device, and nothing is pending.
    fn propose_if_it_fits(&mut self, gid: &str, op: &Op, now: i64) -> Result<String, Fit> {
        let frame = self.propose(gid, op, now).map_err(Fit::Refused)?;
        let payload = Envelope::from_frame(&frame).ok().and_then(|e| wire::payload_of(&e)).unwrap_or(Value::Null);
        let raw = |field: &str| payload[field].as_str().map_or(0, |s| s.len() / 4 * 3);
        let why = if frame.len() > dsip_core::WS_MAX_ENVELOPE_BYTES {
            format!("a deposit of {} bytes passes the ws/2.0 frame (§13.2)", frame.len())
        } else if raw("mls") > MAX_MLS_BYTES || raw("welcome") > MAX_MLS_BYTES {
            "the commit or its Welcome passes MAX_MLS_BYTES (M§5.2)".to_string()
        } else if dsip_messaging::checks::deposit_bulk(&payload) > MAX_DEPOSIT_BYTES {
            // M§5.1 (2.0, spec-gap 227): a commit and its Welcome are sized to the deposit budget together, with the
            // GroupInfo, the origin and the grants the deposit carries beside them
            format!("a deposit of {} bytes of bulk values passes the deposit budget (M§5.1)", dsip_messaging::checks::deposit_bulk(&payload))
        } else if payload["grants"].as_array().is_some_and(|g| g.len() > MAX_DEPOSIT_LIST) {
            format!("a deposit carries at most {MAX_DEPOSIT_LIST} grants (M§5.1)")
        } else {
            return Ok(frame);
        };
        let id = s_of(&payload["id"]);
        self.pending.remove(&id);
        if let Some(c) = self.convs.get_mut(gid) {
            let _ = c.group.clear_pending_commit(self.mls.provider().storage());
        }
        self.tree_uploads.retain(|_, u| {
            let named = u.deposits.remove(&id);
            !(named && u.deposits.is_empty())
        });
        Err(Fit::TooLarge(Error::from(why)))
    }

    /// Stage a commit for `op` and deposit it (M§6.5); merged on `accepted`.
    fn propose(&mut self, gid: &str, op: &Op, now: i64) -> Result<String, Error> {
        let ctx = Context::new(now, &self.resolver).with_delegation_lifetime(self.delegation_lifetime);
        if matches!(op, Op::Rejoin) {
            return Err(Error::from("a join is not a commit in the group")); // made by `start_join` (M§6.8)
        }
        let c = self.convs.get_mut(gid).ok_or_else(|| Error::from("group"))?;
        // M§7.3: another identity is removed whole, every leaf of it (the rule every member checks, spec-gap 126)
        let leaves = match op {
            Op::Remove { identity } => commits::identity_leaves(&c.group, identity),
            Op::RemoveDevice { device, .. } => commits::device_leaves(&c.group, device),
            _ => vec![],
        };
        let mut packages = vec![];
        let (change, grants) = match op {
            Op::Rejoin => unreachable!("handled above"),
            // M§7.3 "Leaving": the leaver's Remove proposals, committed by reference
            Op::Leave { .. } => (Change::Proposals, &[][..]),
            Op::Remove { identity } if leaves.is_empty() => return Err(Error::from(format!("{identity} is not a member"))),
            Op::Remove { .. } => (Change::Remove(&leaves), &[][..]),
            Op::RemoveDevice { device, .. } if leaves.is_empty() => return Err(Error::from(format!("no leaf of {device} in that group"))),
            Op::RemoveDevice { .. } => (Change::Remove(&leaves), &[][..]),
            Op::Update => (Change::Update, &[][..]),
            // M§7.4: a GroupContextExtensions commit changing the hub and nothing else, ordered by the old hub
            Op::MoveHub { hub } => (Change::MoveHub(hub), &[][..]),
            Op::Add { kps, grants, .. } => {
                for bytes in kps {
                    let (kp, _) = authenticate_key_package(bytes, self.mls.provider(), &ctx).map_err(|e| err(e.0))?;
                    packages.push(kp);
                }
                (Change::Add(&packages), grants.as_slice())
            }
        };
        // M§7.2: a welcome, whatever commit produced it, goes with the commit, or a member it adds is left out
        let built = commits::build(&self.mls, &mut c.group, change).map_err(err)?;
        let mut fields = built.fields(grants);
        if let Some(tree) = built.tree.clone() {
            // M§6.4 (spec-gap 209): the Welcome left its tree out; the deposit names the blob the host uploads
            match self.tree_blob(tree) {
                Ok(blob) => fields["ratchet_tree_blob"] = blob,
                Err(e) => {
                    if let Some(c) = self.convs.get_mut(gid) {
                        let _ = c.group.clear_pending_commit(self.mls.provider().storage());
                    }
                    return Err(e);
                }
            }
        }
        if let Some(w) = &built.welcome {
            // M§14.2 (spec-gap 208): the proof of who made this Welcome, which the hub forwards with it
            let hub = self.convs.get(gid).map(|c| c.hub.0.clone()).unwrap_or_default();
            fields["origin"] = json!(dsip_messaging::welcome_origin::sign(&self.keys.device, vec![self.keys.delegation.clone()], &self.keys.identity, &hub, gid, w, now));
        }
        let frame = self.hub_deposit(gid, "handshake", fields.clone(), now);
        let id = Envelope::from_frame(&frame).ok().and_then(|e| wire::payload_of(&e)).map(|p| s_of(&p["id"])).unwrap_or_default();
        self.pending.insert(id, Pending::Commit { gid: gid.to_string(), op: Some(op.clone()), fields });
        Ok(frame)
    }

    /// Whether a conversation is recorded and by whom, from its members' leaves (C§5, the pinned `conversation`
    /// check), with the recorders accepted: this identity's own (C§5: they need none) and those its devices accepted
    /// for this conversation. `pending` lists the recorders still to accept: a new one asks again.
    fn recording_of(&self, leaves: &[dsip_messaging::mls_wire::LeafIdentity], conversation: &str) -> Value {
        recording::state(leaves, &self.keys.identity, self.recording_accepted.get(conversation).unwrap_or(&BTreeSet::new()))
    }

    /// C§5: a conversation that became recorded by a new recorder device, or is no longer recorded, since it was last
    /// shown: `{ui: "recording", group, conversation, new: [{device, subject, own}], ended, may_send}`. A recorder
    /// device itself renders nothing; nor does the personal group, which a recorder never joins.
    fn recording_changes(&mut self, now: i64) -> Vec<Event> {
        let mut out = vec![];
        if self.recorder {
            return out;
        }
        self.recording_seen.retain(|g, _| self.convs.contains_key(g));
        let gids: Vec<String> = self.convs.iter().filter(|(_, c)| c.kind != "personal").map(|(g, _)| g.clone()).collect();
        for gid in gids {
            let conversation = self.convs.get(&gid).map(|c| c.conversation.clone()).unwrap_or_default();
            let st = self.recording_of(&self.leaves_of(&gid, now), &conversation);
            let recorders: Vec<&Value> = st["recorders"].as_array().into_iter().flatten().collect();
            let devices: BTreeSet<String> = recorders.iter().filter_map(|r| r["device"].as_str().map(String::from)).collect();
            let before = self.recording_seen.get(&gid).cloned().unwrap_or_default();
            if devices == before {
                continue;
            }
            let new: Vec<NewRecorder> = recorders.iter().filter(|r| r["device"].as_str().is_some_and(|d| !before.contains(d)))
                .map(|r| NewRecorder { device: r["device"].clone(), subject: r["subject"].clone(), own: r["subject"] == json!(self.keys.identity) }).collect();
            out.push(Ui::Recording { group: gid.clone(), conversation, new, ended: devices.is_empty(), may_send: st["may_send"].clone() }.into());
            self.recording_seen.insert(gid, devices);
        }
        out
    }

    /// The members' leaves of a group this device is in, authenticated at `now` (M§6.2).
    fn leaves_of(&self, gid: &str, now: i64) -> Vec<dsip_messaging::mls_wire::LeafIdentity> {
        let ctx = Context::new(now, &self.resolver).with_delegation_lifetime(self.delegation_lifetime);
        self.convs.get(gid).map(|c| c.group.members().filter_map(|m| member_identity(&c.group, m.index, &ctx).ok()).collect()).unwrap_or_default()
    }

    /// Content may go to `gid` (C§5): this device is not a recorder, which never speaks, and every recorder in the
    /// conversation is accepted.
    fn may_send_content(&self, gid: &str, now: i64) -> Result<(), Error> {
        if self.recorder && !self.recorder_sends {
            return Err(Error::from("this device is a recorder: it never sends content (C§5)"));
        }
        if self.leaving.contains(gid) {
            return Err(Error::from("this identity has left the conversation (M§7.3)"));
        }
        let conversation = self.convs.get(gid).map(|c| c.conversation.clone()).ok_or_else(|| Error::from("not a member of that group"))?;
        if self.recording_of(&self.leaves_of(gid, now), &conversation)["may_send"] != json!(true) {
            return Err(Error::from("this conversation is recorded and a recorder is not accepted: no content is sent (C§5)"));
        }
        Ok(())
    }

    /// Encrypt an application object and deposit it; pending until accepted (M§9.2).
    fn send_object(&mut self, gid: &str, obj: &Value, now: i64) -> Result<String, Error> {
        self.send_item(gid, obj, now).map(|(_, frame)| frame)
    }

    /// This identity sent content in `gid`: in a direct conversation, its user has dealt with the peer (M§5.7).
    fn content_sent(&mut self, gid: &str) {
        if let Some(peer) = self.convs.get(gid).filter(|c| c.kind == "direct").and_then(|c| c.peer.clone()) {
            self.held.dealt_with(&peer);
        }
    }

    /// As [`Messenger::send_object`], with the outbox item id the object went out under (`None`: kept for a
    /// successor, M§9.4).
    fn send_item(&mut self, gid: &str, obj: &Value, now: i64) -> Result<(Option<String>, String), Error> {
        let (provider, signer) = (self.mls.provider(), self.mls.signer());
        let c = self.convs.get_mut(gid).ok_or_else(|| Error::from("not a member of that group"))?;
        let bytes = c.group.create_message(provider, &signer, &serde_json::to_vec(obj).map_err(err)?)
            .map_err(|e| err(format!("{e:?}")))?.tls_serialize_detached().map_err(|e| err(format!("{e:?}")))?;
        let mut item = json!({"id": self.fresh_id(now), "mls": b64(&bytes), "obj": obj});
        if let Some(b) = obj.get("blob") {
            // M§8.4 rule 4: the deposit's manifest names the blob without its key
            item["blobs"] = json!([{"uri": b["uri"], "sha256": b["sha256"], "size": b["size"]}]);
        }
        let queued = match self.outbox.deposit(gid, item.clone()) {
            Deposit::Abandoned => {
                // M§9.4: the dead group takes no more content; it goes to the successor once there is one
                self.handover.entry(gid.to_string()).or_default().push(obj.clone());
                return Ok((None, String::new()));
            }
            Deposit::Queued => true,
            Deposit::Send => false,
        };
        if obj["object"] == "content" {
            self.content_sent(gid);
            // shown at once as ours; its seq is filled in by the hub's accepted (M§8.5)
            let key = history::object_key(obj);
            self.shown.insert(key.clone());
            self.messages.push(json!({"group": gid, "key": key, "sender": self.keys.identity, "sender_device": self.keys.device.did(),
                "object": obj, "seq": null, "mine": true, "item": item["id"]}));
        }
        let id = Some(s_of(&item["id"]));
        if queued {
            return Ok((id, String::new())); // M§9.4: queued behind the pending head while the hub is down
        }
        Ok((id, self.deposit_item(gid, &item, now)))
    }

    /// The deposit of a pending item, under a fresh envelope but the same item id and bytes (M§9.3).
    fn deposit_item(&mut self, gid: &str, item: &Value, now: i64) -> String {
        let mut fields = json!({"mls": item["mls"]});
        if let Some(b) = item.get("blobs") {
            fields["blobs"] = b.clone();
        }
        let frame = self.hub_deposit(gid, "application", fields, now);
        let id = Envelope::from_frame(&frame).ok().and_then(|e| wire::payload_of(&e)).map(|p| s_of(&p["id"])).unwrap_or_default();
        self.pending.watch(id.clone(), now);
        self.pending.insert(id, Pending::Application { gid: gid.to_string(), item: s_of(&item["id"]) });
        frame
    }

    /// The hub or mailbox accepted a deposit of ours (M§5.3).
    fn accepted(&mut self, p: &Value, from: &str, now: i64) -> Vec<Event> {
        let mut out = vec![];
        let id = s_of(&p["in_reply_to"]);
        if let Some(Pending::Commit { gid, op: Some(Op::Rejoin), .. }) = self.pending.get(&id) {
            // M§6.8 (2.0, spec-gap 220): the join is complete when the hub the reference names answers `accepted`; an
            // `accepted` from anywhere else completes nothing, and the commit stays unanswered
            if self.joining.get(gid).is_none_or(|j| j.hub.0 != from) {
                out.push(Event::Drop { drop: format!("accepted for the join of {gid} from {from}, not the group's hub") });
                return out;
            }
        }
        let Some((pending, hub)) = self.pending.answer(&id) else { return out };
        if let (Some(gid), Some(hub)) = (pending.gid(), hub) {
            if let Some(a) = self.arrivals.get_mut(gid) {
                a.set_now(now);
                a.answer(&hub, None); // M§7.4 (spec-gap 129): an accepted shows the new hub hosts the group
            }
        }
        match pending {
            Pending::Proposal { gid } => {
                if let Some(seq) = p["seq"].as_i64() {
                    self.resume.sent(&gid, seq);
                    self.gap_of_from(&gid, seq, now).step(&json!({"item": {"seq": seq, "class": "handshake"}}));
                }
                out.push(Ui::LeaveProposed { group: gid, seq: p["seq"].as_i64() }.into());
            }
            Pending::Commit { gid, op: Some(Op::Rejoin), .. } => {
                // M§6.8 (2.0, spec-gap 220): the join is complete. The joined state, kept apart until now, replaces
                // what this device held for the group
                let Some(j) = self.joining.remove(&gid) else { return out };
                let group_id = dsip_core::b64::decode(&gid).unwrap_or_default();
                let adopted = MlsGroup::load(j.store.storage(), &GroupId::from_slice(&group_id)).map_err(|e| format!("{e:?}"))
                    .and_then(|g| g.ok_or_else(|| "the joined state is not stored".to_string()))
                    .and_then(|g| self.mls.provider().atomically(|| dsip_mls::adopt_group(&j.store, self.mls.provider(), &g)).map_err(|e| e.0));
                let group = match adopted {
                    Ok(g) => g,
                    Err(e) => {
                        // the store rolled back: what was held is loaded again, and the join is not made
                        if let (Some(c), Ok(Some(g))) = (self.convs.get_mut(&gid), self.mls.load_group(&group_id)) {
                            c.group = g;
                        }
                        self.retries.remove(&gid);
                        self.rejoin_held.remove(&gid);
                        out.push(Event::Error { error: format!("external join: {e}"), group: Some(gid), reason: None, detail: None });
                        return out;
                    }
                };
                let conv: Value = conversation_extension(&group).and_then(|b| dsip_mls::conversation_value(&b)).unwrap_or(Value::Null);
                let (epoch, kind, conversation) = (group.epoch().as_u64(), s_of(&conv["kind"]), s_of(&conv["conversation"]));
                self.convs.insert(gid.clone(), Conv {
                    group, conversation: conversation.clone(), kind: kind.clone(), hub: j.hub.clone(), peer: None, receipts: self.new_receipts(now),
                    joined_epoch: epoch,
                });
                let members = self.member_identities(&gid, now);
                if kind == "direct" {
                    let peer = members.iter().find(|m| **m != self.keys.identity).cloned();
                    if let Some(c) = self.convs.get_mut(&gid) {
                        c.peer = peer;
                    }
                }
                if kind == "personal" {
                    self.personal = Some(gid.clone());
                    self.renewals.joined_here();
                }
                self.history.joined(&gid, epoch);
                if let Some(seq) = p["seq"].as_i64() {
                    self.resume.sent(&gid, seq);
                    self.gap_of_from(&gid, seq, now).step(&json!({"item": {"seq": seq, "class": "handshake"}}));
                }
                self.retries.remove(&gid);
                self.rejoin_held.remove(&gid);
                let env = self.config_env(json!({"subject": self.keys.identity, "groups": [{"group": gid, "state": "joined"}]}), now);
                out.push(Event::send(env.frame()));
                out.push(Ui::Joined { group: gid.clone(), conversation: json!(conversation), kind: kind.clone(), members, epoch, external: Some(true),
                    seq: Some(p["seq"].as_i64()), successor_of: None }.into());
                if !(j.added.is_empty() && j.removed.is_empty()) {
                    // M§6.8, M§7.3: the identities that came and went while this device was away, rendered as it would
                    // have rendered their commits; who committed them is not known here
                    let entry = json!({"seq": p["seq"].as_i64(), "epoch": epoch, "by": "", "added": j.added, "removed": j.removed, "left": [], "at_join": true});
                    self.roster_log.entry(gid.clone()).or_default().push(entry);
                    out.push(Ui::Roster { group: gid.clone(), seq: p["seq"].as_i64(), epoch, by: String::new(), added: j.added.clone(),
                        removed: j.removed.clone(), left: vec![], at_join: true }.into());
                }
                // M§6.5 rule 6: the hub gets the GroupInfo of the new epoch
                if let Ok(f) = self.group_info_frame(&gid, now) {
                    let id = Envelope::from_frame(&f).ok().and_then(|e| wire::payload_of(&e)).map(|p| s_of(&p["id"])).unwrap_or_default();
                    self.pending.insert(id, Pending::GroupInfo { gid: gid.clone(), then: None });
                    out.push(Event::send(f));
                }
                // M§6.8: a device tells its siblings of a group it joined
                out.extend(self.send_group_record(&gid, now));
                out.extend(self.replay(&gid, j.items, now));
            }
            Pending::Commit { gid, op, .. } => {
                let before_ids = self.roster_of(&gid);
                let known_before = self.known_of(&gid);
                let left: Vec<String> = match &op {
                    Some(Op::Leave { identity }) => vec![identity.clone()],
                    _ => vec![],
                };
                if let Some(c) = self.convs.get_mut(&gid) {
                    let leaves = crate::epoch_leaves(&c.group);
                    let joining = dsip_mls::pending_adds(&c.group);
                    if let Err(e) = c.group.merge_pending_commit(self.mls.provider()) {
                        out.push(Event::error(format!("merge commit: {e:?}")));
                        return out;
                    }
                    // M§6.5 rule 3 (2.0, spec-gap 223): the leaves this commit replaced, for the messages of that epoch
                    if let Err(e) = self.mls.provider().put(&previous_leaves_key(&gid), &leaves) {
                        out.push(Event::error(format!("keeping the leaves of epoch {}: {e}", leaves["epoch"])));
                    }
                    let epoch = c.group.epoch().as_u64();
                    if self.personal.as_deref() == Some(gid.as_str()) {
                        joining.iter().for_each(|d| self.renewals.joined(d, epoch));
                    }
                    let (added, device) = match &op { Some(Op::Add { peer, device, .. }) => (Some(peer.clone()), device.clone()), _ => (None, None) };
                    out.push(Ui::Committed { group: gid.clone(), epoch, seq: p["seq"].as_i64(), added, device,
                        personal: self.personal.as_deref() == Some(gid.as_str()), op: op.as_ref().map(Op::describe) }.into());
                }
                if let Some(epoch) = self.convs.get(&gid).map(|c| c.group.epoch().as_u64()) {
                    let me = self.keys.identity.clone();
                    out.extend(self.log_roster(&gid, (p["seq"].as_i64(), epoch), &me, &before_ids, &left));
                }
                if let Some(seq) = p["seq"].as_i64() {
                    self.resume.sent(&gid, seq);
                    self.gap_of_from(&gid, seq, now).step(&json!({"item": {"seq": seq, "class": "handshake"}}));
                }
                self.retries.remove(&gid);
                self.unknown_at.remove(&gid);
                // M§7.4: the committer's mailbox follows on `accepted`, and the new hub is bootstrapped by the GroupInfo
                // carrying the seq the old hub gave the moving commit
                let mut handover_seq = None;
                if let (Some(Op::MoveHub { hub }), Some(seq), Some(epoch)) = (&op, p["seq"].as_i64(), self.convs.get(&gid).map(|c| c.group.epoch().as_u64())) {
                    let me = self.keys.identity.clone();
                    out.extend(self.hub_moved(&gid, hub, (seq, epoch), &me, now));
                    handover_seq = Some(seq);
                }
                out.extend(self.flush_handover(&gid, now)); // M§9.4: the successor holds its members: the pending items go in
                if let Some(Op::RemoveDevice { rotate: true, .. }) = &op {
                    // M§12.4: the new archive key goes out in the epoch the removed device is no longer in
                    out.extend(self.new_archive_key(&gid, now));
                    out.extend(self.share_key_agreement(now));
                    out.extend(self.records_after_removal(now));
                }
                // M§6.8 (2.0, spec-gap 220): a record when the commit changed the group's roster or hub; and one for
                // every group, in the first epoch after this device added one to the personal group
                out.extend(self.record_after_commit(&gid, known_before, now));
                if self.personal.as_deref() == Some(gid.as_str()) && matches!(&op, Some(Op::Add { device: Some(_), .. })) {
                    out.extend(self.send_group_records(now));
                }
                match self.group_info_frame_at(&gid, handover_seq, now) {
                    Ok(f) => {
                        let id = Envelope::from_frame(&f).ok().and_then(|e| wire::payload_of(&e)).map(|p| s_of(&p["id"])).unwrap_or_default();
                        // M§7.2 (spec-gap 212): what this commit could not carry is added once the hub holds this epoch
                        let then = self.adds_waiting.remove(&gid);
                        self.pending.insert(id, Pending::GroupInfo { gid, then });
                        out.push(Event::send(f));
                    }
                    // the group was left while this commit was on its way (a successor that lost, M§7.5): nothing follows
                    Err(_) if !self.convs.contains_key(&gid) => {}
                    Err(e) => out.push(Event::error(e.0)),
                }
            }
            Pending::GroupInfo { gid, then } => out.extend(self.group_info_answered(gid, then, now)),
            Pending::Application { gid, item } => {
                let obj = self.outbox.item(&gid, &item).map(|i| i["obj"].clone());
                let after_outage = self.outbox.item(&gid, &item).is_some_and(|i| i["forwarded"] == json!(true));
                self.outbox.remove(&gid, &item);
                if let (Some(obj), Some(seq)) = (obj, p["seq"].as_i64()) {
                    // M§10.2: our own content enters the receipts machine at its hub seq, so receipts for it are booked
                    let emissions = self.convs.get_mut(&gid).map(|c| c.receipts.own(now, seq, &obj)).unwrap_or_default();
                    out.extend(self.receipt_sends(&gid, emissions, now));
                    // M§12.2: our own content is archived under the seq of its accepted (spec-gap 51); our read watermark
                    // (spec-gap 68) and call events (spec-gap 63) too, as state for a device added later
                    let decisions = self.history.sent(&gid, seq, &history::object_key(&obj), &obj);
                    let (me, dev) = (self.keys.identity.clone(), self.keys.device.did());
                    out.extend(self.archive_requests(&gid, &decisions, &obj, &me, &dev, seq, now));
                }
                if let Some(seq) = p["seq"].as_i64() {
                    // spec-gap 47: our own copy is processed by its accepted seq
                    self.resume.sent(&gid, seq);
                    self.gap_of_from(&gid, seq, now).step(&json!({"item": {"seq": seq, "class": "application"}}));
                    for m in self.messages.iter_mut().filter(|m| m["item"] == item) {
                        m["seq"] = json!(seq);
                    }
                }
                out.push(Ui::Sent { group: gid.clone(), item: item.clone(), seq: p["seq"].as_i64(), duplicate: p["duplicate"].as_bool(), after_outage }.into());
                // M§9.4: an accepted ends an outage and flushes the queue in order
                let ems = self.outbox.answered(&gid, &item, None);
                if ems.iter().any(|e| e.get("forward").is_some()) {
                    out.push(Ui::HubBack { group: gid.clone() }.into());
                }
                out.extend(self.outage_emissions(&gid, ems, now));
            }
            Pending::PersonalReady { .. } => {}
            Pending::KeyPackages { count } => out.push(Ui::KeyPackagesUploaded { count }.into()),
            Pending::Config { .. } => {}
            Pending::HeldGrants { told } => {
                self.held.accepted(told, &self.blocked);
                out.extend(self.list_held_grants(now)); // M§5.7: at most 256 a message, one at a time
            }
            Pending::Archive { .. } => out.push(Ui::Archived { duplicate: p["duplicate"].as_bool() }.into()),
        }
        out
    }

    /// The hub or mailbox refused a deposit of ours (M§16): a commit as `CommitRetry` decides (spec-gap 58).
    fn refused(&mut self, p: &Value, now: i64) -> Vec<Event> {
        let mut out = vec![];
        let reason = s_of(&p["reason"]);
        let id = s_of(&p["in_reply_to"]);
        // Impl: a mailbox names no request when it refuses a message's shape, which it does of a list of held grants when
        // it is from before `grants_held` and `dropped_contacts`. While such a list waits, that refusal is taken as its answer.
        if id.is_empty() && p["detail"] == "schema-invalid" {
            let list = self.pending.iter().find_map(|(id, p)| match p {
                Pending::HeldGrants { told } => Some((id.clone(), told.clone())),
                _ => None,
            });
            if let Some((id, told)) = list {
                self.pending.remove(&id);
                out.push(self.held_grants_refused(&told, "schema-invalid", now));
                return out;
            }
        }
        let Some((pending, hub)) = self.pending.answer(&id) else {
            // not an answer to a deposit of ours (a sync's, or none): the mailbox's reason and detail as they came
            out.push(Event::Error { error: format!("{reason} {}", p["detail"]), group: None, reason: Some(p["reason"].clone()), detail: Some(p["detail"].clone()) });
            return out;
        };
        if matches!(pending, Pending::Commit { .. } | Pending::Application { .. }) {
            let gid = pending.gid().unwrap_or_default().to_string();
            let ems = match (self.arrivals.get_mut(&gid), &hub) {
                (Some(a), Some(hub)) => {
                    a.set_now(now);
                    a.answer(hub, Some(&reason))
                }
                _ => vec![],
            };
            if let Some(d) = ems.iter().find_map(|e| e["retry_in"].as_i64()) {
                // M§7.4 (spec-gap 129): the hub the group moved to is not set up yet: the same deposit again later
                self.pending.defer(pending, now + d);
                out.push(Ui::HubArriving { group: gid, in_s: d }.into());
                return out;
            }
            if ems.iter().any(|e| e.get("expired").is_some()) {
                out.push(Ui::HubArrivalExpired { group: gid }.into());
            }
        }
        match pending {
            Pending::Commit { gid, op, .. } => {
                let mut retry = self.retries.remove(&gid).map(|(r, _)| r).unwrap_or_default();
                if let Answer::Discard { surface } = retry.answer(Some(&reason)) {
                    if matches!(op, Some(Op::Rejoin)) {
                        // M§6.8: the joined state from a GroupInfo that was not the latest is discarded; what this
                        // device held for the group stays (2.0, spec-gap 220)
                        if let Some(j) = self.joining.remove(&gid) {
                            out.extend(self.replay(&gid, j.items, now));
                        }
                    } else if let Some(c) = self.convs.get_mut(&gid) {
                        let _ = c.group.clear_pending_commit(self.mls.provider().storage());
                    }
                    if let Some(r) = surface {
                        self.rejoin_held.remove(&gid);
                        self.adds_waiting.remove(&gid); // the adds that waited behind it are not made either
                        out.push(Event::refused(format!("commit in {gid}: {r}")));
                    } else {
                        if reason == "mailbox.unknown-group" {
                            // M§7.4: the group may have moved; the sync shows whether it did
                            if let Some(c) = self.convs.get(&gid) {
                                self.unknown_at.insert(gid.clone(), c.hub.0.clone());
                            }
                        }
                        let epoch = self.convs.get(&gid).map(|c| c.group.epoch().as_u64());
                        out.push(Ui::Conflict { group: gid.clone(), reason: reason.clone(), epoch, op: op.as_ref().map(Op::describe) }.into());
                        if let Some(op) = op.clone() {
                            self.retries.insert(gid.clone(), (retry.clone(), op));
                        }
                        out.push(Event::Sync { sync: true });
                    }
                }
            }
            // M§6.5 rule 1 (2.0, spec-gap 221): the hub takes a GroupInfo only of its own epoch. A commit of another
            // member was ordered before this one arrived: that member sends the GroupInfo of the newer epoch, and what
            // was to follow this one goes on
            Pending::GroupInfo { gid, then } if reason == "mailbox.stale-epoch" && self.convs.contains_key(&gid) => {
                out.extend(self.group_info_answered(gid, then, now))
            }
            Pending::GroupInfo { gid, .. } => out.push(Event::refused(format!("group-info for {gid}: {reason}"))),
            // M§7.3: a refused proposal (a stale epoch) is proposed again at the next epoch
            Pending::Proposal { gid } => out.push(Ui::LeaveProposalRefused { group: gid, reason }.into()),
            Pending::Application { gid, item } if reason == "mailbox.unknown-group" && self.convs.contains_key(&gid) => {
                // M§7.4 "A member that missed the move": sync; re-encrypted and re-sent to the new hub if the group moved
                let hub = self.convs.get(&gid).map(|c| c.hub.0.clone()).unwrap_or_default();
                self.unknown_at.insert(gid.clone(), hub);
                self.moved_items.entry(gid.clone()).or_default().push(item.clone());
                out.push(Ui::MovedCheck { group: gid, item }.into());
                out.push(Event::Sync { sync: true });
            }
            Pending::Application { gid, item } => {
                let down = is_outage(&reason);
                if !down {
                    // M§9.4: unreachable keeps it pending; any other refusal is final
                    if let Some(obj) = self.outbox.item(&gid, &item).map(|i| i["obj"].clone()) {
                        self.object_refused(&obj, now);
                    }
                    self.outbox.remove(&gid, &item);
                    self.messages.retain(|m| m["item"] != item);
                    self.outbox.answered(&gid, &item, Some(&reason));
                } else {
                    out.extend(self.hub_unreachable(&gid, &item, false, now));
                }
                out.push(Event::Refused { refused: format!("message {item}: {reason}"), group: Some(gid), item: Some(item), pending: Some(down) });
            }
            Pending::PersonalReady { .. } => {}
            Pending::KeyPackages { .. } => out.push(Event::refused(format!("key packages: {reason}"))),
            Pending::Config { .. } => out.push(Event::refused(format!("mailbox-config: {reason}"))),
            Pending::HeldGrants { told } => out.push(self.held_grants_refused(&told, &reason, now)),
            Pending::Archive { .. } => out.push(Event::refused(format!("archive record: {reason}"))),
        }
        out
    }

    /// After a sync caught up: re-propose membership changes that lost a conflict and are still needed (M§6.5).
    fn after_sync(&mut self, now: i64) -> Vec<Event> {
        let mut out = vec![];
        for gid in self.retries.keys().cloned().collect::<Vec<_>>() {
            let (mut retry, op) = self.retries.remove(&gid).expect("present");
            let needed = match &op {
                // M§6.8: still needed while this device is not in the group, or holds a state that fell behind it
                Op::Rejoin => !self.convs.contains_key(&gid) || self.rejoin_held.contains(&gid),
                // M§7.3: the proposals lapsed with the epoch the conflict moved past; the leaver proposes again
                Op::Leave { .. } => false,
                // M§7.3: still needed while any leaf of the identity remains
                Op::Remove { identity } => self.roster_of(&gid).contains(identity),
                // M§7.4: still needed while the group is hubbed elsewhere
                Op::MoveHub { hub } => self.convs.get(&gid).is_some_and(|c| c.hub.0 != s_of(&hub["did"])),
                // fresh key material is always still wanted
                Op::Update => true,
                // M§12.4: still needed while a leaf names the device
                Op::RemoveDevice { device, .. } => self.convs.get(&gid).is_some_and(|c| !commits::device_leaves(&c.group, device).is_empty()),
                Op::Add { peer, device, .. } => {
                    let ctx = self.ctx(now);
                    self.convs.get(&gid).is_some_and(|c| commits::add_needed(&c.group, &ctx, peer, device.as_deref()))
                }
            };
            let moved = self.hub_moved_since(&gid);
            match retry.synced(needed, moved) {
                Synced::Done => out.push(Ui::NoLongerNeeded { group: gid.clone(), op: op.describe() }.into()),
                Synced::Surface(r) => out.push(Event::refused(format!("commit in {gid}: {r}"))),
                Synced::Repropose(attempt) if matches!(op, Op::Rejoin) => {
                    // M§6.8: joined again from the newer GroupInfo, checked as the first was
                    self.retries.insert(gid.clone(), (retry.clone(), op.clone()));
                    let started = self.start_join(&gid, now);
                    if self.retries.contains_key(&gid) {
                        let epoch = self.convs.get(&gid).map(|c| c.group.epoch().as_u64());
                        out.push(Ui::Repropose { group: gid.clone(), op: op.describe(), attempt, epoch }.into());
                    }
                    out.extend(started);
                }
                Synced::Repropose(attempt) => match self.propose(&gid, &op, now) {
                    Ok(f) => {
                        self.retries.insert(gid.clone(), (retry.clone(), op.clone()));
                        let epoch = self.convs.get(&gid).map(|c| c.group.epoch().as_u64());
                        out.push(Ui::Repropose { group: gid.clone(), op: op.describe(), attempt, epoch }.into());
                        out.push(Event::send(f));
                    }
                    Err(e) => out.push(Event::refused(e.0)),
                },
            }
        }
        for (gid, items) in std::mem::take(&mut self.moved_items) {
            let moved = self.hub_moved_since(&gid);
            for item in items {
                if moved {
                    // M§7.4: re-encrypted at the current epoch and re-sent to the new hub
                    match self.reencrypt_item(&gid, &item, now) {
                        Some(f) => out.push(Event::send(f)),
                        None => out.push(Event::Refused { refused: format!("message {item}: no longer in the outbox"), group: Some(gid.clone()), item: Some(item), pending: None }),
                    }
                } else {
                    // spec-gap 60: no move, so mailbox.unknown-group is final
                    if let Some(obj) = self.outbox.item(&gid, &item).map(|i| i["obj"].clone()) {
                        self.object_refused(&obj, now);
                    }
                    self.outbox.remove(&gid, &item);
                    self.messages.retain(|m| m["item"] != item);
                    out.push(Event::Refused { refused: format!("message {item}: mailbox.unknown-group"), group: Some(gid.clone()), item: Some(item), pending: Some(false) });
                }
            }
        }
        let waiting: BTreeSet<String> = self.retries.keys().cloned().collect();
        self.unknown_at.retain(|g, _| waiting.contains(g));
        out
    }

    /// Whether the group's hub is no longer the one that answered `mailbox.unknown-group` (M§7.4, spec-gap 60).
    fn hub_moved_since(&self, gid: &str) -> bool {
        match (self.unknown_at.get(gid), self.convs.get(gid)) {
            (Some(at), Some(c)) => c.hub.0 != *at,
            _ => false,
        }
    }

    /// An outbox item encrypted afresh at the group's current epoch and deposited to its current hub (M§7.4).
    fn reencrypt_item(&mut self, gid: &str, item_id: &str, now: i64) -> Option<String> {
        let obj = self.outbox.item(gid, item_id)?["obj"].clone();
        let (provider, signer) = (self.mls.provider(), self.mls.signer());
        let c = self.convs.get_mut(gid)?;
        let bytes = c.group.create_message(provider, &signer, &serde_json::to_vec(&obj).ok()?).ok()?.tls_serialize_detached().ok()?;
        let item = self.outbox.item_mut(gid, item_id)?;
        item["mls"] = json!(b64(&bytes));
        let item = item.clone();
        Some(self.deposit_item(gid, &item, now))
    }

    fn gap_of_from(&mut self, gid: &str, first_seq: i64, now: i64) -> &mut GapTracker {
        self.delivery().gap_of_from(gid, first_seq, now)
    }

    /// The delivery state inbound routing reads and writes (M§5.4).
    fn delivery(&mut self) -> Inbound<'_> {
        Inbound { resume: &mut self.resume, own: &self.own, gaps: &mut self.gaps, held_items: &mut self.held_items, gap_timeout: self.gap_timeout }
    }

    /// One `items[]` element (M§5.4): committed with the MLS change it caused (spec-gap 44).
    fn item(&mut self, item: &Value, now: i64) -> Result<Vec<Event>, MlsError> {
        let mut out = vec![];
        let class = s_of(&item["class"]);
        let gid = s_of(&item["group"]);
        let joined = self.convs.get(&gid).map(|c| c.joined_epoch);
        let mut tree = None;
        if matches!(class.as_str(), "welcome" | "handshake" | "application") && !self.resume.is_duplicate(item) {
            if let Some(j) = self.joining.get_mut(&gid).filter(|_| class != "welcome") {
                // M§6.8: an item of the epoch this device is joining at, come before the hub's answer to the join: kept
                // for the joined state, which is not this device's until the join is complete
                let bytes = unb64(&item["mls"]);
                let ahead = dsip_mls::message_header(&bytes).is_ok_and(|(_, epoch, _)| epoch >= j.epoch);
                if ahead && !self.own.contains(&digest(&bytes)) {
                    j.items.push(item.clone());
                    self.resume.commit(item, true);
                    out.push(Ui::Hold { class, seq: item["seq"].as_i64() }.into());
                    return Ok(out);
                }
            }
            if let Some(w) = self.tree_wait.get_mut(&gid) {
                // M§6.4: behind a welcome whose tree is being fetched; processed after it, in the order they came
                w.items.push(item.clone());
                self.resume.commit(item, true);
                out.push(Ui::Hold { class, seq: item["seq"].as_i64() }.into());
                return Ok(out);
            }
            if self.keep_waiting(&gid, item, now) {
                // M§6.2 (2.0, spec-gap 269): behind an item that needs a DID document; processed after it, in order
                self.resume.commit(item, true);
                out.push(Ui::Hold { class, seq: item["seq"].as_i64() }.into());
                return Ok(out);
            }
            if let Some(blob) = item.get("ratchet_tree_blob").filter(|b| class == "welcome" && b.is_object() && joined.is_none()) {
                let sha = s_of(&blob["sha256"]);
                tree = self.trees.get(&sha).filter(|t| blob["size"].as_u64() == Some(t.len() as u64)).cloned();
                // a sibling's welcome needs no tree: it is passed over as before (M§12.3 step 5)
                if tree.is_none() && self.mls.welcome_is_for_device(&unb64(&item["mls"])).unwrap_or(false) {
                    self.tree_wait.insert(gid.clone(), TreeWait { blob: blob.clone(), items: vec![item.clone()] });
                    self.resume.commit(item, true);
                    out.push(Ui::TreeWanted { group: gid, sha256: sha }.into());
                    return Ok(out);
                }
            }
        }
        // M§12.3: items from before this device joined are history; a group it is not in is skipped
        let route = self.delivery().route(item, joined.is_some(), |epoch| joined.is_some_and(|j| epoch < j), now);
        let (bytes, released) = match route {
            Route::Ephemeral => {
                out.extend(self.activity_in(item, now));
                return Ok(out);
            }
            Route::Other => return Ok(out),
            Route::Duplicate => {
                out.push(Ui::Duplicate { class, cursor: item["cursor"].as_str().map(String::from) }.into());
                return Ok(out);
            }
            Route::FirstContact => {
                out.extend(self.first_contact_in(item, now));
                self.resume.commit(item, false);
                return Ok(out);
            }
            Route::Archive => {
                out.extend(self.archive_in(item, now));
                self.resume.commit(item, false);
                return Ok(out);
            }
            Route::GroupInfo { group, mls } => {
                // M§5.4, M§6.4: a GroupInfo made without its tree names the blob, which an external join fetches
                match item.get("ratchet_tree_blob").filter(|b| b.is_object()) {
                    Some(b) => self.group_info_tree.insert(group.clone(), b.clone()),
                    None => self.group_info_tree.remove(&group),
                };
                self.group_info.insert(group.clone(), s_of(&mls));
                if self.left_behind.contains(&group) {
                    out.extend(self.follow_again(&group, now));
                }
                return Ok(out);
            }
            Route::Own { released } => {
                // our own deposit fanned back (M§6.5 rule 5), arriving before its accepted (spec-gap 47) or instead of it
                out.push(Ui::Own { class, seq: item["seq"].as_i64() }.into());
                out.extend(self.released(released, now)?);
                return Ok(out);
            }
            Route::PreJoin => {
                out.push(Ui::Prejoin { class, seq: item["seq"].as_i64() }.into());
                return Ok(out);
            }
            Route::Held => {
                // M§6.5 (spec-gap 69): a handshake beyond a seq gap, and anything after a held item, waits for the gap
                out.push(Ui::Hold { class, seq: item["seq"].as_i64() }.into());
                return Ok(out);
            }
            Route::Process { bytes, released, .. } => (bytes, released),
        };
        let before_ids = self.roster_of(&gid);
        let known_before = self.known_of(&gid);
        let result = {
            let judging = Judging { held: &self.resolver, given_up: &self.given_up };
            let ctx = Context::new(now, &judging).with_delegation_lifetime(self.delegation_lifetime);
            let me = self.keys.identity.clone();
            let device = self.keys.device.did();
            let mls = &self.mls;
            let kept = self.verified.retired();
            // M§6.5 rule 3 (2.0, spec-gap 223): the leaves as a commit in this item would replace them, and, for a
            // message of another epoch than the group's, the leaves kept of the epoch before
            let held = self.convs.get(&gid).filter(|_| class != "welcome");
            let leaves_now = held.filter(|_| class == "handshake").map(|c| crate::epoch_leaves(&c.group));
            let other_epoch = held.is_some_and(|c| dsip_mls::message_header(&bytes).is_ok_and(|(_, e, _)| e != c.group.epoch().as_u64()));
            let previous = if other_epoch { mls.provider().get(&previous_leaves_key(&gid)).ok().flatten() } else { None };
            let personal = self.personal.clone();
            let target = self.convs.get_mut(&gid).filter(|_| class != "welcome").map(|c| (&mut c.group, c.conversation.as_str(), c.kind.as_str()));
            let mut delivery = Inbound { resume: &mut self.resume, own: &self.own, gaps: &mut self.gaps, held_items: &mut self.held_items,
                                         gap_timeout: self.gap_timeout };
            // committed: the delivery state records the item with its MLS effect (the host saves both together)
            delivery.commit_processed(mls.provider(), item, || {
                let held = crate::Held { previous: previous.as_ref(), personal: personal.as_deref(), kept: Some(kept) };
                let outcome = process_in_epoch(mls, target, &class, &bytes, tree.as_deref(), held, &ctx, &me)?;
                if let (Outcome::Epoch { .. }, Some(leaves)) = (&outcome, &leaves_now) {
                    mls.provider().put(&previous_leaves_key(&gid), leaves)?; // written with the commit's MLS effect
                }
                if let Outcome::Object { sender_device, object, .. } = &outcome {
                    if renewals::is_for(object, &device) {
                        // M§12.3 (2.0, spec-gap 256): no second one is sent
                        mls.provider().put(renewals::RECEIVED_KEY, &json!({"from": sender_device, "delegation": object["delegation"]}))?;
                    }
                }
                Ok(outcome)
            })
        };
        let outcome = match result {
            Ok(o) => o,
            Err(e) if self.mls.provider().failed(&e) => return Err(e), // the store's failure, not the item's
            Err(e) => {
                // M§6.5 (2.0, spec-gap 261): a commit of the epoch this device is at, that it cannot process, is not one it
                // refuses: the group went on without it
                let ours = self.convs.get(&gid).map(|c| c.group.epoch().as_u64());
                let behind = class == "handshake" && dsip_mls::item_form(&bytes).is_some_and(|(_, what)| what == "commit")
                    && dsip_mls::message_header(&bytes).is_ok_and(|(_, epoch, _)| Some(epoch) == ours);
                // rolled back, and committed as handled (spec-gap 138): the in-memory group may be ahead of the store
                if let Some(c) = self.convs.get_mut(&gid) {
                    if let Some(g) = self.mls.load_group(&dsip_core::b64::decode(&gid).unwrap_or_default())? {
                        c.group = g;
                    }
                }
                out.push(Ui::Unprocessable { class, cursor: item["cursor"].as_str().map(String::from), why: e.0 }.into());
                if behind {
                    self.delivery().left_behind(&gid, item["seq"].as_i64().unwrap_or(0), now);
                    out.extend(self.follow_again(&gid, now));
                    return Ok(out);
                }
                out.extend(self.released(released, now)?);
                return Ok(out);
            }
        };
        match outcome {
            Outcome::Joined { members, group, conv, epoch, by } => {
                let joined = self.mls.load_group(&dsip_core::b64::decode(&group).unwrap_or_default())?.ok_or_else(|| MlsError("joined group not stored".into()))?;
                let kind = s_of(&conv["kind"]);
                let peer = members.iter().find(|m| **m != self.keys.identity).cloned();
                self.convs.insert(group.clone(), Conv {
                    group: joined, conversation: s_of(&conv["conversation"]), kind: kind.clone(),
                    hub: (s_of(&conv["hub"]["did"]), s_of(&conv["hub"]["uri"])), peer: if kind == "direct" { peer } else { None },
                    receipts: self.new_receipts(now), joined_epoch: epoch,
                });
                if kind == "personal" {
                    self.personal = Some(group.clone());
                    self.renewals.joined_here();
                }
                self.history.joined(&group, epoch);
                // M§6.6: confirm the pending registration
                let env = self.config_env(json!({"subject": self.keys.identity, "groups": [{"group": group, "state": "joined"}]}), now);
                out.push(Event::send(env.frame()));
                out.push(Ui::Joined { group: group.clone(), conversation: conv["conversation"].clone(), kind: kind.clone(), members, epoch,
                    external: None, seq: None, successor_of: Some(conv["successor_of"].clone()) }.into());
                if kind != "personal" && by != self.keys.identity {
                    // M§7.3: the joiner renders its own add, attributed to the identity whose commit added it
                    let me = self.keys.identity.clone();
                    out.push(self.roster_entry(&group, (item["seq"].as_i64(), epoch), &by, vec![me], vec![], vec![]));
                }
                if let Some(pred) = conv["successor_of"].as_str().map(String::from) {
                    out.extend(self.successor_welcome(&group, &pred, now));
                }
                // M§6.8 (2.0, spec-gap 220): a device tells its siblings of a group it joined
                out.extend(self.send_group_record(&group, now));
            }
            Outcome::Object { sender, sender_device, object } => out.extend(self.object_in(&gid, item, &sender, &sender_device, object, now)),
            Outcome::Unresolved(identities) => {
                // rolled back, so the in-memory group may be ahead of the store
                if let Some(c) = self.convs.get_mut(&gid) {
                    if let Some(g) = self.mls.load_group(&dsip_core::b64::decode(&gid).unwrap_or_default())? {
                        c.group = g;
                    }
                }
                let since = item["kept_at"].as_i64().unwrap_or(now);
                self.document_wait.insert(gid.clone(), DocumentWait { identities: identities.iter().cloned().collect(), since, items: vec![] });
                self.keep_waiting(&gid, item, now);
                for r in &released {
                    self.keep_waiting(&gid, r, now); // what its seq released from behind a gap comes after it
                }
                out.push(Ui::DocumentsWanted { group: gid, identities }.into());
                return Ok(out);
            }
            Outcome::Dropped(why) => out.push(Ui::Dropped { why }.into()),
            Outcome::Unauthenticated(what) => out.push(Ui::Unauthenticated { what }.into()),
            Outcome::RecorderContent { device, id } => out.push(Ui::RecorderContent { device, id }.into()),
            Outcome::NotForDevice => out.push(Ui::SiblingWelcome { cursor: item["cursor"].as_str().map(String::from) }.into()),
            Outcome::Epoch { epoch, by, added, removed, left, hub } => {
                if let Some(h) = hub {
                    // M§7.4: a device that processes the moving commit tells its mailbox
                    out.extend(self.hub_moved(&gid, &h, (item["seq"].as_i64().unwrap_or(0), epoch), &by, now));
                }
                out.extend(self.log_roster(&gid, (item["seq"].as_i64(), epoch), &by, &before_ids, &left));
                // M§6.8 (2.0, spec-gap 220): a record when the commit changed the group's roster or hub; and one for
                // every group, in the first epoch after this device saw a device join the personal group
                out.extend(self.record_after_commit(&gid, known_before, now));
                if self.personal.as_deref() == Some(gid.as_str()) && !added.is_empty() {
                    added.iter().filter_map(|a| a.rsplit_once('#')).for_each(|(_, device)| self.renewals.joined(device, epoch));
                    out.extend(self.send_group_records(now));
                } else if self.personal.as_deref() == Some(gid.as_str()) && !removed.is_empty() {
                    out.extend(self.records_after_removal(now));
                }
                out.push(Ui::Epoch { group: gid.clone(), epoch, by, added, removed }.into());
                if self.leaving.contains(&gid) {
                    // M§7.3: a proposal lapses with its epoch; still a member, the leave is proposed again
                    out.extend(self.propose_leave(&gid, now));
                }
            }
            Outcome::Removed { by, remaining } => {
                let was_leaving = self.leaving.remove(&gid);
                // spec-gap 127: a member may add this identity back with a new welcome; its seq gaps here start afresh
                self.delivery().removed(&gid);
                let mut c = self.convs.remove(&gid);
                if let Some(c) = c.as_mut() {
                    // spec-gap 127: the group's MLS state goes too, so a welcome back into the same group id can be joined
                    let _ = c.group.delete(self.mls.provider().storage());
                }
                if self.personal.as_deref() == Some(gid.as_str()) {
                    self.personal = None;
                }
                let kind = c.as_ref().map(|c| c.kind.clone());
                out.push(Ui::Removed { group: gid.clone(), by, conversation: c.map(|c| c.conversation), kind, left: was_leaving }.into());
                let decision = registration_on_removal(&json!({"me": self.keys.identity, "remaining_identities": remaining}));
                if decision["left"] == json!(true) {
                    self.group_records.remove(&gid); // the identity is no longer in the group: nothing to join from
                    let env = self.config_env(json!({"subject": self.keys.identity, "groups": [{"group": gid, "state": "left"}]}), now);
                    out.push(Event::send(env.frame()));
                }
            }
            Outcome::Proposal { proposer, removes, others, roster } => {
                let d = dsip_messaging::checks::leave_proposals(&json!({"me": self.keys.identity, "proposer": proposer, "removes": removes,
                    "others": others, "roster": roster}));
                let who = s_of(&proposer["identity"]);
                match d["action"].as_str() {
                    Some("commit") => match self.propose(&gid, &Op::Leave { identity: who.clone() }, now) {
                        Ok(f) => {
                            out.push(Event::send(f));
                            out.push(Ui::LeaveCommitting { group: gid.clone(), identity: who }.into());
                        }
                        Err(e) => out.push(Event::error(format!("committing the leave of {who}: {}", e.0))),
                    },
                    Some("left") => {
                        // a sibling device left for this identity: nothing more is sent; the commit removing us follows
                        self.leaving.insert(gid.clone());
                        out.push(Ui::Left { group: gid.clone(), by_device: proposer["device"].clone() }.into());
                    }
                    _ => out.push(Ui::LeaveProposals { group: gid.clone(), identity: who, decision: d }.into()),
                }
            }
            Outcome::Nothing => {}
        }
        out.extend(self.released(released, now)?);
        Ok(out)
    }

    /// The gap filled: what was held behind it is processed now, in seq order (M§6.5, spec-gap 69).
    fn released(&mut self, released: Vec<Value>, now: i64) -> Result<Vec<Event>, MlsError> {
        let mut out = vec![];
        for held in released {
            out.push(Ui::Released { class: held["class"].clone(), seq: held["seq"].clone() }.into());
            out.extend(self.item(&held, now)?);
        }
        Ok(out)
    }

    /// A decrypted application object, already committed (M§8.1).
    fn object_in(&mut self, gid: &str, item: &Value, sender: &str, sender_device: &str, object: Value, now: i64) -> Vec<Event> {
        let mut out = vec![];
        let seq = item["seq"].as_i64().unwrap_or(0);
        match object["object"].as_str() {
            Some("archive-key") => {
                let akid = s_of(&object["akid"]);
                let created = object["created_at"].as_i64().unwrap_or(0);
                let arrival = archive::take_key(&mut self.archive_keys, &akid, unb64(&object["key"]), created);
                let fresh = arrival == archive::KeyArrival::Fresh;
                if arrival == archive::KeyArrival::Conflict {
                    out.push(Ui::Dropped { why: format!("archive-key {akid} from {sender_device}: another key under an akid already held; the first is kept (spec-gap 140)") }.into());
                }
                // M§12.3 step 5 (spec-gap 51): records kept for this key open now
                // what the machine held for this key is released from held_archive below
                let _ = self.history.archive_key(&akid, created);
                let release: Vec<String> = self.held_archive.iter().filter(|(_, h)| h["akid"] == json!(akid)).map(|(c, _)| c.clone()).collect();
                for c in release {
                    if let Some(h) = self.held_archive.remove(&c) {
                        out.extend(self.open_archive(&h, now));
                    }
                }
                out.push(Ui::ArchiveKey { akid, from: sender.to_string(), fresh }.into());
            }
            // M§12.4 "Receiving" (2.0, spec-gap 251): taken from the personal group, and there from this identity's own
            // devices only (M§7.1)
            Some("key-agreement-key") if self.personal.as_deref() == Some(gid) && sender == self.keys.identity => {
                match self.key_agreement_in(&object, now) {
                    Ok(current) => {
                        let due = self.key_agreement.as_ref().is_some_and(|k| k.is_due(now));
                        out.push(Ui::KeyAgreementKey { from_device: sender_device.to_string(), current, due }.into());
                    }
                    Err(why) => out.push(Ui::Dropped { why: format!("key-agreement-key from {sender_device}: {why}") }.into()),
                }
            }
            // M§12.3 "Receiving" (2.0, spec-gap 256): taken from the personal group only
            Some("delegation-renewal") if self.personal.as_deref() == Some(gid) && sender == self.keys.identity => {
                let epoch = dsip_mls::message_header(&unb64(&item["mls"])).map_or(0, |(_, epoch, _)| epoch);
                out.extend(self.renewal_in(&object, sender_device, epoch, now));
            }
            Some("call-event") => {
                // M§13.3: every device of the identity shows one entry per call, whichever device sent it
                let key = history::object_key(&object);
                let epoch = self.convs.get(gid).map(|c| c.group.epoch().as_u64()).unwrap_or(0);
                let decisions = self.history.mls(gid, seq, epoch, &key, &object);
                out.extend(self.archive_requests(gid, &decisions, &object, sender, sender_device, seq, now));
                let fresh = self.calls.record(&object);
                out.push(Ui::CallEvent { session: object["session"].clone(), peer: object["peer"].clone(), outcome: object["outcome"].clone(),
                    direction: object["direction"].clone(), from_device: Some(sender_device.to_string()), collapsed: Some(!fresh), from_archive: None }.into());
            }
            Some("recording-acceptance") => {
                // C§5: each device accepts the union of its own acceptances and those in its personal group
                let conv = s_of(&object["conversation"]);
                let devices: Vec<String> = object["recorders"].as_array().into_iter().flatten().filter_map(|d| d.as_str().map(String::from)).collect();
                self.recording_accepted.entry(conv.clone()).or_default().extend(devices.iter().cloned());
                out.push(Ui::RecordingAccepted { conversation: conv, recorders: devices, from_device: sender_device.to_string() }.into());
            }
            Some("profile-card") => {
                // M§8.6: state, archived and applied once by id; taken only from an identity whose live grant is held
                let key = history::object_key(&object);
                let epoch = self.convs.get(gid).map(|c| c.group.epoch().as_u64()).unwrap_or(0);
                let decisions = self.history.mls(gid, seq, epoch, &key, &object);
                let fresh = !decisions.iter().any(|d| matches!(d, Decision::Duplicate(_)));
                out.extend(self.archive_requests(gid, &decisions, &object, sender, sender_device, seq, now));
                if let Some(card) = fresh.then(|| self.card_taken(sender, &object, now)).flatten() {
                    out.push(Ui::Card { by: sender.to_string(), card, from_archive: false }.into());
                }
            }
            Some("group-record") => {
                // M§6.8 (2.0, spec-gap 220): state, archived and applied once; the newest of a group is the one at the
                // highest epoch
                let key = history::object_key(&object);
                let epoch = self.convs.get(gid).map(|c| c.group.epoch().as_u64()).unwrap_or(0);
                let decisions = self.history.mls(gid, seq, epoch, &key, &object);
                out.extend(self.archive_requests(gid, &decisions, &object, sender, sender_device, seq, now));
                let newest = self.take_group_record(sender_device, &object);
                out.push(Ui::GroupRecord { group: s_of(&object["group"]), conversation: s_of(&object["conversation"]), kind: s_of(&object["kind"]),
                    epoch: object["epoch"].as_u64().unwrap_or(0), newest, from_device: Some(sender_device.to_string()), from_archive: false }.into());
            }
            Some("call-record") if self.recorder => {
                // C§9: a record-keeper keeps one record per session leg (the sending device's)
                let fresh = !self.records.iter().any(|r| r["record"]["session"] == object["session"] && r["device"] == sender_device);
                if fresh {
                    self.records.push(json!({"group": gid, "from": sender, "device": sender_device, "received_at": now, "record": object}));
                }
                out.push(Ui::CallRecord { from: sender.to_string(), session: object["session"].clone(), outcome: object["outcome"].clone(), fresh }.into());
            }
            Some("receipt") => {
                // a sibling's undisclosed watermark describes another conversation (spec-gap 52)
                let personal = self.personal.as_deref() == Some(gid);
                let target = receipts::receipt_target(gid, personal, &object, self.convs.iter().map(|(g, c)| (g.as_str(), c.conversation.as_str())));
                if let Some(t) = target {
                    self.batch.receipt(gid, &t, seq, &object, sender_device);
                }
                out.push(Ui::Receipt { group: gid.to_string(), from: sender.to_string(), kind: object["kind"].clone(), targets: object["targets"].clone(),
                    through: object["through"].clone() }.into());
            }
            Some("content") => {
                let key = history::object_key(&object);
                if !self.shown.insert(key.clone()) {
                    out.push(Ui::DuplicateContent { seq }.into());
                    return out;
                }
                // a sibling device's content is this identity's own (M§12.3: sent messages reach every device)
                if sender == self.keys.identity {
                    self.content_sent(gid);
                }
                self.messages.push(json!({"group": gid, "key": key, "sender": sender, "sender_device": sender_device, "object": object,
                    "seq": seq, "mine": sender == self.keys.identity, "item": null, "blobs": item["blobs"]}));
                self.batch.content(gid, seq, &object);
                // M§12.2: what is shown from MLS is archived under the current key
                let epoch = self.convs.get(gid).map(|c| c.group.epoch().as_u64()).unwrap_or(0);
                let decisions = self.history.mls(gid, seq, epoch, &key, &object);
                out.extend(self.archive_requests(gid, &decisions, &object, sender, sender_device, seq, now));
                out.push(Ui::Message { group: gid.to_string(), from: sender.to_string(), seq, kind: object["kind"].clone(), text: object["text"].clone(),
                    sent_at: object["sent_at"].clone(), id: object["id"].clone(), blobs: item["blobs"].clone(), from_device: sender_device.to_string(), object }.into());
            }
            _ => {}
        }
        out
    }

    /// Take the key agreement key a `key-agreement-key` object carries ([`own_key_agreement::adopt`]): whether it is the
    /// current one now.
    ///
    /// Spec: M§12.4 "Receiving" (2.0, spec-gap 251). The object has passed its schema.
    fn key_agreement_in(&mut self, object: &Value, now: i64) -> Result<bool, String> {
        let new = KeyAgreement::from_object(object).ok_or("not a key agreement key")?;
        let key = b64(&new.public());
        let carried = own_key_agreement::presented_records(&self.keys.delegation);
        let adopted = own_key_agreement::adopt(&mut self.key_agreement, new, &self.keys.identity, &self.resolver, &carried, now)?;
        if adopted == own_key_agreement::Adopted::Current {
            self.key_agreement_shared = Some(key);
        }
        Ok(adopted == own_key_agreement::Adopted::Current)
    }

    /// Check the latest GroupInfo held for `gid` against what this device knows of the group, build the external commit
    /// from it and deposit it at the hub the reference names (M§6.8). The joined state is kept apart
    /// ([`Joining`]) until that hub answers `accepted`; what this device holds for the group is not touched.
    ///
    /// Spec: M§6.8 (2.0, spec-gap 220) — the pinned `external-join-from`, made before the commit is built. The
    /// reference is the state this device holds or the newest `group-record` for the group, whichever is at the
    /// higher epoch. A refusal is surfaced and nothing is joined.
    /// Impl: the GroupInfo is kept under the group its `group-info` item named; one that is of another group is
    /// refused `external-join-from-other-group` also when there is no reference to say so.
    fn external_commit(&mut self, gid: &str, now: i64) -> Result<JoinStart, Error> {
        let gi = self.group_info.get(gid).cloned().ok_or_else(|| Error::from("no GroupInfo for that group from this mailbox; sync first"))?;
        let gi = unb64(&json!(gi));
        let mut tree = None;
        if let Some(blob) = self.group_info_tree.get(gid) {
            // M§6.4 (spec-gap 209): the GroupInfo came without its tree; the host fetches the blob, and the commit follows
            tree = self.trees.get(blob["sha256"].as_str().unwrap_or("")).filter(|t| blob["size"].as_u64() == Some(t.len() as u64)).cloned();
            if tree.is_none() {
                self.rejoin_wait.insert(gid.to_string());
                return Ok(JoinStart::TreeWanted);
            }
        }
        let refused = |code: &str| JoinStart::Refused(Box::new(Ui::JoinRefused { group: gid.to_string(), code: code.to_string() }.into()));
        let described = {
            let judging = Judging { held: &self.resolver, given_up: &self.given_up };
            let ctx = Context::new(now, &judging).with_delegation_lifetime(self.delegation_lifetime);
            match dsip_mls::describe_group_info(&gi, tree.as_deref(), &ctx, self.verified.retired(), self.convs.get(gid).map(|c| &c.group)) {
                Ok(d) => d,
                Err(e) => return Err(err(format!("the GroupInfo of {gid}: {}", e.0))),
            }
        };
        let mut inp = json!({"identity": self.keys.identity, "group_info": described});
        if let Some(held) = self.known_of(gid) {
            inp["held"] = held;
        }
        if let Some(record) = self.record_of(gid) {
            inp["record"] = record;
        }
        let v = dsip_messaging::checks::check_external_join_from(&inp);
        let waits = v["code"] == "external-join-from-unresolved-leaf"; // once nothing below refuses it (spec-gap 269)
        if v["verdict"] != "accept" && !waits {
            return Ok(refused(v["code"].as_str().unwrap_or("external-join-from")));
        }
        if described["group"] != json!(gid) {
            return Ok(refused("external-join-from-other-group"));
        }
        // M§7.1 (2.0, spec-gap 225): then the pinned `personal-group`: a group of kind personal with a leaf of another
        // identity is not joined from its GroupInfo, nor one that is neither the held personal group nor its successor
        let successor_of = dsip_mls::group_info_conversation(&gi).map(|c| c["successor_of"].clone()).unwrap_or(Value::Null);
        let pg = dsip_messaging::checks::check_personal_group(&json!({"identity": self.keys.identity, "kind": described["kind"], "via": "group-info",
            "group": described["group"], "leaves": described["leaves"], "held": self.personal, "successor_of": successor_of}));
        if pg["verdict"] != "accept" {
            return Ok(refused(pg["code"].as_str().unwrap_or("personal-group")));
        }
        // M§7.2 (2.0, spec-gap 263): a direct conversation is of two identities
        let direct = dsip_messaging::checks::check_direct_group(&json!({"kind": described["kind"], "via": "group-info", "leaves": described["leaves"]}));
        if direct["verdict"] != "accept" {
            return Ok(refused(direct["code"].as_str().unwrap_or("direct-group")));
        }
        if waits {
            // M§6.2 (2.0, spec-gap 269): no join is made from this GroupInfo before the documents are held
            let identities = dsip_mls::unresolved(described["leaves"].as_array().into_iter().flatten());
            let since = self.join_documents.get(gid).map_or(now, |w| w.since);
            self.join_documents.insert(gid.to_string(), DocumentWait { identities: identities.iter().cloned().collect(), since, items: vec![] });
            return Ok(JoinStart::DocumentsWanted(identities));
        }
        self.join_documents.remove(gid);
        let store = MemoryStore::default();
        let (group, commit) = self.mls.external_join_in(&store, &gi, tree.as_deref()).map_err(|e| err(e.0))?;
        // the hub's URI as this device knows it, when it holds the group at that hub; else as the GroupInfo says it
        let uri = self.convs.get(gid).filter(|c| json!(c.hub.0) == v["hub"]).map(|c| c.hub.1.clone()).unwrap_or_else(|| s_of(&described["hub_uri"]));
        let hub = (s_of(&v["hub"]), uri);
        let names = |k: &str| v[k].as_array().into_iter().flatten().map(s_of).collect::<Vec<_>>();
        let bytes = commit.tls_serialize_detached().map_err(|e| err(format!("{e:?}")))?;
        let fields = json!({"mls": b64(&bytes)});
        // an earlier attempt's joined state and its unanswered commit are superseded
        let superseded: Vec<String> = self.pending.iter().filter(|(_, p)| matches!(p, Pending::Commit { gid: g, op: Some(Op::Rejoin), .. } if g == gid))
            .map(|(id, _)| id.clone()).collect();
        for id in superseded {
            self.pending.remove(&id);
        }
        let items = self.joining.remove(gid).map(|j| j.items).unwrap_or_default();
        self.joining.insert(gid.to_string(), Joining { store, hub: hub.clone(), epoch: group.epoch().as_u64(), added: names("added"), removed: names("removed"), items });
        let frame = self.deposit_at(&hub.0, gid, "handshake", fields.clone(), now);
        let id = Envelope::from_frame(&frame).ok().and_then(|e| wire::payload_of(&e)).map(|p| s_of(&p["id"])).unwrap_or_default();
        self.pending.insert(id, Pending::Commit { gid: gid.to_string(), op: Some(Op::Rejoin), fields });
        Ok(JoinStart::Sent(frame))
    }

    /// The hub answered this device's `group-info` deposit for `gid`: what waited for it goes on (the record of a group
    /// this device created, the add that was to follow, a successor's pending items, the first archive key).
    fn group_info_answered(&mut self, gid: String, then: Option<Op>, now: i64) -> Vec<Event> {
        let mut out = vec![];
        if self.record_of(&gid).is_none() {
            // M§6.8 (2.0, spec-gap 220): a device tells its siblings of a group it created, once its hub holds it
            out.extend(self.send_group_record(&gid, now));
        }
        if then.is_none() {
            out.extend(self.flush_handover(&gid, now)); // a successor with nobody to add (M§9.4)
        }
        if let Some(op) = then {
            match self.propose_add(&gid, &op, now) {
                Ok(f) => out.push(Event::send(f)),
                Err(e) => out.push(Event::refused(format!("add: {}", e.0))),
            }
        }
        if let Some(Pending::PersonalReady { gid: g }) = self.pending.remove(&format!("personal:{gid}")) {
            // M§7.1, M§12.1: the first archive key
            out.extend(self.new_archive_key(&g, now));
            out.push(Ui::Personal { group: g }.into());
        }
        out
    }

    /// What this device holds of `gid`, as a `group-record` and the pinned `external-join-from` take it: `{group,
    /// conversation, kind, hub, epoch, roster}`, the roster by identity, lapsed leaves included (spec-gap 139).
    fn known_of(&self, gid: &str) -> Option<Value> {
        let c = self.convs.get(gid)?;
        Some(json!({"group": gid, "conversation": c.conversation, "kind": c.kind, "hub": c.hub.0, "epoch": c.group.epoch().as_u64(),
                    "roster": commits::roster(&c.group).unwrap_or_default()}))
    }

    /// Keep `record` if it is the newest its sending device wrote of the group. Whether it is now the group's newest: the
    /// one at the highest epoch (M§6.8).
    fn take_group_record(&mut self, from: &str, record: &Value) -> bool {
        let group = s_of(&record["group"]);
        let before = self.record_of(&group).and_then(|r| r["epoch"].as_u64());
        let of = self.group_records.entry(group.clone()).or_default();
        if of.get(from).is_none_or(|held| record["epoch"].as_u64() > held["epoch"].as_u64()) {
            of.insert(from.to_string(), record.clone());
        }
        self.record_of(&group).and_then(|r| r["epoch"].as_u64()) > before
    }

    /// The `group-record` of `gid` that counts: the newest of a device that has a leaf in the personal group now.
    ///
    /// Spec: M§6.8 (2.0, spec-gap 264), the pinned `group-records`.
    /// Impl: a record whose sender a state from before did not keep counts until a device leaves the personal group
    /// ([`Self::records_after_removal`]). While this device is in no personal group it cannot tell who is, and takes the
    /// newest: it reads that group's archive to find what to join.
    fn record_of(&self, gid: &str) -> Option<Value> {
        let of = self.group_records.get(gid)?;
        let mut leaves: Vec<String> = match self.personal.as_ref().and_then(|p| self.convs.get(p)) {
            Some(c) => dsip_mls::tree_leaves(&c.group).iter().filter_map(|l| l["device"].as_str().map(String::from)).collect(),
            None => of.keys().cloned().collect(),
        };
        leaves.push(String::new());
        let records: Vec<Value> = of.iter().map(|(device, r)| json!({"device": device, "epoch": r["epoch"]})).collect();
        let chosen = dsip_messaging::checks::group_records(&json!({"leaves": leaves, "records": records}));
        of.get(chosen["record"]["device"].as_str()?).cloned()
    }

    /// A commit removed a device from the personal group: the records of devices that are gone are dropped, and this
    /// device sends its own again.
    ///
    /// Spec: M§6.8 (2.0, spec-gap 264).
    fn records_after_removal(&mut self, now: i64) -> Vec<Event> {
        let Some(c) = self.personal.as_ref().and_then(|p| self.convs.get(p)) else { return vec![] };
        let there: BTreeSet<String> = dsip_mls::tree_leaves(&c.group).iter().filter_map(|l| l["device"].as_str().map(String::from)).collect();
        self.group_records.values_mut().for_each(|of| of.retain(|device, _| there.contains(device)));
        self.group_records.retain(|_, of| !of.is_empty());
        self.send_group_records(now)
    }

    /// Send a `group-record` for `gid` to the personal group: what this device knows of a group other than the
    /// personal group, for a sibling that does not hold it to check a GroupInfo against. Nothing for the personal
    /// group itself, for a group being left, or while this device is in no personal group.
    ///
    /// Spec: M§6.8 (2.0, spec-gap 220) — sent when the device creates or joins the group, when a commit changes its
    /// roster or its hub, and for every group in the first epoch after a device enters the personal group.
    fn send_group_record(&mut self, gid: &str, now: i64) -> Vec<Event> {
        let Some(personal) = self.personal.clone() else { return vec![] };
        if self.recorder || self.leaving.contains(gid) {
            return vec![];
        }
        let Some(mut record) = self.known_of(gid).filter(|k| k["kind"] != "personal" && k["roster"].as_array().is_some_and(|r| !r.is_empty())) else {
            return vec![];
        };
        record["object"] = json!("group-record");
        record["at"] = json!(now);
        match self.send_object(&personal, &record, now) {
            Ok(f) => {
                let me = self.keys.device.did();
                self.take_group_record(&me, &record);
                Some(f).filter(|f| !f.is_empty()).map(Event::send).into_iter().collect()
            }
            Err(e) => vec![Event::error(format!("group-record for {gid}: {}", e.0))],
        }
    }

    /// [`Self::send_group_record`] for every group this device is in (M§6.8: as the archive keys are re-sent, M§12.3).
    fn send_group_records(&mut self, now: i64) -> Vec<Event> {
        let groups: Vec<String> = self.convs.keys().cloned().collect();
        groups.iter().flat_map(|g| self.send_group_record(g, now)).collect()
    }

    /// [`Self::send_group_record`] when the commit just merged in `gid` changed the group's roster or its hub from
    /// `before` ([`Self::known_of`] before it).
    fn record_after_commit(&mut self, gid: &str, before: Option<Value>, now: i64) -> Vec<Event> {
        let after = self.known_of(gid);
        match (before, after) {
            (Some(b), Some(a)) if b["roster"] != a["roster"] || b["hub"] != a["hub"] => self.send_group_record(gid, now),
            _ => vec![],
        }
    }

    /// Process items that were kept for a join, now that it is complete or given up, in the order they came.
    fn replay(&mut self, gid: &str, items: Vec<Value>, now: i64) -> Vec<Event> {
        let mut out = vec![];
        // the items were acknowledged when they were kept: the cursor stays where the mailbox's delivery reached
        let cursor = self.resume.snapshot()["cursor"].clone();
        for mut item in items {
            item["cursor"] = cursor.clone();
            match self.item(&item, now) {
                Ok(more) => out.extend(more),
                Err(e) => out.push(Event::error(format!("item of {gid}: {}", e.0))),
            }
        }
        out
    }

    /// Record a merged commit's roster change by identity, from the member identities before it, and say so to the UI
    /// (M§7.3: every roster change rendered, attributed to the committing identity). Nothing when no identity came or
    /// went (a device of a member added or removed, a path update).
    fn log_roster(&mut self, gid: &str, (seq, epoch): (Option<i64>, u64), by: &str, before: &[String], left: &[String]) -> Vec<Event> {
        let after = self.roster_of(gid);
        let added: Vec<String> = after.iter().filter(|i| !before.contains(i)).cloned().collect();
        let gone: Vec<String> = before.iter().filter(|i| !after.contains(i)).cloned().collect();
        if added.is_empty() && gone.is_empty() {
            return vec![];
        }
        let (left, removed): (Vec<String>, Vec<String>) = gone.into_iter().partition(|i| left.contains(i));
        vec![self.roster_entry(gid, (seq, epoch), by, added, removed, left)]
    }

    /// One roster change, kept in the group's log and said to the host (M§7.3).
    fn roster_entry(&mut self, gid: &str, (seq, epoch): (Option<i64>, u64), by: &str, added: Vec<String>, removed: Vec<String>, left: Vec<String>) -> Event {
        let entry = json!({"seq": seq, "epoch": epoch, "by": by, "added": added, "removed": removed, "left": left});
        self.roster_log.entry(gid.to_string()).or_default().push(entry);
        Ui::Roster { group: gid.to_string(), seq, epoch, by: by.to_string(), added, removed, left, at_join: false }.into()
    }

    /// The identities with a leaf in `gid`, live or not, sorted: a member is one until a commit removes it (M§7.5, spec-gap 139).
    fn roster_of(&self, gid: &str) -> Vec<String> {
        self.convs.get(gid).and_then(|c| commits::roster(&c.group)).unwrap_or_default()
    }

    /// The identities with a verified leaf in `gid`, sorted.
    fn member_identities(&self, gid: &str, now: i64) -> Vec<String> {
        let ctx = Context::new(now, &self.resolver).with_delegation_lifetime(self.delegation_lifetime);
        let mut ids: Vec<String> = self.convs.get(gid).map(|c| c.group.members().filter_map(|m| member_identity(&c.group, m.index, &ctx).ok())
            .map(|w| w.identity).collect()).unwrap_or_default();
        ids.sort();
        ids.dedup();
        ids
    }

    /// A deposit the group's new hub refused before it hosted the group, made again to the group's hub: an application
    /// item's same bytes under a fresh envelope (M§9.3), a commit's same MLS bytes (M§7.4, spec-gap 129).
    fn redeposit(&mut self, pending: Pending, now: i64) -> Vec<Event> {
        match pending {
            Pending::Application { gid, item } => {
                match self.outbox.item(&gid, &item).cloned() {
                    Some(item) => vec![Event::send(self.deposit_item(&gid, &item, now))],
                    None => vec![],
                }
            }
            Pending::Commit { gid, op: Some(Op::Rejoin), fields } => {
                // M§6.8: the external commit again, to the hub the reference names
                let Some(hub) = self.joining.get(&gid).map(|j| j.hub.0.clone()) else { return vec![] };
                let frame = self.deposit_at(&hub, &gid, "handshake", fields.clone(), now);
                let id = Envelope::from_frame(&frame).ok().and_then(|e| wire::payload_of(&e)).map(|p| s_of(&p["id"])).unwrap_or_default();
                self.pending.insert(id, Pending::Commit { gid, op: Some(Op::Rejoin), fields });
                vec![Event::send(frame)]
            }
            Pending::Commit { gid, op, fields } if self.convs.contains_key(&gid) => {
                let frame = self.hub_deposit(&gid, "handshake", fields.clone(), now);
                let id = Envelope::from_frame(&frame).ok().and_then(|e| wire::payload_of(&e)).map(|p| s_of(&p["id"])).unwrap_or_default();
                self.pending.insert(id, Pending::Commit { gid, op, fields });
                vec![Event::send(frame)]
            }
            _ => vec![],
        }
    }

    /// A deposit for `gid` met an unreachable hub (or no answer): the outage starts or continues (M§9.4).
    fn hub_unreachable(&mut self, gid: &str, item: &str, silent: bool, now: i64) -> Vec<Event> {
        let (started, ems) = self.outbox.unreachable(gid, item, silent, now);
        let mut out = vec![];
        if started {
            out.push(Ui::HubDown { group: gid.to_string(), hub_timeout: self.outbox.hub_timeout }.into());
        }
        out.extend(self.outage_emissions(gid, ems, now));
        out
    }

    /// Act on the outbox's emissions (M§9.4): re-deposit the head, or hand the group to its successor at the threshold.
    fn outage_emissions(&mut self, gid: &str, ems: Vec<Value>, now: i64) -> Vec<Event> {
        let mut out = vec![];
        for e in ems {
            if let Some(id) = e["forward"].as_str() {
                if let Some(item) = self.outbox.item_mut(gid, id) {
                    item["forwarded"] = json!(true); // its accepted ends the outage for it (M§9.4)
                    let item = item.clone();
                    out.push(Event::send(self.deposit_item(gid, &item, now)));
                }
            } else if let Some(d) = e["retry_in"].as_i64() {
                let head = self.outbox.outages.get(gid).and_then(|o| o.pending().first().cloned());
                out.push(Ui::HubRetry { group: gid.to_string(), in_s: d, item: head }.into());
            } else if e.get("successor").is_some() || e.get("handover").is_some() {
                // M§9.4: the threshold passed: the dead group takes no more content; its pending items are re-encrypted
                // for the successor, which the host creates once it has the members' KeyPackages (M§7.5)
                let items = self.outbox.take(gid);
                let ids: Vec<Value> = items.iter().map(|i| i["id"].clone()).collect();
                let pending: Vec<HandedOver> = items.iter().map(|i| HandedOver { item: i["id"].as_str().map(String::from), id: i["obj"]["id"].clone() }).collect();
                self.messages.retain(|m| !ids.contains(&m["item"]));
                for i in &items {
                    self.shown.remove(&history::object_key(&i["obj"]));
                }
                self.handover.entry(gid.to_string()).or_default().extend(items.into_iter().map(|i| i["obj"].clone()));
                self.track_rosters();
                let me = self.keys.identity.clone();
                // M§7.5: the roster the members check it against (spec-gap 139), so it adds nobody they would refuse
                let roster: Vec<String> = self.convs.get(gid).and_then(|c| commits::roster(&c.group)).unwrap_or_default()
                    .into_iter().filter(|i| *i != me).collect();
                out.push(Event::SuccessorDue { successor_due: SuccessorDue { group: gid.to_string(), peers: roster, kind: self.convs.get(gid).map(|c| c.kind.clone()),
                    existing: self.successors.successor(gid).map(String::from), pending } });
            }
        }
        out
    }

    /// A welcome to a successor group (M§7.5): the pinned check (its creator, leaf 0, was in the predecessor's last
    /// roster this device processed, and it adds nobody who was not) and convergence on the lowest `group_id`.
    fn successor_welcome(&mut self, group: &str, pred: &str, now: i64) -> Vec<Event> {
        let mut out = vec![];
        let roster = self.member_identities(group, now);
        let creator = {
            let ctx = Context::new(now, &self.resolver).with_delegation_lifetime(self.delegation_lifetime);
            self.convs.get(group).map(|c| successors::creator(&c.group, &ctx)).unwrap_or_default()
        };
        // the predecessor's roster as this device last processed it; the new group itself is not tracked yet
        self.track_rosters_but(Some(group));
        for d in self.successors.welcome(group, pred, &creator, &roster) {
            if let Converge::Join(_) = d {
                out.push(Ui::Successor { group: group.to_string(), of: pred.to_string(), creator: creator.clone() }.into());
                // M§9.4: what this device still had pending for the dead group goes to the successor, re-encrypted
                let items = self.outbox.take(pred);
                let ids: Vec<Value> = items.iter().map(|i| i["id"].clone()).collect();
                self.messages.retain(|m| !ids.contains(&m["item"]));
                for i in &items {
                    self.shown.remove(&history::object_key(&i["obj"]));
                }
                let mut waiting = self.handover.remove(pred).unwrap_or_default();
                waiting.extend(items.into_iter().map(|i| i["obj"].clone()));
                self.handover.entry(group.to_string()).or_default().extend(waiting);
                self.outbox.forget(pred);
                out.extend(self.flush_handover(group, now));
            } else if let Converge::Decline(g) | Converge::FirstContact(g) = &d {
                let why = if matches!(d, Converge::FirstContact(_)) { "not a valid successor: first contact (M§7.5)" } else { "a lower successor exists (M§7.5)" };
                out.push(Ui::SuccessorDeclined { group: g.clone(), of: pred.to_string(), why: why.to_string() }.into());
                out.extend(self.leave_group(g, now).into_iter().map(Event::send));
            } else if let Converge::Leave(g) = &d {
                out.push(Ui::SuccessorLeft { group: g.clone(), of: pred.to_string() }.into());
                out.extend(self.leave_group(g, now).into_iter().map(Event::send));
            }
        }
        out
    }

    /// The group a conversation lives in now: `gid`, or the successor this device converged on (M§7.5).
    fn live(&self, gid: &str) -> String {
        self.successors.live(gid, |g| self.convs.contains_key(g))
    }

    /// Send what waits for `gid` (a successor) as new objects (M§9.4: re-encrypted, never the dead group's bytes).
    fn flush_handover(&mut self, gid: &str, now: i64) -> Vec<Event> {
        let objs = self.handover.remove(gid).unwrap_or_default();
        let mut out = vec![];
        let mut sent = vec![];
        for obj in objs {
            match self.send_item(gid, &obj, now) {
                Ok((item, f)) => {
                    if !f.is_empty() {
                        out.push(Event::send(f));
                    }
                    // the object's new outbox item: its `sent` names it (queued behind an outage of this hub too)
                    sent.push(HandedOver { item, id: obj["id"].clone() });
                }
                Err(e) => out.push(Event::error(e.0)),
            }
        }
        if !sent.is_empty() {
            out.push(Ui::HandedOver { group: gid.to_string(), items: sent.len(), sent }.into());
        }
        out
    }

    /// Record every group's roster by identity for the successor checks (M§7.5: the last roster this device processed).
    fn track_rosters(&mut self) {
        self.track_rosters_but(None);
    }

    /// [`Self::track_rosters`], except for `skip`.
    fn track_rosters_but(&mut self, skip: Option<&str>) {
        let rosters: Vec<(String, Vec<String>)> = self.convs.iter().filter(|(g, _)| Some(g.as_str()) != skip)
            .filter_map(|(g, c)| commits::roster(&c.group).map(|r| (g.clone(), r))).collect();
        for (g, r) in rosters {
            self.successors.member_of(&g, &r);
        }
    }

    /// Stop using a group (M§7.5: a higher successor, or one that fails the check): `mailbox-config` `left`. Frames.
    fn leave_group(&mut self, gid: &str, now: i64) -> Vec<String> {
        if self.convs.remove(gid).is_none() {
            return vec![];
        }
        self.outbox.forget(gid);
        let env = self.config_env(json!({"subject": self.keys.identity, "groups": [{"group": gid, "state": "left"}]}), now);
        vec![env.frame()]
    }

    /// The groups whose messages make up `gid`'s thread: it and the predecessors it succeeds (M§7.5: the dead group
    /// stays readable and the conversation continues in the successor).
    fn lineage(&self, gid: &str) -> BTreeSet<String> {
        self.successors.lineage(gid, self.convs.keys().map(String::as_str))
    }

    /// M§10.2: delivered receipts are decided once per sync batch, per conversation; each is sent as an object.
    fn receipts_batch(&mut self, now: i64) -> Vec<Event> {
        let mut out = vec![];
        for (gid, items) in self.batch.take() {
            let Some(c) = self.convs.get_mut(&gid) else { continue };
            let emissions = c.receipts.sync(now, items.clone());
            // M§12.2 (spec-gap 64): a receipt that changed rendering is archived under the group it arrived in
            for seq in emissions.iter().filter_map(|e| if let Emission::Archive(seq) = e { Some(*seq) } else { None }) {
                let (me, dev) = (self.keys.identity.clone(), self.keys.device.did());
                for it in receipts::archived(&items, seq) {
                    let src = it["src"].as_str().unwrap_or(&gid).to_string();
                    let sender = s_of(&it["object"]["sender"]);
                    let sender_device = it["sender_device"].as_str().unwrap_or("").to_string();
                    let (sender, sender_device) = if sender.is_empty() { (me.clone(), dev.clone()) } else { (sender, sender_device) };
                    if let Some(akid) = self.history.current_akid() {
                        let decisions = [Decision::Archive { group: src.clone(), seq, akid }];
                        out.extend(self.archive_requests(&src, &decisions, &it["object"], &sender, &sender_device, seq, now));
                    }
                }
            }
            out.extend(self.receipt_sends(&gid, emissions, now));
        }
        out
    }

    /// Send what a conversation's receipts machine asked for: a receipt object to the conversation, or — an
    /// undisclosed read watermark — to the personal group (M§10.5, spec-gap 52).
    /// Seal and deposit one activity (M§11.1): signed by the device key, AES-256-GCM under the epoch's exporter key,
    /// AAD `group_id ‖ epoch`, an ephemeral deposit no `accepted` answers.
    fn activity_out(&mut self, gid: &str, activity: &str, state: &str, now: i64) -> Vec<Event> {
        let Some(c) = self.convs.get(gid) else { return vec![] };
        let obj = json!({"object": "activity", "conversation": c.conversation, "sender": self.keys.identity, "activity": activity, "state": state});
        let signed = dsip_core::envelope::sign(&obj, &self.keys.device, &self.keys.device.kid());
        let key = match dsip_mls::activity_key(&c.group, self.mls.provider()) {
            Ok(k) => k,
            Err(e) => return vec![Event::error(format!("activity key: {e}"))],
        };
        let nonce: [u8; 12] = dsip_core::keys::random();
        let use_ = SealUse::Activity { group: c.group.group_id().as_slice(), epoch: c.group.epoch().as_u64() };
        let sealed = seal(&key, &nonce, compact(&signed).as_bytes(), use_);
        let frame = self.hub_deposit(gid, "ephemeral", json!({"sealed": b64(&sealed)}), now);
        vec![Event::send(frame), Ui::ActivitySent { group: gid.to_string(), activity: activity.to_string(), state: state.to_string() }.into()]
    }

    /// A pushed activity (M§11.1): opened with the epoch's exporter key, its device signature verified, and kept only
    /// from a device that is a member's leaf; shown until the deposit's `expires_at` (M§11.2).
    fn activity_in(&mut self, item: &Value, now: i64) -> Vec<Event> {
        let gid = s_of(&item["group"]);
        let ctx = Context::new(now, &self.resolver).with_delegation_lifetime(self.delegation_lifetime);
        let Some(c) = self.convs.get(&gid) else { return vec![] };
        let Ok(key) = dsip_mls::activity_key(&c.group, self.mls.provider()) else { return vec![] };
        let use_ = SealUse::Activity { group: c.group.group_id().as_slice(), epoch: c.group.epoch().as_u64() };
        let Ok(plain) = open(&key, &unb64(&item["sealed"]), use_) else {
            return vec![Ui::Dropped { why: "activity: not sealed for this epoch".into() }.into()];
        };
        let mut parts = std::str::from_utf8(&plain).unwrap_or("").split('.');
        let mut next = || parts.next().unwrap_or("").to_string();
        let env = Envelope { protected: next(), payload: next(), signature: next() };
        let Ok(ver) = dsip_core::envelope::verify_raw(&env, &ctx, false) else {
            return vec![Ui::Dropped { why: "activity: bad signature".into() }.into()];
        };
        // M§11.1: the signature attributes it; the signing device must be a leaf of the group
        let leaf = c.group.members().filter_map(|m| member_identity(&c.group, m.index, &ctx).ok()).find(|w| w.device == ver.signer_did).map(|w| w.identity);
        // M§7.1 (2.0, spec-gap 225): `self`, so that nothing in the personal group is taken from another identity
        let octx = json!({"conversation": c.conversation, "conversation_kind": c.kind, "leaf_identity": leaf, "self": self.keys.identity});
        let obj = ver.payload;
        if dsip_messaging::checks::check_object(&obj, &octx)["verdict"] != "accept" {
            return vec![Ui::Dropped { why: format!("activity from {}: not a member's device", ver.signer_did) }.into()];
        }
        let mut out = self.advance_receipts(now);
        let emissions = self.convs.get_mut(&gid).map(|c| c.receipts.activity_in(now, &obj["sender"], &obj["activity"], &obj["state"], &item["expires_at"]))
            .unwrap_or_default();
        out.extend(self.receipt_sends(&gid, emissions, now));
        out.push(Ui::Activity { group: gid, from: obj["sender"].clone(), activity: obj["activity"].clone(), state: obj["state"].clone() }.into());
        out
    }

    /// Advance every conversation's receipts machine to `now` (M§10.3, M§11.2): what it emits, and the activity that
    /// expired (`activity_cleared`).
    fn advance_receipts(&mut self, now: i64) -> Vec<Event> {
        let mut out = vec![];
        for gid in self.convs.keys().cloned().collect::<Vec<_>>() {
            let c = self.convs.get_mut(&gid).expect("group");
            let before = c.receipts.snapshot()["activity"].clone();
            let emissions = c.receipts.at(now);
            let after = c.receipts.snapshot()["activity"].clone();
            for (who, acts) in before.as_object().into_iter().flatten() {
                for a in acts.as_object().into_iter().flatten().map(|(a, _)| a) {
                    if after[who.as_str()].get(a).is_none() {
                        out.push(Ui::ActivityCleared { group: gid.clone(), from: who.clone(), activity: a.clone() }.into());
                    }
                }
            }
            out.extend(self.receipt_sends(&gid, emissions, now));
        }
        out
    }

    /// A contact grant for `peer` (§19.4, scope `dsip.message`), answering introduction `session` if any, valid 30 days;
    /// the compact envelope. The device's delegation rides in its header, so a verifier binds the signer to this
    /// identity (§7.4).
    pub fn grant(&mut self, peer: &str, session: Option<String>, now: f64) -> String {
        self.held.dealt_with(peer);
        self.grant_valid(peer, session, 30 * 86400, now as i64)
    }

    /// [`Messenger::grant`], valid for `valid_s` seconds.
    fn grant_valid(&self, peer: &str, session: Option<String>, valid_s: i64, now: i64) -> String {
        let p = json!({"dsip": wire::version_block(), "type": "grant", "id": wire::new_id(now), "from": self.keys.identity,
            "to": peer, "session": session.unwrap_or_else(|| wire::new_id(now)), "scope": ["dsip.message"],
            "valid_until": now + valid_s, "issued_at": now,
            // §19.4 (2.0, spec-gap 254): the grantee may be offline for days; not past `valid_until`
            "expires_at": now + valid_s.clamp(1, dsip_core::GRANT_MAX_VALIDITY_S)});
        compact(&self.sign_delegated(&p))
    }

    /// Hold a key record (core §7.2), unpadded base64url, as an envelope's `dsip_keys` or a hint's credential bundle
    /// carries it: what its `did:dsip` signs then verifies here, and an introduction to it is sealed to its `#ka`.
    /// Whether it is a key record. It counts only for the DID it hashes to, whoever gave it.
    ///
    /// Spec: core §7.2, §7.3; DHT Hints Profile §5 (a reader takes the subject's key record from the winner's bundle).
    pub fn hold_key_record(&mut self, record: &str) -> bool {
        dsip_core::b64::decode(record).and_then(|raw| self.resolver.insert_record(&raw)).is_some()
    }

    /// Hold another identity's key agreement delegation, when it verifies, its expiry aside (its hint's bundle carries
    /// it; hold the bundle's key records first, [`Messenger::hold_key_record`]): introductions to it are sealed to its
    /// key from now on, unless a later one is held. Whether it verifies.
    ///
    /// Spec: core §7.3 (spec-gap 179), "A sender never goes back" (2.0, spec-gap 236).
    pub fn hold_key_agreement(&mut self, credential: &Value, now: i64) -> bool {
        let ctx = Context::new(now, &self.resolver).with_delegation_lifetime(self.delegation_lifetime);
        dsip_schema::key_agreement::hold(&mut self.key_agreements, credential, &ctx)
    }

    /// An introduction to `target` asking permission to message (M§14.1), its purpose sealed to the key agreement key
    /// in `target`'s document (M§6.9) unless `plain`: the compact envelope the host deposits at `target`'s mailbox ([`Messenger::first_contact_frame`]), and the `mailbox-config` that tells this identity's own
    /// mailbox first, so the grant that answers it is not rate-limited there (spec-gap 81). That `mailbox-config` lists
    /// the introduction in `introductions`, with `target` as the identity whose grant is the answer (M§5.7, core
    /// §19.4, spec-gap 239).
    pub fn introduce(&mut self, target: &str, purpose: &str, plain: bool, now: f64) -> Result<Introduction, Error> {
        self.introduce_with_card(target, purpose, plain, None, now)
    }

    /// As [`Messenger::introduce`], with this identity's profile card sealed beside the purpose (§19.4,
    /// `profile-card/1.0`) when `card` is given. The host gives one only by its user's standing choice and only for a
    /// `target` known to support the extension (`dsip_messaging::first_contact::profile_card_send`), and hands the
    /// envelope only to a mailbox whose `hello` takes its size. A sealed introduction lists the extension with or
    /// without a card, so the grant answering it may carry the grantor's. A card cannot go `plain`.
    ///
    /// Spec: §19.4, M§14.1.
    pub fn introduce_with_card(&mut self, target: &str, purpose: &str, plain: bool, card: Option<&Value>, now: f64) -> Result<Introduction, Error> {
        self.introduce_sealing(target, purpose, plain, card, None, now)
    }

    /// [`Messenger::introduce_with_card`]; with `successor_of`, the sealed plaintext names that dead group beside the
    /// purpose (M§7.5, spec-gap 226).
    fn introduce_sealing(&mut self, target: &str, purpose: &str, plain: bool, card: Option<&Value>, successor_of: Option<&str>, now: f64) -> Result<Introduction, Error> {
        if plain && card.is_some() {
            return Err(Error::from("a profile card is sealed: it cannot go on a plain introduction".to_string()));
        }
        if card.is_some_and(|c| dsip_core::profile_card::take_card(c).is_none()) {
            return Err(Error::from("the profile card is not one a receiver would take (§19.4)".to_string()));
        }
        let now = now as i64;
        let mut p = json!({"dsip": wire::version_block(), "type": "introduction", "id": wire::new_id(now), "from": self.keys.identity,
            "to": target, "identity": {"display_name": self.keys.display_name}, "purpose": purpose, "issued_at": now,
            "expires_at": now + INTRODUCTION_TTL_S});
        // §19.4: whom it goes to is its `to`, "or the identity the device in `to` acts for", where a group shows that
        let asked = self.identity_of_leaf(target, now).unwrap_or_else(|| target.to_string());
        let asked = asked.as_str();
        if !plain {
            // core §7.3, §10.4 rule 3: the document's key agreement key, else the current held delegation's, else for a
            // did:dsip the `#ka` key of its key record, when this device holds it
            let document = dsip_core::did::Resolver::resolve(&self.resolver, asked)
                .and_then(|d| d.xwing_key_agreement())
                .map(|k| dsip_core::did::jwk_ka(&k));
            let ctx = Context::new(now, &self.resolver).with_delegation_lifetime(self.delegation_lifetime);
            let pk = dsip_schema::key_agreement::recipient_key(asked, document.as_ref(), &self.key_agreements, &ctx).map(|(_, k)| k);
            let pk = pk.ok_or_else(|| Error::from(format!("no key agreement key is known for {target}: introduce it plain")))?;
            let eseed = dsip_core::hpke::fresh_eseed();
            let sealed = match (card, successor_of) {
                (Some(card), _) => dsip_messaging::first_contact::seal_introduction_with_card(&mut p, purpose, card, &pk, &eseed),
                (None, Some(dead)) => {
                    dsip_core::profile_card::list_profile_card(&mut p);
                    dsip_messaging::first_contact::seal_successor_introduction(&mut p, purpose, dead, &pk, &eseed)
                }
                (None, None) => {
                    // §19.4: an introducer that supports the extension lists it on every introduction
                    dsip_core::profile_card::list_profile_card(&mut p);
                    dsip_messaging::first_contact::seal_introduction(&mut p, purpose, &pk, &eseed)
                }
            };
            if !sealed {
                return Err(Error::from(format!("the introduction to {target} could not be sealed")));
            }
        }
        self.held.dealt_with(asked);
        let id = s_of(&p["id"]);
        let envelope = compact(&self.sign_delegated(&p));
        if envelope.len() > dsip_core::profile_card::introduction_cap(&p) {
            return Err(Error::from(format!("the introduction is {} bytes, over its cap (§19.4)", envelope.len())));
        }
        // M§5.7 (spec-gap 239): listed with the identity it goes to, whose grant alone is the answer (§19.4)
        let notice = self.config_env(json!({"subject": self.keys.identity, "introductions": [{"id": id, "to": asked}]}), now);
        Ok(Introduction { id, envelope, send: notice.frame() })
    }

    /// A first-contact deposit (spec-gap 54) of `class` `introduction` or `grant` for `recipient`, to send on a
    /// connection to `recipient`'s mailbox `to_mailbox`; the mailbox answers on that connection.
    pub fn first_contact_frame(&self, to_mailbox: &str, class: &str, recipient: &str, envelope: &str, now: f64) -> String {
        wire::message(&self.keys.device, "deposit", to_mailbox, now as i64, wire::TTL_S,
            json!({"class": class, "recipient": recipient, "envelope": envelope})).frame()
    }

    /// Keep `grant`, a signed grant this identity issued to `to`, until `to`'s mailbox accepted it: a renewal, a changed
    /// share or card. The host deposits what [`Messenger::grants_due`] gives ([`Messenger::first_contact_frame`]) and says
    /// how it was answered ([`Messenger::grant_answered`]). It takes the place of the grant it follows, when that one is
    /// still queued. `false` for what is no grant, one past its `expires_at`, and one to a blocked identity.
    ///
    /// Spec: M§9.3, M§4.4 (2.0, spec-gap 241), core §19.4 (spec-gap 254: that may be 7 days).
    pub fn queue_grant(&mut self, to: &str, grant: &str, now: f64) -> bool {
        if self.blocked.contains(to) {
            return false;
        }
        self.held.dealt_with(to);
        self.grant_outbox.queue(to, grant, now as i64)
    }

    /// The owner withdrew grant `id` (core §19.4): it is not sent any more, if it was still queued. Whether it was.
    pub fn withdraw_grant(&mut self, id: &str) -> bool {
        self.grant_outbox.withdraw(id)
    }

    /// The owner withdrew every grant to `identity`: none still queued is sent. How many there were.
    pub fn withdraw_grants_to(&mut self, identity: &str) -> usize {
        self.grant_outbox.withdraw_to(identity)
    }

    /// This device has a connection again: the queued grants whose last deposit had no answer are due at once.
    pub fn grants_reconnected(&mut self, now: f64) {
        self.grant_outbox.connected(now as i64)
    }

    /// The queued grants to deposit now.
    pub fn grants_due(&self, now: f64) -> Vec<Outgoing> {
        self.grant_outbox.due(now as i64)
    }

    /// The payload that answered a queued grant's deposit, or `None` when there was no answer or no connection. One a
    /// mailbox could not store (`mailbox.quota-exceeded`), or that says when a limit ends, stays queued.
    pub fn grant_answered(&mut self, grant: &str, answer: Option<&Value>, now: f64) -> Delivery {
        self.grant_outbox.answered(grant, answer, now as i64)
    }

    /// The queued grants whose `expires_at` came first, or that gave way to newer ones at the bound
    /// ([`crate::grant_outbox::GRANTS_KEPT`]), taken out: the host issues another.
    pub fn grants_undelivered(&mut self, now: f64) -> Vec<Outgoing> {
        self.grant_outbox.undelivered(now as i64)
    }

    /// Answer request `id` (M§14.1) with a `dsip.message` grant, to deposit at the requester's mailbox. The request is kept until [`Messenger::forget_request`], once that deposit is accepted.
    pub fn accept_request(&mut self, id: &str, now: f64) -> Result<Granted, Error> {
        let r = self.requests.get(id).ok_or_else(|| Error::from("no such request"))?;
        let requester = s_of(&r["from"]);
        let envelope = self.grant(&requester, Some(id.to_string()), now);
        Ok(Granted { requester, envelope })
    }

    /// Forget request `id`, answered or declined.
    pub fn forget_request(&mut self, id: &str) -> bool {
        self.requests.remove(id).is_some()
    }

    /// A `mailbox-config` asking this identity's mailbox to release it: 604,800 s later the mailbox deletes everything it
    /// holds for the identity, for all of its devices, and closes their bindings. Until then it serves them as before, and
    /// any of them cancels ([`Messenger::cancel_release`]). The frame; not kept pending, so that a later binding does not
    /// ask again. The host says `hello` again after it (§13.2) and gives the answer to [`Messenger::mailbox_hello`], which
    /// says when the release takes effect: the mailbox's `accepted` does not.
    ///
    /// Spec: M§4.1 "Release", M§5.7 (2.0, spec-gap 237). A device SHOULD release only once its identity no longer
    /// advertises this mailbox (M§4.2).
    pub fn release(&mut self, now: f64) -> String {
        self.release_asked = true;
        self.release_frame(true, now)
    }

    /// A `mailbox-config` cancelling the release that waits for this identity, whichever device asked for it. The frame;
    /// not kept pending: while the mailbox's `hello` names a release ([`Messenger::release_at`]) it was not cancelled, and
    /// the user is asked again. The host says `hello` again after it, as after [`Messenger::release`].
    ///
    /// Spec: M§4.1, M§5.7 (2.0, spec-gap 237).
    pub fn cancel_release(&mut self, now: f64) -> String {
        self.release_frame(false, now)
    }

    fn release_frame(&self, release: bool, now: f64) -> String {
        wire::message(&self.keys.device, "mailbox-config", &self.mailbox.0, now as i64, wire::TTL_S,
            json!({"subject": self.keys.identity, "release": release})).frame()
    }

    /// What this identity's mailbox said in its verified `hello` (`capabilities`): whether a release waits, and until when.
    /// The host calls it at every binding, and for the answer to a `hello` said again. The events to show:
    /// [`Ui::ReleaseWaiting`] when a release waits that was not known, [`Ui::ReleaseOver`] when the one known waits no more.
    ///
    /// Spec: M§4.3 `release_at`, M§5.7 (2.0, spec-gap 237) — a device that sees a release it did not ask for SHOULD tell its
    /// user and cancel.
    /// Impl: it tells the user, and cancels when the user says so. The release may be the same user's, asked on another
    /// device, which nothing here can tell; devices that cancelled by themselves would let no identity with two devices
    /// ever be released.
    pub fn mailbox_hello(&mut self, capabilities: &Value, now: f64) -> Vec<Event> {
        let said = wire::release_at(capabilities);
        let known = std::mem::replace(&mut self.release_at, said);
        match (known, said) {
            (_, Some(at)) if known != said => vec![Ui::ReleaseWaiting { at, asked_here: self.release_asked }.into()],
            (_, Some(_)) => vec![],
            (known, None) => {
                let due = known.is_some_and(|at| is_due(at, now));
                if due || (known.is_none() && self.release_asked) {
                    // what the mailbox held went with it, the grants listed there among it (M§5.7): they are listed again.
                    // So they are when a mailbox from before releases waited, which says no time, may have released at once
                    self.held.forgotten();
                }
                self.release_asked = false;
                known.map(|at| Ui::ReleaseOver { at, due }.into()).into_iter().collect()
            }
        }
    }

    /// When the release of this identity waiting at its mailbox takes effect, seconds, as the mailbox last said; `None`
    /// when none waits. Kept across a restart.
    ///
    /// Spec: M§4.3 (2.0, spec-gap 237).
    pub fn release_at(&self) -> Option<i64> {
        self.release_at
    }

    /// Whether the release that waited is due: a connection the mailbox closes now is closed because the identity is
    /// released, and an owner operation on another one would enrol it afresh.
    ///
    /// Spec: M§4.1 (2.0, spec-gap 237).
    pub fn release_due(&self, now: f64) -> bool {
        self.release_at.is_some_and(|at| is_due(at, now))
    }

    fn sign_delegated(&self, p: &Value) -> Envelope {
        dsip_core::envelope::sign_bytes(&dsip_core::envelope::encode_payload(p), &self.keys.device, &self.keys.device.kid(),
                                        vec![self.keys.delegation.clone()])
    }

    /// The user's own activity in `gid` (M§11.1: typing, uploading, recording), `state` `active` or `stopped`: sent
    /// when the policy discloses activity, at the pace the receipts machine keeps. Frames and events.
    pub fn activity(&mut self, gid: &str, activity: &str, state: &str, now: f64) -> Vec<Event> {
        let now = now as i64;
        let gid = self.live(gid);
        let Some(c) = self.convs.get_mut(&gid) else { return vec![] };
        let emissions = c.receipts.activity(now, activity, state);
        let mut out = self.receipt_sends(&gid, emissions, now);
        if out.is_empty() {
            out.push(Ui::ActivityNotSent { group: gid, activity: activity.to_string(), state: state.to_string() }.into());
        }
        out
    }

    fn receipt_sends(&mut self, gid: &str, emissions: Vec<Emission>, now: i64) -> Vec<Event> {
        let mut out = vec![];
        for e in emissions {
            // an archive decision is the batch's (receipts_batch)
            let receipt = match e {
                Emission::Receipt(r) => r,
                Emission::Activity { activity, state } => {
                    out.extend(self.activity_out(gid, &activity, &state, now));
                    continue;
                }
                _ => continue,
            };
            let kind = receipt.kind.as_str();
            let target = if receipt.personal {
                match self.personal.clone() {
                    Some(p) => p,
                    None => { out.push(Ui::ReadPrivateKept { group: gid.to_string() }.into()); continue; }
                }
            } else {
                gid.to_string()
            };
            if target == gid && self.may_send_content(gid, now).is_err() {
                // C§5: no receipts into a recorded conversation until its recorders are accepted (nor ever from a recorder)
                out.push(Ui::ReceiptWithheld { group: gid.to_string(), kind: kind.to_string() }.into());
                continue;
            }
            let conversation = self.convs.get(gid).map(|c| c.conversation.clone()).unwrap_or_default();
            let id = self.fresh_id(now);
            let obj = receipt.object(&conversation, &self.keys.identity, &id, now);
            match self.send_object(&target, &obj, now) {
                Ok(f) => {
                    out.push(Event::send(f));
                    out.push(Ui::ReceiptSent { group: gid.to_string(), kind: kind.to_string(), targets: receipt.targets.clone(), through: receipt.through.clone(),
                        via: if target == gid { "conversation" } else { "personal group" }.to_string() }.into());
                }
                Err(e) => out.push(Event::error(e.0)),
            }
        }
        out
    }

    /// Archive records the history machine asked for (M§12.2): each sealed under its key, AAD `group_id ‖ seq`, and
    /// deposited to this identity's mailbox as `class: archive`.
    #[allow(clippy::too_many_arguments)] // the record's fields, named as M§12.2 names them
    fn archive_requests(&mut self, gid: &str, decisions: &[Decision], obj: &Value, sender: &str, sender_device: &str, seq: i64, now: i64) -> Vec<Event> {
        let mut out = vec![];
        let Some(conversation) = self.convs.get(gid).map(|c| c.conversation.clone()) else { return out };
        let at = archive::Received { conversation: &conversation, group: gid, seq, sender, sender_device, received_at: now };
        for (akid, record) in history::archive_records(decisions, &at, obj) {
            let Some((key, _)) = self.archive_keys.get(&akid).cloned() else { continue };
            let key: [u8; 32] = match key.as_slice().try_into() { Ok(k) => k, Err(_) => continue };
            let nonce: [u8; 12] = dsip_core::keys::random();
            let Some(fields) = archive::seal_record(&key, &nonce, &akid, &record) else { continue };
            let env = wire::deposit_delegated(&self.keys.device, vec![self.keys.delegation.clone()], &self.mailbox.0, now, gid, "archive", fields.clone());
            self.pending.insert(wire::payload_of(&env).map(|p| s_of(&p["id"])).unwrap_or_default(), Pending::Archive { fields });
            out.push(Event::send(env.frame()));
            out.push(Ui::Archive { group: gid.to_string(), seq, akid, object: obj["object"].clone() }.into());
        }
        out
    }

    /// An archive item (M§12.2, M§12.3 step 5): opened and shown as history, or kept sealed until its key arrives.
    fn archive_in(&mut self, item: &Value, now: i64) -> Vec<Event> {
        let akid = s_of(&item["akid"]);
        if !self.archive_keys.contains_key(&akid) {
            let cursor = s_of(&item["cursor"]);
            self.held_archive.insert(cursor.clone(), item.clone());
            self.history.held(item);
            return vec![Ui::ArchiveHeld { cursor, akid }.into()];
        }
        self.open_archive(item, now)
    }

    /// Open one archive record under a held key; content becomes a timeline entry once, a receipt is applied as
    /// history (nothing sent, nothing archived again — spec-gap 64).
    fn open_archive(&mut self, item: &Value, now: i64) -> Vec<Event> {
        let mut out = vec![];
        let akid = s_of(&item["akid"]);
        let Some((key, _)) = self.archive_keys.get(&akid).cloned() else { return out };
        let key: [u8; 32] = match key.as_slice().try_into() { Ok(k) => k, Err(_) => return out };
        let opened = match archive::open_item(&key, item) {
            Ok(o) => o,
            Err(archive::OpenError::DoesNotOpen) => {
                out.push(Ui::Dropped { why: format!("archive {}: does not open for its group and seq", item["cursor"]) }.into());
                return out;
            }
            Err(archive::OpenError::NotJson) => return out,
        };
        let obj = opened.record["payload"].clone();
        let key_id = history::object_key(&obj);
        let decisions = self.history.opened(item, &opened, &key_id);
        let (gid, seq, record) = (opened.group, opened.seq, opened.record);
        let sender = s_of(&record["sender"]);
        if decisions.iter().any(Decision::is_show) && self.shown.insert(key_id.clone()) {
            self.messages.push(json!({"group": gid, "key": key_id, "sender": sender, "sender_device": record["sender_device"], "object": obj,
                "seq": seq, "mine": sender == self.keys.identity, "item": null, "from_archive": true}));
            self.restored.push(seq, &obj);
            out.push(Ui::History { group: gid, seq, from: sender, kind: obj["kind"].clone(), text: obj["text"].clone() }.into());
        } else if decisions.iter().any(Decision::is_apply) {
            if obj["object"] == "call-event" {
                // spec-gap 63: an archived call event goes to the call log, not the timeline's content
                if self.calls.record(&obj) {
                    out.push(Ui::CallEvent { session: obj["session"].clone(), peer: obj["peer"].clone(), outcome: obj["outcome"].clone(),
                        direction: obj["direction"].clone(), from_device: None, collapsed: None, from_archive: Some(true) }.into());
                }
            } else if obj["object"] == "profile-card" {
                // M§8.6: a restored card is applied in its place among the others, so the last one stands
                if let Some(card) = self.card_taken(&sender, &obj, now) {
                    out.push(Ui::Card { by: sender, card, from_archive: true }.into());
                }
            } else if obj["object"] == "group-record" {
                // M§6.8 (2.0, spec-gap 220): a restored record is what a device with no sibling online joins from
                if dsip_messaging::schemas::schema_ok("group-record", &obj) {
                    let newest = self.take_group_record(record["sender_device"].as_str().unwrap_or(""), &obj);
                    out.push(Ui::GroupRecord { group: s_of(&obj["group"]), conversation: s_of(&obj["conversation"]), kind: s_of(&obj["kind"]),
                        epoch: obj["epoch"].as_u64().unwrap_or(0), newest, from_device: None, from_archive: true }.into());
                }
            } else {
                self.restored.push(seq, &obj);
                out.push(Ui::HistoryReceipt { group: gid, seq, from: sender, kind: obj["kind"].clone(), targets: obj["targets"].clone(),
                    through: obj["through"].clone() }.into());
            }
        }
        out.extend(self.apply_restored(now));
        out
    }

    /// Restored content and receipts are applied to their conversation's receipt state as history once this device
    /// is in that conversation (spec-gap 64); the rest wait.
    fn apply_restored(&mut self, now: i64) -> Vec<Event> {
        let groups = self.convs.iter().map(|(g, c)| (g.as_str(), c.conversation.as_str(), c.kind == "personal"));
        let mut out = vec![];
        for (g, items) in self.restored.ready(groups) {
            let Some(c) = self.convs.get_mut(&g) else { continue };
            let n = items.len();
            let emissions = c.receipts.restore(now, items);
            out.extend(self.receipt_sends(&g, emissions, now));
            out.push(Ui::HistoryApplied { group: g, items: n }.into());
        }
        out
    }

    /// A signed introduction or grant delivered through the mailbox (M§14.1, spec-gap 54), verified as a credential.
    /// It waits when the DID document it is verified with is not held (spec-gap 274).
    fn first_contact_in(&mut self, item: &Value, now: i64) -> Vec<Event> {
        if self.first_contact_waits(item, now) { vec![] } else { self.first_contact_judged(item, now) }
    }

    /// [`Messenger::first_contact_in`], with the documents held.
    fn first_contact_judged(&mut self, item: &Value, now: i64) -> Vec<Event> {
        let ctx = self.ctx(now);
        // sealed purposes (M§6.9) open with the identity's key agreement key, derived from the identity key (spec-gap 55)
        // M§14.1 (2.0, spec-gap 240): to the identity, this device, or another it can verify as the identity's
        let own = |to: &str| to == self.keys.identity || to == self.keys.device.did() || self.identity_of_leaf(to, now).as_deref() == Some(self.keys.identity.as_str());
        let why = match first_contact::received_by(item, own, &ctx, now, &self.key_agreement_secrets()) {
            first_contact::Received::Request(req) => {
                if let Some(dead) = req.successor_of.clone() {
                    // M§7.5 (2.0, spec-gap 226): the device, which knows the roster, grants a member of the dead group
                    // that re-forms it, once per identity and predecessor, without asking its user
                    self.track_rosters();
                    let mut asked = json!({"identity": req.from, "successor_of": dead, "vouched": self.vouched.get(&dead), "blocked": self.blocked});
                    if let Some(roster) = self.successors.roster(&dead) {
                        asked["group"] = json!({"roster": roster});
                    }
                    if dsip_messaging::checks::check_successor_introduction(&asked)["verdict"] == "accept" {
                        let envelope = self.grant_valid(&req.from, Some(req.id.clone()), VOUCH_VALID_S, now);
                        // recorded when the grant is made: each device for itself
                        self.vouched.entry(dead.clone()).or_default().insert(req.from.clone());
                        return vec![Ui::SuccessorVouched { to: req.from, of: dead, request: req.id, envelope }.into()];
                    }
                    // refused: nothing of the device's own accord; the introduction is any other from that sender
                }
                let purpose = req.purpose.unwrap_or_else(|| "(sealed: this device holds no key agreement key)".to_string());
                // with the name and devices it claims (§19.4: claims, for the user to weigh)
                let mut kept = json!({"from": req.from, "purpose": purpose, "sealed": req.sealed, "expires_at": req.payload["expires_at"]});
                if let Some(identity) = req.payload.get("identity") {
                    kept["identity"] = identity.clone();
                }
                if let Some(card) = &req.profile {
                    kept["profile"] = card.clone();
                }
                kept["profile_cards"] = json!(req.profile_cards);
                self.requests.insert(req.id.clone(), kept);
                // M§6.9: a sealed purpose never travels in the clear
                let on_wire = req.payload.get("purpose").is_some();
                return vec![Ui::Request { id: req.id, from: req.from, purpose, sealed: req.sealed, purpose_on_wire: on_wire,
                                          profile: req.profile, profile_cards: req.profile_cards }.into()];
            }
            first_contact::Received::Grant(g) => {
                // M§5.7: listed at the mailbox, however it came. One held already was deposited again: "a device that
                // holds the grant already ignores the copy"
                if self.held.hold(&g.from, &g.envelope, false) {
                    self.grants_held.entry(g.from).or_insert(g.envelope);
                    return vec![];
                }
                // Impl: a grant is presented for this identity, so one addressed to a device takes no other's place
                if g.to == self.keys.identity || !self.grants_held.contains_key(&g.from) {
                    self.grants_held.insert(g.from.clone(), g.envelope);
                }
                return vec![Ui::Granted { by: g.from, scope: g.scope, request: g.request, profile: g.profile,
                                          profile_sent: g.profile_sent, profile_cards: g.profile_cards }.into()];
            }
            first_contact::Received::DoesNotVerify => format!("{} {}: does not verify", s_of(&item["class"]), item["cursor"]),
            first_contact::Received::BadIntroduction { id, code, .. } => format!("introduction {id}: {code}"),
            first_contact::Received::NoMessageScope { id, from } => format!("grant {id} from {from}: no dsip.message scope"),
        };
        vec![Ui::Dropped { why }.into()]
    }
}



/// How long an introduction lives (§19.4: until its `expires_at`), in seconds.
const INTRODUCTION_TTL_S: i64 = 7 * 86_400;

/// How long a successor's creator waits for every member's grant, from its first introduction naming the dead
/// group, before it creates the successor with the members that have granted, in seconds.
///
/// Spec: M§7.5 ("a successor may omit members"; "a member whose devices are all away is re-added when one returns").
/// The rule, and the decision it records, are [`Messenger::successor_grants`]'s.
pub const SUCCESSOR_WAIT_S: i64 = 30;

/// A successor this device created without some members of the dead group's last roster (M§7.5).
#[derive(Debug, Clone, Default, serde::Serialize, serde::Deserialize)]
struct LeftOut {
    /// The successor.
    group: String,
    /// The members of the last roster it does not hold yet, by identity.
    members: BTreeSet<String>,
}

/// How long the grant a device gives a successor's creator of its own accord is valid, in seconds.
///
/// Spec: M§7.5 (2.0, spec-gap 226: at most 7 days).
const VOUCH_VALID_S: i64 = 7 * 86_400;

/// Whether a refusal of a deposit to the hub is an outage (M§9.4): unreachable, or unable to store (spec-gap 99).
pub(crate) fn is_outage(reason: &str) -> bool {
    matches!(reason, "mailbox.hub-unreachable" | "mailbox.quota-exceeded")
}

/// What a call to the device refused, as text for the host to show.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Error(pub String);

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Error {}

impl From<&str> for Error {
    fn from(s: &str) -> Error {
        Error(s.to_string())
    }
}

impl From<String> for Error {
    fn from(s: String) -> Error {
        Error(s)
    }
}

fn err(e: impl std::fmt::Display) -> Error {
    Error(e.to_string())
}

/// A 32-byte seed from 64 hex characters.
pub fn unhex(s: &str) -> Result<[u8; 32], Error> {
    let s = s.trim();
    if s.len() != 64 {
        return Err(Error::from("seed must be 64 hex chars"));
    }
    let mut out = [0u8; 32];
    for (i, c) in s.as_bytes().chunks(2).enumerate() {
        out[i] = u8::from_str_radix(std::str::from_utf8(c).map_err(err)?, 16).map_err(err)?;
    }
    Ok(out)
}
