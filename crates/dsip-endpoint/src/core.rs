//! The endpoint core: inbound verification → `dsip_session::Endpoint` → outbound payloads.
//!
//! Spec: §12 (the engine decides *what* to send), §14.2 (offer in invite,
//! selection in answer), §14.4 (screening: constrained `recvonly` selection),
//! §16.2–§16.3 (codec objects; SDP as a transport binding object under
//! `transport:webrtc`), §12.12 (`info` with `about: transport:webrtc` carries
//! ICE candidates), §19.4 (introduction/grant payloads), §7.4 (our delegation
//! rides in every header so peers learn and verify our identity — spec-gap 8).
//!
//! Impl (spec-gap 16): the WebRTC Media Binding document referenced by §12.12
//! and §16.3 does not exist yet. This core carries the SDP offer/answer as
//! `transports[].sdp` on `invite`/`update`/`answer` and trickle candidates as
//! `info.data.candidates` in the shape of the §12.12 example.
//!
//! Sealed presence (P§12): the engine decides which keys a grant carries and when a scope rotates (P§12.3, P§12.5);
//! the core seals those keys into the grants it signs, opens them from the grants it holds, seals the device's records
//! at the current epoch, opens a watched identity's records, and sends the revocations a rotation chain needs (P§7).

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use dsip_core::delegation::DelegationLifetime;
use dsip_core::did::StaticResolver;
use dsip_core::envelope::{sign_presenting_with, Context, Envelope};
use dsip_core::keys::KeyPair;
use dsip_core::presence_seal;
use dsip_core::ulid::Ulid;
use dsip_core::version::{version_block, Supported};
use dsip_core::wire::holds_only_integers;
use dsip_session::endpoint::Grant;
use dsip_session::event::SendMsg;
use dsip_session::{DropReason, Emission, Endpoint, EndpointConfig, Event, LocalEvent, Message, PresenceKeys, PresenceKeysConfig, SessionState};

use crate::error::{Error, Result};
use crate::sealing::RecipientKey;
use crate::verify::{verify_frame_with, SeenIds};

/// Interactive Media Profile identifier. Spec: §17.
pub const PROFILE: &str = "interactive-media/1.0";

/// Key material and claims of this endpoint.
#[derive(Clone)]
pub struct IdentityKeys {
    /// Controller DID (the identity).
    pub identity: String,
    /// Device key: signs everything on the wire.
    pub device: KeyPair,
    /// Controller→device delegation (§7.4), presented inline in every header.
    pub delegation: Envelope,
    /// Display name — a claim (§18.2).
    pub display_name: String,
}

/// How long an invite is valid, seconds, unless [`Core::set_invite_validity`] says longer. Spec: §12.9.
pub const INVITE_VALIDITY_S: i64 = 30;

/// Core configuration.
#[derive(Debug, Clone, Default)]
pub struct CoreConfig {
    /// Offer video in invites.
    pub video: bool,
    /// Timer overrides (seconds).
    pub t_establish: Option<i64>,
    /// T-Ring override.
    pub t_ring: Option<i64>,
    /// T-Ring-Local override.
    pub t_ring_local: Option<i64>,
    /// §19.4: reject invites from identities holding no grant.
    pub first_contact_required: bool,
    /// B§7.1 (spec-gap 214): put a contribution to the SRTP keys (`pq`) in each `transport:webrtc` offer this
    /// endpoint seals, and in its sealed answer to an offer that carried one. Only for a host whose media stack
    /// derives its keys as [`CoreEvent::MediaKeys`] says; contributions received are checked either way.
    pub pq_media: bool,
    /// §10.4: X-Wing seeds this endpoint opens sealed bodies with, by the DID they belong to (its identity and
    /// its device); the one matching an inbound payload's `to` is used.
    pub unseal_keys: Vec<(String, [u8; 32])>,
    /// §8.1: when a frame is signed, or carries a delegation issued, under a `did:web` whose document the core does
    /// not hold, hold the frame and ask the host for the document ([`CoreEvent::Resolve`]) instead of verifying
    /// without it. The host answers with [`Core::resolved`]. A host that cannot fetch leaves this off.
    pub resolve_on_demand: bool,
    /// P§12: seal this device's presence records and put keys in the grants it issues; `None` seals nothing (a
    /// grantee still opens the keys of the grants it holds). The identity's X-Wing seed is the
    /// [`CoreConfig::unseal_keys`] entry of the identity (P§12.1).
    pub presence: Option<PresenceSealing>,
    /// §19.4: whether an invite sent under a held grant presents the signed grant in `claims`
    /// ([`Core::set_grant_claims`]).
    pub grant_claims: GrantClaims,
    /// §7.4 "Lifetime": whether a peer's delegation that lasts longer than 30 days is refused, the rule and the default,
    /// or let through while clients from before the rule are in use ([`DelegationLifetime`]; 2.0, spec-gap 231).
    pub delegation_lifetime: DelegationLifetime,
}

/// Whether an invite sent under a held grant presents the signed grant in `claims`, beside its id in `grant`.
///
/// Spec: §19.4, W§5.1 "Whose call" (2.0, spec-gap 242) — a caller SHOULD present the grant it holds.
/// Impl (DSIP spec-gap 242): `Omitted` is a deployment transition setting. A host sets it while callees or relays from
/// before spec-gap 242 are in use: they refuse an invite that has `claims` (`schema-invalid`). A callee registered
/// `callers: granted` is then not woken by its calls, which are held and delivered as any other. `Presented`, the
/// default, is what the spec recommends. A `subscribe` presents its grants either way (§9.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum GrantClaims {
    /// The invite presents the signed grants held from the callee's identity.
    #[default]
    Presented,
    /// The invite names the grant by its id only, as before spec-gap 242.
    Omitted,
}

impl std::str::FromStr for GrantClaims {
    type Err = String;

    fn from_str(s: &str) -> std::result::Result<GrantClaims, String> {
        match s {
            "presented" => Ok(GrantClaims::Presented),
            "omitted" => Ok(GrantClaims::Omitted),
            other => Err(format!("`{other}` is neither `presented` nor `omitted`")),
        }
    }
}

impl std::fmt::Display for GrantClaims {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            GrantClaims::Presented => "presented",
            GrantClaims::Omitted => "omitted",
        })
    }
}

/// What a device seals, and how often it may rotate.
///
/// Spec: P§12.5, P§12.6 (sealing is chosen per audience), P§8 (T-Presence-Rotate).
#[derive(Debug, Clone, Default)]
pub struct PresenceSealing {
    /// The scopes sealed: `main` (records with no audience) and audience tags ([`Core::audience_tag`]).
    pub sealed: BTreeSet<String>,
    /// The labels of the sealed audiences this device holds (P§12.1): the tag of each is sealed as if [`Self::sealed`]
    /// named it, and follows the identity's key agreement key when that changes (P§12.5, spec-gap 236). A grant that
    /// names a tag whose label is not here loses its audience's keys at that change.
    pub audiences: BTreeSet<String>,
    /// T-Presence-Rotate override (seconds; clamped to P§8's bounds).
    pub t_rotate: Option<i64>,
}

/// Seconds a frame waits for the documents it needs before it is verified without them (and rejected).
pub const RESOLVE_WAIT_S: i64 = 10;
/// Seconds after a failed fetch before the core asks for the same DID again.
pub const RESOLVE_RETRY_S: i64 = 60;
/// Frames held at once, and DIDs asked for at once. A frame is held before the delegation it carries can be checked, so
/// a sender can cause a fetch (§8.4); past these bounds a frame is verified at once, as without on-demand resolution.
pub const RESOLVE_MAX_HELD: usize = 64;
/// See [`RESOLVE_MAX_HELD`].
pub const RESOLVE_MAX_PENDING: usize = 16;
/// Documents fetched on demand that are held at once: at the bound the one fetched first gives way, and is asked for again
/// when a frame needs it. Documents the host gave are not counted. Failures remembered are bounded by the same number.
pub const RESOLVE_MAX_DOCUMENTS: usize = 512;
/// How many of our own `subscribe` ids the core remembers to recognise their refusals (§9.3).
/// Impl: a host renews each watch with a fresh `subscribe` (a renewal replaces, §9.3), so only recent ids matter.
const SUBSCRIPTIONS_KEPT: usize = 64;

/// The most `claims` an `invite` carries. Spec: §19.4 (2.0, spec-gap 242)
const INVITE_CLAIMS_MAX: usize = 4;

/// How many withdrawn grants are remembered ([`ContactFile::grant_revocations`]); past it the earliest withdrawn goes.
/// Impl (DSIP spec-gap 235): the authority holds each revocation itself; this is for one that lost or never had it.
pub const WITHDRAWN_KEPT: usize = 1_000;

/// How many `grant-revocation`s are sent again at one bind ([`Core::grant_revocations_again`]).
pub const REVOCATIONS_AGAIN: usize = 64;

/// A grant this endpoint withdrew at its authority.
///
/// Spec: §19.4 (spec-gap 147).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Withdrawn {
    /// Whom it had been granted to.
    pub grantee: String,
    /// The grant's `valid_until`: its revocation is held until then.
    pub valid_until: i64,
    /// When it was withdrawn; 0 in what an older file says.
    #[serde(default)]
    pub at: i64,
}

/// Persisted first-contact state.
///
/// Spec: §19.4 — "The recipient's endpoint and relay record the grant; the grantee also holds the signed grant."
#[derive(Debug, Default, Clone, Serialize, Deserialize)]
pub struct ContactFile {
    /// Identities admitted without a grant.
    #[serde(default)]
    pub allow: Vec<String>,
    /// Grants we issued.
    #[serde(default)]
    pub grants_issued: std::collections::BTreeMap<String, Grant>,
    /// Grants we hold.
    #[serde(default)]
    pub grants_held: std::collections::BTreeMap<String, Grant>,
    /// Grants we revoked whose `valid_until` has not passed: a grant may follow each (§19.4 "Granting again after a
    /// revocation", spec-gap 216).
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub grants_revoked: std::collections::BTreeMap<String, dsip_session::endpoint::RevokedGrant>,
    /// Learned device → identity mapping, as a record of what was known. A link is restored from
    /// [`ContactFile::peer_delegations`] only: an entry here with no delegation behind it is not loaded.
    #[serde(default)]
    pub identities: std::collections::BTreeMap<String, String>,
    /// The delegations of other devices this endpoint verified and has not seen run out, as compact serializations:
    /// what each entry of `identities` came from.
    ///
    /// Spec: §7.4 "What a delegation made lasts as long as the delegation" (2.0, spec-gap 234) — an endpoint does not
    /// keep a link across a restart without the delegation it came from. Each is verified again when it is loaded.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub peer_delegations: Vec<String>,
    /// The grants this endpoint withdrew at its authority, each grant of a chain by itself, until its `valid_until`: a
    /// `grant-revocation` of each goes to the authority again at every bind ([`Core::grant_revocations_again`]). A file
    /// from before has none, and then those in `grants_revoked` are sent.
    ///
    /// Spec: §12.9 "What survives a restart", §19.4 (2.0, spec-gap 235).
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub grant_revocations: std::collections::BTreeMap<String, Withdrawn>,
    /// The `delegation-revocation` records this endpoint holds, as compact serializations: its own identity's, and
    /// those peers presented and it verified. Each is held again when the file is loaded, and counts in every
    /// verification from then on.
    ///
    /// Spec: §7.4 "Presented alongside" (2.0, spec-gap 232) — a receiver SHOULD keep the revocations it verified
    /// for every later verification.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub revocations: Vec<String>,
    /// Pending introductions received, id → `[identity, device]` (§19.4 requests surface); a grant after a restart
    /// needs them.
    #[serde(default)]
    pub requests: std::collections::BTreeMap<String, (String, String)>,
    /// Introductions sent and not yet answered, id → recipient identity; a grant arriving after a restart needs them.
    #[serde(default)]
    pub pending_sent: std::collections::BTreeMap<String, String>,
    /// Out-of-band contact tokens issued and unused, token → grant id (single use; §19.4).
    #[serde(default)]
    pub tokens: std::collections::BTreeMap<String, String>,
    /// The signed grants we hold, by grant id, as compact serializations (`protected.payload.signature`): what a
    /// grantee presents where a grant is checked as a credential — a mailbox's `key-package-fetch` (M§14.2).
    ///
    /// Spec: §19.4 — "the grantee also holds the signed grant".
    #[serde(default)]
    pub grant_frames: std::collections::BTreeMap<String, String>,
    /// The presence key state: epochs, rotations waiting, and the epochs held from each grantor (P§12.4, P§12.5).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub presence_keys: Option<PresenceKeys>,
    /// The presence keys held, grantor identity → `kid` → the key, unpadded base64url (P§12.4).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub presence_held: BTreeMap<String, BTreeMap<String, String>>,
    /// The key records (§7.2) of the `did:dsip` identities our grants name, issued and held, unpadded base64url.
    ///
    /// Spec: §7.2, §10.4 rule 3, P§12.5 — a grant that follows a rotation is sealed to the grantee's `#ka` key, and
    /// the one who rotates may not have heard from the grantee since it started.
    /// Impl: kept with the grants because an endpoint that starts again holds no record until an envelope presents
    /// one, and a re-grant is not an answer to anything. A record counts only for the DID it hashes to, so a file
    /// that was changed gains nothing by it. Only identities are kept: a device's record comes with what it signs.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub key_records: Vec<String>,
    /// The key agreement delegations held of other identities (§7.3, spec-gap 179), as [`Core::hold_key_agreement`]
    /// took them.
    ///
    /// Spec: §7.3, §10.4 rule 3, P§12.5. Impl: kept for the reason the key records are: a re-grant made after a
    /// restart is sealed to the grantee's key agreement key, and without its delegation that would be its key record's
    /// own `#ka`, which only a device holding the grantee's identity key opens. Each is verified again when it is used.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub key_agreements: Vec<Value>,
    /// A mark of the identity secret this device's presence keys were last derived from (P§12.1's `s`): a key derived
    /// from it under a name no key id has, unpadded base64url. Never the secret, nor a key any record is sealed with.
    ///
    /// Spec: P§12.1, P§12.5. Impl: see [`Core::load_contacts`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub presence_secret: Option<String>,
    /// The grants a change of the key agreement key issued that the host has not said it sent ([`Core::grant_sent`]):
    /// their grantees hold the grant before, which the next one they are sent follows.
    ///
    /// Spec: P§12.5 "A new key agreement key" (2.0, spec-gap 236), §19.4 (a grant follows one its grantee holds).
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub grants_unsent: BTreeSet<String>,
    /// The ids of introductions received → their `expires_at`: each is received once, across a restart too.
    ///
    /// Spec: §12.9 "What survives a restart" (2.0, spec-gap 235). A file written before it was kept has none.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub introductions_seen: BTreeMap<String, i64>,
    /// The ids tracked for the replay window, each with when it may be forgotten ([`Core::replay_ids`]).
    ///
    /// Spec: §12.9 "What survives a restart" (2.0, spec-gap 235). A file written before it was kept has none.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub replay_ids: Vec<(String, i64)>,
}

/// Devices of others whose link, delegations and key records are held at once. A person talks to a few hundred people;
/// at the bound the devices heard from longest ago give way, and are known again by the next thing they send. A device
/// in a call, and those of the identities the first-contact state names, stay whatever the number.
pub const PEERS_KEPT: usize = 512;
/// Of these, devices of one identity: a phone, a computer and a tablet, replaced a few times over.
pub const PEERS_PER_IDENTITY: usize = 16;
/// Delegations held of one device: the one it presents, and earlier ones that may end later.
const DELEGATIONS_PER_DEVICE: usize = 4;
/// Key records given by the host ([`Core::hold_key_records`]) that are held at once: those of the callees it looked up
/// last. One that is needed ([`PEERS_KEPT`] says which are) stays.
pub const GIVEN_RECORDS_KEPT: usize = 1_024;
/// Offers held of one call: the invite's, which a late answer of another device is checked against, the update that is
/// outstanding, and one before it whose answer may still come (§12.8 rule 7).
const OFFERS_PER_CALL: usize = 3;
/// Seconds between two passes over the introductions received ([`dsip_session::endpoint::Contacts::forget_introductions`]):
/// they are kept for days, so a pass each second would look at the same ones again.
const INTRODUCTIONS_SWEEP_S: i64 = 60;

/// How many replay ids [`Core::replay_ids`] gives; past it the ones to be forgotten first are left out.
const REPLAY_IDS_KEPT: usize = 10_000;

/// What the core hands back to its host.
#[derive(Debug, serde::Serialize)]
#[cfg_attr(feature = "ts", derive(tsify::Tsify))]
#[serde(rename_all = "snake_case")]
#[allow(clippy::large_enum_variant)] // an event is built once and consumed at once; boxing the message would cost an allocation per event
pub enum CoreEvent {
    /// Transmit this frame.
    Send {
        /// The exact text frame (one `ws/2.0` message).
        frame: String,
        /// Message type.
        #[serde(rename = "type")]
        msg_type: String,
        /// Session (or message id for session-less types).
        session: String,
        /// Destination DID.
        to: String,
    },
    /// An engine emission other than a send (timers, ui, media, drops, refusals).
    Emission(Emission),
    /// A verified inbound message was handed to the engine.
    Received {
        /// Abbreviated message.
        message: Message,
        /// The signer's identity (subject of a presented, valid delegation; else the signer).
        identity: String,
        /// `identity.display_name` claim, if any.
        #[cfg_attr(feature = "ts", tsify(type = "string | null"))]
        display_name: Option<String>,
        /// The full decoded payload (hosts read SDP / candidates from it).
        #[cfg_attr(feature = "ts", tsify(type = "unknown"))]
        payload: Value,
        /// The engine refused the message (§12.2: its sender is no party to the session it names; or the session's
        /// state does not admit it). A host applies nothing of a refused message: no description, no candidate.
        refused: bool,
    },
    /// An inbound frame was rejected.
    Rejected {
        /// Verdict code (kebab-case).
        code: String,
        /// Human detail.
        detail: String,
    },
    /// B§7.1 (spec-gap 214): how the SRTP keys of the DTLS association made under this offer and answer are derived.
    /// With both contributions, the keying material DTLS exports goes through
    /// `dsip_webrtc_binding::pq::mix(ekm, pq_offer, pq_answer, offer_id, answer_id)`; with neither, it is used as RFC
    /// 5764 has it. Emitted once per offer, only with [`CoreConfig::pq_media`]: when this endpoint sends its answer,
    /// and when the answer to its offer passes the binding's checks.
    MediaKeys {
        /// The session.
        session: String,
        /// The `id` of the message that carried the offer.
        offer_id: String,
        /// The `id` of the answer.
        answer_id: String,
        /// The offer's contribution (the descriptor's `pq`), when offer and answer both carried one.
        #[cfg_attr(feature = "ts", tsify(type = "string | null"))]
        pq_offer: Option<String>,
        /// The answer's.
        #[cfg_attr(feature = "ts", tsify(type = "string | null"))]
        pq_answer: Option<String>,
    },
    /// Whether the bodies of `session` are sealed: said with the first message of the session that carries a sealable
    /// field, sent or received, and again when one goes or comes in clear after that. `false` stays `false` for the
    /// session ([`Core::bodies_sealed`]). A host shows its user, for as long as the session lasts, that its bodies are
    /// not sealed: the relays on the way read them.
    ///
    /// Spec: §10.4 "Who seals" (2.0, spec-gap 257).
    Bodies {
        /// The session.
        session: String,
        /// Whether they are.
        sealed: bool,
    },
    /// Fetch the DID document of `did` (a `did:web`) and pass the outcome to [`Core::resolved`]. Emitted only with
    /// [`CoreConfig::resolve_on_demand`]; the frame that needs it is held meanwhile.
    Resolve {
        /// The DID.
        did: String,
    },
}

/// How many entries [`Core::holdings`] found of each kind.
///
/// Spec: none (infrastructure).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub struct Holdings {
    /// Sessions, ended ones included.
    pub sessions: usize,
    /// Offers, ours and theirs.
    pub offers: usize,
    /// Devices whose identity is known.
    pub links: usize,
    /// Delegations of other devices.
    pub delegations: usize,
    /// Key records.
    pub key_records: usize,
    /// Revocations.
    pub revocations: usize,
    /// Introductions waiting for this user's answer.
    pub requests: usize,
}

/// A device this core heard from.
struct Peer {
    /// Whom it acted for then.
    identity: String,
    /// When it was last heard from, as a count of the frames taken.
    heard: u64,
}

/// A frame held until the documents it needs arrive.
struct Held {
    frame: String,
    since: i64,
    dids: Vec<String>,
}

/// What a host adds to an invite it places.
#[derive(Debug, Clone, Default, serde::Deserialize)]
#[cfg_attr(feature = "ts", derive(tsify::Tsify))]
#[serde(default)]
pub struct Invite {
    /// The SDP offer, carried as the transport binding object (§16.3).
    #[cfg_attr(feature = "ts", tsify(optional))]
    pub sdp: Option<String>,
    /// `identity.claims` (§18.1: claims, never badges; e.g. a gateway's PSTN caller claim, a `tel` binding N§4).
    #[cfg_attr(feature = "ts", tsify(type = "unknown[]", optional))]
    pub claims: Vec<Value>,
    /// Changes to this invite's offer.
    #[cfg_attr(feature = "ts", tsify(optional))]
    pub patch: InvitePatch,
    /// The user, told that the relays on the way will read what is otherwise sealed, chose to place this call although
    /// the callee's key agreement key was not found. It counts for this one attempt and is not kept; when a key is held,
    /// it changes nothing. Never set by a program for its user: an application asks each time, and one with no user
    /// present sets it from its operator's configuration.
    ///
    /// Spec: §10.4 "A key that was not found" (2.0, spec-gap 257).
    #[cfg_attr(feature = "ts", tsify(optional))]
    pub clear_without_key: bool,
}

/// Changes to one invite's offer.
#[derive(Debug, Clone, Default, PartialEq, serde::Deserialize)]
#[cfg_attr(feature = "ts", derive(tsify::Tsify))]
pub struct InvitePatch {
    /// Every media descriptor's `direction` (Recording Profile C§6: a recording session offers `sendonly`).
    #[serde(default)]
    #[cfg_attr(feature = "ts", tsify(optional))]
    pub direction: Option<String>,
    /// `recording_session` metadata (Recording Profile C§6).
    #[serde(default)]
    #[cfg_attr(feature = "ts", tsify(type = "unknown", optional))]
    pub recording_session: Option<Value>,
    /// The PSTN number asked of the gateway named by `to` (N§4.1).
    #[serde(default)]
    #[cfg_attr(feature = "ts", tsify(type = "unknown", optional))]
    pub destination: Option<Value>,
    /// Offer video in this invite (B§3.4), or not, whatever the endpoint's default (`CoreConfig::video`). Its media leg
    /// must have a video section to match (B§2.1): [`crate::MediaRequest::Offer`]'s `video` says so.
    #[serde(default)]
    #[cfg_attr(feature = "ts", tsify(optional))]
    pub video: Option<bool>,
}

impl InvitePatch {
    fn is_empty(&self) -> bool {
        *self == InvitePatch::default()
    }
}

/// A host request: an engine event, with the data the host supplies for the message it sends.
///
/// Spec: none (infrastructure) — the engine events are [`LocalEvent`]; this adds what a host supplies beside them.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub enum Command {
    /// Place a call (`invite`).
    PlaceCall {
        /// Session (= invite) id.
        session: String,
        /// Addressed identity or device DID.
        to: String,
        /// What the host adds to the invite.
        invite: Invite,
    },
    /// Answer an offered session.
    Accept {
        /// Session id.
        session: String,
        /// `answered_by` (default `user`, §14.3).
        answered_by: Option<String>,
        /// The SDP answer (§16.3).
        sdp: Option<String>,
    },
    /// Send an `update`.
    Update {
        /// Session id.
        session: String,
        /// Update id.
        id: String,
        /// Optional role-transition signal (§14.4).
        answered_by: Option<String>,
        /// Seconds the update may be answered in (§12.8 rule 7); §12.9's 30 when `None`. Longer for one a person at the
        /// far end has to say yes to.
        validity: Option<i64>,
        /// Hold the call (§12.8 "Hold"): every descriptor is marked, the directions in it and in the SDP are set to the
        /// hold's, whatever `sdp` says. Without it the update ends a hold of ours, once it is answered.
        hold: bool,
        /// With `hold`: something will be played, so the audio is offered `sendonly`.
        hold_audio: bool,
        /// The SDP re-offer (§16.3).
        sdp: Option<String>,
    },
    /// Answer the peer's outstanding update.
    AnswerUpdate {
        /// Session id.
        session: String,
        /// The update id.
        in_reply_to: String,
        /// `answered_by` (default `user`).
        answered_by: Option<String>,
        /// The SDP answer (§16.3).
        sdp: Option<String>,
    },
    /// Send an `info` to the WebRTC binding (§12.12).
    Info {
        /// Session id.
        session: String,
        /// Its `data`, e.g. `{candidates, end_of_candidates}` (B§4).
        data: Value,
    },
    /// Any other engine event; it carries nothing from the host.
    Engine(LocalEvent),
}

impl From<LocalEvent> for Command {
    fn from(ev: LocalEvent) -> Command {
        Command::Engine(ev)
    }
}

/// The core.
pub struct Core {
    keys: IdentityKeys,
    cfg: CoreConfig,
    /// Seconds an invite is valid ([`Core::set_invite_validity`]).
    invite_validity: i64,
    supported: Supported,
    resolver: StaticResolver,
    /// Verified key agreement delegations of other identities (§7.3, spec-gap 179), from their hints: what is sealed
    /// to them goes to the key the current one names.
    key_agreements: Vec<Value>,
    /// [`ContactFile::presence_secret`] as loaded: a run that seals nothing derives no keys, and leaves it as it was.
    presence_secret: Option<String>,
    /// [`ContactFile::grants_unsent`].
    grants_unsent: BTreeSet<String>,
    /// What the engine emitted while the contacts were loaded ([`Core::load_contacts`]), for the next step.
    deferred: Vec<Emission>,
    ep: Endpoint,
    seen: SeenIds,
    /// Offers by session id (invite) or update id, ours and theirs.
    offers: HashMap<String, Value>,
    /// The keys in `offers` of each session, its invite's first: they go with it.
    session_offers: HashMap<String, Vec<String>>,
    /// What was chosen for, and is known of, the bodies of each session (§10.4).
    bodies: crate::sealing::Sessions,
    /// What the message just built made of its session's status, said after it ([`CoreEvent::Bodies`]).
    bodies_changed: Option<bool>,
    /// The invite being placed may go in clear ([`Invite::clear_without_key`]).
    pending_clear: bool,
    /// Signed grants held, by id, compact (§19.4; presented as credentials, M§14.2).
    grant_frames: std::collections::BTreeMap<String, String>,
    /// Ids of the `subscribe`s we signed, newest last (bounded): a `reject` or `error` naming one in `session` answers
    /// our subscription (§9.3), not a §12 session.
    subscriptions: std::collections::VecDeque<String>,
    /// Verified delegations of other devices, by device.
    peer_delegations: BTreeMap<String, Vec<Envelope>>,
    /// The devices heard from ([`PEERS_KEPT`]).
    peers: HashMap<String, Peer>,
    /// Frames taken, for [`Peer::heard`].
    heard: u64,
    /// The DIDs of peers whose key record came with what they sent: the record goes when the peer is forgotten. One
    /// the host gave does not.
    learned: std::collections::HashSet<String>,
    /// The DIDs of the key records the host gave, the latest last.
    given: std::collections::VecDeque<String>,
    /// When the introductions received were last gone through.
    introductions_swept: i64,
    /// `delegation-revocation` records this endpoint holds (§7.4, v0.8): applied to every verification of what is about
    /// their subject.
    revocations: Vec<Envelope>,
    /// The subject of each of `revocations`, in the same order: a frame is verified with those about its delegations.
    revocation_subjects: Vec<String>,
    pending_sdp: Option<String>,
    /// B§7.1: [`CoreEvent::MediaKeys`] made while a message was built, sent on after it.
    media_keys: Vec<CoreEvent>,
    /// B§7.1: the offers whose keys were said (one association, one derivation: a later answer of a fork changes
    /// nothing).
    media_keyed: BTreeSet<String>,
    /// Video codec ids the next offer lists (B§3.4 registry ids); a host sets them from the SDP it will supply.
    video_codecs: Vec<String>,
    /// This side's recording declaration (Recording Profile C§3), carried on every invite, answer and update.
    recording: Option<serde_json::Value>,
    /// Changes to the invite being placed (C§6, N§4.1).
    invite_patch: Option<InvitePatch>,
    /// `identity.claims` to put on the next invite (a gateway's PSTN caller claim, §18.1).
    pending_claims: Vec<Value>,
    /// The profile card the grant being issued carries (§19.4, `profile-card/1.0`), taken when it is built.
    pending_profile: Option<Value>,
    pending_info_data: Option<Value>,
    counter: u64,
    /// Frames waiting for documents ([`CoreConfig::resolve_on_demand`]).
    held: Vec<Held>,
    /// DIDs asked of the host and not yet answered.
    resolving: std::collections::HashSet<String>,
    /// DIDs whose fetch failed, until when the core does not ask again.
    failed: HashMap<String, i64>,
    /// The DIDs whose documents were fetched, in the order they came ([`RESOLVE_MAX_DOCUMENTS`]).
    fetched: std::collections::VecDeque<String>,
    /// The clock the engine's grant id mint reads: the `now` of the call being handled.
    clock: Arc<AtomicI64>,
    /// Presence keys held, grantor identity → `kid` → key, for the epochs the engine keeps (P§12.4).
    held_keys: BTreeMap<String, BTreeMap<String, [u8; 32]>>,
    /// Our presence authority (the relay we are bound to): where the revocations of a rotation chain go (P§7).
    authority: Option<String>,
    /// The grants we had issued before the request being handled: a revoked grant's grantee and `valid_until`.
    issued_before: BTreeMap<String, Grant>,
    /// The grants we revoked, by id: [`ContactFile::grant_revocations`].
    withdrawn: BTreeMap<String, Withdrawn>,
}

/// Of the `delegation-revocation` records `held`, those `identity` presents with what it signs at `now`: its own,
/// the newest first, each until D-Delegation after its `revoked_at`, when no delegation it covers can still be live.
/// None for an identity that is not a `did:dsip`: one with a DID document publishes its revocations there. A host
/// that has no [`Core`] yet (the first `hello`) reads them from the [`ContactFile`].
///
/// Spec: §7.4 "Presented alongside" (2.0, spec-gap 232) — a device of a `did:dsip` identity SHOULD present its
/// identity's revocations in every `hello` and in every `invite` and `grant` it sends, the newest first when there
/// are more than 4, until D-Delegation after each one's `revoked_at`; DHT Hints Profile §2.1.
pub fn presentable_revocations(identity: &str, held: &[Envelope], now: i64) -> Vec<Envelope> {
    if !identity.starts_with("did:dsip:") {
        return vec![];
    }
    let mut own: Vec<(i64, &Envelope)> = held
        .iter()
        .filter_map(|r| dsip_core::delegation::revocation_unchecked(r).map(|v| (v, r)))
        .filter(|(v, _)| v.subject == identity && v.revoked_at.saturating_add(dsip_core::delegation::DELEGATION_MAX_LIFETIME_S) > now)
        .map(|(v, r)| (v.revoked_at, r))
        .collect();
    own.sort_by_key(|(at, _)| std::cmp::Reverse(*at));
    own.into_iter().map(|(_, r)| r.clone()).collect()
}

impl ContactFile {
    /// The revocations this file holds that `identity` presents at `now` ([`presentable_revocations`]).
    ///
    /// Spec: §7.4 "Presented alongside" (2.0, spec-gap 232).
    pub fn presented_revocations(&self, identity: &str, now: i64) -> Vec<Envelope> {
        let held: Vec<Envelope> = self.revocations.iter().filter_map(|c| Envelope::from_compact(c)).collect();
        presentable_revocations(identity, &held, now)
    }
}

impl Core {
    /// Create a core at clock `now` (seconds).
    pub fn new(keys: IdentityKeys, cfg: CoreConfig, resolver: StaticResolver, now: i64) -> Core {
        let mut c = EndpointConfig::from_vector(&json!({
            "self": {"device": keys.device.did(), "identity": keys.identity},
            "start": now,
        }));
        if let Some(t) = cfg.t_establish {
            c.t_establish = t.clamp(5, 60);
        }
        if let Some(t) = cfg.t_ring {
            c.t_ring = t.clamp(30, 300);
        }
        if let Some(t) = cfg.t_ring_local {
            c.t_ring_local = t.clamp(30, 300);
        }
        c.first_contact_required = cfg.first_contact_required;
        let secret = cfg.unseal_keys.iter().find(|(did, _)| *did == keys.identity).map(|(_, sk)| *sk);
        let tag = |label: &String| secret.map(|sk| presence_seal::audience_tag(&sk, &keys.identity, label));
        c.presence_keys = cfg.presence.as_ref().map(|p| PresenceKeysConfig {
            sealed: p.sealed.iter().cloned().chain(p.audiences.iter().filter_map(tag)).collect(),
            t_rotate: p.t_rotate.unwrap_or(dsip_session::endpoint::T_PRESENCE_ROTATE.0).clamp(dsip_session::endpoint::T_PRESENCE_ROTATE.1, dsip_session::endpoint::T_PRESENCE_ROTATE.2),
            grant_ids: vec![],
        });
        let clock = Arc::new(AtomicI64::new(now));
        let mut ep = Endpoint::new(c);
        ep.set_ringing_limits(Some(dsip_session::RingingLimits::default()));
        {
            // P§12.5: a re-grant's id, a ULID of the time it is issued (its `issued_at`)
            let (clock, counter) = (clock.clone(), AtomicU64::new(0));
            ep.set_grant_ids(Box::new(move || {
                let n = counter.fetch_add(1, Ordering::Relaxed) % 1000;
                Ulid::generate_at(clock.load(Ordering::Relaxed) as u64 * 1000 + n).to_string()
            }));
        }
        Core {
            keys,
            cfg,
            invite_validity: INVITE_VALIDITY_S,
            key_agreements: vec![],
            presence_secret: None,
            grants_unsent: BTreeSet::new(),
            deferred: vec![],
            supported: Supported::all_known(),
            resolver,
            ep,
            seen: SeenIds::default(),
            offers: HashMap::new(),
            session_offers: HashMap::new(),
            grant_frames: Default::default(),
            bodies: Default::default(),
            bodies_changed: None,
            pending_clear: false,
            subscriptions: Default::default(),
            peer_delegations: BTreeMap::new(),
            peers: HashMap::new(),
            heard: 0,
            learned: Default::default(),
            given: Default::default(),
            introductions_swept: now,
            revocations: vec![],
            revocation_subjects: vec![],
            pending_sdp: None,
            media_keys: vec![],
            media_keyed: BTreeSet::new(),
            video_codecs: vec!["codec:video/h264".into()],
            recording: None,
            invite_patch: None,
            pending_claims: vec![],
            pending_profile: None,
            pending_info_data: None,
            counter: 0,
            held: vec![],
            resolving: Default::default(),
            failed: HashMap::new(),
            fetched: Default::default(),
            clock,
            held_keys: BTreeMap::new(),
            authority: None,
            issued_before: BTreeMap::new(),
            withdrawn: BTreeMap::new(),
        }
    }

    /// How much this core keeps for calls and for the peers it heard from, for a host's diagnostics.
    pub fn holdings(&self) -> Holdings {
        Holdings {
            sessions: self.ep.session_count(),
            offers: self.offers.len(),
            links: self.ep.identities().len(),
            delegations: self.peer_delegations.values().map(Vec::len).sum(),
            key_records: self.resolver.records().len(),
            revocations: self.revocations.len(),
            requests: self.ep.contacts.requests.len(),
        }
    }

    /// Our keys.
    pub fn keys(&self) -> &IdentityKeys {
        &self.keys
    }

    /// Supported versions.
    pub fn supported(&self) -> &Supported {
        &self.supported
    }

    /// The engine.
    pub fn endpoint(&self) -> &Endpoint {
        &self.ep
    }

    /// The engine, mutably (contacts seeding).
    pub fn endpoint_mut(&mut self) -> &mut Endpoint {
        &mut self.ep
    }

    /// Sign an application-built payload (publish, subscribe, provenance, …) with the device key,
    /// filling `id`/`from`/`issued_at`/`expires_at` when absent. A preset `from` equal to our identity
    /// is kept: the header delegation then binds the device signature to the identity (§7.4, spec-gap 8).
    ///
    /// Spec: §10.3 (2.0, spec-gap 247) — a payload with a number no receiver takes is not signed
    /// ([`Error::NumberRange`]).
    pub fn sign_payload(&mut self, mut p: Value, now: i64, ttl: i64) -> Result<String> {
        if !holds_only_integers(&p) {
            return Err(Error::NumberRange("the payload"));
        }
        if p.get("id").is_none() {
            p["id"] = self.new_id(now).into();
        }
        if p.get("from").and_then(Value::as_str) != Some(self.keys.identity.as_str()) {
            p["from"] = self.keys.device.did().into();
        }
        if p.get("issued_at").is_none() {
            p["issued_at"] = now.into();
        }
        if p.get("expires_at").is_none() {
            p["expires_at"] = (now + ttl).into();
        }
        if p["type"] == "subscribe" {
            self.subscriptions.push_back(p["id"].as_str().unwrap_or_default().to_string());
            if self.subscriptions.len() > SUBSCRIPTIONS_KEPT {
                self.subscriptions.pop_front();
            }
        }
        // §7.4 "Presented alongside" (2.0, spec-gap 232): an `invite` and a `grant` present our identity's revocations
        let revocations = if matches!(p["type"].as_str(), Some("invite" | "grant")) { self.presented_revocations(now) } else { vec![] };
        Ok(sign_presenting_with(&serde_json::to_vec(&p)?, &self.keys.device, &self.keys.device.kid(), vec![self.keys.delegation.clone()], self.presented_keys(), &revocations)
            .frame())
    }

    /// The X-Wing key agreement key of `did`, when it is held ([`Core::recipient_key`]).
    fn key_agreement_of(&self, did: &str, now: i64) -> Option<Vec<u8>> {
        match self.recipient_key(did, now) {
            RecipientKey::Held(k) => Some(k),
            _ => None,
        }
    }

    /// Whether an invite to `to` could be placed at `now`: [`Error::KeyNotFound`] when `to`'s key was not found and
    /// `invite` does not say that the user chose clear for this call. [`crate::Calls::place`] and [`Core::command`] ask
    /// it themselves; a host asks before work of its own, such as connecting to the callee's relay.
    ///
    /// Spec: §10.4 "A key that was not found" (2.0, spec-gap 257).
    pub fn may_place(&self, to: &str, invite: &Invite, now: i64) -> Result<()> {
        crate::sealing::decide(self.recipient_key(to, now), to, invite.clear_without_key).map(|_| ())
    }

    /// Whether the bodies of `session` are sealed, as [`CoreEvent::Bodies`] says it: `None` for a session that is over,
    /// is not known, or has carried nothing sealable yet.
    ///
    /// Spec: §10.4 "Who seals" (2.0, spec-gap 257).
    pub fn bodies_sealed(&self, session: &str) -> Option<bool> {
        self.bodies.sealed(session)
    }

    /// What is known at `now` of the X-Wing key agreement key of `did`: held (its resolved document's `keyAgreement`, else
    /// its current held key agreement delegation, else for a `did:dsip` the `#ka` key of its key record), or that there is
    /// none, or neither: it was not found, and a host looks it up ([`Core::hold_key_records`],
    /// [`Core::hold_key_agreement`], [`Core::resolved`] take what it finds).
    ///
    /// Spec: §10.4 rule 3, §7.3 (spec-gap 179), §7.2, §8.1 — never hint data: a delegation is the subject's own
    /// credential, and a key record hashes to its DID. §10.4 "A key that was not found" (2.0, spec-gap 257).
    pub fn recipient_key(&self, did: &str, now: i64) -> RecipientKey {
        let held = dsip_core::did::Resolver::resolve(&self.resolver, did);
        let document = held.as_ref().and_then(|d| d.xwing_key_agreement()).map(|k| dsip_core::did::jwk_ka(&k));
        let ctx = dsip_core::envelope::Context::new(now, &self.resolver).with_delegation_lifetime(self.cfg.delegation_lifetime);
        match dsip_schema::key_agreement::recipient_key(did, document.as_ref(), &self.key_agreements, &ctx) {
            Some((_, k)) => RecipientKey::Held(k),
            None => RecipientKey::absent(did, held.is_some()),
        }
    }

    /// The key records this endpoint presents with what it signs: its device's. Its identity's rides in the
    /// delegation's own header ([`dsip_core::delegation::issue`]).
    ///
    /// Spec: §7.2. Impl: presented with every envelope. §7.2 lets a sender leave them out within a connection or
    /// session once the receiver holds them; this endpoint does not track what each receiver holds.
    fn presented_keys(&self) -> Vec<String> {
        vec![self.keys.device.record_b64()]
    }

    /// Hold the key record of `did`, a peer, from those it presented: its later envelopes verify without it, and what
    /// is sealed to a `did:dsip` goes to its `#ka`. A record of anybody else that came along is not held.
    ///
    /// Spec: §7.2 — a record counts for the DID it hashes to, whoever carried it.
    fn learn_record(&mut self, did: &str, presented: &dsip_core::did::KeyRecords) {
        if self.resolver.records().get(did).is_none() {
            if let Some(record) = presented.get(did) {
                self.resolver.insert_record(record);
                self.learned.insert(did.to_string());
            }
        }
    }

    /// Note that `device`, acting for `identity`, sent something that verified, and hold its delegation's revocations
    /// and records as a peer's from now on.
    fn heard_from(&mut self, device: &str, identity: &str) {
        self.heard += 1;
        let peer = Peer { identity: identity.to_string(), heard: self.heard };
        let before = self.peers.insert(device.to_string(), peer);
        if let Some(before) = before.filter(|b| b.identity != identity) {
            self.forget_identity(&before.identity);
        }
    }

    /// The DIDs whose records, links and delegations stay whatever else is heard: the identities the first-contact
    /// state names, those introduced to us or by us, and the other side of every session that has not ended.
    fn needed(&self) -> std::collections::HashSet<&str> {
        let mut dids: std::collections::HashSet<&str> = self.contact_identities().collect();
        dids.extend(self.ep.contacts.requests.values().map(|(_, device)| device.as_str()));
        dids.extend(self.ep.live_peers());
        dids.insert(self.keys.identity.as_str());
        dids
    }

    /// Whether `device` or the identity it acted for is among the [`Core::needed`].
    fn is_needed(&self, device: &str) -> bool {
        let needed = self.needed();
        needed.contains(device) || self.peers.get(device).is_some_and(|p| needed.contains(p.identity.as_str()))
    }

    /// Know nothing of the peer `device` any more.
    fn forget_peer(&mut self, device: &str) {
        let Some(peer) = self.peers.remove(device) else { return };
        self.peer_delegations.remove(device);
        self.ep.forget_link(device);
        self.forget_identity(&peer.identity);
        self.forget_identity(device);
    }

    /// Drop the key record learned of `did` and the revocations of its devices, unless a peer or a contact has it.
    fn forget_identity(&mut self, did: &str) {
        if self.peers.contains_key(did) || self.peers.values().any(|p| p.identity == did) || self.needed().contains(did) {
            return;
        }
        if self.learned.remove(did) {
            self.resolver.remove_record(did);
        }
        if self.revocation_subjects.iter().any(|s| s == did) {
            self.revocations.retain(|r| dsip_core::delegation::revocation_unchecked(r).is_some_and(|v| v.subject != did));
            self.index_revocations();
        }
    }

    /// Keep the peers within [`PEERS_PER_IDENTITY`], for `identity`, and [`PEERS_KEPT`].
    fn bound_peers(&mut self, identity: &str) {
        let of_identity = self.peers.values().filter(|p| p.identity == identity).count();
        if of_identity > PEERS_PER_IDENTITY {
            let live = self.ep.live_peers();
            let mut theirs: Vec<(u64, String)> = self
                .peers
                .iter()
                .filter(|(device, p)| p.identity == identity && !live.contains(device.as_str()))
                .map(|(device, p)| (p.heard, device.clone()))
                .collect();
            theirs.sort_unstable();
            for (_, device) in theirs.iter().take(of_identity - PEERS_PER_IDENTITY) {
                self.forget_peer(device);
            }
        }
        if self.peers.len() > PEERS_KEPT {
            let needed = self.needed();
            let mut others: Vec<(u64, String)> = self
                .peers
                .iter()
                .filter(|(device, p)| !needed.contains(device.as_str()) && !needed.contains(p.identity.as_str()))
                .map(|(device, p)| (p.heard, device.clone()))
                .collect();
            others.sort_unstable();
            // an eighth more than it takes, so that not every new peer goes through them all
            for (_, device) in others.iter().take(self.peers.len() - PEERS_KEPT + PEERS_KEPT / 8) {
                self.forget_peer(device);
            }
        }
    }

    fn index_revocations(&mut self) {
        self.revocation_subjects =
            self.revocations.iter().map(|r| dsip_core::delegation::revocation_unchecked(r).map(|v| v.subject).unwrap_or_default()).collect();
    }

    /// The revocations held that are about one of `subjects`.
    fn revocations_of(&self, subjects: &[String]) -> Vec<Envelope> {
        self.revocation_subjects.iter().zip(&self.revocations).filter(|(s, _)| subjects.contains(s)).map(|(_, r)| r.clone()).collect()
    }

    /// The delegations held of the device that signed `frame`, and the revocations held that could cover one of them or
    /// one the frame presents: what else is held can make no difference to it.
    fn held_about(&self, frame: &str) -> (Vec<Envelope>, Vec<Envelope>) {
        let Some(header) = Envelope::from_frame(frame).ok().and_then(|e| header_of(&e)) else { return (vec![], vec![]) };
        let device = header.kid.split('#').next().unwrap_or("");
        let delegations = self.peer_delegations.get(device).cloned().unwrap_or_default();
        let subjects: Vec<String> =
            header.delegation_envelopes().iter().chain(&delegations).filter_map(|d| dsip_core::delegation::names(d).map(|(subject, _)| subject)).collect();
        let revocations = self.revocations_of(&subjects);
        (delegations, revocations)
    }

    /// Hold `offer`, made in `session` and answered under `key`. An offer held is not replaced by another's.
    fn keep_offer(&mut self, session: &str, key: &str, offer: Value) {
        let keys = self.session_offers.entry(session.to_string()).or_default();
        if !keys.iter().any(|k| k == key) {
            keys.push(key.to_string());
            if keys.len() > OFFERS_PER_CALL {
                let gone = keys.remove(1); // the invite's, the first, stays
                self.offers.remove(&gone);
                self.media_keyed.remove(&gone);
            }
        }
        self.offers.insert(key.to_string(), offer);
    }

    /// The offers of the sessions that ended go: a late answer to one is ended by the engine without them.
    fn forget_offers(&mut self) {
        let (ep, offers, keyed) = (&self.ep, &mut self.offers, &mut self.media_keyed);
        self.session_offers.retain(|session, keys| {
            let live = ep.session(session).is_some_and(|s| s.state != SessionState::Ended);
            if !live {
                for k in keys {
                    offers.remove(k);
                    keyed.remove(k);
                }
            }
            live
        });
        self.bodies.retain(|session| ep.session(session).is_some_and(|s| s.state != SessionState::Ended));
    }

    /// Hold key records (§7.2), unpadded base64url, as a hint's credential bundle carries them (DHT Hints Profile
    /// §5): what their `did:dsip`s sign then verifies here, and what is sealed to one goes to its `#ka`. A record
    /// counts only for the DID it hashes to, whoever gave it; an entry that is not a record is ignored. Returns how
    /// many were records.
    ///
    /// Spec: §7.2, §7.3.
    pub fn hold_key_records(&mut self, records: &[String]) -> usize {
        let mut held = 0;
        for raw in records.iter().filter_map(|r| dsip_core::b64::decode(r)) {
            let had = self.resolver.records().len();
            let Some(did) = self.resolver.insert_record(&raw) else { continue };
            held += 1;
            if self.resolver.records().len() > had {
                self.given.push_back(did);
            }
        }
        while self.given.len() > GIVEN_RECORDS_KEPT {
            let Some(did) = self.given.pop_front() else { break };
            let peer = self.peers.contains_key(&did) || self.peers.values().any(|p| p.identity == did);
            if !peer && !self.needed().contains(did.as_str()) {
                self.resolver.remove_record(&did);
            } else {
                self.learned.insert(did); // from now on it goes with the peer
            }
        }
        held
    }

    /// Hold another identity's key agreement delegation, when it verifies, its expiry aside (as a hint carries it): what
    /// is sealed to that identity from now on goes to its key, unless a later one is held already. Whether it verifies.
    ///
    /// Spec: §7.3 (spec-gap 179), "A sender never goes back" (2.0, spec-gap 236).
    pub fn hold_key_agreement(&mut self, credential: &Value, now: i64) -> bool {
        let ctx = dsip_core::envelope::Context::new(now, &self.resolver).with_delegation_lifetime(self.cfg.delegation_lifetime);
        dsip_schema::key_agreement::hold(&mut self.key_agreements, credential, &ctx)
    }

    /// This identity's key agreement key is `secret` from now on (§7.3): one it made after it revoked a device, or one
    /// another of its devices made and passed on. The keys held until now stay, to open what was sealed to them. Every
    /// presence scope rotates at once, a sealed audience's under its new tag, and the grants that carry their keys are
    /// followed: what this returns has them. Nothing happens when `secret` is the current one.
    ///
    /// Until the host has sent what this returned it can store [`ContactFile::presence_secret`] as it was before the
    /// call: a start from that file does the change again, with later epochs, so no grantee is left without the keys.
    ///
    /// Spec: §7.3 "After a device is revoked", P§12.5 "A new key agreement key" (2.0, spec-gap 236).
    pub fn set_key_agreement(&mut self, secret: [u8; 32], now: i64) -> Result<Vec<CoreEvent>> {
        let mut out = self.tick(now)?;
        if self.identity_secret() == Some(secret) {
            return Ok(out);
        }
        let identity = self.keys.identity.clone();
        self.cfg.unseal_keys.retain(|(did, sk)| *did != identity || *sk != secret);
        self.cfg.unseal_keys.insert(0, (identity, secret));
        let em = self.new_presence_secret();
        out.extend(self.handle(em, now)?);
        Ok(out)
    }

    /// Hold `secrets`, key agreement keys of this identity that are not its current one: what was sealed to them opens
    /// from now on, and a grant under an audience tag made with one is followed when the current key changes.
    ///
    /// Spec: §7.3, P§12.1 (2.0, spec-gap 236).
    pub fn hold_earlier_secrets(&mut self, secrets: impl IntoIterator<Item = [u8; 32]>) {
        for sk in secrets {
            if self.identity_secrets().all(|s| s != sk) {
                self.cfg.unseal_keys.push((self.keys.identity.clone(), sk));
            }
        }
    }

    /// Make the last change of the presence keys again, with later epochs: the grants that carried them were not all
    /// sent ([`Core::set_key_agreement`]).
    ///
    /// Spec: P§12.5 "A new key agreement key" (2.0, spec-gap 236).
    pub fn repeat_presence_change(&mut self, now: i64) -> Result<Vec<CoreEvent>> {
        let mut out = self.tick(now)?;
        let em = self.new_presence_secret();
        out.extend(self.handle(em, now)?);
        Ok(out)
    }

    /// The key agreement delegations held of other identities (§7.3).
    pub fn key_agreements(&self) -> &[Value] {
        &self.key_agreements
    }

    /// The engine's step for a key agreement secret that is not the one the presence keys were derived from.
    fn new_presence_secret(&mut self) -> Vec<Emission> {
        let em = self.ep.step(&Event::Local(LocalEvent::NewKeyAgreementKey { tags: self.replaced_audience_tags() }));
        self.seal_audiences();
        self.grants_unsent.extend(em.iter().filter_map(|e| match e {
            Emission::Send(m) if m.msg_type == "grant" => m.id.clone(),
            _ => None,
        }));
        em
    }

    /// The grant `id` has gone out, or was given to its grantee some other way. A host says so of each grant that
    /// [`Core::set_key_agreement`], [`Core::repeat_presence_change`] or the step after [`Core::load_contacts`] returned:
    /// one that was lost is not what the grantee's next grant follows.
    ///
    /// Spec: §19.4, P§12.5 (2.0, spec-gap 236).
    pub fn grant_sent(&mut self, id: &str) {
        if self.grants_unsent.remove(id) {
            for before in self.ep.contacts.grants_issued.get(id).iter().flat_map(|g| &g.chain) {
                self.grants_unsent.remove(before);
            }
        }
    }

    /// The live grants of a change of the key agreement key that have not been sent, as far as the host said.
    ///
    /// Spec: P§12.5 (2.0, spec-gap 236).
    pub fn unsent_grants(&self) -> BTreeSet<&String> {
        let live = |id: &&String| self.ep.contacts.grants_issued.get(*id).is_some_and(|g| g.valid_until > self.ep.now && !g.ended);
        self.grants_unsent.iter().filter(live).collect()
    }

    /// The grant that `m`, a grant that follows another, names on the wire: the latest of the chain its grantee can hold.
    ///
    /// Spec: §19.4 — the grantee takes a grant that follows one it holds. Impl (DSIP spec-gap 236): the ones between
    /// never went out.
    fn followed(&self, m: &SendMsg) -> Option<String> {
        let session = m.session.as_ref().filter(|s| self.grants_unsent.contains(*s))?;
        let chain = |g: Option<&Grant>| g.and_then(|g| g.chain.iter().find(|id| !self.grants_unsent.contains(*id)).cloned());
        chain(m.id.as_ref().and_then(|id| self.ep.contacts.grants_issued.get(id))).or_else(|| chain(self.issued_before.get(session)))
    }

    /// Seal every audience whose label is held, one that no key state has yet from epoch 0.
    fn seal_audiences(&mut self) {
        let tags: Vec<String> = self.sealed_audience_tags().into_values().collect();
        self.ep.seal_presence(tags);
    }

    /// The labels of the sealed audiences held ([`PresenceSealing::audiences`]) → their wire tags now.
    ///
    /// Spec: P§12.1.
    pub fn sealed_audience_tags(&self) -> BTreeMap<String, String> {
        let labels = self.cfg.presence.iter().flat_map(|p| &p.audiences);
        labels.filter_map(|l| Some((l.clone(), self.audience_tag(l)?))).collect()
    }

    /// The tag each sealed audience had under each earlier key agreement secret of the identity held here → its tag
    /// now. What a host publishes or displays by tag moves accordingly.
    ///
    /// Spec: P§12.1, P§12.5 "A new key agreement key" (2.0, spec-gap 236).
    pub fn replaced_audience_tags(&self) -> BTreeMap<String, String> {
        let now = self.sealed_audience_tags();
        let mut tags = BTreeMap::new();
        for old in self.identity_secrets().skip(1) {
            for (label, tag) in &now {
                tags.insert(presence_seal::audience_tag(&old, &self.keys.identity, label), tag.clone());
            }
        }
        tags
    }

    /// The unseal key for an inbound frame: the configured secret of the DID its payload is addressed `to`.
    ///
    /// Spec: §10.4 — a sealed body opens with the key of the DID in `to`.
    fn unseal_key_for(&self, frame: &str) -> Option<[u8; 32]> {
        if self.cfg.unseal_keys.is_empty() {
            return None;
        }
        let env = Envelope::from_frame(frame).ok()?;
        let p: Value = serde_json::from_slice(&dsip_core::b64::decode(&env.payload)?).ok()?;
        let to = p.get("to")?.as_str()?;
        // an identity may hold more than one (its delegated key and the derived one, §7.3): the one that opens it
        let mut keys = self.cfg.unseal_keys.iter().filter(|(did, _)| did == to).map(|(_, sk)| *sk);
        let first = keys.next()?;
        if p.get("sealed").is_none() {
            return Some(first);
        }
        std::iter::once(first).chain(keys).find(|sk| dsip_schema::sealed::open(&p, sk).is_ok()).or(Some(first))
    }

    /// A fresh ULID at `now` (seconds), unique within the second.
    pub fn new_id(&mut self, now: i64) -> String {
        self.counter = (self.counter + 1) % 1000;
        Ulid::generate_at((now as u64) * 1000 + self.counter).to_string()
    }

    /// Whether invites offer video unless they say otherwise ([`InvitePatch::video`]), and escalations re-offer it.
    pub fn video(&self) -> bool {
        self.cfg.video
    }

    /// This side's recording declaration, `{state, recorder, purpose?}`, from now on (Recording Profile C§3): it
    /// rides on every `invite`, `answer` and `update` this endpoint sends; `None` sends none (meaning `off`).
    pub fn set_recording(&mut self, declaration: Option<serde_json::Value>) {
        self.recording = declaration;
    }


    /// Hold a DID document for resolution from now on (§8.1: a document is the authority for its DID; the host
    /// obtained it, as the CLI does with `--did-document`). `did:web` signers verify against it.
    pub fn add_document(&mut self, doc: dsip_core::did::DidDocument) {
        self.resolver.insert(doc);
    }

    /// The revocations this endpoint presents with what it signs: its own identity's, the newest first, each until
    /// D-Delegation after its `revoked_at`, when no delegation it covers can still be live. None for an identity
    /// with a DID document, which publishes its revocations there. A `hello`, an `invite` and a `grant` carry the
    /// first [`dsip_core::envelope::MAX_HEADER_REVOCATIONS`] of them, and a credential bundle the first two.
    ///
    /// Spec: §7.4 "Presented alongside" (2.0, spec-gap 232) — a device of a `did:dsip` identity SHOULD present its
    /// identity's revocations in every `hello` and in every `invite` and `grant` it sends; DHT Hints Profile §2.1.
    pub fn presented_revocations(&self, now: i64) -> Vec<Envelope> {
        presentable_revocations(&self.keys.identity, &self.revocations, now)
    }

    /// Keep the revocations a verified envelope presented (`dsip_core::envelope::Verified::revocations`: each
    /// verified as its subject's), for the subjects this endpoint has dealings with.
    ///
    /// Spec: §7.4 "Presented alongside" (2.0, spec-gap 232) — a receiver SHOULD keep them, for the subjects it has
    /// dealings with, for every later verification; a link made from a delegation they cover ends.
    /// Impl (DSIP spec-gap 232): the subjects are the identity the envelope's signer acts for, our own identity,
    /// and the identities of the devices whose links this endpoint holds; at most
    /// [`dsip_core::delegation::KEPT_REVOCATIONS_PER_SUBJECT`] are kept of one subject. The section sets neither.
    fn keep_presented(&mut self, presented: &[Envelope], sender: &str) {
        if presented.is_empty() {
            return;
        }
        let linked: BTreeSet<String> = self.ep.identities().values().cloned().collect();
        let own = self.keys.identity.clone();
        let mut held = self.revocations.clone();
        let before = held.clone();
        dsip_core::delegation::keep_presented(&mut held, presented, &|s| s == sender || s == own || linked.contains(s), self.ep.now, self.cfg.delegation_lifetime);
        // one evicted for a newer goes; each newly kept ends the links it covers
        self.revocations.retain(|r| held.contains(r));
        self.index_revocations();
        for r in held.into_iter().filter(|r| !before.contains(r)) {
            self.hold_revocation(r);
        }
    }

    /// Hold a `delegation-revocation` record: every later verification applies it (§7.4, v0.8: a verifier finds
    /// revocations "in any store they hold, however obtained"). A link this endpoint learned from a delegation the
    /// record covers ends now (§7.4; 2.0, spec-gap 234): the device acts for no identity until it presents a
    /// delegation that verifies. A session that exists is not touched.
    /// It is held until D-Delegation after its `revoked_at` (§12.9; 2.0, spec-gap 235).
    pub fn hold_revocation(&mut self, rev: Envelope) {
        dsip_core::delegation::forget_ended(&mut self.revocations, self.ep.now, self.cfg.delegation_lifetime);
        dsip_core::delegation::keep_handed(&mut self.revocations, &rev, self.ep.now, self.cfg.delegation_lifetime);
        self.index_revocations();
        // it covers delegations of the one device it names
        let Some(device) = dsip_core::delegation::revocation_unchecked(&rev).map(|r| r.device) else { return };
        let held = self.peer_delegations.remove(&device).unwrap_or_default();
        let covered: Vec<bool> = {
            let ctx = Context::new(self.ep.now, &self.resolver).with_delegation_lifetime(self.cfg.delegation_lifetime);
            let none = dsip_core::did::KeyRecords::new();
            held.iter()
                .map(|d| match (dsip_core::delegation::names(d), dsip_core::delegation::times(d)) {
                    (Some((subject, device)), Some((issued_at, _))) => dsip_core::delegation::revokes(&rev, &subject, &device, issued_at, &ctx, &none),
                    _ => false,
                })
                .collect()
        };
        let mut ended = BTreeSet::new();
        let mut kept = vec![];
        for (d, covered) in held.into_iter().zip(covered) {
            match (covered, dsip_core::delegation::names(&d)) {
                (true, Some(pair)) => {
                    ended.insert(pair);
                }
                _ => kept.push(d),
            }
        }
        for (subject, device) in ended {
            // a delegation issued after `revoked_at` re-enrolls the device (§7.4): the link then lasts as long as it
            let later = kept
                .iter()
                .filter(|d| dsip_core::delegation::names(d).is_some_and(|(s, dev)| s == subject && dev == device))
                .filter_map(|d| dsip_core::delegation::times(d).map(|(_, expires_at)| expires_at))
                .max();
            match later {
                Some(until) => self.ep.learn_link(&device, &subject, until),
                None => self.ep.end_link(&device),
            }
        }
        if !kept.is_empty() {
            self.peer_delegations.insert(device, kept);
        }
    }

    /// Verify `d`, a delegation of another device, with the documents, key records and revocations held, and with
    /// `carried`, the key records of the envelope that presented it (§7.2), and record
    /// the link from its device to its subject for as long as the delegation lasts; hold the delegation with the
    /// link. Returns the subject when the link was made or renewed.
    ///
    /// Spec: §7.4 "What a delegation made lasts as long as the delegation" (2.0, spec-gap 234) — the endpoint's
    /// record of whose device a peer is keeps the `expires_at` of the delegation it verified, and ends then.
    /// Impl (DSIP spec-gap 234): of several delegations that verify for one device and one identity, the link lasts
    /// as long as the one that ends last ([`dsip_core::delegation::binding_until`]).
    fn learn_link(&mut self, d: &Envelope, carried: &dsip_core::did::KeyRecords, now: i64) -> Option<String> {
        let (subject, device) = dsip_core::delegation::names(d)?;
        let mut ctx = Context::new(now, &self.resolver).with_delegation_lifetime(self.cfg.delegation_lifetime);
        ctx.revocations = self.revocations_of(std::slice::from_ref(&subject));
        if !dsip_core::delegation::verify_delegation_at(d, &subject, &device, dsip_core::delegation::SIGNALING_CAPABILITY, &ctx, carried, now).ok() {
            return None;
        }
        let (_, expires_at) = dsip_core::delegation::times(d)?;
        let until = match self.ep.link_until(&device) {
            Some(held) if self.ep.identities().get(&device) == Some(&subject) => held.max(expires_at),
            _ => expires_at,
        };
        self.ep.learn_link(&device, &subject, until);
        let held = self.peer_delegations.entry(device).or_default();
        if !held.contains(d) {
            // the delegations that ran out go as the new one comes
            held.retain(|x| dsip_core::delegation::times(x).is_some_and(|(_, e)| e > now));
            if held.len() >= DELEGATIONS_PER_DEVICE {
                held.remove(0);
            }
            held.push(d.clone());
        }
        Some(subject)
    }

    /// Whether `device` presented a delegation, verified now, that grants `capability` (e.g. `dsip.record`,
    /// Recording Profile C§6: the recording party checks its recorder before sending media).
    pub fn peer_has_capability(&self, device: &str, capability: &str, now: i64) -> bool {
        let mut ctx = Context::new(now, &self.resolver).with_delegation_lifetime(self.cfg.delegation_lifetime);
        let held = self.peer_delegations.get(device).map(Vec::as_slice).unwrap_or_default();
        ctx.revocations = self.revocations_of(&held.iter().filter_map(|d| dsip_core::delegation::names(d).map(|(s, _)| s)).collect::<Vec<_>>());
        held.iter().any(|d| {
            dsip_core::delegation::names(d).is_some_and(|(subject, dev)| {
                dev == device && dsip_core::delegation::verify_delegation_for(d, &subject, &dev, capability, &ctx).ok()
            })
        })
    }


    /// Whether the next `invite`/`update` offers video (B§2.1: the descriptors must match the SDP the host
    /// supplies, and a host decides that per call).
    pub fn set_video(&mut self, video: bool) {
        self.cfg.video = video;
    }

    /// How long the invites from now on are valid, seconds: [`INVITE_VALIDITY_S`] unless told, at least that and at most
    /// T-Establish's longest, 60 s. A relay holds an invite for a device it wakes until the invite expires (§13.3, W§5.1),
    /// so one that is to wait longer for such a device lasts longer.
    ///
    /// Spec: §12.9 (invite validity).
    /// Impl: §12.9 gives 30 s and no bounds; past T-Establish nobody waits for the invite any more.
    pub fn set_invite_validity(&mut self, seconds: i64) {
        self.invite_validity = seconds.clamp(INVITE_VALIDITY_S, dsip_session::endpoint::T_ESTABLISH.2);
    }

    /// Whether the invites from now on present the signed grants held in `claims` ([`GrantClaims`]).
    pub fn set_grant_claims(&mut self, claims: GrantClaims) {
        self.cfg.grant_claims = claims;
    }

    /// The video codecs the next offer lists, as registry ids (`codec:video/vp8`, …): they must have an `rtpmap`
    /// in the SDP the host supplies (B§3.4), so a host sets them from that SDP. Empty keeps the default (H.264).
    pub fn set_video_codecs(&mut self, ids: Vec<String>) {
        if !ids.is_empty() {
            self.video_codecs = ids;
        }
    }



    /// Pending introductions (id → identity).
    pub fn requests(&self) -> Vec<(String, String)> {
        self.ep.contacts.requests.iter().map(|(k, (i, _))| (k.clone(), i.clone())).collect()
    }

    // ------------------------------------------------------------ persistence

    /// Seed first-contact state.
    pub fn load_contacts(&mut self, file: &ContactFile) {
        for a in &file.allow {
            self.ep.contacts.allow.insert(a.clone());
        }
        self.ep.contacts.grants_issued = file.grants_issued.clone();
        self.ep.contacts.grants_held = file.grants_held.clone();
        self.ep.contacts.grants_revoked = file.grants_revoked.clone();
        self.withdrawn = file.grant_revocations.clone();
        for (id, g) in &file.grants_revoked {
            self.withdrawn.entry(id.clone()).or_insert_with(|| Withdrawn { grantee: g.identity.clone(), valid_until: g.valid_until, at: 0 });
        }
        self.ep.contacts.requests = file.requests.clone();
        self.ep.contacts.pending_sent = file.pending_sent.clone();
        self.ep.contacts.tokens = file.tokens.iter().map(|(k, v)| (k.clone(), v.clone())).collect();
        // §12.9 (2.0, spec-gap 235): what this endpoint refuses a second time, it refuses after a restart too
        self.ep.contacts.introductions_seen = file.introductions_seen.clone();
        self.ep.contacts.forget_introductions(self.ep.now);
        self.restore_replay_ids(file.replay_ids.clone());
        self.grant_frames = file.grant_frames.clone();
        if let Some(k) = &file.presence_keys {
            self.ep.keys = k.clone();
        }
        // P§12.1: every key is derived from the identity's key agreement secret, so with another secret every `kid`
        // names another key, and the keys our grants carried open nothing we seal now.
        // P§12.5 "A new key agreement key" (2.0, spec-gap 236): it is a rotation of every scope, a sealed audience's
        // under its new tag, and the live grants that carry a key are followed; what it emits goes out with the next
        // step. Impl (spec-gap 236): a state saved before the mark was kept cannot say whether the secret changed: it
        // rotates once too.
        self.presence_secret = file.presence_secret.clone();
        self.grants_unsent = file.grants_unsent.clone();
        if self.ep.presence_keys_config().is_some() {
            let mark = self.presence_secret_mark();
            let tagged = |g: &Grant| g.presence_audience.as_deref().is_some_and(presence_seal::is_audience_tag);
            let keyed = self.ep.contacts.grants_issued.values().any(|g| (!g.keys.is_empty() || tagged(g)) && !g.ended);
            if keyed && mark.is_some() && file.presence_secret != mark {
                self.deferred = self.new_presence_secret();
            }
            // a scope sealed since the state was saved starts at epoch 0, as at creation
            if file.presence_keys.is_some() {
                let sealed: Vec<String> = self.ep.presence_keys_config().into_iter().flat_map(|pk| pk.sealed.iter().cloned()).collect();
                self.ep.seal_presence(sealed);
            }
        }
        self.key_agreements = file.key_agreements.clone();
        self.held_keys = file
            .presence_held
            .iter()
            .map(|(by, kids)| {
                let keys = kids.iter().filter_map(|(kid, k)| Some((kid.clone(), dsip_core::b64::decode(k)?.try_into().ok()?))).collect();
                (by.clone(), keys)
            })
            .collect();
        // Impl (spec-gap 162, 215): a held grant whose keys did not open when it came (they were sealed to a key
        // agreement key this device did not then try, or hold) is tried again with the secrets held now, so what it
        // carries is not lost with the one delivery of the grant.
        let unopened: Vec<(String, BTreeMap<String, [u8; 32]>)> = self
            .ep
            .contacts
            .grants_held
            .iter()
            .filter_map(|(id, g)| {
                let raw: Value = serde_json::from_slice(&dsip_core::b64::decode(self.grant_frames.get(id)?.split('.').nth(1)?)?).ok()?;
                raw.get("presence_keys")?;
                Some((g.identity.clone(), self.open_grant_keys(&raw)?))
            })
            .collect();
        for (by, keys) in unopened {
            for (kid, key) in keys {
                let Some((scope, epoch)) = kid.rsplit_once('.').and_then(|(s, e)| Some((s, e.parse::<i64>().ok()?))) else { continue };
                // P§12.4: per scope, the keys of the two highest epochs
                let epochs = self.ep.keys.held.entry(by.clone()).or_default().entry(scope.into()).or_default();
                epochs.insert(epoch);
                while epochs.len() > 2 {
                    epochs.pop_first();
                }
                self.held_keys.entry(by.clone()).or_default().insert(kid, key);
            }
        }
        self.prune_held_keys();
        for r in &file.key_records {
            if let Some(raw) = dsip_core::b64::decode(r) {
                self.resolver.insert_record(&raw);
            }
        }
        // §7.4 (2.0, spec-gap 234): a link is kept across a restart only with the delegation it came from, verified
        // again here (after the key records, which a delegation's signer may need). `file.identities` alone restores
        // nothing: the device's next envelope presents its delegation, and the link is learned from that.
        let now = self.ep.now;
        // §7.4 (2.0, spec-gap 232): the revocations held before, first: a delegation one of them covers links nothing
        for r in file.revocations.iter().filter_map(|c| Envelope::from_compact(c)) {
            self.hold_revocation(r);
        }
        for d in file.peer_delegations.iter().filter_map(|c| Envelope::from_compact(c)) {
            let carried = header_of(&d).map(|h| h.key_records()).unwrap_or_default();
            if let (Some(subject), Some((_, device))) = (self.learn_link(&d, &carried, now), dsip_core::delegation::names(&d)) {
                self.learn_record(&subject, &carried);
                self.heard_from(&device, &subject);
            }
        }
    }

    /// Export first-contact state.
    pub fn contacts(&self) -> ContactFile {
        // §7.3 "A sender never goes back" (2.0, spec-gap 236): the current delegation of an identity is kept for as
        // long as anything else is kept about it, expired or not; of one nothing else is known of, until it expires
        let known = self.known_identities();
        let ctx = dsip_core::envelope::Context::new(self.ep.now, &self.resolver).with_delegation_lifetime(self.cfg.delegation_lifetime);
        let key_agreements: Vec<Value> = self
            .key_agreements
            .iter()
            .filter(|c| dsip_schema::key_agreement::subject_of(c).is_some_and(|s| known.contains(s.as_str())) || dsip_schema::key_agreement::verify(c, &ctx, None).is_ok())
            .cloned()
            .collect();
        ContactFile {
            allow: self.ep.contacts.allow.iter().cloned().collect(),
            grants_issued: self.ep.contacts.grants_issued.clone(),
            grants_held: self.ep.contacts.grants_held.clone(),
            // §19.4 (spec-gap 216): kept until the revoked grant's valid_until
            grants_revoked: self.ep.contacts.grants_revoked.iter().filter(|(_, g)| g.valid_until > self.ep.now).map(|(k, g)| (k.clone(), g.clone())).collect(),
            grant_revocations: self.withdrawn.iter().filter(|(_, g)| g.valid_until > self.ep.now).map(|(k, g)| (k.clone(), g.clone())).collect(),
            identities: self.ep.identities().iter().map(|(k, v)| (k.clone(), v.clone())).collect(),
            // §7.4 (2.0, spec-gap 234): the delegations the links came from, while they last
            peer_delegations: self
                .peer_delegations
                .values()
                .flatten()
                .filter(|d| dsip_core::delegation::times(d).is_some_and(|(_, expires_at)| expires_at > self.ep.now))
                .map(|d| format!("{}.{}.{}", d.protected, d.payload, d.signature))
                .collect(),
            // §7.4 (2.0, spec-gap 232), §12.9 (spec-gap 235): kept for every later verification, while they can count
            revocations: self.revocations.iter().filter(|r| dsip_core::delegation::revocation_unchecked(r)
                .is_some_and(|v| dsip_core::delegation::held_until(v.revoked_at, self.cfg.delegation_lifetime) > self.ep.now)).map(|r| format!("{}.{}.{}", r.protected, r.payload, r.signature)).collect(),
            requests: self.ep.contacts.requests.clone(),
            pending_sent: self.ep.contacts.pending_sent.clone(),
            tokens: self.ep.contacts.tokens.iter().map(|(k, v)| (k.clone(), v.clone())).collect(),
            grant_frames: self.grant_frames.clone(),
            presence_keys: (self.ep.keys != PresenceKeys::default()).then(|| self.ep.keys.clone()),
            presence_held: self
                .held_keys
                .iter()
                .map(|(by, kids)| (by.clone(), kids.iter().map(|(kid, k)| (kid.clone(), dsip_core::b64::encode(k))).collect()))
                .collect(),
            key_records: {
                let c = &self.ep.contacts;
                let delegated = key_agreements.iter().filter_map(dsip_schema::key_agreement::subject_of);
                let named: BTreeSet<String> = c.grants_issued.values().chain(c.grants_held.values()).map(|g| g.identity.clone()).chain(delegated).collect();
                named.iter().filter_map(|did| self.resolver.records().get_b64(did)).collect()
            },
            key_agreements,
            grants_unsent: {
                let g = &self.ep.contacts.grants_issued;
                self.grants_unsent.iter().filter(|id| g.contains_key(*id) || g.values().any(|g| g.chain.contains(id))).cloned().collect()
            },
            presence_secret: match self.ep.presence_keys_config() {
                // not done until what it emitted has gone out: a start from this file does it again
                Some(_) if !self.deferred.is_empty() => self.presence_secret.clone(),
                Some(_) => self.presence_secret_mark(),
                None => self.presence_secret.clone(),
            },
            introductions_seen: self.ep.contacts.introductions_seen.iter().filter(|(_, until)| **until > self.ep.now).map(|(k, t)| (k.clone(), *t)).collect(),
            replay_ids: self.replay_ids(),
        }
    }

    /// Whether the key agreement key changed since the loaded state was saved, and what that emitted has not gone out
    /// yet: the next [`Core::tick`] returns it.
    ///
    /// Spec: P§12.5 (2.0, spec-gap 236).
    pub fn presence_change_waits(&self) -> bool {
        !self.deferred.is_empty()
    }

    /// The identities the first-contact state names.
    fn known_identities(&self) -> BTreeSet<&str> {
        self.contact_identities().chain(self.ep.identities().values().map(String::as_str)).collect()
    }

    /// The identities the contacts, the grants and the introductions either way name.
    fn contact_identities(&self) -> impl Iterator<Item = &str> {
        let c = &self.ep.contacts;
        let grants = c.grants_issued.values().chain(c.grants_held.values()).map(|g| g.identity.as_str());
        let withdrawn = self.withdrawn.values().map(|w| w.grantee.as_str());
        let asked = c.requests.values().map(|(who, _)| who.as_str()).chain(c.pending_sent.values().map(|p| p.as_str()));
        let revoked = c.grants_revoked.values().map(|g| g.identity.as_str());
        grants.chain(revoked).chain(withdrawn).chain(asked).chain(c.allow.iter().map(String::as_str))
    }

    /// The ids tracked for the replay window, each with when it may be forgotten, for a host that keeps them across a
    /// restart: in [`ContactFile::replay_ids`], or on their own where that file is not written after every frame.
    ///
    /// Spec: §12.9 "What survives a restart" (2.0, spec-gap 235).
    /// Impl (DSIP spec-gap 235): kept, rather than refusing for 300 s what was issued before the start: a device that a
    /// wake started is there to take an invite issued before it.
    pub fn replay_ids(&self) -> Vec<(String, i64)> {
        let mut ids: Vec<(String, i64)> = self.seen.entries().into_iter().filter(|(_, forget_at)| *forget_at >= self.ep.now).collect();
        if ids.len() > REPLAY_IDS_KEPT {
            ids.sort_by_key(|(_, forget_at)| std::cmp::Reverse(*forget_at));
            ids.truncate(REPLAY_IDS_KEPT);
        }
        ids
    }

    /// Take back [`Core::replay_ids`].
    pub fn restore_replay_ids(&mut self, ids: Vec<(String, i64)>) {
        let now = self.ep.now;
        self.seen.restore(ids.into_iter().filter(|(_, forget_at)| *forget_at >= now).collect());
    }

    /// The replay ids were kept and cannot be read: for 300 s, what was issued before now is refused `replay-window`.
    ///
    /// Spec: §12.9 (2.0, spec-gap 235).
    pub fn replay_ids_lost(&mut self) {
        self.seen.start_again_at(self.ep.now);
    }

    /// Start telling, by [`Core::replay_ids_changed`], when the replay ids changed.
    pub fn follow_replay_ids(&mut self) {
        self.seen.follow_new();
    }

    /// Whether an id was recorded since the last call (after [`Core::follow_replay_ids`]).
    pub fn replay_ids_changed(&mut self) -> bool {
        !self.seen.take_new().is_empty()
    }

    // ------------------------------------------------------------ driving

    /// Advance the engine clock to `now`; due timers fire.
    pub fn tick(&mut self, now: i64) -> Result<Vec<CoreEvent>> {
        self.clock.store(now, Ordering::Relaxed);
        let delta = now - self.ep.now;
        let waiting = std::mem::take(&mut self.deferred);
        let mut out = if waiting.is_empty() { vec![] } else { self.handle(waiting, now)? };
        if delta <= 0 {
            return Ok(out);
        }
        let em = self.ep.step(&Event::Advance { advance: delta });
        if now - self.introductions_swept >= INTRODUCTIONS_SWEEP_S || self.ep.contacts.introductions_seen.len() > dsip_session::endpoint::INTRODUCTIONS_KEPT {
            self.introductions_swept = now;
            self.ep.contacts.forget_introductions(now);
        }
        self.ep.forget_sessions();
        self.forget_offers();
        out.extend(self.handle(em, now)?);
        // Frames that waited too long are verified with what the core holds.
        let (late, waiting): (Vec<Held>, Vec<Held>) = std::mem::take(&mut self.held).into_iter().partition(|h| now - h.since >= RESOLVE_WAIT_S);
        self.held = waiting;
        for h in late {
            for did in &h.dids {
                if self.resolving.remove(did) {
                    self.resolve_failed(did, now);
                }
            }
            out.extend(self.verify_inbound(&h.frame, now, false)?);
        }
        Ok(out)
    }

    /// When [`Core::tick`] next has work: the engine's next timer, or the time a held frame stops waiting.
    pub fn next_deadline(&self) -> Option<i64> {
        let deferred = (!self.deferred.is_empty()).then_some(self.ep.now);
        let held = self.held.iter().map(|h| h.since + RESOLVE_WAIT_S).chain(deferred).min();
        match (self.ep.next_deadline(), held) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        }
    }

    /// `did` is not asked for again within [`RESOLVE_RETRY_S`].
    fn resolve_failed(&mut self, did: &str, now: i64) {
        if self.failed.len() >= RESOLVE_MAX_DOCUMENTS {
            self.failed.retain(|_, until| *until > now);
            if self.failed.len() >= RESOLVE_MAX_DOCUMENTS {
                if let Some(first) = self.failed.iter().min_by_key(|(_, until)| **until).map(|(d, _)| d.clone()) {
                    self.failed.remove(&first);
                }
            }
        }
        self.failed.insert(did.to_string(), now + RESOLVE_RETRY_S);
    }

    /// The documents to ask the host for before `frame` is verified; none when they could not change what comes of it.
    ///
    /// Spec: §8.1, §8.4 (a fetch tells the host of the document where this endpoint is), §10.2, §19.4.
    /// Impl: beyond what [`dsip_core::did::missing_web_dids`] asks, a frame must be addressed to this endpoint and not have
    /// expired. An `invite` is refused `policy.first-contact-required` whether or not its caller's document is held, unless the
    /// identity it claims is one this endpoint admits, so nothing is fetched for one it does not. An `introduction` is
    /// how such an identity makes itself known: its document is fetched, whoever it is.
    fn documents_wanted(&self, frame: &str, now: i64) -> Vec<String> {
        let Ok(env) = Envelope::from_frame(frame) else { return vec![] };
        let Some(p) = dsip_core::b64::decode(&env.payload).and_then(|b| serde_json::from_slice::<Value>(&b).ok()) else { return vec![] };
        let elsewhere = p["to"].as_str().is_some_and(|to| to != self.keys.identity && to != self.keys.device.did());
        if elsewhere || p["expires_at"].as_i64().is_some_and(|at| at <= now) {
            return vec![];
        }
        let mut dids = dsip_core::did::missing_web_dids(frame, &self.resolver);
        dids.retain(|d| self.failed.get(d).is_none_or(|until| now >= *until));
        if p["type"] == "invite" && self.cfg.first_contact_required {
            let contacts = &self.ep.contacts;
            dids.retain(|d| contacts.allow.contains(d) || contacts.admits(d, now));
        }
        dids
    }

    /// The outcome of a [`CoreEvent::Resolve`]: the document is held from now on (§8.1), and every frame that was
    /// waiting only for documents now held or failed is verified again.
    pub fn resolved(&mut self, did: &str, result: std::result::Result<dsip_core::did::DidDocument, dsip_core::did::ResolveError>, now: i64) -> Result<Vec<CoreEvent>> {
        self.resolving.remove(did);
        match result {
            Ok(doc) if doc.id == did => {
                self.failed.remove(did);
                self.resolver.insert(doc);
                self.fetched.retain(|d| d != did);
                self.fetched.push_back(did.to_string());
                if self.fetched.len() > RESOLVE_MAX_DOCUMENTS {
                    if let Some(first) = self.fetched.pop_front() {
                        self.resolver.remove(&first);
                    }
                }
            }
            _ => self.resolve_failed(did, now),
        }
        let mut out = self.tick(now)?;
        let (ready, waiting): (Vec<Held>, Vec<Held>) =
            std::mem::take(&mut self.held).into_iter().partition(|h| h.dids.iter().all(|d| !self.resolving.contains(d)));
        self.held = waiting;
        for h in ready {
            out.extend(self.verify_inbound(&h.frame, now, true)?);
        }
        Ok(out)
    }

    /// A local request that carries nothing from the host (see [`Core::command`] for those that do).
    pub fn local(&mut self, ev: LocalEvent, now: i64) -> Result<Vec<CoreEvent>> {
        self.command(Command::Engine(ev), now)
    }

    /// A host request. What it carries goes into the message the engine sends for it, and only that message: a
    /// refused request leaves nothing behind for a later one.
    pub fn command(&mut self, cmd: Command, now: i64) -> Result<Vec<CoreEvent>> {
        // §10.3 (2.0, spec-gap 247): what the host supplies is refused before anything moves
        let given = match &cmd {
            Command::PlaceCall { invite: Invite { claims, patch, .. }, .. } => {
                claims.iter().chain(&patch.recording_session).chain(&patch.destination).all(holds_only_integers)
            }
            Command::Info { data, .. } => holds_only_integers(data),
            _ => true,
        };
        if !given {
            return Err(Error::NumberRange("what the host gave"));
        }
        // §10.4 (2.0, spec-gap 257): before anything moves, so that nothing is signed and no session opens
        match &cmd {
            Command::PlaceCall { to, invite, .. } => self.may_place(to, invite, now)?,
            Command::Engine(LocalEvent::PlaceCall { to, .. }) => self.may_place(to, &Invite::default(), now)?,
            _ => {}
        }
        let mut out = self.tick(now)?;
        let ev = match cmd {
            Command::PlaceCall { session, to, invite } => {
                self.pending_sdp = invite.sdp;
                self.pending_claims = invite.claims;
                self.pending_clear = invite.clear_without_key;
                self.invite_patch = (!invite.patch.is_empty()).then_some(invite.patch);
                LocalEvent::PlaceCall { session, to }
            }
            Command::Accept { session, answered_by, sdp } => {
                self.pending_sdp = sdp;
                LocalEvent::Accept { session, answered_by }
            }
            Command::Update { session, id, answered_by, validity, hold, hold_audio, sdp } => {
                self.pending_sdp = sdp;
                LocalEvent::Update { session, id, answered_by, validity, hold, hold_audio }
            }
            Command::AnswerUpdate { session, in_reply_to, answered_by, sdp } => {
                self.pending_sdp = sdp;
                LocalEvent::AnswerUpdate { session, in_reply_to, answered_by }
            }
            Command::Info { session, data } => {
                self.pending_info_data = Some(data);
                LocalEvent::Info { session }
            }
            Command::Engine(ev) => ev,
        };
        // an event about a session issues and revokes no grant
        if ev.session().is_empty() {
            self.issued_before = self.ep.contacts.grants_issued.clone();
        }
        let em = self.ep.step(&Event::Local(ev));
        let handled = self.handle(em, now);
        self.pending_sdp = None;
        self.pending_claims.clear();
        self.pending_clear = false;
        self.invite_patch = None;
        self.pending_info_data = None;
        self.issued_before.clear();
        out.extend(handled?);
        Ok(out)
    }

    /// A frame arrived.
    pub fn inbound(&mut self, frame: &str, now: i64) -> Result<Vec<CoreEvent>> {
        let mut out = self.tick(now)?;
        out.extend(self.verify_inbound(frame, now, true)?);
        Ok(out)
    }

    /// Verify a record carried inside another message, such as a presence record in a `notify` body, and return its
    /// payload and the identity its signer acts for: the subject of a delegation it presents for itself (§7.4), else the
    /// signer. Nothing is recorded: the frame is not marked seen and no identity is learned. `None` when it does not
    /// verify, or names a `did:web` document the core does not hold.
    ///
    /// Spec: P§3 (a subscriber verifies each record independently of the authority), §10.2, §7.4.
    pub fn verify_record(&self, frame: &str, now: i64) -> Option<(Value, String)> {
        let mut seen = crate::verify::SeenIds::default();
        let sem = dsip_schema::SemanticContext { supported: self.supported.clone(), delegation_lifetime: self.cfg.delegation_lifetime.into(), ..Default::default() };
        let (delegations, revocations) = self.held_about(frame);
        let inbound = verify_frame_with(frame, now, &self.resolver, &delegations, &revocations, &mut seen, &sem).ok()?;
        let signer = inbound.verified.signer_did.clone();
        let ctx = Context::new(now, &self.resolver).with_delegation_lifetime(self.cfg.delegation_lifetime);
        let identity = inbound
            .verified
            .header
            .delegation_envelopes()
            .iter()
            .find_map(|d| {
                let (subject, device) = dsip_core::delegation::names(d)?;
                (device == signer && dsip_core::delegation::verify_delegation(d, &subject, &device, &ctx).ok()).then_some(subject)
            })
            .unwrap_or(signer);
        Some((inbound.verified.payload, identity))
    }

    /// The signed grant `id` we hold, as an entry of `claims`: `{"type": "dsip-grant", "grant": <the signed grant
    /// envelope>}`, the bytes as they were signed. `None` when its signed form was not kept.
    ///
    /// Spec: §19.4 ("the grantee also holds the signed grant"), §9.3, W§5.1.
    fn grant_claim(&self, id: &str) -> Option<Value> {
        let grant = Envelope::from_compact(self.grant_frames.get(id)?)?;
        Some(json!({"type": "dsip-grant", "grant": {"protected": grant.protected, "payload": grant.payload, "signature": grant.signature}}))
    }

    /// The live grants held at `now`, `(the identity that issued it, the signed grant)` each, the grant as a compact
    /// serialization, the oldest first: what the host's messaging device lists at its mailbox (M§5.7 `grants_held`,
    /// spec-gap 241; `Messenger::note_grants`). One kept without its signed form is left out.
    ///
    /// Spec: §19.4 ("the grantee also holds the signed grant").
    pub fn held_grants(&self, now: i64) -> Vec<(String, String)> {
        let held = self.ep.contacts.grants_held.iter().filter(|(_, g)| g.valid_until > now);
        held.filter_map(|(id, g)| Some((g.identity.clone(), self.grant_frames.get(id)?.clone()))).collect()
    }

    /// The grants this endpoint withdrew whose `valid_until` is after `now`, `(id, valid_until)` each, every grant of a chain
    /// by itself: what the host's messaging device tells its mailbox (M§5.7 `revoked_grants`;
    /// `Messenger::note_revoked_grants`), which would go on admitting their holder.
    ///
    /// Spec: §19.4 (a revocation is the granting side's), P§7 (a grant goes with its rotation chain).
    pub fn revoked_grants(&self, now: i64) -> Vec<(String, i64)> {
        self.withdrawn.iter().filter(|(_, w)| w.valid_until > now).map(|(id, w)| (id.clone(), w.valid_until)).collect()
    }

    /// What an invite sent under the held grant `named` presents: that grant, then the others held from the same
    /// identity that permit an invite (`dsip.invite` in scope, `valid_until` after `now`), the latest first.
    ///
    /// Spec: §19.4, W§5.1 "Whose call" (2.0, spec-gap 242) — a caller presents the grant it holds, at most 4 claims.
    /// Impl: others are presented too because a grantee is not told of a revocation (§19.4): one let in again by a new
    /// introduction holds both grants, and the relay of its callee, which holds the revocation of the first, needs the
    /// second. A grant held without its signed form (contacts from before it was kept) is named by id only, as every
    /// grant is with [`GrantClaims::Omitted`].
    fn invite_claims(&self, named: &str, now: i64) -> Vec<Value> {
        if self.cfg.grant_claims == GrantClaims::Omitted {
            return vec![];
        }
        let held = &self.ep.contacts.grants_held;
        let Some(from) = held.get(named).map(|g| g.identity.as_str()) else { return vec![] };
        let others = held
            .iter()
            .rev() // a grant's id is a ULID: the latest first
            .filter(|(id, g)| id.as_str() != named && g.identity == from && g.valid_until > now && g.scope.iter().any(|s| s == "dsip.invite"))
            .map(|(id, _)| id.as_str());
        std::iter::once(named).chain(others).filter_map(|id| self.grant_claim(id)).take(INVITE_CLAIMS_MAX).collect()
    }

    /// The grants we hold from `target` that let us watch its presence, as `subscribe` `claims` entries
    /// `{"type": "dsip-grant", "grant": <the signed grant envelope>}`: live (`valid_until` after `now`), with
    /// `dsip.subscribe` in their scope, and whose signed bytes we kept.
    ///
    /// Spec: §9.3, P§6 (a grant presented in `claims` admits a presence subscriber), §19.4.
    pub fn presence_claims(&self, target: &str, now: i64) -> Vec<Value> {
        self.ep
            .contacts
            .grants_held
            .iter()
            .filter(|(_, g)| g.identity == target && g.valid_until > now && g.scope.iter().any(|s| s == "dsip.subscribe"))
            .filter_map(|(id, _)| self.grant_claim(id))
            .collect()
    }

    /// Answer with grant `id` an introduction from `requester` that reached this device some other way than its relay
    /// — deposited at its mailbox (M§14.1) and checked there — as [`LocalEvent::Grant`] answers one that came through
    /// the relay: the grant is issued (§19.4; P§6, P§12.3), so it can be withdrawn or followed later. Returns the signed
    /// grant as a compact serialization (`protected.payload.signature`, as M§14.1's deposit carries it), which the host delivers the way the introduction came (a deposit at the requester's mailbox), and the
    /// rest of what issuing it emitted; no grant when the engine refused it (an `audience` that is not a P§6 token).
    ///
    /// Spec: §19.4, M§14.1 (a grant answers an introduction whichever way both travel). Impl: the introduction is
    /// taken as the request the engine would have recorded had it come through the relay; the grant is not sent.
    #[allow(clippy::too_many_arguments)]
    pub fn grant_request(&mut self, introduction: &str, requester: &str, id: String, scope: Vec<String>, valid_until: i64,
                         presence_audience: Option<String>, now: i64) -> Result<(Option<String>, Vec<CoreEvent>)> {
        self.grant_request_with_card(introduction, requester, id, scope, valid_until, presence_audience, None, now)
    }

    /// As [`Core::grant_request`], the grant carrying this identity's profile card sealed to the requester when
    /// `card` is given (§19.4, `profile-card/1.0`). The host gives one only by its user's standing choice and only
    /// when the introduction listed the extension. Impl: without the requester's key agreement key, or with a card a
    /// receiver would not take, the grant goes without it.
    ///
    /// Spec: §19.4.
    #[allow(clippy::too_many_arguments)]
    pub fn grant_request_with_card(&mut self, introduction: &str, requester: &str, id: String, scope: Vec<String>, valid_until: i64,
                                   presence_audience: Option<String>, card: Option<Value>, now: i64) -> Result<(Option<String>, Vec<CoreEvent>)> {
        self.ep.contacts.requests.insert(introduction.to_string(), (requester.to_string(), requester.to_string()));
        let ev = LocalEvent::Grant { introduction: introduction.to_string(), id, scope, valid_until, presence_audience };
        self.pending_profile = card.filter(|c| dsip_core::profile_card::take_card(c).is_some());
        let out = self.local(ev, now);
        self.pending_profile = None;
        let out = out?;
        self.ep.contacts.requests.remove(introduction); // refused: no request is left behind
        let mut grant = None;
        let rest = out
            .into_iter()
            .filter_map(|e| match e {
                CoreEvent::Send { frame, msg_type, .. } if msg_type == "grant" && grant.is_none() => {
                    grant = Envelope::from_frame(&frame).ok().map(|e| format!("{}.{}.{}", e.protected, e.payload, e.signature));
                    None
                }
                e => Some(e),
            })
            .collect();
        Ok((grant, rest))
    }

    /// Follow the live grant `grant` this device issued with grant `id` that carries this identity's changed profile
    /// card, sealed to the grantee ([`LocalEvent::RegrantCard`]): the followed grant's scope, lifetime and audience,
    /// and no revocation, so what the followed grant admitted at the authority goes on. Returns the signed grant as a
    /// compact serialization for the host to deliver (a deposit at the grantee's mailbox, M§14.1), and the rest of
    /// what issuing it emitted; no grant when the engine refused it (no live grant `grant` issued here). The host
    /// gives a card only by its user's standing choice and only for a grantee that supports the extension.
    ///
    /// Spec: §19.4 "A changed card" (`profile-card/1.0`, spec-gap 192). Impl: without the grantee's key agreement
    /// key, or with a card a receiver would not take, the grant goes without the card, as a first grant does; the
    /// grant is not sent through the relay.
    pub fn regrant_card(&mut self, grant: &str, id: String, card: Value, now: i64) -> Result<(Option<String>, Vec<CoreEvent>)> {
        self.follow_without_revoking(LocalEvent::RegrantCard { grant: grant.to_string(), id: id.clone() }, &id, Some(card), now)
    }

    /// Renew the live grant `grant` this device issued with grant `id` that lasts until `valid_until`
    /// ([`LocalEvent::RenewGrant`]): the followed grant's scope and audience, and no revocation, so what the followed
    /// grant admitted at the authority goes on. With `card`, the renewal carries this identity's profile card sealed
    /// to the grantee, as a first grant may (the host's rule for giving one is [`Core::regrant_card`]'s). Returns the
    /// signed grant as a compact serialization for the host to deliver (a deposit at the grantee's mailbox, M§14.1),
    /// and the rest of what issuing it emitted; no grant when the engine refused it (no live grant `grant` issued
    /// here, or a `valid_until` not later than its own).
    ///
    /// Spec: §19.4 "Renewing a grant" (spec-gap 213), P§7 "Renewing a share". Impl: the grant is not sent through
    /// the relay, as [`Core::regrant_card`]'s is not.
    pub fn renew_grant(&mut self, grant: &str, id: String, valid_until: i64, card: Option<Value>, now: i64) -> Result<(Option<String>, Vec<CoreEvent>)> {
        self.follow_without_revoking(LocalEvent::RenewGrant { grant: grant.to_string(), id: id.clone(), valid_until }, &id, card, now)
    }

    /// Follow the grant `grant` this device revoked with grant `id`, of `scope` until `valid_until`, without a new
    /// introduction ([`LocalEvent::Regrant`] of a revoked grant): the grantee was sent no revocation and still holds
    /// the revoked grant, so it takes this one in its place. Nothing is revoked, the revocation stands, and the new
    /// grant carries the presence keys in use now. With `card` it carries this identity's profile card sealed to the
    /// grantee (the host's rule for giving one is [`Core::regrant_card`]'s). Returns the signed grant as a compact
    /// serialization for the host to deliver (a deposit at the grantee's mailbox, M§14.1), and the rest of what
    /// issuing it emitted; no grant when this device did not revoke `grant`, another grant followed it already, its
    /// `valid_until` has passed, or `presence_audience` is not a P§6 token.
    ///
    /// Spec: §19.4 "Granting again after a revocation" (spec-gap 216), P§7 "Sharing again". Impl: a `grant` that is
    /// still issued is refused here, since the same event would replace and revoke it ([`LocalEvent::Regrant`],
    /// spec-gap 150); the grant is not sent through the relay, as [`Core::regrant_card`]'s is not.
    #[allow(clippy::too_many_arguments)]
    pub fn grant_again(&mut self, grant: &str, id: String, scope: Vec<String>, valid_until: i64, presence_audience: Option<String>,
                       card: Option<Value>, now: i64) -> Result<(Option<String>, Vec<CoreEvent>)> {
        if self.ep.contacts.grants_issued.contains_key(grant) {
            return Ok((None, vec![]));
        }
        let ev = LocalEvent::Regrant { grant: grant.to_string(), id: id.clone(), scope, valid_until, presence_audience };
        self.follow_without_revoking(ev, &id, card, now)
    }

    /// Run `ev`, which issues grant `id` following a grant without revoking it, and take the signed grant out of what
    /// it emitted (the host delivers it); `card`, when a receiver would take it, goes on the grant.
    fn follow_without_revoking(&mut self, ev: LocalEvent, id: &str, card: Option<Value>, now: i64) -> Result<(Option<String>, Vec<CoreEvent>)> {
        self.pending_profile = card.filter(|c| dsip_core::profile_card::take_card(c).is_some());
        let out = self.local(ev, now);
        self.pending_profile = None;
        let mut compact = None;
        let rest = out?
            .into_iter()
            .filter_map(|e| match e {
                CoreEvent::Send { frame, msg_type, .. } if msg_type == "grant" && compact.is_none() && frame_id(&frame).as_deref() == Some(id) => {
                    compact = Envelope::from_frame(&frame).ok().map(|e| format!("{}.{}.{}", e.protected, e.payload, e.signature));
                    None
                }
                e => Some(e),
            })
            .collect();
        Ok((compact, rest))
    }

    /// Hold a grant that reached this device some other way than its relay — deposited at its mailbox in answer to an
    /// introduction, or following a grant held (M§14.1) — as one received through the relay is held: presented where a
    /// grant admits, a presence `subscribe` among them ([`Core::presence_claims`]), and the presence keys it carries
    /// opened ([`Core::presence_key`]). It is verified as a credential (its signature, and its signer bound to the
    /// granter, §7.4) and must be addressed to this identity and live. `grant` is a compact serialization or an envelope
    /// frame. Returns whether it is held, and what holding it emitted.
    ///
    /// Spec: §19.4 (the grantee holds the signed grant; one that follows a held grant replaces it, spec-gap 150), M§14.1,
    /// P§6, P§12.3, P§12.4 (the keys of the two highest epochs per scope). An introduction this engine sent is
    /// answered only by the identity it was sent to (§19.4, spec-gap 239): a grant naming it from anyone else is not
    /// held, and the request stays pending. Impl: a grant that names no introduction of the engine's and follows none
    /// held is taken as the answer to an introduction the host sent (one listed in its mailbox's `introductions`,
    /// M§5.7, which admits that answer only from the identity it was sent to); keys that do not open are ignored
    /// (spec-gap 162).
    pub fn hold_grant(&mut self, grant: &str, now: i64) -> Result<(bool, Vec<CoreEvent>)> {
        let compact = match Envelope::from_frame(grant) {
            Ok(e) => format!("{}.{}.{}", e.protected, e.payload, e.signature),
            Err(_) => grant.to_string(),
        };
        let compact = compact.as_str();
        let ctx = Context::new(now, &self.resolver).with_delegation_lifetime(self.cfg.delegation_lifetime);
        let Some(p) = dsip_core::grant::credential_compact(compact, &ctx) else { return Ok((false, vec![])) };
        let (Some(id), Some(by)) = (p["id"].as_str().map(String::from), p["from"].as_str().map(String::from)) else { return Ok((false, vec![])) };
        if p["to"] != self.keys.identity.as_str() || p["valid_until"].as_i64().unwrap_or(0) <= now {
            return Ok((false, vec![]));
        }
        let Some(mut msg) = Message::from_payload(&p) else { return Ok((false, vec![])) };
        // P§12.3: the AAD names the grant's `from` as signed (a device, for a grant its engine issued), so the keys open
        // against the payload as it is, not the credential's
        let opened = (p.get("presence_keys").is_some())
            .then(|| compact.split('.').nth(1).and_then(dsip_core::b64::decode).and_then(|b| serde_json::from_slice::<Value>(&b).ok()))
            .flatten()
            .and_then(|raw| self.open_grant_keys(&raw));
        msg.presence_keys = opened.as_ref().map(|k| k.keys().cloned().collect());
        let session = msg.session.clone().unwrap_or_default();
        // §19.4 (spec-gap 239): an introduction the engine sent keeps the identity it was sent to, and the engine
        // judges the signer against it; only a session the engine does not know is the host's
        let ours = self.ep.contacts.pending_sent.contains_key(&session);
        if !ours && !self.ep.contacts.grants_held.contains_key(&session) {
            self.ep.contacts.pending_sent.insert(session.clone(), by.clone());
        }
        let mut out = self.tick(now)?;
        let em = self.ep.step(&Event::Recv { recv: msg });
        if !ours {
            self.ep.contacts.pending_sent.remove(&session);
        }
        let held = self.ep.contacts.grants_held.contains_key(&id);
        if held {
            self.grant_frames.insert(id.clone(), compact.to_string());
            if let Some(keys) = opened {
                self.held_keys.entry(identity_of_grant(&self.ep, &id)).or_default().extend(keys);
                self.prune_held_keys();
            }
        }
        out.extend(self.handle(em, now)?);
        Ok((held, out))
    }

    /// A signed `grant-revocation` for a grant we issued, addressed to our authority (`to`), or `None` when we issued no
    /// grant `grant`. The host sends it before revoking the grant locally ([`LocalEvent::Revoke`]).
    ///
    /// Spec: §19.4, P§7 (spec-gap 147).
    pub fn grant_revocation(&mut self, grant: &str, authority: &str, now: i64) -> Result<Option<String>> {
        let Some(g) = self.ep.contacts.grants_issued.get(grant).cloned() else { return Ok(None) };
        self.revocation_frame(grant, &g, authority, now).map(Some)
    }

    /// A signed `grant-revocation` of `grant`, issued to `g`'s grantee until `g`'s `valid_until` (a rotation chain
    /// shares both, P§12.5).
    fn revocation_frame(&mut self, grant: &str, g: &Grant, authority: &str, now: i64) -> Result<String> {
        self.revocation_payload(grant, &g.identity, g.valid_until, authority, now)
    }

    fn revocation_payload(&mut self, grant: &str, grantee: &str, valid_until: i64, authority: &str, now: i64) -> Result<String> {
        let p = json!({"dsip": dsip_core::version::version_block(&self.supported, &[]), "type": "grant-revocation", "to": authority,
                       "grant": grant, "grantee": grantee, "valid_until": valid_until});
        self.sign_payload(p, now, 30)
    }

    /// Remember that the grants `ids`, issued to `g`'s grantee, were revoked at `now`.
    fn withdraw(&mut self, ids: &[String], g: &Grant, now: i64) {
        self.withdrawn.retain(|_, w| w.valid_until > now);
        for id in ids {
            self.withdrawn.insert(id.clone(), Withdrawn { grantee: g.identity.clone(), valid_until: g.valid_until, at: now });
        }
        while self.withdrawn.len() > WITHDRAWN_KEPT {
            let Some(earliest) = self.withdrawn.iter().min_by_key(|(_, w)| w.at).map(|(id, _)| id.clone()) else { break };
            self.withdrawn.remove(&earliest);
        }
    }

    /// The signed `grant-revocation`s to send again now that this device is bound to its authority
    /// ([`Core::set_authority`]): of each grant it withdrew whose `valid_until` has not come, the latest first. The
    /// authority may be another than the one they were sent to, or have been away when the grant was revoked; one it
    /// holds already changes nothing.
    ///
    /// Spec: §12.9 "What survives a restart" (2.0, spec-gap 235) — a device SHOULD send a grant revocation again when
    /// it binds to an authority; §19.4, P§7.
    /// Impl (DSIP spec-gap 235): at most [`REVOCATIONS_AGAIN`] at one bind. Only the device that revoked a grant does
    /// so: the others of its identity do not know of it.
    pub fn grant_revocations_again(&mut self, now: i64) -> Result<Vec<String>> {
        let Some(authority) = self.authority.clone() else { return Ok(vec![]) };
        let mut live: Vec<(String, Withdrawn)> = self.withdrawn.iter().filter(|(_, w)| w.valid_until > now).map(|(k, w)| (k.clone(), w.clone())).collect();
        live.sort_by_key(|(_, w)| std::cmp::Reverse(w.at));
        live.truncate(REVOCATIONS_AGAIN);
        live.iter().map(|(id, w)| self.revocation_payload(id, &w.grantee, w.valid_until, &authority, now)).collect()
    }

    /// The `delegation-revocation` records this endpoint holds (§7.4).
    pub fn revocations(&self) -> &[Envelope] {
        &self.revocations
    }

    /// Present `delegation` in every header from now on, in place of the one held: the renewal of this device's
    /// delegation (the host issued it, or was given it). Refused, and `false`, unless it names this identity and this
    /// device. What was signed before keeps the delegation it was signed with.
    ///
    /// Spec: §7.4 "Lifetime" (2.0, spec-gap 231) — an identity renews a delegation it means to keep before it expires.
    pub fn set_delegation(&mut self, delegation: Envelope) -> bool {
        if dsip_core::delegation::names(&delegation) != Some((self.keys.identity.clone(), self.keys.device.did())) {
            return false;
        }
        self.keys.delegation = delegation;
        true
    }

    /// The delegation this endpoint presents (§7.4).
    pub fn delegation(&self) -> &Envelope {
        &self.keys.delegation
    }

    /// Our presence authority from now on (the relay we are bound to), or none. With one, ending or changing a share
    /// ([`LocalEvent::Revoke`], [`LocalEvent::Regrant`]) sends a `grant-revocation` there for the grant and each grant
    /// of its rotation chain, before the grant that changes it; without one the host sends them
    /// ([`Core::grant_revocation`]).
    ///
    /// Spec: P§7, P§12.5 (spec-gap 159).
    pub fn set_authority(&mut self, authority: Option<String>) {
        // §12.2: it is also the relay our invites go through, whose transport.* errors about them count
        self.ep.set_relay(authority.clone());
        self.authority = authority;
    }

    // ------------------------------------------------------------ sealed presence (P§12)

    /// The identity's X-Wing key agreement seed: the [`CoreConfig::unseal_keys`] entry of the identity.
    ///
    /// Spec: P§12.1.
    fn identity_secret(&self) -> Option<[u8; 32]> {
        self.identity_secrets().next()
    }

    /// Every key agreement secret of the identity this device holds, the current one first: its delegated key's, and
    /// its key record's own `#ka` (§7.3).
    fn identity_secrets(&self) -> impl Iterator<Item = [u8; 32]> + '_ {
        self.cfg.unseal_keys.iter().filter(|(did, _)| *did == self.keys.identity).map(|(_, sk)| *sk)
    }

    /// The keys a grant to this identity carries, opened with whichever of the identity's secrets opens them.
    ///
    /// Spec: P§12.3, §10.4 rule 3. Impl: a grantor that does not hold our key agreement delegation seals to our key
    /// record's `#ka` (§7.3), so the current secret alone would leave such a grant's keys shut.
    fn open_grant_keys(&self, grant: &Value) -> Option<BTreeMap<String, [u8; 32]>> {
        self.identity_secrets().find_map(|sk| presence_seal::open_grant_keys(grant, &sk).ok())
    }

    /// [`ContactFile::presence_secret`] for the secret held now.
    fn presence_secret_mark(&self) -> Option<String> {
        let sk = self.identity_secret()?;
        Some(dsip_core::b64::encode(&presence_seal::key(&sk, &self.keys.identity, "secret-mark")))
    }

    /// The wire tag of the audience this identity labels `label`, or `None` without the identity's secret.
    ///
    /// Spec: P§12.1 (a label stays on the subject's devices).
    pub fn audience_tag(&self, label: &str) -> Option<String> {
        Some(presence_seal::audience_tag(&self.identity_secret()?, &self.keys.identity, label))
    }

    /// Whether this device seals its records for `audience` (`None`: the records with no audience).
    ///
    /// Spec: P§12.6.
    pub fn presence_sealed(&self, audience: Option<&str>) -> bool {
        let scope = audience.unwrap_or(presence_seal::MAIN);
        self.ep.presence_keys_config().is_some_and(|pk| pk.sealed.contains(scope))
    }

    /// The key `kid` of `subject`'s records: derived when `subject` is our identity (P§12.1), else one a grant from
    /// `subject` carried, of the epochs kept (P§12.4).
    ///
    /// Spec: P§12.1, P§12.4.
    pub fn presence_key(&self, subject: &str, kid: &str) -> Option<[u8; 32]> {
        if subject == self.keys.identity {
            let secret = self.identity_secret().filter(|_| presence_seal::is_kid(kid))?;
            return Some(presence_seal::key(&secret, subject, kid));
        }
        self.held_keys.get(subject)?.get(kid).copied()
    }

    /// Sign one of this device's presence records (a `dsip_broadcast::presence::Publisher` payload), valid for
    /// `ttl` seconds. A record for a sealed scope is sealed at the scope's current epoch: `kid` and `sealed_state` take
    /// the place of `state`, and it names `presence/0.2`.
    ///
    /// Spec: P§12.2 (the AAD binds `seq` and `expires_at`, so both are set before sealing), P§12.5 (a device seals at
    /// its current epoch), P§12.6 (a sealed scope is never sent in clear: without the identity's secret it is an error).
    /// Impl: a random nonce per record.
    pub fn sign_presence(&mut self, mut p: Value, now: i64, ttl: i64) -> Result<String> {
        let scope = p["audience"].as_str().unwrap_or(presence_seal::MAIN).to_string();
        if let (true, Some(state)) = (self.presence_sealed(Some(&scope)), p["state"].as_str().map(String::from)) {
            let secret = self.identity_secret().ok_or_else(|| Error::PresenceSecret(scope.clone()))?;
            p["issued_at"] = now.into();
            p["expires_at"] = (now + ttl).into();
            let kid = self.ep.keys.kid(&scope);
            p["kid"] = kid.as_str().into();
            if let Some(o) = p.as_object_mut() {
                o.remove("state");
            }
            let fields = presence_seal::RecordFields::of(&p).ok_or(Error::PayloadShape("a presence record"))?;
            let key = presence_seal::key(&secret, fields.subject, &kid);
            let sealed = presence_seal::seal_record(&fields, &state, &key, &rand::random());
            p["sealed_state"] = sealed.into();
            // P§13.1 (2.0, spec-gap 275): a sealed resting record names both
            p["dsip"]["profiles"] = if p["resting"] == true { json!([presence_seal::PROFILE, dsip_core::PRESENCE_RESTING_PROFILE]) } else { json!([presence_seal::PROFILE]) };
        }
        self.sign_payload(p, now, ttl)
    }

    /// A record of our own identity, verified and seen through our own watch (P§6 rule 1): a sibling's record at a
    /// higher epoch moves ours there, and the grants we issued that carry that scope are re-granted. Our own records,
    /// and records of other identities, change nothing.
    ///
    /// Spec: P§12.5.
    pub fn own_record(&mut self, record: &Value, now: i64) -> Result<Vec<CoreEvent>> {
        let mut out = self.tick(now)?;
        if record["type"] != "presence" || record["subject"] != self.keys.identity.as_str() || record["from"] == self.keys.device.did().as_str() {
            return Ok(out);
        }
        let Some(m) = Message::from_payload(record) else { return Ok(out) };
        let em = self.ep.step(&Event::Recv { recv: m });
        out.extend(self.handle(em, now)?);
        Ok(out)
    }

    /// Drop the held keys of epochs the engine no longer keeps (P§12.4: the two highest per scope).
    fn prune_held_keys(&mut self) {
        let held = &self.ep.keys.held;
        self.held_keys.retain(|by, kids| {
            kids.retain(|kid, _| {
                let (scope, epoch) = kid.rsplit_once('.').unwrap_or((kid, ""));
                epoch.parse::<i64>().is_ok_and(|e| held.get(by).and_then(|s| s.get(scope)).is_some_and(|es| es.contains(&e)))
            });
            !kids.is_empty()
        });
    }

    fn rejected(&self, v: dsip_core::Verdict, mut out: Vec<CoreEvent>) -> Vec<CoreEvent> {
        out.push(CoreEvent::Rejected {
            code: v.code.and_then(|c| serde_json::to_value(c).ok()?.as_str().map(String::from)).unwrap_or_default(),
            detail: v.detail.unwrap_or_default(),
        });
        out
    }

    /// Verify `frame` and act on it. With `may_hold`, a frame naming a `did:web` document the core does not hold, and
    /// may still fetch, is held instead ([`CoreConfig::resolve_on_demand`]).
    fn verify_inbound(&mut self, frame: &str, now: i64, may_hold: bool) -> Result<Vec<CoreEvent>> {
        let mut out = vec![];
        // Held before verification, so nothing about the frame (its id as seen, a learned identity) is recorded until
        // it is verified with the documents it names. Without them a did:web signer fails `kid-unresolvable`, and a
        // did:web delegation is not learned (the frame then counts as from the bare device).
        if may_hold && self.cfg.resolve_on_demand {
            let dids = self.documents_wanted(frame, now);
            let new = dids.iter().filter(|d| !self.resolving.contains(*d)).count();
            if !dids.is_empty() && self.held.len() < RESOLVE_MAX_HELD && self.resolving.len() + new <= RESOLVE_MAX_PENDING {
                for did in &dids {
                    if self.resolving.insert(did.clone()) {
                        out.push(CoreEvent::Resolve { did: did.clone() });
                    }
                }
                self.held.push(Held { frame: frame.to_string(), since: now, dids });
                return Ok(out);
            }
        }
        let sem = dsip_schema::SemanticContext {
            supported: self.supported.clone(),
            unseal_key: self.unseal_key_for(frame),
            // §10.2 (stage 7b; 2.0, spec-gap 219): an endpoint acts only on an envelope addressed to its device or to
            // the identity the device acts for. One addressed to another receiver is dropped with no reply, as every
            // frame that fails verification is here (reported as `Rejected` with code `misdirected`), and its id is
            // not remembered.
            addressed_as: Some(vec![self.keys.device.did(), self.keys.identity.clone()]),
            delegation_lifetime: self.cfg.delegation_lifetime.into(),
            ..Default::default()
        };
        let (delegations, revocations) = self.held_about(frame);
        let inbound = match verify_frame_with(frame, now, &self.resolver, &delegations, &revocations, &mut self.seen, &sem) {
            Ok(i) => i,
            Err(v) => {
                // Spec: §12.4 — an invalid invite gets "Send `error` or silently drop per policy".
                // Impl: drop, for every frame that fails verification (decided 2026-10-02): a reply would tell
                // a prober the identity exists and is reachable. Relays, which MUST reply (§13.3), still
                // give a sealed-body sender its `session.unsupported-critical-extension` (§10.4 fallback).
                return Ok(self.rejected(v, out));
            }
        };
        let p = inbound.verified.payload.clone();
        // Learn the signer's identity from a presented delegation, verified against the signer.
        let signer = inbound.verified.signer_did.clone();
        let mut identity = inbound.verified.identity.clone();
        let known = self.peers.contains_key(&signer);
        // §7.4 "Presented alongside" (2.0, spec-gap 232): and the revocations it presented, which it was verified with
        self.keep_presented(&inbound.verified.revocations, &inbound.verified.identity);
        // §7.4 (2.0, spec-gap 234): with how long each lasts; one a held revocation covers links nothing
        let mut presented = inbound.verified.header.key_records();
        for d in &inbound.verified.header.delegation_envelopes() {
            if dsip_core::delegation::names(d).is_some_and(|(_, device)| device == signer) {
                if let Some(h) = header_of(d) {
                    presented.extend(&h.key_records());
                }
                if let Some(subject) = self.learn_link(d, &presented, now) {
                    identity = subject;
                }
            }
        }
        // §7.2: hold the key records the peer presented, its own and its identity's
        for did in [&signer, &identity] {
            self.learn_record(did, &presented);
        }
        self.heard_from(&signer, &identity);
        let (out, turned_away) = self.act_on(inbound, p, &identity, frame, out, now)?;
        if turned_away && !known && !self.is_needed(&signer) {
            // what a refused message names is not kept: only its id is (§12.9), and the ended session (§12.4)
            self.forget_peer(&signer);
        } else {
            self.bound_peers(&identity);
        }
        Ok(out)
    }

    /// Act on a verified message `p` of `identity`. Beside what comes of it, whether it was turned away: refused by
    /// the engine, an invite that opened no call, or an answer that answers no offer of ours.
    fn act_on(&mut self, inbound: crate::verify::Inbound, p: Value, identity: &str, frame: &str, mut out: Vec<CoreEvent>, now: i64) -> Result<(Vec<CoreEvent>, bool)> {
        // Check 9: an answer must select from the offer we hold.
        if p["type"] == "answer" {
            let key = p.get("in_reply_to").and_then(Value::as_str).or(p.get("session").and_then(Value::as_str)).unwrap_or("");
            if let Some(offer) = self.offers.get(key) {
                if !dsip_schema::selection_is_subset(&p, offer) {
                    out.push(CoreEvent::Rejected { code: "selection-not-subset".into(), detail: key.into() });
                    return Ok((out, true));
                }
            }
        }
        // WebRTC Media Binding B§2.1: descriptors and SDP must agree. Checked only when SDP is
        // present — Impl: a signalling-only endpoint (no media stack) sends the descriptor without
        // `sdp`; a media-enabled host treats that absence as `media.offer-required` itself.
        let binding_failure = self.binding_check(&p, &inbound.sealed);
        let mut msg = Message::from_payload(&p).ok_or(Error::PayloadShape("not a session message"))?;
        // P§12.3: a grant's presence keys, opened with the identity's secret; the engine learns their ids
        let mut opened = None;
        if msg.msg_type == "grant" && p.get("presence_keys").is_some() {
            // Impl (spec-gap 162): keys that do not open are ignored; the grant still admits, its records stay unreadable
            if let Some(keys) = self.open_grant_keys(&p) {
                msg.presence_keys = Some(keys.keys().cloned().collect());
                opened = Some(keys);
            }
        }
        let display_name = p.pointer("/identity/display_name").and_then(Value::as_str).map(String::from);
        // §9.3: an authority refuses a subscription with `reject` (or `error`) naming it in `session`; the host's watch
        // takes it, and the §12 engine, which knows no such session, must not answer it with `session.unknown-session`
        let ours = msg.session.as_ref().is_some_and(|sid| self.subscriptions.contains(sid));
        let session_scoped = !ours
            && !matches!(msg.msg_type.as_str(), "publish" | "unpublish" | "subscribe" | "notify" | "hello" | "reachability-hint" | "provenance" | "key-rotation" | "presence" | "grant-revocation");
        // Broadcast/subscription traffic (§9.3, §22) is handled by the host, not the §12 engine.
        let em = session_scoped.then(|| self.ep.step(&Event::Recv { recv: msg.clone() }));
        // The offer is held once the engine took the message it came with: the invite of a call that is offered, or the
        // update that is now the session's outstanding one (§12.8 rule 2).
        let taken = match msg.msg_type.as_str() {
            "invite" => self.ep.session(&msg.id).is_some_and(|s| s.state == SessionState::Offered),
            "update" => msg.session.as_ref().and_then(|sid| self.ep.session(sid)).is_some_and(|s| s.outstanding.as_ref().is_some_and(|o| o.id == msg.id)),
            _ => false,
        };
        if taken && !self.offers.contains_key(&msg.id) {
            let offer = json!({"media": p["media"], "transports": p["transports"], "offer_id": p["id"]});
            self.keep_offer(msg.session_id(), &msg.id, offer);
        }
        if msg.msg_type == "introduction" {
            if let Some((from, _)) = self.ep.contacts.requests.get(&msg.id).cloned() {
                self.ep.forget_requests(&from);
            }
        }
        // §12.2: what the engine refused (a sender that is no party to the session, a message its state does not
        // admit, a late answer it ended) is not acted on by a host either: no description, candidate or consent
        // of it is applied
        let refused = em.as_ref().is_some_and(|em| {
            em.iter().any(|e| match e {
                Emission::Drop(DropReason::NotAParty) => true,
                Emission::Send(s) if s.msg_type == "error" => s.in_reply_to.as_deref() == Some(msg.id.as_str()),
                Emission::Send(s) if s.msg_type == "bye" => msg.msg_type == "answer" && s.to == msg.from,
                _ => false,
            })
        });
        if msg.msg_type == "answer" && binding_failure.is_none() && !refused {
            // B§7.1: the answer to our offer passed, and the engine took it: one from no party to the session must not
            // decide the keys. Its contribution and ours say how they are derived.
            let key = msg.in_reply_to.clone().or_else(|| msg.session.clone()).unwrap_or_default();
            if let Some(ev) = self.media_keys_for(&key, &p) {
                out.push(ev);
            }
        }
        // §10.4 (2.0, spec-gap 257): how the message's bodies came, said before the message itself
        let live = self.ep.session(msg.session_id()).is_some_and(|s| s.state != SessionState::Ended);
        if let Some(sealed) = crate::sealing::arrived_sealed(&p, &inbound.sealed).filter(|_| live && !refused) {
            if let Some(sealed) = self.bodies.note(msg.session_id(), sealed) {
                out.push(CoreEvent::Bodies { session: msg.session_id().to_string(), sealed });
            }
        }
        out.push(CoreEvent::Received { message: msg.clone(), identity: identity.to_string(), display_name, payload: p, refused });
        if let Some(em) = em {
            if msg.msg_type == "grant" && self.ep.contacts.grants_held.contains_key(&msg.id) {
                // §19.4: the grantee holds the signed grant — the bytes as received, for presenting as a credential
                if let Ok(env) = Envelope::from_frame(frame) {
                    self.grant_frames.insert(msg.id.clone(), format!("{}.{}.{}", env.protected, env.payload, env.signature));
                }
                if let Some(keys) = opened.take() {
                    self.held_keys.entry(identity_of_grant(&self.ep, &msg.id)).or_default().extend(keys);
                    self.prune_held_keys();
                }
            }
            out.extend(self.handle(em, now)?);
            if let Some((code, reason, detail)) = binding_failure.filter(|_| !refused) {
                // B§8: an offer that fails the binding is rejected (`media.unsupported` …); a failed
                // answer ends that leg with `bye media.failed`.
                let sid = msg.session.clone().unwrap_or_else(|| msg.id.clone());
                let local = match msg.msg_type.as_str() {
                    "invite" => LocalEvent::AutoReject { session: sid, reason: reason.clone() },
                    "update" => LocalEvent::RejectUpdate { session: sid, in_reply_to: msg.id.clone(), reason: reason.clone() },
                    _ => LocalEvent::Hangup { session: sid, reason: Some(reason.clone()) },
                };
                out.push(CoreEvent::Rejected { code, detail: format!("{reason}: {detail}") });
                let em = self.ep.step(&Event::Local(local));
                out.extend(self.handle(em, now)?);
            }
        }
        let opened_no_call = msg.msg_type == "invite" && self.ep.session(&msg.id).is_none_or(|s| s.state == SessionState::Ended);
        Ok((out, refused || opened_no_call))
    }

    /// WebRTC Media Binding checks on an inbound offer or answer that carries SDP:
    /// `(code, reason token, detail)` on failure.
    /// B§7.1: [`CoreEvent::MediaKeys`] for the offer kept under `key` and the answer `answer` (ours as it is sent, or
    /// the peer's once it passed the binding's checks), the first time; `None` without [`CoreConfig::pq_media`],
    /// without SDP on the answer, or when this offer's keys were said already.
    fn media_keys_for(&mut self, key: &str, answer: &Value) -> Option<CoreEvent> {
        if !self.cfg.pq_media || answer.pointer("/transports/0/sdp").and_then(Value::as_str).is_none_or(str::is_empty) {
            return None;
        }
        let offer = self.offers.get(key)?;
        let pq = |v: &Value| v.pointer("/transports/0/pq").filter(|pq| dsip_webrtc_binding::pq::octets(pq).is_some()).and_then(Value::as_str).map(String::from);
        let (pq_offer, pq_answer) = match (pq(offer), pq(answer)) {
            (Some(o), Some(a)) => (Some(o), Some(a)),
            _ => (None, None),
        };
        let offer_id = offer["offer_id"].as_str().unwrap_or(key).to_string();
        if !self.media_keyed.insert(key.to_string()) {
            return None;
        }
        Some(CoreEvent::MediaKeys {
            session: answer["session"].as_str().unwrap_or(key).to_string(),
            offer_id,
            answer_id: answer["id"].as_str().unwrap_or("").to_string(),
            pq_offer,
            pq_answer,
        })
    }

    fn binding_check(&self, p: &Value, sealed: &[String]) -> Option<(String, String, String)> {
        let sealed: Vec<&str> = sealed.iter().map(String::as_str).collect();
        let has_sdp = p.pointer("/transports/0/sdp").and_then(Value::as_str).is_some_and(|s| !s.is_empty());
        if !has_sdp {
            return None;
        }
        let verdict = match p["type"].as_str() {
            Some("invite") | Some("update") => dsip_webrtc_binding::check_offer_sealed(p, &sealed),
            Some("answer") => {
                let key = p.get("in_reply_to").and_then(Value::as_str).or(p.get("session").and_then(Value::as_str)).unwrap_or("");
                let offer = self.offers.get(key)?;
                offer.pointer("/transports/0/sdp")?;
                dsip_webrtc_binding::check_answer_sealed(offer, p, &sealed)
            }
            _ => return None,
        };
        if verdict.ok() {
            return None;
        }
        let code = serde_json::to_value(verdict.code).ok()?.as_str()?.to_string();
        Some((code, verdict.reason.unwrap_or("media.unsupported").to_string(), verdict.detail.unwrap_or_default()))
    }

    fn handle(&mut self, emissions: Vec<Emission>, now: i64) -> Result<Vec<CoreEvent>> {
        let mut out = vec![];
        for e in emissions {
            match e {
                Emission::Send(mut m) => {
                    if let Some(held) = (m.msg_type == "grant").then(|| self.followed(&m)).flatten() {
                        m.session = Some(held);
                    }
                    let env = self.build(&m, now)?;
                    out.push(CoreEvent::Send {
                        frame: env.frame(),
                        msg_type: m.msg_type.clone(),
                        session: m.session.clone().or_else(|| m.id.clone()).unwrap_or_default(),
                        to: m.to.clone(),
                    });
                    if let Some(sealed) = std::mem::take(&mut self.bodies_changed) {
                        out.push(CoreEvent::Bodies { session: m.session.clone().or_else(|| m.id.clone()).unwrap_or_default(), sealed });
                    }
                    out.append(&mut self.media_keys); // B§7.1: said with the answer that settles them
                }
                Emission::Revoke(ids) => {
                    // P§7, P§12.5 (spec-gap 159): the grant and its chain, at our authority, before what follows
                    let head = ids.first().and_then(|id| self.issued_before.get(id)).cloned();
                    if let Some(g) = &head {
                        self.withdraw(&ids, g, now);
                    }
                    if let (Some(authority), Some(g)) = (self.authority.clone(), head) {
                        for id in &ids {
                            let frame = self.revocation_frame(id, &g, &authority, now)?;
                            out.push(CoreEvent::Send { frame, msg_type: "grant-revocation".into(), session: id.clone(), to: authority.clone() });
                        }
                    }
                    out.push(CoreEvent::Emission(Emission::Revoke(ids)));
                }
                other => out.push(CoreEvent::Emission(other)),
            }
        }
        Ok(out)
    }

    // ------------------------------------------------------------ payload construction

    fn transport(&mut self) -> Value {
        let mut t = json!({"id": "transport:webrtc", "ice": "trickle"});
        if let Some(sdp) = self.pending_sdp.take() {
            t["sdp"] = sdp.into(); // §16.3: SDP as a transport binding object (spec-gap 16)
        }
        t
    }

    fn media_offer(&mut self, with_video: bool) -> Value {
        let mut media = vec![json!({"type": "audio", "direction": "sendrecv",
            "codecs": [{"id": "codec:audio/opus", "sample_rates": [48000], "channels": [1, 2]}]})];
        if with_video {
            let codecs: Vec<Value> = self
                .video_codecs
                .iter()
                .map(|id| if id == "codec:video/h264" { json!({"id": id, "profiles": ["baseline"]}) } else { json!({"id": id}) })
                .collect();
            media.push(json!({"type": "video", "direction": "sendrecv", "codecs": codecs}));
        }
        // B§2.1: a descriptor's direction is its section's (a side that only watches offers its video `recvonly`)
        if let Some(sdp) = self.pending_sdp.as_deref().and_then(dsip_webrtc_binding::parse_sdp) {
            for (m, s) in media.iter_mut().zip(sdp.sections.iter().filter(|s| s.port != 0)).filter(|(m, s)| m["type"] == s.kind.as_str()) {
                m["direction"] = section_direction(&sdp, s).into();
            }
        }
        json!({"media": media, "transports": [self.transport()]})
    }

    /// A selection from `offer`: screening → audio `recvonly` only (§14.4). With the answer's SDP, a section it
    /// refused (port 0) is left out and each codec is the one its `m=` line put first (B§2.1: `media[i]` is the
    /// *i*-th non-rejected section, its codec one the SDP maps); without, the first codec offered.
    fn selection(offer: &Value, screening: bool, sdp: Option<String>) -> Value {
        let answer = sdp.as_deref().and_then(dsip_webrtc_binding::parse_sdp);
        let live = live_sections(offer.pointer("/transports/0/sdp").and_then(Value::as_str));
        let mut media = vec![];
        for (i, m) in offer["media"].as_array().into_iter().flatten().enumerate() {
            if screening && m["type"] != "audio" {
                continue;
            }
            let section = answer.as_ref().and_then(|a| a.sections.get(section_of(&live, i)));
            // B§2.1: a refused section has no descriptor in the answer
            if section.is_some_and(|s| s.port == 0) {
                continue;
            }
            // §14.2 subset rule: an offered sendonly is answered recvonly and vice versa (C§6: a recorder receives)
            // B§2.1: the direction is the one the answer's section has, when there is one
            let direction = if screening {
                "recvonly"
            } else if let (Some(a), Some(s)) = (&answer, section) {
                section_direction(a, s)
            } else {
                match m["direction"].as_str().unwrap_or("sendrecv") {
                    "sendonly" => "recvonly",
                    "recvonly" => "sendonly",
                    other => other,
                }
            };
            let first = m["codecs"].as_array().and_then(|c| c.first()).cloned().unwrap_or(json!({}));
            let id = section.and_then(selected_codec).map(Value::from).unwrap_or_else(|| first["id"].clone());
            let mut d = json!({"type": m["type"], "direction": direction, "codecs": [{"id": id}]});
            if let Some(p) = m.get("purpose") {
                d["purpose"] = p.clone();
            }
            media.push(d);
        }
        let offered = offer["transports"].as_array().and_then(|t| t.first()).cloned().unwrap_or(json!({"id": "transport:webrtc"}));
        let mut t = json!({"id": offered["id"]});
        if let Some(s) = sdp {
            t["sdp"] = s.into();
        }
        json!({"media": media, "transports": [t]})
    }

    fn build(&mut self, m: &SendMsg, now: i64) -> Result<Envelope> {
        let session = m.session.clone().unwrap_or_default();
        let id = m.id.clone().unwrap_or_else(|| if m.msg_type == "invite" { session.clone() } else { self.new_id(now) });
        let profiles: &[&str] = if m.msg_type == "error" { &[] } else { &[PROFILE] };
        let mut p = json!({
            "dsip": version_block(&self.supported, profiles),
            "type": m.msg_type, "id": id, "from": self.keys.device.did(), "to": m.to,
        });
        if let Some(s) = &m.session {
            if m.msg_type != "invite" {
                p["session"] = s.clone().into();
            }
        }
        // §12.8 "Hold": the mark is each descriptor's, not the message's
        let hold = m.extra.iter().any(|(k, _)| *k == "hold");
        for (k, v) in m.extra.iter().filter(|(k, _)| *k != "hold") {
            p[*k] = v.clone();
        }
        let plays = self.ep.session(&session).is_some_and(|s| s.hold_audio && !s.held);
        let mut ttl = 30;
        match m.msg_type.as_str() {
            "introduction" => {
                // §19.4: media-less, session-less; identity and purpose are claims; up to 7 days validity
                p["identity"] = json!({"display_name": self.keys.display_name, "claims": []});
                ttl = 604_800;
            }
            "grant" => {
                // §19.4 "Validity of a grant's delivery" (2.0, spec-gap 254): the grantee may be offline for days, so as
                // long as an introduction, but not past what the grant permits
                // Impl: a grant that permits nothing any more still has an `expires_at` after its `issued_at`
                ttl = (p["valid_until"].as_i64().unwrap_or(i64::MAX).saturating_sub(now)).clamp(1, dsip_core::GRANT_MAX_VALIDITY_S);
                // P§12.3: the engine names the keys by id; they are sealed to the grantee identity's key agreement key
                // Impl (spec-gap 162): without our secret or the grantee's key the grant goes without them
                if let Some(kids) = p.as_object_mut().and_then(|o| o.remove("presence_keys")) {
                    let subject = self.keys.identity.clone();
                    let keys: Option<BTreeMap<String, [u8; 32]>> = self.identity_secret().map(|sk| {
                        kids.as_array().into_iter().flatten().filter_map(Value::as_str).map(|kid| (kid.to_string(), presence_seal::key(&sk, &subject, kid))).collect()
                    });
                    let pk = p["to"].as_str().and_then(|to| self.key_agreement_of(to, now));
                    if let (Some(keys), Some(pk)) = (keys, pk) {
                        if let Some(sealed) = presence_seal::seal_grant_keys(&p, &keys, &pk, &dsip_core::hpke::fresh_eseed()) {
                            p["presence_keys"] = sealed;
                        }
                    }
                }
                // §19.4 (profile-card/1.0): the card the host gave for this grant, sealed to the grantee identity
                if let Some(card) = self.pending_profile.take() {
                    if let Some(pk) = p["to"].as_str().and_then(|to| self.key_agreement_of(to, now)) {
                        dsip_core::profile_card::seal_grant_profile(&mut p, &card, &pk, &dsip_core::hpke::fresh_eseed());
                    }
                }
            }
            "invite" => {
                ttl = self.invite_validity; // §12.9
                let video = self.invite_patch.as_ref().and_then(|p| p.video).unwrap_or(self.cfg.video);
                let offer = self.media_offer(video);
                self.keep_offer(&session, &session, offer.clone());
                // §19.4, W§5.1 "Whose call" (2.0, spec-gap 242): beside the id in `grant`, the signed grant the invite is
                // sent under, so a relay that keeps no record of grants can wake a callee that asks for one. In clear, as
                // `grant` is: the relay reads it (§10.4 seals neither).
                let claims = p["grant"].as_str().map(|named| self.invite_claims(named, now)).unwrap_or_default();
                if !claims.is_empty() {
                    p["claims"] = claims.into();
                }
                p["intent"] = "interactive".into();
                p["identity"] = json!({"display_name": self.keys.display_name, "claims": std::mem::take(&mut self.pending_claims)});
                p["media"] = offer["media"].clone();
                p["transports"] = offer["transports"].clone();
                p["policy"] = json!({"recording": "consent-required", "ai_processing": "denied"});
                if let Some(patch) = self.invite_patch.take() {
                    if let Some(d) = &patch.direction {
                        for m in p["media"].as_array_mut().into_iter().flatten() {
                            m["direction"] = d.as_str().into();
                        }
                    }
                    if let Some(rs) = patch.recording_session {
                        p["recording_session"] = rs; // C§6
                    }
                    if let Some(d) = patch.destination {
                        p["destination"] = d; // N§4.1: a tel URI for the gateway named by `to`
                    }
                    self.keep_offer(&session, &session, json!({"media": p["media"], "transports": p["transports"]}));
                }
            }
            "progress" => {
                p["status"] = m.status.clone().unwrap_or_else(|| "ringing".into()).into();
                if let Some(rt) = m.ring_timeout {
                    p["ring_timeout"] = rt.into();
                }
            }
            "answer" => {
                let key = m.in_reply_to.clone().unwrap_or_else(|| session.clone());
                let offer = self.offers.get(&key).cloned().unwrap_or_else(|| self.media_offer(false));
                let screening = m.answered_by.as_deref() == Some("screening");
                let mut sel = Self::selection(&offer, screening, self.pending_sdp.take());
                if hold {
                    crate::hold::mark(&mut sel, plays);
                }
                p["answered_by"] = m.answered_by.clone().unwrap_or_else(|| "user".into()).into();
                p["media"] = sel["media"].clone();
                p["transports"] = sel["transports"].clone();
                if let Some(irt) = &m.in_reply_to {
                    p["in_reply_to"] = irt.clone().into();
                }
            }
            "reject" | "cancel" | "bye" | "error" => {
                p["reason"] = m.reason.clone().unwrap_or_else(|| "session.failed".into()).into();
                if let Some(irt) = &m.in_reply_to {
                    p["in_reply_to"] = irt.clone().into();
                }
            }
            "update" => {
                // A full re-offer (§12.8 rule 1, B§5.1): sendrecv from this sender, with video when the SDP the media
                // leg re-offers has a video section, so the descriptors match it (B§2.1); without SDP, when this
                // endpoint offers video.
                let video = self.pending_sdp.as_deref().map_or(self.cfg.video, carries_video);
                let mut offer = self.media_offer(video);
                if hold {
                    crate::hold::mark(&mut offer, plays);
                }
                self.keep_offer(&session, &id, offer.clone());
                p["media"] = offer["media"].clone();
                p["transports"] = offer["transports"].clone();
                if let Some(ab) = &m.answered_by {
                    p["answered_by"] = ab.clone().into();
                }
            }
            "info" => {
                p["about"] = "transport:webrtc".into();
                p["data"] = self.pending_info_data.take().unwrap_or_else(|| json!({"candidates": [], "end_of_candidates": true}));
            }
            other => return Err(Error::UnsupportedType(other.to_string())),
        }
        if matches!(m.msg_type.as_str(), "invite" | "answer" | "update") {
            if let Some(r) = &self.recording {
                p["recording"] = r.clone(); // C§3: the sender's side, signed with the envelope
            }
        }
        if m.msg_type == "update" {
            // §12.8 rule 7: the envelope expires when the engine lets the update lapse
            ttl = self.ep.session(&session).map_or(ttl, |s| s.update_expires_at.saturating_sub(now)).max(1);
        }
        p["issued_at"] = now.into();
        p["expires_at"] = (now + ttl).into();
        // §10.4 (spec-gap 218): every sealable field is sealed to the DID in `to` whenever its key agreement key
        // resolves (a document's, a delegation's, or a held key record's); in clear only when there is none, or when it
        // was not found and the user chose so for this attempt (2.0, spec-gap 257)
        let mut seal_to = None;
        if crate::sealing::has_sealable(&p) {
            if std::mem::take(&mut self.pending_clear) && m.msg_type == "invite" {
                self.bodies.choose_clear(&session, &m.to);
            }
            let clear = self.bodies.clear_chosen(&session, &m.to);
            seal_to = match crate::sealing::decide(self.recipient_key(&m.to, now), &m.to, clear) {
                Ok(k) => k,
                // Impl: the end of a session is told whatever is known of the peer; only what its `detail` says is left out
                Err(_) if matches!(m.msg_type.as_str(), "reject" | "cancel" | "bye") => {
                    if let Some(o) = p.as_object_mut() {
                        o.remove("detail");
                    }
                    None
                }
                Err(e) => return Err(e),
            };
            // what ends a session says nothing more about it
            let live = self.ep.session(&session).is_some_and(|s| s.state != SessionState::Ended);
            if live && crate::sealing::has_sealable(&p) {
                self.bodies_changed = self.bodies.note(&session, seal_to.is_some());
            }
        }
        if matches!(m.msg_type.as_str(), "invite" | "update" | "answer") {
            self.pq_media(&mut p, &m.msg_type, &session, m.in_reply_to.as_deref(), seal_to.is_some());
        }
        if let Some(pk) = seal_to {
            dsip_schema::sealed::seal(&mut p, &pk, &dsip_core::hpke::fresh_eseed());
        }
        // The device signs; its delegation rides in the header so peers can learn and verify the identity (spec-gap 8).
        // §7.4 "Presented alongside" (2.0, spec-gap 232): an `invite` and a `grant` present our identity's revocations
        let revocations = if matches!(m.msg_type.as_str(), "invite" | "grant") { self.presented_revocations(now) } else { vec![] };
        Ok(sign_presenting_with(&serde_json::to_vec(&p)?, &self.keys.device, &self.keys.device.kid(), vec![self.keys.delegation.clone()], self.presented_keys(), &revocations))
    }
}

impl Core {
    /// B§7.1 (spec-gap 214), on an offer or answer about to be signed: a contribution to the SRTP keys in its
    /// `transport:webrtc` descriptor when the message will be sealed (`sealed`), [`CoreConfig::pq_media`] is on and
    /// it carries SDP; an answer only when its offer carried one. An answer then says the keys
    /// ([`CoreEvent::MediaKeys`]), with or without contributions.
    fn pq_media(&mut self, p: &mut Value, msg_type: &str, session: &str, in_reply_to: Option<&str>, sealed: bool) {
        if !self.cfg.pq_media || p.pointer("/transports/0/id").and_then(Value::as_str) != Some("transport:webrtc") {
            return;
        }
        let has_sdp = p.pointer("/transports/0/sdp").and_then(Value::as_str).is_some_and(|s| !s.is_empty());
        let id = p["id"].as_str().unwrap_or("").to_string();
        let fresh = || {
            let random = dsip_core::hpke::fresh_eseed();
            dsip_webrtc_binding::pq::member(random[..32].try_into().expect("32 of 64 octets"))
        };
        if msg_type == "answer" {
            let key = in_reply_to.unwrap_or(session).to_string();
            let offered = self.offers.get(&key).and_then(|o| o.pointer("/transports/0/pq")).is_some_and(|pq| dsip_webrtc_binding::pq::octets(pq).is_some());
            if sealed && has_sdp && offered {
                p["transports"][0]["pq"] = fresh().into();
            }
            if let Some(ev) = self.media_keys_for(&key, p) {
                self.media_keys.push(ev);
            }
            return;
        }
        // an offer: the invite is kept under its session, an update under its id
        let key = if msg_type == "invite" { session.to_string() } else { id.clone() };
        if let Some(kept) = self.offers.get_mut(&key) {
            kept["offer_id"] = id.into();
            // an `update` on the association in place needs none (B§7.1); the invite's are the ones used
            if sealed && has_sdp && msg_type == "invite" {
                let pq = fresh();
                kept["transports"][0]["pq"] = pq.clone().into();
                p["transports"][0]["pq"] = pq.into();
            }
        }
    }
}

/// The direction of an SDP section: its own, else the session's, else `sendrecv` (RFC 8866 §6.7).
fn section_direction<'a>(sdp: &'a dsip_webrtc_binding::Sdp, section: &'a dsip_webrtc_binding::Section) -> &'a str {
    section.direction().or_else(|| sdp.session_direction()).unwrap_or("sendrecv")
}

/// Where the live sections of an offer's SDP are: B§2.1's `media[i]` is the *i*-th of them. An offer may keep a section
/// that is off (port 0) between two that are not, and its answer has the same sections in the same places. Empty
/// without a readable SDP.
pub(crate) fn live_sections(offer: Option<&str>) -> Vec<usize> {
    let sdp = offer.and_then(dsip_webrtc_binding::parse_sdp);
    sdp.iter().flat_map(|s| s.sections.iter().enumerate()).filter(|(_, s)| s.port != 0).map(|(i, _)| i).collect()
}

/// The place in the SDP of the section `media[i]` describes; `i` itself when the offer had no SDP that says.
pub(crate) fn section_of(live: &[usize], i: usize) -> usize {
    live.get(i).copied().unwrap_or(i)
}

/// Whether an SDP offer or answer carries video: an `m=video` section with a port (B§2.1: port 0 is a refused one).
pub(crate) fn carries_video(sdp: &str) -> bool {
    sdp.lines().any(|l| l.strip_prefix("m=video ").is_some_and(|rest| !rest.starts_with("0 ")))
}

/// The protected header of `env`, when it is one.
fn header_of(env: &Envelope) -> Option<dsip_core::envelope::ProtectedHeader> {
    dsip_core::b64::decode(&env.protected).and_then(|raw| dsip_core::envelope::ProtectedHeader::parse(&raw).ok())
}

/// The grantor of a grant we hold.
fn identity_of_grant(ep: &Endpoint, id: &str) -> String {
    ep.contacts.grants_held.get(id).map(|g| g.identity.clone()).unwrap_or_default()
}

/// The DSIP codec an answer's `m=` section selected: its first payload type's `a=rtpmap` encoding, by B§3.4's table.
fn selected_codec(section: &dsip_webrtc_binding::Section) -> Option<&'static str> {
    let pt = section.formats.first()?;
    let encoding = section.values("rtpmap").into_iter().find_map(|v| {
        let (p, rest) = v.split_once(' ')?;
        (p == pt).then(|| rest.split('/').next().unwrap_or("").to_string())
    })?;
    dsip_webrtc_binding::CODEC_ENCODING.iter().find(|(_, e)| e.eq_ignore_ascii_case(&encoding)).map(|(id, _)| *id)
}

/// The `id` of the message in `frame`, unverified: only to tell which of the frames this core just made is which.
fn frame_id(frame: &str) -> Option<String> {
    let env = Envelope::from_frame(frame).ok()?;
    let payload: Value = serde_json::from_slice(&dsip_core::b64::decode(&env.payload)?).ok()?;
    payload["id"].as_str().map(String::from)
}

#[cfg(test)]
mod tests {
    use super::*;

    const OFFER_AV: &str = r#"{"media": [
        {"type": "audio", "direction": "sendrecv", "codecs": [{"id": "codec:audio/opus"}]},
        {"type": "video", "direction": "sendrecv", "codecs": [{"id": "codec:video/h264", "profiles": ["baseline"]},
                                                             {"id": "codec:video/vp8"}]}],
        "transports": [{"id": "transport:webrtc"}]}"#;

    fn answer_sdp(video: &str) -> String {
        format!("v=0\r\no=- 1 1 IN IP4 127.0.0.1\r\ns=-\r\nt=0 0\r\nm=audio 9 UDP/TLS/RTP/SAVPF 111\r\na=rtpmap:111 opus/48000/2\r\n{video}")
    }

    #[test]
    fn video_refused_with_port_zero_is_left_out_of_the_answer() {
        let offer: Value = serde_json::from_str(OFFER_AV).unwrap();
        let sdp = answer_sdp("m=video 0 UDP/TLS/RTP/SAVPF 96\r\na=rtpmap:96 H264/90000\r\n");
        let sel = Core::selection(&offer, false, Some(sdp));
        let media = sel["media"].as_array().unwrap();
        assert_eq!(media.len(), 1, "{sel}");
        assert_eq!(media[0]["type"], "audio");
    }

    #[test]
    fn the_codec_is_the_one_the_answer_sdp_put_first() {
        let offer: Value = serde_json::from_str(OFFER_AV).unwrap();
        let sdp = answer_sdp("m=video 9 UDP/TLS/RTP/SAVPF 97\r\na=rtpmap:97 VP8/90000\r\n");
        let sel = Core::selection(&offer, false, Some(sdp));
        assert_eq!(sel["media"][1]["codecs"][0]["id"], "codec:video/vp8", "{sel}");
        // without an SDP, the first offered
        let sel = Core::selection(&offer, false, None);
        assert_eq!(sel["media"][1]["codecs"][0]["id"], "codec:video/h264", "{sel}");
    }
}
