//! `dsip-phone` — a phone: place calls, take them, hang up. What most calling applications hold.
//!
//! ```no_run
//! # async fn demo() -> Result<(), dsip_phone::Error> {
//! use dsip_phone::{Outcome, Phone};
//!
//! let me = dsip_phone::Identity::load(std::path::Path::new("alice"))?;
//! let phone = Phone::builder().identity(me).relay("wss://relay.example:8443/dsip").build().await?;
//! let mut call = phone.call("did:dsip:…").await?;
//! match call.outcome().await {
//!     Outcome::Answered { answered_by } => {
//!         println!("answered ({answered_by}): media is flowing");
//!         call.hang_up();
//!     }
//!     Outcome::Ended { reason } => println!("not reached: {reason}"),
//! }
//! # Ok(()) }
//! ```
//!
//! A [`Phone`] runs its agent ([`dsip_transport::agent::Agent`]) and the media legs on a task of its own; the
//! application holds handles. [`Phone::call`] returns a [`Call`]; incoming calls arrive from [`Phone::incoming`] as
//! [`IncomingCall`]s to accept, screen or decline. Every protocol decision stays where it was: the endpoint core and
//! the call glue (`dsip_endpoint::calls`) choose what is sent, when media starts, and how a call answers by policy.
//!
//! Presence rides on the same task: [`Phone::set_presence`] publishes this device's state to its relay, and
//! [`Phone::watch`] follows another identity's, shown in [`Phone::presence`]. Watching needs a grant from that
//! identity with `dsip.subscribe` in its scope (P§6): one that came through the relay, or one held with
//! [`Phone::hold_grant`]; [`Phone::grant_request`] issues one. With [`PhoneBuilder::seal_presence`] this device's
//! records are sealed (P§12): only the holders of its grants read them, never the relay. The keys travel in the grants;
//! when a grant ends ([`Phone::revoke_grants_to`], or its `valid_until`) the keys rotate, and every other grant is
//! followed by one carrying the new keys, which [`Phone::issued_grant`] hands the host to deliver the way the first
//! went.
//!
//! Spec: §12.4 (a call's states: placed, ringing, answered, ended), §12.11 (cancel before the answer, bye after),
//! §14.1 (media only after the signed answer, done by the call glue), §14.3 (`answered_by`), §14.4 (screening),
//! P§3–P§6 and §9.3 (presence), P§12 (sealed presence), §19.4 (grants).
//!
//! Impl: a call's state is read from the endpoint's session after each step; the reason it ended is the `reason` of
//! the message that ended it, or the engine's `Ended` emission in that step, or `unknown`.

#![deny(missing_docs)]
#![forbid(unsafe_code)]

use std::sync::Arc;

use tokio::sync::{mpsc, oneshot, watch, Mutex, Notify};

pub use dsip_core::delegation::DelegationLifetime;
pub use dsip_endpoint::calls::AcceptPolicy;
pub use dsip_endpoint::{AnswerPolicy, GrantClaims, Invite, OfferedMedia};
pub use dsip_transport::agent::AgentConfig;
pub use dsip_transport::conn::Dialer;
pub use dsip_transport::identity::{Adopted, Identity, KeyAgreement};

mod error;
mod presence;
mod run;

pub use error::{Error, Result};

/// What media a phone has.
#[derive(Debug, Clone, Default)]
#[non_exhaustive]
pub enum Media {
    /// No media: calls are signalled, offers carry no SDP.
    #[default]
    None,
    /// Native WebRTC audio, one leg per call made from this configuration (a screening leg sends nothing, §14.4).
    #[cfg(feature = "media")]
    Native(dsip_media::MediaConfig),
}

impl Media {
    /// Whether calls carry video as well as audio: the native media has a video section.
    pub fn video(&self) -> bool {
        match self {
            #[cfg(feature = "media")]
            Media::Native(c) => c.video.is_some(),
            Media::None => false,
        }
    }
}

/// What the phone does when the far end adds media to a call under way (video, a shared screen), and whether its own
/// camera answers an offer of video. What adds nothing (a hold, an ICE restart) is answered as it comes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub enum AddedMedia {
    /// Ask: [`Call::added_media`] shows what is offered, for [`Call::accept_media`] or [`Call::decline_media`]. Without
    /// either it lapses at the time the far end gave it (a minute from this library, §12.8 rule 7), and the call stays
    /// as it was.
    #[default]
    Ask,
    /// Take it without asking, to receive only.
    Receive,
    /// Take it without asking, and send our own video too; an incoming video call that is answered, by policy or by
    /// [`IncomingCall::accept`], sends it as well. For a phone with nobody at it, or one whose host has asked already.
    Exchange,
    /// Decline it.
    Refuse,
}

/// Where a call is.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum CallState {
    /// Placed; not yet ringing anywhere.
    Calling,
    /// Ringing: the callee's device alerts, or this incoming call waits on the user.
    Ringing,
    /// Answered (`answered_by`, §14.3).
    Answered {
        /// The `answered_by` token: `user`, `screening`, `gateway`, …
        answered_by: String,
    },
    /// Over.
    Ended {
        /// The reason token (§15), e.g. `user.hangup`, `user.busy`, `transport.no-response`.
        reason: String,
    },
}

/// How a call turned out: answered, or ended without an answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    /// It was answered.
    Answered {
        /// The `answered_by` token (§14.3).
        answered_by: String,
    },
    /// It ended without an answer.
    Ended {
        /// The reason token (§15).
        reason: String,
    },
}

/// A watched identity's presence, as P§4 combines its devices' records.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Presence {
    /// The effective state, a registered `dsip-presence-state` value: `available`, `busy`, `away`, `dnd`, `offline`.
    pub state: String,
    /// The token that won, which differs from `state` when it is unknown here (P§5: shown raw beside its fallback).
    pub token: String,
    /// Where the winner came from: `record` (a device of theirs signed it), `assertion` (their relay says they are
    /// bound, rendered as the relay's claim, §9.3) or `none`.
    pub source: String,
    /// How many of their devices' records are sealed and could not be read (P§12.4).
    pub unreadable: usize,
}

/// A grant to issue in answer to an introduction ([`Phone::grant_request`]).
#[derive(Debug, Clone)]
pub struct GrantRequest {
    /// The introduction's id.
    pub introduction: String,
    /// The identity that asked.
    pub requester: String,
    /// What it lets the requester do: `dsip.invite`, `dsip.message`, `dsip.subscribe` (presence, P§6).
    pub scope: Vec<String>,
    /// Until when (Unix seconds).
    pub valid_until: i64,
    /// Our profile card for the grant to carry, sealed to the requester (§19.4, `profile-card/1.0`). Give one only by
    /// the user's standing choice and only when the introduction listed the extension; `None` sends none.
    pub profile: Option<serde_json::Value>,
}

/// A grant to issue to an identity whose grant this device revoked ([`Phone::grant_again`]).
#[derive(Debug, Clone)]
pub struct GrantAgain {
    /// The identity to let back in.
    pub identity: String,
    /// What it lets that identity do: `dsip.invite`, `dsip.message`, `dsip.subscribe` (presence, P§6).
    pub scope: Vec<String>,
    /// Until when (Unix seconds).
    pub valid_until: i64,
    /// Our profile card for the grant to carry, sealed to that identity (§19.4, `profile-card/1.0`). Give one only by
    /// the user's standing choice and only for an identity that supports the extension; `None` sends none.
    pub profile: Option<serde_json::Value>,
}

/// A grant the phone issued that the host delivers: one following a grant it issued earlier, with new presence keys
/// (P§12.5). It went through the relay too; a grantee reached at its mailbox (M§14.1) needs it deposited there, and the
/// host says so once it is ([`Phone::grant_delivered`]).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct IssuedGrant {
    /// The grantee identity.
    pub to: String,
    /// The signed grant, compact (`protected.payload.signature`).
    pub grant: String,
}

/// A share that ended early: a presence subscription that presented grants held from `identity` was ended by its
/// authority with `policy.terminated` while one of them had not reached its `valid_until`. That is all a grantee
/// sees of a grant's revocation, which it is never sent (P§7).
///
/// Spec: §19.4 ("Keeping it": the receiver of a grant's profile card stops showing it; spec-gap 190), P§7.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct ShareEnded {
    /// The grantor identity whose presence was watched.
    pub identity: String,
}

/// What the phone's task is asked to do.
#[allow(clippy::large_enum_variant)] // a command is built once and consumed at once, as the agent's events are
enum Cmd {
    Place { to: String, invite: Invite, via: Option<String>, reply: oneshot::Sender<Result<Call>> },
    Call(dsip_endpoint::CallCommand),
    /// Answer an incoming call, with our own video or without.
    Answer { session: String, video: bool },
    /// Take the media the far end's update adds, with our own video or without.
    TakeMedia { session: String, video: bool },
    DeclineMedia(String),
    Hold(String),
    #[cfg(feature = "media")]
    HoldAudio(dsip_media::Source),
    HangUp(String),
    SetPresence(Option<String>),
    SetResting(Option<String>),
    Watch { target: String, via: Option<String> },
    Unwatch(String),
    Grant { request: GrantRequest, reply: oneshot::Sender<Result<Option<String>>> },
    HoldGrant { grant: String, reply: oneshot::Sender<Result<bool>> },
    RevokeDevice { device: String, reason: String, reply: oneshot::Sender<Result<dsip_core::envelope::Envelope>> },
    GrantDelivered(String),
    AdoptKeyAgreement { key: Box<KeyAgreement>, reply: oneshot::Sender<Result<Adopted>> },
    AdoptDelegation { delegation: Box<dsip_core::envelope::Envelope>, reply: oneshot::Sender<Result<()>> },
    HoldKeyAgreement(serde_json::Value),
    /// Whether the key of this DID is to be looked up: it is neither held nor known to be none (§10.4).
    KeyWanted { did: String, reply: oneshot::Sender<bool> },
    HoldCallee(dsip_transport::callee::Callee),
    HoldKeyRecords(Vec<String>),
    Revoke { identity: String, reply: oneshot::Sender<Result<usize>> },
    Granted { reply: oneshot::Sender<Vec<String>> },
    SendCard { identity: String, card: serde_json::Value, reply: oneshot::Sender<Result<Vec<String>>> },
    GrantsUntil { reply: oneshot::Sender<Vec<(String, i64)>> },
    Renew { identity: String, valid_until: i64, card: Option<serde_json::Value>, reply: oneshot::Sender<Result<Vec<String>>> },
    Revoked { reply: oneshot::Sender<Vec<String>> },
    GrantAgain { again: GrantAgain, reply: oneshot::Sender<Result<Option<String>>> },
    Wake { ask: WakeAsk, reply: oneshot::Sender<Result<dsip_transport::wake::Answer>> },
    Close,
}

/// What a device asks of its relay about waking it (W§4.2).
enum WakeAsk {
    Register { registration: serde_json::Value, seal_key: Option<Vec<u8>>, kinds: Option<Vec<String>>, callers: Option<String> },
    Remove,
    /// One `hint-schedule` message: its hints (envelope objects), and whether it replaces the schedule held.
    Schedule { hints: Vec<serde_json::Value>, replace: bool, credentials: Option<String> },
}

/// How long the relay has to answer a request.
const REQUEST_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(15);

/// The way to the phone's task.
#[derive(Clone)]
struct Line {
    cmds: mpsc::UnboundedSender<Cmd>,
    wake: Arc<Notify>,
    /// Ends the agent's redialling of a lost connection, which a wake does not.
    closer: dsip_transport::agent::Closer,
    /// Makes the agent's redialling dial now.
    hurry: dsip_transport::agent::Hurry,
}

impl Line {
    fn send(&self, cmd: Cmd) -> bool {
        let sent = self.cmds.send(cmd).is_ok();
        self.wake.notify_one();
        sent
    }
}

/// A phone: one device bound to its relay.
pub struct Phone {
    line: Line,
    relay_url: String,
    hints: Option<dsip_transport::hints::HintsClient>,
    /// Fetches a callee's DID document.
    documents: Arc<dyn dsip_transport::DidResolver>,
    incoming: Mutex<mpsc::UnboundedReceiver<IncomingCall>>,
    issued: Mutex<mpsc::UnboundedReceiver<IssuedGrant>>,
    ended: Mutex<mpsc::UnboundedReceiver<ShareEnded>>,
    presence: watch::Receiver<std::collections::BTreeMap<String, Presence>>,
    /// The delegation this device presents: it changes when the phone renews it (§7.4 "Lifetime").
    delegation: watch::Receiver<dsip_core::envelope::Envelope>,
    /// The identity's key agreement key as this device holds it (§7.3).
    key_agreement: watch::Receiver<Option<KeyAgreement>>,
    /// The grants held ([`Phone::held_grants`]).
    held: watch::Receiver<Vec<(String, String)>>,
    /// The grants withdrawn ([`Phone::revoked_grants`]).
    withdrawn: watch::Receiver<Vec<(String, i64)>>,
    identity: String,
    device: String,
    relay_did: String,
    key_records: Vec<String>,
    relay_wake: Option<serde_json::Value>,
    relay_resting: bool,
    /// Whether the phone's media has a video section, for [`Phone::video_call`].
    video: bool,
    task: Mutex<Option<tokio::task::JoinHandle<Result<()>>>>,
}

impl Phone {
    /// Start building a phone.
    pub fn builder() -> PhoneBuilder {
        PhoneBuilder::default()
    }

    /// The identity DID: what callers address.
    pub fn identity(&self) -> &str {
        &self.identity
    }

    /// The device DID.
    pub fn device(&self) -> &str {
        &self.device
    }

    /// The delegation this device presents, as it is now and as it changes: a phone that holds its identity's key
    /// renews its delegation at half its lifetime (30 days at most), keeps it in the identity directory, and presents
    /// it to its relay from then on. A host that carries the delegation elsewhere follows this: its reachability
    /// hint's credential bundle and hint schedule (W§4.5: a schedule is replaced when the bundle its hints name
    /// changes), and its messaging device (`dsip-messenger`'s `Messenger::set_delegation`). A phone that does not
    /// hold the identity key is given its renewals ([`Phone::adopt_delegation`]); without one it logs a warning once a
    /// day in the delegation's last week, and its relay refuses it once the delegation has run out.
    ///
    /// Spec: §7.4 "Lifetime" (2.0, spec-gap 231); M§12.3 (2.0, spec-gap 256).
    pub fn delegation(&self) -> watch::Receiver<dsip_core::envelope::Envelope> {
        self.delegation.clone()
    }

    /// Call `to` (an identity, ringing every device it has bound, or one device). When its key is not held and cannot be
    /// found, nothing is sent: [`Error::KeyNotFound`], for the application to ask its user ([`Phone::call_in_clear`]).
    pub async fn call(&self, to: &str) -> Result<Call> {
        self.call_with(to, Invite::default()).await
    }

    /// Call `to` with video as well as audio (B§3.4), when the phone's media has a video section; else as
    /// [`Phone::call`]. A callee that takes no video answers audio only, and the call goes on.
    pub async fn video_call(&self, to: &str) -> Result<Call> {
        let patch = dsip_endpoint::InvitePatch { video: Some(self.video), ..Default::default() };
        self.call_with(to, Invite { patch, ..Default::default() }).await
    }

    /// Call `to`, with video when `video` is set and the phone's media has it, although its key was not found: after
    /// [`Error::KeyNotFound`], when the user was told that the operators of the relays on the way can read its
    /// invite and chose to call anyway. The choice is for this one call; the application asks again the next time, and
    /// never chooses for its user. The key is looked up once more, and a call whose key is found is sealed.
    /// [`Call::bodies_sealed`] says which it is.
    ///
    /// Spec: §10.4 "A key that was not found" (2.0, spec-gap 257).
    pub async fn call_in_clear(&self, to: &str, video: bool) -> Result<Call> {
        let patch = dsip_endpoint::InvitePatch { video: video.then_some(self.video), ..Default::default() };
        self.call_with(to, Invite { patch, clear_without_key: true, ..Default::default() }).await
    }

    /// Call `to` with what the host adds to the invite (claims, the PSTN number asked of a gateway).
    ///
    /// With [`PhoneBuilder::hints`], a callee that has no DID document (a `did:dsip`) is looked up on the hints tier
    /// first (§8.1: discovery before the invite; a hint is used only for an identity with no document, rule 6): when
    /// its hint names another relay, the call goes through that relay ([`Call::via`]). One that has a document is reached
    /// at the relay its document names (rule 4). A callee whose key is not held is
    /// looked for longer: the nodes that cannot answer now are asked again for a few seconds, and the DID document of one
    /// that has a document is fetched. [`Error::KeyNotFound`] when that brought no key, unless
    /// [`Invite::clear_without_key`] says that the user chose so for this call.
    pub async fn call_with(&self, to: &str, invite: Invite) -> Result<Call> {
        // Impl: a user who chose clear has waited for the hints nodes already; each is asked once more, and no longer
        let (wanted, asked) = oneshot::channel();
        if !self.line.send(Cmd::KeyWanted { did: to.into(), reply: wanted }) {
            return Err(Error::Closed);
        }
        let wanted = asked.await.map_err(|_| Error::Closed)?
            && !(invite.clear_without_key && to.starts_with(dsip_core::did::DID_DSIP));
        let via = self.relay_for(to, wanted).await;
        let (reply, answer) = oneshot::channel();
        if !self.line.send(Cmd::Place { to: to.into(), invite, via, reply }) {
            return Err(Error::Closed);
        }
        answer.await.map_err(|_| Error::Closed)?
    }

    /// Look `to` up ([`dsip_transport::callee::look_up`]) and hold what was found: what we seal to it goes to that key
    /// (§7.3, spec-gap 179). The relay its document or its hint names, when it is not ours (§8.1). `key_wanted`: its key is not held.
    async fn relay_for(&self, to: &str, key_wanted: bool) -> Option<String> {
        let found = dsip_transport::callee::look_up(to, key_wanted, self.hints.as_ref(), &*self.documents).await;
        self.line.send(Cmd::HoldCallee(found.clone()));
        let relay = found.relay()?;
        match &found.hint {
            Some(hint) => tracing::info!("hint for {to}: relay {relay}, seq {}, signed by {} (a hint, not authority, §8.1)", hint.seq, hint.signer),
            None => tracing::info!("the document of {to}: relay {relay} (§8.1)"),
        }
        (relay != self.relay_url).then_some(relay)
    }

    /// Publish `state` as this device's presence (`available`, `busy`, `away`, `dnd`, or `offline`: invisible), or
    /// with `None` publish nothing (the last record lapses, and the relay says available while bound). Sent to our
    /// relay now and kept fresh. Spec: P§3, P§5, P§8.
    pub fn set_presence(&self, state: Option<&str>) {
        self.line.send(Cmd::SetPresence(state.map(String::from)));
    }

    /// Leave `state` with our relay to be shown of this device while it sleeps: `reachable`, or what its user chose
    /// (`dnd`, `offline` when invisible). For a device registered to be woken for calls ([`Phone::wake_register`]): until
    /// it is, the relay refuses the record, so set it again once it is. It is kept fresh while bound, and the relay drops it with
    /// the registration ([`Phone::wake_remove`]). With `None` no more are left; the last one stands for up to a day. A
    /// relay that keeps none ([`Phone::relay_keeps_resting`]) is sent none.
    ///
    /// While its application is in use, such a device also publishes an ordinary state with [`Phone::set_presence`]:
    /// its binding alone no longer says that it is available.
    ///
    /// Spec: P§13 (2.0, spec-gap 275).
    pub fn set_resting(&self, state: Option<&str>) {
        self.line.send(Cmd::SetResting(state.map(String::from)));
    }

    /// Whether our relay keeps resting records (`presence.resting` in its `hello`, P§13.2).
    pub fn relay_keeps_resting(&self) -> bool {
        self.relay_resting
    }

    /// Follow `identity`'s presence, shown in [`Phone::presence`] once its relay admits us: it subscribes at the relay
    /// that answers for it (with [`PhoneBuilder::hints`], the one a `did:dsip`'s hint names, §8.1), presenting the
    /// grants held from it (P§6), and renews before the subscription lapses. A refusal is tried again later.
    /// Spec: §9.3, P§6.
    pub async fn watch(&self, identity: &str) {
        let via = self.relay_for(identity, false).await;
        self.line.send(Cmd::Watch { target: identity.into(), via });
    }

    /// Stop following `identity`'s presence.
    pub fn unwatch(&self, identity: &str) {
        self.line.send(Cmd::Unwatch(identity.into()));
    }

    /// The presence of every identity watched and admitted, by identity; changes as notifies arrive and records
    /// expire (P§4).
    pub fn presence(&self) -> watch::Receiver<std::collections::BTreeMap<String, Presence>> {
        self.presence.clone()
    }

    /// Answer an introduction that reached us some other way than the relay (at our mailbox, M§14.1) with a grant,
    /// issued as one answering an introduction through the relay is (§19.4), and saved. Returns the signed grant (a
    /// compact envelope) to deliver the way the introduction came, or `None` when the engine refused it.
    pub async fn grant_request(&self, request: GrantRequest) -> Result<Option<String>> {
        let (reply, answer) = oneshot::channel();
        if !self.line.send(Cmd::Grant { request, reply }) {
            return Err(Error::Closed);
        }
        answer.await.map_err(|_| Error::Closed)?
    }

    /// The key records this phone presents with what it signs (§7.2), unpadded base64url: its identity's and its
    /// device's. An introduction it sends carries them, wherever it travels.
    pub fn key_records(&self) -> Vec<String> {
        self.key_records.clone()
    }

    /// Hold key records that reached us some other way than the relay: those an introduction at our mailbox presented
    /// (M§14.1), or a hint's credential bundle. What their `did:dsip`s sign then verifies here, and what a grant seals
    /// for one of them (a profile card, presence keys) goes to its key agreement key. A record counts only for the DID
    /// it hashes to. Spec: §7.2, §7.3.
    pub fn hold_key_records(&self, records: Vec<String>) {
        self.line.send(Cmd::HoldKeyRecords(records));
    }

    /// Hold another identity's key agreement delegation that reached us some other way than the relay: the one in the
    /// credential bundle of its hint (DHT Hints Profile §5), where a host found its mailbox. When it verifies as the
    /// identity's own, what a grant seals for that identity goes to the key it names and no longer to its key record's
    /// `#ka`, so each of its devices opens it, not only the one holding the identity key. Its key record is held
    /// first ([`Phone::hold_key_records`]): the delegation verifies against it. Spec: §7.3 (spec-gap 179), §10.4 rule 3.
    pub fn hold_key_agreement(&self, credential: serde_json::Value) {
        self.line.send(Cmd::HoldKeyAgreement(credential));
    }

    /// Hold a grant that reached us some other way than the relay (at our mailbox, M§14.1), so it is presented where a
    /// grant admits: watching its granter's presence (P§6), whose sealed records the keys it carries open (P§12.3). One
    /// that follows a grant held replaces it. Returns whether it verified (§7.4) and is held.
    pub async fn hold_grant(&self, grant: &str) -> Result<bool> {
        let (reply, answer) = oneshot::channel();
        if !self.line.send(Cmd::HoldGrant { grant: grant.into(), reply }) {
            return Err(Error::Closed);
        }
        answer.await.map_err(|_| Error::Closed)?
    }

    /// Revoke `device`, another device of our identity, with `reason` (a §7.4 token: `lost`, `compromised`, …). The
    /// signed `delegation-revocation` is kept and goes to our relay; the identity's key agreement key is replaced by one
    /// that device is not given ([`Phone::key_agreement`] shows it), and with it at once every presence key, the grants
    /// that carry them following ([`Phone::issued_grant`]). Returns the revocation, for the host to publish with its hint
    /// and at its mailbox. Only a phone that holds the identity key can.
    ///
    /// Spec: §7.4 "Revocation", §7.3 "After a device is revoked", P§12.5 "A new key agreement key" (2.0, spec-gap 236).
    pub async fn revoke_device(&self, device: &str, reason: &str) -> Result<dsip_core::envelope::Envelope> {
        let (reply, answer) = oneshot::channel();
        if !self.line.send(Cmd::RevokeDevice { device: device.into(), reason: reason.into(), reply }) {
            return Err(Error::Closed);
        }
        answer.await.map_err(|_| Error::Closed)?
    }

    /// The host delivered `grant` ([`IssuedGrant::grant`]), at the grantee's mailbox for one: the next grant to that
    /// identity follows it, also when the relay was away and never took it.
    ///
    /// Spec: §19.4, P§12.5 (2.0, spec-gap 236).
    pub fn grant_delivered(&self, grant: &str) {
        self.line.send(Cmd::GrantDelivered(grant.into()));
    }

    /// Take a key agreement key another device of our identity made and passed on: it becomes the current one when its
    /// delegation is the later, and is otherwise kept to open what was sealed to it. When it becomes the current one the
    /// presence keys change with it, as [`Phone::revoke_device`] says.
    ///
    /// Spec: M§12.4 "Receiving" (2.0, spec-gap 251).
    pub async fn adopt_key_agreement(&self, key: KeyAgreement) -> Result<Adopted> {
        // §8.1: a `did:web`'s document says which key signs its delegations; its own device may not have needed it yet
        if !self.identity.starts_with(dsip_core::did::DID_DSIP) {
            match self.documents.resolve(&self.identity).await {
                Ok(document) => {
                    self.line.send(Cmd::HoldCallee(dsip_transport::callee::Callee { document: Some(document), ..Default::default() }));
                }
                Err(e) => tracing::info!("the document of {}: {e}", self.identity),
            }
        }
        let (reply, answer) = oneshot::channel();
        if !self.line.send(Cmd::AdoptKeyAgreement { key: Box::new(key), reply }) {
            return Err(Error::Closed);
        }
        answer.await.map_err(|_| Error::Closed)?
    }

    /// Hold `delegation`, a renewal of this device's delegation that another device of the identity issued, in place of
    /// the one held: kept in the identity directory, presented in every header from now on and in a new `hello` to the
    /// relay, so that the binding lasts as long as the renewal; [`Phone::delegation`] then shows it. An app gives it what
    /// its messaging device took from the personal group: `Engine::delegation` at `Ui::DelegationRenewed`
    /// (`dsip-messenger`). The one held already changes nothing; one issued earlier is an error, and the one held stays.
    ///
    /// Spec: M§12.3 "After" (2.0, spec-gap 256); §7.4, §13.2.
    pub async fn adopt_delegation(&self, delegation: dsip_core::envelope::Envelope) -> Result<()> {
        let (reply, answer) = oneshot::channel();
        if !self.line.send(Cmd::AdoptDelegation { delegation: Box::new(delegation), reply }) {
            return Err(Error::Closed);
        }
        answer.await.map_err(|_| Error::Closed)?
    }

    /// The identity's key agreement key as this device holds it, now and as it changes ([`Phone::revoke_device`],
    /// [`Phone::adopt_key_agreement`]); it is kept in the identity directory. A host follows it: it publishes the new
    /// delegation in its hint, gives the key to its messaging device, stores it where it keeps its own copy, and passes
    /// it to the identity's other devices, over no channel a device in [`KeyAgreement::withheld`] can read.
    pub fn key_agreement(&self) -> watch::Receiver<Option<KeyAgreement>> {
        self.key_agreement.clone()
    }

    /// The live grants this device holds, `(the identity that issued it, the signed grant)` each, the oldest first,
    /// whichever way they came, as they are now and as they change. An app that also runs a messenger hands them to it
    /// (its engine's `Messenger::note_grants`) at start and at every change: the messenger lists them at the
    /// mailbox, beside those it received there, so that what those contacts send next (a renewal, a changed share or
    /// card) is not counted there as first contact. Spec: §19.4, M§5.7 (2.0, spec-gap 241), M§14.1.
    pub fn held_grants(&self) -> watch::Receiver<Vec<(String, String)>> {
        self.held.clone()
    }

    /// The grants this device withdrew that would still admit their holder, `(id, valid_until)` each, as they are now and as
    /// they change. [`Phone::revoke_grants_to`] tells our relay; the mailbox is told by a messenger only. An app that runs
    /// one hands them to it (its engine's `Messenger::note_revoked_grants`) at start and at every change: until then their
    /// holder can still add this identity to a conversation. Spec: §19.4, M§5.7 `revoked_grants`, M§14.2.
    pub fn revoked_grants(&self) -> watch::Receiver<Vec<(String, i64)>> {
        self.withdrawn.clone()
    }

    /// Withdraw every live grant issued to `identity`: each, with its rotation chain, is revoked at our relay, which
    /// ends what they admitted (P§7), and the presence keys they carried rotate (P§12.5). Returns how many were
    /// withdrawn. A host that gave them to a messenger's `deposit_grant` calls its `withdraw_grants_to` too: one the
    /// grantee's mailbox has not taken yet would be deposited for up to 7 days (§19.4, spec-gap 254).
    pub async fn revoke_grants_to(&self, identity: &str) -> Result<usize> {
        let (reply, answer) = oneshot::channel();
        if !self.line.send(Cmd::Revoke { identity: identity.into(), reply }) {
            return Err(Error::Closed);
        }
        answer.await.map_err(|_| Error::Closed)?
    }

    /// The identities that hold a live grant this device issued, in order: those a changed profile card can be sent
    /// to ([`Phone::send_card`]).
    pub async fn granted(&self) -> Result<Vec<String>> {
        let (reply, answer) = oneshot::channel();
        if !self.line.send(Cmd::Granted { reply }) {
            return Err(Error::Closed);
        }
        answer.await.map_err(|_| Error::Closed)
    }

    /// Send `identity` our changed profile card: each live grant this device issued to it is followed by one that
    /// carries `card` sealed to it, with the same scope, lifetime and audience, and nothing is revoked (§19.4 "A
    /// changed card", spec-gap 192), so its watch of our presence goes on. Returns the signed grants (compact
    /// envelopes) for the host to deposit at its mailbox (M§14.1); none when it holds no live grant from this device.
    /// Give a card only by the user's standing choice and only for an identity that supports `profile-card/1.0`.
    pub async fn send_card(&self, identity: &str, card: serde_json::Value) -> Result<Vec<String>> {
        let (reply, answer) = oneshot::channel();
        if !self.line.send(Cmd::SendCard { identity: identity.into(), card, reply }) {
            return Err(Error::Closed);
        }
        answer.await.map_err(|_| Error::Closed)?
    }

    /// The identities that hold a live grant this device issued, each with the `valid_until` of the one that ends
    /// last, in order: what a host reads to renew in time ([`Phone::renew_grants_to`]).
    pub async fn grants_until(&self) -> Result<Vec<(String, i64)>> {
        let (reply, answer) = oneshot::channel();
        if !self.line.send(Cmd::GrantsUntil { reply }) {
            return Err(Error::Closed);
        }
        answer.await.map_err(|_| Error::Closed)
    }

    /// Renew what `identity` was granted: each live grant this device issued to it that ends before `valid_until` is
    /// followed by one with the same scope and audience that lasts until `valid_until`, and nothing is revoked, so
    /// its calls and its watch of our presence go on (§19.4 "Renewing a grant", spec-gap 213). With `card` the
    /// renewals carry our profile card sealed to it: give one only by the user's standing choice and only for an
    /// identity that supports `profile-card/1.0`, as for [`Phone::send_card`]. Returns the signed grants (compact
    /// envelopes) for the host to deposit at its mailbox (M§14.1); none when it holds no live grant from this device
    /// that ends sooner. A grant whose `valid_until` has passed is not renewed: that contact introduces itself again.
    ///
    /// Impl: when to renew is the host's policy; the spec asks only that the renewal reach the grantee before the
    /// followed grant ends.
    pub async fn renew_grants_to(&self, identity: &str, valid_until: i64, card: Option<serde_json::Value>) -> Result<Vec<String>> {
        let (reply, answer) = oneshot::channel();
        if !self.line.send(Cmd::Renew { identity: identity.into(), valid_until, card, reply }) {
            return Err(Error::Closed);
        }
        answer.await.map_err(|_| Error::Closed)?
    }

    /// The identities this device can grant again without a new introduction ([`Phone::grant_again`]), in order: each
    /// had a grant from this device that it revoked ([`Phone::revoke_grants_to`]) and whose `valid_until` has not
    /// passed, and holds no live grant from it now.
    pub async fn revoked(&self) -> Result<Vec<String>> {
        let (reply, answer) = oneshot::channel();
        if !self.line.send(Cmd::Revoked { reply }) {
            return Err(Error::Closed);
        }
        answer.await.map_err(|_| Error::Closed)
    }

    /// Let back in an identity whose grant this device revoked, without a new introduction: a grant that follows the
    /// revoked one, which that identity still holds (it was sent no revocation) and replaces by this one (§19.4
    /// "Granting again after a revocation", spec-gap 216). Nothing is revoked, and the grant carries the presence
    /// keys in use now. Returns the signed grant (a compact envelope) for the host to deposit at that identity's
    /// mailbox (M§14.1); `None` when this device revoked no grant to it whose `valid_until` has not passed, or one
    /// followed it already: that contact introduces itself again.
    ///
    /// Impl: of several revoked grants to one identity, the one that ends last is followed; the others stay revoked.
    pub async fn grant_again(&self, again: GrantAgain) -> Result<Option<String>> {
        let (reply, answer) = oneshot::channel();
        if !self.line.send(Cmd::GrantAgain { again, reply }) {
            return Err(Error::Closed);
        }
        answer.await.map_err(|_| Error::Closed)?
    }

    /// The next grant the phone issued for the host to deliver ([`IssuedGrant`]); `None` once the phone has closed. A host
    /// that runs a messenger gives it to its `deposit_grant`, which keeps one the grantee's mailbox cannot store and
    /// deposits it again (M§9.3).
    pub async fn issued_grant(&self) -> Option<IssuedGrant> {
        self.issued.lock().await.recv().await
    }

    /// The next share that ended early ([`ShareEnded`]): a grant held from that identity was, as far as a grantee can
    /// tell, revoked. `None` once the phone has closed. Spec: §19.4 (spec-gap 190), P§7.
    pub async fn share_ended(&self) -> Option<ShareEnded> {
        self.ended.lock().await.recv().await
    }

    /// Our relay's DID, from its verified `hello` (§13.2): what a registration with it names as its waker (W§4.1).
    pub fn relay_did(&self) -> &str {
        &self.relay_did
    }

    /// What our relay said of waking devices in its `hello` (`{"profiles": ["wake/0.1"], "kinds": [...]}`), or `None`
    /// when it does not wake them: then it is sent no `wake-register`. Spec: W§4.4.
    pub fn relay_wake(&self) -> Option<&serde_json::Value> {
        self.relay_wake.as_ref()
    }

    /// Register this device with our relay to be woken for calls (W§4.2): `registration` is the device's signed
    /// `WakeRegistration` naming the relay (a [`dsip_core::envelope::Envelope`] as JSON), `seal_key` the X-Wing public key (1,216 bytes)
    /// the relay seals a call's hint to (W§6), `kinds` the kinds wanted (none: every kind), `callers` whom the device is
    /// woken for: `None` (or [`dsip_wake::CALLERS_ANY`]) for every call, [`dsip_wake::CALLERS_GRANTED`] for the callers
    /// that present a grant from our identity (W§5.1 "Whose call"; 2.0, spec-gap 242). Any other call is still held for
    /// us and delivered when we bind; a phone that admits callers without a grant registers `None`. A relay from before
    /// `callers` refuses a registration that has it (`transport.routing-refused`). Returns the relay's answer:
    /// `Accepted`, or `Refused` with its `wake.*` reason. A new registration replaces the last. A handle revoked for this
    /// relay ([`Phone::wake_stop`]) is not registered again: the relay takes it, and it ends at the first wake (W§5.3).
    /// The relay ends a registration when the delegation this device last said `hello` under ends (W§4.3, §7.4):
    /// a device whose delegation ran out before it was renewed registers again once it is bound.
    /// Spec: W§4.2, W§4.3 (a device registers again when its registration has less than half its life left).
    pub async fn wake_register(&self, registration: serde_json::Value, seal_key: Option<Vec<u8>>, kinds: Option<Vec<String>>,
                               callers: Option<String>) -> Result<dsip_transport::wake::Answer> {
        self.wake(WakeAsk::Register { registration, seal_key, kinds, callers }).await
    }

    /// End this device's registration at our relay (`remove: true`, W§4.2). The gateway is not told: a device that stops
    /// being woken by this relay ends it there too, with [`Phone::wake_stop`].
    pub async fn wake_remove(&self) -> Result<dsip_transport::wake::Answer> {
        self.wake(WakeAsk::Remove).await
    }

    /// Stop being woken by our relay: `remove` to the relay (W§4.2) and, at the same time and whatever becomes of it,
    /// `wake-revoke` naming the relay to `gateway`, which issued `handle` to `wake_key` (W§5.3). The relay may be out of
    /// reach, or this phone closed: the revocation is sent all the same. Another waker of the handle (a mailbox) keeps
    /// waking this device.
    ///
    /// The handle is not for this relay any more: a device that returns to it enrols again
    /// ([`dsip_transport::wake::enrol`]) and registers the new handle. To give a handle up altogether, revoke it for
    /// every waker with [`dsip_transport::wake::revoke`].
    ///
    /// Spec: W§5.3 (2.0, spec-gap 243: sent with `remove`, and when a `remove` is not acknowledged).
    pub async fn wake_stop(&self, client: &dsip_transport::wake::WakeClient, gateway: &str, wake_key: &dsip_core::keys::KeyPair, handle: &str)
        -> dsip_transport::wake::Stopped<Error> {
        let revoke = dsip_transport::wake::revoke(client, gateway, wake_key, handle, Some(&self.relay_did));
        let (removed, revoked) = tokio::join!(self.wake_remove(), revoke);
        dsip_transport::wake::Stopped { removed, revoked }
    }

    /// Whether our relay keeps hint schedules (`hint_schedule` in its `wake` capability, W§4.4): then
    /// [`Phone::hint_schedule`] may be sent to it.
    pub fn relay_keeps_schedules(&self) -> bool {
        self.relay_wake().is_some_and(|w| w["hint_schedule"] == serde_json::json!(true))
    }

    /// Leave `hints` with our relay, to be published at their times while this device sleeps (W§4.5): scheduled hints
    /// in the order of their times ([`dsip_transport::hints::schedule`]). They go in as many messages as the frame cap
    /// needs, the first with `replace`, so what the relay held for this device before is dropped, and with
    /// `credentials`, the credential bundle the hints name ([`dsip_transport::hints::credentials`]), which the relay
    /// keeps and publishes with them. No hints ends the schedule. Returns the relay's answer to the last message, or
    /// the first refusal. Spec: W§4.5 (2.0, spec-gap 205).
    pub async fn hint_schedule(&self, hints: &[dsip_core::envelope::Envelope], credentials: Option<&dsip_transport::hints::Credentials>)
        -> Result<dsip_transport::wake::Answer> {
        let mut answer = dsip_transport::wake::Answer::Accepted { handle: None };
        let bundle = credentials.map(|c| c.text.as_str());
        for (i, batch) in dsip_wake::schedule_batches(hints, bundle).into_iter().enumerate() {
            // Impl: the first message carries the bundle; the relay holds it for the ones that follow
            let credentials = if i == 0 { bundle.map(String::from) } else { None };
            answer = self.wake(WakeAsk::Schedule { hints: batch, replace: i == 0, credentials }).await?;
            if !matches!(answer, dsip_transport::wake::Answer::Accepted { .. }) {
                break;
            }
        }
        Ok(answer)
    }

    async fn wake(&self, ask: WakeAsk) -> Result<dsip_transport::wake::Answer> {
        let (reply, answer) = oneshot::channel();
        if !self.line.send(Cmd::Wake { ask, reply }) {
            return Err(Error::Closed);
        }
        match tokio::time::timeout(REQUEST_TIMEOUT, answer).await {
            Ok(a) => a.map_err(|_| Error::Closed)?,
            Err(_) => Err(Error::NoAnswer("wake-register")),
        }
    }

    /// The next incoming call; `None` once the phone has closed.
    pub async fn incoming(&self) -> Option<IncomingCall> {
        self.incoming.lock().await.recv().await
    }

    /// The network is back (the system took it from the application and has given it back, or the application was
    /// woken): a lost connection to our relay is dialled now, without the rest of its backoff (§13.2). Nothing
    /// happens while the relay is connected.
    pub fn reconnect_now(&self) {
        self.line.hurry.now();
    }

    /// What the other side hears while this phone holds a call ([`Call::hold`]): an Ogg/Opus file, say, which each held
    /// call plays from its start, over and over. [`dsip_media::Source::None`], as at first, is silence. For the calls held from now on.
    ///
    /// Spec: §12.8 "Hold" rule 4.
    #[cfg(feature = "media")]
    pub fn set_hold_audio(&self, source: dsip_media::Source) {
        self.line.send(Cmd::HoldAudio(source));
    }

    /// Unbind and stop. Calls still up end `transport.closed` on this side. A phone whose relay is away stops
    /// redialling it (§13.2) and closes as promptly.
    pub async fn close(&self) -> Result<()> {
        self.line.send(Cmd::Close);
        // a phone whose relay is away is redialling it, and would not read the command
        self.line.closer.close();
        match self.task.lock().await.take() {
            Some(task) => match task.await.map_err(|_| Error::Closed)? {
                // whatever it was sending when the relay was away and it was told to close
                Err(Error::Transport(dsip_transport::Error::Closing)) => Ok(()),
                closed => closed,
            },
            None => Ok(()),
        }
    }
}

/// Builds a [`Phone`].
#[derive(Default)]
pub struct PhoneBuilder {
    identity: Option<Identity>,
    relay: Option<String>,
    tls: Option<Arc<rustls::ClientConfig>>,
    dialer: Option<Arc<dyn Dialer>>,
    answer: AnswerPolicy,
    recording: Option<AcceptPolicy>,
    media: Media,
    added: AddedMedia,
    establish: Option<std::time::Duration>,
    configure: Option<Configure>,
    hints: Option<dsip_transport::hints::HintsClient>,
    turn: Option<dsip_transport::turn::TurnClient>,
    seal_presence: bool,
    pq_media: bool,
    grant_claims: GrantClaims,
    delegation_lifetime: DelegationLifetime,
}

/// An adjustment to the agent configuration ([`PhoneBuilder::configure`]).
type Configure = Box<dyn FnOnce(&mut AgentConfig) + Send>;

impl PhoneBuilder {
    /// The identity and device the phone acts as (required).
    pub fn identity(mut self, id: Identity) -> PhoneBuilder {
        self.identity = Some(id);
        self
    }

    /// The relay's `wss://` URL (required unless a [`PhoneBuilder::dialer`] reaches it).
    pub fn relay(mut self, url: &str) -> PhoneBuilder {
        self.relay = Some(url.into());
        self
    }

    /// Trust for the relay's certificate; native roots when unset.
    pub fn tls(mut self, tls: Arc<rustls::ClientConfig>) -> PhoneBuilder {
        self.tls = Some(tls);
        self
    }

    /// Reach the relay through this instead of dialing `wss` (an embedded relay, `dsip-testkit`).
    /// The phone's `hello` still names the relay's URL ([`PhoneBuilder::relay`]), which the relay compares with the URIs
    /// it serves (§13.2): give the URL the relay is known by (`Network::url` in the testkit).
    pub fn dialer(mut self, dialer: Arc<dyn Dialer>) -> PhoneBuilder {
        self.dialer = Some(dialer);
        self
    }

    /// What happens to an incoming call; [`AnswerPolicy::Ring`] when unset.
    pub fn answer(mut self, policy: AnswerPolicy) -> PhoneBuilder {
        self.answer = policy;
        self
    }

    /// What to do when the other side declares recording (C§4); asking the user when unset.
    pub fn recording(mut self, policy: AcceptPolicy) -> PhoneBuilder {
        self.recording = Some(policy);
        self
    }

    /// The phone's media; none when unset.
    pub fn media(mut self, media: Media) -> PhoneBuilder {
        self.media = media;
        self
    }

    /// What happens when the far end adds media to a call under way; [`AddedMedia::Ask`] when unset.
    pub fn added_media(mut self, policy: AddedMedia) -> PhoneBuilder {
        self.added = policy;
        self
    }

    /// How long a call placed waits for the callee's phone to say anything, before it ends `session.timeout`: 5 to 60
    /// seconds (one outside is taken as the nearer), 15 when unset. A phone that sleeps is woken by a push first, which
    /// may take longer than that to reach it: an application that calls such phones gives it more. The call's invite
    /// is held for the callee as long. Once the phone rings, how long it does is another matter.
    ///
    /// Spec: §12.9 (T-Establish; invite validity), W§5.1.
    pub fn establish_timeout(mut self, wait: std::time::Duration) -> PhoneBuilder {
        self.establish = Some(wait);
        self
    }

    /// Look callees up on these hints nodes before calling them: one bound to another relay is called through it
    /// (§8.1, [`Phone::call_with`]).
    pub fn hints(mut self, hints: dsip_transport::hints::HintsClient) -> PhoneBuilder {
        self.hints = Some(hints);
        self
    }

    /// Ask this for TURN credentials before a call's media starts, so the call has relay candidates when no direct path
    /// opens (a phone on a mobile network). The credentials are kept until five minutes before they expire. A call
    /// whose request fails, or takes longer than [`TurnClient::TIMEOUT_S`], goes without TURN. Native media only.
    ///
    /// [`TurnClient::TIMEOUT_S`]: dsip_transport::turn::TurnClient::TIMEOUT_S
    pub fn turn(mut self, turn: dsip_transport::turn::TurnClient) -> PhoneBuilder {
        self.turn = Some(turn);
        self
    }

    /// Seal this device's presence records (P§12): the relay routes them without reading them, and the grants this
    /// phone issues carry the keys. The device also watches its own identity, to seal at the epoch its siblings reached
    /// (P§12.5).
    pub fn seal_presence(mut self) -> PhoneBuilder {
        self.seal_presence = true;
        self
    }

    /// Make a call's media keys safe against a recorded call being opened once its DTLS key exchange falls: the
    /// phone's offers and answers, sealed whenever the other side's key agreement key is known (§10.4, X-Wing), each
    /// carry a contribution to the SRTP keys, and with one from both sides the keys are derived from them and from
    /// what DTLS exports (B§7.1, spec-gap 214). A peer that sends none (a browser, an older phone) is called as
    /// before, keyed by DTLS alone.
    ///
    /// Impl: it takes native media on a backend that replaces SRTP keys (forge); with any other media this does
    /// nothing: the phone's offers carry no contribution. Sealing does not depend on it (§10.4, spec-gap 218).
    pub fn post_quantum_media(mut self) -> PhoneBuilder {
        self.pq_media = true;
        self
    }

    /// Whether the phone's invites present the signed grants it holds (§19.4); [`GrantClaims::Presented`] when unset.
    /// [`GrantClaims::Omitted`] is for the time callees or relays from before spec-gap 242 are in use, which refuse
    /// such an invite: the phone then names its grant by id only, and a callee registered `granted`
    /// ([`Phone::wake_register`]) is not woken by its calls. Spec: W§5.1 "Whose call"
    pub fn grant_claims(mut self, claims: GrantClaims) -> PhoneBuilder {
        self.grant_claims = claims;
        self
    }

    /// Whether a peer's delegation that lasts longer than 30 days is accepted (§7.4 "Lifetime"; 2.0, spec-gap 231):
    /// [`DelegationLifetime::Required`], the rule, when unset. [`DelegationLifetime::Optional`] is for the time clients from
    /// before the rule are in use, whose delegations last a year: without it the phone and theirs cannot call each other.
    /// It holds for the hints client of [`PhoneBuilder::hints`] too. An app sets the same on its messaging engine.
    pub fn delegation_lifetime(mut self, lifetime: DelegationLifetime) -> PhoneBuilder {
        self.delegation_lifetime = lifetime;
        self
    }

    /// Adjust the agent configuration the builder made (timers, sealing, first contact) before it connects.
    pub fn configure(mut self, f: impl FnOnce(&mut AgentConfig) + Send + 'static) -> PhoneBuilder {
        self.configure = Some(Box::new(f));
        self
    }

    /// Connect, bind, and start the phone's task. Call within a Tokio runtime.
    #[cfg_attr(not(feature = "media"), allow(unused_mut))]
    pub async fn build(mut self) -> Result<Phone> {
        let id = self.identity.ok_or(Error::Missing("identity"))?;
        let relay_url = match (self.relay, &self.dialer) {
            (Some(u), _) => u,
            (None, Some(_)) => "wss://relay.invalid/dsip".into(),
            (None, None) => return Err(Error::Missing("relay")),
        };
        let home = relay_url.clone();
        // B§7.1: only a leg that waits for its keys and derives them may have a contribution offered for it
        #[cfg(feature = "media")]
        let pq_media = match &mut self.media {
            Media::Native(c) if self.pq_media && c.backend.replaces_keys() => {
                c.await_keys = true;
                true
            }
            _ => false,
        };
        #[cfg(not(feature = "media"))]
        let pq_media = false;
        let has_media = !matches!(self.media, Media::None);
        let video = self.media.video();
        let mut calls = dsip_endpoint::CallsConfig { media: has_media, answer: self.answer, ..Default::default() };
        if let Some(r) = self.recording {
            calls.recording = r;
        }
        let establish_s = self.establish.map(|d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX));
        let mut cfg = AgentConfig {
            relay_url,
            tls: self.tls,
            // Impl: video is chosen per call ([`Phone::video_call`]); an invite offering it to every callee would reach
            // apps whose answer to a video offer their caller refuses (dsip-rs before 2026-11-14 described a refused
            // section, B§2.1)
            video: false,
            t_establish: establish_s,
            t_ring: None,
            t_ring_local: None,
            first_contact_required: false,
            pq_media,
            did_resolver: None,
            calls: Some(calls),
            dialer: self.dialer,
            // P§12.6: sealing is per audience; the phone publishes only the records with none
            presence: self.seal_presence.then(|| dsip_transport::PresenceSealing { sealed: ["main".to_string()].into(), ..Default::default() }),
            peer_dialer: None,
            delegation_lifetime: self.delegation_lifetime,
        };
        if let Some(f) = self.configure {
            f(&mut cfg);
        }
        // one setting for all of the phone, whichever way it was given
        let lifetime = cfg.delegation_lifetime;
        let mut agent = dsip_transport::agent::Agent::connect(id, cfg, dsip_core::did::StaticResolver::default()).await?;
        agent.set_grant_claims(self.grant_claims);
        if let Some(s) = establish_s {
            agent.set_invite_validity(s); // the invite is held for as long as the call waits
        }
        let (identity, device) = (agent.identity_did().to_string(), agent.device_did().to_string());
        let relay_wake = agent.relay().capabilities.get("wake").cloned();
        let relay_resting = crate::presence::keeps_resting(&agent.relay().capabilities);
        let relay_did = agent.relay().did.clone();
        let key_records = agent.key_records();
        let documents = agent.did_resolver();
        let (cmds, cmds_rx) = mpsc::unbounded_channel();
        let (incoming_tx, incoming) = mpsc::unbounded_channel();
        let (issued_tx, issued) = mpsc::unbounded_channel();
        let (ended_tx, ended) = mpsc::unbounded_channel();
        let (presence_tx, presence) = watch::channel(Default::default());
        let (delegation_tx, delegation) = watch::channel(agent.delegation().clone());
        let (key_agreement_tx, key_agreement) = watch::channel(agent.key_agreement().cloned());
        let (held_tx, held) = watch::channel(agent.held_grants());
        let (withdrawn_tx, withdrawn) = watch::channel(agent.revoked_grants());
        let line = Line { cmds, wake: agent.waker(), closer: agent.closer(), hurry: agent.hurry() };
        let followed = run::Followed { presence: presence_tx, ended: ended_tx, delegation: delegation_tx, key_agreement: key_agreement_tx, held: held_tx, withdrawn: withdrawn_tx };
        let task = tokio::spawn(run::Runner::new(agent, cmds_rx, line.clone(), incoming_tx, issued_tx, followed, (self.media, self.turn, self.added)).run());
        Ok(Phone { line, relay_url: home, hints: self.hints.map(|h| h.with_delegation_lifetime(lifetime)), documents, incoming: Mutex::new(incoming), issued: Mutex::new(issued), ended: Mutex::new(ended), presence, delegation, key_agreement, held, withdrawn, identity, device,
                   relay_did, key_records, relay_wake, relay_resting, video, task: Mutex::new(Some(task)) })
    }
}

/// A call, placed or taken.
pub struct Call {
    session: String,
    via: Option<String>,
    state: watch::Receiver<CallState>,
    error: Arc<std::sync::Mutex<Option<String>>>,
    heard: Arc<std::sync::atomic::AtomicBool>,
    connected: watch::Receiver<bool>,
    video: Arc<std::sync::atomic::AtomicBool>,
    camera: Arc<std::sync::atomic::AtomicBool>,
    added: watch::Receiver<Vec<OfferedMedia>>,
    held: watch::Receiver<HoldState>,
    bodies: watch::Receiver<Option<bool>>,
    asked: Arc<std::sync::atomic::AtomicU8>,
    pq: Arc<std::sync::atomic::AtomicBool>,
    security: Arc<std::sync::Mutex<Option<MediaSecurity>>>,
    line: Line,
}

/// What protects a call's media, as its DTLS handshake negotiated it ([`Call::media_security`]): for an application
/// that shows its user how a call is encrypted.
///
/// Spec: B§7 — media is DTLS-SRTP; B§7.1 — the SRTP keys may be derived with both sides' sealed contributions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MediaSecurity {
    /// The DTLS version, as the media stack names it (`DTLSv1.2`).
    pub dtls_version: String,
    /// The DTLS cipher suite, as the media stack names it (`ECDHE-ECDSA-AES256-GCM-SHA384`): how the handshake's
    /// keys were agreed and authenticated.
    pub dtls_cipher: String,
    /// The SRTP protection profile, by its registered name (`SRTP_AEAD_AES_256_GCM`): what encrypts the packets.
    pub srtp_profile: String,
    /// B§7.1: the SRTP keys were derived from the DTLS export and both sides' sealed contributions
    /// ([`Call::post_quantum_media`] says the same once the answer is in).
    pub post_quantum: bool,
}

/// Who holds a call ([`Call::hold_state`]). Spec: §12.8 "Hold": each side's hold is its own.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct HoldState {
    /// This side holds it ([`Call::hold`]).
    pub ours: bool,
    /// The other side holds it.
    pub theirs: bool,
}

/// Where this side's asking for video in a call under way is ([`Call::add_video`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum VideoAsk {
    /// Not asked, or asked and taken ([`Call::video`] says which).
    No = 0,
    /// Asked: the `update` is out, not yet answered (§12.8 rule 2).
    Asked = 1,
    /// Asked and not taken: the far end refused the update, or its answer refused the video section (B§2.1).
    Refused = 2,
}

impl Call {
    /// The session id.
    pub fn session(&self) -> &str {
        &self.session
    }

    /// The relay the call goes through when it is not this phone's own: the one the callee's hint named (§8.1).
    pub fn via(&self) -> Option<&str> {
        self.via.as_deref()
    }

    /// Where the call is now.
    pub fn state(&self) -> CallState {
        self.state.borrow().clone()
    }

    /// The reason of the last signed `error` about this call, if one came: a relay that could not route the invite
    /// says so (`transport.unknown-recipient`, `transport.routing-refused`, §13.2). An error changes no state (§12.7
    /// rule 6): the call still ends by its timers, T-Establish for one never answered (§12.9).
    pub fn error(&self) -> Option<String> {
        self.error.lock().map(|e| e.clone()).unwrap_or(None)
    }

    /// Whether this call's media keys hold against a recorded call being opened once its DTLS key exchange falls:
    /// both sides sent a sealed contribution and the SRTP keys were derived with them (B§7.1, spec-gap 214;
    /// [`PhoneBuilder::post_quantum_media`]). `false` until the answer, and for a call keyed by DTLS alone.
    pub fn post_quantum_media(&self) -> bool {
        self.pq.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// What protects this call's media: the DTLS version and cipher suite and the SRTP profile the two media stacks
    /// negotiated, and whether the keys took both sealed contributions (B§7, B§7.1). `None` until the media path's
    /// keys are installed, for a call whose media the host carries itself, and from a media stack that does not say.
    pub fn media_security(&self) -> Option<MediaSecurity> {
        self.security.lock().map(|s| s.clone()).unwrap_or(None)
    }

    /// Whether the media path is up: its keys are installed, so what this side sends reaches the other (native media
    /// only). What is said before that is not sent, and is the host's to keep or to let go.
    ///
    /// Spec: §14.1, B§7 — nothing is sent before the answer, nor before it can be encrypted.
    pub fn connected(&self) -> watch::Receiver<bool> {
        self.connected.clone()
    }

    /// Whether media from the other side has arrived: the first RTP packet, decrypted (native media only).
    pub fn media_received(&self) -> bool {
        self.heard.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Whether the call carries video (B§3.4): it was offered with it ([`Phone::video_call`], a caller's offer this
    /// phone could take, or either side's adding it to the call under way, [`Call::add_video`]), and the answer did
    /// not refuse it. Known once the offer or answer is made (native media only).
    pub fn video(&self) -> bool {
        self.video.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Whether this phone's own video goes out on the call: only after [`Phone::video_call`], [`Call::add_video`],
    /// [`Call::accept_media_with_video`] or [`IncomingCall::accept_with_video`], or by [`AddedMedia::Exchange`]. A call
    /// may carry video ([`Call::video`]) that this side only receives (native media only).
    pub fn sends_video(&self) -> bool {
        self.camera.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Whether what is sent for this call, placed or taken, is sealed, now and as that changes: `None` until the first
    /// message that carries something sealable has gone or come, and `Some(false)` from the first one that did so in
    /// clear to the end of the call. While it is `Some(false)` the application shows its user, for as long as the call
    /// lasts, that the operators of the relays on the way can read what went in clear: the invite, with the caller's name, the
    /// numbers it presents, its network addresses and the media it offers. What follows it is sealed to the devices whose
    /// keys came with their messages, and the call's sound and video are encrypted all the same.
    ///
    /// Spec: §10.4 "Who seals" (2.0, spec-gap 257), B§7.
    pub fn bodies_sealed(&self) -> watch::Receiver<Option<bool>> {
        self.bodies.clone()
    }

    /// The media the far end asks to add to this call (its `update`, §12.8), now and as that changes: empty while it
    /// asks nothing, and again once it is answered, has lapsed, or the call has ended. The application shows it and
    /// calls [`Call::accept_media`], [`Call::accept_media_with_video`] or [`Call::decline_media`]; one that does nothing
    /// takes nothing. Only with [`AddedMedia::Ask`].
    pub fn added_media(&self) -> watch::Receiver<Vec<OfferedMedia>> {
        self.added.clone()
    }

    /// Take the media the far end asks to add, to receive only: this phone's camera stays off until
    /// [`Call::add_video`]. Nothing happens when nothing is asked any more.
    pub fn accept_media(&self) {
        self.line.send(Cmd::TakeMedia { session: self.session.clone(), video: false });
    }

    /// Take the media the far end asks to add, and send this phone's video too.
    pub fn accept_media_with_video(&self) {
        self.line.send(Cmd::TakeMedia { session: self.session.clone(), video: true });
    }

    /// Decline the media the far end asks to add: the call goes on as it was (§12.8 rule 5).
    pub fn decline_media(&self) {
        self.line.send(Cmd::DeclineMedia(self.session.clone()));
    }

    /// Add this phone's video to the call, answered with audio only or watched so far (§12.8, B§5.3): an `update` that
    /// re-offers with a video section that sends. [`Call::video`] turns true once the far end's answer takes it; [`Call::video_ask`] says where the
    /// asking is until then (the far end may put it to a person, who has a minute). Nothing is sent by a phone without
    /// video, for a call not answered, or while another update is out, the far end's included (§12.8 rule 2:
    /// [`Call::added_media`]).
    pub fn add_video(&self) {
        self.line.send(Cmd::Call(dsip_endpoint::CallCommand::AddVideo { session: self.session.clone() }));
    }

    /// Hold the call (§12.8 "Hold"): the microphone and the camera send nothing from now on, and the other side hears
    /// what [`Phone::set_hold_audio`] gave, once it has answered, or silence. Nothing happens before the answer.
    pub fn hold(&self) {
        self.line.send(Cmd::Hold(self.session.clone()));
    }

    /// End this side's hold: the microphone sends again once the other side has answered, unless that side holds the call
    /// too. The camera stays off until [`Call::add_video`].
    pub fn resume(&self) {
        self.line.send(Cmd::Call(dsip_endpoint::CallCommand::Resume { session: self.session.clone() }));
    }

    /// Who holds the call, now and as that changes. While either side does, this side's microphone and camera are off;
    /// a camera that was on stays off when the hold ends ([`Call::sends_video`]).
    pub fn hold_state(&self) -> watch::Receiver<HoldState> {
        self.held.clone()
    }

    /// Where this side's [`Call::add_video`] is: asked and waiting, refused, or neither.
    pub fn video_ask(&self) -> VideoAsk {
        match self.asked.load(std::sync::atomic::Ordering::Relaxed) {
            1 => VideoAsk::Asked,
            2 => VideoAsk::Refused,
            _ => VideoAsk::No,
        }
    }

    /// Wait for the next change of state; the state it changed to, or `None` once the phone has closed.
    pub async fn changed(&mut self) -> Option<CallState> {
        self.state.changed().await.ok()?;
        Some(self.state())
    }

    /// Wait until the call is answered or ends.
    pub async fn outcome(&mut self) -> Outcome {
        loop {
            match self.state() {
                CallState::Answered { answered_by } => return Outcome::Answered { answered_by },
                CallState::Ended { reason } => return Outcome::Ended { reason },
                _ => {}
            }
            if self.state.changed().await.is_err() {
                return Outcome::Ended { reason: "transport.closed".into() };
            }
        }
    }

    /// Wait until the call ends; its reason.
    pub async fn ended(&mut self) -> String {
        loop {
            if let CallState::Ended { reason } = self.state() {
                return reason;
            }
            if self.state.changed().await.is_err() {
                return "transport.closed".into();
            }
        }
    }

    /// End the call: cancel it before the answer, decline it while it rings here, hang up after (§12.11).
    pub fn hang_up(&self) {
        self.line.send(Cmd::HangUp(self.session.clone()));
    }

    /// Ask the call glue for anything else ([`dsip_endpoint::CallCommand`]: escalate from screening, re-offer, accept
    /// or decline a declared recording, …).
    pub fn command(&self, cmd: dsip_endpoint::CallCommand) {
        self.line.send(Cmd::Call(cmd));
    }
}

/// A call coming in.
pub struct IncomingCall {
    /// The call.
    pub call: Call,
    /// The caller's identity, as verified (§7.4).
    pub from: String,
    /// The caller's display name: a claim, not verified (§18.2).
    pub display_name: Option<String>,
    /// The media the call offers, as the caller says: `audio`, and `video` for a video call.
    pub media: Vec<OfferedMedia>,
}

impl IncomingCall {
    /// Whether it is a video call: say so before it is answered.
    pub fn video(&self) -> bool {
        self.media.iter().any(|m| m.media == "video")
    }

    /// Answer (`answered_by` `user`). The video of a video call is received; this phone's own stays off
    /// ([`IncomingCall::accept_with_video`], or [`Call::add_video`] later).
    pub fn accept(self) -> Call {
        self.call.line.send(Cmd::Answer { session: self.call.session.clone(), video: false });
        self.call
    }

    /// Answer, and send this phone's video too when the call offers video.
    pub fn accept_with_video(self) -> Call {
        self.call.line.send(Cmd::Answer { session: self.call.session.clone(), video: true });
        self.call
    }

    /// Answer in screening mode: a leg that sends nothing (§14.4); escalate later with
    /// [`dsip_endpoint::CallCommand::Escalate`].
    pub fn screen(self) -> Call {
        self.call.command(dsip_endpoint::CallCommand::Screen { session: self.call.session.clone() });
        self.call
    }

    /// Decline.
    pub fn decline(self) {
        self.call.command(dsip_endpoint::CallCommand::Decline { session: self.call.session.clone() });
    }
}
