//! The native agent: a [`dsip_endpoint::Core`] over a live `ws/2.0` connection with file persistence.
//!
//! Spec: §13.2 (one connection, many sessions; reconnection with a fresh
//! `hello`), §19.4 (grants persist across restarts). All protocol logic lives in
//! `dsip-endpoint`; this module adds the socket, the wall clock, and the disk.

use std::time::Duration;


use dsip_core::did::StaticResolver;
use dsip_core::version::Supported;
use dsip_endpoint::{CallCommand, CallEvent, CallOut, Calls, CallsConfig, Command, ContactFile, Core, CoreConfig, CoreEvent, IdentityKeys,
                    Invite, MediaRequest, MediaResult, PresenceSealing};
use dsip_session::{Emission, Endpoint, LocalEvent, Message, SessionState};

use std::sync::Arc;

use tokio::sync::mpsc;

use crate::conn::{ConnectParams, Connection, DialFuture, Dialer};
use crate::resolver::{DidResolver, DidWebResolver};
use crate::identity::{Adopted, Identity, KeyAgreement};
use crate::verify::SeenIds;
use crate::error::Result;
use crate::{now_s, BACKOFF};

/// Interactive Media Profile identifier. Spec: §17.
pub const PROFILE: &str = dsip_endpoint::core::PROFILE;

/// Something the application should know about.
#[derive(Debug)]
#[allow(clippy::large_enum_variant)] // an event is built once and consumed at once; boxing the message would cost an allocation per event
pub enum AgentEvent {
    /// An engine emission that is not a send (timers, ui, media, drops, refusals).
    Emission(Emission),
    /// We sent an envelope (type, session, to).
    Sent {
        /// Message type.
        msg_type: String,
        /// Session.
        session: String,
        /// Destination.
        to: String,
    },
    /// We issued a grant and sent it through our relay: one that follows a grant we issued, with new presence keys
    /// (P§12.5), or answers an introduction that came through the relay. A grantee reached another way (its mailbox,
    /// M§14.1) gets it from the host, `grant` being its compact serialization (`protected.payload.signature`).
    GrantIssued {
        /// The grantee identity.
        to: String,
        /// The signed grant, compact.
        grant: String,
    },
    /// Our relay answered a request sent with [`Agent::request`]: the answer's frame, for the host to verify and read
    /// (a profile's answer the engine does not know, such as `wake-accepted`, W§4.2).
    Reply {
        /// The request's id, which the answer names in `in_reply_to`.
        in_reply_to: String,
        /// The answer, as it came.
        frame: String,
    },
    /// A verified inbound message was handed to the engine.
    Received {
        /// The abbreviated message.
        message: Message,
        /// The signer's identity.
        identity: String,
        /// Display name claim, if any.
        display_name: Option<String>,
        /// Full decoded payload (SDP, candidates, policy live here).
        payload: serde_json::Value,
        /// The engine refused the message (§12.2): a host applies nothing of it.
        refused: bool,
    },
    /// An inbound frame was rejected (code, detail).
    Rejected(String, String),
    /// Whether the bodies of `session` are sealed ([`dsip_endpoint::CoreEvent::Bodies`]): said once it is known, and again
    /// when it becomes `false`, which it stays for the session. While it is `false` a host shows its user that the
    /// relays on the way read what the bodies carry. [`Agent::bodies_sealed`] reads it.
    ///
    /// Spec: §10.4 "Who seals" (2.0, spec-gap 257).
    Bodies {
        /// The session.
        session: String,
        /// Whether they are.
        sealed: bool,
    },
    /// B§7.1: how the SRTP keys of `session`'s media are derived, now that its offer and answer are both in hand:
    /// through [`MediaKeys::mix`] when both carried a contribution, as DTLS exports them otherwise. Only with
    /// [`AgentConfig::pq_media`].
    MediaKeys(MediaKeys),
    /// This device's delegation was renewed (§7.4 "Lifetime"; 2.0, spec-gap 231): the agent holds its identity's key
    /// and issued the next one at half the lifetime of the one before, or it was given one that another device of the
    /// identity issued ([`Agent::adopt_delegation`]; M§12.3, spec-gap 256). It is kept in the identity directory, and
    /// presented from now on (every header, a `hello` on each connection). The host re-publishes what else carries the delegation: its
    /// reachability hint's credential bundle and its hint schedule (W§4.5), and its messaging device
    /// (`dsip-messenger`'s `Messenger::set_delegation`, whose leaves and KeyPackages follow, M§6.2).
    DelegationRenewed {
        /// The delegation held now.
        delegation: dsip_core::envelope::Envelope,
    },
    /// The identity's key agreement key is another from now on: this device replaced it ([`Agent::revoke_device`]) or
    /// took one that another device of the identity made ([`Agent::adopt_key_agreement`]). The presence keys changed
    /// with it, and the grants that carry them were followed. The host publishes `delegation` in its hint again (with a
    /// hint schedule at a relay or a mailbox, W§4.4, the schedule too: its credential bundle names the key before; and,
    /// for a `did:web`, the key in the document), stores the state where it keeps its own copy, publishes its presence
    /// again, by the tags the audiences have now
    /// ([`Agent::audience_tag`], [`Agent::replaced_audience_tags`]), and gives the key to the identity's other devices.
    ///
    /// It is said too when the key stays and the rest of the state changes ([`Agent::key_agreement`]): a later delegation
    /// of the same key, another device it excludes, an older key to keep. The presence keys and the tags stay then.
    ///
    /// Spec: §7.3 "After a device is revoked", P§12.5 "A new key agreement key" (2.0, spec-gap 236), M§12.4 "Receiving"
    /// (2.0, spec-gap 251).
    KeyAgreementChanged {
        /// The `KeyAgreementDelegation` naming it.
        delegation: dsip_core::envelope::Envelope,
    },
    /// This device's delegation is in its last week and the agent cannot renew it: the device does not hold its
    /// identity's key, and had no renewal ([`Agent::adopt_delegation`]) from a device that does. The host tells its user
    /// that a device of theirs that holds the key has to come online before `expires_at`; after it, relays and peers
    /// refuse what the device signs (`delegation-expired`), and it is enrolled again. Said once a day (§7.4 "Lifetime",
    /// M§12.3; 2.0, spec-gaps 231, 256).
    DelegationExpiring {
        /// When the delegation held runs out.
        expires_at: i64,
    },
    /// Connection dropped and was re-established after `attempts` tries.
    Reconnected {
        /// Attempts.
        attempts: u32,
    },
    /// Media work for the host, from the call glue ([`AgentConfig::calls`]); SDP results go back through
    /// [`Agent::media`].
    Media(MediaRequest),
    /// Something about a call, from the call glue.
    Call(CallEvent),
}

/// Agent configuration.
pub struct AgentConfig {
    /// Relay URL.
    pub relay_url: String,
    /// TLS trust.
    pub tls: Option<std::sync::Arc<rustls::ClientConfig>>,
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
    /// B§7.1 (spec-gap 214): add a contribution to the SRTP keys to the offers and answers this agent seals
    /// (§10.4: whenever the addressee's key agreement key resolves), and say how each call's keys are derived ([`AgentEvent::MediaKeys`]). Only for a host
    /// whose media legs wait for that and apply it (`dsip_media::MediaConfig::await_keys`,
    /// `dsip_media::MediaLeg::set_keys`).
    pub pq_media: bool,
    /// §8.1: how to fetch a `did:web` document an inbound frame needs and the agent does not hold. `None` fetches
    /// over HTTPS ([`DidWebResolver`]).
    pub did_resolver: Option<Arc<dyn DidResolver>>,
    /// Run the call glue ([`dsip_endpoint::calls`]): the agent then answers by policy and asks for media work with
    /// [`AgentEvent::Media`]; calls are placed with [`Agent::place`] and driven with [`Agent::call`]. `None` leaves
    /// all of that to the host.
    pub calls: Option<CallsConfig>,
    /// How to reach the relay: `None` dials [`AgentConfig::relay_url`] over `wss`; a [`Dialer`] supplies the stream
    /// instead (an embedded relay; `dsip-testkit`), for the first connection and every reconnect.
    pub dialer: Option<Arc<dyn Dialer>>,
    /// P§12: seal this device's presence records for these scopes (`main` and audience tags, [`audience_tag`]) and put
    /// keys in the grants it issues. `None` seals nothing; the keys of grants held open either way.
    pub presence: Option<PresenceSealing>,
    /// How to reach another relay a call goes through ([`Agent::place_via`]): `None`, or a dialer that has no stream
    /// for that URL, dials it over `wss` (an embedded relay; `dsip-testkit`).
    pub peer_dialer: Option<Arc<dyn PeerDialer>>,
    /// §7.4 "Lifetime": whether a peer's delegation that lasts longer than 30 days is refused, the rule and the default,
    /// or let through while clients from before the rule are in use (2.0, spec-gap 231).
    pub delegation_lifetime: dsip_core::delegation::DelegationLifetime,
}

/// Streams to relays other than the host's own, by URL ([`AgentConfig::peer_dialer`]).
pub trait PeerDialer: Send + Sync {
    /// A fresh stream to the relay at `url`, or `None` to dial it over `wss`.
    fn dial(&self, url: &str) -> Option<DialFuture>;
}

/// Seconds a connection to another relay may take to bind before the call goes through the host's own relay instead.
pub const PEER_BIND_S: u64 = 8;
/// Seconds a route waits for its session to exist (with media, the invite waits for the host's offer).
pub const ROUTE_GRACE_S: i64 = 60;

/// The wire tag of the audience `id`'s identity labels `label` (P§12.1): the label stays on the subject's devices.
/// Every device of an identity holds a key agreement secret (the identity key's, or the delegated one a device that
/// joined holds); one with neither has none to tag with, and the label goes in clear.
pub fn audience_tag(id: &Identity, label: &str) -> String {
    match id.key_agreement_secret() {
        Some(s) => dsip_core::presence_seal::audience_tag(&s, &id.meta.identity, label),
        None => label.to_string(),
    }
}

/// Derives SRTP keying material from what DTLS exports, returning as many octets ([`MediaKeys::mix`]).
pub type KeyMix = Box<dyn FnOnce(Vec<u8>) -> Vec<u8> + Send>;

/// How one call's SRTP keys are derived ([`AgentEvent::MediaKeys`]).
///
/// Spec: B§7.1 (spec-gap 214).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MediaKeys {
    /// The session.
    pub session: String,
    /// The `id` of the message that carried the offer.
    pub offer_id: String,
    /// The `id` of the answer.
    pub answer_id: String,
    /// The offer's and the answer's contributions, when both carried one.
    pub contributions: Option<([u8; 32], [u8; 32])>,
}

impl MediaKeys {
    /// What a media leg does to the keying material DTLS exports (`dsip_media::MediaLeg::set_keys`): B§7.1's
    /// derivation when offer and answer both carried a contribution, `None` when the keys are DTLS's alone.
    pub fn mix(&self) -> Option<KeyMix> {
        let (offer, answer) = self.contributions?;
        let (offer_id, answer_id) = (self.offer_id.clone(), self.answer_id.clone());
        Some(Box::new(move |ekm| dsip_webrtc_binding::pq::mix(&ekm, &offer, &answer, &offer_id, &answer_id)))
    }
}

/// A file is there and cannot be read.
struct Unreadable;

/// What `path` holds; the default when there is no such file. One that cannot be read is set aside, as
/// `<name>.unreadable`, so that it is neither taken for an empty one without a word nor written over.
fn kept<T: Default + serde::de::DeserializeOwned>(path: &std::path::Path) -> std::result::Result<T, Unreadable> {
    let bytes = match std::fs::read(path) {
        Ok(b) => b,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(T::default()),
        Err(e) => {
            tracing::error!("reading {}: {e}", path.display());
            return Err(Unreadable);
        }
    };
    serde_json::from_slice(&bytes).map_err(|e| {
        let aside = path.with_extension("json.unreadable");
        tracing::error!("{} cannot be read ({e}): set aside as {}", path.display(), aside.display());
        let _ = std::fs::rename(path, aside);
        Unreadable
    })
}

type Resolution = (String, std::result::Result<dsip_core::did::DidDocument, dsip_core::did::ResolveError>);

/// The agent.
pub struct Agent {
    id: Identity,
    cfg: AgentConfig,
    supported: Supported,
    resolver: StaticResolver,
    conn: Connection,
    core: Core,
    calls: Option<Calls>,
    events: Vec<AgentEvent>,
    did_resolver: Arc<dyn DidResolver>,
    resolved_tx: mpsc::UnboundedSender<Resolution>,
    resolved_rx: mpsc::UnboundedReceiver<Resolution>,
    /// §13.2: the relay said `transport.replaced` on this connection; its close is then not an unexpected loss
    replaced: bool,
    /// ... and the connection has closed: [`Agent::next`] returns [`Error::Replaced`] once its events are handed over
    replaced_closed: bool,
    /// Wakes [`Agent::next`] for the host ([`Agent::waker`]).
    wake: Arc<tokio::sync::Notify>,
    /// Set once the host is closing the agent ([`Agent::closer`]): a lost connection is no longer redialled.
    stop: Arc<tokio::sync::watch::Sender<bool>>,
    /// The host's word that the network is back ([`Hurry`]): the redial task dials now.
    hurry: Arc<tokio::sync::Notify>,
    /// The connection to our relay is lost and this task redials it (§13.2); `None` while connected.
    redial: Option<Redial>,
    /// What was to be sent to our relay while the connection was lost, in order; sent on the new one.
    held: std::collections::VecDeque<dsip_core::envelope::Envelope>,
    /// Connections to other relays, by URL: this device bound there for the calls placed through them (§8.1).
    peers: std::collections::HashMap<String, Connection>,
    /// The delegation was renewed and the connections bound under the one before have not been told
    /// ([`Agent::hello_again`]).
    hello_due: bool,
    /// The `hello`s sent again on established connections and not answered yet: relay URL → the `hello`'s id.
    hello_sent: std::collections::HashMap<String, String>,
    /// The sessions placed through another relay: its URL, when the route was made, and whether the session has been
    /// seen in the endpoint (an ended session is forgotten there).
    routes: std::collections::HashMap<String, (String, i64, bool)>,
    /// Connections to other relays the host keeps open with no call through them ([`Agent::keep_peer`]).
    kept: std::collections::HashSet<String>,
    /// The ids of requests sent with [`Agent::request`] whose answers go to the host, not the engine.
    awaiting: std::collections::HashSet<String>,
    /// When the delegation is next looked at for renewal ([`Agent::check_delegation`]).
    delegation_check_at: i64,
    /// When [`AgentEvent::DelegationExpiring`] was last said.
    delegation_warned_at: Option<i64>,
    /// The first-contact state as `contacts.json` has it: it is written again when it changes ([`Agent::keep`]).
    saved: dsip_session::endpoint::Contacts,
    /// And the `delegation-revocation` records in it (§7.4).
    saved_revocations: Vec<dsip_core::envelope::Envelope>,
    /// The key agreement delegations of contacts, and the presence key state, in it.
    saved_keys: (Vec<serde_json::Value>, dsip_session::PresenceKeys),
    /// The presence keys changed with the key agreement key and the grants that carry them have not all been sent:
    /// what `contacts.json` keeps as [`ContactFile::presence_secret`], so that a start from it does the change again.
    change_unsent: Option<Option<String>>,
    /// `seen.json`: the replay ids (§12.9).
    seen_file: crate::files::Kept,
}

impl Agent {
    /// Connect and bind.
    ///
    /// A delegation that is due for renewal is renewed first, when this device holds its identity's key (§7.4
    /// "Lifetime"; 2.0, spec-gap 231): the `hello` then carries the new one, and the first [`Agent::next`] says so
    /// ([`AgentEvent::DelegationRenewed`]). One issued for longer than D-Delegation, before the bound, is due.
    ///
    /// A key agreement key that is due to be replaced once more ([`KeyAgreement::is_due`]) is, when this device holds the
    /// identity key, as [`Agent::adopt_key_agreement`] does ([`AgentEvent::KeyAgreementChanged`]; M§12.4 "Two devices that
    /// revoke at once"; 2.0, spec-gap 251).
    pub async fn connect(mut id: Identity, cfg: AgentConfig, resolver: StaticResolver) -> Result<Agent> {
        let supported = Supported::all_known();
        let mut seen = SeenIds::default();
        let mut events = vec![];
        if id.controller.is_some() {
            match id.renew_delegation(now_s()) {
                Ok(Some(delegation)) => {
                    tracing::info!("this device's delegation was renewed (§7.4)");
                    events.push(AgentEvent::DelegationRenewed { delegation });
                }
                Ok(None) => {}
                Err(e) => tracing::warn!("this device's delegation is due for renewal and could not be renewed: {e}"),
            }
        }
        // §7.4 "Presented alongside" (2.0, spec-gap 232): the first `hello` presents the identity's revocations this
        // device holds, read from the contacts file the core loads below
        let file: ContactFile = kept(&id.dir.join("contacts.json")).unwrap_or_default();
        let revocations = file.presented_revocations(&id.meta.identity, now_s());
        let conn = Connection::dial(cfg.dialer.as_deref(), &Self::params(&id, &cfg, &supported, revocations), &resolver, &mut seen).await?;
        // M§12.4 "Two devices that revoke at once" (2.0, spec-gap 251): a stop between taking a key and replacing it once
        // more, or an identity key that came to this device since, leaves it to do here. Once we are bound, so that the
        // change of the presence keys, which the core finds below, goes out with it
        let now = now_s();
        if id.controller.is_some() && id.key_agreement.as_ref().is_some_and(|k| k.is_due(now)) {
            match id.replace_key_agreement(&[], now) {
                Ok(()) => events.extend(id.key_agreement.iter().map(|k| AgentEvent::KeyAgreementChanged { delegation: k.delegation.clone() })),
                Err(e) => tracing::warn!("the key agreement key is due to be replaced and could not be: {e}"),
            }
        }
        let keys = IdentityKeys {
            identity: id.meta.identity.clone(),
            device: id.device.clone(),
            delegation: id.delegation.clone(),
            display_name: id.meta.display_name.clone(),
        };
        let core_cfg = CoreConfig {
            video: cfg.video,
            t_establish: cfg.t_establish,
            t_ring: cfg.t_ring,
            t_ring_local: cfg.t_ring_local,
            first_contact_required: cfg.first_contact_required,
            pq_media: cfg.pq_media,
            resolve_on_demand: true,
            presence: cfg.presence.clone(),
            grant_claims: Default::default(), // [`Agent::set_grant_claims`]
            delegation_lifetime: cfg.delegation_lifetime,
            // the identity's key agreement secrets, the delegated one first (P§12.1's `s`, §7.3), then the device's
            unseal_keys: id
                .key_agreement_secrets()
                .into_iter()
                .map(|sk| (id.meta.identity.clone(), sk))
                .chain([(id.device.did(), id.device.ka_seed())])
                .collect(),
        };
        let mut core = Core::new(keys, core_cfg, resolver.clone(), now_s());
        // Seed persisted contacts (§19.4) so grants survive restarts.
        // §12.9 (2.0, spec-gap 235): and the ids it refuses a second time, the replay ids in a file of their own, since
        // they change with every frame.
        core.load_contacts(&file);
        match kept(&id.dir.join("seen.json")) {
            Ok(ids) => core.restore_replay_ids(ids),
            Err(Unreadable) => core.replay_ids_lost(),
        }
        core.follow_replay_ids();
        let (saved, seen_file) = (core.endpoint().contacts.clone(), crate::files::Kept::at(id.dir.join("seen.json")));
        // P§7, P§12.5: our relay is the presence authority; the core sends it the revocations a share's end needs
        core.set_authority(Some(conn.relay.did.clone()));
        let did_resolver = cfg.did_resolver.clone().unwrap_or_else(|| Arc::new(DidWebResolver::new()));
        let (resolved_tx, resolved_rx) = mpsc::unbounded_channel();
        let calls = cfg.calls.map(Calls::new);
        let saved_revocations = core.revocations().to_vec();
        let saved_keys = (core.key_agreements().to_vec(), core.endpoint().keys.clone());
        // the key agreement key changed while the agent was away, or a change was not finished: the first step does it
        let change_unsent = core.presence_change_waits().then(|| file.presence_secret.clone());
        let mut agent = Agent { id, cfg, supported, resolver, conn, core, calls, events, did_resolver, resolved_tx, resolved_rx, replaced: false, replaced_closed: false,
                   wake: Arc::new(tokio::sync::Notify::new()), stop: Arc::new(tokio::sync::watch::channel(false).0), hurry: Arc::new(tokio::sync::Notify::new()), redial: None, held: Default::default(), peers: Default::default(), hello_due: false, hello_sent: Default::default(), routes: Default::default(),
                   kept: Default::default(), awaiting: Default::default(), delegation_check_at: now_s() + 600, delegation_warned_at: None, saved, saved_revocations, saved_keys, change_unsent, seen_file };
        agent.revocations_again().await;
        if agent.change_unsent.is_some() {
            let out = agent.core.tick(now_s())?;
            agent.dispatch(out).await?;
        }
        Ok(agent)
    }

    /// Bound to our relay, the authority: the `grant-revocation`s of the grants we withdrew go to it again. A relay
    /// that has gone meanwhile gets them at the next bind.
    ///
    /// Spec: §12.9 "What survives a restart" (2.0, spec-gap 235), §19.4.
    async fn revocations_again(&mut self) {
        let frames = self.core.grant_revocations_again(now_s()).unwrap_or_default();
        for f in frames.iter().filter_map(|f| dsip_core::envelope::Envelope::from_frame(f).ok()) {
            if let Err(e) = self.conn.send(&f).await {
                tracing::debug!("grant revocations not sent again: {e}");
                return;
            }
        }
    }

    /// What a `hello` from this device is made with; `revocations` are the identity's that it presents (§7.4
    /// "Presented alongside"; 2.0, spec-gap 232).
    fn params<'a>(id: &'a Identity, cfg: &AgentConfig, supported: &Supported, revocations: Vec<dsip_core::envelope::Envelope>) -> ConnectParams<'a> {
        ConnectParams {
            url: cfg.relay_url.clone(),
            tls: cfg.tls.clone(),
            device: &id.device,
            on_behalf_of: Some(id.meta.identity.clone()),
            delegations: vec![id.delegation.clone()],
            revocations,
            supported: supported.clone(),
        }
    }

    /// The delegation this device presents (§7.4).
    pub fn delegation(&self) -> &dsip_core::envelope::Envelope {
        &self.id.delegation
    }

    /// Renew this device's delegation if it is due at `now` (half its lifetime has passed, or it lasts longer than
    /// D-Delegation), with the identity key this device holds: issued, written to the identity directory
    /// ([`Identity::renew_delegation`]), and presented from now on in every header and in the next `hello` to our
    /// relay and to any other. Returns the new delegation, `None` when none was due. A connection already bound
    /// stays bound: what is sent on it carries the new delegation in its header, and [`Agent::next`] says `hello`
    /// again on it, so that the binding lasts as long as the new delegation (§7.4, §13.2; 2.0, spec-gap 234).
    ///
    /// Spec: §7.4 "Lifetime" (2.0, spec-gap 231) — a device that holds its identity's controller key renews its own,
    /// at half its lifetime (RECOMMENDED).
    pub fn renew_delegation(&mut self, now: i64) -> Result<Option<dsip_core::envelope::Envelope>> {
        let Some(renewed) = self.id.renew_delegation(now)? else { return Ok(None) };
        self.present_delegation(renewed.clone());
        Ok(Some(renewed))
    }

    /// Hold `delegation`, a renewal a device holding the identity key issued for this one
    /// ([`Identity::delegate_device`]), and present it from now on ([`Identity::adopt_delegation`]): in every header, and
    /// in a new `hello` on every connection it is bound on. [`AgentEvent::DelegationRenewed`] follows, for what is the
    /// host's to do; nothing does when it is the one held already.
    ///
    /// Spec: §7.4 "Lifetime" (2.0, spec-gap 231) — a device that does not hold the controller key needs a renewal
    /// from one that does; M§12.3 "After" (2.0, spec-gap 256).
    pub fn adopt_delegation(&mut self, delegation: dsip_core::envelope::Envelope) -> Result<()> {
        if delegation == self.id.delegation {
            return Ok(());
        }
        self.id.adopt_delegation(delegation.clone())?;
        self.present_delegation(delegation.clone());
        self.events.push(AgentEvent::DelegationRenewed { delegation });
        Ok(())
    }

    /// The engine presents `delegation` from now on; a redial in flight is begun again so that its `hello` does too.
    fn present_delegation(&mut self, delegation: dsip_core::envelope::Envelope) {
        self.core.set_delegation(delegation);
        self.delegation_warned_at = None;
        self.hello_due = true;
        if let Some(old) = self.redial.take() {
            old.abort();
            self.redial = Some(self.redial());
        }
    }

    /// Say `hello` again on every established connection, presenting the delegation held now: the relay replaces
    /// the binding, which then lasts as long as this delegation and not only as long as the one it was made under.
    /// A relay that does not answer (one from before the rule ignores a second `hello`) leaves the binding as it
    /// was; one that answers is verified like the first `hello` ([`Agent::hello_answer`]). While our relay is being
    /// redialled nothing is sent there: the redial's own `hello` presents the delegation.
    ///
    /// Spec: §7.4 "What a delegation made lasts as long as the delegation" (2.0, spec-gap 234) — a device renews by
    /// sending `hello` again with its new delegation, and SHOULD do so before the old one ends; §13.2 (a `hello` on
    /// an established connection replaces the prior binding).
    async fn hello_again(&mut self) {
        self.hello_due = false;
        let now = now_s();
        let mut said = vec![];
        if self.redial.is_none() {
            let id = self.core.new_id(now);
            // §7.4 "Presented alongside" (2.0, spec-gap 232): with the identity's revocations
            let revocations = self.core.presented_revocations(now);
            let env = dsip_endpoint::hello::client_hello_presenting(self.core.keys(), &self.supported, &id, &self.cfg.relay_url, now, &revocations);
            match self.conn.send(&env).await {
                Ok(()) => said.push((self.cfg.relay_url.clone(), id)),
                Err(e) => {
                    tracing::warn!("connection error: {e}");
                    self.lost();
                }
            }
        }
        let urls: Vec<String> = self.peers.keys().cloned().collect();
        for url in urls {
            let id = self.core.new_id(now);
            let revocations = self.core.presented_revocations(now);
            let env = dsip_endpoint::hello::client_hello_presenting(self.core.keys(), &self.supported, &id, &url, now, &revocations);
            if let Some(conn) = self.peers.get_mut(&url) {
                if conn.send(&env).await.is_ok() {
                    said.push((url, id));
                }
            }
        }
        self.hello_sent.extend(said);
    }

    /// Whether `frame`, from the relay at `url`, answers the `hello` this agent said again there: `Some(true)` for
    /// the relay's `hello`, verified against the one sent (§20.5); `Some(false)` when it is no valid answer, or the
    /// relay's refusal, and the connection is not to be relied on; `None` for any other frame.
    ///
    /// Spec: §13.2, §20.5 — the relay's `hello` echoes the client's id in `in_reply_to`, and the client verifies it.
    fn hello_answer(&mut self, url: &str, frame: &str) -> Option<bool> {
        let sent = self.hello_sent.get(url)?.clone();
        let p = payload_of(&dsip_core::envelope::Envelope::from_frame(frame).ok()?)?;
        if p["in_reply_to"].as_str() != Some(sent.as_str()) || !matches!(p["type"].as_str(), Some("hello" | "error")) {
            return None;
        }
        self.hello_sent.remove(url);
        if p["type"] == "error" {
            tracing::warn!("the relay at {url} refused the hello said again: {} {}", p["reason"].as_str().unwrap_or(""), p["detail"].as_str().unwrap_or(""));
            return Some(false);
        }
        let mut seen = SeenIds::default();
        match dsip_endpoint::hello::verify_relay_hello(frame, &sent, now_s(), &self.resolver, &mut seen, &self.supported) {
            Ok(relay) if url != self.cfg.relay_url || relay.did == self.conn.relay.did => {
                tracing::info!("bound again at {url} under the renewed delegation (§7.4)");
                Some(true)
            }
            Ok(_) => Some(false),
            Err(v) => {
                tracing::warn!("the relay at {url} answered the hello said again with one that does not verify: {:?}", v.code);
                Some(false)
            }
        }
    }

    /// Look at the delegation once in ten minutes: renew it when it is due and this device holds the identity key
    /// ([`AgentEvent::DelegationRenewed`]); otherwise say, once a day from its last week on, that it runs out
    /// ([`AgentEvent::DelegationExpiring`]).
    ///
    /// Spec: §7.4 "Lifetime" (2.0, spec-gap 231); M§12.3 (2.0, spec-gap 256) — by the last week.
    fn check_delegation(&mut self, now: i64) {
        if now < self.delegation_check_at {
            return;
        }
        self.delegation_check_at = now + 600;
        if self.id.controller.is_some() {
            match self.renew_delegation(now) {
                Ok(Some(delegation)) => {
                    tracing::info!("this device's delegation was renewed (§7.4): presented from now on");
                    self.events.push(AgentEvent::DelegationRenewed { delegation });
                }
                Ok(None) => {}
                Err(e) => tracing::warn!("this device's delegation is due for renewal and could not be renewed: {e}"),
            }
        } else if self.id.delegation_times().is_none_or(|(i, e)| now >= dsip_core::delegation::renewal_warning_at(i, e)) && self.delegation_warned_at.is_none_or(|t| now - t >= 86_400) {
            self.delegation_warned_at = Some(now);
            let expires_at = self.id.delegation_times().map(|(_, e)| e).unwrap_or(now);
            tracing::warn!(
                "this device's delegation runs out at {expires_at} and this device holds no identity key to renew it (§7.4): \
                 a device of this identity that holds the key has to come online"
            );
            self.events.push(AgentEvent::DelegationExpiring { expires_at });
        }
    }

    /// Persist first-contact state to the identity directory.
    pub fn save_contacts(&self) -> Result<()> {
        let path = self.id.dir.join("contacts.json");
        let mut contacts = self.core.contacts();
        if let Some(before) = &self.change_unsent {
            contacts.presence_secret = before.clone();
        }
        crate::error::file(&path, crate::files::write_atomically(&path, serde_json::to_string_pretty(&contacts)?.as_bytes()))
    }

    /// Keep what must outlast a restart, when it changed: the first-contact state (grants, revocations of grants,
    /// introductions received), the revocations of delegations and the replay ids. It is done with every step, before what the step sends goes out, so
    /// it does not depend on when the host calls [`Agent::save_contacts`].
    ///
    /// Spec: §12.9 "What survives a restart" (2.0, spec-gap 235).
    fn keep(&mut self) {
        if self.core.replay_ids_changed() {
            self.seen_file.put(serde_json::to_vec(&self.core.replay_ids()).unwrap_or_default());
        }
        let keys = (self.core.key_agreements(), &self.core.endpoint().keys);
        if self.core.endpoint().contacts != self.saved || self.core.revocations() != self.saved_revocations || keys != (&self.saved_keys.0[..], &self.saved_keys.1) {
            match self.save_contacts() {
                Ok(()) => {
                    self.saved = self.core.endpoint().contacts.clone();
                    self.saved_revocations = self.core.revocations().to_vec();
                    self.saved_keys = (self.core.key_agreements().to_vec(), self.core.endpoint().keys.clone());
                }
                Err(e) => tracing::warn!("the first-contact state could not be written, and is written with the next step: {e}"),
            }
        }
    }

    /// Pending introductions (id → identity).
    pub fn requests(&self) -> Vec<(String, String)> {
        self.core.requests()
    }

    /// Relay identity and capabilities.
    pub fn relay(&self) -> &crate::conn::RelayInfo {
        &self.conn.relay
    }

    /// Our device DID.
    pub fn device_did(&self) -> &str {
        &self.id.meta.device
    }

    /// Our identity DID.
    pub fn identity_did(&self) -> &str {
        &self.id.meta.identity
    }

    /// The key records this device presents (§7.2): its identity's and its own ([`Identity::key_records`]).
    pub fn key_records(&self) -> Vec<String> {
        self.id.key_records()
    }

    /// How many incoming calls may ring at once from now on; a person's phone needs no more than the default
    /// ([`dsip_session::RingingLimits`]), a gateway does.
    pub fn set_ringing_limits(&mut self, limits: dsip_session::RingingLimits) {
        self.core.endpoint_mut().set_ringing_limits(Some(limits));
    }

    /// Read-only engine access (for printing state).
    pub fn endpoint(&self) -> &Endpoint {
        self.core.endpoint()
    }

    /// Close the connection gracefully (WebSocket close + TLS close_notify).
    pub async fn close(&mut self) {
        if let Some(redial) = self.redial.take() {
            redial.abort();
            return;
        }
        self.conn.close(tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode::Normal, "bye").await;
    }

    // ------------------------------------------------------------ local actions

    /// Place a call; returns the new session id.
    pub async fn place_call(&mut self, to: &str) -> Result<String> {
        self.place_call_with(to, Invite::default()).await
    }

    /// Place a call with what the host adds to the invite (SDP, claims, patch); returns the new session id. It fails as
    /// [`Agent::place`] does when the callee's key was not found.
    pub async fn place_call_with(&mut self, to: &str, invite: Invite) -> Result<String> {
        let sid = self.core.new_id(now_s());
        self.command(Command::PlaceCall { session: sid.clone(), to: to.to_string(), invite }).await?;
        Ok(sid)
    }

    /// A fresh ULID.
    pub fn new_id(&mut self) -> String {
        self.core.new_id(now_s())
    }

    /// Sign and send an application-built payload (publish / subscribe / provenance, …).
    pub async fn send_payload(&mut self, payload: serde_json::Value, ttl: i64) -> Result<String> {
        let frame = self.core.sign_payload(payload, now_s(), ttl)?;
        let env = dsip_core::envelope::Envelope::from_frame(&frame)?;
        self.send_home(&env).await?;
        Ok(frame)
    }

    /// Verify a record carried inside another message (a presence record in a `notify` body): its payload and the
    /// identity its signer acts for. Spec: P§3.
    pub fn verify_record(&self, frame: &str) -> Option<(serde_json::Value, String)> {
        self.core.verify_record(frame, now_s())
    }

    /// Withdraw a grant we issued (§19.4): the core sends a signed `grant-revocation` to our relay, the authority, for
    /// it and every grant of its rotation chain, so the relay ends what they admitted there (P§7, P§12.5), and rotates
    /// the keys it carried. Returns whether we had issued it.
    pub async fn revoke_grant(&mut self, grant: &str) -> Result<bool> {
        if !self.core.endpoint().contacts.grants_issued.contains_key(grant) {
            return Ok(false);
        }
        self.local(LocalEvent::Revoke { grant: grant.to_string() }).await?;
        Ok(true)
    }

    /// Replace a live grant we issued with one that follows it (§19.4, spec-gap 150): the old grant's revocation to our
    /// relay, which ends what it admitted there (P§7), then the new grant, sent to the same grantee. Returns `false`,
    /// sending nothing, when we issued no live grant `grant` or `presence_audience` is not a P§6 token.
    pub async fn regrant(&mut self, grant: &str, id: String, scope: Vec<String>, valid_until: i64, presence_audience: Option<String>) -> Result<bool> {
        let live = self.endpoint().contacts.grants_issued.get(grant).is_some_and(|g| g.valid_until > now_s());
        if !live || presence_audience.as_deref().is_some_and(|a| !dsip_core::is_presence_audience(a)) {
            return Ok(false);
        }
        // the core revokes the old grant and its chain at our relay before the new grant goes (P§7)
        self.local(LocalEvent::Regrant { grant: grant.to_string(), id, scope, valid_until, presence_audience }).await?;
        Ok(true)
    }

    /// Answer an introduction from `requester` that reached us at our mailbox (M§14.1) with a grant of `scope` until
    /// `valid_until`, issued as one answering an introduction through the relay is ([`Core::grant_request`]), and
    /// saved. Returns the signed grant for the host to deposit at the requester's mailbox, or `None` when the engine
    /// refused it. Spec: §19.4, M§14.1, P§6.
    pub async fn grant_request(&mut self, introduction: &str, requester: &str, scope: Vec<String>, valid_until: i64,
                               presence_audience: Option<String>) -> Result<Option<String>> {
        self.grant_request_with_card(introduction, requester, scope, valid_until, presence_audience, None).await
    }

    /// As [`Agent::grant_request`], the grant carrying our profile card sealed to the requester when `card` is given
    /// ([`Core::grant_request_with_card`]). Spec: §19.4 (`profile-card/1.0`).
    pub async fn grant_request_with_card(&mut self, introduction: &str, requester: &str, scope: Vec<String>, valid_until: i64,
                                         presence_audience: Option<String>, card: Option<serde_json::Value>) -> Result<Option<String>> {
        let id = self.core.new_id(now_s());
        let (grant, rest) = self.core.grant_request_with_card(introduction, requester, id, scope, valid_until, presence_audience, card, now_s())?;
        self.dispatch(rest).await?;
        self.save_contacts()?;
        Ok(grant)
    }

    /// Follow the live grant `grant` we issued with one that carries our changed profile card `card`, sealed to the
    /// grantee, and save it ([`Core::regrant_card`]): nothing is revoked, so what the followed grant admitted at our
    /// relay goes on. Returns the signed grant for the host to deposit at the grantee's mailbox, or `None` when we
    /// issued no live grant `grant`. Spec: §19.4 "A changed card" (spec-gap 192).
    pub async fn regrant_card(&mut self, grant: &str, card: serde_json::Value) -> Result<Option<String>> {
        let id = self.core.new_id(now_s());
        let (new, rest) = self.core.regrant_card(grant, id, card, now_s())?;
        self.dispatch(rest).await?;
        self.save_contacts()?;
        Ok(new)
    }

    /// Renew the live grant `grant` we issued until `valid_until`, with our profile card sealed to the grantee when
    /// `card` is given, and save it ([`Core::renew_grant`]): nothing is revoked, so what the followed grant admitted
    /// at our relay goes on. Returns the signed grant for the host to deposit at the grantee's mailbox, or `None` when
    /// we issued no live grant `grant` or `valid_until` is not later than its own. Spec: §19.4 "Renewing a grant"
    /// (spec-gap 213).
    pub async fn renew_grant(&mut self, grant: &str, valid_until: i64, card: Option<serde_json::Value>) -> Result<Option<String>> {
        let id = self.core.new_id(now_s());
        let (new, rest) = self.core.renew_grant(grant, id, valid_until, card, now_s())?;
        self.dispatch(rest).await?;
        self.save_contacts()?;
        Ok(new)
    }

    /// Follow the grant `grant` we revoked with a new one of `scope` until `valid_until`, with our profile card sealed
    /// to the grantee when `card` is given, and save it ([`Core::grant_again`]): the grantee still holds the revoked
    /// grant and takes this one in its place; nothing is revoked. Returns the signed grant for the host to deposit at
    /// the grantee's mailbox, or `None` when we did not revoke `grant`, it was followed already, or its `valid_until`
    /// has passed. Spec: §19.4 "Granting again after a revocation" (spec-gap 216).
    pub async fn grant_again(&mut self, grant: &str, scope: Vec<String>, valid_until: i64, presence_audience: Option<String>,
                             card: Option<serde_json::Value>) -> Result<Option<String>> {
        let id = self.core.new_id(now_s());
        let (new, rest) = self.core.grant_again(grant, id, scope, valid_until, presence_audience, card, now_s())?;
        self.dispatch(rest).await?;
        self.save_contacts()?;
        Ok(new)
    }

    /// Hold a grant that reached us at our mailbox (M§14.1), as one received through the relay is, and save it:
    /// presented when watching the granter's presence ([`Agent::presence_claims`]), its presence keys opened. Returns
    /// whether it verified and is held ([`Core::hold_grant`]). Spec: §19.4, P§6, P§12.3.
    pub async fn hold_grant(&mut self, compact: &str) -> Result<bool> {
        let (held, out) = self.core.hold_grant(compact, now_s())?;
        self.dispatch(out).await?;
        if held {
            self.save_contacts()?;
        }
        Ok(held)
    }

    /// The live grants held, `(the identity that issued it, the signed grant)` each, the oldest first, for the messaging
    /// device to list at its mailbox ([`Core::held_grants`]). Spec: §19.4, M§5.7 (2.0, spec-gap 241).
    pub fn held_grants(&self) -> Vec<(String, String)> {
        self.core.held_grants(now_s())
    }

    /// The grants withdrawn that would still admit their holder, `(id, valid_until)` each, for the messaging device to name
    /// at its mailbox ([`Core::revoked_grants`]). Spec: §19.4, M§5.7 `revoked_grants`.
    pub fn revoked_grants(&self) -> Vec<(String, i64)> {
        self.core.revoked_grants(now_s())
    }

    /// What is known of the key agreement key of `did`: held, none, or not found ([`Core::recipient_key`]). A host that
    /// finds it [`dsip_endpoint::RecipientKey::NotFound`] looks it up before it places a call.
    ///
    /// Spec: §10.4 "A key that was not found" (2.0, spec-gap 257).
    pub fn recipient_key(&self, did: &str) -> dsip_endpoint::RecipientKey {
        self.core.recipient_key(did, now_s())
    }

    /// Whether the bodies of `session` are sealed ([`AgentEvent::Bodies`]); `None` before anything sealable went or came.
    ///
    /// Spec: §10.4 "Who seals" (2.0, spec-gap 257).
    pub fn bodies_sealed(&self, session: &str) -> Option<bool> {
        self.core.bodies_sealed(session)
    }

    /// The resolver this agent fetches DID documents with ([`AgentConfig::did_resolver`]): a host fetches a callee's with
    /// it, off the agent's loop ([`crate::callee::look_up`]), and hands it in with [`Agent::hold_callee`].
    pub fn did_resolver(&self) -> Arc<dyn DidResolver> {
        Arc::clone(&self.did_resolver)
    }

    /// Hold what a lookup found of a callee: the key records and the key agreement delegation of its hint's bundle, or its
    /// DID document. What is sent to it is sealed to the key they name from now on.
    ///
    /// Spec: DHT Hints Profile §5, §7.2, §7.3, §8.1 (the document is authoritative), §10.4 rule 3.
    pub async fn hold_callee(&mut self, found: &crate::callee::Callee) -> Result<()> {
        if let Some(hint) = &found.hint {
            // the record before the delegation, which it verifies
            self.hold_key_records(&hint.keys);
            if let Some(ka) = &hint.key_agreement {
                if !self.hold_key_agreement(ka) {
                    tracing::debug!("a hint's key agreement delegation did not verify");
                }
            }
        }
        if let Some(doc) = &found.document {
            let did = doc.id.clone();
            if did == self.id.meta.identity {
                self.resolver.insert(doc.clone()); // what our other devices pass on is verified with it (M§12.4)
            }
            let out = self.core.resolved(&did, Ok(doc.clone()), now_s())?;
            self.dispatch(out).await?;
        }
        Ok(())
    }

    /// Hold key records (§7.2) as a hint's credential bundle carries them (DHT Hints Profile §5): how many were
    /// records. Hold them before the bundle's key agreement delegation, which they verify. Spec: §7.2, §7.3.
    pub fn hold_key_records(&mut self, records: &[String]) -> usize {
        self.core.hold_key_records(records)
    }

    /// Hold another identity's key agreement delegation (as its hint carries it): sealing to that identity uses its
    /// key from now on, unless a later one is held. Whether it verified. It is kept with the contacts.
    ///
    /// Spec: §7.3 (spec-gap 179), "A sender never goes back" (2.0, spec-gap 236).
    pub fn hold_key_agreement(&mut self, credential: &serde_json::Value) -> bool {
        let held = self.core.hold_key_agreement(credential, now_s());
        self.keep();
        held
    }

    /// Revoke `device`, one of our identity's, with `reason` (§7.4: `lost`, `compromised`, …): sign the
    /// `delegation-revocation`, hold it, send it to our relay, and replace the identity's key agreement key with one
    /// that device is not given ([`Identity::revoke_device`]). The presence keys change with it at once and the grants
    /// that carry them are followed ([`AgentEvent::KeyAgreementChanged`] says what is the host's to do). Returns the
    /// revocation, for the host to publish where else it does: its hint's bundle, its mailbox, a `did:web`'s document.
    /// Only a device that holds the identity key can ([`crate::Error::NoIdentityKey`]).
    ///
    /// Spec: §7.4 "Revocation", §7.3 "After a device is revoked", P§12.5 "A new key agreement key" (2.0, spec-gap 236).
    /// Impl (DSIP spec-gap 236): all is kept before anything is sent, so what a stop in the middle leaves undone is done
    /// at the next start.
    pub async fn revoke_device(&mut self, device: &str, reason: &str) -> Result<dsip_core::envelope::Envelope> {
        let now = now_s();
        let revocation = self.id.revoke_device(device, reason, now)?;
        self.core.hold_revocation(revocation.clone());
        self.keep();
        self.send_home(&revocation).await?;
        self.key_agreement_changed().await?;
        Ok(revocation)
    }

    /// Replace the identity's key agreement key without revoking a device here: the revocation was made elsewhere.
    /// `revoked` are the devices it is not given to, each with its `revoked_at` ([`Identity::replace_key_agreement`]).
    ///
    /// Spec: §7.3 "After a device is revoked", P§12.5 "A new key agreement key" (2.0, spec-gap 236).
    pub async fn replace_key_agreement(&mut self, revoked: &[(String, i64)]) -> Result<()> {
        self.id.replace_key_agreement(revoked, now_s())?;
        self.key_agreement_changed().await
    }

    /// Take `new`, a key agreement key another device of our identity made and passed on
    /// ([`Identity::adopt_key_agreement`]). When it becomes the current one the presence keys change with it. When the
    /// current one was made without knowing of a device another one revoked ([`KeyAgreement::is_due`]) and we hold the
    /// identity key, it is replaced once more. Either way a change is said by [`AgentEvent::KeyAgreementChanged`].
    ///
    /// Spec: M§12.4 "Receiving", "Two devices that revoke at once" (2.0, spec-gap 251); P§12.5 (2.0, spec-gap 236).
    pub async fn adopt_key_agreement(&mut self, new: KeyAgreement) -> Result<Adopted> {
        let (now, before) = (now_s(), self.id.key_agreement.clone());
        let adopted = self.id.adopt_key_agreement(new, &self.resolver, now)?;
        let due = self.id.controller.is_some() && self.id.key_agreement.as_ref().is_some_and(|k| k.is_due(now));
        if due {
            self.id.replace_key_agreement(&[], now)?;
        }
        self.core.hold_earlier_secrets(self.id.key_agreement.iter().flat_map(|k| k.retired.clone()));
        if due || adopted == Adopted::Current {
            self.key_agreement_changed().await?;
        } else if let Some(ka) = self.id.key_agreement.as_ref().filter(|k| before.as_ref() != Some(k)) {
            self.events.push(AgentEvent::KeyAgreementChanged { delegation: ka.delegation.clone() });
        }
        Ok(adopted)
    }

    /// The identity's key agreement key as this device holds it, for a host that gives it to another of the identity's
    /// devices, over a channel none of [`KeyAgreement::withheld`] can read.
    pub fn key_agreement(&self) -> Option<&KeyAgreement> {
        self.id.key_agreement.as_ref()
    }

    /// The tag each sealed audience had under an earlier key agreement key → its tag now ([`Core::replaced_audience_tags`]).
    /// Spec: P§12.5 "A new key agreement key" (2.0, spec-gap 236).
    pub fn replaced_audience_tags(&self) -> std::collections::BTreeMap<String, String> {
        self.core.replaced_audience_tags()
    }

    /// Give the key agreement key the identity directory holds now to the engine: the presence keys change with it.
    async fn key_agreement_changed(&mut self) -> Result<()> {
        let Some(ka) = self.id.key_agreement.clone() else { return Ok(()) };
        // one still unsent keeps the state from before it
        let before = self.change_unsent.clone().unwrap_or_else(|| self.core.contacts().presence_secret);
        let out = self.core.set_key_agreement(ka.secret, now_s())?;
        self.change_unsent = Some(before);
        self.events.push(AgentEvent::KeyAgreementChanged { delegation: ka.delegation });
        self.dispatch(out).await
    }

    /// The grants that follow a change of the presence keys have gone out: the state is kept as changed.
    fn change_sent(&mut self) {
        if !self.core.unsent_grants().is_empty() || self.change_unsent.is_none() || self.core.presence_change_waits() || self.redial.is_some() || !self.held.is_empty() {
            return;
        }
        self.change_unsent = None;
        if let Err(e) = self.save_contacts() {
            tracing::warn!("the first-contact state could not be written: {e}");
        }
    }

    /// The held grants from `target` to present when watching its presence (`subscribe` `claims`). Spec: P§6.
    pub fn presence_claims(&self, target: &str) -> Vec<serde_json::Value> {
        self.core.presence_claims(target, now_s())
    }

    /// Whether `device` presented a delegation granting `capability` (Recording Profile C§6).
    pub fn peer_has_capability(&self, device: &str, capability: &str) -> bool {
        self.core.peer_has_capability(device, capability, crate::now_s())
    }

    /// Whether the invites from now on present the signed grants held in `claims`: presented, unless a host says
    /// otherwise ([`dsip_endpoint::GrantClaims`]). [`Agent::presence_claims`] are not affected.
    ///
    /// Spec: §19.4, W§5.1 "Whose call" (2.0, spec-gap 242).
    pub fn set_grant_claims(&mut self, claims: dsip_endpoint::GrantClaims) {
        self.core.set_grant_claims(claims);
    }

    /// How long the invites from now on are valid, seconds ([`dsip_endpoint::Core::set_invite_validity`]).
    pub fn set_invite_validity(&mut self, seconds: i64) {
        self.core.set_invite_validity(seconds);
    }

    /// This side's recording declaration from now on (Recording Profile C§3).
    pub fn set_recording(&mut self, declaration: Option<serde_json::Value>) {
        self.core.set_recording(declaration);
    }

    /// Sign and send one of this device's presence records (a `Publisher` payload), sealed when its scope is
    /// ([`AgentConfig::presence`]). Returns the frame. Spec: P§3, P§12.2.
    pub async fn send_presence(&mut self, payload: serde_json::Value, ttl: i64) -> Result<String> {
        let frame = self.core.sign_presence(payload, now_s(), ttl)?;
        self.send_home(&dsip_core::envelope::Envelope::from_frame(&frame)?).await?;
        Ok(frame)
    }

    /// The key `kid` of `subject`'s presence records: ours derived, a grantor's from its grants (P§12.4).
    pub fn presence_key(&self, subject: &str, kid: &str) -> Option<[u8; 32]> {
        self.core.presence_key(subject, kid)
    }

    /// Whether this device seals its records for `audience` (`None`: the records with no audience). Spec: P§12.6.
    pub fn presence_sealed(&self, audience: Option<&str>) -> bool {
        self.core.presence_sealed(audience)
    }

    /// The wire tag of the audience our identity labels `label` (P§12.1).
    pub fn audience_tag(&self, label: &str) -> String {
        audience_tag(&self.id, label)
    }

    /// A verified record of our own identity, from our own watch: a sibling's higher epoch is adopted and the grants
    /// that carry it are re-granted (P§12.5).
    pub async fn own_record(&mut self, record: &serde_json::Value) -> Result<()> {
        let out = self.core.own_record(record, now_s())?;
        self.dispatch(out).await
    }

    /// Place a call through the call glue; returns the new session id. With media, the invite goes once the host
    /// answers the [`MediaRequest::Offer`]. When the callee's key agreement key was not found and `invite` does not say
    /// that the user chose clear for this call, nothing is sent and no media asked for: the error is
    /// [`dsip_endpoint::Error::KeyNotFound`] (§10.4; 2.0, spec-gap 257).
    pub async fn place(&mut self, to: &str, invite: Invite) -> Result<String> {
        let Some(calls) = self.calls.as_mut() else { return Err(crate::Error::NoCalls) };
        let (sid, out) = calls.place(&mut self.core, to, invite, now_s())?;
        self.act(out).await?;
        Ok(sid)
    }

    /// Place a call through the relay at `relay_url`, the one the callee's hint names (§8.1: the hints tier says where
    /// to try; it is not authority): this device binds there on a connection of its own, shared by every call placed
    /// through it, and the session's envelopes go over it. Our own relay's URL, or a relay that does not bind us within
    /// [`PEER_BIND_S`], places it as [`Agent::place`] does.
    pub async fn place_via(&mut self, to: &str, invite: Invite, relay_url: &str) -> Result<String> {
        // §10.4 (2.0, spec-gap 257): a call that is not placed says nothing to anybody, their relay included
        self.core.may_place(to, &invite, now_s())?;
        if relay_url != self.cfg.relay_url {
            if let Err(e) = self.peer(relay_url).await {
                tracing::warn!("their relay {relay_url} did not bind us ({e}); calling through our own relay");
            }
        }
        let routed = self.peers.contains_key(relay_url);
        let Some(calls) = self.calls.as_mut() else { return Err(crate::Error::NoCalls) };
        let (sid, out) = calls.place(&mut self.core, to, invite, now_s())?;
        if routed {
            tracing::info!("call {sid} to {to} through their relay {relay_url}");
            self.routes.insert(sid.clone(), (relay_url.to_string(), now_s(), false));
            // §12.2: this session's invite goes through their relay, whose transport.* errors about it count
            let did = self.peers[relay_url].relay.did.clone();
            self.core.endpoint_mut().set_session_relay(&sid, &did);
        }
        self.act(out).await?;
        Ok(sid)
    }

    /// Sign an application-built payload without sending it (a `subscribe` for another relay, [`Agent::send_frame`]).
    pub fn sign(&mut self, payload: serde_json::Value, ttl: i64) -> Result<String> {
        Ok(self.core.sign_payload(payload, now_s(), ttl)?)
    }

    /// Bind at the relay at `url` unless bound there (our own relay's URL is ours), and return its DID: what a payload
    /// addressed to it names in `to`. Spec: §13.2, §9.3.
    pub async fn relay_at(&mut self, url: &str) -> Result<String> {
        if url == self.cfg.relay_url {
            return Ok(self.conn.relay.did.clone());
        }
        self.peer(url).await?;
        Ok(self.peers[url].relay.did.clone())
    }

    /// Send a signed frame to the relay at `via` — bound there first ([`Agent::place_via`]'s connection, shared with
    /// the calls through it) — or, with `None` or our own relay's URL, to ours. Returns the DID of the relay it went
    /// to. A connection made for it closes once nothing uses it, unless kept ([`Agent::keep_peer`]).
    /// Spec: §9.3 (spec-gap 143: a subscription at the relay that answers for the target), §8.1.
    pub async fn send_frame(&mut self, frame: &str, via: Option<&str>) -> Result<String> {
        let env = dsip_core::envelope::Envelope::from_frame(frame)?;
        match via.filter(|u| *u != self.cfg.relay_url) {
            Some(url) => {
                self.peer(url).await?;
                let c = self.peers.get_mut(url).expect("bound above");
                c.send(&env).await?;
                Ok(c.relay.did.clone())
            }
            None => {
                self.send_home(&env).await?;
                Ok(self.conn.relay.did.clone())
            }
        }
    }

    /// Send `payload`, a request to our own relay that the engine does not make (a profile's, such as `wake-register`,
    /// W§4.2), signed as our device with its delegation; its answer comes back as [`AgentEvent::Reply`] rather than to
    /// the engine. Returns the request's id. `payload` keeps its own `id`, `issued_at` and `expires_at` when it has them.
    /// Spec: §13.2 (a request on the binding), W§4.2.
    pub async fn request(&mut self, payload: serde_json::Value, ttl: i64) -> Result<String> {
        let frame = self.sign(payload, ttl)?;
        let env = dsip_core::envelope::Envelope::from_frame(&frame)?;
        let id = payload_of(&env).and_then(|p| p["id"].as_str().map(String::from)).unwrap_or_default();
        self.awaiting.insert(id.clone());
        if let Err(e) = self.send_home(&env).await {
            self.awaiting.remove(&id);
            return Err(e);
        }
        Ok(id)
    }

    /// Verify and read `frame`, our relay's answer to request `id` ([`AgentEvent::Reply`]): `wake-accepted`, or a core
    /// `error`. Spec: W§4.2, §10.2.
    pub fn read_reply(&self, id: &str, frame: &str) -> std::result::Result<crate::wake::Answer, crate::wake::WakeError> {
        crate::wake::read_reply(&self.conn.relay.did, &self.resolver, frame, id, now_s())
    }

    /// Stop waiting for the answer to request `id` (the host gave up on it).
    pub fn forget_request(&mut self, id: &str) {
        self.awaiting.remove(id);
    }

    /// `frame` from our relay, when it answers a request sent with [`Agent::request`]: the event to give the host.
    fn reply_to_request(&mut self, frame: &str) -> Option<AgentEvent> {
        if self.awaiting.is_empty() {
            return None;
        }
        let env = dsip_core::envelope::Envelope::from_frame(frame).ok()?;
        let p = payload_of(&env)?;
        let id = p["in_reply_to"].as_str()?;
        self.awaiting.remove(id).then(|| AgentEvent::Reply { in_reply_to: id.to_string(), frame: frame.to_string() })
    }

    /// Keep our connection to the relay at `url` open while no call uses it (`true`: a presence watch there), or let it
    /// close once none does (`false`). A kept connection that drops is not redialled: it leaves
    /// [`Agent::peer_relays`], and the host sends there again to bind anew.
    pub fn keep_peer(&mut self, url: &str, keep: bool) {
        if keep {
            self.kept.insert(url.to_string());
        } else {
            self.kept.remove(url);
        }
    }

    /// The other relays this device is bound at, for calls or kept ([`Agent::keep_peer`]), by URL.
    pub fn peer_relays(&self) -> Vec<String> {
        let mut v: Vec<String> = self.peers.keys().cloned().collect();
        v.sort();
        v
    }

    /// The URL of the relay `session`'s envelopes go through, when it is not our own.
    pub fn route_of(&self, session: &str) -> Option<&str> {
        self.routes.get(session).map(|(u, _, _)| u.as_str())
    }

    /// Bind to the relay at `url`, unless bound there.
    async fn peer(&mut self, url: &str) -> Result<()> {
        if self.peers.contains_key(url) {
            return Ok(());
        }
        let mut params = Self::params(&self.id, &self.cfg, &self.supported, self.core.presented_revocations(now_s()));
        params.url = url.to_string();
        let mut seen = SeenIds::default();
        let stream = self.cfg.peer_dialer.as_ref().and_then(|d| d.dial(url));
        let bind = async {
            match stream {
                Some(s) => Connection::over(s.await?, &params, &self.resolver, &mut seen).await,
                None => Connection::connect(&params, &self.resolver, &mut seen).await,
            }
        };
        let conn = tokio::time::timeout(Duration::from_secs(PEER_BIND_S), bind)
            .await
            .map_err(|_| crate::Error::Io(std::io::Error::new(std::io::ErrorKind::TimedOut, format!("{url} did not bind in {PEER_BIND_S} s"))))??;
        tracing::info!("bound at their relay {url} ({})", conn.relay.did);
        self.peers.insert(url.to_string(), conn);
        Ok(())
    }

    /// Forget the routes of sessions that ended, and close the connections no call uses any more.
    async fn prune_routes(&mut self) {
        let now = now_s();
        let ep = self.core.endpoint();
        self.routes.retain(|sid, (_, since, seen)| match ep.session(sid) {
            Some(s) => {
                *seen = true;
                s.state != SessionState::Ended
            }
            // gone: ended and forgotten, or never made (an invite that waited for an offer that never came)
            None => !*seen && now - *since < ROUTE_GRACE_S,
        });
        let used: std::collections::HashSet<String> = self.routes.values().map(|(u, _, _)| u.clone()).collect();
        let idle: Vec<String> = self.peers.keys().filter(|u| !used.contains(*u) && !self.kept.contains(*u)).cloned().collect();
        for url in idle {
            if let Some(mut c) = self.peers.remove(&url) {
                tracing::info!("closing our connection to their relay {url}: no call uses it");
                c.close(tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode::Normal, "done").await;
            }
        }
    }

    /// Do what the application asks of a call, through the call glue.
    pub async fn call(&mut self, cmd: CallCommand) -> Result<()> {
        let Some(calls) = self.calls.as_mut() else { return Err(crate::Error::NoCalls) };
        let out = calls.command(&mut self.core, cmd, now_s())?;
        self.act(out).await
    }

    /// Hand the call glue the result of a [`MediaRequest`], or a local ICE candidate.
    pub async fn media(&mut self, result: MediaResult) -> Result<()> {
        let Some(calls) = self.calls.as_mut() else { return Err(crate::Error::NoCalls) };
        let out = calls.media(&mut self.core, result, now_s())?;
        self.act(out).await
    }

    /// Drive a local event through the core and act on its output.
    pub async fn local(&mut self, ev: LocalEvent) -> Result<()> {
        self.command(Command::Engine(ev)).await
    }

    /// Drive a host request through the core and act on its output.
    pub async fn command(&mut self, cmd: Command) -> Result<()> {
        let out = self.core.command(cmd, now_s())?;
        self.dispatch(out).await
    }

    /// Advance the engine clock to wall time (fires due timers) and act on emissions.
    pub async fn tick_and_handle(&mut self) -> Result<()> {
        let out = self.core.tick(now_s())?;
        self.dispatch(out).await
    }

    /// Act on the core's output, through the call glue when it runs.
    async fn dispatch(&mut self, out: Vec<CoreEvent>) -> Result<()> {
        self.keep();
        let out = match self.calls.as_mut() {
            Some(calls) => calls.observe(&mut self.core, out, now_s())?,
            None => out.into_iter().map(CallOut::Core).collect(),
        };
        self.act(out).await?;
        self.change_sent();
        Ok(())
    }

    async fn act(&mut self, out: Vec<CallOut>) -> Result<()> {
        for o in out {
            let e = match o {
                CallOut::Core(e) => e,
                CallOut::Media(m) => {
                    self.events.push(AgentEvent::Media(m));
                    continue;
                }
                CallOut::Call(c) => {
                    self.events.push(AgentEvent::Call(c));
                    continue;
                }
            };
            match e {
                CoreEvent::Send { frame, msg_type, session, to } => {
                    let env = dsip_core::envelope::Envelope::from_frame(&frame)?;
                    // a session placed through another relay goes over our connection there (§8.1)
                    let via = self.routes.get(&session).map(|(u, _, _)| u.clone()).filter(|u| self.peers.contains_key(u));
                    // told before it is sent: a grant is issued once (P§12.5), and with no connection just now the
                    // host still has it to deliver at the grantee's mailbox
                    if msg_type == "grant" {
                        let grant = format!("{}.{}.{}", env.protected, env.payload, env.signature);
                        self.events.push(AgentEvent::GrantIssued { to: to.clone(), grant });
                    }
                    match via {
                        Some(url) => self.send_via(&url, &env).await,
                        None => self.send_home(&env).await?,
                    }
                    self.events.push(AgentEvent::Sent { msg_type, session, to });
                }
                CoreEvent::Emission(em) => self.events.push(AgentEvent::Emission(em)),
                CoreEvent::Received { message, identity, display_name, payload, refused } => {
                    if payload["type"] == "error" && payload["reason"] == "transport.replaced" && identity == self.conn.relay.did {
                        self.replaced = true; // §13.2: our relay is about to close this connection
                    }
                    self.events.push(AgentEvent::Received { message, identity, display_name, payload, refused })
                }
                CoreEvent::Rejected { code, detail } => self.events.push(AgentEvent::Rejected(code, detail)),
                CoreEvent::Bodies { session, sealed } => self.events.push(AgentEvent::Bodies { session, sealed }),
                CoreEvent::MediaKeys { session, offer_id, answer_id, pq_offer, pq_answer } => {
                    let octets = |pq: Option<String>| pq.and_then(|pq| dsip_webrtc_binding::pq::octets(&pq.into()));
                    let contributions = octets(pq_offer).zip(octets(pq_answer));
                    self.events.push(AgentEvent::MediaKeys(MediaKeys { session, offer_id, answer_id, contributions }));
                }
                CoreEvent::Resolve { did } => {
                    // Fetched off the loop; the outcome comes back through `next`.
                    let (r, tx) = (Arc::clone(&self.did_resolver), self.resolved_tx.clone());
                    tokio::spawn(async move {
                        let result = r.resolve(&did).await;
                        if let Err(e) = &result {
                            tracing::warn!("resolving {did}: {e}");
                        }
                        let _ = tx.send((did, result));
                    });
                }
            }
        }
        Ok(())
    }

    /// A handle that makes [`Agent::next`] return what it holds, even nothing, so the host can act (a command from
    /// another task, a media event). A wake before `next` is waiting is kept for it. Waking is how a host interrupts
    /// `next` without cancelling it mid-step, as dropping it in a `select!` could.
    pub fn waker(&self) -> Arc<tokio::sync::Notify> {
        Arc::clone(&self.wake)
    }

    /// A handle by which the host says it is closing the agent: a lost connection is redialled for as long as the
    /// relay is away (§13.2), and not once the host is closing. [`Agent::next`] then returns [`crate::Error::Closing`]
    /// instead of waiting for the relay.
    pub fn closer(&self) -> Closer {
        Closer { stop: Arc::clone(&self.stop), wake: Arc::clone(&self.wake) }
    }

    /// A handle by which the host says the network is back ([`Hurry::now`]): a redial that is waiting out its
    /// backoff dials at once.
    pub fn hurry(&self) -> Hurry {
        Hurry { now: Arc::clone(&self.hurry) }
    }

    /// Wait for the next thing to happen (inbound frame, timer, connection loss, or a [`Agent::waker`] wake) and
    /// return the accumulated application events.
    ///
    /// A lost connection to our relay is redialled with backoff (§13.2) by a task of its own, and `next` goes on
    /// meanwhile: the engine's timers fire, wakes return and the host's requests are taken, so a call can end, by its
    /// timers or by the user, while the relay is away. [`AgentEvent::Reconnected`] says the connection is back.
    ///
    /// Impl: what is to be sent to our relay meanwhile is held, at most [`HELD_MAX`] messages (the oldest go first),
    /// and sent in order on the new connection, except what has passed its `expires_at` by then (§10.3). §13.2 says
    /// sessions are unaffected by a reconnect and no more; a `bye` that arrives late still ends the far side sooner
    /// than its media timing out.
    pub async fn next(&mut self) -> Result<Vec<AgentEvent>> {
        let mut stop = self.stop.subscribe();
        loop {
            // §7.4 "Lifetime": a delegation due for renewal is renewed before the next thing is signed with it
            self.check_delegation(now_s());
            if self.hello_due {
                self.hello_again().await;
            }
            if !self.routes.is_empty() || !self.peers.is_empty() {
                self.prune_routes().await;
            }
            if !self.events.is_empty() {
                return Ok(std::mem::take(&mut self.events));
            }
            if self.replaced_closed {
                return Err(crate::Error::Replaced { relay: self.conn.relay.did.clone() });
            }
            // at most an hour, so that the delegation is looked at again ([`Agent::check_delegation`])
            let wait = self.core.next_deadline().map(|d| (d - now_s()).clamp(0, 3600) as u64).unwrap_or(3600);
            tokio::select! {
                // Impl: a host that is closing does not wait for a relay that is away
                _ = async { let _ = stop.wait_for(|closing| *closing).await; }, if self.redial.is_some() => return Err(crate::Error::Closing),
                back = Self::redialled(&mut self.redial), if self.redial.is_some() => {
                    self.redial = None;
                    match back {
                        Some((conn, attempts)) => {
                            self.conn = conn;
                            self.core.set_authority(Some(self.conn.relay.did.clone()));
                            self.revocations_again().await;
                            self.events.push(AgentEvent::Reconnected { attempts });
                            self.send_held().await;
                        }
                        // the task ends without a connection only when the host is closing
                        None => return Err(crate::Error::Closing),
                    }
                }
                frame = self.conn.recv(), if self.redial.is_none() => match frame {
                    Ok(Some(text)) => {
                        let home = self.cfg.relay_url.clone();
                        match self.hello_answer(&home, &text) {
                            Some(true) => {}
                            // §20.5: an answer that does not verify, or a refusal: the binding is made anew
                            Some(false) => self.lost(),
                            None => match self.reply_to_request(&text) {
                                Some(reply) => self.events.push(reply),
                                None => {
                                    let out = self.core.inbound(&text, now_s())?;
                                    self.dispatch(out).await?;
                                }
                            },
                        }
                    }
                    // §13.2: a connection the relay replaced is not reconnected; that would replace the other one
                    Ok(None) | Err(_) if self.replaced => {
                        self.replaced_closed = true;
                        continue;
                    }
                    Ok(None) => self.lost(),
                    Err(e) => {
                        tracing::warn!("connection error: {e}");
                        self.lost();
                    }
                },
                (url, frame) = Self::peer_recv(&mut self.peers), if !self.peers.is_empty() => match frame {
                    Ok(Some(text)) => match self.hello_answer(&url, &text) {
                        Some(true) => {}
                        Some(false) => {
                            self.peers.remove(&url);
                            self.routes.retain(|_, (u, _, _)| *u != url);
                        }
                        None => {
                            let out = self.core.inbound(&text, now_s())?;
                            self.dispatch(out).await?;
                        }
                    },
                    // a connection to another relay is not redialled: its calls go on, or end, by their timers
                    Ok(None) | Err(_) => {
                        tracing::info!("their relay {url} closed our connection");
                        self.peers.remove(&url);
                        self.routes.retain(|_, (u, _, _)| *u != url);
                    }
                },
                Some((did, result)) = self.resolved_rx.recv() => {
                    if let Ok(doc) = &result {
                        self.resolver.insert(doc.clone()); // held for reconnects too (relay hello)
                    }
                    let out = self.core.resolved(&did, result, now_s())?;
                    self.dispatch(out).await?;
                }
                _ = tokio::time::sleep(Duration::from_secs(wait.max(1))) => {}
                // a host that wakes it more often than a timer is due (a phone publishing presence: every second)
                // would otherwise keep that timer from ever firing: the clock is advanced before the wake returns
                _ = self.wake.notified() => {
                    self.tick_and_handle().await?;
                    return Ok(std::mem::take(&mut self.events));
                }
            }
            self.tick_and_handle().await?;
        }
    }

    /// The next frame from any connection to another relay, with its URL.
    async fn peer_recv(peers: &mut std::collections::HashMap<String, Connection>) -> (String, Result<Option<String>>) {
        let recvs = peers.iter_mut().map(|(u, c)| Box::pin(async move { (u.clone(), c.recv().await) }));
        futures_util::future::select_all(recvs).await.0
    }

    /// Send `env` on the connection to our relay. One that fails is a connection lost, as when receiving on it: the
    /// agent redials (§13.2) and sends it on the new connection ([`Agent::next`]), rather than failing the host's whole
    /// loop. A host whose connection the system closed while it slept (a phone, locked) found out only by sending, and
    /// stopped. While the connection is lost, `env` is held for the new one.
    async fn send_home(&mut self, env: &dsip_core::envelope::Envelope) -> Result<()> {
        if self.redial.is_none() {
            match self.conn.send(env).await {
                Ok(()) => {
                    self.sent(env);
                    return Ok(());
                }
                // §13.2: a connection the relay replaced is not reconnected
                Err(e) if self.replaced => return Err(e),
                Err(e) => {
                    tracing::warn!("connection error sending: {e}; reconnecting");
                    self.lost();
                }
            }
        }
        if self.held.len() == HELD_MAX {
            tracing::warn!("{HELD_MAX} messages held for a relay that is away: the oldest is dropped");
            self.held.pop_front();
        }
        self.held.push_back(env.clone());
        Ok(())
    }

    /// `env` has gone out: when it is a grant that carries the keys of a new key agreement key, that is kept (P§12.5).
    fn sent(&mut self, env: &dsip_core::envelope::Envelope) {
        if self.change_unsent.is_none() {
            return;
        }
        let id = payload_of(env).filter(|p| p["type"] == "grant").and_then(|p| p["id"].as_str().map(String::from));
        if let Some(id) = id {
            self.grant_delivered(&id);
        }
    }

    /// The grant `id` ([`AgentEvent::GrantIssued`]) reached its grantee, or the grantee's mailbox, by the host's hand:
    /// the next grant to that grantee follows it, also when our relay was away and never took it.
    ///
    /// Spec: §19.4, P§12.5 (2.0, spec-gap 236).
    pub fn grant_delivered(&mut self, id: &str) {
        let before = self.core.unsent_grants().len();
        self.core.grant_sent(id);
        if self.core.unsent_grants().len() != before {
            if let Err(e) = self.save_contacts() {
                tracing::warn!("the first-contact state could not be written: {e}");
            }
        }
    }

    /// The connection to our relay is lost: redial it, unless that is under way.
    fn lost(&mut self) {
        self.hello_sent.remove(&self.cfg.relay_url); // the redial's own hello binds anew
        if self.redial.is_none() {
            self.redial = Some(self.redial());
        }
    }

    /// Send what was held while the connection was lost, in order, leaving out what has expired since (§10.3). If the
    /// new connection is lost in turn, the rest stays held.
    async fn send_held(&mut self) {
        let now = now_s();
        while let Some(env) = self.held.pop_front() {
            let p = payload_of(&env).unwrap_or_default();
            if p["expires_at"].as_i64().is_some_and(|at| at <= now) {
                continue;
            }
            if let Err(e) = self.conn.send(&env).await {
                tracing::warn!("connection error sending: {e}; reconnecting");
                self.held.push_front(env);
                self.lost();
                return;
            }
            self.sent(&env);
        }
        // P§12.5 (2.0, spec-gap 236): the grants that carry the keys of a new key agreement key waited too long: they
        // are made again, with the next epoch
        if self.change_unsent.is_some() && !self.core.unsent_grants().is_empty() {
            match self.core.repeat_presence_change(now) {
                Ok(out) => {
                    if let Err(e) = Box::pin(self.dispatch(out)).await {
                        tracing::warn!("following the grants again: {e}");
                    }
                }
                Err(e) => tracing::warn!("following the grants again: {e}"),
            }
        }
        self.change_sent();
    }

    /// The new connection and how many attempts it took, once the redial task has one; `None` when the task ended
    /// without (the host is closing).
    async fn redialled(redial: &mut Option<Redial>) -> Option<(Connection, u32)> {
        match redial {
            Some(task) => task.await.ok().flatten(),
            None => std::future::pending().await,
        }
    }

    /// Send `env` on our connection to another relay, `url`. One that fails is closed, as when receiving on it: not
    /// redialled, the message lost, and the session it was for goes on or ends by its timers.
    async fn send_via(&mut self, url: &str, env: &dsip_core::envelope::Envelope) {
        let Some(c) = self.peers.get_mut(url) else { return };
        if let Err(e) = c.send(env).await {
            tracing::info!("their relay {url}: sending failed ({e}); the connection is closed");
            self.peers.remove(url);
            self.routes.retain(|_, (u, _, _)| u != url);
        }
    }

    /// Start redialling our relay: §13.2's exponential backoff with jitter and a fresh `hello` each time; sessions are
    /// unaffected. The task ends with the connection, or with nothing once the host is closing (or the agent is gone).
    fn redial(&self) -> Redial {
        let (device, identity, delegation) = (self.id.device.clone(), self.id.meta.identity.clone(), self.id.delegation.clone());
        // §7.4 "Presented alongside" (2.0, spec-gap 232): each redial's `hello` presents the identity's revocations
        let revocations = self.core.presented_revocations(now_s());
        let (url, tls, dialer) = (self.cfg.relay_url.clone(), self.cfg.tls.clone(), self.cfg.dialer.clone());
        // the documents held now (the relay's, from its first `hello`)
        let (supported, resolver) = (self.supported.clone(), self.resolver.clone());
        let mut stop = self.stop.subscribe();
        let hurry = Arc::clone(&self.hurry);
        tokio::spawn(async move {
            let (mut delay, factor, max) = BACKOFF;
            let mut attempts = 0u32;
            let mut seen = SeenIds::default();
            // whether the host said the network is back: no wait before the next dial
            let mut hurried = false;
            loop {
                attempts += 1;
                let jitter = match hurried {
                    true => Duration::ZERO,
                    false => Duration::from_millis((now_s() as u64 * 7919 + attempts as u64 * 104_729) % (delay * 1000)),
                };
                hurried = false;
                let dial = async {
                    tokio::time::sleep(jitter).await;
                    let params = ConnectParams {
                        url: url.clone(),
                        tls: tls.clone(),
                        device: &device,
                        on_behalf_of: Some(identity.clone()),
                        delegations: vec![delegation.clone()],
                        revocations: revocations.clone(),
                        supported: supported.clone(),
                    };
                    Connection::dial(dialer.as_deref(), &params, &resolver, &mut seen).await
                };
                // Impl: a host that is closing waits on neither the backoff nor a dial that may never be answered
                // Impl: §13.2's backoff (SHOULD) spaces the dials of an endpoint that cannot know when its relay can be
                // reached again. A host that knows (its system took the network away and has given it back) says so,
                // and the wait, or a dial begun when there was no network, is left for a dial now, the backoff begun
                // again; what the relay sees is one `hello`, as after any loss.
                let dialled = tokio::select! {
                    biased;
                    _ = async { let _ = stop.wait_for(|closing| *closing).await; } => return None,
                    _ = hurry.notified() => {
                        (delay, hurried) = (BACKOFF.0, true);
                        attempts -= 1;
                        continue;
                    }
                    dialled = dial => dialled,
                };
                match dialled {
                    Ok(c) => return Some((c, attempts)),
                    Err(e) => {
                        tracing::warn!("reconnect attempt {attempts} failed: {e}");
                        delay = (delay * factor as u64).min(max);
                    }
                }
            }
        })
    }
}

/// The task that redials our relay.
type Redial = tokio::task::JoinHandle<Option<(Connection, u32)>>;

/// How many messages are held for our relay while the connection to it is lost.
pub const HELD_MAX: usize = 64;

/// The host's word that it is closing an [`Agent`] ([`Agent::closer`]).
///
/// Spec: none (infrastructure)
#[derive(Clone)]
pub struct Closer {
    stop: Arc<tokio::sync::watch::Sender<bool>>,
    wake: Arc<tokio::sync::Notify>,
}

/// The host's word that the network is back ([`Agent::hurry`]).
///
/// Spec: §13.2 (reconnection; the backoff is a SHOULD)
#[derive(Clone)]
pub struct Hurry {
    now: Arc<tokio::sync::Notify>,
}

impl Hurry {
    /// The network is back: a lost connection to our relay that is being redialled is dialled now, without the rest
    /// of its backoff, which begins again. Nothing happens to a connection that is up; said then, it is kept for the
    /// next loss, whose first dial does not wait.
    pub fn now(&self) {
        self.now.notify_one();
    }
}

impl Closer {
    /// The agent is closing: [`Agent::next`] returns, with [`crate::Error::Closing`] if it was redialling a lost
    /// connection, and so does whatever sends on one. The connection the agent has is left as it is, for
    /// [`Agent::close`].
    pub fn close(&self) {
        self.stop.send_replace(true);
        self.wake.notify_one();
    }
}

/// The decoded payload of an envelope, unverified: only to match a reply to its request.
fn payload_of(env: &dsip_core::envelope::Envelope) -> Option<serde_json::Value> {
    serde_json::from_slice(&dsip_core::b64::decode(&env.payload)?).ok()
}
