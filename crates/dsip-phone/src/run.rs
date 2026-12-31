//! The phone's task: it owns the agent and the media legs, takes commands from the handles, and tells each call's
//! handle where its call is.
//!
//! Spec: §12.4 (states read from the endpoint's sessions), §12.11 (hanging up: cancel, decline or bye by state),
//! §16.3 and §12.12 (SDP and candidates for the call glue), §14.1 (sending starts when the call glue says so).

use std::collections::{HashMap, VecDeque};

use tokio::sync::{mpsc, watch};

use dsip_endpoint::{CallCommand, MediaRequest};
use dsip_session::{Emission, Role, SessionState, UiEvent};
use dsip_transport::agent::{Agent, AgentEvent};

use crate::presence::Presence;
use crate::{AddedMedia, Call, CallState, Cmd, IncomingCall, IssuedGrant, Line, Media, OfferedMedia, Result};

/// One call the handles follow.
struct Track {
    state: watch::Sender<CallState>,
    error: std::sync::Arc<std::sync::Mutex<Option<String>>>,
    #[cfg_attr(not(feature = "media"), allow(dead_code))] // only a native leg hears anything
    heard: std::sync::Arc<std::sync::atomic::AtomicBool>,
    /// The leg's keys are installed ([`crate::Call::connected`]).
    #[cfg_attr(not(feature = "media"), allow(dead_code))]
    connected: watch::Sender<bool>,
    #[cfg_attr(not(feature = "media"), allow(dead_code))]
    video: std::sync::Arc<std::sync::atomic::AtomicBool>,
    /// B§7.1: the leg's SRTP keys were derived with both sides' sealed contributions.
    #[cfg_attr(not(feature = "media"), allow(dead_code))]
    pq: std::sync::Arc<std::sync::atomic::AtomicBool>,
    /// What the leg's DTLS handshake negotiated, once its SRTP keys are installed ([`crate::Call::media_security`]).
    #[cfg_attr(not(feature = "media"), allow(dead_code))]
    security: std::sync::Arc<std::sync::Mutex<Option<crate::MediaSecurity>>>,
    /// This side's own video goes out ([`crate::Call::sends_video`]).
    #[cfg_attr(not(feature = "media"), allow(dead_code))]
    camera: std::sync::Arc<std::sync::atomic::AtomicBool>,
    /// What the far end asks to add, waiting for the person ([`crate::Call::added_media`]).
    added: watch::Sender<Vec<OfferedMedia>>,
    /// Who holds the call ([`crate::Call::hold_state`]).
    held: watch::Sender<crate::HoldState>,
    /// Whether what is sent for the call is sealed ([`crate::Call::bodies_sealed`]).
    bodies: watch::Sender<Option<bool>>,
    /// Where this side's asking for video is ([`crate::VideoAsk`], as its number).
    asked: std::sync::Arc<std::sync::atomic::AtomicU8>,
    /// Our update lost to theirs, sent at the same moment (§12.8 rule 3): the video it asked for is still wanted.
    #[cfg_attr(not(feature = "media"), allow(dead_code))]
    again: bool,
}

pub(crate) struct Runner {
    agent: Agent,
    cmds: mpsc::UnboundedReceiver<Cmd>,
    line: Line,
    incoming: mpsc::UnboundedSender<IncomingCall>,
    issued: mpsc::UnboundedSender<IssuedGrant>,
    /// The delegation this device presents, for [`crate::Phone::delegation`].
    delegation: watch::Sender<dsip_core::envelope::Envelope>,
    /// The identity's key agreement key, for [`crate::Phone::key_agreement`].
    key_agreement: watch::Sender<Option<dsip_transport::identity::KeyAgreement>>,
    /// The grants held, for [`crate::Phone::held_grants`], and the ids of those last said.
    held: watch::Sender<Vec<(String, String)>>,
    held_ids: Vec<String>,
    /// The grants withdrawn, for [`crate::Phone::revoked_grants`].
    withdrawn: watch::Sender<Vec<(String, i64)>>,
    calls: HashMap<String, Track>,
    /// What to do with media the far end adds ([`crate::PhoneBuilder::added_media`]).
    on_added: AddedMedia,
    presence: Presence,
    /// Requests to our relay waiting on its answer, by id (W§4.2).
    requests: HashMap<String, tokio::sync::oneshot::Sender<Result<dsip_transport::wake::Answer>>>,
    /// Wakes the task once a second while presence needs the clock.
    ticker: Option<tokio::task::JoinHandle<()>>,
    #[cfg(feature = "media")]
    legs: legs::Legs,
}

impl Drop for Runner {
    fn drop(&mut self) {
        if let Some(t) = self.ticker.take() {
            t.abort();
        }
    }
}

/// What one batch of events said about calls, read before their states are.
#[derive(Default)]
struct Batch {
    /// The `reason` of messages, by session.
    reasons: HashMap<String, String>,
    /// The `answered_by` of answers, by session.
    answered_by: HashMap<String, String>,
    /// Sessions whose callee rings.
    ringing: Vec<String>,
    /// The engine's `Ended` and `Answered` emissions, which name no session.
    ended: VecDeque<String>,
    answered: VecDeque<String>,
}

/// Where the runner says what a host follows ([`crate::Phone`]'s receivers).
pub(crate) struct Followed {
    pub(crate) presence: watch::Sender<std::collections::BTreeMap<String, crate::Presence>>,
    pub(crate) ended: mpsc::UnboundedSender<crate::ShareEnded>,
    pub(crate) delegation: watch::Sender<dsip_core::envelope::Envelope>,
    pub(crate) key_agreement: watch::Sender<Option<dsip_transport::identity::KeyAgreement>>,
    pub(crate) held: watch::Sender<Vec<(String, String)>>,
    pub(crate) withdrawn: watch::Sender<Vec<(String, i64)>>,
}

impl Runner {
    pub(crate) fn new(agent: Agent, cmds: mpsc::UnboundedReceiver<Cmd>, line: Line, incoming: mpsc::UnboundedSender<IncomingCall>,
                      issued: mpsc::UnboundedSender<IssuedGrant>,
                      Followed { presence, ended, delegation, key_agreement, held, withdrawn }: Followed,
                      (media, turn, on_added): (Media, Option<dsip_transport::turn::TurnClient>, AddedMedia)) -> Runner {
        #[cfg(not(feature = "media"))]
        let _ = (media, turn);
        Runner {
            #[cfg(feature = "media")]
            legs: legs::Legs::new(media, turn, line.wake.clone(), on_added == AddedMedia::Exchange),
            agent,
            cmds,
            line,
            incoming,
            issued,
            delegation,
            key_agreement,
            held,
            held_ids: vec![],
            withdrawn,
            calls: HashMap::new(),
            on_added,
            presence: Presence::new(presence, ended),
            requests: HashMap::new(),
            ticker: None,
        }
    }

    /// Run until the phone is closed or its agent fails; whichever it is, every call has then ended for its handle and
    /// every media leg is closed.
    pub(crate) async fn run(mut self) -> Result<()> {
        let end = self.serve().await;
        self.end_all("transport.closed").await;
        end
    }

    async fn serve(&mut self) -> Result<()> {
        loop {
            let events = match self.agent.next().await {
                Ok(events) => events,
                // closed while the relay was away: there is no connection to close
                Err(dsip_transport::Error::Closing) => {
                    self.agent.save_contacts()?;
                    return Ok(());
                }
                Err(e) => return Err(e.into()),
            };
            self.observe(events).await?;
            loop {
                match self.cmds.try_recv() {
                    Ok(Cmd::Close) | Err(mpsc::error::TryRecvError::Disconnected) => {
                        let saved = self.agent.save_contacts();
                        self.agent.close().await;
                        return saved.map_err(Into::into);
                    }
                    Ok(cmd) => self.command(cmd).await?,
                    Err(mpsc::error::TryRecvError::Empty) => break,
                }
            }
            self.ask_again().await?;
            self.say_held_grants();
            self.say_revoked_grants();
            if self.presence.active() {
                self.presence.tick(&mut self.agent).await;
                if self.ticker.is_none() {
                    let wake = self.line.wake.clone();
                    self.ticker = Some(tokio::spawn(async move {
                        let mut every = tokio::time::interval(std::time::Duration::from_secs(1));
                        loop {
                            every.tick().await;
                            wake.notify_one();
                        }
                    }));
                }
            }
            #[cfg(feature = "media")]
            let (heard, keyed) = self.legs.events(&mut self.agent).await.unwrap_or_else(|e| {
                // a candidate that could not be handed on: the call's ICE goes with the others, or its timers end it
                tracing::warn!("media events: {e}");
                (vec![], vec![])
            });
            #[cfg(feature = "media")]
            for session in &heard {
                if let Some(t) = self.calls.get(session) {
                    t.heard.store(true, std::sync::atomic::Ordering::Relaxed);
                }
            }
            // the leg's keys are in (it connected, or a packet was opened): what its handshake negotiated is known
            #[cfg(feature = "media")]
            for session in keyed.iter().chain(&heard) {
                let Some(t) = self.calls.get(session) else { continue };
                t.connected.send_if_modified(|c| !std::mem::replace(c, true));
                if t.security.lock().map(|s| s.is_some()).unwrap_or(true) {
                    continue;
                }
                if let Some(s) = self.legs.security(session).await {
                    tracing::info!("media for {session}: {} {}, {}", s.dtls_version, s.dtls_cipher, s.srtp_profile);
                    if let Ok(mut held) = t.security.lock() {
                        *held = Some(s);
                    }
                }
            }
        }
    }

    /// Ask again for the video whose update lost to the far end's, once theirs is settled, unless its answer took ours.
    ///
    /// Spec: §12.8 rule 3 (the losing sender re-evaluates whether its change is still needed).
    async fn ask_again(&mut self) -> Result<()> {
        use std::sync::atomic::Ordering::Relaxed;
        let endpoint = self.agent.endpoint();
        let settled: Vec<String> = self.calls.iter().filter(|(_, t)| t.again).map(|(s, _)| s.clone())
            .filter(|s| endpoint.session(s).is_none_or(|x| x.state != SessionState::Active || x.outstanding.is_none())).collect();
        for session in settled {
            let active = self.agent.endpoint().session(&session).is_some_and(|x| x.state == SessionState::Active);
            let Some(t) = self.calls.get_mut(&session) else { continue };
            t.again = false;
            if t.camera.load(Relaxed) || !active {
                t.asked.store(crate::VideoAsk::No as u8, Relaxed);
            } else {
                self.command(Cmd::Call(CallCommand::AddVideo { session })).await?;
            }
        }
        Ok(())
    }

    /// Say which grants are held now, when that changed.
    fn say_held_grants(&mut self) {
        let held = &self.agent.endpoint().contacts.grants_held;
        if !held.keys().eq(self.held_ids.iter()) {
            self.held_ids = held.keys().cloned().collect();
            self.held.send_replace(self.agent.held_grants());
        }
    }

    /// Say which grants are withdrawn now, when that changed.
    fn say_revoked_grants(&mut self) {
        let now = self.agent.revoked_grants();
        self.withdrawn.send_if_modified(|said| {
            let changed = *said != now;
            *said = now;
            changed
        });
    }

    async fn command(&mut self, cmd: Cmd) -> Result<()> {
        match cmd {
            Cmd::Place { to, invite, via, reply } => {
                let placed = match &via {
                    Some(relay) => self.agent.place_via(&to, invite, relay).await,
                    None => self.agent.place(&to, invite).await,
                };
                let placed = placed.map(|session| {
                    let via = self.agent.route_of(&session).map(String::from);
                    let mut call = self.track(session, CallState::Calling);
                    call.via = via;
                    call
                });
                let _ = reply.send(placed.map_err(|e| match e {
                    dsip_transport::Error::Core(dsip_endpoint::Error::KeyNotFound(did)) => crate::Error::KeyNotFound(did),
                    e => e.into(),
                }));
            }
            Cmd::KeyWanted { did, reply } => {
                let _ = reply.send(self.agent.recipient_key(&did) == dsip_endpoint::RecipientKey::NotFound);
            }
            Cmd::HoldCallee(found) => self.agent.hold_callee(&found).await?,
            Cmd::Call(c) => {
                if let dsip_endpoint::CallCommand::AddVideo { session } = &c {
                    // a phone without video has none to add: nothing is sent
                    if !self.has_video() {
                        return Ok(());
                    }
                    let Some(t) = self.calls.get(session) else { return Ok(()) };
                    // §12.8 rule 2: one update at a time, and none before the answer
                    let free = self.agent.endpoint().session(session).is_some_and(|s| s.state == SessionState::Active && s.outstanding.is_none());
                    if !free {
                        return Ok(());
                    }
                    t.asked.store(crate::VideoAsk::Asked as u8, std::sync::atomic::Ordering::Relaxed);
                    self.wants_camera(session, true);
                }
                // the host answers the far end's update itself: it is asked no more
                if let CallCommand::AnswerUpdate { session } | CallCommand::RejectUpdate { session } = &c {
                    if let Some(t) = self.calls.get(session) {
                        t.added.send_replace(vec![]);
                    }
                }
                if let Err(e) = self.agent.call(c).await {
                    tracing::warn!("call command: {e}");
                }
            }
            Cmd::Hold(session) => {
                #[cfg(feature = "media")]
                let audio = self.legs.hold_audio != dsip_media::Source::None;
                #[cfg(not(feature = "media"))]
                let audio = false;
                if let Err(e) = self.agent.call(CallCommand::Hold { session, audio }).await {
                    tracing::warn!("holding: {e}");
                }
            }
            #[cfg(feature = "media")]
            Cmd::HoldAudio(source) => self.legs.hold_audio = source,
            Cmd::Answer { session, video } => {
                self.wants_camera(&session, video);
                if let Err(e) = self.agent.call(CallCommand::Accept { session }).await {
                    tracing::warn!("answering: {e}");
                }
            }
            Cmd::TakeMedia { session, video } => self.settle_added(session, Some(video)).await,
            Cmd::DeclineMedia(session) => self.settle_added(session, None).await,
            Cmd::HangUp(session) => self.hang_up(session).await,
            Cmd::SetPresence(state) => self.presence.set(&mut self.agent, state).await,
            Cmd::SetResting(state) => self.presence.rest(&mut self.agent, state).await,
            Cmd::Watch { target, via } => self.presence.watch(&mut self.agent, target, via),
            Cmd::Unwatch(target) => self.presence.unwatch(&mut self.agent, &target),
            Cmd::Grant { request, reply } => {
                let r = request;
                let granted = self.agent.grant_request_with_card(&r.introduction, &r.requester, r.scope, r.valid_until, None, r.profile).await;
                let _ = reply.send(granted.map_err(Into::into));
            }
            Cmd::HoldGrant { grant, reply } => {
                let held = self.agent.hold_grant(&grant).await;
                self.presence.granted(&self.agent);
                let _ = reply.send(held.map_err(Into::into));
            }
            Cmd::RevokeDevice { device, reason, reply } => {
                let _ = reply.send(self.agent.revoke_device(&device, &reason).await.map_err(Into::into));
            }
            Cmd::GrantDelivered(grant) => {
                let payload = grant.split('.').nth(1).and_then(dsip_core::b64::decode).and_then(|b| serde_json::from_slice::<serde_json::Value>(&b).ok());
                if let Some(id) = payload.as_ref().and_then(|p| p["id"].as_str()) {
                    self.agent.grant_delivered(id);
                }
            }
            Cmd::AdoptKeyAgreement { key, reply } => {
                let _ = reply.send(self.agent.adopt_key_agreement(*key).await.map_err(Into::into));
            }
            Cmd::AdoptDelegation { delegation, reply } => {
                let _ = reply.send(self.agent.adopt_delegation(*delegation).map_err(Into::into));
            }
            Cmd::HoldKeyRecords(records) => {
                self.agent.hold_key_records(&records);
            }
            Cmd::HoldKeyAgreement(credential) => {
                if !self.agent.hold_key_agreement(&credential) {
                    tracing::debug!("a hint's key agreement delegation did not verify");
                }
            }
            Cmd::Revoke { identity, reply } => {
                let now = dsip_transport::now_s();
                let mut n = 0;
                // One at a time, reading the grants again after each: revoking a grant that carries presence keys
                // rotates them (P§12.5) and re-issues every other grant that carries them under a new id, another
                // grant to this identity among them. Bounded, in case a grant cannot be withdrawn.
                for _ in 0..64 {
                    let next = self.agent.endpoint().contacts.grants_issued.iter()
                        .find(|(_, g)| g.identity == identity && g.valid_until > now)
                        .map(|(id, _)| id.clone());
                    let Some(id) = next else { break };
                    match self.agent.revoke_grant(&id).await {
                        Ok(true) => n += 1,
                        Ok(false) => break,
                        Err(e) => {
                            let _ = reply.send(Err(e.into()));
                            return Ok(());
                        }
                    }
                }
                let _ = reply.send(self.agent.save_contacts().map(|_| n).map_err(Into::into));
            }
            Cmd::Granted { reply } => {
                let now = dsip_transport::now_s();
                let to: std::collections::BTreeSet<String> =
                    self.agent.endpoint().contacts.grants_issued.values().filter(|g| g.valid_until > now).map(|g| g.identity.clone()).collect();
                let _ = reply.send(to.into_iter().collect());
            }
            Cmd::GrantsUntil { reply } => {
                let now = dsip_transport::now_s();
                let mut until = std::collections::BTreeMap::<String, i64>::new();
                for g in self.agent.endpoint().contacts.grants_issued.values().filter(|g| g.valid_until > now) {
                    let u = until.entry(g.identity.clone()).or_insert(g.valid_until);
                    *u = (*u).max(g.valid_until);
                }
                let _ = reply.send(until.into_iter().collect());
            }
            Cmd::Renew { identity, valid_until, card, reply } => {
                // §19.4 "Renewing a grant" (spec-gap 213): only a live grant that ends sooner is renewed
                let now = dsip_transport::now_s();
                let ids: Vec<String> = self.agent.endpoint().contacts.grants_issued.iter()
                    .filter(|(_, g)| g.identity == identity && g.valid_until > now && g.valid_until < valid_until)
                    .map(|(id, _)| id.clone())
                    .collect();
                let mut grants = vec![];
                for id in ids {
                    match self.agent.renew_grant(&id, valid_until, card.clone()).await {
                        Ok(grant) => grants.extend(grant),
                        Err(e) => {
                            let _ = reply.send(Err(e.into()));
                            return Ok(());
                        }
                    }
                }
                let _ = reply.send(Ok(grants));
            }
            Cmd::Revoked { reply } => {
                // §19.4 (spec-gap 216): a revoked grant is followed only until its valid_until
                let now = dsip_transport::now_s();
                let c = &self.agent.endpoint().contacts;
                let to: std::collections::BTreeSet<String> = c.grants_revoked.iter()
                    .filter(|(id, g)| g.valid_until > now && !c.grants_issued.contains_key(*id))
                    .map(|(_, g)| g.identity.clone())
                    .filter(|i| !c.grants_issued.values().any(|g| &g.identity == i && g.valid_until > now))
                    .collect();
                let _ = reply.send(to.into_iter().collect());
            }
            Cmd::GrantAgain { again, reply } => {
                let now = dsip_transport::now_s();
                let c = &self.agent.endpoint().contacts;
                // Impl: the revoked grant that ends last is the one followed
                let id = c.grants_revoked.iter()
                    .filter(|(id, g)| g.identity == again.identity && g.valid_until > now && !c.grants_issued.contains_key(*id))
                    .max_by_key(|(_, g)| g.valid_until)
                    .map(|(id, _)| id.clone());
                let granted = match id {
                    Some(id) => self.agent.grant_again(&id, again.scope, again.valid_until, None, again.profile).await.map_err(Into::into),
                    None => Ok(None),
                };
                let _ = reply.send(granted);
            }
            Cmd::SendCard { identity, card, reply } => {
                let now = dsip_transport::now_s();
                let ids: Vec<String> = self.agent.endpoint().contacts.grants_issued.iter()
                    .filter(|(_, g)| g.identity == identity && g.valid_until > now)
                    .map(|(id, _)| id.clone())
                    .collect();
                let mut grants = vec![];
                for id in ids {
                    match self.agent.regrant_card(&id, card.clone()).await {
                        Ok(grant) => grants.extend(grant),
                        Err(e) => {
                            let _ = reply.send(Err(e.into()));
                            return Ok(());
                        }
                    }
                }
                let _ = reply.send(Ok(grants));
            }
            Cmd::Wake { ask, reply } => {
                let (device, relay, now) = (self.agent.device_did().to_string(), self.agent.relay().did.clone(), dsip_transport::now_s());
                let payload = match ask {
                    crate::WakeAsk::Register { registration, seal_key, kinds, callers } => {
                        let kinds: Option<Vec<&str>> = kinds.as_ref().map(|k| k.iter().map(String::as_str).collect());
                        dsip_wake::register_message(&device, &relay, &registration, seal_key.as_deref(), kinds.as_deref(), callers.as_deref(), now)
                    }
                    crate::WakeAsk::Remove => dsip_wake::remove_message(&device, &relay, now),
                    crate::WakeAsk::Schedule { hints, replace, credentials } => {
                        dsip_wake::schedule_message(&device, &relay, &hints, replace, credentials.as_deref(), now)
                    }
                };
                // the requests the relay never answered are let go with the next
                self.requests.retain(|_, r| !r.is_closed());
                match self.agent.request(payload, 30).await {
                    Ok(id) => {
                        self.requests.insert(id, reply);
                    }
                    Err(e) => {
                        let _ = reply.send(Err(e.into()));
                    }
                }
            }
            Cmd::Close => unreachable!("handled by run"),
        }
        Ok(())
    }

    fn track(&mut self, session: String, state: CallState) -> Call {
        let (tx, rx) = watch::channel(state);
        let (error, heard) = (std::sync::Arc::default(), std::sync::Arc::<std::sync::atomic::AtomicBool>::default());
        let video = std::sync::Arc::<std::sync::atomic::AtomicBool>::default();
        let asked = std::sync::Arc::<std::sync::atomic::AtomicU8>::default();
        let pq = std::sync::Arc::<std::sync::atomic::AtomicBool>::default();
        let security = std::sync::Arc::<std::sync::Mutex<Option<crate::MediaSecurity>>>::default();
        let camera = std::sync::Arc::<std::sync::atomic::AtomicBool>::default();
        let (added_tx, added) = watch::channel(vec![]);
        let (connected_tx, connected) = watch::channel(false);
        let (held_tx, held) = watch::channel(crate::HoldState::default());
        // §10.4: what the call's first message was is known by now for an incoming call, and for one placed without media
        let (bodies_tx, bodies) = watch::channel(self.agent.bodies_sealed(&session));
        self.calls.insert(session.clone(), Track { state: tx, error: std::sync::Arc::clone(&error), heard: std::sync::Arc::clone(&heard),
                                                   video: std::sync::Arc::clone(&video), asked: std::sync::Arc::clone(&asked), again: false,
                                                   camera: std::sync::Arc::clone(&camera), connected: connected_tx, added: added_tx, held: held_tx, bodies: bodies_tx,
                                                   pq: std::sync::Arc::clone(&pq), security: std::sync::Arc::clone(&security) });
        Call { session, via: None, state: rx, error, heard, connected, video, camera, added, held, bodies, asked, pq, security, line: self.line.clone() }
    }

    async fn observe(&mut self, events: Vec<AgentEvent>) -> Result<()> {
        let mut b = Batch::default();
        for ev in events {
            match ev {
                AgentEvent::Received { payload, .. } if self.presence.received(&self.agent, &payload) => {}
                AgentEvent::Reconnected { .. } => self.presence.bound(&mut self.agent).await,
                // §7.4 "Lifetime": the host follows a renewed delegation where it carries it ([`crate::Phone::delegation`])
                AgentEvent::DelegationRenewed { delegation } => {
                    let _ = self.delegation.send(delegation);
                }
                // §7.3 "After a device is revoked": the host publishes and passes on the new key
                // ([`crate::Phone::key_agreement`]); the presence keys changed with it ([`Emission::Keys`])
                AgentEvent::KeyAgreementChanged { .. } => {
                    let _ = self.key_agreement.send(self.agent.key_agreement().cloned());
                }
                // §10.4 "Who seals": what an application shows for as long as the call lasts
                AgentEvent::Bodies { session, sealed } => {
                    if let Some(t) = self.calls.get(&session) {
                        t.bodies.send_replace(Some(sealed));
                    }
                }
                AgentEvent::Reply { in_reply_to, frame } => {
                    if let Some(reply) = self.requests.remove(&in_reply_to) {
                        let _ = reply.send(self.agent.read_reply(&in_reply_to, &frame).map_err(Into::into));
                    }
                }
                // §12.2: a message the engine refused says nothing about the call it names
                AgentEvent::Received { refused: true, .. } => {}
                AgentEvent::Received { message, identity, display_name, payload, .. } => {
                    if message.msg_type == "grant" {
                        self.presence.granted(&self.agent);
                    }
                    let sid = message.session_id().to_string();
                    if let Some(r) = &message.reason {
                        b.reasons.insert(sid.clone(), r.clone());
                    }
                    match message.msg_type.as_str() {
                        "answer" => {
                            if let Some(a) = &message.answered_by {
                                b.answered_by.insert(sid.clone(), a.clone());
                            }
                        }
                        "progress" if message.status.as_deref() == Some("ringing") => b.ringing.push(sid.clone()),
                        "error" => {
                            // a refused invite is answered in reply to it, and an invite's id is its session (§12.2)
                            let about = message.session.clone().or_else(|| message.in_reply_to.clone()).unwrap_or_default();
                            if let (Some(t), Some(r)) = (self.calls.get(&about), &message.reason) {
                                if let Ok(mut e) = t.error.lock() {
                                    *e = Some(r.clone());
                                }
                            }
                        }
                        "invite" if !self.calls.contains_key(&sid)
                            && self.agent.endpoint().session(&sid).is_some_and(|s| s.role == Role::Responder) =>
                        {
                            // its side of the media is made ready while it rings: what the user says on answering is heard sooner
                            #[cfg(feature = "media")]
                            if self.agent.endpoint().session(&sid).is_some_and(|s| matches!(s.state, SessionState::Offered | SessionState::Alerting)) {
                                self.legs.prepare(&sid);
                            }
                            let call = self.track(sid, CallState::Ringing);
                            let _ = self.incoming.send(IncomingCall { call, from: identity, display_name, media: OfferedMedia::of(&payload) });
                        }
                        _ => {}
                    }
                }
                AgentEvent::GrantIssued { to, grant } => {
                    self.agent.save_contacts()?;
                    let _ = self.issued.send(IssuedGrant { to, grant });
                }
                AgentEvent::Emission(Emission::Keys { scope, .. }) => {
                    // P§12.5: the scope's epoch rose; our record goes again under the new key
                    self.agent.save_contacts()?;
                    self.presence.rekeyed(&mut self.agent, &scope).await;
                }
                AgentEvent::Emission(Emission::Ui(UiEvent::Ended { reason })) => b.ended.push_back(reason),
                AgentEvent::Emission(Emission::Ui(UiEvent::Answered { answered_by })) => b.answered.push_back(answered_by),
                // Impl: an update that adds no media is answered as it comes, and so is one that adds what this
                // phone's media cannot take: its answer refuses that section (B§2.1), and there is nothing to ask.
                AgentEvent::Call(dsip_endpoint::CallEvent::UpdateOffered { session, adds, .. }) => {
                    // §12.8 rule 3: ours lost to this one, and asked for what it asks: it is taken with our own video,
                    // and nobody is asked for what they just asked for
                    let ours = adds.iter().all(|m| m.media == "video") && !adds.is_empty()
                        && self.calls.get(&session).is_some_and(|t| t.again);
                    let policy = if ours {
                        AddedMedia::Exchange
                    } else if adds.is_empty() || !self.takes_added() {
                        AddedMedia::Receive
                    } else {
                        self.on_added
                    };
                    match policy {
                        AddedMedia::Ask => {
                            if let Some(t) = self.calls.get(&session) {
                                t.added.send_replace(adds);
                            }
                        }
                        AddedMedia::Refuse => self.added(session, None).await,
                        AddedMedia::Receive => self.added(session, Some(false)).await,
                        AddedMedia::Exchange => self.added(session, Some(true)).await,
                    }
                }
                AgentEvent::Call(dsip_endpoint::CallEvent::Hold { session, ours, theirs }) => {
                    // a peer that does not know of holds may go on sending: a call we hold is not heard
                    #[cfg(feature = "media")]
                    self.legs.listen(&session, !ours);
                    if let Some(t) = self.calls.get(&session) {
                        t.held.send_replace(crate::HoldState { ours, theirs });
                    }
                }
                AgentEvent::Call(dsip_endpoint::CallEvent::UpdateLapsed { session, .. }) => {
                    if let Some(t) = self.calls.get(&session) {
                        t.added.send_replace(vec![]);
                    }
                }
                // B§7.1: asked for only with native media ([`crate::PhoneBuilder::post_quantum_media`])
                #[cfg(not(feature = "media"))]
                AgentEvent::MediaKeys(_) => {}
                #[cfg(feature = "media")]
                AgentEvent::MediaKeys(keys) => {
                    if self.legs.set_keys(&keys).await {
                        if let Some(t) = self.calls.get(&keys.session) {
                            t.pq.store(true, std::sync::atomic::Ordering::Relaxed);
                        }
                    }
                }
                AgentEvent::Media(req) => {
                    let session = media_session(&req);
                    if let Err(e) = self.media(req).await {
                        // a call's media failing ends that call, not the phone and every call after it
                        tracing::warn!("media for {}: {e}; the call ends", session.as_deref().unwrap_or("a call"));
                        if let Some(session) = session {
                            if let Some(t) = self.calls.get(&session) {
                                if let Ok(mut err) = t.error.lock() {
                                    *err = Some(format!("media: {e}"));
                                }
                            }
                            // whatever becomes of the hanging up, the leg that failed is not kept
                            #[cfg(feature = "media")]
                            self.legs.close(&session).await;
                            self.hang_up(session).await;
                        }
                    }
                }
                _ => {}
            }
        }
        self.update(b);
        Ok(())
    }

    /// Tell each handle where its call is now.
    fn update(&mut self, mut b: Batch) {
        let mut over = vec![];
        for (sid, t) in &self.calls {
            let now = self.agent.endpoint().session(sid).map(|s| s.state);
            let shown = t.state.borrow().clone();
            let next = match now {
                Some(SessionState::Ended) => {
                    over.push(sid.clone());
                    let reason = b.reasons.remove(sid).or_else(|| b.ended.pop_front()).unwrap_or_else(|| "unknown".into());
                    Some(CallState::Ended { reason })
                }
                Some(SessionState::Active) if !matches!(shown, CallState::Answered { .. }) => {
                    let answered_by = b.answered_by.remove(sid).or_else(|| b.answered.pop_front()).unwrap_or_else(|| "user".into());
                    Some(CallState::Answered { answered_by })
                }
                _ if shown == CallState::Calling && b.ringing.contains(sid) => Some(CallState::Ringing),
                _ => None,
            };
            if let Some(n) = next {
                t.state.send_replace(n);
            }
        }
        for sid in over {
            #[cfg(feature = "media")]
            self.legs.unprepare(&sid);
            if let Some(t) = self.calls.remove(&sid) {
                t.added.send_replace(vec![]);
            }
        }
    }

    /// The person's word on the media the far end asked to add: taken, with our video or without, or declined. Said
    /// too late, or of nothing, it is let go.
    async fn settle_added(&mut self, session: String, take: Option<bool>) {
        let Some(t) = self.calls.get(&session) else { return };
        if t.added.send_replace(vec![]).is_empty() {
            return;
        }
        self.added(session, take).await;
    }

    async fn added(&mut self, session: String, take: Option<bool>) {
        if let Some(video) = take {
            self.wants_camera(&session, video);
        }
        let cmd = if take.is_some() { CallCommand::AnswerUpdate { session } } else { CallCommand::RejectUpdate { session } };
        if let Err(e) = self.agent.call(cmd).await {
            tracing::warn!("answering an update: {e}");
        }
    }

    /// Whether our own video goes with the next offer or answer in `session`.
    #[cfg_attr(not(feature = "media"), allow(unused_variables))]
    fn wants_camera(&mut self, session: &str, wanted: bool) {
        #[cfg(feature = "media")]
        self.legs.wants_camera(session, wanted);
    }

    /// Whether media the far end adds is a question for the person: not for native media that has no video to take it
    /// with. A host that carries the media itself is asked.
    fn takes_added(&self) -> bool {
        #[cfg(feature = "media")]
        return self.legs.has_video() || !self.legs.native();
        #[cfg(not(feature = "media"))]
        true
    }

    /// End `session` as its state allows: hang up once answered, decline as the callee, cancel as the caller.
    async fn hang_up(&mut self, session: String) {
        let s = self.agent.endpoint().session(&session).map(|s| (s.role, s.state));
        let cmd = match s {
            Some((_, SessionState::Ended)) => return,
            Some((_, SessionState::Active)) => CallCommand::Hangup { session },
            Some((Role::Responder, _)) => CallCommand::Decline { session },
            // placed: cancel before the answer (§12.11); a call still waiting on its offer is cancelled too
            _ => CallCommand::Cancel { session },
        };
        if let Err(e) = self.agent.call(cmd).await {
            tracing::warn!("hanging up: {e}");
        }
    }

    async fn end_all(&mut self, reason: &str) {
        #[cfg(feature = "media")]
        self.legs.close_all().await;
        for (_, t) in self.calls.drain() {
            t.added.send_replace(vec![]);
            t.state.send_replace(CallState::Ended { reason: reason.into() });
        }
    }

    /// Whether the phone's media has a video section.
    fn has_video(&self) -> bool {
        #[cfg(feature = "media")]
        return self.legs.has_video();
        #[cfg(not(feature = "media"))]
        false
    }

    #[cfg(feature = "media")]
    async fn media(&mut self, req: MediaRequest) -> Result<()> {
        use std::sync::atomic::Ordering::Relaxed;
        // whether the call carries video: its leg has a video section, and the offer answered or the answer to ours
        // has it (B§2.1: a refused section has port 0). A re-offer on a call under way changes nothing until it is
        // answered (§12.8 rule 1); one refused leaves the call as it was (rule 5).
        let rollback = matches!(req, MediaRequest::Rollback { .. });
        let session = media_session(&req);
        // §12.8 rule 3: ours is discarded for theirs, which is outstanding now; nobody refused it
        let lost = rollback && session.as_ref().and_then(|s| self.agent.endpoint().session(s)).and_then(|s| s.outstanding.as_ref())
            .is_some_and(|o| o.direction == dsip_session::Direction::Inbound);
        let video = match &req {
            MediaRequest::Offer { session, .. }
                if !self.agent.endpoint().session(session).is_some_and(|x| x.state == SessionState::Active) =>
            {
                Some((session.clone(), true, false))
            }
            MediaRequest::Answer { session, offer, .. } => Some((session.clone(), legs::offers_video(offer), false)),
            MediaRequest::ApplyAnswer { session, sdp } => Some((session.clone(), legs::offers_video(sdp), true)),
            MediaRequest::Rollback { session } => Some((session.clone(), true, true)),
            _ => None,
        };
        self.legs.request(&mut self.agent, req).await?;
        if let Some((session, carried, settles)) = video {
            let on = self.legs.video(&session) && carried;
            if let Some(t) = self.calls.get_mut(&session) {
                t.video.store(on, Relaxed);
                // what was asked for is settled: taken, or not
                if lost && t.asked.load(Relaxed) == crate::VideoAsk::Asked as u8 {
                    t.again = true;
                } else if settles && t.asked.load(Relaxed) == crate::VideoAsk::Asked as u8 {
                    let settled = if on && !rollback { crate::VideoAsk::No } else { crate::VideoAsk::Refused };
                    t.asked.store(settled as u8, Relaxed);
                }
            }
        }
        if let Some(t) = session.as_ref().and_then(|s| self.calls.get(s).map(|t| (s, t))) {
            t.1.camera.store(self.legs.camera(t.0), Relaxed);
        }
        Ok(())
    }

    #[cfg(not(feature = "media"))]
    async fn media(&mut self, req: MediaRequest) -> Result<()> {
        tracing::warn!("media request without the media feature: {req:?}");
        Ok(())
    }
}

#[cfg(feature = "media")]
mod legs {
    //! One native media leg per call, as the call glue asks.
    //!
    //! Spec: §16.3 (SDP in `transports[0].sdp`), §14.4 (a screening leg sends nothing; escalation adds the source),
    //! §12.12 (local candidates for signed `info`, remote ones from it), §14.1 (send only once told).
    //!
    //! Impl: our own video goes out only on a leg the person started it on: by placing a video call, or by asking for
    //! it ([`Legs::wants_camera`]) before the offer or answer. Any other video section only receives.

    use std::collections::{HashMap, HashSet};
    use std::sync::Arc;

    use tokio::sync::{mpsc, Notify};

    use dsip_endpoint::{MediaRequest, MediaResult};
    use dsip_media::{Candidate, MediaConfig, MediaEvent, MediaLeg, Source, TurnConfig, VideoConfig};
    use dsip_transport::agent::Agent;
    use dsip_transport::turn::{TurnClient, TurnCredentials};

    use crate::{Media, Result};

    struct Leg {
        leg: MediaLeg,
        screening: bool,
        /// Whether it allocates on a TURN server.
        turn: bool,
        /// Whether it has a video section, and whether our own video goes out on it.
        video: bool,
        camera: bool,
        /// What the offer now out added to it: a refusal takes that away again (B§5.2).
        added: Option<Added>,
        /// Its last offer or answer: the candidates in it need no `info` (B§4.1).
        sdp: String,
    }

    /// A leg made while its call rings.
    struct Prepared {
        /// None when its TURN server did not answer in time: the call goes without.
        leg: Option<MediaLeg>,
        turn: bool,
        /// The TURN credentials it was made with, when they were asked for anew.
        turned: Option<TurnCredentials>,
    }

    /// What an offer of ours added to a leg.
    #[derive(Clone, Copy)]
    enum Added {
        /// Its video section.
        Section,
        /// Our own video, on a section that only received.
        Camera,
    }

    /// Whether an SDP offer or answer carries video: an `m=video` section with a port (B§2.1; port 0 is a refused one).
    pub(super) fn offers_video(sdp: &str) -> bool {
        sdp.lines().any(|l| l.strip_prefix("m=video ").is_some_and(|rest| !rest.starts_with("0 ")))
    }

    /// Whether offer or answer `sdp` carries `candidate` (its attribute, `candidate:…`).
    fn in_description(sdp: &str, candidate: &str) -> bool {
        sdp.lines().any(|l| l.strip_prefix("a=").is_some_and(|a| a.trim_end() == candidate.trim()))
    }

    /// The servers `turned` names, as the media stack takes them.
    fn servers(turned: Option<&TurnCredentials>) -> Vec<TurnConfig> {
        turned.into_iter().flat_map(|c| &c.servers)
            .map(|s| TurnConfig { uri: s.uri.clone(), username: s.username.clone(), password: s.credential.clone() })
            .collect()
    }

    /// The description a leg is asked for.
    enum Describe<'a> {
        Offer,
        Answer(&'a str),
    }

    async fn ask(leg: &MediaLeg, what: &Describe<'_>) -> dsip_media::Result<String> {
        match what {
            Describe::Offer => leg.create_offer().await,
            Describe::Answer(offer) => leg.accept_offer(offer).await,
        }
    }

    pub(super) struct Legs {
        cfg: Option<MediaConfig>,
        turn: Option<TurnClient>,
        /// The last credentials `turn` gave.
        turned: Option<TurnCredentials>,
        /// Until when (unix seconds) calls go without TURN: its server did not answer in time.
        turn_down_until: i64,
        legs: HashMap<String, Leg>,
        /// The legs being made, or made, for the calls that ring.
        preparing: HashMap<String, tokio::task::JoinHandle<Option<Prepared>>>,
        /// Every answer to an offer of video sends ours too ([`crate::AddedMedia::Exchange`]).
        exchange: bool,
        /// What a call we hold plays to the other side ([`crate::Phone::set_hold_audio`]).
        pub(super) hold_audio: Source,
        /// The sessions whose next offer or answer sends our own video.
        wanted: HashSet<String>,
        tx: mpsc::UnboundedSender<(String, MediaEvent)>,
        rx: mpsc::UnboundedReceiver<(String, MediaEvent)>,
        wake: Arc<Notify>,
    }

    impl Legs {
        /// Seconds before TURN credentials expire that new ones are asked for: a call outlasts the ones it started with
        /// only by the allocation the TURN server already granted.
        const TURN_MARGIN_S: i64 = 300;
        /// How long a leg with TURN may take to describe itself: the media stack allocates on the TURN server before
        /// its offer or answer is ready, and an unreachable one would hold the call for its whole retransmission
        /// schedule.
        const TURN_WAIT: std::time::Duration = std::time::Duration::from_secs(4);
        /// Seconds calls go without TURN after its server did not answer.
        const TURN_DOWN_S: i64 = 300;
        /// The most calls ringing at once that a leg is made ready for: each holds a socket and a TURN allocation, and
        /// who calls is not the user's choice. One more is answered as it always was.
        const PREPARED: usize = 2;

        pub(super) fn new(media: Media, turn: Option<TurnClient>, wake: Arc<Notify>, exchange: bool) -> Legs {
            let cfg = match media {
                Media::Native(c) => Some(c),
                Media::None => None,
            };
            let (tx, rx) = mpsc::unbounded_channel();
            Legs { cfg, turn, turned: None, turn_down_until: 0, legs: HashMap::new(), preparing: HashMap::new(), exchange, hold_audio: Source::None, wanted: HashSet::new(), tx, rx, wake }
        }

        /// B§7.1: tell `keys.session`'s leg how its SRTP keys are derived; a leg that waits for this
        /// (`MediaConfig::await_keys`) carries media from then on.
        ///
        /// Impl: a refusal is logged and left: the keys were installed already (the answer to an `update` on the
        /// same association says them again, B§5.1), or the leg is gone.
        ///
        /// Returns whether the leg now derives its keys with both contributions.
        pub(super) async fn set_keys(&mut self, keys: &dsip_transport::agent::MediaKeys) -> bool {
            let Some(leg) = self.legs.get(&keys.session) else { return false };
            let mixed = keys.contributions.is_some();
            match leg.leg.set_keys(keys.mix()).await {
                Ok(()) if mixed => {
                    tracing::info!("media for {}: SRTP keys derived from DTLS and both sealed contributions (B§7.1)", keys.session);
                    true
                }
                Ok(()) => {
                    tracing::info!("media for {}: SRTP keys from DTLS alone (the other side sent no contribution)", keys.session);
                    false
                }
                Err(e) => {
                    tracing::debug!("media for {}: keys not set again: {e}", keys.session);
                    false
                }
            }
        }

        /// Whether the phone's media has a video section, for the legs it makes.
        pub(super) fn has_video(&self) -> bool {
            self.cfg.as_ref().is_some_and(|c| c.video.is_some())
        }

        /// Whether what arrives on `session`'s leg is heard and seen.
        pub(super) fn listen(&self, session: &str, on: bool) {
            if let Some(l) = self.legs.get(session) {
                l.leg.listen(on);
            }
        }

        /// Whether the legs are ours: the phone has native media.
        pub(super) fn native(&self) -> bool {
            self.cfg.is_some()
        }

        /// Whether the next offer or answer in `session` sends our own video.
        pub(super) fn wants_camera(&mut self, session: &str, wanted: bool) {
            if wanted {
                self.wanted.insert(session.into());
            } else {
                self.wanted.remove(session);
            }
        }

        /// Whether our own video goes out on `session`'s leg, as far as the far end takes it.
        pub(super) fn camera(&self, session: &str) -> bool {
            self.legs.get(session).is_some_and(|l| l.camera && l.added.is_none())
        }

        /// The video section a leg gets: with our own video only when `camera`; none when it would neither send nor
        /// receive.
        fn section(&self, camera: bool) -> Option<VideoConfig> {
            let mut v = self.cfg.as_ref()?.video.clone()?;
            if !camera {
                v.source = None;
            }
            (v.source.is_some() || v.sink.is_some()).then_some(v)
        }

        /// Whether `session`'s leg has a video section.
        pub(super) fn video(&self, session: &str) -> bool {
            self.legs.get(session).is_some_and(|l| l.video)
        }

        /// Make a leg for `session`, its events forwarded to the phone's task: with a video section only for a call
        /// whose offer carries video (B§2.1: the SDP matches the descriptors), and only if the phone has video; sending
        /// ours only with `camera`.
        async fn open(&mut self, session: &str, screening: bool, video: bool, camera: bool) -> Result<()> {
            let section = self.section(camera);
            let Some(cfg) = &self.cfg else { return Ok(()) };
            let mut cfg = MediaConfig { video: section, ..cfg.clone() };
            if screening {
                cfg.source = Source::None;
            }
            if !video || screening {
                cfg.video = None;
            }
            let video = cfg.video.is_some();
            let camera = cfg.video.as_ref().is_some_and(|v| v.source.is_some());
            cfg.turn.extend(self.turn_servers().await);
            let turn = !cfg.turn.is_empty();
            let leg = MediaLeg::new(cfg).await?;
            self.keep(session, Leg { leg, screening, turn, video, camera, added: None, sdp: String::new() }).await;
            Ok(())
        }

        /// Keep `session`'s leg, its events forwarded to the phone's task, in place of one it had.
        async fn keep(&mut self, session: &str, mut l: Leg) {
            let mut events = l.leg.take_events();
            let (tx, wake, sid) = (self.tx.clone(), self.wake.clone(), session.to_string());
            tokio::spawn(async move {
                while let Some(e) = events.recv().await {
                    if tx.send((sid.clone(), e)).is_err() {
                        break;
                    }
                    wake.notify_one();
                }
            });
            if let Some(old) = self.legs.insert(session.into(), l) {
                old.leg.close().await;
            }
        }

        /// Make a leg for `session` while it rings: its sockets, its candidates and its TURN allocation take their time
        /// now and not once the user has answered. The caller is sent nothing of it, and learns nothing.
        ///
        /// Impl: on a task of its own, so that a slow TURN server delays neither the ringing nor the caller's cancelling.
        /// It has the sound alone: what video it carries is settled by how the user answers.
        pub(super) fn prepare(&mut self, session: &str) {
            let Some(cfg) = self.cfg.as_ref().filter(|_| self.preparing.len() < Self::PREPARED) else { return };
            let mut cfg = MediaConfig { video: None, ..cfg.clone() };
            let now = dsip_transport::now_s();
            let client = self.turn.clone().filter(|_| now >= self.turn_down_until);
            let held = self.turned.clone().filter(|c| c.fresh(now, Self::TURN_MARGIN_S));
            let task = tokio::spawn(async move {
                let mut turned = None;
                if let Some(client) = client {
                    let fresh = match held {
                        Some(c) => Some(c),
                        None => {
                            turned = client.fetch(now).await.map_err(|e| tracing::warn!("no TURN made ready for this call: {e}")).ok();
                            turned.clone()
                        }
                    };
                    cfg.turn.extend(servers(fresh.as_ref()));
                }
                let turn = !cfg.turn.is_empty();
                let leg = MediaLeg::new(cfg).await.map_err(|e| tracing::debug!("no leg made ready: {e}")).ok()?;
                if let Ok(Ok(())) = tokio::time::timeout(Self::TURN_WAIT, leg.prepare()).await {
                    return Some(Prepared { leg: Some(leg), turn, turned });
                }
                tracing::debug!("no leg made ready in time");
                leg.close().await;
                Some(Prepared { leg: None, turn, turned })
            });
            self.preparing.insert(session.into(), task);
        }

        /// Take the leg [`Legs::prepare`] made for `session`, now that it is answered. Without one it is made as ever.
        async fn take_prepared(&mut self, session: &str) {
            let Some(task) = self.preparing.remove(session) else { return };
            let Ok(Some(p)) = task.await else { return };
            if p.turned.is_some() {
                self.turned = p.turned;
            }
            let Some(leg) = p.leg else {
                if p.turn {
                    tracing::warn!("TURN: not ready while the call rang; calls go without it for {} s", Self::TURN_DOWN_S);
                    self.turn_down_until = dsip_transport::now_s() + Self::TURN_DOWN_S;
                }
                return;
            };
            self.keep(session, Leg { leg, screening: false, turn: p.turn, video: false, camera: false, added: None, sdp: String::new() }).await;
        }

        /// Let go of the leg made ready for `session`, which ended unanswered.
        pub(super) fn unprepare(&mut self, session: &str) {
            if let Some(task) = self.preparing.remove(session) {
                tokio::spawn(async move {
                    if let Ok(Some(Prepared { leg: Some(leg), .. })) = task.await {
                        leg.close().await;
                    }
                });
            }
        }

        /// The TURN servers for a new leg: the credentials kept, or new ones once they are near expiry; none when there
        /// is no [`TurnClient`], it fails, or the TURN server lately did not answer.
        async fn turn_servers(&mut self) -> Vec<TurnConfig> {
            let Some(client) = &self.turn else { return vec![] };
            let now = dsip_transport::now_s();
            if now < self.turn_down_until {
                return vec![];
            }
            if !self.turned.as_ref().is_some_and(|c| c.fresh(now, Self::TURN_MARGIN_S)) {
                match client.fetch(now).await {
                    Ok(c) => self.turned = Some(c),
                    Err(e) => tracing::warn!("no TURN for this call, direct paths only: {e}"),
                }
            }
            servers(self.turned.as_ref().filter(|c| c.fresh(now, 0)))
        }

        /// The offer or answer of `session`'s leg. A leg with TURN that is not ready within [`Self::TURN_WAIT`], or
        /// fails, is made again without it, and calls go without TURN for [`Self::TURN_DOWN_S`].
        async fn describe(&mut self, session: &str, what: Describe<'_>) -> Result<String> {
            let sdp = self.description(session, what).await?;
            if let Some(l) = self.legs.get_mut(session) {
                l.sdp.clone_from(&sdp);
            }
            Ok(sdp)
        }

        async fn description(&mut self, session: &str, what: Describe<'_>) -> Result<String> {
            let Some(l) = self.legs.get(session) else { return Err(crate::Error::Missing("media leg")) };
            let (turn, screening, video, camera, added) = (l.turn, l.screening, l.video, l.camera, l.added);
            if !turn {
                return Ok(ask(&l.leg, &what).await?);
            }
            let why = match tokio::time::timeout(Self::TURN_WAIT, ask(&l.leg, &what)).await {
                Ok(Ok(sdp)) => return Ok(sdp),
                Ok(Err(e)) => e.to_string(),
                Err(_) => format!("no answer within {:?}", Self::TURN_WAIT),
            };
            tracing::warn!("TURN: {why}; calls go without it for {} s", Self::TURN_DOWN_S);
            self.turn_down_until = dsip_transport::now_s() + Self::TURN_DOWN_S;
            self.open(session, screening, video, camera).await?;
            let Some(l) = self.legs.get_mut(session) else { return Err(crate::Error::Missing("media leg")) };
            l.added = added;
            Ok(ask(&l.leg, &what).await?)
        }

        pub(super) async fn request(&mut self, agent: &mut Agent, req: MediaRequest) -> Result<()> {
            match req {
                MediaRequest::Offer { session, add_source, video } => {
                    if !self.legs.contains_key(&session) {
                        // a video call placed: the person started it with video
                        self.open(&session, false, video, true).await?;
                    }
                    let source = self.cfg.as_ref().map(|c| c.source.clone());
                    let camera = self.wanted.remove(&session);
                    let mine = self.section(camera);
                    let Some(l) = self.legs.get_mut(&session) else { return Ok(()) };
                    if let (true, Some(source)) = (add_source, source) {
                        l.leg.add_source(source).await?; // §14.4 step 3
                        l.screening = false;
                    }
                    // B§5.3: video added to a call under way is a section appended to its leg, or our own video on the
                    // section that received the far end's
                    if let (true, false, Some(v)) = (video && (!l.video || camera && !l.camera), l.screening, mine) {
                        let added = if l.video { Added::Camera } else { Added::Section };
                        let sends = v.source.is_some();
                        l.leg.add_video(v).await?;
                        (l.video, l.camera, l.added) = (true, sends, Some(added));
                    }
                    let sdp = self.describe(&session, Describe::Offer).await?;
                    agent.media(MediaResult::Offer { session, sdp }).await?;
                }
                MediaRequest::Answer { session, offer, screening } => {
                    let camera = self.wanted.remove(&session) || self.exchange;
                    if screening {
                        self.unprepare(&session);
                    } else {
                        self.take_prepared(&session).await;
                    }
                    if self.legs.get(&session).is_none_or(|l| screening && !l.screening) {
                        self.open(&session, screening, offers_video(&offer), camera).await?;
                    }
                    let mine = self.section(camera);
                    let Some(l) = self.legs.get_mut(&session) else { return Ok(()) };
                    // B§5.3: the far end adds video to the call; a phone with video takes it
                    if let (true, false, false, Some(v)) = (offers_video(&offer), l.video, l.screening, mine) {
                        l.camera = v.source.is_some();
                        l.leg.add_video(v).await?;
                        l.video = true;
                    }
                    let sdp = self.describe(&session, Describe::Answer(&offer)).await?;
                    agent.media(MediaResult::Answer { session, sdp }).await?;
                }
                MediaRequest::ApplyAnswer { session, sdp } => {
                    if let Some(l) = self.legs.get_mut(&session) {
                        l.leg.set_answer(&sdp).await?;
                        l.added = None;
                    }
                }
                MediaRequest::Rollback { session } => {
                    // B§5.2: the update was refused; the leg is as it was last negotiated
                    if let Some(l) = self.legs.get_mut(&session) {
                        l.leg.rollback().await;
                        match l.added.take() {
                            Some(Added::Section) => {
                                l.leg.drop_video().await;
                                (l.video, l.camera) = (false, false);
                            }
                            Some(Added::Camera) => {
                                l.leg.drop_camera().await;
                                l.camera = false;
                            }
                            None => {}
                        }
                    }
                }
                MediaRequest::RemoteCandidates { session, candidates } => {
                    if let Some(l) = self.legs.get(&session) {
                        for c in candidates.into_iter().filter_map(|c| serde_json::from_value::<Candidate>(c).ok()) {
                            l.leg.add_remote_candidate(&c).await.ok();
                        }
                    }
                }
                MediaRequest::StartSending { session } => {
                    if let Some(l) = self.legs.get(&session) {
                        l.leg.start_sending();
                    }
                }
                MediaRequest::HoldSending { session } => {
                    if let Some(l) = self.legs.get(&session) {
                        l.leg.hold_sending();
                    }
                }
                MediaRequest::DevicesOff { session } => {
                    if let Some(l) = self.legs.get_mut(&session) {
                        l.leg.hold_sending();
                        // §12.8 "Hold" rule 3: a camera comes back by its user's choice, not with the end of the hold
                        if std::mem::take(&mut l.camera) {
                            l.leg.drop_camera().await;
                        }
                    }
                }
                MediaRequest::DevicesOn { session } => {
                    if let Some(l) = self.legs.get(&session) {
                        l.leg.start_sending();
                    }
                }
                MediaRequest::HoldAudio { session, play } => {
                    if let Some(l) = self.legs.get(&session) {
                        if play && self.hold_audio != Source::None {
                            l.leg.play(self.hold_audio.clone());
                        } else {
                            l.leg.stop_playing();
                        }
                    }
                }
                MediaRequest::Close { session } => self.close(&session).await,
                other => tracing::warn!("unhandled media request {other:?}"),
            }
            Ok(())
        }

        /// Close `session`'s leg, if it has one.
        pub(super) async fn close(&mut self, session: &str) {
            self.wanted.remove(session);
            self.unprepare(session);
            if let Some(l) = self.legs.remove(session) {
                l.leg.close().await;
            }
        }

        /// Close every leg.
        pub(super) async fn close_all(&mut self) {
            for (_, task) in self.preparing.drain() {
                if let Ok(Some(Prepared { leg: Some(leg), .. })) = task.await {
                    leg.close().await;
                }
            }
            for (_, l) in self.legs.drain() {
                l.leg.close().await;
            }
        }

        /// What `session`'s leg negotiated for its media ([`crate::Call::media_security`]); `None` until its SRTP keys
        /// are installed, and from a media stack that does not say.
        pub(super) async fn security(&self, session: &str) -> Option<crate::MediaSecurity> {
            let s = self.legs.get(session)?.leg.security().await?;
            Some(crate::MediaSecurity {
                dtls_version: s.dtls_version,
                dtls_cipher: s.dtls_cipher,
                srtp_profile: s.srtp_profile,
                post_quantum: s.keys_mixed,
            })
        }

        /// Hand the call glue the local candidates the legs gathered; the sessions whose first packet arrived, and
        /// those whose leg connected.
        ///
        /// Impl: what was gathered by now goes together, so that it rides in as few `info`s as can be (B§4.3), and a
        /// candidate the leg's offer or answer already carries does not go again (B§4.1: those gathered afterwards
        /// do). Each `info` is a signed and sealed message of some 30 KB, and the phone waits for its sending.
        pub(super) async fn events(&mut self, agent: &mut Agent) -> Result<(Vec<String>, Vec<String>)> {
            let (mut heard, mut keyed) = (vec![], vec![]);
            let mut gathered: Vec<(String, Vec<serde_json::Value>, bool)> = vec![];
            while let Ok((session, e)) = self.rx.try_recv() {
                match e {
                    MediaEvent::Candidate(c) => {
                        let Some(l) = self.legs.get(&session) else { continue };
                        if c.as_ref().is_some_and(|c| in_description(&l.sdp, &c.candidate)) {
                            continue;
                        }
                        let i = gathered.iter().position(|(s, ..)| *s == session).unwrap_or_else(|| {
                            gathered.push((session, vec![], false));
                            gathered.len() - 1
                        });
                        match c {
                            Some(c) => gathered[i].1.push(serde_json::to_value(c).unwrap_or_default()),
                            None => gathered[i].2 = true,
                        }
                    }
                    MediaEvent::FirstPacket => heard.push(session),
                    MediaEvent::State(s) if s == "connected" => keyed.push(session),
                    _ => {}
                }
            }
            for (session, candidates, end) in gathered {
                agent.media(MediaResult::Candidates { session, candidates, end }).await?;
            }
            Ok((heard, keyed))
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        fn legs() -> Legs {
            Legs::new(Media::Native(MediaConfig { source: Source::Tone { hz: 440.0 }, ..Default::default() }), None, Arc::default(), false)
        }

        #[tokio::test]
        async fn a_leg_made_ready_while_it_rings_is_the_one_that_answers() {
            let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
            let mut l = legs();
            l.prepare("a");
            assert!(l.legs.is_empty(), "nothing is said of it before the answer");
            l.take_prepared("a").await;
            assert!(l.legs.contains_key("a") && l.preparing.is_empty());
            // it answers an offer as a leg made for it does
            let caller = MediaLeg::new(MediaConfig::default()).await.unwrap();
            let offer = caller.create_offer().await.unwrap();
            let answer = l.describe("a", Describe::Answer(&offer)).await.unwrap();
            assert!(answer.contains("a=candidate:"));
            // §12.12, B§4.1: its candidates are in the answer already
            let mut told = 0;
            while let Ok((_, e)) = l.rx.try_recv() {
                if let MediaEvent::Candidate(Some(c)) = e {
                    told += 1;
                    assert!(in_description(&answer, &c.candidate), "{}", c.candidate);
                }
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            while let Ok((_, e)) = l.rx.try_recv() {
                if let MediaEvent::Candidate(Some(c)) = e {
                    told += 1;
                    assert!(in_description(&answer, &c.candidate), "{}", c.candidate);
                }
            }
            assert!(told > 0);
            l.close_all().await;
        }

        #[tokio::test]
        async fn a_call_that_ends_unanswered_leaves_no_leg() {
            let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
            let mut l = legs();
            for s in ["a", "b", "c"] {
                l.prepare(s);
            }
            assert_eq!(l.preparing.len(), Legs::PREPARED, "who calls is not the user's choice");
            l.unprepare("a");
            l.close("b").await;
            assert!(l.preparing.is_empty() && l.legs.is_empty());
            l.take_prepared("c").await; // rang as one too many: its leg is made on answering
            assert!(l.legs.is_empty());
        }

        #[test]
        fn a_candidate_is_in_the_description_as_a_whole_line() {
            let sdp = "v=0\r\nm=audio 9 UDP/TLS/RTP/SAVPF 111\r\na=candidate:1 1 udp 1 192.0.2.1 5000 typ host\r\n";
            assert!(in_description(sdp, "candidate:1 1 udp 1 192.0.2.1 5000 typ host"));
            assert!(!in_description(sdp, "candidate:1 1 udp 1 192.0.2.1 500 typ host"));
            assert!(!in_description("", "candidate:1 1 udp 1 192.0.2.1 5000 typ host"));
        }
    }
}

/// The session a media request is for.
fn media_session(req: &MediaRequest) -> Option<String> {
    match req {
        MediaRequest::Offer { session, .. }
        | MediaRequest::Answer { session, .. }
        | MediaRequest::ApplyAnswer { session, .. }
        | MediaRequest::RemoteCandidates { session, .. }
        | MediaRequest::StartSending { session }
        | MediaRequest::HoldSending { session }
        | MediaRequest::DevicesOff { session }
        | MediaRequest::DevicesOn { session }
        | MediaRequest::HoldAudio { session, .. }
        | MediaRequest::Rollback { session }
        | MediaRequest::Close { session } => Some(session.clone()),
        _ => None,
    }
}
