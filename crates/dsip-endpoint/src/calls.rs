//! Call glue: what each host used to write around [`Core`] for an interactive call. [`Calls`] reads the SDP out of
//! offers and answers, buffers ICE candidates until they may be sent, gates media on the signed answer, answers by
//! policy, and runs recording consent. It has no I/O: the host keeps the media stack, does the media work [`Calls`]
//! asks for ([`MediaRequest`]) and hands the results back ([`MediaResult`]).
//!
//! Spec: §12.12 (candidates ride in signed `info`, ACTIVE-only), §14.1 (media starts on the signed answer), §14.4
//! (screening answers with a leg that sends nothing; escalation re-offers with the local source), §16.3 (SDP rides as
//! `transports[0].sdp`), §10.4 (a call to somebody whose key was not found is not placed, before any media is asked
//! for), C§3–C§4 (the other side's recording declaration is rendered, holds our media, or is
//! declined; a callee never answers before accepting it).

use std::collections::HashMap;

use dsip_session::{Emission, LocalEvent, MediaCommand, SessionState};
use serde_json::{json, Value};

use crate::core::{Command, Core, CoreEvent, Invite};
use crate::error::Result;

pub use dsip_recording::AcceptPolicy;

/// Seconds an `update` that adds media may be answered in: a person has to look at the screen and decide.
///
/// Impl: §12.8 leaves the length to the sender when the receiver needs a person's consent (more than 300 s is NOT
/// RECOMMENDED); §12.9's default of 30 s is short for a phone held to the ear, and longer than a minute would hold up
/// every other change to the call (rule 2).
pub const ADDED_MEDIA_VALIDITY_S: i64 = 60;
/// Seconds a call rings while it waits on the user.
pub const RING_TIMEOUT_S: i64 = 120;
/// ICE candidates kept of one side of a call: of the other side's, for each description it sent, handed on to the
/// media; of our own, held until the call is ACTIVE. A device with a dozen addresses behind STUN and two TURN servers,
/// each over UDP and TCP, gathers some sixty; the ones that come first are the best ones.
pub const CANDIDATES_PER_CALL: usize = 100;
/// Seconds a call rings before an automatic answer or decline.
pub const AUTO_RING_TIMEOUT_S: i64 = 60;

/// What happens to an incoming call.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum AnswerPolicy {
    /// Ring and wait for [`CallCommand::Accept`], [`CallCommand::Screen`] or [`CallCommand::Decline`].
    #[default]
    Ring,
    /// Answer at once (`answered_by` `user`).
    Accept,
    /// Answer at once in screening mode (`answered_by` `screening`, §14.4).
    Screen,
    /// Ring, then decline.
    Decline,
    /// Neither ring nor answer: the relay expires the leg with the invite and tells the caller (§12.7 rule 6).
    Silent,
    /// The host decides: an incoming call is left OFFERED, with no event of its own (the host sees the core's
    /// `Received`), for the host's [`CallCommand::Alert`], [`CallCommand::AcceptAs`] or a local event. A gateway
    /// answers when its other leg does.
    Host,
}

/// How [`Calls`] behaves.
#[derive(Debug, Clone, Copy)]
pub struct CallsConfig {
    /// The host has a media stack: offers and answers carry SDP, and media requests are emitted.
    pub media: bool,
    /// What happens to an incoming call.
    pub answer: AnswerPolicy,
    /// What to do when the other side declares recording (C§4).
    pub recording: AcceptPolicy,
    /// One call at a time: an invite that arrives while another call is up is declined `user.busy`, and
    /// the user is not asked.
    ///
    /// Impl: the host's choice, not a protocol rule; §15 lists `user.busy` for a callee that takes no more calls.
    pub one_call: bool,
}

impl Default for CallsConfig {
    fn default() -> CallsConfig {
        CallsConfig { media: true, answer: AnswerPolicy::Ring, recording: AcceptPolicy::Ask, one_call: false }
    }
}

/// Media work for the host. The ones that produce SDP are answered with [`Calls::media`].
#[derive(Debug, Clone, PartialEq, serde::Serialize)]
#[cfg_attr(feature = "ts", derive(tsify::Tsify))]
#[serde(tag = "kind", rename_all = "snake_case")]
#[non_exhaustive]
pub enum MediaRequest {
    /// Create an SDP offer on the session's media leg, making the leg if it has none, and answer
    /// [`MediaResult::Offer`]. With `add_source`, add the local source first (escalating from screening, §14.4).
    Offer {
        /// Session id.
        session: String,
        /// Add the local source before offering.
        add_source: bool,
        /// The offer carries video (B§3.4): the leg needs a video section, so the SDP matches the descriptors (B§2.1).
        video: bool,
    },
    /// Answer `offer` on the session's media leg, making the leg if it has none, and answer [`MediaResult::Answer`].
    /// With `screening`, on a fresh leg that sends nothing (§14.4).
    Answer {
        /// Session id.
        session: String,
        /// The remote SDP offer.
        offer: String,
        /// Screening mode.
        screening: bool,
    },
    /// Apply the remote SDP answer.
    ApplyAnswer {
        /// Session id.
        session: String,
        /// The remote SDP answer.
        sdp: String,
    },
    /// Add remote ICE candidates, as the peer's signed `info` carried them (§12.12).
    RemoteCandidates {
        /// Session id.
        session: String,
        /// The candidates (`{candidate, sdp_mid, sdp_m_line_index}`).
        #[cfg_attr(feature = "ts", tsify(type = "unknown[]"))]
        candidates: Vec<Value>,
    },
    /// Start sending media (§14.1: only after the signed answer).
    StartSending {
        /// Session id.
        session: String,
    },
    /// Stop sending media until [`MediaRequest::StartSending`] (C§4: a recording not yet accepted).
    HoldSending {
        /// Session id.
        session: String,
    },
    /// Close the session's media leg.
    Close {
        /// Session id.
        session: String,
    },
    /// Discard the offer the leg made for an `update` that was rejected or lost a glare: the media is as it was last
    /// negotiated (B§5.2, §12.8 rule 5). A video section that offer added is taken away again.
    Rollback {
        /// Session id.
        session: String,
    },
}

/// The host's answer to a [`MediaRequest`], or a media event.
#[derive(Debug, Clone, PartialEq, serde::Deserialize)]
#[cfg_attr(feature = "ts", derive(tsify::Tsify))]
#[serde(tag = "kind", rename_all = "snake_case")]
#[non_exhaustive]
pub enum MediaResult {
    /// The SDP offer asked for by [`MediaRequest::Offer`].
    Offer {
        /// Session id.
        session: String,
        /// The SDP.
        sdp: String,
    },
    /// The SDP answer asked for by [`MediaRequest::Answer`].
    Answer {
        /// Session id.
        session: String,
        /// The SDP.
        sdp: String,
    },
    /// A local ICE candidate; `None` is the end of candidates.
    Candidate {
        /// Session id.
        session: String,
        /// The candidate (`{candidate, sdp_mid, sdp_m_line_index}`), or `None` at the end.
        #[serde(default)]
        #[cfg_attr(feature = "ts", tsify(type = "unknown"))]
        candidate: Option<Value>,
    },
    /// Local ICE candidates gathered together: once ACTIVE they go in one signed `info` (§12.12).
    Candidates {
        /// Session id.
        session: String,
        /// The candidates (`{candidate, sdp_mid, sdp_m_line_index}`).
        #[cfg_attr(feature = "ts", tsify(type = "unknown[]"))]
        candidates: Vec<Value>,
    },
}

/// One media section an offer carries, as its descriptor names it (§14.2).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
#[cfg_attr(feature = "ts", derive(tsify::Tsify))]
pub struct OfferedMedia {
    /// The descriptor's `type`: `audio`, `video`, or another registered one.
    pub media: String,
    /// The descriptor's `purpose`, when it says one (a shared screen, a sign-language interpreter).
    #[serde(skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "ts", tsify(optional))]
    pub purpose: Option<String>,
}

impl OfferedMedia {
    /// What the `media` of an opened `invite`, `update` or `answer` payload carries, in its order.
    pub fn of(payload: &Value) -> Vec<OfferedMedia> {
        let text = |m: &Value, k: &str| m[k].as_str().map(String::from);
        payload["media"].as_array().into_iter().flatten()
            .filter_map(|m| text(m, "type").map(|media| OfferedMedia { media, purpose: text(m, "purpose") }))
            .collect()
    }

    fn plain(media: &str) -> OfferedMedia {
        OfferedMedia { media: media.into(), purpose: None }
    }
}

/// What `offered` has beyond `agreed`, section by section: a second video beside an agreed one is new.
fn beyond(offered: &[OfferedMedia], agreed: &[OfferedMedia]) -> Vec<OfferedMedia> {
    let mut left = agreed.to_vec();
    let new = |m: &&OfferedMedia| match left.iter().position(|a| a == *m) {
        Some(i) => {
            left.swap_remove(i);
            false
        }
        None => true,
    };
    offered.iter().filter(new).cloned().collect()
}

/// What an answer of ours with `sdp` takes of `offered`: not a section it refuses with port 0 (B§2.1), and audio
/// alone while screening (§14.4).
fn taken(offered: &[OfferedMedia], live: &[usize], sdp: Option<&str>, screening: bool) -> Vec<OfferedMedia> {
    let answer = sdp.and_then(dsip_webrtc_binding::parse_sdp);
    let refused = |i: usize| answer.as_ref().and_then(|a| a.sections.get(crate::core::section_of(live, i))).is_some_and(|s| s.port == 0);
    offered.iter().enumerate().filter(|(i, m)| !refused(*i) && (!screening || m.media == "audio")).map(|(_, m)| m.clone()).collect()
}

/// Something about a call the application shows or acts on.
#[derive(Debug, Clone, PartialEq, serde::Serialize)]
#[cfg_attr(feature = "ts", derive(tsify::Tsify))]
#[serde(tag = "event", rename_all = "snake_case")]
#[non_exhaustive]
pub enum CallEvent {
    /// An incoming call rings and waits on the user.
    Ringing {
        /// Session id.
        session: String,
    },
    /// An incoming call is left unanswered ([`AnswerPolicy::Silent`]).
    Silent {
        /// Session id.
        session: String,
    },
    /// The caller offered no SDP: the call is answered without media.
    NoOffer {
        /// Session id.
        session: String,
    },
    /// The peer sent an `update`: [`CallCommand::AnswerUpdate`] or [`CallCommand::RejectUpdate`]. One that adds
    /// nothing (a hold, an ICE restart, a recording declared) a host answers as it comes; one with `adds` it puts to
    /// the person, whose yes it is to give. Not answered by its `expires_at`, it lapses ([`CallEvent::UpdateLapsed`]):
    /// the call stays as it was.
    ///
    /// Impl: sections are compared, by `type` and `purpose`, with those the last offer and answer agreed on; a side
    /// that is being screened agreed to all its own `invite` offered (§14.4: the `update` that answers it for real
    /// brings no more). A changed direction of an agreed section is no addition: whether we send is our own choice.
    UpdateOffered {
        /// Session id.
        session: String,
        /// The update id.
        id: String,
        /// The media it adds to what the call has: `video` on an audio call, a shared screen.
        adds: Vec<OfferedMedia>,
    },
    /// The peer's `update` was not answered by its `expires_at` and can no longer be (§12.8 rule 7).
    UpdateLapsed {
        /// Session id.
        session: String,
        /// The update id.
        id: String,
    },
    /// A recording consent emission (C§4): `{render}`, `{accepted}`, `{send}` or `{blocked}`.
    Recording {
        /// Session id.
        session: String,
        /// The emission, as `dsip_recording::Consent` writes it.
        #[cfg_attr(feature = "ts", tsify(type = "unknown"))]
        emission: Value,
    },
    /// Our media is held until the other side's recording is accepted (C§4).
    RecordingHeld {
        /// Session id.
        session: String,
    },
    /// Our media is sent again after the recording was accepted.
    SendingResumed {
        /// Session id.
        session: String,
    },
    /// [`CallCommand::AcceptRecording`] with nothing to accept.
    NothingToAccept {
        /// Session id.
        session: String,
    },
}

/// What [`Calls`] hands the host: the core's events (transmit the frames, show the rest), media work, and call events.
/// Serialized as `{"media_request": …}`, `{"call": …}`, or the core event as it stands (`{"send": …}`, …).
#[derive(Debug, serde::Serialize)]
#[cfg_attr(feature = "ts", derive(tsify::Tsify))]
// tsify does not follow a variant's `untagged`
#[cfg_attr(feature = "ts", tsify(type = "{ media_request: MediaRequest } | { call: CallEvent } | CoreEvent"))]
#[allow(clippy::large_enum_variant)] // an output is built once and consumed at once
pub enum CallOut {
    /// Media work for the host.
    #[serde(rename = "media_request")]
    Media(MediaRequest),
    /// Something about a call.
    #[serde(rename = "call")]
    Call(CallEvent),
    /// An event of the core, as [`Core`] returns it.
    #[serde(untagged)]
    Core(CoreEvent),
}

/// What the application asks of a call.
#[derive(Debug, Clone, PartialEq, serde::Deserialize)]
#[cfg_attr(feature = "ts", derive(tsify::Tsify))]
#[serde(tag = "command", rename_all = "snake_case")]
#[non_exhaustive]
pub enum CallCommand {
    /// Answer (`answered_by` `user`).
    Accept {
        /// Session id.
        session: String,
    },
    /// Answer in screening mode (§14.4).
    Screen {
        /// Session id.
        session: String,
    },
    /// Ring an incoming call left to the host ([`AnswerPolicy::Host`]): `progress ringing` goes out (§12.4).
    Alert {
        /// Session id.
        session: String,
        /// Seconds it rings before it is declined `user.no-answer` (T-Ring-Local); [`RING_TIMEOUT_S`] when `None`.
        #[serde(default)]
        #[cfg_attr(feature = "ts", tsify(optional))]
        ring_timeout: Option<i64>,
    },
    /// Answer with this `answered_by` token (§14.3; a registry value, e.g. `gateway`). A call still OFFERED is
    /// alerted first (§12.4).
    AcceptAs {
        /// Session id.
        session: String,
        /// The `answered_by` token.
        answered_by: String,
    },
    /// Decline a ringing call.
    Decline {
        /// Session id.
        session: String,
    },
    /// Cancel a call we placed.
    Cancel {
        /// Session id.
        session: String,
    },
    /// End the call.
    Hangup {
        /// Session id.
        session: String,
    },
    /// Re-offer (§12.8), e.g. after changing our recording declaration.
    Update {
        /// Session id.
        session: String,
    },
    /// Escalate from screening: add the local source and re-offer `answered_by` `user` (§14.4 step 3).
    Escalate {
        /// Session id.
        session: String,
    },
    /// Add video to an audio call: re-offer with a video section appended (§12.8, B§5.3). The far end's answer says
    /// whether it takes it (B§2.1: a refused section has port 0).
    AddVideo {
        /// Session id.
        session: String,
    },
    /// Answer the peer's outstanding update.
    AnswerUpdate {
        /// Session id.
        session: String,
    },
    /// Reject the peer's outstanding update: the call goes on as it was (§12.8 rule 5).
    ///
    /// Impl: §15 has no reason for a person who does not want the media an update adds: `user.declined`, the token of a
    /// person's no to a session, says it best, and the session goes on (rule 5, whatever the token). An update that
    /// adds nothing is refused `media.unsupported` (B§5.4).
    RejectUpdate {
        /// Session id.
        session: String,
    },
    /// Send an empty `info`.
    Info {
        /// Session id.
        session: String,
    },
    /// Accept the other side's recording (C§4); a call held for it is answered now.
    AcceptRecording {
        /// Session id.
        session: String,
    },
    /// Decline the other side's recording (C§4): reject a ringing call, or end an answered one.
    DeclineRecording {
        /// Session id.
        session: String,
    },
}

/// What a call waits on the host's media for.
#[derive(Debug, Clone)]
enum Awaiting {
    Place { to: String, invite: Box<Invite> },
    Accept { answered_by: String },
    Update { answered_by: Option<&'static str> },
    AnswerUpdate { in_reply_to: String },
}

/// One call's glue state.
struct Call {
    /// For a call we placed: whom, and what the invite carried (whether it asked for video).
    placed: Option<(String, Invite)>,
    remote_offer: Option<String>,
    pending_update: Option<String>,
    /// The media of the other side's offer now waiting for our answer, and what of it is new to the call.
    offered: Vec<OfferedMedia>,
    /// Where the sections of `offered` are in that offer's SDP.
    offered_at: Vec<usize>,
    adds: Vec<OfferedMedia>,
    /// The media both sides agreed on last.
    agreed: Vec<OfferedMedia>,
    candidates: Vec<Option<Value>>,
    consent: dsip_recording::Consent,
    /// An automatic answer held until the recording is accepted (C§4): `answered_by`.
    deferred: Option<String>,
    awaiting: Option<Awaiting>,
    /// The host was asked for an offer or an answer, so it may have a media leg for the call: it is told to close it
    /// when the call ends, answered or not.
    leg: bool,
    /// Media started (the engine's `start` for this session has been acted on).
    started: bool,
    /// The leg's last offer or answer has a video section: a re-offer keeps it.
    video: bool,
    /// Our `update` is out, not yet answered or refused (§12.8 rule 2).
    updating: bool,
    /// The id of our last `update`: only its `answer` is applied (§12.8 rule 7).
    update_out: Option<String>,
    /// What `video` was before our `update`: it is that again when the update is refused or lapses (§12.8 rule 5).
    video_before: bool,
    /// The other side's candidates handed on since its last description, and whether it said they ended (B§4.2).
    remote_candidates: usize,
    remote_candidates_ended: bool,
}

impl Call {
    /// A new description of the other side is applied: its candidates and their end are counted anew (B§4.2: the end is
    /// said once per description).
    fn described(&mut self) {
        (self.remote_candidates, self.remote_candidates_ended) = (0, false);
    }

    /// Hold a candidate of ours, or their end, until it may be sent; one more than [`CANDIDATES_PER_CALL`] is left out.
    fn gathered(&mut self, candidate: Option<Value>) {
        if candidate.is_none() || self.candidates.len() < CANDIDATES_PER_CALL {
            self.candidates.push(candidate);
        }
    }

    fn new(callee: bool, policy: AcceptPolicy) -> Call {
        Call {
            placed: None,
            remote_offer: None,
            pending_update: None,
            offered: vec![],
            offered_at: vec![],
            adds: vec![],
            agreed: vec![],
            candidates: vec![],
            consent: dsip_recording::Consent::new(callee, policy),
            deferred: None,
            awaiting: None,
            leg: false,
            started: false,
            video: false,
            updating: false,
            update_out: None,
            video_before: false,
            remote_candidates: 0,
            remote_candidates_ended: false,
        }
    }
}

/// The call glue, beside a [`Core`]: every method takes the core it drives and returns what the host acts on, the
/// core's own events included, in order.
pub struct Calls {
    cfg: CallsConfig,
    calls: HashMap<String, Call>,
}

impl Calls {
    /// Call glue with this configuration.
    pub fn new(cfg: CallsConfig) -> Calls {
        Calls { cfg, calls: HashMap::new() }
    }

    /// The configuration.
    pub fn config(&self) -> &CallsConfig {
        &self.cfg
    }

    /// Whether the other side's recording holds our media in `session` (C§4).
    pub fn holds_media(&self, session: &str) -> bool {
        self.calls.get(session).is_some_and(|c| c.consent.hold_media())
    }

    /// The other side's recording in `session` as consent sees it (C§4): `{disclosure, pending, hold_media, …}`, the
    /// shape of `dsip_recording::Consent::snapshot`; `None` for a session that is not a call here.
    pub fn consent(&self, session: &str) -> Option<Value> {
        self.calls.get(session).map(|c| c.consent.snapshot())
    }

    /// Place a call to `to`; returns the new session id. With media, the invite waits for the host's SDP offer.
    ///
    /// [`crate::Error::KeyNotFound`] when `to`'s key agreement key was not found and `invite` does not say that it goes in
    /// clear then: no session was made, and no media asked for.
    ///
    /// Spec: §12.4 (invite), §16.3 (SDP in the transport descriptor), §10.4 (2.0, spec-gap 257).
    pub fn place(&mut self, core: &mut Core, to: &str, invite: Invite, now: i64) -> Result<(String, Vec<CallOut>)> {
        core.may_place(to, &invite, now)?;
        let session = core.new_id(now);
        let mut call = Call::new(false, self.cfg.recording);
        call.placed = Some((to.to_string(), invite.clone()));
        self.calls.insert(session.clone(), call);
        let out = self.offer_or_place(core, &session, to.to_string(), invite, now)?;
        Ok((session, out))
    }

    fn offer_or_place(&mut self, core: &mut Core, session: &str, to: String, invite: Invite, now: i64) -> Result<Vec<CallOut>> {
        if self.cfg.media {
            let video = invite.patch.video.unwrap_or(core.video());
            if let Some(c) = self.calls.get_mut(session) {
                c.awaiting = Some(Awaiting::Place { to, invite: Box::new(invite) });
                c.leg = true;
            }
            return Ok(vec![CallOut::Media(MediaRequest::Offer { session: session.to_string(), add_source: false, video })]);
        }
        self.run(core, Command::PlaceCall { session: session.to_string(), to, invite }, now)
    }

    /// Pass the core's events through the glue: every event is returned as [`CallOut::Core`], followed by what the
    /// glue does about it. Hosts call this with the output of [`Core::inbound`], [`Core::tick`] and [`Core::resolved`].
    pub fn observe(&mut self, core: &mut Core, events: Vec<CoreEvent>, now: i64) -> Result<Vec<CallOut>> {
        let mut out = vec![];
        for ev in events {
            let reactions = self.react(core, &ev, now)?;
            out.push(CallOut::Core(ev));
            out.extend(reactions);
        }
        out.extend(self.lapsed(core));
        out.extend(self.ended(core));
        Ok(out)
    }

    /// Let go of the calls that are over, in whatever way: declined, cancelled, never answered, hung up, refused, or
    /// replaced. The host closes the leg of each, once, whether or not its media ever started.
    fn ended(&mut self, core: &Core) -> Vec<CallOut> {
        let mut over: Vec<String> = self.calls.iter()
            .filter(|(s, c)| match core.endpoint().session(s).map(|x| x.state) {
                Some(state) => state == SessionState::Ended,
                // not placed yet: it waits on the host's offer
                None => !matches!(c.awaiting, Some(Awaiting::Place { .. })),
            })
            .map(|(s, _)| s.clone())
            .collect();
        over.sort();
        let legs = over.into_iter().filter(|s| self.calls.remove(s).is_some_and(|c| c.leg));
        legs.map(|session| CallOut::Media(MediaRequest::Close { session })).collect()
    }

    /// §12.8 rule 7: what the glue does about updates the engine no longer holds, though nothing answered them: they
    /// were not answered by their `expires_at`. Ours is treated as rejected, so its offer is rolled back (B§5.2) and
    /// the call keeps the media it had; theirs can no longer be answered, and the application is told.
    fn lapsed(&mut self, core: &Core) -> Vec<CallOut> {
        let mut out = vec![];
        for (sid, call) in &mut self.calls {
            let Some(s) = core.endpoint().session(sid).filter(|s| s.state == SessionState::Active) else { continue };
            let held = s.outstanding.as_ref().map(|o| o.id.as_str());
            if call.updating && held.is_none() {
                call.updating = false;
                call.video = call.video_before;
                if self.cfg.media {
                    out.push(CallOut::Media(MediaRequest::Rollback { session: sid.clone() }));
                }
            }
            // theirs: waiting for the application, or for the host's SDP answer
            let answering = match &call.awaiting {
                Some(Awaiting::AnswerUpdate { in_reply_to }) => Some(in_reply_to.clone()),
                _ => None,
            };
            if let Some(id) = call.pending_update.clone().or(answering).filter(|id| held != Some(id.as_str())) {
                call.pending_update = None;
                if matches!(&call.awaiting, Some(Awaiting::AnswerUpdate { .. })) {
                    call.awaiting = None;
                }
                out.push(CallOut::Call(CallEvent::UpdateLapsed { session: sid.clone(), id }));
            }
        }
        out
    }

    /// Run a core command and observe its events.
    fn run(&mut self, core: &mut Core, cmd: Command, now: i64) -> Result<Vec<CallOut>> {
        let events = core.command(cmd, now)?;
        self.observe(core, events, now)
    }

    fn local(&mut self, core: &mut Core, ev: LocalEvent, now: i64) -> Result<Vec<CallOut>> {
        self.run(core, Command::Engine(ev), now)
    }

    fn react(&mut self, core: &mut Core, ev: &CoreEvent, now: i64) -> Result<Vec<CallOut>> {
        match ev {
            // §12.2: nothing of a message the engine refused is applied; an invite it refused opened no session
            CoreEvent::Received { refused: true, .. } => Ok(vec![]),
            CoreEvent::Received { message, payload, .. } => {
                let sid = message.session_id().to_string();
                self.received(core, &sid, &message.msg_type, &message.id, payload, now)
            }
            CoreEvent::Emission(Emission::Media(m)) => self.media_command(core, *m, now),
            _ => Ok(vec![]),
        }
    }

    fn received(&mut self, core: &mut Core, sid: &str, msg_type: &str, id: &str, payload: &Value, now: i64) -> Result<Vec<CallOut>> {
        let mut out = vec![];
        let media = self.cfg.media;
        let remote_sdp = payload.pointer("/transports/0/sdp").and_then(Value::as_str).map(String::from);
        let offered = core.endpoint().session(sid).map(|s| s.state) == Some(SessionState::Offered);
        if msg_type == "invite" && offered && self.cfg.one_call && self.busy(core, sid) {
            // §12.4: a callee rejects from ALERTING
            let mut out = self.local(core, LocalEvent::Alert { session: sid.to_string(), ring_timeout: Some(AUTO_RING_TIMEOUT_S) }, now)?;
            out.extend(self.local(core, LocalEvent::Decline { session: sid.to_string(), reason: Some("user.busy".into()) }, now)?);
            return Ok(out);
        }
        if msg_type == "invite" && offered {
            let mut call = Call::new(true, self.cfg.recording);
            call.remote_offer = remote_sdp.clone();
            call.offered = OfferedMedia::of(payload);
            call.offered_at = crate::core::live_sections(call.remote_offer.as_deref());
            self.calls.insert(sid.to_string(), call);
        }
        let Some(call) = self.calls.get_mut(sid) else { return Ok(out) };
        // C§4: the other side's recording declaration: render it, hold our media, or decline
        let mut decline: Option<String> = None;
        if matches!(msg_type, "invite" | "answer" | "update") {
            for e in call.consent.received(msg_type, payload.get("recording")) {
                if let Some(send) = e.get("send") {
                    decline = send["type"].as_str().map(String::from);
                }
                out.push(CallOut::Call(CallEvent::Recording { session: sid.to_string(), emission: e }));
            }
            if call.consent.hold_media() {
                if media {
                    out.push(CallOut::Media(MediaRequest::HoldSending { session: sid.to_string() }));
                }
                out.push(CallOut::Call(CallEvent::RecordingHeld { session: sid.to_string() }));
            }
            if decline.as_deref() == Some("bye") {
                out.extend(self.local(core, LocalEvent::Hangup { session: sid.to_string(), reason: Some(dsip_recording::DECLINED.into()) }, now)?);
            }
        }
        // a recording declined just now ended the call: there is no more to do for it
        let Some(call) = self.calls.get_mut(sid) else { return Ok(out) };
        match msg_type {
            "invite" if offered => {
                let silent = matches!(self.cfg.answer, AnswerPolicy::Silent | AnswerPolicy::Host);
                if media && !silent && remote_sdp.is_none() {
                    out.push(CallOut::Call(CallEvent::NoOffer { session: sid.to_string() }));
                }
                let policy = if decline.is_some() {
                    None // C§4: declined by standing policy — ring, then reject policy.recording-declined
                } else if call.consent.pending() && matches!(self.cfg.answer, AnswerPolicy::Accept | AnswerPolicy::Screen) {
                    // C§4: never answer before acceptance
                    call.deferred = Some(if self.cfg.answer == AnswerPolicy::Screen { "screening" } else { "user" }.to_string());
                    Some(AnswerPolicy::Ring)
                } else {
                    Some(self.cfg.answer)
                };
                let s = sid.to_string();
                match policy {
                    None => {
                        out.extend(self.local(core, LocalEvent::Alert { session: s.clone(), ring_timeout: Some(AUTO_RING_TIMEOUT_S) }, now)?);
                        out.extend(self.local(core, LocalEvent::Decline { session: s, reason: Some(dsip_recording::DECLINED.into()) }, now)?);
                    }
                    Some(AnswerPolicy::Accept | AnswerPolicy::Screen) => {
                        out.extend(self.local(core, LocalEvent::Alert { session: s.clone(), ring_timeout: Some(AUTO_RING_TIMEOUT_S) }, now)?);
                        let answered_by = if self.cfg.answer == AnswerPolicy::Screen { "screening" } else { "user" };
                        out.extend(self.answer(core, &s, answered_by, now)?);
                    }
                    Some(AnswerPolicy::Decline) => {
                        out.extend(self.local(core, LocalEvent::Alert { session: s.clone(), ring_timeout: Some(AUTO_RING_TIMEOUT_S) }, now)?);
                        out.extend(self.local(core, LocalEvent::Decline { session: s, reason: None }, now)?);
                    }
                    Some(AnswerPolicy::Silent) => out.push(CallOut::Call(CallEvent::Silent { session: s })),
                    Some(AnswerPolicy::Host) => {}
                    Some(AnswerPolicy::Ring) => {
                        out.extend(self.local(core, LocalEvent::Alert { session: s.clone(), ring_timeout: Some(RING_TIMEOUT_S) }, now)?);
                        out.push(CallOut::Call(CallEvent::Ringing { session: s }));
                    }
                }
            }
            "update" => {
                // §12.8 rule 3: ours was out too. The engine kept the one with the smaller id: theirs stands only if
                // it is the session's outstanding update now.
                let stands = core.endpoint().session(sid).and_then(|s| s.outstanding.as_ref()).is_some_and(|o| o.id == id);
                if !stands {
                    return Ok(out);
                }
                if call.updating {
                    call.video = call.video_before;
                    call.update_out = None;
                }
                if std::mem::take(&mut call.updating) && media {
                    // ours lost: its offer is discarded before theirs is answered (B§5.2)
                    out.push(CallOut::Media(MediaRequest::Rollback { session: sid.to_string() }));
                }
                call.pending_update = Some(id.to_string());
                call.offered_at = crate::core::live_sections(remote_sdp.as_deref());
                if media {
                    call.remote_offer = remote_sdp;
                }
                call.offered = OfferedMedia::of(payload);
                call.adds = beyond(&call.offered, &call.agreed);
                out.push(CallOut::Call(CallEvent::UpdateOffered { session: sid.to_string(), id: id.to_string(), adds: call.adds.clone() }));
            }
            // §12.8 rule 5: our update refused; the session, and the media, stay as they were
            "reject" | "error" if call.updating && core.endpoint().session(sid).is_some_and(|s| s.state == SessionState::Active && s.outstanding.is_none()) => {
                call.updating = false;
                call.update_out = None;
                call.video = call.video_before;
                if media {
                    out.push(CallOut::Media(MediaRequest::Rollback { session: sid.to_string() }));
                }
            }
            // §12.8 rule 7: the answer to an update that lapsed, or that was never ours, is not applied. The one to
            // ours that lapsed (`update_out` is kept by a lapse alone) was applied by its sender, so the two sides
            // differ about the media: a new update is sent to make them agree again (SHOULD), once.
            "answer" if payload.get("in_reply_to").is_some() && (!call.updating || payload["in_reply_to"].as_str() != call.update_out.as_deref()) => {
                if !call.updating && call.update_out.is_some() && payload["in_reply_to"].as_str() == call.update_out.as_deref() {
                    call.update_out = None;
                    out.extend(self.update(core, sid.to_string(), false, false, now)?);
                }
            }
            "answer" => {
                call.agreed = OfferedMedia::of(payload);
                if payload["answered_by"] == "screening" && !call.updating {
                    // §14.4: what our invite offered is what the answer for real may bring
                    let video = call.video || call.placed.as_ref().is_some_and(|(_, i)| i.patch.video == Some(true));
                    call.agreed = [Some("audio"), video.then_some("video")].into_iter().flatten().map(OfferedMedia::plain).collect();
                }
                call.updating = false;
                call.update_out = None;
                call.described();
                if let (true, Some(sdp)) = (media, remote_sdp) {
                    out.push(CallOut::Media(MediaRequest::ApplyAnswer { session: sid.to_string(), sdp }));
                }
            }
            "info" if media && payload["about"] == "transport:webrtc" => {
                // B§4.2: candidates after the end are ignored, and a repeated end is tolerated
                if call.remote_candidates_ended {
                    return Ok(out);
                }
                call.remote_candidates_ended = payload["data"]["end_of_candidates"] == true;
                let sent = payload["data"]["candidates"].as_array().map(Vec::as_slice).unwrap_or_default();
                let candidates: Vec<Value> = sent.iter().take(CANDIDATES_PER_CALL - call.remote_candidates).cloned().collect();
                call.remote_candidates += candidates.len();
                if candidates.is_empty() && !sent.is_empty() {
                    return Ok(out);
                }
                out.push(CallOut::Media(MediaRequest::RemoteCandidates { session: sid.to_string(), candidates }));
            }
            _ => {}
        }
        Ok(out)
    }

    /// Whether a call other than `sid` is up: placed and waiting on its offer, or a session not yet ended.
    fn busy(&self, core: &Core, sid: &str) -> bool {
        self.calls.keys().any(|s| s != sid && !matches!(core.endpoint().session(s).map(|x| x.state), Some(SessionState::Ended)))
    }

    /// The engine's media command (§14.1). It names no session: it is about the call the engine just moved, found by
    /// state — `start` for an ACTIVE call whose media has not started.
    fn media_command(&mut self, core: &mut Core, m: MediaCommand, now: i64) -> Result<Vec<CallOut>> {
        if !self.cfg.media {
            return Ok(vec![]);
        }
        let mut out = vec![];
        let mut sessions: Vec<String> = self.calls.keys().cloned().collect();
        sessions.sort();
        for sid in sessions {
            let state = core.endpoint().session(&sid).map(|s| s.state);
            let Some(call) = self.calls.get_mut(&sid) else { continue };
            let hold = call.consent.hold_media();
            match m {
                MediaCommand::Start if state == Some(SessionState::Active) && !call.started => {
                    call.started = true;
                    if !hold {
                        out.push(CallOut::Media(MediaRequest::StartSending { session: sid.clone() })); // §14.1: only now
                    }
                    out.extend(self.flush(core, &sid, now)?);
                }
                MediaCommand::ApplyUpdate if state == Some(SessionState::Active) && call.started && !hold => {
                    out.push(CallOut::Media(MediaRequest::StartSending { session: sid.clone() }));
                }
                // `stop` is about a call that ended: [`Calls::ended`] closes its leg
                _ => {}
            }
        }
        Ok(out)
    }

    /// Send the buffered candidates in a signed `info` once the session is ACTIVE (§12.12).
    fn flush(&mut self, core: &mut Core, sid: &str, now: i64) -> Result<Vec<CallOut>> {
        let active = core.endpoint().session(sid).map(|s| s.state) == Some(SessionState::Active);
        let Some(call) = self.calls.get_mut(sid) else { return Ok(vec![]) };
        if call.candidates.is_empty() || !active {
            return Ok(vec![]);
        }
        let batch = std::mem::take(&mut call.candidates);
        let end = batch.iter().any(Option::is_none);
        let candidates: Vec<Value> = batch.into_iter().flatten().collect();
        self.run(core, Command::Info { session: sid.to_string(), data: json!({"candidates": candidates, "end_of_candidates": end}) }, now)
    }

    /// Answer `sid`: with media and a remote offer, ask the host for the SDP answer first.
    fn answer(&mut self, core: &mut Core, sid: &str, answered_by: &str, now: i64) -> Result<Vec<CallOut>> {
        let media = self.cfg.media;
        let Some(call) = self.calls.get_mut(sid) else { return Ok(vec![]) };
        if let (true, Some(offer)) = (media, call.remote_offer.take()) {
            call.awaiting = Some(Awaiting::Accept { answered_by: answered_by.to_string() });
            call.leg = true;
            let screening = answered_by == "screening";
            return Ok(vec![CallOut::Media(MediaRequest::Answer { session: sid.to_string(), offer, screening })]);
        }
        self.accept(core, sid.to_string(), answered_by.to_string(), None, now)
    }

    /// Answer now: a session still OFFERED is alerted first (§12.4: a callee answers from ALERTING).
    fn accept(&mut self, core: &mut Core, session: String, answered_by: String, sdp: Option<String>, now: i64) -> Result<Vec<CallOut>> {
        let mut out = vec![];
        if let Some(call) = self.calls.get_mut(&session) {
            call.agreed = taken(&call.offered, &call.offered_at, sdp.as_deref(), answered_by == "screening");
        }
        if core.endpoint().session(&session).map(|s| s.state) == Some(SessionState::Offered) {
            out.extend(self.local(core, LocalEvent::Alert { session: session.clone(), ring_timeout: Some(AUTO_RING_TIMEOUT_S) }, now)?);
        }
        out.extend(self.run(core, Command::Accept { session, answered_by: Some(answered_by), sdp }, now)?);
        Ok(out)
    }

    /// Hand back the result of a [`MediaRequest`], or a local candidate.
    pub fn media(&mut self, core: &mut Core, result: MediaResult, now: i64) -> Result<Vec<CallOut>> {
        match result {
            MediaResult::Candidate { session, candidate } => {
                let Some(call) = self.calls.get_mut(&session) else { return Ok(vec![]) };
                call.gathered(candidate);
                self.flush(core, &session, now)
            }
            MediaResult::Candidates { session, candidates } => {
                let Some(call) = self.calls.get_mut(&session) else { return Ok(vec![]) };
                candidates.into_iter().for_each(|c| call.gathered(Some(c)));
                self.flush(core, &session, now)
            }
            MediaResult::Offer { session, sdp } | MediaResult::Answer { session, sdp } => {
                let Some(call) = self.calls.get_mut(&session) else { return Ok(vec![]) };
                let Some(awaiting) = call.awaiting.take() else { return Ok(vec![]) };
                if matches!(awaiting, Awaiting::Update { .. }) {
                    call.video_before = call.video;
                }
                call.video = crate::core::carries_video(&sdp);
                call.updating = matches!(awaiting, Awaiting::Update { .. });
                let sdp = Some(sdp);
                let cmd = match awaiting {
                    Awaiting::Place { to, invite } => {
                        let mut invite = *invite;
                        invite.sdp = sdp;
                        Command::PlaceCall { session, to, invite }
                    }
                    Awaiting::Accept { answered_by } => return self.accept(core, session, answered_by, sdp, now),
                    Awaiting::Update { answered_by } => {
                        let id = core.new_id(now);
                        call.update_out = Some(id.clone());
                        let adds_video = call.video && !call.agreed.contains(&OfferedMedia::plain("video"));
                        let validity = adds_video.then_some(ADDED_MEDIA_VALIDITY_S);
                        Command::Update { session, id, answered_by: answered_by.map(String::from), validity, sdp }
                    }
                    Awaiting::AnswerUpdate { in_reply_to } => {
                        call.agreed = taken(&call.offered, &call.offered_at, sdp.as_deref(), false);
                        Command::AnswerUpdate { session, in_reply_to, answered_by: Some("user".into()), sdp }
                    }
                };
                self.run(core, cmd, now)
            }
        }
    }

    /// Re-offer: with media, ask the host for the SDP offer first; escalating adds the local source (§14.4), and
    /// `add_video` a video section (B§5.3). A call that has video keeps it.
    fn update(&mut self, core: &mut Core, session: String, escalate: bool, add_video: bool, now: i64) -> Result<Vec<CallOut>> {
        let answered_by = escalate.then_some("user");
        if let (true, Some(call)) = (self.cfg.media, self.calls.get_mut(&session)) {
            // §12.8 rule 2: one update outstanding per session, either direction; a second is not sent
            let busy = call.updating || call.pending_update.is_some() || matches!(call.awaiting, Some(Awaiting::Update { .. } | Awaiting::AnswerUpdate { .. }));
            if busy || core.endpoint().session(&session).is_none_or(|s| s.state != SessionState::Active || s.outstanding.is_some()) {
                return Ok(vec![]);
            }
            call.awaiting = Some(Awaiting::Update { answered_by });
            call.leg = true;
            let video = add_video || call.video || core.video();
            return Ok(vec![CallOut::Media(MediaRequest::Offer { session, add_source: escalate, video })]);
        }
        let id = core.new_id(now);
        self.run(core, Command::Update { session, id, answered_by: answered_by.map(String::from), validity: None, sdp: None }, now)
    }

    /// Do what the application asks of a call.
    pub fn command(&mut self, core: &mut Core, cmd: CallCommand, now: i64) -> Result<Vec<CallOut>> {
        let media = self.cfg.media;
        // A call ended before the host produced its offer never reached the engine: it is dropped here.
        if let CallCommand::Cancel { session } | CallCommand::Hangup { session } = &cmd {
            if let (None, Some(leg)) = (core.endpoint().session(session), self.calls.get(session).map(|c| c.leg)) {
                self.calls.remove(session);
                return Ok(if leg { vec![CallOut::Media(MediaRequest::Close { session: session.clone() })] } else { vec![] });
            }
        }
        match cmd {
            CallCommand::Accept { session } => self.answer(core, &session, "user", now),
            CallCommand::AcceptAs { session, answered_by } => self.answer(core, &session, &answered_by, now),
            CallCommand::Alert { session, ring_timeout } => {
                self.local(core, LocalEvent::Alert { session, ring_timeout: Some(ring_timeout.unwrap_or(RING_TIMEOUT_S)) }, now)
            }
            CallCommand::Screen { session } => self.answer(core, &session, "screening", now),
            CallCommand::Decline { session } => self.local(core, LocalEvent::Decline { session, reason: None }, now),
            CallCommand::Cancel { session } => self.local(core, LocalEvent::Cancel { session }, now),
            CallCommand::Hangup { session } => self.local(core, LocalEvent::Hangup { session, reason: None }, now),
            CallCommand::Info { session } => self.local(core, LocalEvent::Info { session }, now),
            CallCommand::Update { session } => self.update(core, session, false, false, now),
            CallCommand::Escalate { session } => self.update(core, session, true, false, now),
            CallCommand::AddVideo { session } => self.update(core, session, false, true, now),
            CallCommand::AnswerUpdate { session } => {
                let Some(call) = self.calls.get_mut(&session) else { return Ok(vec![]) };
                let Some(in_reply_to) = call.pending_update.take() else { return Ok(vec![]) };
                if let (true, Some(offer)) = (media, call.remote_offer.take()) {
                    call.awaiting = Some(Awaiting::AnswerUpdate { in_reply_to });
                    call.leg = true;
                    call.described();
                    return Ok(vec![CallOut::Media(MediaRequest::Answer { session, offer, screening: false })]);
                }
                call.agreed = call.offered.clone();
                self.run(core, Command::AnswerUpdate { session, in_reply_to, answered_by: Some("user".into()), sdp: None }, now)
            }
            CallCommand::RejectUpdate { session } => {
                let Some(call) = self.calls.get_mut(&session) else { return Ok(vec![]) };
                let Some(in_reply_to) = call.pending_update.take() else { return Ok(vec![]) };
                let reason = if call.adds.is_empty() { "media.unsupported" } else { "user.declined" };
                self.local(core, LocalEvent::RejectUpdate { session, in_reply_to, reason: reason.into() }, now)
            }
            CallCommand::AcceptRecording { session } => {
                let Some(call) = self.calls.get_mut(&session) else { return Ok(vec![]) };
                let emitted = call.consent.accept();
                if emitted.is_empty() {
                    return Ok(vec![CallOut::Call(CallEvent::NothingToAccept { session })]);
                }
                let deferred = call.deferred.take();
                let mut out: Vec<CallOut> =
                    emitted.into_iter().map(|e| CallOut::Call(CallEvent::Recording { session: session.clone(), emission: e })).collect();
                if let Some(answered_by) = deferred {
                    out.extend(self.answer(core, &session, &answered_by, now)?);
                } else if media && core.endpoint().session(&session).map(|s| s.state) == Some(SessionState::Active) {
                    out.push(CallOut::Media(MediaRequest::StartSending { session: session.clone() }));
                    out.push(CallOut::Call(CallEvent::SendingResumed { session }));
                }
                Ok(out)
            }
            CallCommand::DeclineRecording { session } => {
                let Some(call) = self.calls.get_mut(&session) else { return Ok(vec![]) };
                call.deferred = None;
                let mut out = vec![];
                for e in call.consent.decline_now() {
                    let reason = Some(dsip_recording::DECLINED.to_string());
                    let ev = if e["send"]["type"] == "reject" {
                        LocalEvent::Decline { session: session.clone(), reason }
                    } else {
                        LocalEvent::Hangup { session: session.clone(), reason }
                    };
                    out.push(CallOut::Call(CallEvent::Recording { session: session.clone(), emission: e }));
                    out.extend(self.local(core, ev, now)?);
                }
                Ok(out)
            }
        }
    }
}
