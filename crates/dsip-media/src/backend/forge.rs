//! The forge-media backend: `forge-webrtc` 0.3's endpoint-shaped
//! `PeerConnection` (the project's own stack; `impl/docs/forge-media-plan.md`).
//!
//! Spec: see `leg` — this module satisfies that surface with forge. The
//! mapping is one-to-one with the WebRTC Media Binding draft, Appendix C:
//! answerer role (`set_remote_offer` + `create_answer`, DTLS role from
//! `a=setup`), trickle-out (`PeerEvent::LocalCandidate` → [`MediaEvent::Candidate`],
//! `GatheringComplete` → `Candidate(None)`), single-leg media
//! (`AudioSender::send_audio` / `PeerEvent::Rtp`), re-offer on the same
//! transport (`create_offer` after `Connected`; a screening leg starts
//! `RecvOnly` and [`ForgeLeg::add_source`] switches it to `SendRecv`).
//!
//! Video (B§3.4, [`crate::video`]): forge's video section (`PeerConfig.video`)
//! carries pre-built RTP; this module packetizes the host's coded frames
//! (`forge_rtp::video::packetize`), keeps them for retransmission
//! (`RtxCache`, answering NACK), assembles what arrives (`FrameAssembler`),
//! NACKs what is missing and asks for a keyframe (PLI, gated by
//! [`crate::video::KEYFRAME_INTERVAL`]) when a frame cannot be repaired. The
//! far end's PLI, FIR and REMB go to the host's encoder as
//! [`VideoRequest`]s.
//!
//! Impl: `PeerConnection` methods take `&mut self`, so it sits behind a tokio
//! mutex; the event pump is spawned on the first offer/answer (that is when
//! forge creates its transport and event channel).

use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU16, AtomicU64, Ordering};
use std::sync::Arc;

use bytes::Bytes;
use forge_rtp::rtcp::{PayloadFeedback, PsFeedback, RtpFeedback, TransportFeedback};
use forge_rtp::rtp::{RtpHeader, RtpPacket};
use forge_rtp::video::{packetize, AssemblerEvent, CodedFrame, FrameAssembler, KeyframeRequestGate, RtxCache};
use forge_webrtc::{AudioCodec, Direction, PeerConfig, PeerConnection, PeerEvent, RtcpPacket, TransportConfig, TurnServer,
                   VideoCodec, VideoSender};
use tokio::sync::{mpsc, Mutex};

use crate::error::{At as _, Result};
use crate::leg::{Candidate, MediaConfig, MediaEvent, Stats};
use crate::ogg::{rtp_packet, Recorder};
use crate::source::{self, Source, FRAME_SAMPLES};
use crate::video::{VideoConfig, VideoFrame, VideoRequest, KEYFRAME_INTERVAL};

/// The largest RTP payload a video packet carries: under a 1,500-byte MTU with IP, UDP, SRTP and RTP headers.
const VIDEO_MAX_PAYLOAD: usize = 1_200;

/// Video packets kept for retransmission: about a second of 1 Mbit/s video.
const RTX_PACKETS: usize = 512;

/// The forge codec for a DSIP video codec id (B§3.4).
fn forge_codec(id: &str) -> Option<VideoCodec> {
    match id {
        crate::video::H264 => Some(VideoCodec::H264),
        crate::video::VP8 => Some(VideoCodec::VP8),
        _ => None,
    }
}

/// This leg's video: the host's channels, and the packets kept for retransmission.
struct Video {
    cfg: VideoConfig,
    rtx: std::sync::Mutex<RtxCache>,
    frames_in: AtomicU64,
    frames_out: AtomicU64,
    keyframes_asked: AtomicU64,
    /// Set when the section is taken away again ([`ForgeLeg::drop_video`]): its sender lets go of the host's feed.
    gone: tokio::sync::watch::Sender<bool>,
}

impl Video {
    fn new(cfg: VideoConfig) -> Arc<Video> {
        Arc::new(Video {
            cfg,
            rtx: std::sync::Mutex::new(RtxCache::new(RTX_PACKETS)),
            frames_in: AtomicU64::new(0),
            frames_out: AtomicU64::new(0),
            keyframes_asked: AtomicU64::new(0),
            gone: tokio::sync::watch::channel(false).0,
        })
    }
}

/// The video section forge offers or answers for `v` (B§3.4).
fn forge_video(v: &VideoConfig) -> forge_webrtc::VideoConfig {
    forge_webrtc::VideoConfig {
        codecs: v.codecs.iter().filter_map(|id| forge_codec(id)).map(|c| (c, c.default_payload_type())).collect(),
        direction: match (v.source.is_some(), v.sink.is_some()) {
            (true, true) => Direction::SendRecv,
            (true, false) => Direction::SendOnly,
            (false, true) => Direction::RecvOnly,
            (false, false) => Direction::Inactive,
        },
        // B§3.4 (spec-gap 181): constrained baseline, which every endpoint doing video decodes
        h264_profile_level_id: "42e01f".into(),
        max_kbps: v.max_kbps,
        content: false,
        // one camera stream, one encoding, no transport-wide feedback: as before forge had them
        ..forge_webrtc::VideoConfig::default()
    }
}

/// A forge peer connection with one audio track.
pub struct ForgeLeg {
    pc: Arc<Mutex<PeerConnection>>,
    source: Source,
    record: Option<PathBuf>,
    events_tx: mpsc::UnboundedSender<MediaEvent>,
    pub(crate) events: mpsc::UnboundedReceiver<MediaEvent>,
    pump_started: AtomicBool,
    packets_in: Arc<AtomicU64>,
    bytes_in: Arc<AtomicU64>,
    frames_out: Arc<AtomicU64>,
    sending: Arc<AtomicBool>,
    /// Set while what [`ForgeLeg::play`] last started goes on.
    playing: std::sync::Mutex<Arc<AtomicBool>>,
    /// What arrives is handed on ([`crate::MediaLeg::listen`]).
    pub(crate) listening: Arc<AtomicBool>,
    tap_in: Option<mpsc::UnboundedSender<Bytes>>,
    tap_out: Option<mpsc::UnboundedSender<Bytes>>,
    /// The video section, from the leg's making or added to a call under way ([`ForgeLeg::add_video`]); shared with
    /// the pump, which reads it when the first video packet comes.
    video: Arc<std::sync::Mutex<Option<Arc<Video>>>>,
    /// The sequence number of the next video packet: one row for the leg's life, whatever camera sends. SRTP takes a number
    /// from before for an old packet, so a camera turned on again goes on where the last one stopped.
    video_seq: Arc<AtomicU16>,
    /// Set when the leg closes; dropped with it. The video sender ends on either, letting go of the host's feed for
    /// the next leg (a host makes every leg from one [`VideoConfig`]).
    closed: tokio::sync::watch::Sender<bool>,
}

impl ForgeLeg {
    /// Build the peer connection; nothing is sent until [`ForgeLeg::start_sending`].
    pub async fn new(cfg: MediaConfig) -> Result<ForgeLeg> {
        let direction = match (&cfg.source, cfg.send_only) {
            (Source::None, _) => Direction::RecvOnly,
            (_, true) => Direction::SendOnly,
            _ => Direction::SendRecv,
        };
        let pc = PeerConnection::with_config(PeerConfig {
            stun_servers: cfg.stun.clone(),
            direction,
            // Opus only, as before forge offered a codec list: the recorder and the speech checks expect it
            codecs: vec![(AudioCodec::Opus, 111)],
            dtmf: false,
            video: cfg.video.as_ref().map(forge_video),
            transport: TransportConfig {
                turn_servers: cfg
                    .turn
                    .iter()
                    .map(|t| TurnServer::new(t.uri.clone(), t.username.clone(), t.password.clone()))
                    .collect(),
                // B§7.1: the SRTP keys wait for the host's word on how they are derived ([`ForgeLeg::set_keys`])
                await_keying_transform: cfg.await_keys,
                ..TransportConfig::default()
            },
        })
        .await
        .at("peer connection")?;
        let (events_tx, events) = mpsc::unbounded_channel();
        Ok(ForgeLeg {
            pc: Arc::new(Mutex::new(pc)),
            source: cfg.source,
            record: cfg.record,
            events_tx,
            events,
            pump_started: AtomicBool::new(false),
            packets_in: Arc::new(AtomicU64::new(0)),
            bytes_in: Arc::new(AtomicU64::new(0)),
            frames_out: Arc::new(AtomicU64::new(0)),
            sending: Arc::new(AtomicBool::new(false)),
            playing: Default::default(),
            // Impl: the first one is taken from the clock, as RFC 3550 §5.1 asks it not be predictable
            video_seq: Arc::new(AtomicU16::new(std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.subsec_nanos() as u16))),
            listening: Arc::new(AtomicBool::new(true)),
            closed: tokio::sync::watch::channel(false).0,
            tap_in: cfg.tap_in,
            tap_out: cfg.tap_out,
            video: Arc::new(std::sync::Mutex::new(cfg.video.map(Video::new))),
        })
    }

    /// The leg's video section, if it has one.
    fn video(&self) -> Option<Arc<Video>> {
        self.video.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }

    /// Forward forge events to the host once the transport exists.
    async fn ensure_pump(&self) {
        if self.pump_started.swap(true, Ordering::SeqCst) {
            return;
        }
        let Some(mut rx) = self.pc.lock().await.take_events() else {
            self.pump_started.store(false, Ordering::SeqCst);
            return;
        };
        let (tx, pi, bi, record) = (self.events_tx.clone(), self.packets_in.clone(), self.bytes_in.clone(), self.record.clone());
        let (tap_in, listening) = (self.tap_in.clone(), self.listening.clone());
        let (pc, video) = (self.pc.clone(), self.video.clone());
        tokio::spawn(async move {
            let mut rec: Option<Recorder> = None;
            let mut first = true;
            // made when the leg has a video section: from the start, or once one is added to the call
            let mut inbound: Option<Inbound> = None;
            let slot = video;
            let pc_for_video = pc;
            while let Some(ev) = rx.recv().await {
                match ev {
                    PeerEvent::LocalCandidate(c) => {
                        // forge emits the `candidate:` attribute form; BUNDLE means one section, mid 0.
                        let _ = tx.send(MediaEvent::Candidate(Some(Candidate {
                            candidate: c.to_sdp_attribute(),
                            sdp_mid: Some("0".into()),
                            sdp_m_line_index: Some(0),
                        })));
                    }
                    PeerEvent::GatheringComplete => {
                        let _ = tx.send(MediaEvent::Candidate(None));
                    }
                    PeerEvent::IceConnected { local, remote } => {
                        let _ = tx.send(MediaEvent::State(format!("ice connected {local} ↔ {remote}")));
                    }
                    PeerEvent::Connected => {
                        let _ = tx.send(MediaEvent::State("connected".into()));
                    }
                    PeerEvent::Failed(why) => {
                        let _ = tx.send(MediaEvent::State(format!("failed: {why}")));
                    }
                    PeerEvent::VideoRtp(pkt) if listening.load(Ordering::SeqCst) => {
                        if let Some(v) = Inbound::of(&mut inbound, &slot, &pc_for_video) {
                            v.packet(pkt).await;
                        }
                    }
                    // no shared-screen section is offered or accepted
                    // a second camera stream or a screen share: this leg asked for neither
                    PeerEvent::VideoRtp(_) | PeerEvent::ContentRtp(_) | PeerEvent::StreamRtp(..) => {}
                    PeerEvent::Closed => {
                        let _ = tx.send(MediaEvent::State("closed".into()));
                        break;
                    }
                    PeerEvent::Rtp(pkt) => {
                        if first {
                            first = false;
                            rec = record.as_deref().and_then(Recorder::open);
                            let _ = tx.send(MediaEvent::FirstPacket);
                        }
                        pi.fetch_add(1, Ordering::Relaxed);
                        bi.fetch_add(pkt.payload.len() as u64, Ordering::Relaxed);
                        if let Some(t) = tap_in.as_ref().filter(|_| listening.load(Ordering::SeqCst)) {
                            let _ = t.send(pkt.payload.clone());
                        }
                        if let Some(r) = rec.as_mut() {
                            let h = &pkt.header;
                            let (seq, ts, ssrc) = (h.sequence_number, h.timestamp, h.ssrc);
                            r.write(&rtp_packet(h.payload_type(), h.marker(), seq, ts, ssrc, pkt.payload.clone()));
                        }
                    }
                    PeerEvent::Rtcp(packets) => {
                        if let Some(v) = Inbound::of(&mut inbound, &slot, &pc_for_video) {
                            v.feedback(&packets).await;
                        }
                    }
                }
            }
            if let Some(mut r) = rec.take() {
                r.close();
            }
        });
    }

    /// Add a local audio source to a leg that was created receive-only (screening →
    /// user escalation, §14.4 step 3); the next [`ForgeLeg::create_offer`] re-offers
    /// `sendrecv`. No-op if a source exists.
    pub async fn add_source(&mut self, source: Source) -> Result<()> {
        if self.source != Source::None || source == Source::None {
            return Ok(());
        }
        self.pc.lock().await.set_direction(Direction::SendRecv);
        self.source = source;
        self.sending.store(false, Ordering::SeqCst);
        Ok(())
    }

    /// Add a video section to a leg made without one (B§5.3): the next [`ForgeLeg::create_offer`] offers it, the next
    /// [`ForgeLeg::accept_offer`] takes one offered. A leg already sending sends the camera once the section is
    /// negotiated. A section that only receives is given `cfg`'s source; one that sends is left as it is.
    pub async fn add_video(&mut self, cfg: VideoConfig) -> Result<()> {
        if self.video().is_some_and(|v| v.cfg.source.is_some() || cfg.source.is_none()) {
            return Ok(());
        }
        self.pc.lock().await.set_video(Some(forge_video(&cfg)));
        let v = Video::new(cfg);
        *self.video.lock().unwrap_or_else(|e| e.into_inner()) = Some(v.clone());
        if self.sending.load(Ordering::SeqCst) && v.cfg.source.is_some() {
            tokio::spawn(send_video(v, self.pc.clone(), self.sending.clone(), self.video_seq.clone(), self.closed.subscribe()));
        }
        Ok(())
    }

    /// Take the video section away again, when the offer that added it was refused (B§5.2: the media is as it was
    /// last negotiated). Its sender ends.
    pub async fn drop_video(&mut self) {
        self.pc.lock().await.set_video(None);
        if let Some(v) = self.video.lock().unwrap_or_else(|e| e.into_inner()).take() {
            v.gone.send_replace(true);
        }
    }

    /// Go on receiving video and send none ([`crate::MediaLeg::drop_camera`]).
    pub async fn drop_camera(&mut self) {
        let Some(v) = self.video().filter(|v| v.cfg.source.is_some()) else { return };
        let cfg = VideoConfig { source: None, ..v.cfg.clone() };
        self.pc.lock().await.set_video(Some(forge_video(&cfg)));
        *self.video.lock().unwrap_or_else(|e| e.into_inner()) = Some(Video::new(cfg));
        v.gone.send_replace(true);
    }

    /// Discard the offer made and not answered (B§5.2): the far end refused the update, or lost to ours (§12.8).
    /// Nothing to discard is no error.
    pub async fn rollback(&self) {
        let _ = self.pc.lock().await.rollback_local_offer();
    }

    /// Have the transport, its candidates and its TURN allocations before there is an offer to answer
    /// ([`crate::MediaLeg::prepare`]).
    ///
    /// Impl: forge makes the transport with the first description asked of it: an offer that nobody is given, and that
    /// is taken back at once. ICE checks need the other side's credentials, so none goes out.
    pub async fn prepare(&self) -> Result<()> {
        let mut pc = self.pc.lock().await;
        pc.create_offer().await.at("prepare")?;
        pc.rollback_local_offer().at("prepare")
    }

    /// Create an SDP offer (also used for re-offers, §12.8).
    pub async fn create_offer(&self) -> Result<String> {
        let sdp = self.pc.lock().await.create_offer().await.at("create_offer")?;
        self.ensure_pump().await;
        Ok(sdp)
    }

    /// Apply a remote offer and produce the SDP answer.
    pub async fn accept_offer(&self, sdp: &str) -> Result<String> {
        let answer = {
            let mut pc = self.pc.lock().await;
            pc.set_remote_offer(sdp).await.at("set_remote_offer")?;
            pc.create_answer().await.at("create_answer")?
        };
        self.ensure_pump().await;
        Ok(answer)
    }

    /// Apply the remote answer.
    pub async fn set_answer(&self, sdp: &str) -> Result<()> {
        self.pc.lock().await.set_remote_answer(sdp).await.at("set_remote_answer")
    }

    /// B§7.1: how the SRTP keys are derived from what DTLS exports ([`crate::MediaLeg::set_keys`]).
    pub async fn set_keys(&self, mix: Option<crate::leg::KeyMix>) -> Result<()> {
        self.pc.lock().await.set_srtp_keying_transform(mix).at("SRTP keys")
    }

    /// Add a remote candidate (from a verified `info`).
    pub async fn add_remote_candidate(&self, c: &Candidate) -> Result<()> {
        self.pc.lock().await.add_ice_candidate_str(&c.candidate).await.at("add candidate")
    }

    /// What the DTLS handshake negotiated ([`crate::MediaLeg::security`]); `None` until the SRTP keys are installed.
    pub async fn security(&self) -> Option<crate::leg::MediaSecurity> {
        let s = self.pc.lock().await.media_security()?;
        Some(crate::leg::MediaSecurity {
            dtls_version: s.dtls_version,
            dtls_cipher: s.dtls_cipher,
            srtp_profile: s.srtp_profile.to_string(),
            keys_mixed: s.keys_transformed,
        })
    }

    /// Next leg event.
    pub async fn next_event(&mut self) -> Option<MediaEvent> {
        self.events.recv().await
    }

    /// Stop transmitting until the next `start_sending` (Recording Profile C§4: media held until acceptance).
    pub fn hold_sending(&self) {
        self.sending.store(false, Ordering::SeqCst);
    }

    /// Begin transmitting the configured source. Spec §14.1: the host calls this only once ACTIVE.
    pub fn start_sending(&self) {
        if self.sending.swap(true, Ordering::SeqCst) {
            return;
        }
        if let Some(v) = self.video().filter(|v| v.cfg.source.is_some()) {
            tokio::spawn(send_video(v, self.pc.clone(), self.sending.clone(), self.video_seq.clone(), self.closed.subscribe()));
        }
        if self.source == Source::None {
            return;
        }
        self.transmit(self.source.clone(), self.sending.clone());
    }

    /// Send `source` in place of the configured one, which must be stopped ([`ForgeLeg::hold_sending`]): what the holding
    /// party plays (§12.8 "Hold" rule 4). Ends with [`ForgeLeg::stop_playing`]. One already playing is replaced.
    pub fn play(&self, source: Source) {
        self.stop_playing();
        let on = Arc::new(AtomicBool::new(true));
        *self.playing.lock().unwrap_or_else(|e| e.into_inner()) = on.clone();
        self.transmit(source, on);
    }

    /// Stop what [`ForgeLeg::play`] started.
    pub fn stop_playing(&self) {
        self.playing.lock().unwrap_or_else(|e| e.into_inner()).store(false, Ordering::SeqCst);
    }

    /// Drive `src` onto the audio track while `sending` stays set.
    fn transmit(&self, src: Source, sending: Arc<AtomicBool>) {
        let (pc, frames, tap_out) = (self.pc.clone(), self.frames_out.clone(), self.tap_out.clone());
        tokio::spawn(async move {
            let sender = match pc.lock().await.sender() {
                Ok(s) => s,
                Err(e) => {
                    tracing::warn!("forge sender unavailable: {e}");
                    return;
                }
            };
            source::pump(src, sending, frames, tap_out, move |data: Bytes| {
                let sender = sender.clone();
                // Frames offered before ICE/DTLS complete are dropped, not fatal
                // (the session is ACTIVE but the transport may still be connecting).
                Box::pin(async move {
                    if let Err(e) = sender.send_audio(data, FRAME_SAMPLES as u32).await {
                        tracing::trace!("frame dropped: {e}");
                    }
                    true
                })
            })
            .await;
        });
    }

    /// Counters.
    pub fn stats(&self) -> Stats {
        Stats {
            packets_in: self.packets_in.load(Ordering::Relaxed),
            bytes_in: self.bytes_in.load(Ordering::Relaxed),
            frames_out: self.frames_out.load(Ordering::Relaxed),
            video_frames_in: self.video().map_or(0, |v| v.frames_in.load(Ordering::Relaxed)),
            video_frames_out: self.video().map_or(0, |v| v.frames_out.load(Ordering::Relaxed)),
            keyframes_asked: self.video().map_or(0, |v| v.keyframes_asked.load(Ordering::Relaxed)),
        }
    }

    /// Stop sending and close the peer connection.
    pub async fn close(&self) {
        self.sending.store(false, Ordering::SeqCst);
        self.stop_playing();
        self.closed.send_replace(true);
        self.pc.lock().await.close();
    }
}

/// The video sender for the host's frames, once a section on which this side sends is negotiated: a leg that receives
/// only, and offers to send too, sends nothing before the answer (§14.1).
async fn camera_sender(pc: &Mutex<PeerConnection>) -> Option<VideoSender> {
    let pc = pc.lock().await;
    matches!(pc.negotiated_video()?.direction, Direction::SendRecv | Direction::SendOnly).then(|| pc.video_sender().ok()).flatten()
}

/// The video sender, once the section is negotiated and the transport exists: for feedback, which a leg that only
/// receives sends too.
async fn video_sender(pc: &Mutex<PeerConnection>) -> Option<VideoSender> {
    pc.lock().await.video_sender().ok()
}

/// Send the host's frames while the leg is sending (§14.1), keeping each packet for retransmission; frames that come
/// while it is held are dropped, not queued. Ends when the leg closes or is dropped (`closed`), so the host's feed
/// goes to its next leg: holding it on would leave every later call without video.
async fn send_video(v: Arc<Video>, pc: Arc<Mutex<PeerConnection>>, sending: Arc<AtomicBool>, next: Arc<AtomicU16>,
                    mut closed: tokio::sync::watch::Receiver<bool>) {
    let Some(feed) = v.cfg.source.clone() else { return };
    let mut gone = v.gone.subscribe();
    let mut feed = tokio::select! {
        f = feed.0.lock() => f,
        _ = closed.wait_for(|c| *c) => return,
        _ = gone.wait_for(|g| *g) => return,
    };
    let mut sender: Option<VideoSender> = None;
    loop {
        let frame = tokio::select! {
            f = feed.recv() => match f {
                Some(f) => f,
                None => break,
            },
            // closed, or the leg dropped
            _ = closed.wait_for(|c| *c) => break,
            // the section taken away again
            _ = gone.wait_for(|g| *g) => break,
        };
        if !sending.load(Ordering::SeqCst) {
            continue;
        }
        if sender.is_none() {
            sender = camera_sender(&pc).await;
        }
        let Some(s) = sender.as_ref() else {
            tracing::trace!("video frame dropped: no video section negotiated");
            continue;
        };
        let coded = CodedFrame { timestamp: frame.timestamp, keyframe: frame.keyframe, data: frame.data };
        let payloads = match packetize(s.codec(), &coded, VIDEO_MAX_PAYLOAD) {
            Ok(p) => p,
            Err(e) => {
                tracing::warn!("video frame not packetized: {e}");
                continue;
            }
        };
        let last = payloads.len().saturating_sub(1);
        for (i, payload) in payloads.into_iter().enumerate() {
            let seq = next.fetch_add(1, Ordering::Relaxed);
            let header = RtpHeader {
                version_flags: 0x80,
                marker_payload_type: ((i == last) as u8) << 7 | (s.payload_type() & 0x7f),
                sequence_number: seq,
                timestamp: coded.timestamp,
                ssrc: s.ssrc(),
            };
            let packet = RtpPacket { header, csrc_list: vec![], extension: None, payload, padding_len: 0 }.to_bytes().freeze();
            v.rtx.lock().unwrap_or_else(|e| e.into_inner()).push(seq, packet.clone());
            if let Err(e) = s.send_packet(packet).await {
                tracing::trace!("video packet dropped: {e}");
            }
        }
        v.frames_out.fetch_add(1, Ordering::Relaxed);
    }
}

/// What arrives on the video section: frames assembled for the host, losses NACKed, a keyframe asked for when one
/// cannot be repaired; and the far end's feedback on what this side sends.
struct Inbound {
    v: Arc<Video>,
    pc: Arc<Mutex<PeerConnection>>,
    sender: Option<VideoSender>,
    assembler: Option<FrameAssembler>,
    gate: KeyframeRequestGate,
    /// Sequence numbers already NACKed, so each is asked for once.
    nacked: std::collections::BTreeSet<u16>,
    first: bool,
}

impl Inbound {
    /// The leg's inbound video, made when its section is there: `None` on a leg without video.
    fn of<'a>(inbound: &'a mut Option<Inbound>, slot: &std::sync::Mutex<Option<Arc<Video>>>, pc: &Arc<Mutex<PeerConnection>>)
              -> Option<&'a mut Inbound> {
        let now = slot.lock().unwrap_or_else(|e| e.into_inner()).clone();
        match now {
            // the section was taken away again (a refused offer), or another was added since
            None => *inbound = None,
            Some(v) if !inbound.as_ref().is_some_and(|i| Arc::ptr_eq(&i.v, &v)) => *inbound = Some(Inbound::new(v, pc.clone())),
            Some(_) => {}
        }
        inbound.as_mut()
    }

    fn new(v: Arc<Video>, pc: Arc<Mutex<PeerConnection>>) -> Inbound {
        Inbound { v, pc, sender: None, assembler: None, gate: KeyframeRequestGate::new(KEYFRAME_INTERVAL),
                  nacked: Default::default(), first: true }
    }

    async fn sender(&mut self) -> Option<&VideoSender> {
        if self.sender.is_none() {
            self.sender = video_sender(&self.pc).await;
        }
        self.sender.as_ref()
    }

    async fn rtcp(&mut self, packet: RtcpPacket) {
        if let Some(s) = self.sender().await {
            if let Err(e) = s.send_rtcp(&[packet]).await {
                tracing::trace!("video feedback not sent: {e}");
            }
        }
    }

    async fn packet(&mut self, pkt: RtpPacket) {
        let media_ssrc = pkt.header.ssrc;
        if self.assembler.is_none() {
            let codec = self.pc.lock().await.negotiated_video().map(|n| n.codec);
            let Some(codec) = codec else { return };
            self.assembler = Some(FrameAssembler::new(codec));
        }
        let Some(assembler) = self.assembler.as_mut() else { return };
        let mut ask = false;
        for ev in assembler.push(pkt) {
            match ev {
                AssemblerEvent::Frame(f) => {
                    if self.first {
                        self.first = false;
                        tracing::debug!("first video frame (keyframe: {})", f.keyframe);
                    }
                    self.v.frames_in.fetch_add(1, Ordering::Relaxed);
                    if let Some(sink) = &self.v.cfg.sink {
                        let _ = sink.send(VideoFrame { data: f.data, keyframe: f.keyframe, timestamp: f.timestamp });
                    }
                }
                AssemblerEvent::Lost { .. } | AssemblerEvent::Invalid { .. } => ask = true,
            }
        }
        // what is still missing; of it, what has not been asked for yet
        let still = assembler.missing();
        self.nacked.retain(|s| still.contains(s));
        let missing: Vec<u16> = still.into_iter().filter(|s| !self.nacked.contains(s)).collect();
        let needs_keyframe = ask || assembler.needs_keyframe();
        if !missing.is_empty() {
            self.nacked.extend(missing.iter().copied());
            let own = self.sender().await.map_or(0, VideoSender::ssrc);
            self.rtcp(RtcpPacket::TransportFeedback(RtpFeedback::nack(own, media_ssrc, &missing))).await;
        }
        if needs_keyframe && self.gate.allow() {
            self.v.keyframes_asked.fetch_add(1, Ordering::Relaxed);
            let own = self.sender().await.map_or(0, VideoSender::ssrc);
            self.rtcp(RtcpPacket::PayloadFeedback(PsFeedback::pli(own, media_ssrc))).await;
        }
    }

    /// The far end's feedback on this side's video: retransmit what it NACKs, pass on keyframe and bitrate requests.
    async fn feedback(&mut self, packets: &[RtcpPacket]) {
        let Some(own) = self.sender().await.map(VideoSender::ssrc) else { return };
        for p in packets {
            match p {
                RtcpPacket::TransportFeedback(f) if f.media_ssrc == own => {
                    if let TransportFeedback::Nack(entries) = &f.kind {
                        let lost: Vec<u16> = entries.iter().flat_map(|e| e.lost()).collect();
                        let resend: Vec<Bytes> = {
                            let rtx = self.v.rtx.lock().unwrap_or_else(|e| e.into_inner());
                            rtx.lookup(&lost).into_iter().map(|(_, b)| b.clone()).collect()
                        };
                        if let Some(s) = self.sender.as_ref() {
                            for b in resend {
                                let _ = s.send_packet(b).await;
                            }
                        }
                    }
                }
                RtcpPacket::PayloadFeedback(f) => {
                    let request = match &f.kind {
                        PayloadFeedback::Pli if f.media_ssrc == own => Some(VideoRequest::Keyframe),
                        PayloadFeedback::Fir(entries) if entries.iter().any(|e| e.ssrc == own) => Some(VideoRequest::Keyframe),
                        PayloadFeedback::Remb { bitrate_bps, ssrcs } if ssrcs.contains(&own) => {
                            Some(VideoRequest::Bitrate((*bitrate_bps / 1000).min(u32::MAX as u64) as u32))
                        }
                        _ => None,
                    };
                    if let (Some(r), Some(tx)) = (request, &self.v.cfg.requests) {
                        let _ = tx.send(r);
                    }
                }
                _ => {}
            }
        }
    }
}
