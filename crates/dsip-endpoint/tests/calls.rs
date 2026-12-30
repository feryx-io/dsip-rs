//! The call glue over two cores wired back to back, with a media host that answers every request at once: offers and
//! answers carry SDP, candidates wait for ACTIVE and ride in signed `info`, media starts on the signed answer,
//! screening answers with a leg that sends nothing and escalates by re-offering, a refused sealed call ends and the
//! next is sealed all the same, and a declared recording holds or declines the call.
//!
//! Spec: §12.12, §14.1, §14.4, §16.3, §10.4, C§4.

use dsip_core::did::StaticResolver;
use dsip_core::envelope::sign;
use dsip_core::keys::KeyPair;
use dsip_endpoint::{AnswerPolicy, CallCommand, CallEvent, CallOut, Calls, CallsConfig, Core, CoreConfig, CoreEvent, IdentityKeys, Invite,
                    MediaRequest, MediaResult, OfferedMedia};
use dsip_endpoint::calls::AcceptPolicy;
use dsip_session::SessionState;
use serde_json::{json, Value};

const NOW: i64 = 1_790_000_000;

const SDP: &str = "v=0\r\no=- 1 1 IN IP4 127.0.0.1\r\ns=-\r\nt=0 0\r\na=group:BUNDLE 0\r\nm=audio 9 UDP/TLS/RTP/SAVPF 111\r\n\
c=IN IP4 0.0.0.0\r\na=ice-ufrag:0123456789abcdef0123456789abcdef\r\n\
a=ice-pwd:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\r\n\
a=fingerprint:sha-256 AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99\r\n\
a=setup:SETUP\r\na=mid:0\r\na=DIRECTION\r\na=rtcp-mux\r\na=rtpmap:111 opus/48000/2\r\n";

fn sdp(setup: &str, direction: &str) -> String {
    SDP.replace("SETUP", setup).replace("DIRECTION", direction)
}

fn keys(seed: u8, name: &str) -> IdentityKeys {
    let controller = KeyPair::from_seed([seed; 32]);
    let device = KeyPair::from_seed([seed.wrapping_add(100); 32]);
    let payload = dsip_core::delegation::delegation_payload(&controller.did(), &device.did(), NOW - 60, NOW + 86_400,
                                                            &["dsip.signaling", "dsip.media.interactive"], Some(&device.mls_public()));
    IdentityKeys { identity: controller.did(), delegation: sign(&payload, &controller, &controller.kid()), device, display_name: name.into() }
}

/// One side: a core, its call glue, and everything the glue asked of the host or told it.
struct Side {
    core: Core,
    calls: Calls,
    media: Vec<MediaRequest>,
    events: Vec<CallEvent>,
    sent: Vec<(String, Value)>,
    /// Frames for the other side.
    outbox: Vec<String>,
    /// The fake media host answers SDP requests by itself.
    auto_media: bool,
}

impl Side {
    fn new(seed: u8, name: &str, cfg: CallsConfig, mut core_cfg: CoreConfig) -> Side {
        // §10.4: what is sealed to this identity or to its device opens here, as on a device that holds both keys
        if core_cfg.unseal_keys.is_empty() {
            core_cfg.unseal_keys = [seed, seed.wrapping_add(100)].map(|s| KeyPair::from_seed([s; 32])).map(|k| (k.did(), k.ka_seed())).to_vec();
        }
        let mut s = Side {
            core: Core::new(keys(seed, name), core_cfg, StaticResolver::default(), NOW),
            calls: Calls::new(cfg),
            media: vec![],
            events: vec![],
            sent: vec![],
            outbox: vec![],
            auto_media: true,
        };
        s.core.set_video(false);
        // §10.4: each knows the others' key records, as one that looked them up does
        s.core.hold_key_records(&(1..=3u8).map(|n| KeyPair::from_seed([n; 32]).record_b64()).collect::<Vec<_>>());
        s
    }

    fn did(&self) -> String {
        self.core.keys().identity.clone()
    }

    fn take(&mut self, out: Vec<CallOut>) {
        for o in out {
            match o {
                CallOut::Core(CoreEvent::Send { frame, msg_type, .. }) => {
                    let env = dsip_core::envelope::Envelope::from_frame(&frame).unwrap();
                    let body: Value = serde_json::from_slice(&dsip_core::b64::decode(&env.payload).unwrap()).unwrap_or(Value::Null);
                    self.sent.push((msg_type, body));
                    self.outbox.push(frame);
                }
                CallOut::Core(_) => {}
                CallOut::Media(m) => {
                    self.media.push(m.clone());
                    if self.auto_media {
                        let answer = match m {
                            MediaRequest::Offer { session, .. } => Some(MediaResult::Offer { session, sdp: sdp("actpass", "sendrecv") }),
                            MediaRequest::Answer { session, screening, offer } => {
                                // §14.2: an answer's direction is one the offered direction admits
                                let direction = match ["sendonly", "inactive"].into_iter().find(|d| offer.contains(&format!("a={d}"))) {
                                    Some("inactive") => "inactive",
                                    Some(_) => "recvonly",
                                    None if screening => "recvonly",
                                    None => "sendrecv",
                                };
                                Some(MediaResult::Answer { session, sdp: sdp("active", direction) })
                            }
                            _ => None,
                        };
                        if let Some(r) = answer {
                            let more = self.calls.media(&mut self.core, r, NOW).unwrap();
                            self.take(more);
                        }
                    }
                }
                CallOut::Call(e) => self.events.push(e),
            }
        }
    }

    fn command(&mut self, cmd: CallCommand) {
        let out = self.calls.command(&mut self.core, cmd, NOW).unwrap();
        self.take(out);
    }

    fn result(&mut self, r: MediaResult) {
        let out = self.calls.media(&mut self.core, r, NOW).unwrap();
        self.take(out);
    }

    fn state(&self, sid: &str) -> Option<SessionState> {
        self.core.endpoint().session(sid).map(|s| s.state)
    }

    fn sent_types(&self) -> Vec<&str> {
        self.sent.iter().map(|(t, _)| t.as_str()).collect()
    }

    /// The payloads sent of type `t`, each as its addressee reads it: a sealed one opened ([`opened`]).
    fn sent_of(&self, t: &str) -> Vec<Value> {
        self.wire_of(t).into_iter().map(opened).collect()
    }

    /// The payloads sent of type `t` as they went on the wire: a sealed one still sealed.
    fn wire_of(&self, t: &str) -> Vec<&Value> {
        self.sent.iter().filter(|(x, _)| x == t).map(|(_, b)| b).collect()
    }
}

/// A sent payload as its addressee reads it (§10.4 "Receiving"): a sealed one opened with the key agreement key of
/// the DID in `to`, an identity or a device of these tests ([`keys`]); one in clear, or sealed to another key, as it is.
fn opened(p: &Value) -> Value {
    if p.get("sealed").is_none() {
        return p.clone();
    }
    let to = (1..=3u8).flat_map(|s| [s, s + 100]).map(|s| KeyPair::from_seed([s; 32])).find(|k| p["to"] == k.did().as_str());
    let merged = to.and_then(|k| dsip_schema::sealed::open(p, &k.ka_seed()).ok()).map(|(merged, _)| merged);
    merged.unwrap_or_else(|| p.clone())
}

/// Whether a relay would deliver `frame` to the one other device here: not a caller's `cancel` of the legs that did
/// not answer (§12.7), which goes to the other devices of the callee, and there are none.
fn relayed(frame: &str) -> bool {
    let env = dsip_core::envelope::Envelope::from_frame(frame).unwrap();
    let body: Value = serde_json::from_slice(&dsip_core::b64::decode(&env.payload).unwrap()).unwrap_or(Value::Null);
    !(body["type"] == "cancel" && body["reason"] == "session.answered-elsewhere")
}

/// Deliver frames both ways until neither side has any.
fn pump(a: &mut Side, b: &mut Side) {
    for _ in 0..50 {
        let (mut fa, mut fb) = (std::mem::take(&mut a.outbox), std::mem::take(&mut b.outbox));
        fa.retain(|f| relayed(f));
        fb.retain(|f| relayed(f));
        if fa.is_empty() && fb.is_empty() {
            return;
        }
        for f in fa {
            let ev = b.core.inbound(&f, NOW).unwrap();
            let out = b.calls.observe(&mut b.core, ev, NOW).unwrap();
            b.take(out);
        }
        for f in fb {
            let ev = a.core.inbound(&f, NOW).unwrap();
            let out = a.calls.observe(&mut a.core, ev, NOW).unwrap();
            a.take(out);
        }
    }
    panic!("the sides never went quiet");
}

fn pair(answer: AnswerPolicy) -> (Side, Side) {
    let alice = Side::new(1, "Alice", CallsConfig::default(), CoreConfig::default());
    let bob = Side::new(2, "Bob", CallsConfig { answer, ..Default::default() }, CoreConfig::default());
    (alice, bob)
}

/// An `error` refusing the invite of `session` as an unknown critical extension (§10.4, §11.3), signed by `by`.
fn refusal(by: &mut Side, to: &str, session: &str) -> String {
    let dsip = json!({"core": "2.0", "min_core": "2.0", "profiles": [], "extensions": [], "critical": []});
    by.core.sign_payload(json!({"dsip": dsip, "type": "error", "to": to, "session": session, "in_reply_to": session,
                                "reason": "session.unsupported-critical-extension"}), NOW, 30).unwrap()
}

fn place(a: &mut Side, b: &Side) -> String {
    let (sid, out) = a.calls.place(&mut a.core, &b.did(), Invite::default(), NOW).unwrap();
    a.take(out);
    sid
}

fn starts(s: &Side, sid: &str) -> bool {
    s.media.contains(&MediaRequest::StartSending { session: sid.into() })
}

#[test]
fn an_automatic_answer_carries_sdp_both_ways_and_starts_media_on_the_signed_answer() {
    let (mut a, mut b) = pair(AnswerPolicy::Accept);
    let sid = place(&mut a, &b);
    assert_eq!(a.media, vec![MediaRequest::Offer { session: sid.clone(), add_source: false, video: false }]);
    assert_eq!(a.sent_of("invite")[0].pointer("/transports/0/sdp").and_then(Value::as_str), Some(sdp("actpass", "sendrecv").as_str()));
    pump(&mut a, &mut b);
    assert!(matches!(&b.media[0], MediaRequest::Answer { session, screening: false, .. } if *session == sid), "{:?}", b.media);
    assert_eq!(b.sent_types(), vec!["progress", "answer"]);
    assert_eq!(b.sent_of("answer")[0]["answered_by"], "user");
    assert!(a.media.contains(&MediaRequest::ApplyAnswer { session: sid.clone(), sdp: sdp("active", "sendrecv") }), "{:?}", a.media);
    assert_eq!((a.state(&sid), b.state(&sid)), (Some(SessionState::Active), Some(SessionState::Active)));
    assert!(starts(&a, &sid) && starts(&b, &sid), "§14.1: both send once ACTIVE: {:?} {:?}", a.media, b.media);
}

#[test]
fn a_ringing_call_waits_for_the_user() {
    let (mut a, mut b) = pair(AnswerPolicy::Ring);
    let sid = place(&mut a, &b);
    pump(&mut a, &mut b);
    assert_eq!(b.events, vec![CallEvent::Ringing { session: sid.clone() }]);
    assert_eq!(b.sent_types(), vec!["progress"]);
    assert!(b.media.is_empty(), "no media work before the user answers");
    b.command(CallCommand::Accept { session: sid.clone() });
    pump(&mut a, &mut b);
    assert_eq!(b.state(&sid), Some(SessionState::Active));
    assert!(starts(&a, &sid) && starts(&b, &sid));
}

#[test]
fn candidates_wait_for_active_then_ride_in_one_signed_info() {
    let (mut a, mut b) = pair(AnswerPolicy::Ring);
    let sid = place(&mut a, &b);
    let c1 = json!({"candidate": "candidate:1 1 udp 2122260223 192.0.2.1 50000 typ host", "sdp_mid": "0", "sdp_m_line_index": 0});
    a.result(MediaResult::Candidate { session: sid.clone(), candidate: Some(c1.clone()) });
    a.result(MediaResult::Candidate { session: sid.clone(), candidate: None });
    pump(&mut a, &mut b);
    assert!(a.sent_of("info").is_empty(), "§12.12: info is ACTIVE-only");
    b.command(CallCommand::Accept { session: sid.clone() });
    pump(&mut a, &mut b);
    let info = a.sent_of("info");
    assert_eq!(info.len(), 1, "{:?}", a.sent_types());
    assert_eq!(info[0]["data"], json!({"candidates": [c1.clone()], "end_of_candidates": true}));
    assert!(b.media.contains(&MediaRequest::RemoteCandidates { session: sid.clone(), candidates: vec![c1] }), "{:?}", b.media);
}

#[test]
fn screening_answers_without_sending_then_escalates_with_a_re_offer() {
    let (mut a, mut b) = pair(AnswerPolicy::Screen);
    let sid = place(&mut a, &b);
    pump(&mut a, &mut b);
    assert!(matches!(&b.media[0], MediaRequest::Answer { screening: true, .. }), "{:?}", b.media);
    assert_eq!(b.sent_of("answer")[0]["answered_by"], "screening");
    b.command(CallCommand::Escalate { session: sid.clone() });
    assert!(b.media.contains(&MediaRequest::Offer { session: sid.clone(), add_source: true, video: false }), "{:?}", b.media);
    assert_eq!(b.sent_of("update")[0]["answered_by"], "user", "§14.4 step 3");
    pump(&mut a, &mut b);
    let update = b.sent_of("update")[0]["id"].as_str().unwrap().to_string();
    assert!(a.events.contains(&CallEvent::UpdateOffered { session: sid.clone(), id: update.clone(), adds: vec![] }), "{:?}", a.events);
    a.command(CallCommand::AnswerUpdate { session: sid.clone() });
    assert!(a.media.iter().any(|m| matches!(m, MediaRequest::Answer { screening: false, .. })), "{:?}", a.media);
    assert_eq!(a.sent_of("answer").last().unwrap()["in_reply_to"], update.as_str());
    pump(&mut a, &mut b);
    assert_eq!(b.state(&sid), Some(SessionState::Active));
}

#[test]
fn an_update_can_be_rejected() {
    let (mut a, mut b) = pair(AnswerPolicy::Accept);
    let sid = place(&mut a, &b);
    pump(&mut a, &mut b);
    a.command(CallCommand::Update { session: sid.clone() });
    pump(&mut a, &mut b);
    b.command(CallCommand::RejectUpdate { session: sid.clone() });
    assert_eq!(b.sent_of("reject").last().map(|r| r["reason"].clone()), Some(json!("media.unsupported")), "{:?}", b.sent_types());
    // B§5.2: the sender's offer is discarded, and its media is as it was; the call goes on (§12.8 rule 5)
    assert!(!a.media.contains(&MediaRequest::Rollback { session: sid.clone() }));
    pump(&mut a, &mut b);
    assert_eq!(a.media.last(), Some(&MediaRequest::Rollback { session: sid.clone() }), "{:?}", a.media);
    assert_eq!(a.state(&sid), Some(SessionState::Active));
    // and it may ask again
    a.command(CallCommand::Update { session: sid.clone() });
    assert_eq!(a.sent_of("update").len(), 2);
}

/// The SDP of a leg with a video section after its audio.
fn sdp_with_video(setup: &str) -> String {
    sdp(setup, "sendrecv").replace("a=group:BUNDLE 0", "a=group:BUNDLE 0 1")
        + "m=video 9 UDP/TLS/RTP/SAVPF 96\r\nc=IN IP4 0.0.0.0\r\na=ice-ufrag:0123456789abcdef0123456789abcdef\r\n\
a=ice-pwd:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\r\n\
a=fingerprint:sha-256 AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99\r\n\
a=setup:SETUP\r\na=mid:1\r\na=sendrecv\r\na=rtcp-mux\r\na=rtpmap:96 H264/90000\r\n\
a=fmtp:96 level-asymmetry-allowed=1;packetization-mode=1;profile-level-id=42e01f\r\n".replace("SETUP", setup).as_str()
}

#[test]
fn video_is_added_to_an_audio_call_by_an_update_whose_descriptors_follow_its_sdp() {
    let (mut a, mut b) = pair(AnswerPolicy::Accept);
    let sid = place(&mut a, &b);
    pump(&mut a, &mut b);
    assert_eq!(a.sent_of("invite")[0]["media"].as_array().map(Vec::len), Some(1), "an audio call");
    (a.auto_media, b.auto_media) = (false, false);
    // §12.8, B§5.3: the host is asked for an offer with a video section
    a.command(CallCommand::AddVideo { session: sid.clone() });
    assert_eq!(a.media.last(), Some(&MediaRequest::Offer { session: sid.clone(), add_source: false, video: true }));
    // one update outstanding (§12.8 rule 2): asked again before the offer is made, nothing more is asked
    let asked = a.media.len();
    a.command(CallCommand::AddVideo { session: sid.clone() });
    assert_eq!(a.media.len(), asked);
    a.result(MediaResult::Offer { session: sid.clone(), sdp: sdp_with_video("actpass") });
    let update = a.sent_of("update")[0].clone();
    // B§2.1: `media[]` follows the SDP's sections, though this endpoint offers no video in its invites
    let kinds: Vec<&str> = update["media"].as_array().unwrap().iter().map(|m| m["type"].as_str().unwrap()).collect();
    assert_eq!(kinds, vec!["audio", "video"], "{update}");
    assert!(update.get("answered_by").is_none(), "not an escalation from screening");
    a.command(CallCommand::AddVideo { session: sid.clone() });
    assert_eq!(a.sent_of("update").len(), 1, "one update outstanding");
    pump(&mut a, &mut b);
    assert!(b.events.iter().any(|e| matches!(e, CallEvent::UpdateOffered { .. })), "{:?}", b.events);
    b.command(CallCommand::AnswerUpdate { session: sid.clone() });
    assert!(matches!(b.media.last(), Some(MediaRequest::Answer { offer, .. }) if offer.contains("m=video 9")), "{:?}", b.media);
    b.result(MediaResult::Answer { session: sid.clone(), sdp: sdp_with_video("active") });
    let answer = b.sent_of("answer").last().unwrap().to_owned().clone();
    assert_eq!(answer["media"].as_array().map(Vec::len), Some(2), "{answer}");
    pump(&mut a, &mut b);
    assert!(a.media.iter().any(|m| matches!(m, MediaRequest::ApplyAnswer { sdp, .. } if sdp.contains("m=video 9"))), "{:?}", a.media);
    // the call has video now: a later re-offer keeps it
    a.command(CallCommand::Update { session: sid.clone() });
    assert_eq!(a.media.last(), Some(&MediaRequest::Offer { session: sid.clone(), add_source: false, video: true }));
}

/// The clock reaches `now`: what the glue does about it.
fn tick(side: &mut Side, now: i64) {
    let events = side.core.tick(now).unwrap();
    let out = side.calls.observe(&mut side.core, events, now).unwrap();
    side.take(out);
}

#[test]
fn an_update_never_answered_lapses_at_its_expiry_and_its_late_answer_brings_a_new_update() {
    let (mut a, mut b) = pair(AnswerPolicy::Accept);
    let sid = place(&mut a, &b);
    pump(&mut a, &mut b);
    (a.auto_media, b.auto_media) = (false, false);
    a.command(CallCommand::AddVideo { session: sid.clone() });
    a.result(MediaResult::Offer { session: sid.clone(), sdp: sdp_with_video("actpass") });
    pump(&mut a, &mut b);
    // §12.8 rule 7: a second before its expires_at the update is outstanding still
    tick(&mut a, NOW + 59);
    assert!(!a.media.contains(&MediaRequest::Rollback { session: sid.clone() }), "{:?}", a.media);
    assert!(a.core.endpoint().session(&sid).unwrap().renegotiating());
    // at it, it is treated as rejected: the offer is discarded (B§5.2) and the call goes on as it was
    tick(&mut a, NOW + 60);
    assert_eq!(a.media.last(), Some(&MediaRequest::Rollback { session: sid.clone() }));
    assert_eq!(a.state(&sid), Some(SessionState::Active));
    assert!(!a.core.endpoint().session(&sid).unwrap().renegotiating());
    // an answer sent in time that arrives after it is not applied
    b.command(CallCommand::AnswerUpdate { session: sid.clone() });
    b.result(MediaResult::Answer { session: sid.clone(), sdp: sdp_with_video("active") });
    pump(&mut a, &mut b);
    assert!(!a.media.iter().any(|m| matches!(m, MediaRequest::ApplyAnswer { sdp, .. } if sdp.contains("m=video 9"))), "{:?}", a.media);
    // its sender applied it, so the two sides differ: a new update is made (rule 7, SHOULD), of the call as it is
    // here, an audio call again
    assert_eq!(a.media.last(), Some(&MediaRequest::Offer { session: sid.clone(), add_source: false, video: false }));
    a.result(MediaResult::Offer { session: sid.clone(), sdp: sdp("actpass", "sendrecv") });
    assert_eq!(a.sent_of("update").len(), 2);
    let again = a.sent_of("update")[1].clone();
    assert_eq!(again["media"].as_array().map(Vec::len), Some(1), "{again}");
    pump(&mut a, &mut b);
    assert!(matches!(b.events.last(), Some(CallEvent::UpdateOffered { id, .. }) if Some(id.as_str()) == again["id"].as_str()), "{:?}", b.events);
    // and it is answered as any other: the two sides agree again
    b.command(CallCommand::AnswerUpdate { session: sid.clone() });
    b.result(MediaResult::Answer { session: sid.clone(), sdp: sdp("active", "sendrecv") });
    pump(&mut a, &mut b);
    let applied = a.media.iter().filter(|m| matches!(m, MediaRequest::ApplyAnswer { sdp, .. } if !sdp.contains("m=video"))).count();
    assert_eq!(applied, 2, "the invite's answer and this one: {:?}", a.media);
}

#[test]
fn an_update_not_answered_by_its_expiry_can_no_longer_be_answered() {
    let (mut a, mut b) = pair(AnswerPolicy::Accept);
    let sid = place(&mut a, &b);
    pump(&mut a, &mut b);
    (a.auto_media, b.auto_media) = (false, false);
    a.command(CallCommand::AddVideo { session: sid.clone() });
    a.result(MediaResult::Offer { session: sid.clone(), sdp: sdp_with_video("actpass") });
    let id = a.sent_of("update")[0]["id"].as_str().unwrap().to_string();
    pump(&mut a, &mut b);
    tick(&mut b, NOW + 59);
    assert!(!b.events.iter().any(|e| matches!(e, CallEvent::UpdateLapsed { .. })), "{:?}", b.events);
    // §12.8 rule 7: at the update's expires_at the application is told, and an answer is no longer made
    tick(&mut b, NOW + 60);
    assert_eq!(b.events.last(), Some(&CallEvent::UpdateLapsed { session: sid.clone(), id }));
    let asked = b.media.len();
    b.command(CallCommand::AnswerUpdate { session: sid.clone() });
    assert_eq!(b.media.len(), asked, "{:?}", b.media);
    assert_eq!(b.sent_of("answer").len(), 1, "the invite's answer only");
}

#[test]
fn two_updates_at_once_leave_one_and_the_loser_discards_its_offer() {
    let (mut a, mut b) = pair(AnswerPolicy::Accept);
    let sid = place(&mut a, &b);
    pump(&mut a, &mut b);
    a.command(CallCommand::Update { session: sid.clone() });
    b.command(CallCommand::Update { session: sid.clone() });
    let (ua, ub) = (a.sent_of("update")[0]["id"].as_str().unwrap().to_string(), b.sent_of("update")[0]["id"].as_str().unwrap().to_string());
    pump(&mut a, &mut b);
    // §12.8 rule 3: the smaller id proceeds; its sender is offered nothing, the other discards its offer (B§5.2) and
    // is offered the winner's
    let (winner, loser, id) = if ua < ub { (&a, &b, ua) } else { (&b, &a, ub) };
    assert!(!winner.events.iter().any(|e| matches!(e, CallEvent::UpdateOffered { .. })), "{:?}", winner.events);
    assert!(!winner.media.contains(&MediaRequest::Rollback { session: sid.clone() }));
    assert!(loser.media.contains(&MediaRequest::Rollback { session: sid.clone() }), "{:?}", loser.media);
    assert_eq!(loser.events.last(), Some(&CallEvent::UpdateOffered { session: sid.clone(), id, adds: vec![] }));
    assert_eq!(loser.sent_of("reject").len(), 0);
    assert_eq!(winner.sent_of("reject").last().map(|r| r["reason"].clone()), Some(json!("session.glare")));
}

#[test]
fn without_media_the_call_carries_no_sdp_and_asks_nothing() {
    let mut a = Side::new(1, "Alice", CallsConfig { media: false, ..Default::default() }, CoreConfig::default());
    let mut b = Side::new(2, "Bob", CallsConfig { media: false, answer: AnswerPolicy::Accept, ..Default::default() }, CoreConfig::default());
    let sid = place(&mut a, &b);
    pump(&mut a, &mut b);
    assert!(a.media.is_empty() && b.media.is_empty());
    assert!(a.sent_of("invite")[0].pointer("/transports/0/sdp").is_none());
    assert_eq!(b.state(&sid), Some(SessionState::Active));
}

#[test]
fn a_silent_callee_neither_rings_nor_answers() {
    let (mut a, mut b) = pair(AnswerPolicy::Silent);
    let sid = place(&mut a, &b);
    pump(&mut a, &mut b);
    assert_eq!(b.events, vec![CallEvent::Silent { session: sid }]);
    assert!(b.sent.is_empty() && b.media.is_empty());
}

#[test]
fn a_declined_call_rings_then_rejects() {
    let (mut a, mut b) = pair(AnswerPolicy::Decline);
    place(&mut a, &b);
    pump(&mut a, &mut b);
    assert_eq!(b.sent_types(), vec!["progress", "reject"]);
}

#[test]
fn a_recorded_call_is_answered_only_once_the_recording_is_accepted() {
    let (mut a, mut b) = pair(AnswerPolicy::Accept);
    a.core.set_recording(Some(json!({"state": "on", "recorder": a.did(), "purpose": "quality"})));
    let sid = place(&mut a, &b);
    pump(&mut a, &mut b);
    assert!(b.events.iter().any(|e| matches!(e, CallEvent::Recording { emission, .. } if emission.get("render").is_some())), "{:?}", b.events);
    assert!(b.events.contains(&CallEvent::Ringing { session: sid.clone() }), "C§4: never answer before acceptance: {:?}", b.events);
    assert!(b.sent_of("answer").is_empty());
    b.command(CallCommand::AcceptRecording { session: sid.clone() });
    pump(&mut a, &mut b);
    assert_eq!(b.sent_of("answer").len(), 1, "{:?}", b.sent_types());
    assert_eq!(b.state(&sid), Some(SessionState::Active));
}

#[test]
fn a_recording_declined_by_policy_rejects_the_call() {
    let mut a = Side::new(1, "Alice", CallsConfig::default(), CoreConfig::default());
    let mut b = Side::new(2, "Bob", CallsConfig { recording: AcceptPolicy::Never, answer: AnswerPolicy::Accept, ..Default::default() },
                          CoreConfig::default());
    a.core.set_recording(Some(json!({"state": "on", "recorder": a.did()})));
    place(&mut a, &b);
    pump(&mut a, &mut b);
    assert_eq!(b.sent_of("reject").first().map(|r| r["reason"].clone()), Some(json!(dsip_recording::DECLINED)), "{:?}", b.sent_types());
}

#[test]
fn a_sealed_call_refused_as_an_unknown_critical_extension_ends_and_the_next_call_is_sealed_all_the_same() {
    // §10.4 (spec-gap 218): the refusal ends the attempt like any other reject; nothing is sent again in clear, and
    // what is sealed afterwards does not change
    let mut a = Side::new(1, "Alice", CallsConfig::default(), CoreConfig::default());
    let mut b = Side::new(2, "Bob", CallsConfig::default(), CoreConfig::default());
    // §7.2, §10.4 rule 3: a `did:dsip` is sealed to the `#ka` of its key record, which Alice holds (as its hint's
    // bundle gives it); a key agreement key is never derived from the DID
    assert_eq!(a.core.hold_key_records(&[KeyPair::from_seed([2; 32]).record_b64()]), 1);
    let sealed = |p: &Value| p.get("sealed").is_some() && ["media", "transports", "identity", "policy"].iter().all(|f| p.get(*f).is_none());
    let sid = place(&mut a, &b);
    assert!(sealed(a.wire_of("invite")[0]), "the invite went out sealed: {:?}", a.wire_of("invite")[0]);
    pump(&mut a, &mut b);
    assert_eq!(b.state(&sid), Some(SessionState::Alerting));
    // Bob's side refuses it as an addressee without the extension does (§11.3)
    let reason = Some("session.unsupported-critical-extension".to_string());
    let out = b.core.local(dsip_session::LocalEvent::Decline { session: sid.clone(), reason }, NOW).unwrap();
    b.take(out.into_iter().map(CallOut::Core).collect());
    assert_eq!(b.sent_of("reject")[0]["reason"], "session.unsupported-critical-extension");
    pump(&mut a, &mut b);
    assert_eq!(a.state(&sid), Some(SessionState::Ended), "the call ended, as on any reject");
    assert_eq!(a.wire_of("invite").len(), 1, "no second invite: {:?}", a.sent_types());
    // an `error` with that reason is an error like any other (§12.2): it brings no invite either
    let frame = refusal(&mut b, &a.did(), &sid);
    let ev = a.core.inbound(&frame, NOW).unwrap();
    let out = a.calls.observe(&mut a.core, ev, NOW).unwrap();
    a.take(out);
    assert_eq!(a.wire_of("invite").len(), 1, "{:?}", a.sent_types());
    // the next call is sealed as the first was, and Bob opens it
    let next = place(&mut a, &b);
    let invites = a.wire_of("invite");
    assert_eq!(invites.len(), 2);
    assert_eq!(invites[1]["id"], next.as_str());
    assert!(sealed(invites[1]), "the next invite is sealed too: {:?}", invites[1]);
    pump(&mut a, &mut b);
    assert_eq!(b.state(&next), Some(SessionState::Alerting), "Bob opened it, and rings");
}

#[test]
fn a_sealed_invite_goes_to_the_key_the_callees_key_agreement_delegation_names() {
    // core §7.3, §10.4 rule 3 (spec-gap 179): Bob's identity delegated an X-Wing key; his device holds that alone
    let bob_identity = KeyPair::from_seed([2; 32]);
    let secret = [42u8; 32];
    let public = dsip_core::hpke::xwing_public(&secret);
    let payload = json!({"type": "KeyAgreementDelegation", "subject": bob_identity.did(),
                         "key": dsip_core::b64::encode(&public), "issued_at": NOW - 60, "expires_at": NOW + 86_400});
    let credential: Value = serde_json::from_str(&sign(&payload, &bob_identity, &bob_identity.kid()).frame()).unwrap();

    let mut a = Side::new(1, "Alice", CallsConfig::default(), CoreConfig::default());
    let device_signed: Value = serde_json::from_str(&sign(&payload, &KeyPair::from_seed([102; 32]), &KeyPair::from_seed([102; 32]).kid()).frame()).unwrap();
    assert!(!a.core.hold_key_agreement(&device_signed, NOW), "not the identity's own: refused");
    assert!(a.core.hold_key_agreement(&credential, NOW));
    let mut b = Side::new(2, "Bob", CallsConfig::default(), CoreConfig { unseal_keys: vec![(bob_identity.did(), secret)], ..Default::default() });
    let sid = place(&mut a, &b);
    assert!(a.wire_of("invite")[0].get("sealed").is_some(), "sealed: {:?}", a.wire_of("invite")[0]);
    pump(&mut a, &mut b);
    assert_eq!(b.state(&sid), Some(SessionState::Alerting), "Bob's device opened it with the delegated key alone, and rings");
}

#[test]
fn with_one_call_a_second_invite_is_declined_busy_without_asking_the_user() {
    let mut a = Side::new(1, "Alice", CallsConfig::default(), CoreConfig::default());
    let mut c = Side::new(3, "Carol", CallsConfig::default(), CoreConfig::default());
    let mut b = Side::new(2, "Bob", CallsConfig { one_call: true, ..Default::default() }, CoreConfig::default());
    let first = place(&mut a, &b);
    pump(&mut a, &mut b);
    assert_eq!(b.events, vec![CallEvent::Ringing { session: first.clone() }]);
    let second = place(&mut c, &b);
    pump(&mut c, &mut b);
    assert_eq!(b.events.len(), 1, "the second call is not put to the user: {:?}", b.events);
    assert_eq!(b.sent_types(), vec!["progress", "progress", "reject"], "§12.4: rejected from ALERTING");
    assert_eq!(b.sent_of("reject")[0]["reason"], "user.busy");
    assert_eq!(b.sent_of("reject")[0]["session"], second.as_str());
    assert_eq!(b.state(&first), Some(SessionState::Alerting), "the first call still rings");
}

#[test]
fn a_call_cancelled_before_its_offer_is_dropped_and_does_not_make_us_busy() {
    let mut a = Side::new(1, "Alice", CallsConfig { one_call: true, ..Default::default() }, CoreConfig::default());
    let mut b = Side::new(2, "Bob", CallsConfig::default(), CoreConfig::default());
    a.auto_media = false;
    let (sid, out) = a.calls.place(&mut a.core, &b.did(), Invite::default(), NOW).unwrap();
    a.take(out);
    a.command(CallCommand::Cancel { session: sid.clone() });
    assert_eq!(a.media.last(), Some(&MediaRequest::Close { session: sid.clone() }));
    assert!(a.sent.is_empty(), "nothing went out");
    a.result(MediaResult::Offer { session: sid, sdp: sdp("actpass", "sendrecv") });
    assert!(a.sent.is_empty(), "a late offer for the dropped call places nothing");
    a.auto_media = true;
    let back = place(&mut b, &a);
    pump(&mut b, &mut a);
    assert_eq!(a.events, vec![CallEvent::Ringing { session: back }], "not busy");
}

#[test]
fn consent_says_a_declared_recording_is_pending() {
    let (mut a, mut b) = pair(AnswerPolicy::Ring);
    a.core.set_recording(Some(json!({"state": "on", "recorder": a.did()})));
    let sid = place(&mut a, &b);
    pump(&mut a, &mut b);
    assert_eq!(b.calls.consent(&sid).map(|c| c["pending"].clone()), Some(json!(true)));
    b.command(CallCommand::AcceptRecording { session: sid.clone() });
    assert_eq!(b.calls.consent(&sid).map(|c| c["pending"].clone()), Some(json!(false)));
    assert_eq!(b.calls.consent("nope"), None);
}

#[test]
fn a_host_decided_call_waits_offered_then_rings_and_answers_as_the_host_says() {
    let (mut a, mut b) = pair(AnswerPolicy::Host);
    let sid = place(&mut a, &b);
    pump(&mut a, &mut b);
    assert!(b.events.is_empty() && b.sent.is_empty() && b.media.is_empty(), "nothing until the host decides: {:?} {:?}", b.events, b.sent_types());
    assert_eq!(b.state(&sid), Some(SessionState::Offered));
    b.command(CallCommand::Alert { session: sid.clone(), ring_timeout: Some(60) });
    assert_eq!(b.sent_types(), vec!["progress"]);
    b.command(CallCommand::AcceptAs { session: sid.clone(), answered_by: "gateway".into() });
    assert!(matches!(&b.media[0], MediaRequest::Answer { session, screening: false, .. } if *session == sid));
    assert_eq!(b.sent_of("answer")[0]["answered_by"], "gateway");
    pump(&mut a, &mut b);
    assert_eq!((a.state(&sid), b.state(&sid)), (Some(SessionState::Active), Some(SessionState::Active)));
}

#[test]
fn accepting_a_call_still_offered_alerts_it_first() {
    let (mut a, mut b) = pair(AnswerPolicy::Host);
    let sid = place(&mut a, &b);
    pump(&mut a, &mut b);
    b.command(CallCommand::AcceptAs { session: sid.clone(), answered_by: "gateway".into() });
    assert_eq!(b.sent_types(), vec!["progress", "answer"], "§12.4: a callee answers from ALERTING");
    pump(&mut a, &mut b);
    assert_eq!(a.state(&sid), Some(SessionState::Active));
}

#[test]
fn candidates_gathered_together_ride_in_one_info() {
    let (mut a, mut b) = pair(AnswerPolicy::Accept);
    let sid = place(&mut a, &b);
    pump(&mut a, &mut b);
    let c = |n: u8| json!({"candidate": format!("candidate:{n} 1 udp 1 127.0.0.1 500{n} typ host"), "sdp_mid": "0", "sdp_m_line_index": 0});
    a.result(MediaResult::Candidates { session: sid.clone(), candidates: vec![c(1), c(2), c(3)], end: false });
    let infos = a.sent_of("info");
    assert_eq!(infos.len(), 1);
    assert_eq!(infos[0]["data"]["candidates"].as_array().map(Vec::len), Some(3));
    assert_eq!(infos[0]["data"]["end_of_candidates"], false);
}

/// B§4.2: the end of candidates rides with the last of them.
#[test]
fn the_last_candidates_and_their_end_ride_in_one_info() {
    let (mut a, mut b) = pair(AnswerPolicy::Accept);
    let sid = place(&mut a, &b);
    pump(&mut a, &mut b);
    let c = json!({"candidate": "candidate:1 1 udp 1 127.0.0.1 5001 typ host", "sdp_mid": "0", "sdp_m_line_index": 0});
    a.result(MediaResult::Candidates { session: sid, candidates: vec![c], end: true });
    let infos = a.sent_of("info");
    assert_eq!(infos.len(), 1);
    assert_eq!(infos[0]["data"]["candidates"].as_array().map(Vec::len), Some(1));
    assert_eq!(infos[0]["data"]["end_of_candidates"], true);
}

fn deliver(a: &mut Side, frame: &str) {
    let ev = a.core.inbound(frame, NOW).unwrap();
    let out = a.calls.observe(&mut a.core, ev, NOW).unwrap();
    a.take(out);
}

/// §12.2: an answer signed for an identity the invite did not name changes nothing: the attempt is still the callee's
/// to answer, and no description of it reaches the media host.
#[test]
fn an_answer_from_another_identity_is_not_the_calls() {
    let template = {
        let (mut a, mut b) = pair(AnswerPolicy::Accept);
        let _ = place(&mut a, &b);
        pump(&mut a, &mut b);
        b.sent_of("answer")[0].clone()
    };
    let (mut a, mut b) = pair(AnswerPolicy::Ring);
    let mut other = Side::new(9, "Carol", CallsConfig::default(), CoreConfig::default());
    let sid = place(&mut a, &b);
    pump(&mut a, &mut b);
    assert_eq!(a.state(&sid), Some(SessionState::Proceeding));
    let media_before = a.media.len();

    let mut t = template;
    for k in ["id", "from", "issued_at", "expires_at"] {
        t.as_object_mut().unwrap().remove(k);
    }
    t["session"] = sid.clone().into();
    let frame = other.core.sign_payload(t, NOW, 30).unwrap();
    deliver(&mut a, &frame);

    assert_eq!(a.state(&sid), Some(SessionState::Proceeding), "still ringing at the callee");
    assert_eq!(a.media.len(), media_before, "nothing of it reached the media host: {:?}", a.media);
    assert_eq!(a.core.endpoint().session(&sid).unwrap().answered_device, None);
    let (_, last) = a.sent.last().expect("an answer to it");
    assert_eq!((last["type"].as_str(), last["reason"].as_str()), (Some("error"), Some("session.unknown-session")), "{last}");
}

/// §12.2: a bye signed for another identity ends the call at neither side.
#[test]
fn a_bye_from_another_identity_ends_nothing() {
    let (mut a, mut b) = pair(AnswerPolicy::Accept);
    let mut other = Side::new(9, "Carol", CallsConfig::default(), CoreConfig::default());
    let sid = place(&mut a, &b);
    pump(&mut a, &mut b);
    assert_eq!((a.state(&sid), b.state(&sid)), (Some(SessionState::Active), Some(SessionState::Active)));
    let dsip = json!({"core": "2.0", "min_core": "2.0", "profiles": [], "extensions": [], "critical": []});
    for side in [&mut a, &mut b] {
        let to = side.core.keys().device.did();
        let bye = json!({"dsip": dsip, "type": "bye", "to": to, "session": sid, "reason": "user.hangup"});
        let frame = other.core.sign_payload(bye, NOW, 30).unwrap();
        deliver(side, &frame);
    }
    assert_eq!((a.state(&sid), b.state(&sid)), (Some(SessionState::Active), Some(SessionState::Active)));
}

/// §10.2 (spec-gap 219): an endpoint acts only on what is addressed to its device or its identity. A bye from the
/// other party that names another receiver in `to` ends nothing and is answered with nothing; one that names this
/// device, or the identity it acts for, ends the call.
#[test]
fn a_bye_addressed_to_another_receiver_is_dropped() {
    let dsip = json!({"core": "2.0", "min_core": "2.0", "profiles": [], "extensions": [], "critical": []});
    let elsewhere = keys(9, "Carol").device.did();
    for to_identity in [false, true] {
        let (mut a, mut b) = pair(AnswerPolicy::Accept);
        let sid = place(&mut a, &b);
        pump(&mut a, &mut b);
        assert_eq!(a.state(&sid), Some(SessionState::Active));

        let bye = json!({"dsip": dsip, "type": "bye", "to": elsewhere, "session": sid, "reason": "user.hangup"});
        let frame = b.core.sign_payload(bye, NOW, 30).unwrap();
        let sent_before = a.sent.len();
        let events = a.core.inbound(&frame, NOW).unwrap();
        assert!(
            matches!(events.as_slice(), [CoreEvent::Rejected { code, .. }] if code == "misdirected"),
            "reported as rejected, and nothing else: {events:?}"
        );
        let out = a.calls.observe(&mut a.core, events, NOW).unwrap();
        a.take(out);
        assert_eq!(a.state(&sid), Some(SessionState::Active), "the call goes on");
        assert_eq!(a.sent.len(), sent_before, "no reply");

        let to = if to_identity { a.did() } else { a.core.keys().device.did() };
        let bye = json!({"dsip": dsip, "type": "bye", "to": to, "session": sid, "reason": "user.hangup"});
        let frame = b.core.sign_payload(bye, NOW, 30).unwrap();
        deliver(&mut a, &frame);
        assert_eq!(a.state(&sid), Some(SessionState::Ended), "addressed to {}", if to_identity { "the identity" } else { "the device" });
    }
}

/// An `info` with `n` candidates that `b` signs in `sid`, whatever its own glue would send.
fn candidates_from(b: &mut Side, sid: &str, n: usize, end: bool) -> String {
    let list: Vec<Value> = (0..n).map(|i| json!({"candidate": format!("candidate:{i} 1 udp 1 192.0.2.1 {} typ host", 1024 + i), "sdp_mid": "0"})).collect();
    let data = json!({"candidates": list, "end_of_candidates": end});
    let out = b.core.command(dsip_endpoint::Command::Info { session: sid.into(), data }, NOW).unwrap();
    out.into_iter().find_map(|e| match e { CoreEvent::Send { frame, .. } => Some(frame), _ => None }).expect("an info")
}

/// How many remote candidates `a`'s media was handed.
fn handed(a: &Side) -> usize {
    a.media.iter().map(|m| match m { MediaRequest::RemoteCandidates { candidates, .. } => candidates.len(), _ => 0 }).sum()
}

#[test]
fn the_other_sides_candidates_are_handed_on_up_to_a_number_and_to_their_end() {
    let (mut a, mut b) = pair(AnswerPolicy::Accept);
    let sid = place(&mut a, &b);
    pump(&mut a, &mut b);
    for _ in 0..5 {
        let f = candidates_from(&mut b, &sid, 40, false);
        deliver(&mut a, &f);
    }
    assert_eq!(handed(&a), 100);
    // a new description of theirs starts a new count, and its end ends it (B§4.2)
    a.command(CallCommand::Update { session: sid.clone() });
    pump(&mut a, &mut b);
    b.command(CallCommand::AnswerUpdate { session: sid.clone() });
    pump(&mut a, &mut b);
    let before = handed(&a);
    for (n, end) in [(3, false), (2, true), (7, false), (0, true)] {
        let f = candidates_from(&mut b, &sid, n, end);
        deliver(&mut a, &f);
    }
    assert_eq!(handed(&a) - before, 5, "B§4.2: what comes after the end is ignored");
}

#[test]
fn our_own_candidates_wait_up_to_a_number() {
    let (mut a, mut b) = pair(AnswerPolicy::Ring);
    let sid = place(&mut a, &b);
    let c = |i: usize| json!({"candidate": format!("candidate:{i} 1 udp 1 192.0.2.1 9 typ host"), "sdp_mid": "0"});
    a.result(MediaResult::Candidates { session: sid.clone(), candidates: (0..500).map(c).collect(), end: false });
    a.result(MediaResult::Candidate { session: sid.clone(), candidate: Some(c(501)) });
    a.result(MediaResult::Candidate { session: sid.clone(), candidate: None });
    pump(&mut a, &mut b);
    b.command(CallCommand::Accept { session: sid });
    pump(&mut a, &mut b);
    let info = &a.sent_of("info")[0]["data"];
    assert_eq!(info["candidates"].as_array().map(Vec::len), Some(100));
    assert_eq!(info["end_of_candidates"], true, "the end is said all the same");
}

/// How many times `side`'s host was told to close the leg of `sid`.
fn closed(side: &Side, sid: &str) -> usize {
    side.media.iter().filter(|m| matches!(m, MediaRequest::Close { session } if session == sid)).count()
}

#[test]
fn a_call_that_ends_unanswered_closes_the_legs_made_for_it() {
    // declined: the caller made a leg for its offer, the callee none
    let (mut a, mut b) = pair(AnswerPolicy::Decline);
    let sid = place(&mut a, &b);
    pump(&mut a, &mut b);
    assert_eq!((closed(&a, &sid), closed(&b, &sid)), (1, 0), "declined: {:?}", a.media);
    // cancelled while it rings
    let (mut a, mut b) = pair(AnswerPolicy::Ring);
    let sid = place(&mut a, &b);
    pump(&mut a, &mut b);
    a.command(CallCommand::Cancel { session: sid.clone() });
    pump(&mut a, &mut b);
    assert_eq!((closed(&a, &sid), closed(&b, &sid)), (1, 0), "cancelled: {:?}", a.media);
    // never answered: the caller's timers end it (§12.9)
    let (mut a, b) = pair(AnswerPolicy::Ring);
    let sid = place(&mut a, &b);
    for s in [40, 200, 400] {
        tick(&mut a, NOW + s);
    }
    assert_eq!(a.state(&sid).filter(|s| *s != SessionState::Ended), None);
    assert_eq!(closed(&a, &sid), 1, "timed out: {:?}", a.media);
}

#[test]
fn a_call_cancelled_while_its_answer_is_made_closes_the_callees_leg() {
    let (mut a, mut b) = pair(AnswerPolicy::Ring);
    b.auto_media = false;
    let sid = place(&mut a, &b);
    pump(&mut a, &mut b);
    b.command(CallCommand::Accept { session: sid.clone() });
    assert!(matches!(b.media.last(), Some(MediaRequest::Answer { .. })));
    a.command(CallCommand::Cancel { session: sid.clone() });
    pump(&mut a, &mut b);
    assert_eq!(closed(&b, &sid), 1, "{:?}", b.media);
    b.result(MediaResult::Answer { session: sid.clone(), sdp: sdp("active", "sendrecv") });
    assert!(b.sent_of("answer").is_empty(), "a late SDP answer answers nothing");
}

#[test]
fn an_answered_call_closes_both_legs_once_however_it_ends() {
    let (mut a, mut b) = pair(AnswerPolicy::Accept);
    let sid = place(&mut a, &b);
    pump(&mut a, &mut b);
    b.command(CallCommand::Hangup { session: sid.clone() });
    pump(&mut a, &mut b);
    for s in [1, 400] {
        tick(&mut a, NOW + s);
        tick(&mut b, NOW + s);
    }
    assert_eq!((closed(&a, &sid), closed(&b, &sid)), (1, 1));
}

#[test]
fn a_recording_declined_in_an_answer_ends_the_call_and_closes_its_leg() {
    let mut a = Side::new(1, "Alice", CallsConfig { recording: AcceptPolicy::Never, ..Default::default() }, CoreConfig::default());
    let mut b = Side::new(2, "Bob", CallsConfig { answer: AnswerPolicy::Accept, ..Default::default() }, CoreConfig::default());
    b.core.set_recording(Some(json!({"state": "on", "recorder": b.did()})));
    let sid = place(&mut a, &b);
    pump(&mut a, &mut b);
    assert_eq!(a.sent_of("bye").first().map(|r| r["reason"].clone()), Some(json!(dsip_recording::DECLINED)), "{:?}", a.sent_types());
    assert_eq!((closed(&a, &sid), closed(&b, &sid)), (1, 1));
    assert!(!a.media.iter().any(|m| matches!(m, MediaRequest::ApplyAnswer { .. })), "the leg of a call that ended is given nothing: {:?}", a.media);
}

/// `b`'s host was told of an update: what it adds, as `type`s.
fn added(b: &Side) -> Vec<Vec<String>> {
    b.events.iter().filter_map(|e| match e {
        CallEvent::UpdateOffered { adds, .. } => Some(adds.iter().map(|m| m.media.clone()).collect()),
        _ => None,
    }).collect()
}

/// `from` re-offers with video, by `cmd`; the far end's host is asked.
fn offers_video(from: &mut Side, to: &mut Side, cmd: CallCommand, sid: &str) {
    from.auto_media = false;
    from.command(cmd);
    from.result(MediaResult::Offer { session: sid.into(), sdp: sdp_with_video("actpass") });
    pump(from, to);
}

/// The SDP of a leg that receives video and sends none.
fn sdp_watching(setup: &str) -> String {
    let (audio, video) = { let s = sdp_with_video(setup); let i = s.find("m=video").unwrap(); (s[..i].to_string(), s[i..].to_string()) };
    audio + &video.replace("a=sendrecv", "a=recvonly")
}

#[test]
fn an_update_says_what_it_adds_to_the_call() {
    let (mut a, mut b) = pair(AnswerPolicy::Accept);
    let sid = place(&mut a, &b);
    pump(&mut a, &mut b);
    // a re-offer of what the call has adds nothing
    a.command(CallCommand::Update { session: sid.clone() });
    pump(&mut a, &mut b);
    assert_eq!(added(&b), vec![Vec::<String>::new()]);
    b.command(CallCommand::AnswerUpdate { session: sid.clone() });
    pump(&mut a, &mut b);
    let plain = a.sent_of("update")[0].clone();
    assert_eq!(plain["expires_at"].as_i64().unwrap() - plain["issued_at"].as_i64().unwrap(), 30, "§12.9's default");
    // video is new, and a person is given a minute to say (§12.8 rule 7)
    offers_video(&mut a, &mut b, CallCommand::AddVideo { session: sid.clone() }, &sid);
    assert_eq!(added(&b).last().unwrap(), &vec!["video".to_string()]);
    let update = a.sent_of("update")[1].clone();
    assert_eq!(update["expires_at"].as_i64().unwrap() - update["issued_at"].as_i64().unwrap(), 60);
    // refused, it is new again the next time
    b.command(CallCommand::RejectUpdate { session: sid.clone() });
    assert_eq!(b.sent_of("reject").last().map(|r| r["reason"].clone()), Some(json!("user.declined")));
    pump(&mut a, &mut b);
    assert_eq!(a.state(&sid), Some(SessionState::Active), "§12.8 rule 5");
    assert_eq!(a.media.last(), Some(&MediaRequest::Rollback { session: sid.clone() }));
    offers_video(&mut a, &mut b, CallCommand::AddVideo { session: sid.clone() }, &sid);
    assert_eq!(added(&b).last().unwrap(), &vec!["video".to_string()]);
    // taken, to be watched only: the descriptor says what the SDP says (B§2.1), or the far end would refuse it
    b.auto_media = false;
    b.command(CallCommand::AnswerUpdate { session: sid.clone() });
    b.result(MediaResult::Answer { session: sid.clone(), sdp: sdp_watching("active") });
    let answer = b.sent_of("answer").last().unwrap().clone();
    assert_eq!(answer["media"][1]["direction"], "recvonly", "{answer}");
    pump(&mut a, &mut b);
    assert!(a.media.iter().any(|m| matches!(m, MediaRequest::ApplyAnswer { sdp, .. } if sdp.contains("m=video 9"))), "{:?}", a.media);
    // the call has video now: a re-offer that keeps it adds nothing, whichever side sends it, and says that this side
    // only watches
    offers_video(&mut a, &mut b, CallCommand::Update { session: sid.clone() }, &sid);
    assert_eq!(added(&b).last().unwrap(), &Vec::<String>::new());
    b.command(CallCommand::AnswerUpdate { session: sid.clone() });
    b.result(MediaResult::Answer { session: sid.clone(), sdp: sdp_watching("active") });
    pump(&mut a, &mut b);
    b.command(CallCommand::Update { session: sid.clone() });
    b.result(MediaResult::Offer { session: sid.clone(), sdp: sdp_watching("actpass") });
    assert_eq!(b.sent_of("update")[0]["media"][1]["direction"], "recvonly");
    pump(&mut a, &mut b);
    assert_eq!(added(&a), vec![Vec::<String>::new()], "what we offered ourselves is not new to us");
}

/// An SDP with a section that is off between the audio and the video, as a browser writes one it stopped.
fn with_a_dead_section(sdp: &str) -> String {
    sdp.replace("m=video 9", "m=video 0 UDP/TLS/RTP/SAVPF 120\r\na=inactive\r\nm=video 9")
}

#[test]
fn an_offer_with_a_section_that_is_off_is_answered_by_its_live_sections() {
    // B§2.1: `media[i]` is the i-th section that is not off, in the offer as in the answer
    let (mut a, mut b) = pair(AnswerPolicy::Accept);
    let sid = place(&mut a, &b);
    pump(&mut a, &mut b);
    (a.auto_media, b.auto_media) = (false, false);
    a.command(CallCommand::AddVideo { session: sid.clone() });
    a.result(MediaResult::Offer { session: sid.clone(), sdp: with_a_dead_section(&sdp_with_video("actpass")) });
    pump(&mut a, &mut b);
    assert_eq!(added(&b), vec![vec!["video".to_string()]]);
    b.command(CallCommand::AnswerUpdate { session: sid.clone() });
    b.result(MediaResult::Answer { session: sid.clone(), sdp: with_a_dead_section(&sdp_watching("active")) });
    let answer = b.sent_of("answer").last().unwrap().clone();
    assert_eq!(answer["media"].as_array().map(Vec::len), Some(2), "{answer}");
    assert_eq!((&answer["media"][1]["type"], &answer["media"][1]["direction"]), (&json!("video"), &json!("recvonly")));
    pump(&mut a, &mut b);
    assert_eq!((a.state(&sid), b.state(&sid)), (Some(SessionState::Active), Some(SessionState::Active)));
    // both know the call has video now
    a.command(CallCommand::Update { session: sid.clone() });
    a.result(MediaResult::Offer { session: sid.clone(), sdp: with_a_dead_section(&sdp_with_video("actpass")) });
    pump(&mut a, &mut b);
    assert_eq!(added(&b).last().unwrap(), &Vec::<String>::new());
}

#[test]
fn a_screened_caller_is_not_asked_about_what_its_own_call_offered() {
    // §14.4 step 3: a video call answered for real after screening
    let (mut a, mut b) = pair(AnswerPolicy::Screen);
    a.auto_media = false;
    let patch = dsip_endpoint::InvitePatch { video: Some(true), ..Default::default() };
    let (sid, out) = a.calls.place(&mut a.core, &b.did(), Invite { patch, ..Default::default() }, NOW).unwrap();
    a.take(out);
    a.result(MediaResult::Offer { session: sid.clone(), sdp: sdp_with_video("actpass") });
    b.auto_media = false;
    pump(&mut a, &mut b);
    let refused = sdp("active", "recvonly") + "m=video 0 UDP/TLS/RTP/SAVPF 96\r\n";
    b.result(MediaResult::Answer { session: sid.clone(), sdp: refused });
    pump(&mut a, &mut b);
    assert_eq!(a.state(&sid), Some(SessionState::Active));
    offers_video(&mut b, &mut a, CallCommand::Escalate { session: sid.clone() }, &sid);
    assert_eq!(added(&a), vec![Vec::<String>::new()]);
    // an audio call it is asked about
    let (mut a, mut b) = pair(AnswerPolicy::Screen);
    let sid = place(&mut a, &b);
    pump(&mut a, &mut b);
    offers_video(&mut b, &mut a, CallCommand::Escalate { session: sid.clone() }, &sid);
    assert_eq!(added(&a), vec![vec!["video".to_string()]]);
}

#[test]
fn what_an_offer_carries_is_read_from_its_descriptors() {
    let of = |v: Value| OfferedMedia::of(&v);
    let screen = json!({"media": [{"type": "audio", "direction": "sendrecv"}, {"type": "video", "purpose": "screen", "direction": "sendonly"}]});
    assert_eq!(of(screen), vec![OfferedMedia { media: "audio".into(), purpose: None }, OfferedMedia { media: "video".into(), purpose: Some("screen".into()) }]);
    assert!(of(json!({})).is_empty());
}

/// Answer the peer's update as a host does, and carry what follows.
fn settle(from: &mut Side, to: &mut Side, sid: &str) {
    pump(from, to);
    to.command(CallCommand::AnswerUpdate { session: sid.into() });
    pump(from, to);
}

fn on_hold(session: &str, ours: bool, theirs: bool) -> CallEvent {
    CallEvent::Hold { session: session.into(), ours, theirs }
}

#[test]
fn a_hold_marks_every_descriptor_and_its_sections_and_stops_the_devices_at_once() {
    let (mut a, mut b) = pair(AnswerPolicy::Accept);
    let sid = place(&mut a, &b);
    pump(&mut a, &mut b);
    a.media.clear();
    b.media.clear();
    a.command(CallCommand::Hold { session: sid.clone(), audio: true });
    // §12.8 "Hold" rule 2: before anything of it is answered
    assert_eq!(a.media[0], MediaRequest::DevicesOff { session: sid.clone() });
    assert_eq!(a.events.last(), Some(&on_hold(&sid, true, false)));
    let update = a.sent_of("update")[0].clone();
    assert_eq!((&update["media"][0]["direction"], &update["media"][0]["hold"]), (&json!("sendonly"), &json!(true)), "{update}");
    // B§2.1: the section says what its descriptor does; and the mark is the descriptor's alone
    assert!(update.pointer("/transports/0/sdp").unwrap().as_str().unwrap().contains("a=sendonly"));
    assert!(update.get("hold").is_none());
    // rule 4: nothing is played before the answer
    assert!(!a.media.contains(&MediaRequest::HoldAudio { session: sid.clone(), play: true }));
    settle(&mut a, &mut b, &sid);
    assert_eq!(a.media.last(), Some(&MediaRequest::HoldAudio { session: sid.clone(), play: true }));
    assert_eq!(b.events.last(), Some(&on_hold(&sid, false, true)));
    assert_eq!(b.media.last(), Some(&MediaRequest::DevicesOff { session: sid.clone() }));
    assert!(!starts(&a, &sid) && !starts(&b, &sid), "a hold starts nothing: {:?} {:?}", a.media, b.media);
    // a re-offer for something else goes on holding
    a.command(CallCommand::Update { session: sid.clone() });
    assert_eq!(a.sent_of("update")[1]["media"][0]["hold"], true);
    settle(&mut a, &mut b, &sid);
    a.command(CallCommand::Resume { session: sid.clone() });
    assert!(a.sent_of("update")[2]["media"][0].get("hold").is_none());
    assert_eq!(a.sent_of("update")[2]["media"][0]["direction"], "sendrecv");
    assert!(!a.media.contains(&MediaRequest::DevicesOn { session: sid.clone() }), "a resume waits for its answer");
    settle(&mut a, &mut b, &sid);
    let last: Vec<_> = a.media.iter().rev().take(2).rev().cloned().collect();
    assert_eq!(last, vec![MediaRequest::HoldAudio { session: sid.clone(), play: false }, MediaRequest::DevicesOn { session: sid.clone() }]);
    assert_eq!(b.media.last(), Some(&MediaRequest::DevicesOn { session: sid.clone() }));
    assert_eq!((a.events.last(), b.events.last()), (Some(&on_hold(&sid, false, false)), Some(&on_hold(&sid, false, false))));
}

#[test]
fn a_hold_waits_for_the_outstanding_update_but_not_the_devices() {
    let (mut a, mut b) = pair(AnswerPolicy::Accept);
    let sid = place(&mut a, &b);
    pump(&mut a, &mut b);
    a.command(CallCommand::Update { session: sid.clone() });
    a.command(CallCommand::Hold { session: sid.clone(), audio: false });
    assert_eq!(a.sent_of("update").len(), 1, "§12.8 rule 2");
    assert_eq!(a.media.last(), Some(&MediaRequest::DevicesOff { session: sid.clone() }));
    settle(&mut a, &mut b, &sid);
    assert!(a.sent_of("update")[1]["media"][0]["hold"] == true, "{:?}", a.sent_types());
    assert!(!a.media.iter().skip_while(|m| !matches!(m, MediaRequest::DevicesOff { .. })).any(|m| matches!(m, MediaRequest::StartSending { .. })));
    // refused, it holds all the same (rule 2), and nothing is asked again
    b.command(CallCommand::RejectUpdate { session: sid.clone() });
    pump(&mut a, &mut b);
    assert_eq!(a.events.last(), Some(&on_hold(&sid, true, false)));
    assert_eq!(a.sent_of("update").len(), 2);
}

#[test]
fn a_hold_lasts_while_the_host_makes_its_offer() {
    let (mut a, mut b) = pair(AnswerPolicy::Accept);
    let sid = place(&mut a, &b);
    pump(&mut a, &mut b);
    a.media.clear();
    a.events.clear();
    a.auto_media = false;
    a.command(CallCommand::Hold { session: sid.clone(), audio: false });
    assert!(a.sent_of("update").is_empty(), "the update waits for the host's offer");
    // anything else that happens meanwhile, as another call coming in, leaves the call held and its devices off
    let out = a.calls.observe(&mut a.core, vec![], NOW).unwrap();
    a.take(out);
    assert_eq!(a.events, vec![on_hold(&sid, true, false)]);
    assert!(!a.media.contains(&MediaRequest::DevicesOn { session: sid.clone() }), "{:?}", a.media);
    a.auto_media = true;
    a.result(MediaResult::Offer { session: sid.clone(), sdp: sdp("actpass", "inactive") });
    assert_eq!(a.sent_of("update")[0]["media"][0]["hold"], true);
    settle(&mut a, &mut b, &sid);
    assert_eq!(a.events, vec![on_hold(&sid, true, false)]);
}

#[test]
fn holds_and_resumes_at_once_from_both_sides_come_to_the_same_end() {
    let (mut a, mut b) = pair(AnswerPolicy::Accept);
    let sid = place(&mut a, &b);
    pump(&mut a, &mut b);
    let agree = |a: &mut Side, b: &mut Side| {
        for _ in 0..4 {
            pump(a, b);
            a.command(CallCommand::AnswerUpdate { session: sid.clone() });
            b.command(CallCommand::AnswerUpdate { session: sid.clone() });
        }
        pump(a, b);
    };
    a.command(CallCommand::Hold { session: sid.clone(), audio: true });
    b.command(CallCommand::Hold { session: sid.clone(), audio: true });
    agree(&mut a, &mut b);
    // the update that lost the glare is said by the answer to the one that won (rule 5); while both hold nothing plays
    assert_eq!((a.events.last(), b.events.last()), (Some(&on_hold(&sid, true, true)), Some(&on_hold(&sid, true, true))));
    for s in [&a, &b] {
        let playing = s.media.iter().rev().find(|m| matches!(m, MediaRequest::HoldAudio { .. }));
        assert!(playing.is_none_or(|m| matches!(m, MediaRequest::HoldAudio { play: false, .. })), "{:?}", s.media);
    }
    a.command(CallCommand::Resume { session: sid.clone() });
    b.command(CallCommand::Resume { session: sid.clone() });
    agree(&mut a, &mut b);
    assert_eq!((a.events.last(), b.events.last()), (Some(&on_hold(&sid, false, false)), Some(&on_hold(&sid, false, false))));
}
