// @ts-check
// WebRTC for one call: the browser's RTCPeerConnection and the local stream. Local candidates go to the call glue,
// which holds them until the session is ACTIVE and sends them in signed `info`. Remote candidates that arrive before
// the remote description is set wait here.
//
// Spec: WebRTC Media Binding B§2–B§6 (SDP in `transports[].sdp`, one answer per offer), §12.12 (candidates in
// `info`, ACTIVE-only), §14.1 (no media before a signed answer), §14.4 (screening: receive only), C§4 (media held
// while a recording waits on acceptance).

/**
 * What the call screen listens for. Every handler is optional.
 * @typedef {object} MediaHandlers
 * @property {(c: { candidate: string, sdp_mid: string, sdp_m_line_index: number } | null) => void} [candidate]
 * @property {(stream: MediaStream) => void} [track]
 * @property {(state: RTCPeerConnectionState) => void} [state]
 */

export class Media {
  /** @param {RTCIceServer[]} iceServers @param {MediaHandlers} on */
  constructor(iceServers, on) {
    this.pc = new RTCPeerConnection({ iceServers });
    this.on = on;
    /** @type {MediaStream | null} */
    this.localStream = null;
    // every remote track joins one stream: a track added later by an update (video added to an audio call) arrives
    // with a stream of its own, and showing that stream instead would drop the audio
    this.remoteStream = new MediaStream();
    /** @type {RTCIceCandidateInit[]} */
    this.pendingRemote = [];
    /** @type {Map<RTCRtpSender, MediaStreamTrack> | null} */
    this.held = null;
    /** The camera of an offer not answered yet: turned off again when the far side does not take it.
     *  @type {{ track: MediaStreamTrack, sender: RTCRtpSender } | null} */
    this.added = null;
    /** The section of a camera that was offered and not taken, kept for the next one (`dropAdded`).
     *  @type {RTCRtpTransceiver | null} */
    this.spare = null;
    /** Set by `close`: what a device request still waiting then gives is let go at once. */
    this.closed = false;
    this.pc.onicecandidate = ({ candidate }) => {
      // Firefox marks the end of each m-section with an empty candidate string; the binding carries real candidates
      // (`^candidate:`, B§ Appendix A) and one end_of_candidates, which the final null event supplies.
      if (candidate && !candidate.candidate) return;
      this.on.candidate?.(candidate
        ? { candidate: candidate.candidate, sdp_mid: candidate.sdpMid ?? '0', sdp_m_line_index: candidate.sdpMLineIndex ?? 0 }
        : null);
    };
    this.pc.ontrack = (ev) => {
      for (const t of this.remoteStream.getTracks()) if (t.kind === ev.track.kind && t !== ev.track) this.remoteStream.removeTrack(t);
      if (!this.remoteStream.getTracks().includes(ev.track)) this.remoteStream.addTrack(ev.track);
      this.on.track?.(this.remoteStream);
    };
    this.pc.onconnectionstatechange = () => this.on.state?.(this.pc.connectionState);
  }

  /** The microphone or camera asked for. The person may take long to allow it, and the call may end meanwhile: the
   *  tracks are then stopped, so that no device stays on for a call that is over.
   *  @param {MediaStreamConstraints} what */
  async devices(what) {
    const s = await navigator.mediaDevices.getUserMedia(what);
    if (!this.closed) return s;
    s.getTracks().forEach((t) => t.stop());
    throw new Error('the call is over');
  }

  /** @param {boolean} video */
  async capture(video) {
    const s = await this.devices({ audio: true, video });
    this.localStream = s;
    s.getTracks().forEach((t) => this.pc.addTrack(t, s));
    return s;
  }

  /** An offer to send (§16.3). The section of a camera that was not taken (`dropAdded`) goes out refused (port 0, no
   *  descriptor: B§2.1), so that the far side is not asked for it again; its answer then ends it here too. */
  async offer() {
    const o = await this.pc.createOffer();
    await this.pc.setLocalDescription(o);
    const spare = this.spare?.mid;
    return spare ? without(o.sdp ?? '', (_, mid) => mid === spare) : o.sdp;
  }

  /** Answer a remote offer; with `screening`, receive audio only (§14.4). What we send is what we captured: video
   *  offered to a side whose camera is off is received only. */
  /** @param {string} offerSdp @param {boolean} screening */
  async answer(offerSdp, screening) {
    // B§2.1: any other section is refused with port 0, since the screening answer has no descriptor for it
    await this.pc.setRemoteDescription({ type: 'offer', sdp: screening ? without(offerSdp, (kind) => kind !== 'audio') : offerSdp });
    if (screening) this.pc.getTransceivers().forEach((t) => { if (t.receiver.track.kind === 'audio') t.direction = 'recvonly'; });
    const a = await this.pc.createAnswer();
    await this.pc.setLocalDescription(a);
    await this.flushRemote();
    return a.sdp;
  }

  /** @param {string} sdp */
  async acceptAnswer(sdp) {
    await this.pc.setRemoteDescription({ type: 'answer', sdp });
    const taken = this.added && this.pc.getTransceivers().find((t) => t.sender === this.added?.sender)?.currentDirection?.startsWith('send');
    if (taken) this.added = null; else this.dropAdded();   // refused with port 0 (B§2.1)
    await this.flushRemote();
  }

  /** Discard the offer made for an update the far end refused, or that lost a glare (B§5.2, §12.8 rule 5). */
  async rollback() {
    if (this.pc.signalingState === 'have-local-offer') await this.pc.setLocalDescription({ type: 'rollback' });
    this.dropAdded();
  }

  /** Turn off the camera that was added for an offer the far side did not take. */
  dropAdded() {
    const a = this.added;
    this.added = null;
    if (!a) return;
    a.track.stop();
    this.localStream?.removeTrack(a.track);
    const t = this.pc.getTransceivers().find((x) => x.sender === a.sender);
    try { this.pc.removeTrack(a.sender); } catch { /* its section is gone with the answer */ }
    // never negotiated: kept for the next camera, and not stopped. Chromium gives the next one the section this one had
    // in the offer, and if this one is stopped that section stays dark. The direction is the one it was offered with: an
    // older Chromium (129) crashes on another in the next offer. Without a track it sends nothing
    if (t && t.mid === null && t.direction !== 'stopped') { t.direction = 'sendrecv'; this.spare = t; }
  }

  /** @param {{ candidate: string, sdp_mid?: string, sdp_m_line_index?: number }} c */
  async addRemoteCandidate(c) {
    const cand = { candidate: c.candidate, sdpMid: c.sdp_mid, sdpMLineIndex: c.sdp_m_line_index };
    if (this.pc.remoteDescription) await this.pc.addIceCandidate(cand).catch(() => {});
    else this.pendingRemote.push(cand);
  }

  async flushRemote() {
    const batch = this.pendingRemote; this.pendingRemote = [];
    for (const c of batch) await this.pc.addIceCandidate(c).catch(() => {});
  }

  /** Add a camera track for an `update` (escalation to video). */
  async addVideo() {
    if (this.localStream?.getVideoTracks().length) return;
    const v = await this.devices({ video: true });
    const local = this.localStream ?? v;
    this.localStream = local;
    // the camera joins the stream the audio is in, so the far side sees one stream with both
    if (local !== v) v.getTracks().forEach((t) => local.addTrack(t));
    for (const track of v.getTracks()) {
      // the call's video section, else the one of a camera that was not taken, else a new one
      const free = this.pc.getTransceivers().filter((t) => t.receiver.track.kind === 'video' && t.direction !== 'stopped' && !t.sender.track);
      const usable = free.find((t) => t.mid !== null) ?? free[0];
      if (usable === this.spare) this.spare = null;
      if (usable) {
        // not addTrack: it leaves a sender that has sent before (a camera turned off by a hold) and makes a new section
        usable.sender.setStreams(local);
        usable.direction = 'sendrecv';
        await usable.sender.replaceTrack(track);
      }
      this.added = { track, sender: usable?.sender ?? this.pc.addTransceiver(track, { direction: 'sendrecv', streams: [local] }).sender };
    }
  }

  /** Leave screening (§14.4 step 3): capture audio (and video if asked) and send on the transceivers that were
   *  receive-only; the caller then sees an `update` with `answered_by: "user"`. */
  /** @param {boolean} video */
  async unscreen(video) {
    const s = await this.devices({ audio: true, video });
    for (const track of s.getTracks()) {
      const t = this.pc.getTransceivers().find((x) => x.receiver.track?.kind === track.kind);
      if (t) { t.direction = 'sendrecv'; await t.sender.replaceTrack(track); } else this.pc.addTrack(track, s);
    }
    this.localStream = s;
    return s;
  }

  /** Send nothing until `resume` (C§4: the other side records, and the user has not accepted it): every sender's
   *  track is taken off, and kept to put back. */
  async hold() {
    this.held ??= new Map();
    for (const s of this.pc.getSenders()) if (s.track) { this.held.set(s, s.track); await s.replaceTrack(null); }
  }

  /** The call is on hold (§12.8 "Hold"): send nothing until `resume`, and turn the camera off for good: it comes back by
   *  `addVideo`, the person's choice (rule 3). */
  async devicesOff() {
    await this.hold();
    for (const [sender, track] of [...(this.held ?? [])]) {
      if (track.kind !== 'video') continue;
      this.held?.delete(sender);
      track.stop();
      this.localStream?.removeTrack(track);
      if (this.added?.sender === sender) this.added = null;
      const t = this.pc.getTransceivers().find((x) => x.sender === sender);
      if (t && t.direction !== 'stopped') t.direction = t.direction === 'sendonly' || t.direction === 'inactive' ? 'inactive' : 'recvonly';
    }
  }

  /** Send again what `hold` took off (§14.1: called once the signed answer made the call active). */
  async resume() {
    if (!this.held) return;
    for (const [s, t] of this.held) await s.replaceTrack(t).catch(() => {});
    this.held = null;
  }

  /** Whether `hold` keeps our media off the wire. */
  get holding() { return !!this.held; }

  /** Inbound RTP packets received so far (for tests and the call screen). */
  async inboundPackets() {
    let n = 0;
    const stats = await this.pc.getStats();
    stats.forEach((s) => { if (s.type === 'inbound-rtp') n += s.packetsReceived || 0; });
    return n;
  }

  /** The candidate pair in use (`local`/`remote` candidate types, `protocol`, `relayed`, `rtt_ms`), or null. */
  async path() {
    const stats = await this.pc.getStats();
    /** @type {Record<string, any>} */
    const by = {}; stats.forEach((s) => { by[s.id] = s; });
    /** @type {any} */
    let pair = null;
    stats.forEach((s) => { if (s.type === 'candidate-pair' && (s.nominated || s.selected) && s.state === 'succeeded') pair = pair && !s.nominated ? pair : s; });
    if (!pair) stats.forEach((s) => { if (s.type === 'transport' && s.selectedCandidatePairId && by[s.selectedCandidatePairId]) pair = by[s.selectedCandidatePairId]; });
    if (!pair) return null;
    const l = by[pair.localCandidateId] || {}, r = by[pair.remoteCandidateId] || {};
    return { local: l.candidateType || '?', remote: r.candidateType || '?', protocol: l.protocol || r.protocol || '?', relayed: l.candidateType === 'relay' || r.candidateType === 'relay',
      rtt_ms: pair.currentRoundTripTime != null ? Math.round(pair.currentRoundTripTime * 1000) : null };
  }

  close() {
    this.closed = true;
    this.pc.close();
    this.localStream?.getTracks().forEach((t) => t.stop());
    this.localStream = null;
  }
}

/** The offer with the sections `off` picks refused (port 0, out of the bundle): the browser then answers those with
 *  port 0. A transceiver stopped after the offer is applied does not do it: the browser still answers its section as live.
 *  @param {string} sdp @param {(kind: string, mid: string | undefined) => boolean} off */
function without(sdp, off) {
  const [head, ...sections] = sdp.split(/^(?=m=)/m);
  /** @type {string[]} */
  const gone = [];
  const kept = sections.map((s) => {
    const mid = /^a=mid:(\S+)/m.exec(s)?.[1];
    if (!off(s.slice(2, s.indexOf(' ')), mid)) return s;
    if (mid) gone.push(mid);
    return s.replace(/^(m=\S+) \d+/, '$1 0').replace(/^a=bundle-only\r?\n/m, '');
  });
  const bundled = head.replace(/^a=group:BUNDLE(.*)$/m, (_, mids) => `a=group:BUNDLE ${mids.trim().split(/\s+/).filter((/** @type {string} */ m) => !gone.includes(m)).join(' ')}`);
  return bundled + kept.join('');
}
