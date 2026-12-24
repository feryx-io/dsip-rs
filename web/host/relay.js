// @ts-check
// The relay connection: one WebSocket, `hello` first, the relay's `hello` verified (its `in_reply_to` must be our
// id: anti-splicing), then frames both ways; reconnects with backoff.
//
// Spec: §13.2 (ws/1.0, hello first, capabilities), §20.5 (anti-splicing). The verification of the relay's hello
// is the engine's (`relay_hello`); this file only moves bytes and keeps the socket alive.

/** @typedef {import('../pkg/dsip_wasm.js').RelayHello} RelayHello */

/**
 * What the owner of a connection listens for. Every handler is optional.
 * @typedef {object} RelayHandlers
 * @property {(r: Extract<RelayHello, {ok: true}>) => unknown} [bound]
 * @property {(r: Extract<RelayHello, {ok: true}>) => unknown} [again] the answer to a hello said again
 * @property {(text: string) => unknown} [frame]
 * @property {(wasBound: boolean) => void} [closed]
 * @property {(r: Extract<RelayHello, {ok: false}>) => void} [refused]
 * @property {(code: string) => void} [rejected]
 * @property {(frame: string) => void} [dropped]
 */

/** The refusals of our hello (§13.2) that the same hello meets again however often it is sent: they are about the key
 *  that signed it and the delegation it carries (§7.4, §10.2), which this connection cannot change. A relay refusing
 *  for another reason (the clock, a replayed id, its own state) may accept the next hello.
 *  Impl: which refusals end the reconnecting is this client's choice; nothing on the wire shows it. */
export const FINAL_REJECTIONS = new Set(['signer-mismatch', 'signature-invalid', 'alg-unsupported', 'delegation-invalid',
  'delegation-capability', 'delegation-expired', 'delegation-revoked']);

export class Relay {
  /** `engine` is the wasm Endpoint or Messenger: each signs our hello and verifies the relay's.
   *  @param {string} url
   *  @param {{ hello_frame(url: string, now: number): string, relay_hello(frame: string, now: number): RelayHello }} engine
   *  @param {RelayHandlers} on
   *  @param {() => number} now */
  constructor(url, engine, on, now) {
    this.url = url; this.engine = engine; this.on = on; this.now = now;
    /** @type {WebSocket | null} */
    this.ws = null; this.bound = false; this.backoff = 1000; this.closedByUs = false;
    /** @type {string | null} */
    this.rejected = null;         // the code of the last hello refusal, until a hello is accepted
    /** @type {ReturnType<typeof setTimeout> | null} */
    this.retry = null;
    this.replacedByRelay = false;
    /** @type {string | null} the relay's DID once bound, for a peer relay the page keeps */
    this.did = null;
    /** @type {((r: Relay) => void)[]} who waits for a peer relay to bind */
    this.waiting = [];
    this.helloAgainSent = false;  // a hello was said again on the bound socket and its answer has not come
  }

  connect() {
    this.closedByUs = false; this.replacedByRelay = false;
    const ws = new WebSocket(this.url);
    this.ws = ws; this.bound = false;
    // §13.2: our hello names the URI it is sent to, the one this socket dialled
    ws.onopen = () => { ws.send(this.engine.hello_frame(this.url, this.now())); };
    ws.onmessage = async (ev) => {
      if (!this.bound) {
        const r = this.engine.relay_hello(ev.data, this.now());   // the Endpoint's or the Messenger's: one shape
        if (r.ok === false) { this.on.refused?.(r); ws.close(); return; }
        this.bound = true; this.backoff = 1000; this.rejected = null;
        this.on.bound?.(r);
        return;
      }
      if (this.helloAgainSent && payloadType(ev.data) === 'hello') {
        // §13.2, §20.5: the answer to the hello said again is verified like the first (it echoes that hello's id);
        // one that does not verify ends the connection, and the reconnect binds anew
        this.helloAgainSent = false;
        const r = this.engine.relay_hello(ev.data, this.now());
        if (r.ok === false) { this.on.refused?.(r); ws.close(); } else this.on.again?.(r);
        return;
      }
      await this.on.frame?.(ev.data);
    };
    ws.onclose = (ev) => {
      const was = this.bound; this.bound = false; this.ws = null; this.helloAgainSent = false;
      // The relay refuses a hello by closing with the reason in the close frame (`transport.hello-rejected: <code>`).
      // A hello refused for who signed it (FINAL_REJECTIONS) will not verify next time either: stop reconnecting and
      // tell the app.
      const rejected = /^transport\.hello-rejected: (.*)$/.exec(ev.reason || '');
      if (rejected) { this.rejected = rejected[1]; this.on.rejected?.(rejected[1]); if (FINAL_REJECTIONS.has(rejected[1])) this.closedByUs = true; }
      this.on.closed?.(was);
      // a close() between now and the retry cancels it: a replaced connection must not come back
      if (!this.closedByUs) { this.retry = setTimeout(() => { this.retry = null; if (!this.closedByUs) this.connect(); }, this.backoff); this.backoff = Math.min(this.backoff * 2, 15000); }
    };
    ws.onerror = () => {};
  }

  /** @param {string} frame */
  send(frame) { if (this.ws && this.ws.readyState === WebSocket.OPEN) this.ws.send(frame); else this.on.dropped?.(frame); }

  /** Say hello again on the bound socket, with the delegation the engine holds now (§7.4, §13.2; 2.0, spec-gap 234:
   *  a binding lasts as long as the delegation its hello presented, and a device renews by sending hello again with
   *  its new delegation). The server replaces the binding and answers with its hello; one from before the rule sends
   *  nothing, and the binding stays as it was. Nothing is sent on a socket that is not bound: its next hello presents
   *  the delegation anyway. */
  helloAgain() {
    if (!this.bound || !this.ws || this.ws.readyState !== WebSocket.OPEN) return false;
    this.ws.send(this.engine.hello_frame(this.url, this.now()));
    this.helloAgainSent = true;
    return true;
  }

  close() { this.closedByUs = true; clearTimeout(this.retry ?? undefined); this.retry = null; this.ws?.close(); }

  /** The relay said `transport.replaced` (verified by the engine): this device bound there on another connection (another
   *  tab, another window), and the relay is closing this one. Do not reconnect: that would replace the other in turn
   *  (§13.2, spec-gap 158). `connect()` again, on the user's word, takes the binding back. */
  replaced() { this.replacedByRelay = true; this.close(); }
}

/** The `type` of a frame's payload, read without verifying it (only to tell a server's hello from what the engine
 *  handles; the engine verifies either). `null` for what is not an envelope.
 *  @param {unknown} frame
 *  @returns {string | null} */
function payloadType(frame) {
  try {
    const b64 = String(JSON.parse(String(frame)).payload).replace(/-/g, '+').replace(/_/g, '/');
    const t = JSON.parse(new TextDecoder().decode(Uint8Array.from(atob(b64), (c) => c.charCodeAt(0)))).type;
    return typeof t === 'string' ? t : null;
  } catch { return null; }
}
