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
    /** @type {{ frame: string, sent?: () => unknown }[]} given to `send` between our hello and its answer */
    this.held = [];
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
        if (r.ok === false) {
          // a mailbox says why it refuses a hello in an `error` (M§4.3), where a relay says it in its close frame
          const why = refusal(ev.data);
          if (why) this.refusedFor(why); else this.on.refused?.(r);
          ws.close(); return;
        }
        this.bound = true; this.backoff = 1000; this.rejected = null;
        for (const h of this.held.splice(0)) this.send(h.frame, h.sent);   // before the owner sends what follows them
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
      const rejected = /^transport\.hello-rejected: (.*)$/.exec(ev.reason || '');
      if (rejected) this.refusedFor(rejected[1]);
      this.on.closed?.(was);
      for (const h of this.held.splice(0)) this.on.dropped?.(h.frame);
      // a close() between now and the retry cancels it: a replaced connection must not come back
      if (!this.closedByUs) { this.retry = setTimeout(() => { this.retry = null; if (!this.closedByUs) this.connect(); }, this.backoff); this.backoff = Math.min(this.backoff * 2, 15000); }
    };
    ws.onerror = () => {};
  }

  /** Our hello was refused, `code` says why. One refused for who signed it (FINAL_REJECTIONS) will not verify next time
   *  either: stop reconnecting, and tell the app.
   *  @param {string} code */
  refusedFor(code) {
    this.rejected = code;
    if (FINAL_REJECTIONS.has(code)) this.closedByUs = true;
    this.on.rejected?.(code);
  }

  /** Send `frame`; `sent` is called once it has gone out on a bound connection. One given while our hello waits for its
   *  answer goes out when that comes, and is dropped with the connection if it does not (§13.2: until then nobody has
   *  said they take it).
   *  @param {string} frame
   *  @param {() => unknown} [sent] */
  send(frame, sent) {
    if (!this.ws || this.ws.readyState !== WebSocket.OPEN) this.on.dropped?.(frame);
    else if (!this.bound) this.held.push({ frame, sent });
    else { this.ws.send(frame); sent?.(); }
  }

  /** Say hello again on the bound socket, with the delegation the engine holds now (§7.4, §13.2; 2.0, spec-gap 234:
   *  a binding lasts as long as the delegation its hello presented, and a device renews by sending hello again with
   *  its new delegation). The server replaces the binding and answers with its hello; one from before the rule sends
   *  nothing, and the binding stays as it was. Nothing is sent on a socket that is not bound: its next hello presents
   *  the delegation anyway. */
  helloAgain() {
    // one that stopped because of the delegation before says its first hello with this one
    if (this.closedByUs && this.rejected && !this.ws) { this.connect(); return true; }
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
  const t = unverified(frame)?.type;
  return typeof t === 'string' ? t : null;
}

/** Why a server refuses our hello, from its `error` (`transport.hello-rejected`, the code in `detail`). Not verified, as a
 *  close frame's reason is not: it only stops a connection the server has refused anyway. `null` for anything else.
 *  @param {unknown} frame
 *  @returns {string | null} */
function refusal(frame) {
  const p = unverified(frame);
  return p?.type === 'error' && p.reason === 'transport.hello-rejected' && typeof p.detail === 'string' ? p.detail : null;
}

/** @param {unknown} frame
 *  @returns {Record<string, unknown> | null} */
function unverified(frame) {
  try {
    const b64 = String(JSON.parse(String(frame)).payload).replace(/-/g, '+').replace(/_/g, '/');
    return JSON.parse(new TextDecoder().decode(Uint8Array.from(atob(b64), (c) => c.charCodeAt(0))));
  } catch { return null; }
}
