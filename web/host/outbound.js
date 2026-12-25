// @ts-check
// HTTPS requests to an address somebody else named: the host of a `did:web`, where an attachment or a ratchet tree is
// said to lie, a hints node, TURN credentials at a relay's origin. What such a request may reach, how long it may take
// and how much of it is read is bounded here, once for all of them; `crates/dsip-transport/src/outbound.rs` is the same
// for the services.
//
// Spec: §8.4 (a `did:web` depends on DNS and Web PKI), M§5.6, M§8.4 (blobs); the bounds are this implementation's own.
// Impl: a page cannot see the address a name resolves to, so that a public name that resolves to a private address is
// asked. What it can judge is the name.

/** Seconds a DID document may take, connection and body. */
export const DOCUMENT_S = 5;
/** The longest DID document read: one with several 2.0 keys (3 KB each) and forty revocations (5 KB each). */
export const DOCUMENT_MAX_BYTES = 262_144;
/** Seconds a hints node or `/turn` may take. Impl: a node's own lookup in the overlay ends after 10. */
export const ANSWER_S = 15;
/** The longest such answer read. Impl: a hint comes with a credential bundle of up to 32 KiB; this is thirty of them. */
export const ANSWER_MAX_BYTES = 1_048_576;
/** Seconds a blob may take: [`BLOB_MAX_BYTES`] at 2.3 Mbit/s. */
export const BLOB_S = 120;
/** The largest blob fetched, whatever size its message declares.
 *  Impl: M§8.4 reckons the longest recording a client allows (180 s of video, spec-gap 183) at 22.5 MB; that fits. The
 *  page holds a blob in memory several times over while it is opened (stored, base64url for the engine, plain), so what
 *  a mailbox may be set to store (100 MB in M§4.3's example) is not read here. */
export const BLOB_MAX_BYTES = 33_554_432;
/** How much is read of an answer that is not a success: enough for the reason in a log line. */
const REASON_BYTES = 1024;

/** @typedef {'url' | 'host' | 'too-long' | 'time' | 'exchange' | 'busy'} Kind */

/** A request that was not made, or was given up. */
export class Refused extends Error {
  /** @param {Kind} kind @param {string} message */
  constructor(kind, message) { super(message); this.name = 'Refused'; this.kind = kind; }
}

/** The page's own host, '' outside a page. */
const pageHost = () => globalThis.location?.hostname || '';

/** @param {string} h a host as `URL` writes it, less a trailing dot */
const isLoopback = (h) => h === 'localhost' || h.endsWith('.localhost') || /^127\.\d+\.\d+\.\d+$/.test(h) || h === '[::1]';

/** Why the host of `url` is none on the public internet, or null: an IP address, `localhost`, a name without a dot, or one
 *  under a suffix that is only used on private networks (RFC 6762, RFC 8375, ICANN's `.internal`).
 *
 *  Impl: judged as `URL` normalises it, so that `127.1`, `0x7f.1`, `2130706433` and full-width digits are the addresses
 *  they are. A loopback host is admitted when the page itself is served from one: that is a demo or a test, and nothing a
 *  peer sends can make it so.
 *  @param {string | URL} url @param {string} [page] the host of the page
 *  @returns {string | null} */
export function notPublic(url, page = pageHost()) {
  const h = new URL(url).hostname.replace(/\.$/, '');
  if (isLoopback(h) && isLoopback(page)) return null;
  if (h.startsWith('[') || /^\d+\.\d+\.\d+\.\d+$/.test(h)) return 'an IP address';
  if (isLoopback(h)) return 'this machine';
  if (!h.includes('.')) return 'a name without a domain';
  if (/\.(local|internal|home\.arpa)$/.test(h)) return 'a name on a private network';
  return null;
}

/** Bounds of one request. `method`, `body` and `headers` are `fetch`'s.
 *  @typedef {{ max: number, seconds: number, publicOnly?: boolean, method?: string, body?: string, headers?: Record<string, string> }} Bounds */

/** Ask `url`, and read at most `max` bytes of what it answers, all within `seconds`. The body of a success that is longer
 *  is given up at the piece that passes the bound, or at the header when that already says so; of another answer only the
 *  beginning is read. A redirect is an error; no cookie and no referrer is sent. Throws [`Refused`].
 *  @param {string} url @param {Bounds} bounds
 *  @returns {Promise<{ status: number, ok: boolean, retryAfter: number | null, bytes: Uint8Array<ArrayBuffer>, text: () => string, json: () => any }>}
 *    `retryAfter`: the seconds its `Retry-After` names, null without one (one that is a date is `Infinity`: not soon) */
export async function ask(url, { max, seconds, publicOnly = false, ...init }) {
  /** @type {URL} */
  let u;
  try { u = new URL(url); } catch { throw new Refused('url', 'not a URL'); }
  if (u.protocol !== 'https:') throw new Refused('url', 'not an https URL');
  if (u.username || u.password) throw new Refused('url', 'a URL with user information');
  const private_ = publicOnly ? notPublic(u) : null;
  if (private_) throw new Refused('host', `${u.host} is not asked: ${private_}`);
  const stop = new AbortController();
  let late = false;
  const timer = setTimeout(() => { late = true; stop.abort(); }, seconds * 1000);
  try {
    const r = await fetch(u, { ...init, redirect: 'error', credentials: 'omit', referrerPolicy: 'no-referrer', signal: stop.signal });
    if (r.ok && Number(r.headers.get('content-length')) > max) throw new Refused('too-long', `the answer is over ${max} bytes`);
    const bytes = await read(r, r.ok ? max : REASON_BYTES);
    const text = () => new TextDecoder().decode(bytes);
    const after = r.headers.get('retry-after')?.trim();
    const retryAfter = !after ? null : /^\d+$/.test(after) ? Number(after) : Infinity;
    return { status: r.status, ok: r.ok, retryAfter, bytes, text, json: () => JSON.parse(text()) };
  } catch (e) {
    if (e instanceof Refused) throw e;
    throw late ? new Refused('time', `no whole answer in ${seconds} s`) : new Refused('exchange', /** @type {any} */ (e)?.message || String(e));
  } finally {
    clearTimeout(timer);
    stop.abort();   // what was not read is not received either
  }
}

/** @param {Response} r @param {number} max @returns {Promise<Uint8Array<ArrayBuffer>>} */
async function read(r, max) {
  /** @type {Uint8Array[]} */
  const pieces = [];
  let length = 0;
  const reader = r.body?.getReader();
  while (reader) {
    const { done, value } = await reader.read();
    if (done) break;
    if (length + value.length > max) {
      if (r.ok) throw new Refused('too-long', `the answer is over ${max} bytes`);
      pieces.push(value.subarray(0, max - length)); length = max;
      break;
    }
    pieces.push(value); length += value.length;
  }
  const all = new Uint8Array(length);
  let at = 0;
  for (const p of pieces) { all.set(p, at); at += p.length; }
  return all;
}

/** Turns for requests that others can cause: so many under way at once, so many begun in a minute, and one to a host at a
 *  time, a host that could not be reached being left alone for a while. A request that finds no turn within
 *  [`Turns.WAIT_S`] is not made. `hosts` is shared by those that may ask the same hosts. */
export class Turns {
  /** Seconds a request waits. Impl: with [`DOCUMENT_S`], the 10 s the engine holds a frame for its documents. */
  static WAIT_S = 5;
  /** Seconds a host that could not be reached is not asked again: what the engine keeps for a DID that failed. */
  static RETRY_S = 60;

  /** @param {number} atOnce @param {number} perMinute @param {{ busy: Set<string>, failed: Map<string, number> }} hosts
   *  @param {number} [waitS] */
  constructor(atOnce, perMinute, hosts, waitS = Turns.WAIT_S) {
    this.atOnce = atOnce; this.perMinute = perMinute; this.hosts = hosts; this.waitMs = waitS * 1000;
    this.under = 0;
    /** @type {number[]} */
    this.begun = [];
  }

  /** @template T @param {string} host @param {() => Promise<T>} request @returns {Promise<T>} */
  async take(host, request) {
    const at = Date.now(), { busy, failed } = this.hosts;
    if ((failed.get(host) ?? 0) > at) throw new Refused('busy', `${host} could not be reached a moment ago`);
    this.begun = this.begun.filter((t) => t > at - 60_000);
    if (this.begun.length >= this.perMinute) throw new Refused('busy', `${this.perMinute} requests in the last minute`);
    this.begun.push(at);
    while (this.under >= this.atOnce || busy.has(host)) {
      if (Date.now() - at >= this.waitMs) throw new Refused('busy', 'too many requests under way');
      await new Promise((r) => setTimeout(r, 25));
    }
    this.under++; busy.add(host);
    try { return await request(); } catch (e) {
      if (e instanceof Refused && e.kind === 'exchange') {
        for (const [h, until] of failed) if (until <= Date.now()) failed.delete(h);
        failed.set(host, Date.now() + Turns.RETRY_S * 1000);
      }
      throw e;
    } finally { this.under--; busy.delete(host); }
  }
}
