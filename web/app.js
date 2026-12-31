// @ts-check
// DSIP reference client — the screens. Everything normative (verification, the §12 engine, payload building,
// first-contact state, and the call glue: candidates, SDP, media gating, answering, recording consent) runs inside dsip_wasm; this file owns the views and the one current call, and is the host layer
// (relay socket, WebRTC, storage): it does the media work the call glue asks for. No signaling decision is made here:
// a screen changes only when the engine or the call glue emits.
//
// Spec: §12 (engine states shown as they are), §12.12 (ICE candidates in signed `info`, ACTIVE-only), §14.1 (no
// media before a signed answer), §14.4 (screening), §10.4 (sealed bodies; a callee whose key was not found is called
// in clear only when the person chose so, for that call), C§3–C§4 (the
// other side's recording declaration rendered; nothing answered or sent before acceptance), §8.4 (did:web documents
// fetched for signers not held), §18.1 (the verification basis, never a badge), §18.2 (display
// names are claims), §19.4 (first contact), B§ (SDP in `transports[].sdp`), G§5/G§7 (PSTN caller line, downgrade),
// N§4 (a caller's bound number, checked by `check_claim`), N§4.1 (`tel:` through a gateway as `destination`), N§5
// (a number that moved), N§6 (number lookup on the nodes in Settings), §8.1/§8.3 and DHT Hints Profile §10 (a
// signed reachability hint published on the nodes and looked up before a call: hint-sourced, never authoritative;
// a call to someone bound elsewhere goes through the relay their hint names), Messaging Profile M§4.2 (the mailbox a
// did:dsip identity names in its hint, and the peer's found the same way), M§4.3 (bound with a verified hello), M§7.2
// and M§8.1 (text in a direct conversation; every decision inside `Messenger`, spec-gap 44: its MLS and delivery state
// stored together at each step, before what the step made is sent).

import init, { create_identity, revocation_frame, rehome, did_document, check_claim, identity_change, tn_select, hint_frame, hint_credentials, hint_select, replace_key_agreement, adopt_key_agreement, key_agreement_due, mailbox_select, voicemail_offer, redelegate, delegation_status, Endpoint, Messenger, verification_basis, tel_caller_line, downgrade_summary } from './pkg/dsip_wasm.js';
import { store, Unreadable } from './host/store.js';
import { onePage } from './host/one-page.js';
import { ask, Refused, Turns, DOCUMENT_S, DOCUMENT_MAX_BYTES, ANSWER_S, ANSWER_MAX_BYTES, BLOB_S, BLOB_MAX_BYTES } from './host/outbound.js';
import { Engine } from './host/engine.js';
import { Relay, FINAL_REJECTIONS } from './host/relay.js';
import { Media } from './host/media.js';
import { exportIdentity, importIdentity } from './host/identity-file.js';
import { adopt_delegation } from './pkg/dsip_wasm.js';

/** @typedef {import('./pkg/dsip_wasm.js').RelayHello} RelayHello */
/** @typedef {import('./pkg/dsip_wasm.js').LocalCommand} LocalCommand */

// What the Messenger keeps as it received or saved it crosses as `unknown` (dsip-rs B3b): the shapes below are what
// this page reads of it, declared here beside their readers.
/** A call record (C§9).
 *  @typedef {{ session: string, direction: string, peer: string, outcome: string, ended_by: string, reason?: string,
 *              invited_at: number, answered_at?: number, ended_at: number, evidence?: string[] }} CallRecord */
/** A call record a record-keeper received (C§9).
 *  @typedef {{ group: string, from: string, device: string, received_at: number, record: CallRecord }} HeldRecord */
/** An introduction not yet answered (M§14.1).
 *  @typedef {{ from: string, purpose?: string }} IntroductionRequest */
/** A thread message (M§8.5), or this identity's call event for the peer (M§13.3, `call`); `object` is the content
 *  object as it came off the wire.
 *  @typedef {{ key: string, group: string, sender: string, sender_device: string, object: any, seq: number | null,
 *              mine: boolean, delivered?: object, played?: object, from_archive?: boolean,
 *              call?: { outcome: string, at: number, session: string } }} TimelineEntry */
/** A roster change (M§7.3).
 *  @typedef {{ group: string, seq: number | null, epoch: number, by: string, added: string[], removed: string[],
 *              left: string[] }} RosterEntry */

/** An element of the page by id. `any`: the check is for the values crossing the wasm boundary, not the DOM's
 *  element kinds (dsip-rs B4).
 *  @param {string} id @returns {any} */
const $ = (id) => document.getElementById(id);
const now = () => Date.now() / 1000;
// `?as=` namespaces storage so two tabs on one origin can be two people (a convenience for trying it alone).
const slot = new URLSearchParams(location.search).get('as') || '';
const key = (k) => (slot ? `${slot}.${k}` : k);
const short = (d) => (d && d.length > 32 ? d.slice(0, 20) + '…' + d.slice(-8) : d || '');
/** §7.2 (DSIP spec-gap 246): a did:dsip has one spelling, `did:dsip:` and 52 characters of a–z and 2–7, then any
 *  `:`-separated extensions. Nothing on the wire is another spelling of it. */
const DID_DSIP_SPELLING = /^did:dsip:[a-z2-7]{52}(:[A-Za-z0-9.%_-]+)*$/;
/** A DID from what a person typed, pasted or scanned. Case-insensitivity is a property of input (§8.1 rule 1): a
 *  did:dsip's prefix and 52 characters are lowercased here, before it is a DID; its extensions and the DIDs of other
 *  methods are left as written. */
function didFromInput(text) {
  const t = String(text || '').trim();
  const m = /^did:dsip:([a-z2-7]{52})((?::.*)?)$/i.exec(t);
  return m ? `did:dsip:${m[1].toLowerCase()}${m[2]}` : t;
}

let identity = null, settings = {}, contacts = [];
/** @type {Engine | null} */
let engine = null;
/** @type {Relay | null} */
let relay = null;
// {sid, role, peer, media, offer, pendingUpdate, screening, video, placing}: the call on screen. The call glue in the
// wasm decides; this keeps what the screens show and the media leg (`placing`: our invite waits on its SDP offer)
let call = null;
const invites = new Map();   // session → the verified invite (`received`), until the call glue rings it
/** @type {Extract<RelayHello, {ok: true}> | null} */
let relayInfo = null;
let purposes = {};    // introduction id → {purpose, basis}: what a request shows (the engine keeps only the ids)
let grantAudiences = {};   // grant id we issued → its presence audience (P§6): the engine keeps scope and valid_until only
let links = [];       // contact links issued here: {token, url, created}
let onBound = null;   // one action deferred until the relay is bound (a contact link agreed to before connecting)
let peerKeys = {};    // {did: {keys, key_agreement}}: what verified hints said of a peer's keys (profile §5), kept across reloads
let devices = [];     // {device, enrolled?}: this identity's devices as this browser knows them (no registry for did:dsip)
let revoked = [];     // {device, reason, at, frame}: revocations this identity issued here (§7.4)
let documents = {};   // did → DID document held here (§8.1; the CLI's --did-document): did:web signers verify against them
let served = {};      // the operator's defaults, `config.json` beside this page (spec-gap 114); a setting left empty takes them
const callRelays = new Map();   // session → a Relay opened to the peer's own relay for that call (their hint named it, §8.1)
let ice = null;       // {servers, until}: ICE servers in effect, from Settings, the operator, or the relay's /turn (short-lived)
let hintTimer = null; // re-signs the published reachability hint at ⅔ of its life
let delegationWarned = 0;                     // when this device last said it cannot renew its delegation (§7.4)
let hintBusy = false, hintAgain = false; // a publish is in flight; another was asked for meanwhile
let hintSeq = 0;      // the issue time (= `seq`, spec-gap 233) of the last hint this browser published (§8.3: newer wins)
/** @type {Messenger | null} */
let messenger = null; // the wasm messaging device (stage 6), when a mailbox is configured
/** @type {Relay | null} */
let mailboxConn = null;                       // the Relay to this identity's mailbox
/** @type {Extract<RelayHello, {ok: true}> | null} */
let mailboxInfo = null;                       // its verified hello
let activeConv = null;                        // the group id open on the Messages screen
const waiters = [];                           // {pred, resolve}: one-shot waits for a Messenger emission on the mailbox connection
let messagingTick = null;                     // advances the receipts machines (M§10.3: a held read goes out when 5 s pass)
/** Which message's blob it is. Impl: a content id is its sender's to choose, so it names nothing by itself (M§8.5): the group
 *  and the sender go with it, or one member's recording could be played as another's. */
const mediaKey = (gid, m) => JSON.stringify([gid, m.mine ? '' : m.sender, m.object.id, m.object.blob?.sha256]);
const lastRead = {};                          // group → the content id this screen last reported read (M§10.3)
let reconciling = null;                       // the device reconciliation in progress (M§12.3), one at a time
const media = {};                             // [`mediaKey`] → {url, state: 'fetching'|'ready'|'failed', attempt, why}: blobs fetched and opened (M§8.4)
let recorder = null;                          // {rec, chunks, started, stream} while a voice message is being recorded
const VOICEMAIL_MAX_S = 180;                  // what this client's owner accepts as voicemail (M§4.2 `voicemail.max_duration_s`)
const EXTERNAL_JOIN_WAIT_S = 30;              // Impl: how long a device that knows of siblings waits to be added (M§12.3) before joining by external commit; M§6.8 leaves it to the device (v0.13, spec-gap 120)
let externalJoinTimer = null;
let joinsExternally = false;              // this device joined by external commit (M§6.8): it joins a group it is told of (M§12.3)
let pendingVoicemail = null;                  // {peer, session, max_s}: a voicemail offered after an unanswered call (M§13.2)
let lastVoice = null;                         // what the last recording became: {plain_size, sha256, size, content_type, duration_ms} (for tests)
const HINT_TTL_S = 3600;   // the profile's maximum (§12.9, spec-gap 96)
// A setting of null says "none", overriding the operator's default (typed as `none` in Settings).
const setting = (k) => (settings[k] === null ? undefined : settings[k] !== undefined && settings[k] !== '' && !(Array.isArray(settings[k]) && !settings[k].length) ? settings[k] : served[k]);
const noneable = (text, list) => (/^none$/i.test(text.trim()) ? null : list ? text.split(/[\s,]+/).filter(Boolean) : text.trim() || undefined);
const nodesInEffect = () => setting('nodes') || [];
const publishHint = () => (setting('publish_hint') ?? true) && nodesInEffect().length > 0;
const payloadOf = (frame) => { try { return JSON.parse(atob(JSON.parse(frame).payload.replace(/-/g, '+').replace(/_/g, '/'))); } catch { return {}; } };

// ---------------------------------------------------------------- log

const LOG_LINES = 2000, LOG_LINE = 1000;   // what the log keeps: the last lines, each cut there

/** A line for the log panel. Impl: much of what is logged is another party's words, so a line is one line (a control
 *  character is a space), and the log is bounded: nobody fills the page's memory by sending. */
function log(line, sec = '') {
  const el = $('log'), text = String(line).slice(0, LOG_LINE + 1).replace(/[\u0000-\u001f\u007f-\u009f\u2028\u2029]/g, ' ');
  el.append(document.createTextNode(`${new Date().toLocaleTimeString()}  ${text.length > LOG_LINE ? `${text.slice(0, LOG_LINE)}…` : text}${sec ? '   ' + sec : ''}\n`));
  while (el.childNodes.length > LOG_LINES) el.firstChild.remove();
  if (!$('log-panel').classList.contains('hidden')) el.scrollTop = el.scrollHeight;
}

// ---------------------------------------------------------------- views

function show(view) {
  for (const v of document.querySelectorAll('.view:not(.overlay)')) v.classList.toggle('hidden', v.id !== `view-${view}`);
  if (view === 'messages') $('thread').dataset.group = '';   // the conversation opens again, at its end (renderMessages)
}

function nameOf(did) { return contacts.find((c) => c.did === did)?.name || ''; }

function renderHeader() {
  $('me-name').textContent = identity.display_name || '(no name)';
  $('me-did').textContent = identity.identity;
}

// The lists are rebuilt only when what they show changed: they are asked to render on many events, and a button
// replaced under a click would swallow it.
let shownContacts = null, shownRequests = null;
function renderContacts() {
  const file = JSON.parse(engine.contactsFile());     // grants by id → {identity, scope, valid_until}
  const rows = contacts.map((c) => {
    const held = Object.values(file.grants_held || {}).some((g) => g.identity === c.did);
    const t = now();
    const mine = Object.entries(file.grants_issued || {}).filter(([, g]) => g.identity === c.did && g.valid_until > t);
    const issued = mine.length > 0;
    // P§6, P§7: what we share with them, and until when when it is a time-boxed share
    const shares = mine.map(([id, g]) => {
      // a grant re-issued on rotation (P§12.5) is known by its wire audience: the label is ours (P§12.1)
      const audience = grantAudiences[id] || (g.presence_audience ? engine.ep.presence_audience_label(g.presence_audience) : null);
      const until = g.valid_until - t < 31536000 - 86400   // a time-boxed share, not "until removed"
        ? new Date(g.valid_until * 1000).toLocaleString([], { month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit' }) : null;
      return audience || until ? `${audience || 'presence'}${until ? ` until ${until}` : ''}` : null;
    }).filter(Boolean);
    const pending = Object.values(file.pending_sent || {}).includes(c.did);
    const asked = Object.values(file.requests || {}).some(([who]) => who === c.did);
    const status = (held && issued ? 'mutual grant' : held ? 'they granted you' : issued ? 'you granted them'
      : asked ? 'wants to connect: see Requests' : pending ? 'introduction sent, waiting' : 'no grant')
      + (issued && shares.length ? ` (${shares.join('; ')})` : '');
    return { c, status, issued, presence: presenceShown.get(c.did) };
  });
  // presence is left out: a badge changes in place (presenceRefresh), so a notify never rebuilds the rows under a click
  const key = JSON.stringify(rows.map(({ c, status, issued }) => [c.name, c.did, c.numbers, status, issued]));
  if (key !== shownContacts) { shownContacts = key; renderContactRows(rows); }
  renderRequests();
}

function renderContactRows(rows) {
  const ul = $('contact-list');
  // an open grant editor survives a rebuild (another row's status changed, a share ended): the same box, its picks kept
  const editing = new Map([...ul.querySelectorAll('li[data-did] > .grant-edit')].map((box) => [box.parentElement.dataset.did, box]));
  ul.innerHTML = '';
  if (!rows.length) ul.innerHTML = '<li class="muted small">no contacts yet: paste a DID above</li>';
  for (const { c, status, issued, presence } of rows) {
    const li = document.createElement('li');
    li.dataset.did = c.did;
    // the badge sits under the name in a cell of fixed width: a presence change never moves the buttons under a click
    li.innerHTML = `<span class="who"><span class="name"></span><span class="presence"></span></span><code class="did"></code><span class="muted small num"></span><span class="status"></span>`;
    li.querySelector('.name').textContent = c.name || '(unnamed)';
    renderPresence(li.querySelector('.presence'), presence);
    li.querySelector('.did').textContent = c.did;
    li.querySelector('.num').textContent = (c.numbers || []).join(' ');
    li.querySelector('.status').textContent = status;
    const b = (text, cls, fn) => { const x = document.createElement('button'); x.textContent = text; if (cls) x.className = cls; x.onclick = fn; return x; };
    li.append(b('Call', 'primary', () => placeCall(c.did, false)), b('Video', '', () => placeCall(c.did, true)),
      b('Message', '', () => messagePeer(c.did)), b('Introduce', '', () => introduce(c.did)));
    // §19.4 (spec-gap 150): a grant that follows ours changes it; P§7: revoking withdraws all of it, the contact stays
    if (issued) li.append(b('Change grant', 'ghost', () => editGrant(li, c.did)), b('Revoke grant', 'ghost', () => revokeGrants(c.did)));
    li.append(b('Remove', 'ghost', () => removeContact(c.did)));
    if (issued && editing.has(c.did)) li.append(editing.get(c.did));
    ul.append(li);
  }
}

/** The audience and length pickers of a grant (P§6, P§7). */
function grantPickers(audience = '') {
  const aud = document.createElement('select'); aud.className = 'grant-audience';
  aud.title = 'the presence they see: your main record, plus an audience\'s if you pick one (P§6)';
  aud.append(new Option('presence: everyone\'s', ''));
  for (const a of Object.keys(settings.presence_audiences || {})) aud.append(new Option(`presence: ${a}`, a));
  aud.value = audience;
  const len = document.createElement('select'); len.className = 'grant-length';
  len.title = 'a share ends at the grant\'s valid_until, calls and messages with it (P§7); Remove ends it sooner';
  for (const [label, secs] of SHARE_LENGTHS) len.append(new Option(label, String(secs)));
  return [aud, len];
}

/** The editor under a contact row for the grant we issued them: another audience or length, or calls without presence. */
function editGrant(li, did) {
  if (li.querySelector('.grant-edit')) return;
  const ours = liveGrantTo(did);
  const box = document.createElement('div'); box.className = 'grant-edit small';
  const [aud, len] = grantPickers(ours ? grantAudiences[ours] || '' : '');
  const share = document.createElement('label');
  share.innerHTML = '<input type="checkbox" class="grant-presence" checked> share presence';
  const apply = document.createElement('button'); apply.textContent = 'Apply'; apply.className = 'primary';
  apply.onclick = () => { box.remove(); changeGrant(did, { audience: aud.value, secs: Number(len.value), presence: share.querySelector('input').checked }); };
  box.append(aud, len, share, apply);
  li.append(box);
}

/** The live grant we issued `did` (the newest), if any. */
function liveGrantTo(did) {
  const t = now();
  return Object.entries(JSON.parse(engine.contactsFile()).grants_issued || {})
    .filter(([, g]) => g.identity === did && g.valid_until > t).map(([id]) => id).sort().pop() || null;
}

/** §19.4 (spec-gap 150): a grant that follows the one we issued `did`, so they need not introduce again. The engine
 *  revokes the old one at our relay first, with every grant of its rotation chain (P§7, P§12.5), which ends what they
 *  admitted there; they watch again presenting the new one. */
async function changeGrant(did, { audience, secs, presence }) {
  const old = liveGrantTo(did);
  if (!old) return notify('no live grant to change: they need to introduce themselves again');
  // P§12.3: a grant carrying presence keys is sealed to them, which needs their key agreement key (§10.4 rule 3)
  if (presence) await discover(did).catch(() => null);
  /** @type {LocalCommand} */
  const ev = { local: 'regrant', grant: old, id: engine.newId(), valid_until: Math.floor(now()) + secs,
               scope: ['dsip.invite', 'dsip.message', ...(presence ? ['dsip.subscribe'] : [])] };
  // P§12.1: a sealed audience goes on the wire as its tag
  if (presence && audience) { ev.presence_audience = engine.ep.presence_wire_audience(audience); noteGrantAudience(ev.id, audience); }
  log(`changing our grant to ${nameOf(did) || short(did)}: ${presence ? `presence${audience ? ` (${audience})` : ''}` : 'calls and messages only'}${secs < 31536000 ? `, ending in ${secs} s` : ''}`, '§19.4 · P§7');
  await engine.local(ev);
  persist(); renderContacts();
}

function noteGrantAudience(id, audience) { grantAudiences[id] = audience; store.set(key('grant-audiences'), grantAudiences); }

/** How long a grant lasts (P§7: a share ends at the grant's valid_until; calls and messages end with it). */
/** @type {[string, number][]} */
const SHARE_LENGTHS = [['until removed', 31536000], ['for 1 hour', 3600], ['for 1 day', 86400], ['for 1 week', 604800]];

function renderRequests() {
  const reqs = engine.requests();
  const audiences = Object.keys(settings.presence_audiences || {});
  const key = JSON.stringify([audiences, reqs.map(([id, who]) => [id, who, nameOf(who), purposes[id]?.purpose, purposes[id]?.basis])]);
  if (key === shownRequests) return;
  shownRequests = key;
  const rl = $('request-list');
  rl.innerHTML = reqs.length ? '' : '<li class="muted small">none</li>';
  for (const [id, who] of reqs) {
    const li = document.createElement('li');
    li.innerHTML = `<div class="request"><span class="name"></span> <code class="did"></code><div class="small purpose"></div><div class="small basis"></div></div>`;
    li.querySelector('.name').textContent = nameOf(who) || 'someone';
    li.querySelector('.did').textContent = who;
    li.querySelector('.purpose').textContent = purposes[id]?.purpose ? `“${purposes[id].purpose}”  (a claim, §18.2)` : '(no purpose given)';
    li.querySelector('.basis').textContent = purposes[id]?.basis || '';
    const [aud, len] = grantPickers();
    const g = document.createElement('button'); g.textContent = 'Grant'; g.className = 'primary';
    g.onclick = () => {
      /** @type {LocalCommand} */
      const ev = { local: 'grant', introduction: id, id: engine.newId(), scope: ['dsip.invite', 'dsip.message', 'dsip.subscribe'],
                   valid_until: Math.floor(now()) + Number(len.value) };   // §19.4; M§14.2: calls and messages; P§6: presence
      // P§6 (spec-gap 145); P§12.1: a sealed audience goes on the wire as its tag
      if (aud.value) { ev.presence_audience = engine.ep.presence_wire_audience(aud.value); noteGrantAudience(ev.id, aud.value); }
      const secs = Number(len.value);
      log(`granting ${nameOf(who) || short(who)}${aud.value ? ` the ${aud.value} audience` : ''}${secs < 31536000 ? `, a share ending in ${secs} s` : ''}`, 'P§6 · P§7');
      engine.local(ev);
    };
    const r = document.createElement('button'); r.textContent = 'Ignore';
    r.onclick = () => engine.local({ local: 'reject_introduction', introduction: id, reason: 'user.declined' });
    li.append(aud, len, g, r);
    rl.append(li);
  }
}

function renderCall() {
  if (!call) return;
  const st = engine.state(call.sid);
  $('call-state').textContent = st || '';
  $('call-title').textContent = { INVITING: 'Calling', PROCEEDING: 'Ringing', ACTIVE: 'In call', ENDED: 'Call ended' }[st] || (call.role === 'responder' ? 'Answering' : 'Calling');
  // §12.8: one outstanding update per session in either direction: while theirs waits, accepting it is the way to video
  $('btn-add-video').classList.toggle('hidden', !(st === 'ACTIVE' && !call.screening && !call.pendingUpdate && !call.hold?.ours && !call.hold?.theirs && !call.media?.localStream?.getVideoTracks().length));
  const { ours = false, theirs = false } = call.hold ?? {};
  $('btn-hold').classList.toggle('hidden', !(st === 'ACTIVE' && !call.screening));
  $('btn-hold').textContent = ours ? 'Resume' : 'Hold';
  $('call-hold').classList.toggle('hidden', st !== 'ACTIVE' || !(ours || theirs));
  $('call-hold').textContent = ours ? `On hold${theirs ? ' by both of you' : ''}: they do not hear or see you.` : 'They have put you on hold: your microphone and camera are off.';
  $('btn-escalate').classList.toggle('hidden', !(st === 'ACTIVE' && call.screening));
  $('btn-answer-update').classList.toggle('hidden', !call.pendingUpdate);
  $('btn-reject-update').classList.toggle('hidden', !call.pendingUpdate);
  // §10.4 (2.0, spec-gap 257): said for as long as the session lasts
  $('call-clear').classList.toggle('hidden', st === 'ENDED' || engine.bodiesSealed(call.sid) !== false);
  renderRecording();
}

/** C§3–C§4: the other side's recording declaration, as the call glue holds it: said on both call screens; while it
 *  waits on acceptance, accepting or declining it are the choices, and the call is not answered before it. */
function renderRecording() {
  const rec = call?.sid ? engine.recording(call.sid) : null;
  const d = /** @type {{ state?: string, recorder?: string, purpose?: string } | undefined} */ (rec?.disclosure);
  const on = d && d.state !== 'off';
  const text = on ? `⏺ RECORDED: the other side declares recording ${d.state} by ${nameOf(d.recorder) || short(d.recorder)}${d.purpose ? `, purpose ${d.purpose}` : ''}`
    + (rec.pending ? (call.role === 'responder' && !call.answered ? ': accept it to answer (C§4)' : ': nothing of yours is sent until you accept (C§4)') : ' (accepted)') : '';
  for (const id of ['in-recording', 'call-recording']) {
    $(id).classList.toggle('hidden', !on);
    $(`${id}-text`).textContent = text;
    $(`${id}-choices`).classList.toggle('hidden', !rec?.pending);
  }
  const blocked = !!rec?.pending;   // C§4: a callee never answers before accepting
  for (const id of ['btn-accept', 'btn-accept-video', 'btn-screen']) $(id).disabled = blocked;
}

/** P§12: whether this device seals, as the engine says (it cannot without the identity's key agreement secret). */
function renderSealing() {
  $('seal-presence-status').textContent = !settings.seal_presence || !sealing ? '' : sealing.sealed ? 'sealed: your relay carries presence it cannot read'
    : `not sealed: ${sealing.reason || 'reload to apply'}`;
}

function renderSettings() {
  $('set-name').value = identity.display_name || '';
  $('set-did').textContent = identity.identity;
  $('set-device').textContent = identity.device;
  $('set-first-contact').checked = !!settings.first_contact_required;
  $('set-seal-presence').checked = !!settings.seal_presence;
  renderSealing();
  $('set-recording-accept').value = settings.recording_accept || 'ask';
  $('presence-select').value = settings.presence || '';
  renderAudiences();
  $('set-read-disclosed').checked = !!settings.read_disclosed;
  $('set-record-keeper').value = settings.record_keeper || '';
  $('record-keeper-status').textContent = settings.record_keeper ? `records go to ${nameOf(settings.record_keeper) || short(settings.record_keeper)}${messenger?.held_records() ? `; ${messenger.held_records()} held until it opens the conversation` : ''}` : 'none: no call records are sent';
  $('btn-become-keeper').disabled = !identity.controller_seed_hex || !!messenger?.is_recorder();
  $('set-relay').value = settings.relay || '';
  $('set-relay').placeholder = served.relay || `wss://${location.host}/dsip`;
  $('set-ice').value = settings.ice ? JSON.stringify(settings.ice) : '';
  if (served.ice) $('set-ice').placeholder = JSON.stringify(served.ice);
  $('set-nodes').value = settings.nodes === null ? 'none' : (settings.nodes || []).join(', ');
  $('set-nodes').placeholder = (served.nodes || []).join(', ') || 'https://node.example:8090, …';
  $('set-publish-hint').checked = publishHint();
  $('set-mailbox').value = settings.mailbox === null ? 'none' : settings.mailbox?.uri || '';
  $('set-mailbox-did').value = settings.mailbox?.did || '';
  if (served.mailbox) { $('set-mailbox').placeholder = served.mailbox.uri || ''; $('set-mailbox-did').placeholder = served.mailbox.did || ''; }
  renderNetwork();
  const web = identity.identity.startsWith('did:web:');
  $('set-did-web').value = web ? identity.identity : '';
  $('did-web-host').classList.toggle('hidden', !web);
  if (web) $('did-web-url').textContent = didWebUrl(identity.identity);
  $('set-binding').value = settings.binding || '';
  $('binding-status').textContent = bindingStatus();
  $('set-gateway').value = settings.gateway === null ? 'none' : settings.gateway || '';
  if (served.gateway) $('set-gateway').placeholder = `${served.gateway} (operator default; type none to override)`;
  $('set-tn-policy').value = settings.tn_policy ? JSON.stringify(settings.tn_policy) : '';
  renderDevices();
  renderDocuments();
}

/** What the network settings resolve to, with where each came from. */
function renderNetwork() {
  const src = (k) => (settings[k] === null ? 'yours: none' : settings[k] !== undefined && settings[k] !== '' && !(Array.isArray(settings[k]) && !settings[k].length) ? 'yours' : served[k] !== undefined ? 'operator default' : 'built-in default');
  const iceLine = settings.ice ? `${JSON.stringify(settings.ice)} (yours)` : served.ice ? `${JSON.stringify(served.ice)} (operator default)`
    : ice?.servers?.length ? `${ice.servers.map((s) => [].concat(s.urls).join(' ')).join('; ')} (short-lived credentials from the relay's /turn, until ${new Date(ice.until * 1000).toLocaleTimeString()})` : 'none: host candidates only (the relay mints no TURN credentials)';
  $('network-effective').textContent = [
    `relay: ${relayUrl()} (${src('relay')})`,
    `ICE: ${iceLine}`,
    `nodes: ${nodesInEffect().join(', ') || 'none'} (${src('nodes')})`,
    `reachability hint: ${publishHint() ? `published on the nodes, ${HINT_TTL_S} s, re-signed at ⅔` : 'not published'}`,
    `gateway: ${setting('gateway') || 'none'} (${src('gateway')})`,
    `mailbox: ${mailboxOf() ? `${mailboxOf().uri} ${mailboxOf().did}` : 'none (messaging off)'} (${src('mailbox')})`,
  ].join('\n');
}

/** The mailbox this identity uses (M§4.2): Settings, else the operator's; `{uri, did}` or null. */
function mailboxOf() {
  const m = setting('mailbox');
  return m && m.uri && m.did ? m : null;
}

/** Where a did:web document is served (§8.4): `https://<host>/.well-known/did.json`, or `/<path>/did.json`. */
function didWebUrl(did) {
  const [host, ...path] = did.slice('did:web:'.length).split(':');
  return path.length ? `https://${host.replace('%3A', ':')}/${path.join('/')}/did.json` : `https://${host.replace('%3A', ':')}/.well-known/did.json`;
}

function bindingPayload(jws) { try { return JSON.parse(atob(jws.split('.')[1].replace(/-/g, '+').replace(/_/g, '/'))); } catch { return {}; } }
function bindingNumber() { return bindingPayload(settings.binding || '').tn || ''; }

/** Our own did:web document (§7.2): the identity key, and `tel:` for the bound number (N§3.3). `null` for did:dsip. */
function ownDocument() {
  if (!identity.identity.startsWith('did:web:')) return null;
  return JSON.parse(did_document(JSON.stringify(identity), bindingNumber() ? [`tel:${bindingNumber()}`] : []));
}

/** What a callee holding our document and this policy would make of our binding (N§3.4), said before any call. */
function bindingStatus() {
  if (!settings.binding) return 'no binding: your calls present no number';
  const claim = { type: 'tel', number: bindingNumber(), binding: settings.binding };
  const out = check_claim(claim, identity.identity, ownDocument(), now(), settings.tn_policy || {});
  if (out.outcome === 'attested') return `${out.line} — verifies, as a callee holding your document and this policy sees it (N§3.4)`;
  if (out.outcome === 'ignored') return 'the binding — would be refused: it is not a claim the check reads';
  const hint = out.reason === 'not-claimed-by-did'
    ? (identity.identity.startsWith('did:web:') ? ' (your document must list the number: host the one above)' : ' (a bound number needs a did:web identity whose document lists it, N§3.3)')
    : out.reason === 'untrusted-certificate' ? ' (no anchor in the number policy covers the issuer)' : '';
  return `${out.line || 'the binding'} — would be refused: ${out.reason}${hint}`;
}

function renderDocuments() {
  const ul = $('document-list');
  const ids = Object.keys(documents);
  ul.innerHTML = ids.length ? '' : '<li class="muted small">none</li>';
  for (const id of ids) { const li = document.createElement('li'); li.innerHTML = '<code class="did"></code>'; li.querySelector('.did').textContent = id; ul.append(li); }
}

/** Hold a did:web document (§8.1): it is the authority for its DID; this browser does not fetch, the person pastes. */
async function addDocument(text) {
  let doc;
  try { doc = JSON.parse(text); } catch { return notify('a DID document is JSON'); }
  if (!doc || typeof doc.id !== 'string' || !doc.id.startsWith('did:web:')) return notify('a DID document names its did:web id');
  if (!engine.ep.add_document(doc)) return notify('that document could not be read');
  documents[doc.id] = doc;
  await store.set(key('documents'), documents);
  renderDocuments();
  log(`holding the DID document of ${doc.id}`, '§8.1');
}

/** Rehome to did:web (§7.2): the same keys under a hosted name; the delegation is re-signed under `<did>#key-1`. */
async function useDidWeb(did) {
  did = did.trim();
  if (!mayReload()) return;
  if (!/^did:web:[a-z0-9.%:-]+$/i.test(did)) return alert('a did:web DID looks like did:web:alice.example (or did:web:host:path)');
  identity = JSON.parse(rehome(JSON.stringify(identity), did, now()));
  await store.set(key('identity'), identity);
  location.reload();
}

function downloadDidDocument() {
  const a = document.createElement('a');
  a.href = URL.createObjectURL(new Blob([JSON.stringify(ownDocument(), null, 2)], { type: 'application/json' }));
  a.download = 'did.json';
  a.click();
  URL.revokeObjectURL(a.href);
}

async function saveNumbers() {
  settings.gateway = noneable($('set-gateway').value);
  try { settings.tn_policy = $('set-tn-policy').value.trim() ? JSON.parse($('set-tn-policy').value) : undefined; } catch { return alert('the number policy must be JSON'); }
  await saveSettings();
  renderSettings();
}

async function saveBinding(jws) {
  jws = jws.trim();
  if (jws && !bindingPayload(jws).tn) return alert('that is not a binding (a compact JWS whose payload names tn)');
  settings.binding = jws || undefined;
  await saveSettings();
  renderSettings();
}

function renderDevices() {
  const ul = $('device-list');
  ul.innerHTML = '';
  for (const d of devices) {
    const li = document.createElement('li');
    const mine = d.device === identity.device;
    li.innerHTML = '<code class="did"></code><span class="status"></span>';
    li.querySelector('.did').textContent = d.device;
    li.querySelector('.status').textContent = mine ? 'this browser' : d.enrolled ? `enrolled ${new Date(d.enrolled * 1000).toLocaleString()}` : 'added by DID';
    if (!mine) { const b = document.createElement('button'); b.textContent = 'Revoke'; b.className = 'ghost'; b.onclick = () => revoke(d.device); li.append(b); }
    ul.append(li);
  }
  const rl = $('revoked-list');
  rl.innerHTML = '';
  for (const r of revoked) {
    const li = document.createElement('li');
    li.innerHTML = '<code class="did"></code><span class="status"></span>';
    li.querySelector('.did').textContent = r.device;
    li.querySelector('.status').textContent = `revoked (${r.reason}) ${new Date(r.at * 1000).toLocaleString()}`;
    rl.append(li);
  }
}

function renderRelay(text, state) {
  $('relay-status').textContent = text;
  $('relay-dot').className = `dot ${state}`;
}

// ---------------------------------------------------------------- persistence

let lastPersist = Promise.resolve();
/** The Messenger's steps, one after another ([`driveMailbox`]): each stores the Messenger's state, then sends. It
 *  settles once every step asked for so far is done, and never rejects (for the tests: test/hook.js `saved`). */
let messengerQueue = Promise.resolve();
/** The engine's contact file to storage; the write in flight is kept so a caller can wait for it. One that fails is said
 *  by [`notStored`], and the next one writes all of it again. */
function persist() {
  lastPersist = store.set(key('engine.contacts'), engine.contactsFile()).catch(() => {});
  return lastPersist;
}

/** Something about what this browser keeps that the person has to know: over whatever screen is up, until dismissed. */
function pageNote(text) { $('page-note-text').textContent = text; $('page-note').classList.toggle('hidden', !text); if (text) log(text); }

let storageKept = true;      // false: this window keeps nothing past the page (host/store.js)
let notStoredSaid = false;
/** A write to storage failed (it is full, or was closed). Said once: the next write may succeed. */
function notStored(e) {
  log(`✗ not stored: ${e?.message || e}`);
  if (notStoredSaid) return;
  notStoredSaid = true;
  pageNote(`This browser could not store what changed (${e?.message || e}). Messages are not sent until it can: make room for this site, and export your identity (Settings) if you have not.`);
}

/** Wait until no other page of this browser uses the same storage (host/one-page.js); the person may have the other give
 *  way, unless it is in a call. */
function onlyPage() {
  return onePage(`dsip:${slot}`, {
    waiting: (ask) => {
      show('elsewhere');
      $('elsewhere-use').onclick = () => { $('elsewhere-busy').classList.add('hidden'); ask(); };
    },
    busy: () => $('elsewhere-busy').classList.remove('hidden'),
    asked: () => {
      if (call) return false;
      Promise.all([engine && persist(), messengerQueue]).then(() => location.reload());
      return true;
    },
  }).then((done) => { $('view-elsewhere').classList.add('hidden'); return done; });
}

/** Open the storage and say what the person has to know of it. */
async function openStorage() {
  $('page-note-ok').onclick = () => $('page-note').classList.add('hidden');
  const s = await store.open({
    blocked: () => pageNote('DSIP is open in another tab, in the version from before an update. Close that tab to go on here.'),
    failing: notStored,
  });
  pageNote('');
  storageKept = s.kept;
  if (!s.kept) {
    pageNote('This window cannot keep keys safely (a private window often cannot), so nothing is stored: your identity, contacts and messages here are gone when the page is closed or loaded again. Export your identity (Settings) to keep it.'
      + (s.clear ? ' What an earlier version of DSIP stored here, not encrypted, is still there.' : ' If you have used DSIP in this browser before, what it keeps is not lost: open it in an ordinary window.'));
  } else if (s.clear) log(`what this browser kept is encrypted now: ${s.clear} record(s), and the copies in clear are removed`);
  if (s.aside.some((n) => /\.identity$/.test(n))) pageNote('An earlier version of this page ran here after this one and made another identity. The one this browser had before is in use; the other was set aside, encrypted.');
  if (s.aside.length) log(`${s.aside.length} record(s) that an earlier version of this page wrote after this one were set aside, not used: ${s.aside.join(', ')}`);
}

/** Whether the page may load itself again to put a change into effect: not where that would forget the identity. */
function mayReload() {
  if (storageKept) return true;
  alert('That takes effect when the page loads again, and this window keeps nothing: your identity here would be gone. Export it first, and open DSIP in an ordinary window.');
  if (identity && engine) renderSettings();
  return false;
}

/** The page could not start. When what this browser keeps does not read, nothing is made in its place. */
function cannotStart(e) {
  if (e instanceof Unreadable) {
    $('unreadable-text').textContent = `Record: ${e.message}.`;
    show('unreadable');
    log(`✗ what this browser keeps cannot be read: ${e.message}; nothing was changed`);
  }
  throw e;
}

function renderLinks() {
  const ul = $('contact-links');
  ul.innerHTML = links.length ? '' : '<li class="muted small">none yet</li>';
  const file = JSON.parse(engine.contactsFile());
  for (const l of links) {
    const li = document.createElement('li');
    li.innerHTML = '<code class="did link"></code><span class="status"></span>';
    li.querySelector('.link').textContent = l.url;
    li.querySelector('.status').textContent = Object.prototype.hasOwnProperty.call(file.tokens || {}, l.token) ? 'unused' : 'used';
    ul.append(li);
  }
}

async function newContactLink() {
  const bytes = crypto.getRandomValues(new Uint8Array(16));
  const token = btoa(String.fromCharCode(...bytes)).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  await engine.local({ local: 'issue_token', token, grant_id: engine.newId() });   // §19.4: single-use, auto-granted
  const url = `${location.origin}${location.pathname}?contact=${encodeURIComponent(identity.identity)}&token=${token}&name=${encodeURIComponent(identity.display_name || '')}`;
  links.push({ token, url, created: Math.floor(now()) });
  await store.set(key('links'), links);
  renderLinks();
  navigator.clipboard?.writeText(url).catch(() => {});
  notify('contact link made (and copied): hand it to one person');
}

async function saveContacts() { await store.set(key('contacts'), contacts); renderContacts(); }

// ---------------------------------------------------------------- engine events

async function onReceived(r) {
  const m = r.message, p = r.payload;
  log(`← ${m.type.padEnd(12)} from ${short(r.identity)}${r.display_name ? ` "${r.display_name}"` : ''}  ✓ signature · delegation · replay · schema`, '§10.2');
  if (r.refused) { log(`   refused: not this session's to send`, '§12.2'); return; }   // the engine applied nothing of it
  if (m.type === 'introduction') {
    // what the request will show: the stated purpose (a claim) and the introducer's §18.1 basis
    purposes[m.id] = { purpose: p.purpose || '', basis: verification_basis(r.identity, (p.identity && p.identity.claims) || []) };
    await store.set(key('purposes'), purposes);
    renderContacts();   // the request is listed now, with its purpose and basis
    return;
  }
  if (m.type === 'notify' && p.body?.event === 'presence') { presenceNotified(p); return; }
  if (m.type === 'error' && m.reason === 'transport.replaced') { relayReplaced(r.identity); return; }
  if (m.type === 'error') log(`   error ${m.reason || ''}${p.detail ? ': ' + (typeof p.detail === 'string' ? p.detail : JSON.stringify(p.detail)) : ''}`, '§15');
  if (m.type === 'error' && presenceSent.has(m.in_reply_to)) { presenceRefused(m.reason, p.retry_after, presenceSent.get(m.in_reply_to)); return; }
  if (m.type === 'reject' && (presenceSubFor(m.session) || m.session === ownWatch?.sub)) { presenceBlocked(m.session); return; }
  if (m.type === 'error' && m.reason === 'policy.rate-limited') {
    notify(`the relay limits introductions (§19.4): try again in ${p.retry_after ?? '?'} s`);
    return;
  }
  if (m.type === 'invite') {
    invites.set(m.id, r);   // the call glue rings it, declines it busy, or policy refused it
    if (invites.size > 16) invites.delete(invites.keys().next().value);   // the ones never rung
    return;
  }
  if (!call || ![m.id, m.session, m.in_reply_to].includes(call.sid)) return;   // not this call: the engine has already acted
  if (m.type === 'error' && m.reason === 'gateway.downgraded') {
    const text = '⚠ ' + downgrade_summary((p.detail && p.detail.losses) || []);
    for (const id of ['call-downgrade', 'in-downgrade']) { $(id).textContent = text; $(id).classList.remove('hidden'); }
    log(text, 'G§7');
  }
  if (m.type === 'update') { call.offer = p; if (p.answered_by === 'user') $('call-mode').textContent = ''; }   // §14.4 step 3: the screener answered for real
}

/** The incoming screen for a call the call glue rings (§12.4 OFFERED → ALERTING: policy admitted it, progress
 *  ringing went out; the person decides). */
function ringing(sid) {
  const r = invites.get(sid);
  invites.delete(sid);
  if (!r) return;
  const p = r.payload;
  call = { sid, role: 'responder', peer: r.identity, offer: p, media: null, pendingUpdate: null, screening: false, alerted: true };   // M§13.3: an alerted leg not answered here is a call event
  const claims = (p.identity && p.identity.claims) || [];
  const tel = claims.map((c) => tel_caller_line(r.identity, c)).find((l) => l);   // G§5: only the gateway's own claim
  $('in-name').textContent = nameOf(r.identity) || r.display_name || '(no name)';
  $('in-did').textContent = r.identity;
  $('in-caller').textContent = tel ? '☎ ' + tel + ' (via gateway)' : '';
  $('in-caller').classList.toggle('hidden', !tel);
  $('in-basis').textContent = verification_basis(r.identity, claims);
  // N§4: the caller's own bound numbers, verified against the identity that signed this invite and its document;
  // N§5: a number that a stored contact lists but that now belongs to another identity is said out loud
  const numberLines = [], warnings = [];
  for (const c of claims) {
    const out = check_claim(c, r.identity, documents[r.identity] ?? null, now(), setting('tn_policy') || {});
    if (out.outcome === 'attested') {
      numberLines.push(`☎ ${out.line} (N§4)`);
      const w = identity_change(contacts, c.number, r.identity, out.attested_by ?? undefined, out.issued);
      if (w) warnings.push(`⚠ ${w} (N§5)`);
    } else if (out.outcome === 'dropped') numberLines.push(`☎ ${out.line || 'a number'} — number binding refused: ${out.reason} (N§4, §18.2)`);
  }
  $('in-numbers').textContent = numberLines.join('\n');
  $('in-tn-warning').textContent = warnings.join('\n');
  $('in-tn-warning').classList.toggle('hidden', !warnings.length);
  for (const l of [...numberLines, ...warnings]) log(l, 'N§4');
  const file = JSON.parse(engine.contactsFile());
  const granted = Object.values(file.grants_issued || {}).some((g) => g.identity === r.identity) || (file.allow || []).includes(r.identity);
  const known = contacts.some((c) => c.did === r.identity);
  $('in-contact').textContent = granted ? 'you granted this identity contact (§19.4)' : known ? 'in your contacts, no grant' : '⚠ unknown identity: not in your contacts, no grant';
  $('in-contact').className = granted || known ? 'small' : 'small warn';
  const video = offersVideo(p);
  $('in-media').textContent = video ? 'a video call: answering shows you theirs; your camera stays off unless you answer with video' : '';
  $('btn-accept-video').classList.toggle('hidden', !video);
  $('in-policy').textContent = p.policy ? 'their policy: ' + Object.entries(p.policy).map(([k, v]) => `${k}=${v}`).join(', ') : '';
  $('in-downgrade').classList.add('hidden');
  $('view-incoming').classList.remove('hidden');
  renderRecording();
}

/** What the call glue says about a call (README of `dsip_endpoint::calls`: ringing, update offered, recording, the
 *  clear resend of a refused sealed call, …). */
async function onCall(e) {
  if (e.event === 'ringing') {
    if (call?.closeAsk) { log('an incoming call: the call being asked about is not placed', '§10.4'); call.closeAsk(); endCall(); }
    if (call && call.sid !== e.session && engine.state(call.sid) !== 'ENDED') return;   // one call at a time: the glue declines the rest (user.busy)
    ringing(e.session);
    log(`☎ ringing: ${short(call?.peer)} is calling`, '§12.4');
    return;
  }
  if (!call || ![e.session, e.old].includes(call.sid)) return;
  if (e.event === 'update_offered') {
    // what adds nothing to the call (a hold, an ICE restart, an answer for real after screening) is answered as it
    // comes; what adds media waits for the person
    if (!e.adds.length) { await engine.call('answer_update', call.sid); renderCall(); return; }
    call.pendingUpdate = e.id;
    const what = e.adds.map((m) => (m.purpose ? `${m.media} (${m.purpose})` : m.media)).join(' and ');
    notify(`They offer to add ${what} to the call. Nothing is taken until you accept, and your camera stays off.`);
    renderCall();
  }
  if (e.event === 'hold') {
    call.hold = { ours: e.ours, theirs: e.theirs };
    log(e.ours && e.theirs ? 'both hold the call' : e.ours ? 'we hold the call' : e.theirs ? 'they hold the call: your microphone and camera are off' : 'the call goes on', '§12.8');
    renderCall();
  }
  // §12.8 rule 7: not answered by its expires_at, their update can no longer be
  if (e.event === 'update_lapsed' && call.pendingUpdate === e.id) { call.pendingUpdate = null; notify('Their offer to add video has lapsed; the call goes on as it was.'); renderCall(); }
  if (e.event === 'no_offer') log('the caller offered no SDP: answered without media', '§16.3');
  if (e.event === 'recording') {
    const x = e.emission, r = x.render;
    if (r) log(r.state === 'off' ? `⏺ recording ended (recorder ${short(r.recorder)})` : `⏺ RECORDED: the other side declares recording ${r.state} by ${short(r.recorder)}${r.purpose ? `  purpose ${r.purpose}` : ''}`, 'C§3');
    else if (x.accepted) log(`⏺ recording by ${short(x.accepted.recorder)} accepted (${x.accepted.by})`, 'C§4');
    else if (x.send) log(`⏺ declining to be recorded → ${x.send.type} policy.recording-declined`, 'C§4');
    else if (x.blocked) log('⏺ not answering before the recording is accepted', 'C§4');
    renderRecording();
  }
  if (e.event === 'recording_held') { log('⏺ holding our media until you accept the recording', 'C§4'); renderRecording(); }
  if (e.event === 'sending_resumed') { log('media: sending resumed', 'C§4'); renderRecording(); }
}

/** Whether an opened invite offers video (§14.2). */
function offersVideo(offer) { return !!offer?.media?.some((m) => m.type === 'video'); }

/** Media work the call glue asks for (B§2–B§6, §12.12, §14.1, §14.4, C§4): SDP for offers and answers is handed
 *  back to it; local candidates go to it as they are gathered, and it sends them once the call is ACTIVE. */
async function onMediaRequest(m) {
  const leg = call;
  if (!leg || leg.sid !== m.session) return;
  try {
    switch (m.kind) {
      case 'offer': {
        if (!leg.media) {
          await openLeg(leg);
          await leg.media.capture(!!leg.video);
        } else if (m.add_source) {
          // §14.4 step 3: the screening leg was receive-only; our source joins and the re-offer says answered_by user.
          // The camera stays off: "Add video" turns it on
          await leg.media.unscreen(false);
          leg.screening = false; $('call-mode').textContent = '';
        }
        $('local').srcObject = leg.media.localStream;
        const sdp = await leg.media.offer();
        const video = !!leg.media.localStream?.getVideoTracks().length;
        engine.setVideo(video);                 // the offer's descriptors match the SDP that rides with it (B§2.1)
        if (video) engine.setVideoCodecsFromSdp(sdp);
        await engine.media({ kind: 'offer', session: m.session, sdp });
        leg.placing = false;
        break;
      }
      case 'answer': {
        if (!leg.media) {
          await openLeg(leg);
          leg.screening = m.screening;
          if (!m.screening) { await leg.media.capture(!!leg.camera && offersVideo(leg.offer)); $('local').srcObject = leg.media.localStream; }
        }
        const sdp = await leg.media.answer(m.offer, m.screening || leg.screening);
        await engine.media({ kind: 'answer', session: m.session, sdp });
        legAnswerSdp(m.session, sdp);
        break;
      }
      case 'apply_answer': await leg.media?.acceptAnswer(m.sdp); legAnswerSdp(m.session ?? leg.sid, m.sdp); break;
      case 'remote_candidates': for (const c of m.candidates) await leg.media?.addRemoteCandidate(c); break;
      case 'devices_off': await leg.media?.devicesOff(); break;   // §12.8 "Hold": one side holds the call
      case 'devices_on': await leg.media?.resume(); break;
      case 'start_sending': await leg.media?.resume(); break;   // §14.1: once the signed answer made the call active
      case 'hold_sending': await leg.media?.hold(); break;      // C§4: a recording waits on acceptance
      case 'rollback': await leg.media?.rollback(); break;   // B§5.2: our update was refused; the media is as it was
      case 'close': leg.media?.close(); leg.media = null; break;
      default: log(`media request ${m.kind}: not handled here`);
    }
  } catch (err) {
    // the call ended while a step above waited (on TURN credentials, on the person's yes to the microphone): what the
    // step gave was closed, and there is no call to end
    if (call !== leg) { log(`media for a call that is over: ${err.message || err}`); return; }
    notify(`${call?.role === 'responder' ? 'cannot answer' : 'cannot call'}: ${err.message || err}`, true);
    const sid = m.session, st = engine.state(sid);
    if (st === 'ALERTING' || st === 'OFFERED') await engine.call('decline', sid);
    else if (st === 'ACTIVE') await engine.call('hangup', sid);
    else await engine.call('cancel', sid);
    endCall();
  }
  renderCall();
}

/** Turns for the documents that frames ask for: a contact's have their own, so that strangers' cannot take them.
 *  Impl: what a stranger's frame may cost is few requests, each to a host of its own; a person's contacts may all need
 *  theirs at once after a start. */
const documentHosts = { busy: new Set(), failed: new Map() };
const contactDocuments = new Turns(4, 60, documentHosts), otherDocuments = new Turns(2, 20, documentHosts);

/** §8.4: a did:web signer whose document is not held: fetched from where the DID says it is served, and held from
 *  then on (§8.1: the document is the authority for its DID). The frame that needed it waits meanwhile.
 *
 *  Impl: the engine asks only when a document could change what comes of a frame: one that is addressed here, has not
 *  expired and is signed as it says; under "require first contact" an `invite` only of an identity already admitted, and
 *  an `introduction` of anybody (§19.4), which is how a stranger's document comes to be fetched. That is bounded, by
 *  `Turns` and by the host having to be a public one. A document that is not fetched is one that is not held: the frame
 *  is verified without it, and refused. */
async function resolveDid(did) {
  let text = '', err = '';
  const url = didWebUrl(did);
  try {
    const turns = contacts.some((c) => c.did === did) ? contactDocuments : otherDocuments;
    const r = await turns.take(new URL(url).host, () => ask(url, { max: DOCUMENT_MAX_BYTES, seconds: DOCUMENT_S, publicOnly: true }));
    if (r.status === 200) text = r.text(); else err = `HTTP ${r.status}`;
  } catch (e) { err = e.message || String(e); }
  log(text ? `resolved ${did} from ${url}` : `could not resolve ${did} from ${url}: ${err}`, '§8.4');
  await engine.resolved(did, text, err);
}

async function onEmission(e) {
  if (e.timer) { log(`⏱ ${e.name} ${e.timer}${e.seconds ? ` (${e.seconds} s)` : ''}`, '§12.9'); if (e.timer === 'expired') $('call-note').textContent = `${e.name} expired`; return; }
  if (e.media) {
    log(`♫ media ${e.media}`, '§14.1');
    if (e.media === 'stop' && call && !call.placing && !live(call.sid)) endCall();
    return;
  }
  if (e.ui) {
    const fields = Object.entries(e).filter(([k]) => k !== 'ui').map(([k, v]) => `${k}=${v}`).join(' ');
    const sec = { progress: '§12.10', answered: '§14.3', offered: '§12.4', missed_call: '§12.11', ended: '§12.4', glare_retry: '§12.6', update_offered: '§12.8',
      update_rejected: '§12.8', update_lapsed: '§12.8', introduction_received: '§19.4', granted: '§19.4', introduction_rejected: '§19.4' }[e.ui] || '§12';
    log(`◆ ${e.ui} ${fields}`, sec);
    if (e.ui === 'progress') $('call-note').textContent = e.status === 'ringing' ? 'ringing at the other end' : e.status || '';
    if (e.ui === 'answered') $('call-mode').textContent = e.answered_by === 'screening' ? 'answered in screening mode: they hear you, you do not hear them (§14.4)' : '';
    if (e.ui === 'missed_call') notify(`Missed call from ${nameOf(call?.peer) || short(call?.peer)}`);
    if (e.ui === 'ended') {
      // a `ui ended` names no session: one for another session (a refused sealed invite placed again, a call declined
      // busy) leaves the call on screen alone
      if (call && (call.placing || live(call.sid))) return;
      const peer = call?.peer;
      if (call && legs.has(call.sid)) legs.get(call.sid).uiReason = e.reason;   // C§9: a leg that ended without a frame
      const refused = e.reason === 'policy.first-contact-required' && peer;
      // §12.7: a forked invite answered on another device ends this leg; §12.11: never a missed call
      const elsewhere = e.reason === 'session.answered-elsewhere';
      const noRoute = e.reason === 'identity.unknown' && call?.destination;
      $('call-note').textContent = refused ? 'They require an introduction before calls (§19.4). Introduce yourself; once they grant you, call again.'
        : elsewhere ? 'answered on another of your devices (§12.7); not a missed call'
        : noRoute ? `${call.destination}: the gateway found no identity for that number and no route (identity.unknown, N§6.1)`
        : e.reason ? `ended: ${e.reason}` : 'ended';
      const leg = endCall(refused);
      if (leg?.role === 'responder') callEnded(leg, e.reason === 'user.no-answer' ? 'local' : 'remote', e.reason);
      if (leg?.role === 'initiator' && !refused) offerVoicemail(leg, e.reason);
      if (refused) { $('btn-introduce-after').classList.remove('hidden'); $('btn-introduce-after').onclick = () => introduce(peer); }
    }
    if (e.ui === 'introduction_received' && e.token) { notify(`${short(e.from)} used your contact link: granted`); if (!contacts.some((c) => c.did === e.from)) await addContact('', e.from); }
    else if (e.ui === 'introduction_received') notify(`Introduction from ${nameOf(e.from) || short(e.from)}: see Requests`);
    if (e.ui === 'introduction_rejected') notify(`an introduction of yours was declined${e.reason ? ` (${e.reason})` : ''}`);
    if (e.ui === 'granted') {
      notify(`${nameOf(e.by) || short(e.by)} granted you contact`); closePeerRelay(e.by);
      // a grant that follows another (spec-gap 150) may change what we may watch: ask again at once with what we hold
      const s = presenceSubs.get(e.by);
      if (s) Object.assign(s, { renewAt: now(), retryAt: 0 });
    }
    return;
  }
  if (e.info) { log(`ℹ info for ${e.info.about}`, '§12.12'); return; }
  if (e.keys) {
    // P§12.5: a scope's epoch rose, by our rotation or a sibling's record; the grants carrying it follow with the new key
    const scope = e.scope === 'main' ? 'main' : engine.ep.presence_audience_label(e.scope);
    log(`· presence key ${scope} ${e.keys} to epoch ${e.epoch}`, 'P§12.5');
    presenceSend(engine.ep.presence_rekeyed(e.scope, now()));
    return;
  }
  if (e.drop) { log(`· dropped: ${e.drop}`); return; }
  if (e.refused) { log(`✗ refused: ${e.refused}`); notify(`Refused: ${e.refused}`, true); return; }
  if (e.queue) log(`queued ${e.queue.type} for ${short(e.queue.to)}`);
}

const NOTICES = 4, NOTICE_S = 12;

/** Say `text` to the person: beside the call when that is the screen, else as a notice over whatever screen is up. It goes
 *  by itself after a while, unless it `stays` until dismissed: what failed, and what changed without the person. */
function notify(text, stays = false) {
  $('call-note').textContent = text; log(text);
  if (!stays && !$('view-call').classList.contains('hidden')) return;
  const all = $('notices');
  for (const n of [...all.children]) if (n.querySelector('span').textContent === text) n.remove();   // said again: once is enough
  const n = document.createElement('div'), said = document.createElement('span'), ok = document.createElement('button');
  n.className = `notice${stays ? ' stays' : ''}`; said.textContent = text;
  ok.type = 'button'; ok.textContent = '×'; ok.setAttribute('aria-label', 'dismiss'); ok.onclick = () => n.remove();
  n.append(said, ok); all.append(n);
  if (!stays) setTimeout(() => n.remove(), NOTICE_S * 1000);
  // one that goes by itself makes room first
  while (all.children.length > NOTICES) (all.querySelector('.notice:not(.stays)') || all.firstElementChild).remove();
}

/** Whether the engine holds `sid` as a session not yet ended. */
function live(sid) { const st = engine.state(sid); return !!st && st !== 'ENDED'; }

// ---------------------------------------------------------------- calls

/** The ICE servers for a call: Settings, else the operator's, else short-lived TURN credentials minted by the relay's
 *  origin (`/turn`, spec-gap 114), fetched again once half their life is gone; else none (host candidates only). */
async function iceServers() {
  if (settings.ice) return settings.ice;
  if (served.ice) return served.ice;
  if (ice && now() < ice.until - ice.ttl / 2) return ice.servers;
  try {
    const r = await ask(`${httpOrigin(relayUrl())}/turn`, { max: ANSWER_MAX_BYTES, seconds: ANSWER_S });
    if (!r.ok) { ice = { servers: [], until: now() + 300, ttl: 600 }; log(`no TURN credentials at the relay's origin (${r.status}): host candidates only`, 'B§'); return []; }
    const t = r.json();
    ice = { servers: t.iceServers || [], until: now() + (t.ttl || 600), ttl: t.ttl || 600 };
    log(`TURN credentials from the relay's origin: ${ice.servers.map((s) => [].concat(s.urls).join(' ')).join('; ')}, valid ${ice.ttl} s`, 'B§');
  } catch (e) { ice = { servers: [], until: now() + 60, ttl: 120 }; log(`the relay's origin did not answer /turn: ${e.message}`, 'B§'); }
  renderNetwork();
  return ice.servers;
}

/** `https://host:port` of a `wss://host:port/dsip` relay URL. */
function httpOrigin(wss) { return wss.replace(/^wss:/, 'https:').replace(/\/dsip\/?$/, ''); }

/** Make the media leg of `leg`, a call; closed again at once when the call ended while it was made. */
async function openLeg(leg) {
  const media = await newMedia(leg.sid);
  if (call !== leg) { media.close(); throw new Error('the call is over'); }
  leg.media = media;
}

/** A media leg for `sid`: its local candidates go to the call glue, which sends them in signed info once the call is
 *  ACTIVE (§12.12). */
async function newMedia(sid) {
  return new Media(await iceServers(), {
    candidate: (entry) => { engine.media({ kind: 'candidate', session: sid, candidate: entry }); },
    track: (stream) => { if ($('remote').srcObject !== stream) $('remote').srcObject = stream; },
    state: async (s) => {
      log(`webrtc: ${s}`, 'B§');
      if (!call) return;
      if (s === 'connected') {
        const path = await call.media?.path();
        const via = path ? ` · path ${path.local}↔${path.remote}${path.relayed ? ' (through TURN)' : ' (direct)'}` : '';
        $('call-note').textContent = `media connected (DTLS-SRTP)${via}`;
        if (path) log(`media path ${path.local}↔${path.remote} ${path.protocol}${path.relayed ? ' relayed through TURN' : ' direct'}${path.rtt_ms != null ? `, rtt ${path.rtt_ms} ms` : ''}`, 'B§');
      } else if (s === 'failed') $('call-note').textContent = 'media failed: check ICE servers in Settings';
    },
  });
}

/** Place a call to a DID; with `destination` (`tel:+…`), `to` is a gateway and the number rides as the invite's
 *  destination (N§4.1). A saved binding is presented on every call as a `tel` claim (N§4). */
async function placeCall(to, video, destination) {
  if (call && engine.state(call.sid) !== 'ENDED') return notify('already in a call');
  pendingVoicemail = null; $('btn-voicemail').classList.add('hidden');
  log(`placing a ${video ? 'video ' : ''}call to ${nameOf(to) || short(to)}${destination ? ` (${destination})` : ''}`, '§12.4');
  call = { sid: null, role: 'initiator', peer: to, destination, video, media: null, pendingUpdate: null, screening: false, placing: true };
  const me = call;
  $('call-peer-name').textContent = nameOf(to) || '';
  $('call-peer-did').textContent = to;
  $('call-basis').textContent = verification_basis(to, []);
  const lines = [];
  if (destination) lines.push(`to ${destination} through the gateway ${short(to)}: the number is the invite's destination (N§4.1)`);
  if (settings.binding) lines.push(`presenting ${bindingNumber()} with its binding (N§4)`);
  $('call-number-line').textContent = lines.join(' · ');
  $('call-number-line').classList.toggle('hidden', !lines.length);
  $('call-route').classList.add('hidden');
  $('call-note').textContent = ''; $('call-mode').textContent = '';
  $('call-downgrade').classList.add('hidden');
  $('btn-introduce-after').classList.add('hidden');
  show('call');
  try {
    // §8.1: discovery before the invite. A did:dsip has no document; the hints tier may name the peer's relay, and a
    // call to someone bound elsewhere goes through that relay on a connection of its own (the hint is not authority:
    // it only says where to try).
    // The route is chosen before the session exists (keyed by `route` until the call glue names the session).
    const route = `route:${engine.newId()}`;
    // The key its bodies are sealed to is looked for with it. Not found, it is the person who says what happens (§10.4)
    $('call-note').textContent = 'looking them up';
    const { hint, clear } = await findCallee(to, me);
    if (call !== me) return;
    $('call-note').textContent = '';
    if (clear === null) { log('not called: nothing was sent', '§10.4'); endCall(); return; }
    let r = null;
    if (hint && hint.uri && hint.uri !== relayUrl()) {
      $('call-route').textContent = `via their relay ${hint.uri} (a hint from the nodes, signed by ${short(hint.signer)}, expires in ${Math.max(0, Math.round(hint.expires_at - now()))} s; hint-sourced, not authoritative, §8.1)`;
      $('call-route').classList.remove('hidden');
      r = await openCallRelay(hint.uri, route);
      if (call !== me) { callRelays.delete(route); releasePeerRelay(r); return; }
      if (!r) { log(`their relay ${hint.uri} did not bind us; trying our own relay instead`, '§8.1'); $('call-route').textContent += ' — unreachable; through our own relay'; }
    } else if (hint) { $('call-route').textContent = `their hint names our relay (${hint.uri})`; $('call-route').classList.remove('hidden'); }
    // the call glue asks for the SDP offer (onMediaRequest); the invite carries it (B§: the transport binding object)
    const placed = engine.place(to, {
      claims: settings.binding ? [{ type: 'tel', number: bindingNumber(), binding: settings.binding }] : [],   // N§4
      ...(destination ? { patch: { destination } } : {}),   // N§4.1
      clear_without_key: clear });   // §10.4: this call's alone
    call.sid = placed.session;
    if (r) { callRelays.delete(route); callRelays.set(placed.session, r); }
    await placed.go();
  } catch (err) { notify(`cannot call: ${err.message || err}`, true); endCall(); }
  renderCall();
}

/** Call a phone number: looked up on the number nodes (N§6 route 1, each binding verified against its own DID's
 *  document held here, the newest winning, N§7); a number nothing resolves is a PSTN number, dialled through the
 *  gateway in Settings as the invite's destination (N§4.1). */
async function callNumber(input) {
  const tn = input.trim().replace(/^tel:/, '').replace(/[\s().-]/g, '');
  if (!/^\+[1-9][0-9]{1,14}$/.test(tn)) return notify('a number is tel:+ and 2 to 15 digits (E.164)');
  const nodes = nodesInEffect();
  if (nodes.length) {
    const bindings = [];
    for (const n of nodes) {
      try {
        const r = await ask(`${n.replace(/\/$/, '')}/dsip/v1/tn/${encodeURIComponent(tn)}`, { max: ANSWER_MAX_BYTES, seconds: ANSWER_S });
        if (r.ok) for (const b of r.json().bindings || []) if (!bindings.includes(b)) bindings.push(b);
        log(`number ${tn}: ${r.ok ? `${bindings.length} binding(s)` : `${r.status}`} from ${n} (hints tier)`, 'N§6');
      } catch (e) { log(`number ${tn}: ${n} did not answer (${e.message})`, 'N§6'); }
    }
    const sel = tn_select(tn, bindings, documents, now(), setting('tn_policy') || {});
    if (sel) {
      log(`number ${tn} → ${sel.did}${sel.attested_by ? ` (attested by ${sel.attested_by})` : ''}${sel.others.length ? `; also claimed by ${sel.others.join(', ')}` : ''}`, 'N§6 · N§7');
      return placeCall(sel.did, false);
    }
    log(`number ${tn}: no binding verifies`, 'N§6');
  }
  const gateway = setting('gateway');
  if (!gateway) return notify(nodes.length ? `${tn} resolves to no identity, and no gateway is set in Settings` : 'calling a number needs nodes or a gateway in Settings');
  log(`number ${tn} → PSTN through gateway ${short(gateway)}, as the invite's destination`, 'N§4.1');
  return placeCall(gateway, false, `tel:${tn}`);
}

/** Seconds the whole lookup before a call may take when the callee's key is not held.
 *  Spec: §10.4 (2.0, spec-gap 257): "a few seconds at most". Impl: 8, as `HintsClient::LOOK_AGAIN_S`. */
const LOOK_AGAIN_S = 8;

/** What a call to `did` needs: the relay its hint names, and the key its bodies are sealed to. When the key is not found
 *  the person is asked, with nothing sent yet. `clear`: whether they chose to call in clear; null, that they do not call.
 *  Spec: §10.4 "A key that was not found" (2.0, spec-gap 257). The engine decides which of the three it is, and refuses the
 *  invite itself when nobody chose.
 *  Impl: with the key held the nodes are asked once, for the relay only, and what they answer holds nothing up. */
async function findCallee(did, me) {
  for (;;) {
    const known = engine.recipientKey(did) !== 'not-found';
    const [hint] = await Promise.all([
      discover(did, known ? 0 : LOOK_AGAIN_S),
      // §8.4: only its document says that a did:web has no such key
      !known && did.startsWith('did:web:') ? resolveDid(did) : null,
    ]);
    if (call !== me) return { hint, clear: null };
    const key = engine.recipientKey(did);
    if (key === 'none') log(`${short(did)} has no key agreement key: the call goes in clear`, '§10.4');
    if (key !== 'not-found') return { hint, clear: false };
    log(`the key of ${short(did)} was not found`, '§10.4');
    const chosen = await askClear(did, me);
    if (chosen !== 'again') return { hint, clear: chosen === 'anyway' ? true : null };
    log(`looking for the key of ${short(did)} again`, '§10.4');
  }
}

/** Ask what to do about a key that was not found: 'again', 'anyway' or 'cancel'. An incoming call closes the question
 *  (`leg.closeAsk`), as cancelling does. */
function askClear(did, leg) {
  $('clear-name').textContent = nameOf(did);
  $('clear-did').textContent = did;
  const view = $('view-clear-ask');
  view.classList.remove('hidden');
  $('clear-cancel').focus();
  return new Promise((resolve) => {
    const done = (/** @type {'again' | 'anyway' | 'cancel'} */ x) => { view.classList.add('hidden'); view.onkeydown = null; leg.closeAsk = null; resolve(x); };
    leg.closeAsk = () => done('cancel');
    $('clear-again').onclick = () => done('again');
    $('clear-anyway').onclick = () => done('anyway');
    $('clear-cancel').onclick = () => done('cancel');
    view.onkeydown = (e) => {
      if (e.key === 'Escape') { e.preventDefault(); done('cancel'); }
      if (e.key !== 'Tab') return;
      // the focus stays in the dialog
      const buttons = [$('clear-again'), $('clear-anyway'), $('clear-cancel')], at = buttons.indexOf(/** @type {any} */ (document.activeElement));
      e.preventDefault(); buttons[(at + (e.shiftKey ? buttons.length - 1 : 1)) % buttons.length].focus();
    };
  });
}

/** One node's answer about `did`, or null when it could not be had. With `seconds`, a node that refuses for now or does not
 *  answer is asked again within them, no sooner than its `Retry-After` says. */
async function askNode(n, did, seconds) {
  const t0 = performance.now();
  const left = () => seconds - (performance.now() - t0) / 1000;
  for (;;) {
    let after = 1;   // Impl: seconds before a node that names none is asked again
    try {
      const r = await ask(`${n.replace(/\/$/, '')}/dsip/v1/hints/${encodeURIComponent(did)}`, { max: ANSWER_MAX_BYTES, seconds: seconds ? Math.max(left(), 0.1) : ANSWER_S });
      const body = r.ok ? r.json() : null;
      log(`hints for ${short(did)}: ${body ? `${(body.hints || []).length} record(s)` : r.status === 404 ? 'none (no overlay at that node)' : r.status} from ${n} in ${Math.round(performance.now() - t0)} ms (hints tier)`, '§8.5 · profile §10');
      if (body || ![429, 502, 503, 504].includes(r.status)) return body;
      after = r.retryAfter ?? after;
    } catch (e) { log(`hints for ${short(did)}: ${n} did not answer (${e.message})`, '§8.5'); }
    if (after >= left()) return null;
    await new Promise((r) => setTimeout(r, after * 1000));
  }
}

/** Look `did` up on the nodes (DHT Hints Profile §10): every frame they return goes through the same §8.3 selection
 *  a node applies (`hint_select`: verified against the subject or its delegation, unexpired, highest `seq`). What
 *  comes back is a hint. `seconds`: how long to go on asking nodes that give no answer; 0 asks each once. */
async function discover(did, seconds = 0) {
  const nodes = nodesInEffect();
  if (!nodes.length) return null;
  const frames = [];
  const credentials = [];
  for (const body of await Promise.all(nodes.map((n) => askNode(n, did, seconds)))) {
    for (const f of body?.hints || []) if (!frames.includes(f)) frames.push(f);
    // 2.0 (profile §2.1, §10): a hint names its credential bundle by hash; the node returns the bundles beside it
    for (const c of body?.credentials || []) if (!credentials.includes(c)) credentials.push(c);
  }
  const out = hint_select(did, frames, credentials, documents, now(), delegationLifetime());
  for (const v of out.report) if (v.verdict !== 'accept') log(`   a hint record was refused: ${v.code}${v.reason ? ' ' + v.reason : ''}`, '§8.3');
  if (out.hint) log(`hint for ${short(did)}: ${out.hint.uri} seq ${out.hint.seq}, signed by ${out.hint.signer === did ? 'the subject' : 'delegated device ' + short(out.hint.signer)} — HINT-SOURCED, NOT AUTHORITATIVE (§8.1 rule 6)`, '§8.3');
  else if (frames.length) log(`hint for ${short(did)}: none of ${frames.length} verified`, '§8.3');
  if (out.hint) {
    // §7.3 "A sender never goes back" (2.0, spec-gap 236): a hint that names no key agreement key, or one replaced
    // since, takes nothing back of what was learned
    const was = peerKeys[did], keys = out.hint.keys || [], named = out.hint.key_agreement || null;
    const taken = holdPeerKeys({ keys, key_agreement: named });
    peerKeys[did] = { keys: keys.length ? keys : was?.keys || [], key_agreement: taken ? named : was?.key_agreement || null };
    store.set(key('peer-keys'), peerKeys);
  }
  return out.hint;
}

/** Hand the engine what a verified hint's credential bundle said of its subject (DHT Hints Profile §5): its key
 *  records (§7.2) and its key agreement delegation (§7.3). What is sealed to that identity goes to that key (§10.4
 *  rule 3). A record counts only for the DID it hashes to and a delegation only when it verifies, so this is not
 *  hint data taken as authority (§8.1). Returns whether the engine took the key agreement delegation: one it holds
 *  a later one than is refused (§7.3). */
function holdPeerKeys(p) {
  if (!engine || !p) return false;
  if (p.keys?.length) engine.ep.hold_key_records(p.keys);
  const taken = !!p.key_agreement && engine.ep.hold_key_agreement(p.key_agreement, now());
  holdPeerKeysForMessaging(p);
  return taken;
}

/** The same for the messaging device: a sealed introduction it makes (M§7.5, M§14.1) goes to that key (§7.3). */
function holdPeerKeysForMessaging(p) {
  if (!messenger || !p) return;
  for (const k of p.keys || []) messenger.hold_key_record(k);
  if (p.key_agreement) messenger.hold_key_agreement(p.key_agreement, now());
}

/** Route a call (or an introduction, keyed by the peer's DID) through another relay: the shared connection there
 *  (peerRelay), recorded against `sid` until the call ends. Resolves to null if it refuses or does not bind in 8 s. */
async function openCallRelay(uri, sid) {
  const shared = peerRelays.get(uri)?.bound;
  const r = await peerRelay(uri, 'this call');
  if (r) {
    callRelays.set(sid, r);
    if (shared) log(`their relay ${uri}: using the connection already open there`, '§13.2');
  }
  return r;
}

/** Our one connection to another relay, shared by the calls and introductions routed through it and by the presence
 *  watches of contacts bound there: a second binding of this device there would replace the first, which then stops
 *  (§13.2: the relay says `transport.replaced`, spec-gap 158). Our hello binds this device there; frames go through it, routed
 *  by `to` on that relay. Resolves to null if it refuses or does not bind within 8 s; releasePeerRelay closes it
 *  once nothing uses it. */
const peerRelays = new Map();   // relay URI → the connection
function peerRelay(uri, why) {
  let r = peerRelays.get(uri);
  if (r?.bound) return Promise.resolve(r);
  if (!r) {
    const conn = new Relay(uri, engine.ep, {
      bound: (info) => {
        conn.did = info.did;
        log(`← hello        their relay ${short(info.did)} bound us for ${why} (in_reply_to matched)`, '§13.2 · §20.5');
        for (const s of presenceSubs.values()) if (s.relay === conn) s.renewAt = now();   // reconnected: watch again
        conn.waiting.splice(0).forEach((w) => w(conn));
      },
      refused: (x) => { log(`✗ their relay's hello rejected: ${x.code}`, '§20.5'); dropPeerRelay(conn); },
      rejected: (code) => { log(`✗ their relay refused our hello: ${code}`, '§13.2'); dropPeerRelay(conn); },
      frame: (text) => engine.inbound(text),
      closed: (was) => { if (was && !conn.closedByUs) log(`their relay ${uri} dropped the connection; reconnecting`, '§13.2'); },
      dropped: (f) => log(`✗ their relay not connected: a ${JSON.parse(f).type || 'frame'} was not sent`),
    }, now);
    conn.waiting = [];
    peerRelays.set(uri, conn);
    conn.connect();
    r = conn;
  }
  return new Promise((resolve) => {
    const w = (x) => { clearTimeout(t); resolve(x); };
    const t = setTimeout(() => {
      r.waiting = r.waiting.filter((x) => x !== w);
      resolve(null);
      if (!r.bound) releasePeerRelay(r);
    }, 8000);
    r.waiting.push(w);
  });
}

/** §13.2 (spec-gap 158): a relay we are bound at said this device bound there again on another connection (another tab
 *  or window of this browser, most often), and is closing ours. We do not reconnect, or each would replace the other. */
function relayReplaced(relayDid) {
  if (relay && relayInfo?.did === relayDid) {
    relay.replaced();
    renderRelay('this device is connected to the relay elsewhere (another tab or window): reload to use it here', 'bad');
    log(`✗ relay ${short(relayDid)} replaced this connection: this device bound there on another one; not reconnecting`, '§13.2');
    notify('This device connected to your relay from another tab or window, which now has it. Reload this one to take it back.', true);
    return;
  }
  const peer = [...peerRelays.values()].find((c) => c.did === relayDid);
  if (peer) {
    log(`✗ their relay ${short(relayDid)} replaced our connection: this device bound there on another one; not reconnecting`, '§13.2');
    peer.replaced(); dropPeerRelay(peer);
  }
}

function dropPeerRelay(r) {
  r.close();
  if (peerRelays.get(r.url) === r) peerRelays.delete(r.url);
  r.waiting.splice(0).forEach((w) => w(null));
}

/** Publish our reachability hint on the nodes (DHT Hints Profile §10 `POST /dsip/v1/hints`): signed by this
 *  device under its delegation, naming our relay, `seq` = now, ttl the profile's maximum; re-signed at ⅔ of it.
 *  Impl: one publish at a time. The relay and the mailbox bind together, and two overlapping publishes each armed a
 *  re-sign timer, one of which nothing cleared; every later overlap leaked another, until a tab left open flooded the
 *  nodes. A request during a publish runs once more after it, so the last hint names the latest relay and mailbox. */
async function publishReachability() {
  if (hintBusy) { hintAgain = true; return; }
  hintBusy = true;
  try {
    do { hintAgain = false; await publishReachabilityOnce(); } while (hintAgain);
  } finally { hintBusy = false; }
}

async function publishReachabilityOnce() {
  clearTimeout(hintTimer); hintTimer = null;
  if (!publishHint() || !relay?.bound) return;
  // Profile §2 (2.0, spec-gap 233): `seq` is the issue time. Impl: the hint is issued at the current second, but never
  // at or before the last one this browser published: a relay changed within the same second would otherwise tie
  // with the held record and lose to it (§8.3, same seq, live), so it is then issued a second later (within the
  // 300 s a hint may be ahead, §12.9). The last is kept in storage, so a reload stays newer too. Two devices of one
  // identity on different relays are not reconciled here (each publishes its own, and the newest wins at a node).
  const t = Math.floor(now()), seq = Math.max(t, Math.min(hintSeq + 1, t + 300));   // never past the 300 s a hint may be ahead
  hintSeq = seq; store.set(key('hint_seq'), seq);
  const uri = relayUrl();
  // M§4.2: a did:dsip identity advertises its mailbox in the hint, as a DSIPMailbox endpoint carrying the service
  // entry's fields; only once the mailbox has bound this device (it serves this identity, spec-gap 115)
  const endpoints = [{ uri }];
  const mb = mailboxOf();
  if (mb && mailboxInfo && mailboxInfo.did === mb.did) endpoints.push({ uri: mb.uri, service: 'DSIPMailbox', mailbox: mb.did, priority: 0, profiles: ['messaging/2.0'], accepts: ['text', 'audio'], voicemail: { max_duration_s: VOICEMAIL_MAX_S } });
  // §7.4 "Presented alongside", profile §2.1 (2.0, spec-gap 232): the bundle carries this identity's revocations; the
  // credentials posted below are made with the same ones at the same time, so they are the bundle the hint names
  const at = seq, revocations = revoked.map((r) => r.frame);
  const frame = hint_frame(JSON.stringify(identity), engine.newId(), endpoints, HINT_TTL_S, at, revocations);
  for (const n of nodesInEffect()) {
    try {
      const put = (path, body) => ask(`${n.replace(/\/$/, '')}/dsip/v1/${path}`, { max: ANSWER_MAX_BYTES, seconds: ANSWER_S, method: 'POST', body, headers: { 'content-type': 'text/plain' } });
      const post = () => put('hints', frame);
      let r = await post();
      if (r.status === 424) {
        // 2.0 (profile §2.1, §10): the node does not hold the credential bundle the hint names: post it, then the hint
        const c = await put('credentials', hint_credentials(JSON.stringify(identity), revocations, at));
        log(`credential bundle posted → ${n}: ${c.status}`, 'profile §2.1');
        r = await post();
      }
      const text = r.status === 202 ? `accepted (${r.json().acknowledged ?? '?'} peer(s) acknowledged)` : r.status === 409 ? 'a held record wins (§8.3)' : `${r.status} ${r.text().slice(0, 80)}`;
      log(`hint published → ${n}: ${uri}${endpoints.length > 1 ? ' + mailbox' : ''} seq ${seq} for ${HINT_TTL_S} s: ${text}`, '§8.3 · profile §10');
    } catch (e) { log(`hint not published: ${n} did not answer (${e.message})`, '§8.5'); }
  }
  clearTimeout(hintTimer); hintTimer = setTimeout(publishReachability, (HINT_TTL_S * 2 / 3) * 1000);
}

/** Answer: `screening` sends nothing (§14.4); `video` turns the camera on, for a video call. */
async function accept(screening, video = false) {
  if (!call || call.role !== 'responder') return;
  if (engine.recording(call.sid)?.pending) return notify('accept or decline being recorded first (C§4)');
  call.answered = true;
  call.camera = video;
  $('view-incoming').classList.add('hidden');
  $('call-peer-name').textContent = nameOf(call.peer) || '';
  $('call-peer-did').textContent = call.peer;
  $('call-basis').textContent = $('in-basis').textContent;
  $('call-note').textContent = '';
  $('call-mode').textContent = screening ? 'screening: nothing of yours is sent (§14.4)' : '';
  $('btn-introduce-after').classList.add('hidden');
  show('call');
  // the call glue asks for the SDP answer to their offer (onMediaRequest), then answers
  await engine.call(screening ? 'screen' : 'accept', call.sid);
  renderCall();
}

async function decline() {
  if (!call) return;
  $('view-incoming').classList.add('hidden');
  const leg = call;
  await engine.call('decline', call.sid);
  endCall();
  callEnded(leg, 'local', 'user.declined');
}

async function hangup() {
  if (!call) return;
  const st = engine.state(call.sid);
  if (st === 'ACTIVE') await engine.call('hangup', call.sid);
  else if (call.placing) { if (call.sid) await engine.call('cancel', call.sid); endCall(); }   // no session yet: the glue drops it
  else if (st === 'ENDED' || !st) endCall();
  else if (call.role === 'responder') await engine.call('decline', call.sid);
  else {
    // §12.5: our cancel ends the session for us at once; a late answer that crosses it is answered by the engine
    // with a bye on its own, and neither is a `ui ended` (the person ended it), so the screen is cleared here.
    await engine.call('cancel', call.sid);
    endCall();
  }
}

/** Add video (a re-offer with the camera, §12.8), or answer for real from screening (§14.4 step 3: the glue asks
 *  for an offer with our source added, and the update says answered_by user). */
async function sendUpdate(escalate) {
  const leg = call;
  if (!leg?.media) return;
  if (!escalate) {
    try { await leg.media.addVideo(); } catch (e) { return notify(`no video: ${e.message || e}`, true); }
    if (call !== leg) return;
    $('local').srcObject = leg.media.localStream;
  }
  await engine.call(escalate ? 'escalate' : 'update', leg.sid);
  renderCall();
}

/** Take the media they offer to add, to receive it: our camera stays off until "Add video". */
async function answerUpdate() {
  if (!call?.pendingUpdate || !call.media) return;
  call.pendingUpdate = null;
  await engine.call('answer_update', call.sid);
  renderCall();
}

async function rejectUpdate() {
  if (!call?.pendingUpdate) return;
  call.pendingUpdate = null;
  await engine.call('reject_update', call.sid);
  renderCall();
}

/** C§4: accept or decline the other side's recording. Accepting answers a call held for it, or sends our media
 *  again; declining rejects a ringing call or ends an answered one (policy.recording-declined). */
async function callRecording(accept) {
  if (!call?.sid) return;
  await engine.call(accept ? 'accept_recording' : 'decline_recording', call.sid);
  if (!accept && call && !live(call.sid)) { const leg = endCall(); if (leg?.role === 'responder') callEnded(leg, 'local', 'policy.recording-declined'); }
  renderCall();
}

/** M§6.8: no sibling added this device, so it joins by external commit: the personal group first, then every group
 *  its mailbox holds a GroupInfo for and a device of its identity wrote a `group-record` of (2.0, spec-gap 220). The
 *  GroupInfo is checked against that record before anything is joined; without one the device is in no conversation
 *  until a sibling adds it or tells it of the group, and says so (M§12.3). Each member (and the hub) checks the
 *  joiner's identity already had a leaf there. No archive key comes with it: history waits for a sibling to re-send
 *  one (M§12.3). */
async function joinAvailable() {
  if (!messenger || !mailboxInfo) return [];
  joinsExternally = true;
  const groups = messenger.available();
  if (!groups.length) { log('external join: the mailbox holds no GroupInfo for a group this device is not in', 'M§6.8'); return []; }
  const joined = [];
  for (const g of groups) {
    if (g.kind !== 'personal' && !g.known) {
      log(`the ${g.kind} group ${short(g.group)} is not joined: no device of this identity has told this one of it. It is joined once one does, or once one adds this device`, 'M§12.3');
      notify('A conversation cannot be joined from this device yet: another of your devices has to add it', true);
      continue;
    }
    if (await joinGroup(g)) joined.push(g.group);
  }
  renderMessages();
  return joined;
}

// ---------------------------------------------------------------- call records (Recording Profile C§9)

/** What this device saw of each session leg, by session id: every frame of the session sent or accepted, exactly as
 *  it went (for `evidence`), the invite's and the applied answer's `issued_at`, the answer's media and the relay. */
const legs = new Map();
const TERMINAL = ['bye', 'cancel', 'reject'];

function legFrame(text, dir) {
  const p = payloadOf(text);
  const sid = p.type === 'invite' ? p.id : p.session;
  if (!sid) return;
  let leg = legs.get(sid);
  if (!leg) {
    if (p.type !== 'invite') return;
    const via = callRelays.get(sid)?.did;
    leg = { session: sid, direction: dir === 'out' ? 'outbound' : 'inbound', peer: dir === 'out' ? p.to : p.from, invited_at: p.issued_at,
      relay: via || relayInfo?.did || null, frames: [], answered: false };
    legs.set(sid, leg);
  }
  leg.frames.push({ text, dir, type: p.type, reason: p.reason });
  if (p.type === 'answer' && leg.answered_at == null) {
    leg.answered_at = p.issued_at;
    leg.media = (p.media || []).map((m) => m.type).filter(Boolean);
  }
}

/** The media of a leg's applied answer, from the answer's SDP: a sealed answer (§10.4) shows no `media` in the frame
 *  the record's evidence keeps, so the kinds are read from the m-lines the answer accepted (port not 0, RFC 3264). */
function legAnswerSdp(sid, sdp) {
  const leg = legs.get(sid);
  if (!leg || !sdp || leg.media?.length) return;
  const kinds = [...String(sdp).matchAll(/^m=(\w+) (\d+) /gm)].filter((m) => m[2] !== '0').map((m) => m[1]);
  leg.media = [...new Set(kinds)];
}

/** After each engine step: a leg whose session became active was answered here; one that ended is recorded. */
function legsChanged() {
  for (const leg of [...legs.values()]) {
    const st = engine.state(leg.session);
    if (st === 'ACTIVE') leg.answered = true;
    if (st === 'ENDED' || st === null) { legs.delete(leg.session); recordLeg(leg); }
  }
}

const hex = (buf) => [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, '0')).join('');

/** C§9: one `call-record` per leg to the record-keeper named in Settings. `ended_by` and `reason` come from the frame
 *  that ended the leg (the last bye, cancel or reject, else the last error), sent (`local`) or received (`remote`);
 *  a leg that ended without one ended here (a timer, glare). `evidence` is the SHA-256 of each frame's text. The
 *  Messenger derives the outcome and holds the record until the record-keeper's conversation exists. */
async function recordLeg(leg) {
  const keeper = settings.record_keeper;
  if (!keeper) return;
  if (!messenger) { log(`no call record for ${short(leg.session)}: messaging is not running (C§9)`, 'C§9'); return; }
  const end = [...leg.frames].reverse().find((f) => TERMINAL.includes(f.type)) || [...leg.frames].reverse().find((f) => f.type === 'error');
  const evidence = [];
  for (const f of leg.frames) evidence.push(hex(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(f.text))));
  const input = { session: leg.session, direction: leg.direction, peer: leg.peer, relay: leg.relay || undefined, invited_at: leg.invited_at,
    answered: leg.answered, answered_at: leg.answered_at, ended_by: end ? (end.dir === 'out' ? 'local' : 'remote') : 'local',
    reason: end ? end.reason : leg.uiReason, media: leg.answered ? leg.media : undefined, evidence };
  try {
    const out = messenger.call_record(keeper, input, now());
    await driveMailbox(out.frames.map((f) => ({ send: f })));   // with no frame, the held record is stored
    const record = /** @type {CallRecord} */ (out.record);
    log(`call record for ${short(leg.session)}: ${record.outcome}, ended ${record.ended_by}${record.reason ? ` (${record.reason})` : ''}, ${evidence.length} frame hashes; ${out.frames.length ? 'sent to the record-keeper' : `held (${messenger.held_records()}): no conversation with the record-keeper yet`}`, 'C§9');
  } catch (e) { log(`✗ call record for ${short(leg.session)}: ${e.message || e}`, 'C§9'); }
}

/** Records held while no conversation with the record-keeper existed go out once it does (C§9, spec-gap 123). */
async function flushRecords() {
  if (!messenger || !settings.record_keeper || !messenger.held_records()) return;
  try {
    const frames = messenger.flush_records(settings.record_keeper, now());
    if (frames.length) { await driveMailbox(frames.map((f) => ({ send: f }))); log(`${frames.length} held call record${frames.length === 1 ? '' : 's'} sent to the record-keeper`, 'C§9'); }
  } catch (e) { log(`✗ held call records: ${e.message || e}`, 'C§9'); }
}

/** M§7.3 "Leaving": propose the removal of this identity's leaves; another member commits it. The conversation is
 *  no longer listed, and nothing more is sent there. */
async function leaveConversation(gid) {
  if (!messenger) return;
  try {
    const out = messenger.leave(gid, now());
    await driveMailbox(out);
    if (activeConv === gid) activeConv = null;
    log(`left ${short(gid)}: the removal of this identity's ${out.filter((e) => 'send' in e && e.send).length} leaf(s) proposed; another member commits it`, 'M§7.3');
    notify('You left the conversation');
  } catch (e) { notify(`cannot leave: ${e.message || e}`, true); }
  renderMessages();
}

/** C§5: the user accepts every recorder now in the conversation; the acceptance goes to the personal group so this
 *  identity's other devices accept them too. */
async function acceptRecording(gid) {
  if (!messenger) return;
  try {
    const out = messenger.accept_recording(gid, now());
    await driveMailbox(out.frames.map((f) => ({ send: f })));
    log(`recording accepted: ${out.accepted.map(short).join(', ')}${out.frames.length ? '; your other devices are told through the personal group' : ''}`, 'C§5');
  } catch (e) { notify(`${e.message || e}`); }
  renderMessages();
}

/** Renew this device's delegation when it is due (§7.4 "Lifetime"; 2.0, spec-gap 231): a delegation lasts 30 days at
 *  most, and a device that holds its identity's key renews its own at half that (or at once, when the one it holds
 *  was issued for longer, before the bound: verifiers refuse it). The renewed delegation is kept with the identity
 *  and takes the place of the old one where this device presents it: the header of what it signs and its next hello
 *  (the engine), its hint's credential bundle (published again now), its mailbox binding, its KeyPackages and its
 *  leaves (the messenger commits an Update in each group on its ticks, M§6.2 "Renewal").
 *  A device enrolled from an identity file holds no identity key and cannot renew: a device of the identity that does
 *  sends it a renewal in the personal group (`takeDelegation`, M§12.3). Without one by its last week it says so, once a
 *  day; once it has run out, the device is enrolled again from the identity file.
 *  Run when the client starts, before it binds, and every hour. Returns whether a delegation was issued. */
async function renewDelegation() {
  if (!identity) return false;
  let st;
  try { st = JSON.parse(delegation_status(JSON.stringify(identity), now())); } catch (e) { log(`delegation: ${e.message || e}`, '§7.4'); return false; }
  if (!st.due) return false;
  if (!st.can_renew) {
    if (now() - delegationWarned < 86400 || (!st.over_bound && now() < st.warn_at)) return false;
    delegationWarned = now();
    const ends = st.expires_at ? new Date(st.expires_at * 1000).toISOString().slice(0, 10) : 'an unknown date';
    const why = st.over_bound ? 'lasts longer than 30 days, which relays and contacts no longer accept'
      : st.expires_at && st.expires_at <= now() ? `ran out on ${ends}` : `runs out on ${ends}`;
    const over = st.over_bound || !st.expires_at || st.expires_at <= now();
    log(`this device's delegation ${why}; it holds no identity key and cannot renew it: ${over ? 'enrol it again from the identity file' : 'a device of yours that holds the key has to come online'}`, '§7.4 · M§12.3');
    notify(`This device's delegation ${why}. ${over ? 'Enrol it again from the identity file to keep using it.' : 'Open DSIP on the device that holds your identity: it renews this one.'}`, true);
    return false;
  }
  await holdDelegation(redelegate(JSON.stringify(identity), now()), `delegation renewed for 30 days${st.over_bound ? ' (the one before lasted longer than §7.4 allows)' : ''}`);
  return true;
}

/** Take the renewal of this device's delegation that its messaging device holds: another device of the identity sent it
 *  in the personal group (`delegation_renewed`; M§12.3, 2.0, spec-gap 256). Also when messaging starts, for one a reload
 *  kept from the identity. Nothing is done when it holds the identity's own. */
async function takeDelegation() {
  const theirs = messenger?.delegation();
  if (!theirs || theirs === identity.delegation) return;
  await holdDelegation(adopt_delegation(JSON.stringify(identity), theirs), 'delegation renewed by another device of this identity');
}
const delegationNotTaken = (x) => log(`the delegation another device renewed: ${x.message || x}`, 'M§12.3');

/** Hold `next`, this identity with a renewed delegation, and present it (M§12.3 "After"). */
async function holdDelegation(next, what) {
  identity = JSON.parse(next);
  await store.set(key('identity'), identity);
  // in place: what this device signs from now on, its next hello to the relay and to the mailbox, and its leaves
  if (engine && !engine.ep.set_delegation(identity.delegation)) log('the engine did not take the renewed delegation', '§7.4');
  try { messenger?.set_delegation(identity.delegation); } catch (e) { log(`messaging did not take the renewed delegation: ${e.message || e}`, 'M§6.2'); }
  log(`${what}: presented from now on, its hint and leaves follow`, '§7.4');
  if (relay?.bound) publishReachability().catch(() => {});   // the bundle the hint names holds the delegation (profile §2.1)
  // §7.4, §13.2 (2.0, spec-gap 234): a binding lasts as long as the delegation its hello presented, so the relay and
  // the mailbox are told of the renewal on the connections they have: hello again, which replaces each binding.
  // A connection to another relay is left as it is: it is closed once nothing uses it, and bound anew when needed.
  if (relay?.helloAgain()) log('→ hello        again to the relay, with the renewed delegation', '§7.4 · §13.2');
  if (mailboxConn?.helloAgain()) log('→ hello        again to the mailbox, with the renewed delegation', '§7.4 · M§4.3');
}

/** Make this identity a record-keeper: its device re-delegated with `dsip.record` (C§5, C§9). */
async function becomeRecordKeeper() {
  if (!identity.controller_seed_hex) return notify('only a device holding the identity key can re-delegate itself (§7.4)');
  if (!mayReload()) return;
  identity = JSON.parse(redelegate(JSON.stringify(identity), now(), 'dsip.record'));
  await store.set(key('identity'), identity);
  // C§5: a recorder is never in its identity's personal group, so its messaging starts afresh: no group made before
  // it was a recorder (its personal group included) is carried over. Messaging stops first, so a mailbox answer still
  // being handled (the personal group's, on a first bind) cannot save the old state back before the reload
  clearTimeout(messagingStart); messagingStart = null;
  mailboxConn?.close(); mailboxConn = null; mailboxInfo = null; messenger = null;
  await store.del(key('messenger'));
  log('delegation re-issued with dsip.record: this device is a recorder and keeps call records (C§5, C§9); its messaging starts afresh; reloading', 'C§9');
  location.reload();
}

function renderRecords() {
  const keeper = !!messenger?.is_recorder();
  $('records-pane').classList.toggle('hidden', !keeper);
  if (!keeper) return;
  const recs = /** @type {HeldRecord[]} */ (messenger.records());
  const key = JSON.stringify(recs.map((r) => [r.device, r.record.session]));
  if ($('record-list').dataset.shown === key) return;
  $('record-list').dataset.shown = key;
  $('record-list').innerHTML = recs.length ? '' : '<li class="muted small">none yet</li>';
  for (const r of recs) {
    const c = r.record, li = document.createElement('li');
    li.className = 'record'; li.dataset.session = c.session; li.dataset.outcome = c.outcome;
    const secs = c.answered_at ? ` · ${c.ended_at - c.answered_at} s` : '';
    li.textContent = `${nameOf(r.from) || short(r.from)} ${c.direction === 'outbound' ? '→' : '←'} ${nameOf(c.peer) || short(c.peer)} · ${c.outcome}${secs} · ended ${c.ended_by}${c.reason ? ` (${c.reason})` : ''} · ${new Date(c.invited_at * 1000).toLocaleTimeString()} · ${(c.evidence || []).length} hashes · device ${short(r.device)}`;
    $('record-list').append(li);
  }
}

/** M§13.3: a callee leg ended; the pinned decision says whether this device records a call event in the personal
 *  group (alerted here, not answered here, never answered elsewhere). */
async function callEnded(leg, endedBy, reason) {
  if (!messenger || !leg) return;
  try {
    const frames = messenger.call_ended({ session: leg.sid, peer: leg.peer, alerted: !!leg.alerted, answered_here: !!leg.answered, ended_by: endedBy, reason: reason || '' }, now());
    if (frames.length) { await driveMailbox(frames.map((f) => ({ send: f }))); log(`call event for ${short(leg.sid)} to the personal group: ${reason === 'user.declined' && endedBy === 'local' ? 'declined' : 'missed'}`, 'M§13.3'); }
    else log(`no call event for ${short(leg.sid)} (${reason || 'ended'})`, 'M§13.3');
  } catch (e) { log(`call event not sent: ${e.message || e}`, 'M§13.3'); }
  renderMessages();
}

/** M§13.2: after an attempt of ours ended unanswered, offer to record a voicemail when the callee's mailbox entry
 *  carries `voicemail`, we can send to them, and the outcome is one the pinned rule lists. */
async function offerVoicemail(leg, reason) {
  $('btn-voicemail').classList.add('hidden');
  if (!messenger || !reason) return;
  const type = reason === 'session.timeout' ? 'cancel' : 'reject';   // §12.9: our own cancel on T-Establish/T-Ring expiry
  let mb = null;
  try { mb = await peerMailboxEntry(leg.peer); } catch { /* no entry: no offer */ }
  const d = voicemail_offer(mb?.entry ?? null, messenger.can_send(leg.peer), type, reason);
  log(`voicemail ${d.offer ? `offered (up to ${d.max_duration_s ?? '?'} s)` : 'not offered'}: ${type} ${reason}${mb?.entry?.voicemail ? '' : ', the callee advertises no voicemail'}`, 'M§13.2');
  if (!d.offer) return;
  pendingVoicemail = { peer: leg.peer, session: leg.sid, max_s: d.max_duration_s || VOICEMAIL_MAX_S };
  $('btn-voicemail').textContent = 'Leave a voicemail';
  $('btn-voicemail').classList.remove('hidden');
  if (!call) show('call');
}

/** Record the offered voicemail (M§13.1): caller-recorded audio with `purpose: voicemail` and the invite's `session`,
 *  sent end to end in the direct conversation — created first when only a grant is held (M§14.2). */
async function leaveVoicemail() {
  const vm = pendingVoicemail;
  if (!vm) return;
  if (recorder) { await toggleVoice(); return; }
  let conv = messenger.conversations(now()).find((c) => c.kind === 'direct' && c.peer === vm.peer);
  if (!conv) {
    await messagePeer(vm.peer);
    try { await until(() => messenger.conversations(now()).find((c) => c.kind === 'direct' && c.peer === vm.peer && c.members.length === 2), 30000); }
    catch { return notify('voicemail: no conversation with them could be opened'); }
    conv = messenger.conversations(now()).find((c) => c.kind === 'direct' && c.peer === vm.peer);
    show('call');
  }
  await toggleVoice({ gid: conv.group, purpose: 'voicemail', session: vm.session, max_s: vm.max_s });
  $('btn-voicemail').textContent = 'Stop and send voicemail';
  const done = setInterval(() => { if (!recorder) { clearInterval(done); pendingVoicemail = null; $('btn-voicemail').classList.add('hidden'); } }, 200);
}

/** Poll until `fn` returns something truthy. */
function until(fn, ms) {
  return new Promise((resolve, reject) => {
    const t0 = Date.now();
    const t = setInterval(() => { const v = fn(); if (v) { clearInterval(t); resolve(v); } else if (Date.now() - t0 > ms) { clearInterval(t); reject(new Error('timeout')); } }, 200);
  });
}

function endCall(stay = false) {
  if (!call) return;
  call.media?.close();
  const cr = callRelays.get(call.sid);
  if (cr) { const sid = call.sid; setTimeout(() => { callRelays.delete(sid); log(releasePeerRelay(cr) ? `their relay ${cr.url}: connection for the call closed` : `their relay ${cr.url}: the call is done with the connection; kept, still in use`, '§13.2'); }, 1000); }
  $('local').srcObject = null; $('remote').srcObject = null;
  $('view-incoming').classList.add('hidden');
  const ended = call; call = null;
  renderContacts();
  if (!$('view-call').classList.contains('hidden')) {
    $('call-state').textContent = 'ENDED';
    $('call-title').textContent = 'Call ended';
    if (!stay) setTimeout(() => { if (!call && !pendingVoicemail && !$('view-call').classList.contains('hidden')) show('contacts'); }, 1500);
  }
  return ended;
}

function introduce(to) {
  show('contacts');
  $('introduce-name').textContent = nameOf(to) || '';
  $('introduce-did').textContent = to;
  $('introduce-form').dataset.to = to;
  $('introduce-purpose').value = '';
  $('introduce-form').classList.remove('hidden');
  $('introduce-purpose').focus();
}

async function sendIntroduction(to, purpose, token) {
  /** @type {LocalCommand} */
  const ev = { local: 'introduce', id: engine.newId(), to, purpose };
  if (token) ev.contact_token = token;
  // §8.1: as before a call, the hints tier may say they are bound to another relay; the introduction goes through
  // it on a connection kept open for the answer (their grant comes back on their relay, where we are now bound)
  if (!callRelays.has(to)) {
    const hint = await discover(to).catch(() => null);
    if (hint?.uri && hint.uri !== relayUrl()) {
      const r = await openCallRelay(hint.uri, to);
      if (r) { log(`introduction to ${short(to)} goes through their relay ${hint.uri} (hint-sourced, §8.1); kept open for their answer`, '§19.4'); setTimeout(() => closePeerRelay(to), 600000); }
      else log(`their relay ${hint.uri} did not bind us; introducing through our own relay`, '§8.1');
    }
  }
  await engine.local(ev);
  $('introduce-form').classList.add('hidden');
  notify('introduction sent; it never rings, and silence is a valid answer');
}

/** Close the connection kept to a peer's relay for an introduction, once answered or given up. */
function closePeerRelay(did) {
  const r = callRelays.get(did);
  if (!r) return;
  callRelays.delete(did);
  log(releasePeerRelay(r) ? `their relay ${r.url}: connection for the introduction closed` : `their relay ${r.url}: the introduction is done with the connection; kept, still in use`, '§13.2');
}

/** Close a connection to a peer's relay that a call or an introduction no longer needs, unless presence notifies
 *  still come over it (or another call uses it). Returns whether it was closed. */
function releasePeerRelay(r) {
  if (!r || r.waiting?.length || [...presenceSubs.values()].some((s) => s.relay === r) || [...callRelays.values()].includes(r)) return false;
  r.close();
  if (peerRelays.get(r.url) === r) peerRelays.delete(r.url);
  return true;
}

// ---------------------------------------------------------------- contacts

/** Why `did` cannot be a contact, or null. */
function notAContact(did) {
  if (!/^did:(dsip|web):/.test(did)) return 'a DID starts with did:dsip: or did:web:';
  if (did.startsWith('did:dsip:') && !DID_DSIP_SPELLING.test(did)) return 'a did:dsip is did:dsip: and 52 characters of a–z and 2–7 (§7.2)';
  if (did === identity.identity) return 'that is you';
  return null;
}

/** The contact link this page was opened with (§19.4), taken out of the address bar so that loading the page again, or
 *  sharing its address, does not open it once more; null when there is none. */
function takeContactLink() {
  const params = new URLSearchParams(location.search);
  if (!params.has('contact')) return null;
  history.replaceState(null, '', location.pathname + (slot ? `?as=${encodeURIComponent(slot)}` : ''));
  if (!params.get('contact') || !params.get('token')) return null;
  return { to: didFromInput(params.get('contact')), token: params.get('token'), name: (params.get('name') || '').trim().slice(0, 80) };
}

/** Ask before a contact link does anything. The DID is shown whole. The name is whoever made the link's word: it is
 *  offered for a new contact, to be changed, and never replaces the name a contact has. Agreed, the contact is added and
 *  our introduction goes out with the link's token, once the relay is bound. */
function askContactLink({ to, token, name }) {
  const problem = notAContact(to);
  if (problem) { pageNote(`The contact link does not work: ${problem}.`); return; }
  const known = contacts.find((c) => c.did === to);
  $('link-did').textContent = to;
  $('link-known').textContent = known ? `Already in your contacts as ${known.name ? `“${known.name}”` : 'a contact without a name'}; that stays as it is.` : '';
  $('link-known').classList.toggle('hidden', !known);
  $('link-name-row').classList.toggle('hidden', !!known);
  $('link-name').value = name;
  $('link-suggested').textContent = name ? 'the link suggests this name; nobody has checked it, change it to what you call them' : 'what you call them';
  $('link-ask').classList.remove('hidden');
  $('link-no').onclick = () => { $('link-ask').classList.add('hidden'); log('contact link not used: nothing sent, nothing stored', '§19.4'); };
  $('link-ask').onsubmit = async (e) => {
    e.preventDefault();
    $('link-ask').classList.add('hidden');
    await addContact(contacts.some((c) => c.did === to) ? '' : $('link-name').value, to);
    const send = () => sendIntroduction(to, 'opened your contact link', token);
    if (relay?.bound) await send(); else onBound = send;
  };
}

async function addContact(name, did, number = '') {
  did = didFromInput(did);
  const problem = notAContact(did);
  if (problem) return notify(problem);
  number = number.trim();
  if (number && !/^\+[1-9][0-9]{1,14}$/.test(number)) return notify('a number is E.164: +15551234567');
  const existing = contacts.find((c) => c.did === did);
  if (existing) { existing.name = name || existing.name; if (number && !(existing.numbers || []).includes(number)) existing.numbers = [...(existing.numbers || []), number]; }
  else contacts.push({ name: name.trim(), did, numbers: number ? [number] : [] });
  await saveContacts();
}

/** Withdraws the grants we issued `did` (§19.4); the engine revokes each at our relay too, with its rotation chain, so
 *  it stops showing them our presence at once (P§7, P§12.5). A grant is withdrawn whole: their calls need a new
 *  introduction too. */
async function revokeGrants(did) {
  if (!relay?.bound) log(`our relay is not bound: the grants to ${short(did)} are withdrawn here only`, '§19.4');
  // §19.4: the granting endpoint stops honouring the grant whether or not a revocation was sent
  const issued = Object.entries(JSON.parse(engine.contactsFile()).grants_issued || {}).filter(([, g]) => g.identity === did);
  for (const [grant] of issued) await engine.local({ local: 'revoke', grant });
  persist(); renderContacts();
  giveHeldGrants();   // our mailbox is told too (M§5.7 `revoked_grants`)
}

/** Removing a contact withdraws the grants we issued them first. */
async function removeContact(did) {
  await revokeGrants(did);
  contacts = contacts.filter((c) => c.did !== did);
  await saveContacts();
}

// ---------------------------------------------------------------- identity and settings

async function exportToFile() {
  const pass = prompt('Choose a passphrase for the identity file (at least 8 characters). Without it the file is useless; without the file the identity is unrecoverable.');
  if (pass === null) return;
  try {
    const text = await exportIdentity({ ...identity, devices, revoked }, pass);
    const a = document.createElement('a');
    a.href = URL.createObjectURL(new Blob([text], { type: 'application/json' }));
    a.download = `${(identity.display_name || 'dsip').replace(/[^\w.-]+/g, '_')}.dsip-identity`;
    a.click();
    URL.revokeObjectURL(a.href);
    log('identity exported', '§7.3');
  } catch (err) { alert(err.message); }
}

/** What a browser that ran this client under DSIP 1.0 keeps under `k`, set aside by [upgradeFrom1]. */
const aside1 = (k) => key(`dsip-1.0.${k}`);

/** Everything kept that names 1.0 identities (`did:key`) or was made with 1.0 keys: none of it means anything to 2.0. */
const KEPT_OF_1 = ['identity', 'devices', 'revoked', 'messenger', 'engine.contacts', 'peer-keys', 'contacts', 'purposes',
  'grant-audiences', 'links', 'documents', 'hint_seq'];

/** A browser that ran this client under DSIP 1.0 holds a 1.0 identity: `did:key` names, 32-byte seeds, a delegation
 *  between the 1.0 keys. 2.0 does not negotiate with 1.0 (§11.4) and names a key by its record (`did:dsip`, §7.2), so
 *  that delegation binds nothing now: a hello under the seeds' 2.0 keys carrying it is refused `signer-mismatch`.
 *  What is kept is set aside (`dsip-1.0.<key>`; the settings and the name stay), and the identity is made again from
 *  the 1.0 identity seed, with a new device key and delegation. A browser that was a device without the identity's
 *  key cannot: it is left with no identity, to be enrolled again from the identity's file. Returns what to tell the
 *  person on the welcome screen in that case, and null otherwise.
 *
 *  Spec: none (infrastructure). Impl: deriving the 2.0 identity key from the 1.0 seed is this client's choice, the
 *  same one dsip-app makes for its installs (2026-12-08); nothing on the wire shows it. */
async function upgradeFrom1() {
  if (!identity || !/^did:key:/.test(identity.device || '')) return null;
  const was = identity;
  for (const k of KEPT_OF_1) {
    const v = await store.get(key(k));
    if (v !== undefined && v !== null) await store.set(aside1(k), v);
    await store.del(key(k));
  }
  contacts = []; purposes = {}; grantAudiences = {}; links = []; devices = []; revoked = []; documents = {}; hintSeq = 0;
  identity = null;
  if (!/^[0-9a-f]{64}$/i.test(was.controller_seed_hex || '')) {
    log(`this browser was a device of ${was.identity} under DSIP 1.0, without the identity's key: it is enrolled again`, '§7.4');
    return 'This browser had joined your identity in an earlier version of DSIP, and that could not be carried over to this one. Use your identity\'s file to make it a device again, or create a new identity.';
  }
  let now2 = JSON.parse(create_identity(was.controller_seed_hex, null, was.display_name || '', now()));
  // §7.2: a did:web name is the person's own; the document it is served from must now carry the 2.0 key
  if (/^did:web:/.test(was.identity || '')) now2 = JSON.parse(rehome(JSON.stringify(now2), was.identity, now()));
  identity = now2;
  await store.set(key('identity'), identity);
  log(`the DSIP 1.0 identity ${was.identity} is now ${identity.identity} (the same identity key, in 2.0's form); what was kept for 1.0 is set aside`, '§7.2');
  return null;
}

/** Enrol this browser from an identity file's text. `done` puts it into effect: the page loads again, or, where nothing
 *  runs yet (the welcome screen), goes on. */
async function importFromText(text, done = null) {
  if (!done && !mayReload()) return;
  if (identity && !confirm('This browser becomes a new device of the identity in the file. The conversations it has now are removed from this browser. Export your identity first if you have no file of it. Go on?')) return;
  const pass = prompt('Passphrase of the identity file:');
  if (pass === null) return;
  try {
    await enrol(await importIdentity(text, pass));
    if (done) done(); else location.reload();
  } catch (err) { alert(err.message); }
}

/** What is kept for one identity whatever device of it this browser is. */
const OF_ONE_IDENTITY = ['contacts', 'peer-keys', 'purposes', 'grant-audiences', 'links', 'hint_seq'];

/** Enrol this browser as a device of the identity in a file: a fresh device key, its delegation signed by the
 *  identity key (§7.4), all locally. The file's own device key stays with the device that exported it; the file's
 *  device list and revocations come along. Impl: every import makes a new device (a restore too): a key that was in
 *  a file is not known to be only here. What this browser kept as the device it was goes: its groups have the old device's
 *  leaves, which the new one cannot sign for, and another person's messages are not the next one's to read. */
async function enrol(file) {
  const was = /** @type {typeof identity} */ (await store.get(key('identity')));
  let fresh = JSON.parse(create_identity(file.controller_seed_hex, null, file.display_name || '', now()));
  if (/^did:web:/.test(file.identity || '')) fresh = JSON.parse(rehome(JSON.stringify(fresh), file.identity, now()));   // §7.2: the file's did:web name, the same key
  // §7.3: the identity's key agreement key, when it was replaced, and those before it: the identity key does not give them
  if (file.key_agreement) fresh.key_agreement = file.key_agreement;
  const known = (file.devices || []).filter((d) => d.device !== fresh.device);
  if (file.device && !known.some((d) => d.device === file.device)) known.push({ device: file.device });
  known.push({ device: fresh.device, enrolled: Math.floor(now()) });
  // the Messenger writes no more: what it held would come back
  await messengerQueue; messenger = null;
  // before the identity: cut short here, this browser is still who it was
  for (const k of ['messenger', 'engine.contacts', ...(was && was.identity !== fresh.identity ? OF_ONE_IDENTITY : [])]) await store.del(key(k));
  await store.set(key('identity'), fresh);
  await store.set(key('devices'), known);
  await store.set(key('revoked'), file.revoked || []);
  return fresh;
}

/** Revoke another device of this identity (§7.4, v0.8): the record is signed by the identity key, not this device's,
 *  and covers delegations issued at or before now, so the device can be enrolled again later with a fresh delegation.
 *  It goes to the relay (the only distribution a did:dsip identity has here) and is held by this engine.
 *
 *  The identity's key agreement key is replaced with it (§7.3 "After a device is revoked"; 2.0, spec-gap 236): what is
 *  sealed to the identity afterwards does not open for that device, nor does its presence. All of it is stored before
 *  anything is sent; what a reload cuts short is done when the relay and the mailbox bind again. */
async function revoke(device) {
  const reason = (prompt('Why? lost, compromised, retired or policy (the §7.4 registry)', 'lost') || '').trim();
  if (!reason) return;
  if (!['lost', 'compromised', 'retired', 'policy'].includes(reason)) return alert('the reason must be lost, compromised, retired or policy');
  const at = Math.floor(now());
  const frame = revocation_frame(JSON.stringify(identity), engine.newId(), device, reason, now());
  // Impl (DSIP spec-gap 236): replaced whatever the reason. It MUST be for `lost` and `compromised`, SHOULD be for others
  identity = JSON.parse(replace_key_agreement(JSON.stringify(identity), { [device]: at }, now()));
  revoked.push({ device, reason, at, frame });
  devices = devices.filter((d) => d.device !== device);
  await store.set(key('identity'), identity);
  await store.set(key('revoked'), revoked);
  await store.set(key('devices'), devices);
  engine.ep.hold_revocation(frame);
  const told = !!relay?.bound;
  relay?.send(frame);
  if (messenger) await driveMailbox(messenger.revoke_device(frame, now()));   // M§12.4: the mailbox ends that device's binding too
  log(`→ delegation-revocation of ${short(device)} (${reason}) to the relay; held here`, '§7.4');
  notify(told ? `device ${short(device)} revoked: the relay ends its binding and refuses its next hello`
    : `device ${short(device)} is revoked here. The relay is not connected: it is told when it is, and refuses the device from then on`, true);
  renderDevices();
  await keyAgreementChanged();
}

/** The identity (stored already) has another key agreement key: the engine changes every presence key and the grants
 *  that carry them follow (P§12.5), our hint names the new key, and the messaging device passes it to this identity's
 *  other devices once the revoked ones have no leaf (M§12.4). Spec: §7.3 (2.0, spec-gap 236). */
async function keyAgreementChanged() {
  const text = JSON.stringify(identity);
  await engine.drive(engine.ep.set_key_agreement(text, now()));
  engine.ep.presence_change_sent();   // unless a grant was not sent: made again when our relay binds us
  await persist();
  sealing = engine.ep.presence_sealing();
  renderSealing();
  presenceDrain();   // the audiences' records, under their new tags
  log('the identity has a new key agreement key: presence keys changed, the grants that carry them follow', '§7.3 · P§12.5');
  if (identity.identity.startsWith('did:web:')) notify('Your identity has a new key: download your DID document and host it again (Settings).', true);
  publishReachability().catch(() => {});
  if (!messenger) return;
  await driveMailbox(messenger.set_key_agreement(text, now()));
  await removeRevoked();
}

/** M§12.4: every revoked device that still has a leaf in a group of ours is removed from it; the archive key and the
 *  key agreement key follow when the personal group is rid of it. */
async function removeRevoked() {
  const m = messenger;
  if (!m || !mailboxInfo) return;
  for (const d of m.devices_to_remove()) {
    if (m !== messenger) return;
    try { await driveMailbox(m.remove_device(d, now())); log(`removing the revoked device ${short(d)} from our groups`, 'M§12.4'); }
    catch (e) { log(`removing the revoked device ${short(d)}: ${e.message || e}; tried again when the mailbox binds us`, 'M§12.4'); }
  }
}

/** The identity takes the key agreement key its messaging device holds, which another device of ours passed on
 *  (`key_agreement_key`). When two devices revoked at the same time neither key accounts for both, and it is replaced
 *  once more. Also when the relay and the mailbox bind, for what a reload cut short; nothing is done when nothing
 *  changes. Spec: M§12.4 (2.0, spec-gap 251). */
async function takeKeyAgreement() {
  const theirs = messenger?.key_agreement();
  let next = identity;
  if (theirs) next = JSON.parse(adopt_key_agreement(JSON.stringify(next), theirs, ownDocument(), now()));
  if (key_agreement_due(JSON.stringify(next), now())) next = JSON.parse(replace_key_agreement(JSON.stringify(next), {}, now()));
  if (JSON.stringify(next.key_agreement) === JSON.stringify(identity.key_agreement)) return;
  identity = next;
  await store.set(key('identity'), identity);
  await keyAgreementChanged();
}
const keyAgreementNotTaken = (x) => log(`the key agreement key of another device: ${x.message || x}`, '§7.3');

async function setRecordKeeper(did) {
  settings.record_keeper = did || undefined;
  await saveSettings(); renderSettings();
  log(did ? `record-keeper: ${did}; a call record goes to it after every call (C§9)` : 'no record-keeper: no call records are sent', 'C§9');
  flushRecords();
}

async function saveSettings() { await store.set(key('settings'), settings); }

// ---------------------------------------------------------------- relay

function relayUrl() { return settings.relay || served.relay || `wss://${location.host}/dsip`; }

function connect() {
  relay?.close();
  renderRelay(`connecting to ${relayUrl()}…`, '');
  relay = new Relay(relayUrl(), engine.ep, {
    bound: (r) => {
      relayInfo = r;
      if (onBound) { const f = onBound; onBound = null; f(); }
      renderRelay(`relay ${short(r.did)}`, 'ok');
      $('relay-caps').textContent = `relay ${r.did}: ${JSON.stringify(r.capabilities)}`;
      log(`← hello        relay ${short(r.did)} bound (in_reply_to matched)`, '§13.2 · §20.5');
      ice = null; iceServers().catch(() => {});   // credentials are the relay's origin's: fetch them on each bind
      publishReachability();
      presenceBound(r.did);
      takeKeyAgreement().catch(keyAgreementNotTaken);   // a replacement a reload cut short
    },
    refused: (r) => { renderRelay(`relay hello refused: ${r.code}`, 'bad'); log(`✗ relay hello rejected: ${r.code} (anti-splicing)`, '§20.5'); },
    rejected: (code) => {
      const revokedHere = code === 'delegation-revoked';
      // a refusal of the key or the delegation is met again by every hello: the connection has stopped (relay.js)
      const final = FINAL_REJECTIONS.has(code);
      renderRelay(revokedHere ? 'this device was revoked: its delegation no longer verifies (§7.4)'
        : `relay refused our hello: ${code}${final ? ' (not reconnecting: this browser\'s key or delegation is not accepted)' : ''}`, 'bad');
      log(`✗ relay refused our hello: ${code}${revokedHere ? '; this device is revoked, not reconnecting' : final ? '; not reconnecting' : ''}`, '§13.2 · §7.4');
      if (revokedHere) notify('This device was revoked by your identity. If that was a mistake, enrol it again from the identity file (a new delegation).', true);
    },
    frame: (text) => engine.inbound(text),
    closed: () => {
      // P§7: a share ended while we are not bound is ended here only (§19.4); a replaced connection's close, coming
      // after the new one bound, leaves the authority the new one set
      if (!relay?.bound) engine.ep.presence_unbound();
      if (!relay.closedByUs && !relay.rejected) renderRelay('disconnected, reconnecting…', 'bad');
    },
    dropped: (f) => log(`✗ not connected: a ${JSON.parse(f).type || 'frame'} was not sent`),
  }, now);
  relay.connect();
}

// ---------------------------------------------------------------- presence (Presence Profile draft, P§3–P§5)

const presenceShown = new Map();   // contact DID → {state, token, source} (P§4), as the contact list shows it
const presenceSent = new Map();    // ids of our records → their audience (or null), to route the authority's refusal (P§3)
const presenceSubs = new Map();    // contact DID → {sub, relay, renewAt, retryAt}: our watch on it (§9.3)
const PRESENCE_SUB_S = 3600;       // §9.3: the presence event class's cap; renewed before it lapses
let presenceTimer = null;
let sealing = null;                // P§12: {sealed, audiences: {label: tag}, reason?} for this engine
let ownWatch = null;               // P§12.5: {sub, renewAt}: our watch on our own identity, when sealing

/** Send our signed presence record (or nothing) to our relay, the authority (P§3). */
function presenceSend(frame) {
  if (!frame || !relay?.bound) return;
  const p = payloadOf(frame);
  presenceSent.set(p.id, p.audience ?? null);
  if (presenceSent.size > 32) presenceSent.delete(presenceSent.keys().next().value);
  relay.send(frame);
  const audience = p.audience ? engine.ep.presence_audience_label(p.audience) : null;
  const what = p.kid ? `sealed under ${p.kid}` : p.state;   // P§12.2: the relay cannot read a sealed one
  log(`→ presence     ${what}${audience ? ` for audience ${audience}` : ''} seq ${p.seq} for ${p.expires_at - p.issued_at} s to our relay`, p.kid ? 'P§3 · P§12.2' : p.audience ? 'P§3 · P§6' : 'P§3');
}

/** Every record due now: one per audience at most (P§6, P§8). */
function presenceDrain() {
  for (let i = 0, f; i < 16 && (f = engine.ep.presence_tick(now())); i++) presenceSend(f);
}

/** Bound to our relay: our record goes to it, and every contact is watched (again). */
function presenceBound(authority) {
  presenceSend(engine.ep.presence_bound(authority, now()));
  // §12.9 (2.0, spec-gap 235): the grants this device withdrew are withdrawn at this relay too, whatever it held before
  for (const f of engine.ep.grant_revocations_again(now())) relay.send(f);
  // P§12.5 (2.0, spec-gap 236): a change of the presence keys whose grants did not all go out is made again
  if (engine.ep.presence_change_unsent()) {
    engine.drive(engine.ep.repeat_presence_change(now())).then(() => { engine.ep.presence_change_sent(); persist(); })
      .catch((e) => log(`presence keys: ${e.message || e}`, 'P§12.5'));
  }
  for (const s of presenceSubs.values()) if (s.relay === relay) s.renewAt = 0;
  ownWatch = null;   // P§12.5: our own watch, at our relay, opened again
  clearInterval(presenceTimer);
  presenceTimer = setInterval(presenceTick, 1000);
  presenceTick();
}

/** The user picked a state (`null`: automatic, no record; the last one lapses at its expires_at). */
function presenceSet(state) {
  presenceSend(engine.ep.presence_set(state, now()));
  if (!state) log('presence automatic: no record sent; your relay says available while you are bound', '§9.3');
}

function presenceRefused(reason, retryAfter, audience) {
  log(`✗ our presence record${audience ? ` for audience ${audience}` : ''} was refused: ${reason}${retryAfter ? `, retry after ${retryAfter} s` : ''}`, 'P§9');
  engine.ep.presence_refused(reason, retryAfter ?? undefined, now(), audience ?? undefined);
}

/** The user set an audience's state (`null` removes the audience: its record lapses at its expires_at). P§6. */
async function audienceSet(name, state) {
  // P§12.6: sealing holds the audiences named when the engine started; a new one starts it again, sealed too
  const again = state && sealing?.sealed && !(name in (sealing.audiences || {}));
  if (again && !mayReload()) return;
  const all = { ...(settings.presence_audiences || {}) };
  if (state) all[name] = state; else delete all[name];
  settings.presence_audiences = all;
  await saveSettings();
  if (again) { location.reload(); return; }
  presenceSend(engine.ep.presence_set_for(name, state || null, now()));
  if (!state) log(`presence audience ${name} removed: no more records for it; the last lapses at its expires_at`, 'P§6');
  renderAudiences();
  shownRequests = null; renderRequests();   // the Grant choices list the audiences
}

const PRESENCE_LABELS = { available: 'available', busy: 'busy', away: 'away', dnd: 'do not disturb', offline: 'invisible' };

function renderAudiences() {
  const ul = $('audience-list');
  const all = Object.entries(settings.presence_audiences || {});
  ul.innerHTML = all.length ? '' : '<li class="muted small">none: everyone you grant presence sees the same record</li>';
  for (const [name, state] of all) {
    const li = document.createElement('li');
    li.dataset.audience = name;
    li.innerHTML = '<span class="name"></span> <select></select> <button>Remove</button>';
    li.querySelector('.name').textContent = name;
    const sel = li.querySelector('select');
    for (const [v, label] of Object.entries(PRESENCE_LABELS)) sel.append(new Option(label, v, false, v === state));
    sel.onchange = () => audienceSet(name, sel.value);
    li.querySelector('button').onclick = () => audienceSet(name, null);
    ul.append(li);
  }
}

/** Once a second: our record's refresh, watches to open or renew, and records that expired since (P§4). */
function presenceTick() {
  presenceDrain();
  const t = now();
  if (sealing?.sealed && relay?.bound && relayInfo?.did && (!ownWatch || t >= ownWatch.renewAt)) presenceWatchOwn();
  for (const c of contacts) {
    const s = presenceSubs.get(c.did);
    // a contact's relay that dropped us forgot the subscription: watched again once it binds us again
    if (s?.relay && s.relay !== relay) { if (!s.relay.bound) s.down = true; else if (s.down) { s.down = false; s.renewAt = t; } }
    if (!s || (s.renewAt && t >= s.renewAt) || (s.retryAt && t >= s.retryAt)) presenceWatch(c.did);
  }
  for (const did of presenceSubs.keys()) if (!contacts.some((c) => c.did === did)) presenceSubs.delete(did);
  presenceRefresh(engine.ep.presence_all(now()));
}

/** Watch a contact's presence: subscribe at the relay that answers for it, ours or, when its hint names another,
 *  that one over the connection we keep there (§8.1: hint-sourced, not authoritative).
 *  Spec: §9.3 (spec-gap 143): we bind at their relay to subscribe there, and that binding makes this device
 *  reachable there too. Their records are verified here whatever relay carries them (§9.4, P§3). */
async function presenceWatch(did) {
  const pending = { renewAt: 0, retryAt: now() + 60 };   // until it is answered, not asked again for a minute
  presenceSubs.set(did, pending);
  let r = relay;
  const hint = await discover(did).catch(() => null);
  if (hint?.uri && hint.uri !== relayUrl()) r = (await peerRelay(hint.uri, 'presence')) || relay;
  if (!r?.bound) return;
  const authority = r === relay ? relayInfo?.did : r.did;
  if (!authority) return;
  const out = engine.ep.presence_subscribe(did, authority, PRESENCE_SUB_S, now());
  Object.assign(pending, { sub: out.subscription, relay: r, renewAt: now() + PRESENCE_SUB_S - 300, retryAt: 0 });
  r.send(out.frame);
  log(`→ subscribe    presence of ${short(did)} at ${r === relay ? 'our relay' : r.url} for ${PRESENCE_SUB_S} s${out.grants ? `, presenting ${out.grants} grant(s) of theirs` : ', no grant of theirs to present'}`, '§9.3 · P§6');
}

/** P§12.5: a sealing device watches its own identity at our relay (P§6 rule 1 admits it) to learn its siblings' epochs. */
function presenceWatchOwn() {
  const out = engine.ep.presence_subscribe(identity.identity, relayInfo.did, PRESENCE_SUB_S, now());
  ownWatch = { sub: out.subscription, renewAt: now() + PRESENCE_SUB_S - 300 };
  relay.send(out.frame);
  log(`→ subscribe    our own identity at our relay, sealed records too: a sibling's epoch is ours`, '§9.3 · P§12.5');
}

function presenceSubFor(sub) { return [...presenceSubs.entries()].find(([, s]) => s.sub === sub)?.[0]; }

/** The authority answered `reject policy.blocked`: uniform for a target it does not know or will not show (§9.3);
 *  tried again in a minute (the contact may bind there by then). */
function presenceBlocked(sub) {
  engine.ep.presence_rejected(sub);
  if (sub === ownWatch?.sub) { ownWatch.renewAt = now() + 60; log('our own presence watch was refused; trying again later', 'P§6 · P§12.5'); return; }
  const did = presenceSubFor(sub);
  const s = presenceSubs.get(did);
  if (s) Object.assign(s, { renewAt: 0, retryAt: now() + 60 });
  presenceForget(did);
  log(`presence of ${short(did)}: not available from that relay (§9.3: unknown and not allowed look the same; P§6: private unless they granted us); trying again later`, '§9.3 · P§6');
}

/** Nothing shown for a contact we may no longer watch (refused, or a share ended, P§7). */
function presenceForget(did) {
  if (!presenceShown.delete(did)) return;
  const li = [...$('contact-list').children].find((x) => x.dataset.did === did);
  if (li) renderPresence(li.querySelector('.presence'), null);
}

/** A presence notify: the wasm verifies each record and combines them (P§3, P§4). */
async function presenceNotified(p) {
  let out;
  try { out = engine.ep.presence_notify(p, now()); } catch (e) { return log(`✗ presence notify: ${e.message || e}`, 'P§12'); }
  if (!out) return;
  const v = out;
  if ('own' in v) {
    // P§12.5: our own watch; a sibling's higher epoch becomes ours, and the grants carrying it follow
    if (v.terminated) ownWatch = null;
    await engine.drive(v.events);
    return;
  }
  const unread = v.unreadable?.length ? `; ${v.unreadable.length} sealed record(s) not readable: no key for them (P§12.4)` : '';
  log(`◇ presence     ${short(v.target)}: ${v.state}${v.token !== v.state ? ` (${v.token})` : ''}, ${v.source === 'record' ? `from ${v.records - (v.unreadable?.length || 0)} signed record(s)` : v.source === 'assertion' ? "the relay's claim" : 'nothing bound'}${unread}`, v.unreadable?.length ? 'P§4 · P§12.4' : 'P§4');
  if (v.terminated) {
    const s = presenceSubs.get(v.target);
    if (s) Object.assign(s, { renewAt: now() });
    // P§7: the grant that admitted us ended or was revoked; nothing more is shown unless a renewal is admitted
    if (p.reason === 'policy.terminated') { log(`presence of ${short(v.target)}: they stopped sharing it with us`, 'P§7'); presenceForget(v.target); return; }
  }
  presenceRefresh([v]);
}

function presenceRefresh(list) {
  for (const v of list) {
    if (!v?.target) continue;
    const shown = { state: v.state, token: v.token, source: v.source, unreadable: v.unreadable?.length || 0 };
    if (JSON.stringify(presenceShown.get(v.target)) === JSON.stringify(shown)) continue;
    presenceShown.set(v.target, shown);
    const li = [...$('contact-list').children].find((x) => x.dataset.did === v.target);
    if (li) renderPresence(li.querySelector('.presence'), shown);
  }
}

/** P§4: the combined state; an unknown token is shown raw beside its fallback (P§5); the relay's own assertion is
 *  rendered as its claim (§9.3). */
function renderPresence(el, v) {
  if (!v) { el.textContent = ''; return; }
  const label = { available: 'available', busy: 'busy', away: 'away', dnd: 'do not disturb', offline: 'offline', reachable: 'reachable' }[v.state] || v.state;
  const text = v.source === 'assertion' ? `${label} (relay says)` : v.token !== v.state ? `${label} (${v.token})` : label;
  // P§12.4: a sealed record we hold no key for is neither shown nor guessed; we say that we hold one
  el.textContent = v.unreadable && v.source !== 'record' ? `${v.source === 'none' ? '' : `${text} · `}presence not readable` : text;
  el.className = `presence ${v.state}${v.source === 'assertion' ? ' claim' : ''}${v.unreadable ? ' unreadable' : ''}`;
  el.title = (v.state === 'reachable' ? 'their app is closed or asleep, and a call can still ring (P§13)' : v.source === 'record' ? 'from a record their device signed (P§4)' : v.source === 'assertion' ? 'their relay says they are bound; no device of theirs has said more (§9.3)' : 'no record and nothing bound')
    + (v.unreadable ? `; ${v.unreadable} sealed record(s) we hold no key for: a grant of theirs carrying keys opens them (P§12.3, P§12.4)` : '');
}

// ---------------------------------------------------------------- boot

/** §7.4 "Lifetime" (spec-gap 231): `optional` while people on a client from before the rule are written to and called:
 *  their devices' delegations last a year. The operator's `delegation_lifetime`, or the rule. */
const delegationLifetime = () => (setting('delegation_lifetime') === 'optional' ? 'optional' : 'required');

async function startEngine() {
  // Impl: one call at a time in this client; a second invite is declined user.busy (§15) by the call glue
  // P§12: sealing presence is fixed for the engine's life: `main` and every audience named now (one added reloads)
  engine = new Engine(Endpoint, identity, { first_contact_required: !!settings.first_contact_required, one_call: true,
    recording: settings.recording_accept || 'ask', grant_claims: setting('grant_claims') || 'presented',   // §19.4, spec-gap 242
    delegation_lifetime: delegationLifetime(),
    seal_presence: !!settings.seal_presence, presence_audiences: Object.keys(settings.presence_audiences || {}) }, now);
  sealing = engine.ep.presence_sealing();
  renderSealing();
  engine.loadContactsFile(await store.get(key('engine.contacts')));
  peerKeys = (await store.get(key('peer-keys'))) || {};
  for (const p of Object.values(peerKeys)) holdPeerKeys(p);   // §7.2: an engine starts holding no one's key record
  engine.ep.presence_set(settings.presence || null, now());   // P§3: sent once our relay binds us
  for (const [a, st] of Object.entries(settings.presence_audiences || {})) engine.ep.presence_set_for(a, st, now());   // P§6
  for (const r of revoked) engine.ep.hold_revocation(r.frame);   // §7.4: revocations this identity issued apply here too
  for (const d of Object.values(documents)) engine.ep.add_document(d);   // §8.1: documents held
  engine.on = {
    send: (frame, meta) => {
      // a session placed through the peer's own relay stays there, an introduction through the relay their hint
      // named (keyed by their DID); everything else goes through ours
      const via = callRelays.get(meta.session) || callRelays.get(meta.to);
      const p = payloadOf(frame);
      (via || relay).send(frame, () => { if (meta.type === 'grant') engine.ep.grant_sent(p.id); });   // §19.4: the next grant to them follows this one
      // P§7, P§12.5: the engine revokes a share's grants at our relay, the authority, before what changes it
      if (meta.type === 'grant-revocation') log(`→ grant-revocation of our grant …${p.grant.slice(-8)} to ${short(p.grantee)} to our relay`, 'P§7 · §19.4');
      else log(`→ ${meta.type.padEnd(12)} to ${short(meta.to)}${via ? ` via ${via.url}` : ''}${p.sealed ? ' · sealed (§10.4)' : ''}${p.presence_keys ? ' · with presence keys (P§12.3)' : ''}`, '§12.4');
      if (meta.type === 'reject' && payloadOf(frame).reason === 'policy.first-contact-required') log(`refused a call from ${short(meta.to)} without ringing: first contact required`, '§19.4');
    },
    frame: legFrame,
    received: onReceived,
    emission: onEmission,
    call: onCall,
    mediaRequest: onMediaRequest,
    bodies: (b) => { log(`the bodies of this call are ${b.sealed ? 'sealed' : 'NOT sealed: the relays on the way can read them'}`, '§10.4'); renderCall(); },
    resolve: (did) => { resolveDid(did); },   // not awaited: the held frame waits, nothing else does
    rejected: (code, detail) => log(`✗ inbound rejected: ${code} ${detail || ''}`, '§10.2'),
    changed: () => { persist(); renderContacts(); renderCall(); renderLinks(); giveHeldGrants(); legsChanged(); },
  };
  engine.startTimers();
  connect();
  startMessaging();
}

// ---------------------------------------------------------------- messaging (stage 6)

/** Grants held from others as `{identity: compact}` (§19.4: the grantee holds the signed grant; presented at M§14.2). */
function heldGrantFrames() {
  const file = JSON.parse(engine.contactsFile());
  /** @type {Record<string, string>} */
  const out = {};
  for (const [id, g] of Object.entries(file.grants_held || {})) if (file.grant_frames?.[id]) out[g.identity] = file.grant_frames[id];
  return out;
}

/** Hand the messaging device the grants the calling engine holds: one from each identity to present (M§14.2), and all of
 *  them, for it to list at our mailbox (M§5.7 `grants_held`, spec-gap 241); and those we withdrew, which our mailbox is
 *  to refuse (`revoked_grants`). */
function giveHeldGrants() {
  if (!messenger) return;
  messenger.set_grants(heldGrantFrames());
  const file = JSON.parse(engine.contactsFile());
  messenger.note_grants(Object.entries(file.grants_held || {}).filter(([id]) => file.grant_frames?.[id])
    .map(([id, g]) => /** @type {[string, string]} */ ([g.identity, file.grant_frames[id]])));
  messenger.note_revoked_grants(Object.entries(file.grant_revocations || {})
    .map(([id, g]) => /** @type {[string, number]} */ ([id, g.valid_until])));
  // whom our user has dealt with: those we granted, those we introduced ourselves to, and those who answered (what this
  // engine holds came over the relay, which passes on only an answer). A grant of theirs that came unasked is listed too
  // (M§5.7, spec-gap 240)
  messenger.dealt_with([...new Set([...Object.values(file.grants_issued || {}), ...Object.values(file.grants_held || {})]
    .map((g) => g.identity).concat(Object.values(file.pending_sent || {})))]);
}

/** Start (or restart) the messaging device: a `Messenger` on this identity's mailbox (M§4.2), bound with our hello
 *  (M§4.3); its state is restored from storage and stored at every step, before the step's frames go (spec-gap 44). */
let messagingStart = null;   // a restart asked for twice in quick succession (relay and mailbox settings) starts once
function startMessaging() {
  clearTimeout(messagingStart);
  messagingStart = setTimeout(() => { messagingStart = null; startMessagingNow().catch((e) => {
    log(`messaging: ${e.message || e}`, 'M§4');
    if (e instanceof Unreadable) pageNote(`Messages are off: what this browser keeps of them cannot be read (${e.message}). Nothing was changed or replaced.`);
  }); }, 50);
}

async function startMessagingNow() {
  mailboxConn?.close(); mailboxConn = null; mailboxInfo = null; messenger = null;
  const mb = mailboxOf();
  renderMessages();
  if (!mb) return;
  // M§4.3: the delegation must carry dsip.messaging; an identity made before stage 6 is re-delegated here when its
  // identity key is on this device
  const saved = await store.get(key('messenger'));
  try {
    let m = new Messenger(JSON.stringify(identity), mb.did, mb.uri, saved ? JSON.stringify(saved) : undefined, now());
    m.set_delegation_lifetime(delegationLifetime());
    if (!m.delegation_ok()) {
      if (!storageKept) { log('messaging needs a delegation with dsip.messaging, and the page loaded again: this window keeps nothing', 'M§4.3'); renderMessages(); return; }
      if (!identity.controller_seed_hex) { log('messaging needs a delegation with dsip.messaging (M§4.3): enrol this device again from the identity file', 'M§4.3'); renderMessages(); return; }
      identity = JSON.parse(redelegate(JSON.stringify(identity), now()));
      await store.set(key('identity'), identity);
      log('delegation re-issued with dsip.messaging (M§4.3, §7.4): reloading', 'M§4.3');
      location.reload();
      return;
    }
    m.set_read_disclosed(!!settings.read_disclosed, now());
    if (settings.hub_timeout_s) m.set_hub_timeout(settings.hub_timeout_s);   // M§9.4: the device's own threshold
    if (settings.gap_timeout_s) m.set_gap_timeout(settings.gap_timeout_s);   // M§6.5: RECOMMENDED 300 s
    m.set_revocations(revoked.map((r) => r.frame).filter((f) => !!f));   // §7.4: every hello to the mailbox presents them
    messenger = m;
  } catch (e) { log(`messaging not started: ${e.message || e}`, 'M§4'); renderMessages(); return; }
  takeDelegation().catch(delegationNotTaken);   // M§12.3: one a reload kept from the identity
  giveHeldGrants();
  clearInterval(messagingTick);
  messagingTick = setInterval(() => { if (messenger !== m) return;
    const out = mailboxInfo ? m.tick(now()) : m.take_kept_renewals(now());   // M§12.3: a kept renewal is taken unbound too
    if (mailboxInfo || out.length) driveMailbox(out).catch(() => {}); }, 5000);
  for (const d of Object.values(documents)) messenger.add_document(d);
  for (const p of Object.values(peerKeys)) holdPeerKeysForMessaging(p);   // §7.2: a messenger starts holding no one's key record
  // Every callback belongs to this connection: a restart replaces `mailboxConn`, and the old socket's late close or
  // frame must not touch the state of the new one.
  const m = messenger;
  let conn = null;
  const mine = () => mailboxConn === conn && messenger === m;
  conn = new Relay(mb.uri, m, {
    bound: async (r) => {
      if (!mine()) return;
      if (r.did !== mb.did) {   // M§4.2: the mailbox's hello must be signed under the DID the entry names
        log(`✗ mailbox at ${mb.uri} is ${short(r.did)}, not ${short(mb.did)}: not used`, 'M§4.2');
        conn.close(); renderMessages(); return;
      }
      mailboxInfo = r;
      // M§6.4: with the blob endpoint said, a group too large to inline its ratchet tree can be committed to from here
      messenger.set_blob_endpoint(blobEndpoint() ?? undefined);
      const caps = /** @type {{ mailbox?: { hub?: boolean, modes?: string[] } } | undefined} */ (r.capabilities);
      log(`← hello        mailbox ${short(r.did)} bound us (in_reply_to matched); ${caps?.mailbox?.hub ? 'a hub' : 'no hub'}, modes ${(caps?.mailbox?.modes || []).join('/')}`, 'M§4.3 · §20.5');
      await driveMailbox(messenger.mailbox_hello(r.capabilities, now()));  // M§4.3: whether a release of this identity waits there
      if (!mine() || !messenger) return;
      await driveMailbox(messenger.on_bound(now()));                      // pending items again, then sync live (M§9.3, M§5.4)
      if (!mine() || !messenger) return;                                   // messaging restarted meanwhile (another mailbox chosen)
      await driveMailbox([messenger.key_packages_frame(2, now())]);        // M§5.5: fresh KeyPackages on every bind
      if (!mine() || !messenger) return;
      if (messenger.is_recorder()) log('this device is a recorder: it never joins its identity\'s personal group (C§5)', 'C§5');
      else if (!messenger.personal()) {
        // M§7.1: the identity's first messaging device creates the personal group; a device that knows of siblings
        // (the identity file it was enrolled from listed them) waits to be added by one of them (M§12.3)
        const siblings = devices.filter((d) => d.device !== identity.device);
        if (!siblings.length) { try { await driveMailbox(messenger.create_personal(now())); log('creating the personal group at the mailbox', 'M§7.1'); } catch (e) { log(`personal group: ${e.message || e}`, 'M§7.1'); } if (!mine() || !messenger) return; }
        else {
          log(`waiting for another device of this identity (${siblings.map((d) => short(d.device)).join(', ')}) to add this one to the personal group (M§12.3); joining by external commit in ${EXTERNAL_JOIN_WAIT_S} s if none does (M§6.8)`, 'M§12.3');
          clearTimeout(externalJoinTimer);
          externalJoinTimer = setTimeout(() => { if (mine() && !messenger.personal()) joinAvailable(); }, EXTERNAL_JOIN_WAIT_S * 1000);
        }
      }
      await takeKeyAgreement().catch(keyAgreementNotTaken);                // M§12.4: a key taken here that a reload kept from the identity
      if (!mine() || !messenger) return;
      await removeRevoked();                                               // M§12.4: a removal cut short, or refused
      if (!mine() || !messenger) return;
      publishReachability();                                               // the hint now names the mailbox too (M§4.2)
      flushRecords();                                                      // C§9: records held while the conversation did not exist
      renderMessages();
      reconcileDevices();                                                  // M§12.3: siblings this browser knows of join the groups
    },
    again: async (r) => { if (mine()) { mailboxInfo = r; await driveMailbox(m.mailbox_hello(r.capabilities, now())); } },
    refused: (x) => { if (mine()) log(`✗ mailbox hello rejected: ${x.code}`, '§20.5'); },
    rejected: (code) => { if (mine()) { log(`✗ mailbox refused our hello: ${code}${FINAL_REJECTIONS.has(code) ? '; not reconnecting' : ''}`, 'M§4.3'); renderMessages(); } },
    frame: async (text) => { if (mine()) await driveMailbox(m.inbound(text, now())); },
    closed: (was) => { if (was && mine()) { mailboxInfo = null;
      if (m.release_due(now())) {   // M§4.1: the release took effect; binding and syncing again would enrol this identity anew
        conn.close(); log(`mailbox ${mb.uri} released this identity: not reconnecting`, 'M§4.1'); renderMessages(); return;
      }
      log(`mailbox ${mb.uri} dropped the connection; reconnecting`, '§13.2'); renderMessages(); } },
    dropped: (f) => { if (mine()) log(`✗ mailbox not connected: a ${payloadOf(f).type || 'frame'} was not sent`); },
  }, now);
  mailboxConn = conn;
  conn.connect();
  log(`messaging: mailbox ${mb.uri} (${short(mb.did)})`, 'M§4.2');
}

/** Ask our mailbox to release this identity, or cancel the release that waits (M§4.1, M§5.7; 2.0, spec-gap 237). Hello is
 *  said again after it: only the mailbox's hello says whether a release waits, and until when. */
async function mailboxRelease(ask) {
  if (!messenger || !mailboxInfo) return notify('the mailbox is not connected');
  await driveMailbox([ask ? messenger.release(now()) : messenger.cancel_release(now())]);
  mailboxConn?.helloAgain();
}

/** Act on what the Messenger returned (its emissions, or frames): store its state (MLS and delivery state together,
 *  spec-gap 44), then send the frames to the mailbox, and log and render the events. Resolves once that is done.
 *
 *  Impl: the state is stored before anything the Messenger made from it is sent. A page that goes away between the
 *  two comes back holding what it had sent: an MLS state one message behind what left would encrypt the next message
 *  under a ratchet generation already used, and its receivers drop that. So the frames wait for the write, and the
 *  calls are served one at a time, in the order they were made: a caller's frames go out in the order it made them,
 *  and after those of every call made before it. A write is of the Messenger's state when its turn comes, never of
 *  an earlier one, so storage never goes back. A Messenger stopped while a call waited (messaging restarted, or the
 *  device became a recorder) is not stored over its successor, and neither its frames nor its events are acted on.
 *  A page that goes away after the write and before the send holds a deposit its mailbox never saw: the next
 *  binding sends what is pending again (M§9.3). */
function driveMailbox(list) {
  const m = messenger;
  const step = messengerQueue.then(() => driveNow(m, list));
  messengerQueue = step.catch(() => {});
  return step;
}

/** Store the state of the Messenger `m`, if it is still the one running: whether it is. Every write of the
 *  Messenger's state is made here, from the queue, one at a time. */
async function storeMessenger(m) {
  if (m !== messenger) return false;
  if (m) await store.set(key('messenger'), JSON.parse(m.save()));
  return m === messenger;
}

/** One step of [`driveMailbox`], at its turn. */
async function driveNow(m, list) {
  if (!(await storeMessenger(m))) return;
  // M§6.4: a ratchet tree goes up before the deposit that names it; a deposit whose tree did not go up is not sent.
  // What the uploads changed (a tree that went up, a commit discarded because its tree did not) is stored before
  // the deposits go
  let trees = { skip: new Set(), events: [] };
  if (m?.tree_uploads().length) {
    trees = await uploadTrees();
    if (!(await storeMessenger(m))) return;   // stopped while a tree went up: its deposits are not sent
  }
  const unsent = (frame) => trees.skip.has(payloadOf(frame).id);
  list = [...list, ...trees.events];
  for (const e of list) {
    if (typeof e === 'string' ? unsent(e) : e.send && unsent(e.send)) continue;
    if (typeof e === 'string') { mailboxConn.send(e); log(`→ ${payloadOf(e).type?.padEnd(12)} to mailbox${payloadOf(e).class ? ` (${payloadOf(e).class})` : ''}`, 'M§5'); continue; }
    if (e.send === '') continue;   // M§9.4: queued behind an unreachable hub, or kept for a successor
    if (e.send) { mailboxConn.send(e.send); const p = payloadOf(e.send); log(`→ ${(p.type || '').padEnd(12)} to ${p.to === mailboxOf()?.did ? 'mailbox' : 'hub ' + short(p.to)}${p.class ? ` (${p.class})` : ''}`, 'M§5'); }
    else if (e.sync) { const f = messenger.sync_frame(false, now()); mailboxConn.send(f); log('→ sync         after a refused deposit (M§6.5 spec-gap 58; M§7.4 a group that moved)', 'M§6.5'); }
    else if (e.ui) onMessagingUi(e);
    else if (e.refused) { log(`✗ refused: ${e.refused}`, 'M§16'); notify(`Messaging: ${e.refused}`, true); }
    else if (e.error?.startsWith('mailbox.not-served')) {
      // M§4.1 (spec-gap 130): the mailbox enrols no more identities; nothing here will be kept until one has room
      log(`✗ the mailbox does not serve this identity: it has no room for another one (mailbox.not-served)`, 'M§4.1');
      notify('Messaging: this mailbox has no room for your identity. Choose another mailbox in Settings.', true);
    } else if (e.error) log(`✗ messaging error: ${e.error}`, 'M§5');
    else if (e.rejected) log(`✗ mailbox frame rejected: ${e.rejected.code}${e.rejected.reason ? ' ' + e.rejected.reason : ''}`, '§10.2');
    else if (e.drop) log(`· mailbox: ${e.drop}`);
    else if (e.successor_due) successorDue(e.successor_due);
    for (let i = waiters.length - 1; i >= 0; i--) if (waiters[i].pred(e)) waiters.splice(i, 1)[0].resolve(e);
  }
  // M§6.4: a welcome or a GroupInfo that named its ratchet tree waits for it
  if (m && m === messenger) for (const f of m.tree_fetches()) if (!treeFetching.has(f.sha256)) fetchTree(f);
  // M§6.2 (spec-gap 269): what a member's DID document is needed for waits for it
  if (m && m === messenger) for (const did of m.documents_wanted()) if (!memberDocuments.has(did)) fetchMemberDocument(did);
  renderMessages();
}

/** Join one group [`joinAvailable`] listed by external commit (M§6.8): whether it was joined. A GroupInfo that fails
 *  the check made before the join is refused (`join_refused`), nothing is joined, and the user is told. */
async function joinGroup(g) {
  try {
    const p = awaitEmission((e) => ((e.ui === 'joined' || e.ui === 'join_refused') && e.group === g.group) || (e.refused && e.refused.includes(g.group)), 30000);
    await driveMailbox(messenger.external_join(g.group, now()));
    const r = await p;
    if (r.ui === 'joined') return true;
    log(`external join of ${short(g.group)} refused: ${r.code || r.refused}`, 'M§6.8');
  } catch (e) { log(`external join of ${short(g.group)}: ${e.message || e}`, 'M§6.8'); }
  return false;
}

/** Upload the ratchet trees the Messenger's last deposits name (M§6.4, M§5.6; 2.0, spec-gap 209): a Welcome or a
 *  GroupInfo that would pass MAX_MLS_BYTES with its tree inline leaves it out, and the tree goes to our mailbox as a
 *  blob, not encrypted, before the deposit is sent. Returns the ids of the deposits whose tree did not go up, which
 *  are not sent, and what the Messenger made of each failure. */
async function uploadTrees() {
  const skip = new Set();
  const events = [];
  const m = messenger;
  if (!m) return { skip, events };
  for (const u of m.tree_uploads()) {
    try {
      const auth = m.blob_put(u.sha256, u.size, now());
      const r = await fetch(u.uri, { method: 'PUT', headers: { Authorization: `DSIP ${auth}`, 'Content-Type': 'application/octet-stream' }, body: b64u.decode(u.tree) });
      const answer = payloadOf(await r.text());
      if (!(r.status === 200 || r.status === 201) || answer.type !== 'accepted') throw new Error(`${r.status} ${answer.reason || ''}`);
      m.tree_uploaded(u.sha256);
      log(`ratchet tree ${u.sha256.slice(0, 12)}… (${u.size} B) uploaded to ${u.uri}: ${r.status}${answer.duplicate ? ' (already held)' : ''}`, 'M§6.4');
    } catch (e) {
      for (const id of u.deposits) skip.add(id);
      events.push(...m.tree_upload_failed(u.sha256, e.message || String(e), now()));
      log(`✗ ratchet tree ${u.sha256.slice(0, 12)}… not uploaded (${e.message || e}): its deposit is not sent`, 'M§6.4');
    }
  }
  return { skip, events };
}

const memberDocuments = new Set();               // the identities whose DID documents are being fetched for the Messenger

/** Fetch the DID document of a member the Messenger keeps items for (M§6.2; 2.0, spec-gap 269), and hand it in. While it
 *  cannot be had it is asked for again, for as long as the Messenger lists it: the Messenger ends the wait. */
async function fetchMemberDocument(did, attempt = 1) {
  const m = messenger;
  memberDocuments.add(did);
  let doc = documents[did];
  if (!doc) {
    const url = didWebUrl(did);
    try {
      const r = await otherDocuments.take(new URL(url).host, () => ask(url, { max: DOCUMENT_MAX_BYTES, seconds: DOCUMENT_S, publicOnly: true }));
      const read = r.status === 200 ? JSON.parse(r.text()) : null;
      if (read?.id === did) doc = read;
      log(doc ? `resolved ${did}, a member, from ${url}` : `could not resolve ${did}, a member, from ${url}: HTTP ${r.status}`, '§8.4');
    } catch (e) { log(`could not resolve ${did}, a member, from ${url}: ${e.message || e}`, '§8.4'); }
  }
  if (m !== messenger) { memberDocuments.delete(did); return; }
  if (doc) {
    memberDocuments.delete(did);
    m.add_document(doc);
    return driveMailbox(m.tick(now()));
  }
  setTimeout(() => {
    if (m === messenger && m.documents_wanted().includes(did)) fetchMemberDocument(did, attempt + 1); else memberDocuments.delete(did);
  }, m.blob_retry_delay_s(attempt) * 1000);
}

const treeFetching = new Set();                  // SHA-256 of the ratchet trees being fetched

/** Fetch a ratchet tree a welcome or a GroupInfo named (M§6.4): the Messenger checks its SHA-256 and size before MLS
 *  sees it. A source with nothing to serve is tried again as a content blob's is (M§8.4, spec-gap 106).
 *  Impl: the item's `uri` is the committer's mailbox until ours has its copy (spec-gap 210), and without the tree there is
 *  no conversation to ask the person in: it is fetched from there, if that is a public host or one in use already. */
async function fetchTree(f, attempt = 1) {
  const m = messenger;
  treeFetching.add(f.sha256);
  let tried;
  try {
    const r = await ask(f.uri, { max: Math.min(f.size || BLOB_MAX_BYTES, BLOB_MAX_BYTES), seconds: BLOB_S, publicOnly: !mailboxOrigins().includes(originOf(f.uri)) });
    if (r.status === 200) {
      const bytes = r.bytes;
      treeFetching.delete(f.sha256);
      if (m !== messenger) return;
      log(`ratchet tree of ${short(f.group)} fetched from ${f.uri} (${bytes.byteLength} B)`, 'M§6.4');
      return driveMailbox(m.tree_fetched(f.sha256, b64u.encode(bytes), now()));
    }
    tried = m.blob_tried(f.uri, r.status, '');
    log(`ratchet tree source ${f.uri}: ${r.status}`, 'M§6.4');
  } catch (e) { tried = m.blob_tried(f.uri, answeredOther(e) ? 200 : 0, ''); log(`ratchet tree source ${f.uri}: ${e.message}`, 'M§6.4'); }
  if (m !== messenger) { treeFetching.delete(f.sha256); return; }
  const d = m.blob_fetch_decision({ blob: { sha256: f.sha256, size: f.size } }, [tried], attempt);
  if (d.action === 'retry') {
    const delay = m.blob_retry_delay_s(attempt) * 1000;
    log(`ratchet tree of ${short(f.group)}: nothing served yet, trying again in ${delay / 1000} s (attempt ${attempt})`, 'spec-gap 106');
    setTimeout(() => { if (m === messenger) fetchTree(f, attempt + 1); else treeFetching.delete(f.sha256); }, delay);
  } else {
    treeFetching.delete(f.sha256);
    log(`ratchet tree of ${short(f.group)} given up: the welcome that named it cannot be used`, 'M§6.4');
    return driveMailbox(m.tree_unavailable(f.sha256, 'unavailable', now()));
  }
}

function onMessagingUi(e) {
  const sec = { joined: 'M§6.6', committed: 'M§6.5', personal: 'M§7.1', message: 'M§8.1', sent: 'M§9.2', receipt: 'M§10.2', receipt_sent: 'M§10.2', epoch: 'M§7.3', removed: 'M§7.3',
    key_packages_uploaded: 'M§5.5', archive_key: 'M§12.1', archive_key_created: 'M§12.1', granted: 'M§14.1', request: 'M§14.1', duplicate: 'M§8.5', self: 'spec-gap 47', hold: 'M§6.5', released: 'M§6.5', conflict: 'M§6.5',
    archive: 'M§12.2', archived: 'M§12.2', archive_held: 'M§12.3', history: 'M§12.3', history_receipt: 'M§12.2', history_applied: 'M§12.2', read_private_kept: 'M§10.5',
    call_record: 'C§9', recording: 'C§5', recorder_content: 'C§5', repropose: 'M§6.5', recording_accepted: 'C§5', receipt_withheld: 'C§5', left: 'M§7.3', leave_proposed: 'M§7.3', leave_committing: 'M§7.3', leave_proposals: 'M§7.3', leave_proposal_refused: 'M§7.3', hub_down: 'M§9.4', hub_retry: 'M§9.4', hub_back: 'M§9.4', handed_over: 'M§9.4', successor: 'M§7.5', successor_vouched: 'M§7.5', successor_declined: 'M§7.5', successor_left: 'M§7.5', hub_moved: 'M§7.4', moved_check: 'M§7.4', hub_arriving: 'M§7.4', hub_arrival_expired: 'M§7.4',
    gap_timeout: 'M§6.5', unprocessable: 'spec-gap 138', tree_wanted: 'M§6.4', delegation_expiring: '§7.4', delegation_renewed: 'M§12.3', delegation_renewal_waiting: 'M§12.3', delegation_renewal_sent: 'M§12.3', release_waiting: 'M§4.1', release_over: 'M§4.1' }[e.ui] || 'M§';
  const fields = Object.entries(e).filter(([k]) => k !== 'ui' && k !== 'text' && k !== 'object').map(([k, v]) => `${k}=${typeof v === 'string' ? short(v) : JSON.stringify(v)}`).join(' ');
  log(`◇ ${e.ui} ${fields}`, sec);
  if (e.ui === 'message') { if (!activeConv) activeConv = e.group; notify(`Message from ${nameOf(e.from) || short(e.from)}`); }
  if (e.ui === 'joined' && e.kind === 'direct' && e.members.includes(settings.record_keeper)) setTimeout(flushRecords, 0);
  if (e.ui === 'leave_committing') notify(`${nameOf(e.identity) || short(e.identity)} left a conversation; this device commits their removal`);
  if (e.ui === 'release_waiting') notify(`${e.asked_here ? 'This device' : 'Another of your devices'} asked your mailbox to delete everything it holds for you on ${new Date(e.at * 1000).toLocaleString()}${e.asked_here ? '' : '. If that was not you, keep your mailbox under Messages'}`, true);
  if (e.ui === 'release_over' && !e.due) notify('Your mailbox is kept: nothing will be deleted');
  if (e.ui === 'left') notify('another of your devices left a conversation');
  if (e.ui === 'call_record') notify(`call record from ${nameOf(e.from) || short(e.from)}: ${e.outcome}`);
  if (e.ui === 'joined' && e.kind === 'direct') { activeConv = activeConv || e.group; notify(`${nameOf(e.members.find((m) => m !== identity.identity)) || 'someone'} opened a conversation with you`); }
  if (e.ui === 'committed' && e.device) notify(`device ${short(e.device)} added to ${e.personal ? 'the personal group' : 'a conversation'} (epoch ${e.epoch})`);
  else if (e.ui === 'committed' && e.added) notify(`conversation with ${nameOf(e.added) || short(e.added)} is up (epoch ${e.epoch})`);
  if (e.ui === 'epoch' && e.added?.length) notify(`${e.added.map((a) => { const [who, dev] = a.split('#'); return `${who === identity.identity ? 'your' : `${nameOf(who) || short(who)}'s`} device ${short(dev)}`; }).join(', ')} joined (epoch ${e.epoch})`);
  if (e.ui === 'roster' || e.ui === 'hub_moved') notify(rosterLine(e));
  // M§6.8 (2.0, spec-gap 220): the GroupInfo failed the check made before the join; nothing was joined
  if (e.ui === 'join_refused') notify(e.code === 'external-join-from-unknown-group'
    ? 'A conversation cannot be joined from this device yet: another of your devices has to add it'
    : `A conversation was not joined: what the mailbox handed over does not match what this device knows of it (${e.code})`);
  // M§12.3: told of a group by a sibling, a device that had nobody to add it joins it
  if (e.ui === 'group_record' && e.newest && joinsExternally) {
    setTimeout(() => {
      const g = messenger?.available().find((a) => a.group === e.group && a.known);
      if (g) joinGroup(g).then(() => renderMessages());
    }, 0);
  }
  if (e.ui === 'joined' && e.kind === 'group') { activeConv = activeConv || e.group; notify(`you were added to a group with ${e.members.filter((m) => m !== identity.identity).map((m) => nameOf(m) || short(m)).join(', ')}`); }
  if (e.ui === 'removed' && !e.left) notify(`${e.by ? nameOf(e.by) || short(e.by) : 'a member'} removed you from a conversation`, true);
  if (e.ui === 'hub_down') notify(`the hub of a conversation is unreachable: messages wait (M§9.4)`, true);
  if (e.ui === 'hub_back') notify('the hub answers again: pending messages sent');
  if (e.ui === 'successor') { if (activeConv === e.of) activeConv = e.group; notify(`the conversation continues in a successor group (its old hub is gone, M§7.5)`); }
  if (e.ui === 'history') notify(`history: ${e.from === identity.identity ? 'you' : nameOf(e.from) || short(e.from)} #${e.seq}`);
  if (e.ui === 'request') notify(`Message request from ${short(e.from)}: see Messages`);
  if (e.ui === 'granted') {
    notify(`${nameOf(e.by) || short(e.by)} granted you dsip.message`);
    // M§7.5 (spec-gap 226): a successor that waited for this member's grant is tried again; so is one created
    // without this member (after a reload too, when the engine's last `successor_due` is no longer held)
    for (const dead of messenger.successors_waiting_on(e.by)) setTimeout(() => successorDue(successorDues.get(dead) || { group: dead, peers: [] }), 0);
  }
  if (e.ui === 'delegation_renewed') setTimeout(() => takeDelegation().catch(delegationNotTaken), 0);
  if (e.ui === 'delegation_renewal_sent') notify(`renewed your device ${short(e.device)} for 30 days. If you no longer have it, revoke it.`, true);
  if (e.ui === 'key_agreement_key') setTimeout(() => takeKeyAgreement().catch(keyAgreementNotTaken), 0);
  if (e.ui === 'successor_vouched') setTimeout(() => depositVouch(e), 0);
}

/** Wait for one Messenger emission on the mailbox connection. */
function awaitEmission(pred, ms = 15000) {
  return new Promise((resolve, reject) => {
    const w = { pred, resolve };
    waiters.push(w);
    setTimeout(() => { const i = waiters.indexOf(w); if (i >= 0) { waiters.splice(i, 1); reject(new Error('no answer from the mailbox')); } }, ms);
  });
}

/** The peer's mailbox (M§4.2, §8.1): its DID document's entry when held here, else the DSIPMailbox endpoint of its
 *  reachability hint on the nodes (a hint: never authority). `{did, uri, source}` or null. */
async function peerMailbox(did) {
  const hint = did.startsWith('did:web:') && documents[did] ? null : await discover(did);
  const sel = mailbox_select(documents[did] ?? null, hint?.endpoints || []);
  if (!sel.selected) return null;
  log(`mailbox of ${short(did)}: ${sel.uri} ${short(sel.selected)} (${sel.source === 'hint' ? 'HINT-SOURCED, NOT AUTHORITATIVE, §8.1 rule 6' : 'from their DID document, §8.1'})`, 'M§4.2');
  return { did: sel.selected, uri: sel.uri, source: sel.source, entry: sel.entry };
}
const peerMailboxEntry = peerMailbox;

/** A short-lived connection to another mailbox for one exchange: bound with our hello, `send(r)` sends the request,
 *  `answer(text)` reads each frame that comes back and returns `{value}` or `{error}` when it is the answer; closed. */
function mailboxExchange(mb, send, answer) {
  return new Promise((resolve, reject) => {
    let done = false;
    const finish = (fn) => { if (!done) { done = true; r.close(); fn(); } };
    const r = new Relay(mb.uri, messenger, {
      bound: (info) => {
        if (info.did !== mb.did) return finish(() => reject(new Error(`their mailbox is ${short(info.did)}, not ${short(mb.did)}`)));
        log(`← hello        their mailbox ${short(info.did)} bound us (in_reply_to matched)`, 'M§4.3 · §20.5');
        send(r);
      },
      refused: (x) => finish(() => reject(new Error(`their mailbox's hello rejected: ${x.code}`))),
      rejected: (code) => finish(() => reject(new Error(`their mailbox refused our hello: ${code}`))),
      frame: (text) => {
        const got = answer(text);
        if (got) finish(() => ('error' in got ? reject(new Error(got.error)) : resolve(got.value)));
      },
      closed: () => { if (!done) finish(() => reject(new Error('their mailbox closed the connection'))); },
      dropped: () => {},
    }, now);
    r.connect();
    setTimeout(() => finish(() => reject(new Error('their mailbox did not answer in 15 s'))), 15000);
  });
}

/** One `key-package-fetch` at another mailbox (M§5.5), presenting the grant held from `target` (M§14.2): its answer.
 *  `successorOf` names the dead group a successor is created for; a mailbox gives it no weight (M§7.5, spec-gap 226). */
function fetchFromMailbox(mb, target, successorOf) {
  return mailboxExchange(mb, (r) => {
    r.send(messenger.fetch_frame(mb.did, target, now(), successorOf));
    log(`→ key-package-fetch for ${short(target)} to their mailbox${successorOf ? ', presenting the grant held from them' : heldGrantFrames()[target] ? ', presenting their grant' : ', no grant held'}`, 'M§5.5 · M§14.2');
  }, (text) => {
    for (const e of messenger.inbound(text, now())) {
      if ('key_packages' in e) return { value: e.key_packages };
      if ('error' in e) return { error: e.error };
      if ('rejected' in e) return { error: `frame rejected: ${e.rejected.code}` };
    }
    return null;
  });
}

/** Deposit an introduction or a grant (`cls`) for `recipient` at its mailbox `mb` (M§14.1, spec-gap 54): resolves when
 *  the mailbox answers `accepted`, rejects with its reason otherwise. */
function depositFirstContact(mb, cls, recipient, envelope) {
  const m = messenger;
  let id = null;
  return mailboxExchange(mb, (r) => {
    const frame = m.first_contact_frame(mb.did, cls, recipient, envelope, now());
    id = payloadOf(frame).id;
    r.send(frame);
    log(`→ deposit      (${cls}) for ${short(recipient)} to their mailbox`, 'M§14.1');
  }, (text) => {
    // the Messenger verifies the frame; the answer to a deposit it does not track is read here
    for (const e of m.inbound(text, now())) if ('rejected' in e) return { error: `frame rejected: ${e.rejected.code}` };
    const p = payloadOf(text);
    if (p.in_reply_to !== id) return null;
    return p.type === 'accepted' ? { value: true } : { error: `${cls} refused: ${p.reason || p.type}` };
  });
}

/** Open (or create, M§7.2) the direct conversation with `did`: the peer's mailbox found, its KeyPackages fetched with
 *  the grant we hold, our own other devices' too, the group created at our mailbox and the add committed. */
async function messagePeer(did) {
  if (!messenger) return notify('messaging needs a mailbox in Settings → Network');
  show('messages');
  giveHeldGrants();   // grants held since the messenger started (§19.4)
  const existing = messenger.conversations(now()).find((c) => c.kind === 'direct' && c.peer === did);
  if (existing) { activeConv = existing.group; renderMessages(); return; }
  if (!mailboxInfo) return notify('the mailbox is not bound yet');
  $('thread-title').textContent = `opening a conversation with ${nameOf(did) || short(did)}…`;
  try {
    const mb = await peerMailbox(did);
    if (!mb) throw new Error('no mailbox found for them: no document held, and no DSIPMailbox hint on the nodes');
    const theirs = await fetchFromMailbox(mb, did);
    log(`key packages of ${short(did)}: ${(theirs.key_packages || []).length} one-time${theirs.last_resort ? ' + last resort' : ''}`, 'M§5.5');
    // M§7.2: our own other devices join in the same commit; our mailbox is asked over the bound connection
    let own = null;
    try {
      const p = awaitEmission((e) => (e.key_packages && e.key_packages.subject === identity.identity) || e.error, 8000);
      mailboxConn.send(messenger.fetch_frame(mailboxOf().did, identity.identity, now()));
      const got = await p;
      if (got.error) throw new Error(got.error);
      own = got.key_packages;
    } catch (e) { log(`own devices: none added (${e.message})`, 'M§7.2'); }
    const frames = messenger.create_direct(did, theirs, own || undefined, now());
    await driveMailbox(frames);
    log(`conversation with ${short(did)} created at our mailbox (hub); the add goes out once the hub holds the group`, 'M§7.2 · M§6.5');
    activeConv = messenger.conversations(now()).find((c) => c.kind === 'direct' && c.peer === did)?.group || activeConv;
  } catch (e) { notify(`cannot message ${nameOf(did) || short(did)}: ${e.message || e}`, true); log(`✗ ${e.message || e}`, 'M§7.2'); }
  renderMessages();
}

/** Our own other devices' KeyPackages for a new group (M§7.2, M§7.3: they join in the same commit), or null. */
async function ownForNewGroup() {
  try { return await fetchOwnKeyPackages(); } catch (e) { log(`own devices: none added (${e.message})`, 'M§7.2'); return null; }
}

/** Create a group conversation (M§7.3) with `dids`: each one's mailbox found and its KeyPackages fetched with the grant
 *  we hold (M§14.2), our own other devices' too, the group created at our mailbox and every add in one commit. */
async function createGroup(dids) {
  if (!messenger || !mailboxInfo) return notify('messaging is not connected');
  giveHeldGrants();
  try {
    /** @type {Record<string, any>} */
    const targets = {};
    for (const did of dids) {
      const mb = await peerMailbox(did);
      if (!mb) throw new Error(`no mailbox found for ${nameOf(did) || short(did)}`);
      targets[did] = await fetchFromMailbox(mb, did);
      log(`key packages of ${short(did)}: ${(targets[did].key_packages || []).length} one-time${targets[did].last_resort ? ' + last resort' : ''}`, 'M§5.5');
    }
    const own = await ownForNewGroup();
    const before = new Set(messenger.conversations(now()).map((c) => c.group));
    await driveMailbox(messenger.create_group(targets, own || undefined, now()));
    activeConv = messenger.conversations(now()).find((c) => !before.has(c.group))?.group || activeConv;
    log(`group with ${dids.map((d) => nameOf(d) || short(d)).join(', ')} created at our mailbox (hub); the adds go out once the hub holds it`, 'M§7.3 · M§6.5');
  } catch (e) { notify(`cannot create the group: ${e.message || e}`, true); log(`✗ ${e.message || e}`, 'M§7.3'); }
  show('messages');
  renderMessages();
}

/** Add the identity `did` to the group conversation `gid` (M§7.3): its KeyPackages fetched with our grant, one commit. */
async function addMember(gid, did) {
  if (!messenger || !mailboxInfo) return;
  giveHeldGrants();
  try {
    const mb = await peerMailbox(did);
    if (!mb) throw new Error(`no mailbox found for ${nameOf(did) || short(did)}`);
    const kps = await fetchFromMailbox(mb, did);
    await driveMailbox([{ send: messenger.add_member(gid, did, kps, now()) }]);
    log(`adding ${short(did)} to ${short(gid)}`, 'M§7.3');
  } catch (e) { notify(`cannot add ${nameOf(did) || short(did)}: ${e.message || e}`, true); }
  renderMessages();
}

/** Remove the member identity `did` from `gid`, every device of it (M§7.3; members check the commit, spec-gap 126). */
async function removeMember(gid, did) {
  if (!messenger) return;
  try {
    await driveMailbox([{ send: messenger.remove_member(gid, did, now()) }]);
    log(`removing ${short(did)} from ${short(gid)}: every device of it`, 'M§7.3');
  } catch (e) { notify(`cannot remove ${nameOf(did) || short(did)}: ${e.message || e}`, true); }
  renderMessages();
}

/** Move the conversation `gid` to our own mailbox as its hub (M§7.4); on `accepted` our mailbox follows and the new
 *  hub is bootstrapped with the GroupInfo and `handover_seq`. */
async function moveHub(gid) {
  if (!messenger) return;
  try {
    await driveMailbox([{ send: messenger.move_hub(gid, now()) }]);
    log(`moving ${short(gid)} to our mailbox as its hub`, 'M§7.4');
  } catch (e) { notify(`cannot move the conversation: ${e.message || e}`, true); }
  renderMessages();
}

/** Refresh our own key material in the conversation `gid` (post-compromise security): an Update commit (M§6.5). */
async function rekey(gid) {
  if (!messenger) return;
  try {
    await driveMailbox([{ send: messenger.rekey(gid, now()) }]);
    log(`refreshing our keys in ${short(gid)}`, 'M§6.5');
  } catch (e) { notify(`cannot refresh the keys: ${e.message || e}`, true); }
}

/** One roster change as members see it (M§7.3: attributed to the committing identity), or a hub move (M§7.4). */
function rosterLine(r) {
  const who = (d) => (d === identity.identity ? 'you' : nameOf(d) || short(d));
  // M§6.8: a change found at a join by external commit was made while this device was away, by whom is not known
  if (r.at_join) return [r.added.length ? `${r.added.map(who).join(', ')} joined while this device was away` : '', r.removed.length ? `${r.removed.map(who).join(', ')} went while this device was away` : ''].filter(Boolean).join('; ');
  const by = r.by ? who(r.by) : 'a device that no longer authenticates';
  if (r.hub) return `${by} moved the conversation's hub to ${r.hub === mailboxOf()?.did ? 'your mailbox' : `mailbox ${short(r.hub)}`}`;
  const parts = [];
  if (r.added.length) parts.push(`${by} added ${r.added.map(who).join(', ')}`);
  if (r.removed.length) parts.push(`${by} removed ${r.removed.map(who).join(', ')}`);
  for (const l of r.left) parts.push(`${who(l)} left${r.by && r.by !== l ? ` (removal committed by ${by})` : ''}`);
  return parts.join('; ');
}

/** The purpose a successor's creator states to a member it holds no grant from (M§7.5, spec-gap 226); the dead group
 *  is named beside it in the sealed plaintext. */
const SUCCESSOR_PURPOSE = 'Re-forming a conversation whose mailbox service is gone';

/** M§9.4 → M§7.5: a group's hub has been unreachable past the threshold. A mailbox gives `successor_of` no weight
 *  (spec-gap 226), so each member of the last roster we hold no live grant from is first sent a sealed introduction
 *  naming the dead group, deposited at its mailbox; its device answers with a grant of its own accord, which arrives
 *  through our mailbox (`granted`). When the Messenger says so (`successor_grants(…).create`: every member has
 *  granted, or some have and 30 s have passed since the first introduction), fetch the KeyPackages of those that
 *  granted and create the successor at our own mailbox; the pending items follow once it holds its members. A member
 *  it was created without is added when its grant arrives (`successorRest`). Until all are in, and on a failure, it
 *  is retried with the §13.2 backoff (spec-gap 72), and at once when a grant arrives. */
const successorBusy = new Set();
const successorAgain = new Set();                // dead groups a grant arrived for while their successor was being worked on
const successorDues = new Map();                 // dead group → the engine's last `successor_due` for it
async function successorDue(d) {
  successorDues.set(d.group, d);
  if (successorBusy.has(d.group)) { successorAgain.add(d.group); return; }
  successorBusy.add(d.group);
  const m = messenger;
  try {
    if (m.conversations(now()).some((c) => c.predecessors.includes(d.group))) {
      // already converged on one (ours, or one we were welcomed to): it is used, and nobody is asked or fetched from
      // but the members ours was created without
      await driveMailbox(m.create_successor(d.group, {}, now()).map((f) => ({ send: f })));
      if (m === messenger) await successorRest(m, d);
      return;
    }
    log(`hub of ${short(d.group)} unreachable past the threshold: creating its successor${d.peers.length ? ` with ${d.peers.map((p) => nameOf(p) || short(p)).join(', ')}` : ''}`, 'M§9.4 · M§7.5');
    const need = successorGrants(m, d.group);
    const waiting = await successorAsk(m, d.group, need);
    if (m !== messenger) return;
    if (!need.create) {
      m.successor_failed(d.group);
      await driveMailbox([]);   // what was asked is kept
      log(`successor of ${short(d.group)} waits for grants from ${waiting.map((p) => nameOf(p) || short(p)).join(', ')}: their devices give them unasked`, 'M§7.5');
      return;
    }
    /** @type {Record<string, any>} */
    const kps = {};
    for (const peer of need.granted) {
      const mb = await peerMailbox(peer);
      if (!mb) throw new Error(`no mailbox found for ${short(peer)}`);
      kps[peer] = await fetchFromMailbox(mb, peer, d.group);
      log(`key packages of ${short(peer)} for the successor: ${(kps[peer].key_packages || []).length} one-time${kps[peer].last_resort ? ' + last resort' : ''}`, 'M§7.5');
    }
    if (m !== messenger) return;
    const frames = m.create_successor(d.group, kps, now());
    // M§7.5: a successor may omit members; those it was created without are added as they grant, at the next attempt
    const left = m.successor_grants(d.group, now()).left_out;
    if (left.length) m.successor_failed(d.group);
    await driveMailbox(frames.map((f) => ({ send: f })));
    if (!left.length) successorDues.delete(d.group);
    log(`successor of ${short(d.group)} created at our mailbox; the members are added once the hub holds it${left.length ? `; without ${left.map((p) => nameOf(p) || short(p)).join(', ')}, added when their grants arrive` : ''}`, 'M§7.5');
    if (activeConv === d.group) activeConv = m.conversations(now()).find((c) => c.predecessors.includes(d.group))?.group || activeConv;
  } catch (e) {
    m.successor_failed(d.group);
    log(`successor of ${short(d.group)} not created: ${e.message || e}; retried`, 'M§9.4');
  } finally {
    successorBusy.delete(d.group);
    if (successorAgain.delete(d.group) && m === messenger && successorDues.has(d.group)) successorDue(successorDues.get(d.group));
  }
}

/** Where the successor of `dead` stands with the members it re-adds (the Messenger's `successor_grants`), counting
 *  the grants the calling engine holds (§19.4) for those the Messenger holds no live one from. */
function successorGrants(m, dead) {
  const need = m.successor_grants(dead, now());
  if (!need.ask.length && !need.waiting.length) return need;
  const held = heldGrantFrames();
  m.set_grants(Object.fromEntries([...need.ask, ...need.waiting].filter((p) => held[p]).map((p) => [p, held[p]])));
  return m.successor_grants(dead, now());
}

/** Send each member of `need.ask` the sealed introduction naming the dead group (M§7.5, spec-gap 226), deposited at
 *  its mailbox: the members whose grant is waited for after that. */
async function successorAsk(m, dead, need) {
  const waiting = [...need.waiting];
  for (const peer of need.ask) {
    try {
      const mb = await peerMailbox(peer);   // their hint's key record too: the introduction is sealed to its key
      if (!mb) throw new Error('no mailbox found for them');
      const intro = m.introduce_successor(peer, dead, SUCCESSOR_PURPOSE, now());
      // M§14.1 (spec-gap 81): our own mailbox is told first, so the grant that answers is not rate-limited
      await driveMailbox([intro.send]);
      await depositFirstContact(mb, 'introduction', peer, intro.envelope);
      log(`introduction to ${short(peer)} for the successor of ${short(dead)} accepted by their mailbox: sealed, naming the dead group`, 'M§7.5 · M§14.1');
    } catch (e) {
      m.successor_ask_failed(dead, peer);
      log(`✗ the introduction to ${short(peer)} for the successor of ${short(dead)}: ${e.message || e}; asked again`, 'M§7.5');
    }
    waiting.push(peer);
  }
  return waiting;
}

/** M§7.5 ("a member whose devices are all away is re-added when one returns"): the members the successor we created
 *  for `d.group` was created without. Those whose grant is held now are fetched and added in one commit; the others
 *  are asked when they have not been. While any is left out it is tried again with the backoff, and when a grant
 *  arrives. Nothing when nobody is left out, or when this device converged on another successor. */
async function successorRest(m, d) {
  const need = successorGrants(m, d.group);
  if (!need.left_out.length) { successorDues.delete(d.group); return; }
  await successorAsk(m, d.group, need);
  /** @type {Record<string, any>} */
  const kps = {};
  for (const peer of need.granted) {
    try {
      const mb = await peerMailbox(peer);
      if (!mb) throw new Error('no mailbox found for them');
      kps[peer] = await fetchFromMailbox(mb, peer, d.group);
    } catch (e) { log(`✗ key packages of ${short(peer)} for the successor of ${short(d.group)}: ${e.message || e}; tried again`, 'M§7.5'); }
  }
  if (m !== messenger) return;
  m.successor_failed(d.group);   // until every member is in: the next attempt finds who is still left out
  const added = Object.keys(kps);
  let frame = null;
  if (added.length) {
    try { frame = m.successor_add(d.group, kps, now()); } catch (e) { log(`✗ adding ${added.map(short).join(', ')} to the successor of ${short(d.group)}: ${e.message || e}; tried again`, 'M§7.5'); }
  }
  await driveMailbox(frame ? [{ send: frame }] : []);
  if (frame) log(`adding ${added.map((p) => nameOf(p) || short(p)).join(', ')} to the successor of ${short(d.group)}: their grant arrived`, 'M§7.5');
}

/** M§7.5 (spec-gap 226): our device answered a sealed introduction that named a dead group it holds, from a member of
 *  that group's last roster, with a grant, without asking. Deposit it at the creator's mailbox; when that cannot be
 *  done, the creator's next introduction naming the group is answered again. */
async function depositVouch(e) {
  const m = messenger;
  try {
    const mb = await peerMailbox(e.to);
    if (!mb) throw new Error('no mailbox found for them');
    await depositFirstContact(mb, 'grant', e.to, e.envelope);
    log(`grant for ${short(e.to)}, who re-forms ${short(e.of)}, accepted by their mailbox: given unasked, valid 7 days`, 'M§7.5');
  } catch (err) {
    if (m !== messenger) return;
    m.vouch_failed(e.of, e.to);
    await driveMailbox([]);
    log(`✗ the grant to ${short(e.to)} for the successor of ${short(e.of)}: ${err.message || err}`, 'M§7.5');
  }
}

/** Our own identity's KeyPackage directory answer (M§5.5), asked of our mailbox on the bound connection. */
async function fetchOwnKeyPackages() {
  const p = awaitEmission((e) => (e.key_packages && e.key_packages.subject === identity.identity) || e.error, 10000);
  mailboxConn.send(messenger.fetch_frame(mailboxOf().did, identity.identity, now()));
  const got = await p;
  if (got.error) throw new Error(got.error);
  return got.key_packages;
}

/** M§12.3, M§6.7: every device this browser knows of (the Devices list) that is not yet in the personal group and
 *  every conversation is added there by this device, personal group first; after that add every live archive key
 *  is re-sent so the new device reads the history. One reconciliation at a time; nothing when there is nothing to do. */
async function reconcileDevices() {
  if (!messenger || !mailboxInfo || !messenger.personal()) return;
  if (reconciling) return reconciling;
  reconciling = (async () => {
    for (const d of devices.map((d) => d.device).filter((d) => d !== identity.device)) {
      const groups = messenger.groups_for_new_device(d, now());
      for (const gid of groups) {
        if (!messenger || !mailboxInfo) return;
        try {
          const kps = await fetchOwnKeyPackages();
          if (!(kps.key_packages || []).length && !kps.last_resort) { log(`device ${short(d)}: no KeyPackage at the mailbox yet (it uploads on its first bind, M§5.5)`, 'M§12.3'); return; }
          const done = awaitEmission((e) => (e.ui === 'committed' && e.device === d && e.group === gid) || (e.refused && /commit|add/.test(e.refused)), 30000);
          await driveMailbox([{ send: messenger.add_device(gid, d, kps, now()) }]);
          log(`adding device ${short(d)} to ${gid === messenger.personal() ? 'the personal group' : 'a conversation'}`, 'M§12.3 · M§6.7');
          const r = await done;
          if (r.refused) { log(`device ${short(d)}: ${r.refused}`, 'M§12.3'); return; }
          if (r.personal) { await driveMailbox(messenger.resend_archive_keys(now())); log(`re-sent ${messenger.archive_keys().length} archive key(s) to the personal group for ${short(d)}`, 'M§12.3'); }
        } catch (e) {
          log(`device ${short(d)}: ${e.message || e}`, 'M§12.3');
          if (/is a recorder device/.test(e.message || e)) continue;   // C§5: it still joins the conversations
          return;
        }
      }
    }
  })().finally(() => { reconciling = null; renderMessages(); });
  return reconciling;
}

// ---------------------------------------------------------------- voice messages and blobs (M§8.4, M§5.6)

const b64u = {
  encode: (bytes) => { let s = ''; const u = new Uint8Array(bytes); for (let i = 0; i < u.length; i += 0x8000) s += String.fromCharCode.apply(null, u.subarray(i, i + 0x8000)); return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, ''); },
  decode: (text) => { const bin = atob(text.replace(/-/g, '+').replace(/_/g, '/')); const u = new Uint8Array(bin.length); for (let i = 0; i < bin.length; i++) u[i] = bin.charCodeAt(i); return u; },
};

/** The mailbox's blob endpoint, from its hello capabilities (M§4.3). */
function blobEndpoint() {
  const caps = /** @type {{ mailbox?: { blob_endpoint?: string } } | undefined} */ (mailboxInfo?.capabilities);
  return caps?.mailbox?.blob_endpoint || null;
}

/** Start or stop recording a voice message for the open conversation; on stop it is sealed, uploaded and sent. */
async function toggleVoice(opts = {}) {
  if (!messenger || !(opts.gid || activeConv)) return;
  if (recorder) { recorder.rec.stop(); return; }
  if (!blobEndpoint()) return notify('the mailbox advertises no blob endpoint (M§4.3)');
  try {
    const stream = await navigator.mediaDevices.getUserMedia({ audio: true });
    const mime = ['audio/ogg;codecs=opus', 'audio/webm;codecs=opus', 'audio/ogg', 'audio/webm'].find((m) => window.MediaRecorder?.isTypeSupported?.(m)) || '';
    const rec = new MediaRecorder(stream, mime ? { mimeType: mime } : undefined);
    recorder = { rec, chunks: [], started: Date.now(), stream, gid: opts.gid || activeConv, purpose: opts.purpose || 'voice-message', session: opts.session };
    // M§13.2: a voicemail recording stops at the callee's max_duration_s
    if (opts.max_s) { const r = recorder; setTimeout(() => { if (recorder === r) { log(`voicemail: stopped at the callee's limit of ${opts.max_s} s`, 'M§13.2'); rec.stop(); } }, opts.max_s * 1000); }
    rec.ondataavailable = (ev) => { if (ev.data.size) recorder.chunks.push(ev.data); };
    rec.onstop = async () => {
      const r = recorder; recorder = null;
      r.stream.getTracks().forEach((t) => t.stop());
      $('compose-voice').textContent = 'Record voice'; $('compose-voice-state').textContent = 'sealing and uploading…';
      try { await sendVoice(r.gid, new Blob(r.chunks, { type: rec.mimeType || mime || 'audio/webm' }), Math.min(Date.now() - r.started, (opts.max_s || 1e9) * 1000), r.purpose, r.session); }
      catch (e) { notify(`voice message not sent: ${e.message || e}`, true); log(`✗ voice message: ${e.message || e}`, 'M§8.4'); }
      $('compose-voice-state').textContent = '';
    };
    rec.start(250);
    $('compose-voice').textContent = 'Stop and send'; $('compose-voice-state').textContent = 'recording…';
  } catch (e) { notify(`cannot record: ${e.message || e}`, true); }
}

/** M§8.4 rules 1–4 and M§5.6: seal under a fresh key, PUT the ciphertext to our mailbox with a signed blob-put, then
 *  send the audio content carrying the key; the deposit's manifest carries the blob without it. */
async function sendVoice(gid, blob, durationMs, purpose = 'voice-message', session = undefined) {
  const plain = await blob.arrayBuffer();
  const sealed = messenger.seal_blob(b64u.encode(plain));
  const uri = `${blobEndpoint().replace(/\/$/, '')}/${sealed.sha256}`;
  const auth = messenger.blob_put(sealed.sha256, sealed.size, now());
  const r = await fetch(uri, { method: 'PUT', headers: { Authorization: `DSIP ${auth}`, 'Content-Type': 'application/octet-stream' }, body: b64u.decode(sealed.sealed) });
  const answer = payloadOf(await r.text());
  if (!(r.status === 200 || r.status === 201) || answer.type !== 'accepted') throw new Error(`blob upload refused: ${r.status} ${answer.reason || ''}`);
  log(`blob ${sealed.sha256.slice(0, 12)}… (${sealed.size} B, ciphertext) uploaded to ${uri}: ${r.status}${answer.duplicate ? ' (already held)' : ''}`, 'M§5.6');
  const content_type = blob.type || 'audio/webm';
  lastVoice = { plain_size: plain.byteLength, sha256: sealed.sha256, size: sealed.size, content_type, duration_ms: durationMs };
  const frame = messenger.send_audio(gid, { uri, sha256: sealed.sha256, size: sealed.size, key: sealed.key, content_type }, durationMs, purpose, session, now());
  await driveMailbox([{ send: frame }]);
  log(`${purpose === 'voicemail' ? `voicemail for call ${short(session)}` : 'voice message'} sent: ${Math.round(durationMs / 1000)} s, ${content_type}, the key in the content and never on the mailbox`, 'M§8.2 · M§8.4');
}

/** `https://host:port` of an `https:` or `wss:` address, '' when it is none. */
function originOf(uri) { try { return new URL(String(uri).replace(/^wss:/i, 'https:')).origin; } catch { return ''; } }

/** The origins of this identity's own mailbox: where it binds, and its blob endpoint. */
function mailboxOrigins() {
  return [mailboxOf()?.uri, blobEndpoint()].map((u) => (u ? originOf(u) : '')).filter(Boolean);
}

/** A source answered with something longer than the blob is: other bytes (M§8.4 rule 7), which it would serve again. */
const answeredOther = (e) => e instanceof Refused && e.kind === 'too-long';

/** Whether attachments in the conversation of `gid` are fetched without asking: it has a contact in it, somebody we
 *  granted contact, or something we wrote. */
function conversationKnown(gid) {
  const conv = conversationOf(gid);
  if (!conv) return false;
  if (conv.kind === 'personal') return true;
  const granted = Object.values(JSON.parse(engine.contactsFile()).grants_issued || {}).map((g) => g.identity);
  return conv.members.some((d) => d !== identity.identity && (contacts.some((c) => c.did === d) || granted.includes(d)))
    || /** @type {TimelineEntry[]} */ (messenger.timeline(conv.group)).some((x) => x.mine);
}
/** The conversation of the group `gid`, or the one that continues it (M§7.5). */
function conversationOf(gid) { return messenger.conversations(now()).find((c) => c.group === gid || c.predecessors?.includes(gid)); }

const blobsAllowed = new Set();   // the messages ([`mediaKey`]) whose blob the person asked for, wherever it lies

/** Where the blob of `m` is fetched from now, in order, and the sources that wait for the person (`others`).
 *
 *  Spec: M§8.4 rule 2: a sender stores a blob at its own primary mailbox; rule 6: a member's mailbox takes a copy, and its
 *  devices "then fetch only from their own mailbox", falling back to the content's `uri`; rule 5: our copy's address is
 *  `{blob_endpoint}/{sha256}`.
 *  Impl: nothing says how a device would know that a `uri` is at the sender's mailbox, and the sender writes it: fetching
 *  it tells a host of the sender's choosing where and when this person reads. The hub of the conversation is such a host
 *  too: a member chose it, and this page's deposits go through our mailbox so that no hub sees its address (M§15.1). So
 *  without asking only our own mailbox is asked, for its copy whether or not the item says there is one yet (`guessed`: it
 *  does not). */
function blobSources(gid, m) {
  const sources = messenger.blob_sources(m.object, m.blobs || null), sha = m.object.blob.sha256;
  const own = blobEndpoint() && /^[0-9a-f]{64}$/.test(sha) ? `${blobEndpoint().replace(/\/$/, '')}/${sha}` : null;
  const guessed = own && !sources.includes(own) ? own : null;
  if (guessed) sources.unshift(guessed);
  const used = mailboxOrigins();
  if (blobsAllowed.has(mediaKey(gid, m))) return { from: sources, others: [], guessed };
  if (!m.mine && !conversationKnown(gid)) return { from: [], others: sources, guessed };
  return { from: sources.filter((u) => used.includes(originOf(u))), others: sources.filter((u) => !used.includes(originOf(u))), guessed };
}

/** Fetch and open a content's blob (M§8.4 rules 6–7): the sources of [`blobSources`], each verified by size and SHA-256
 *  before it is decrypted; a source with nothing to serve is tried again as the pinned decision says (spec-gap 106). A
 *  source elsewhere waits for the person: `ask` is its host, shown with a button. */
async function fetchBlob(gid, m, attempt = 1) {
  const id = m.object.id, at = mediaKey(gid, m), size = m.object.blob.size;
  if (media[at] && (media[at].state !== 'retry' || media[at].attempt !== attempt)) return;
  if (size > BLOB_MAX_BYTES) {
    media[at] = { state: 'failed', why: `${bytesText(size)}, more than this page opens (${bytesText(BLOB_MAX_BYTES)})` };
    log(`blob for ${short(id)} not fetched: ${media[at].why}`, 'M§8.4'); renderMessages(); return;
  }
  const { from, others, guessed } = blobSources(gid, m);
  const elsewhere = others.length ? originOf(others[others.length - 1]).replace(/^https:\/\//, '') : '';
  if (!from.length && !blobsAllowed.has(at)) {
    // our mailbox's endpoint is known once it is bound: until then its copy cannot be asked for
    const waits = !mailboxInfo && mailboxOf() && conversationKnown(gid);
    media[at] = { state: 'ask', ask: elsewhere, bound: !waits, known: conversationKnown(gid) };
    if (!waits) log(`blob for ${short(id)} (${bytesText(size)}) lies at ${elsewhere}: not fetched before you ask for it`, 'M§8.4');
    renderMessages(); return;
  }
  const fetching = media[at] = { state: 'fetching', attempt, ask: elsewhere };
  const tried = [];
  for (const uri of from) {
    try {
      const r = await ask(uri, { max: size || BLOB_MAX_BYTES, seconds: BLOB_S });
      // no copy where the item names none says nothing of the sources it names, once those are asked too
      if (r.status !== 200 && uri === guessed && from.length > 1) continue;
      if (r.status !== 200) { tried.push(messenger.blob_tried(uri, r.status, '')); log(`blob source ${uri}: ${r.status}`, 'M§8.4'); continue; }
      const stored = r.bytes;
      try {
        if (media[at]?.state === 'ready') return;   // another fetch of it was done first: its player stays
        const plain = messenger.open_blob(m.object, b64u.encode(stored));
        const url = URL.createObjectURL(new Blob([b64u.decode(plain)], { type: m.object.blob?.content_type || 'audio/webm' }));
        media[at] = { state: 'ready', url, from: uri, size: stored.byteLength };
        log(`blob for ${short(id)} fetched from ${uri}: size and SHA-256 verified, decrypted under the content's key`, 'M§8.4 rule 7');
        renderMessages();
        return;
      } catch (why) { tried.push(messenger.blob_tried(uri, 200, b64u.encode(stored))); log(`blob source ${uri}: ${why}`, 'M§8.4 rule 7'); }
    } catch (e) { tried.push(messenger.blob_tried(uri, answeredOther(e) ? 200 : 0, '')); log(`blob source ${uri}: ${e.message}`, 'M§8.4'); }
  }
  if (media[at] !== fetching) return;   // asked for meanwhile: that fetch goes on
  const d = messenger.blob_fetch_decision(m.object, tried, attempt);
  if (d.action === 'retry') {
    const delay = messenger.blob_retry_delay_s(attempt) * 1000;
    media[at] = { state: 'retry', attempt: attempt + 1, ask: elsewhere };
    log(`blob for ${short(id)}: nothing served yet, trying again in ${delay / 1000} s (attempt ${attempt})`, 'spec-gap 106');
    setTimeout(() => fetchBlob(gid, m, attempt + 1), delay);
    renderMessages();
  } else if (elsewhere) {
    media[at] = { state: 'ask', ask: elsewhere, bound: true, known: true };
    log(`blob for ${short(id)}: our mailbox has no copy; it lies at ${elsewhere}, not fetched before you ask for it`, 'M§8.4'); renderMessages();
  } else { const why = 'reason' in d ? d.reason : d.action; media[at] = { state: 'failed', why }; log(`blob for ${short(id)} given up: ${why}`, 'M§8.4'); renderMessages(); }
}

/** The person asked for the blob of `m`: fetched from every source it has. */
function askedForBlob(gid, m) {
  blobsAllowed.add(mediaKey(gid, m));
  delete media[mediaKey(gid, m)];
  fetchBlob(gid, m);
  renderMessages();
}

const bytesText = (n) => (n >= 1e6 ? `${(n / 1e6).toFixed(1)} MB` : `${Math.ceil(n / 1000)} kB`);

/** Send `text` in the conversation shown. Whether it is on its way; a failure is said. */
async function sendText(text) {
  if (!text.trim()) return true;
  if (!messenger || !activeConv) return false;
  try { await driveMailbox([{ send: messenger.send_text(activeConv, text.trim(), now()) }]); return true; } catch (e) { notify(`not sent: ${e.message || e}`, true); return false; }
}

/** A group conversation's name: its other members (M§7.3). */
function groupName(c) {
  const others = c.members.filter((m) => m !== identity.identity);
  return others.length ? `group: ${others.map((m) => nameOf(m) || short(m)).join(', ')}` : 'group (only you)';
}

/** Rebuild `el` with `build` only when `key`, a digest of what it shows, has changed. A render that changes nothing
 *  must leave the controls in place: a button replaced between a press and its release gets no click (the browser fires
 *  none), and a select rebuilt between a choice and its button loses the choice. */
function rebuildIf(el, key, build) {
  if (el.dataset.shown === key) return;
  el.dataset.shown = key; el.innerHTML = ''; build();
}

/** Make the children of `el` one per entry of `rows`, in their order, each filled by its `fill`. A row that was there
 *  stays the same element and is not taken out of the page, for the reason `rebuildIf` gives, and because a player taken
 *  out of the page stops.
 *  @param {HTMLElement} el @param {{ id: string, fill: (d: HTMLElement) => void }[]} rows */
function syncRows(el, rows) {
  const had = new Map(/** @type {HTMLElement[]} */ ([...el.children]).map((d) => [d.dataset.row, d]));
  const ids = new Set();
  const want = rows.map(({ id, fill }) => {
    while (ids.has(id)) id += '+';
    ids.add(id);
    let d = had.get(id);
    if (d) had.delete(id); else { d = document.createElement('div'); d.dataset.row = id; }
    fill(d);
    return d;
  });
  for (const d of had.values()) d.remove();
  let at = el.firstElementChild;
  for (const d of want) { if (d === at) at = at.nextElementSibling; else el.insertBefore(d, at); }
}

/** Set an element's text, unless it says that already. */
function setText(el, text) { if (el.textContent !== text) el.textContent = text; }

/** One message of the thread, in its row `d`: what is as it was is left alone. `read`: they have read it (M§10.3).
 *  @param {HTMLElement} d @param {TimelineEntry} m @param {boolean} read */
function fillMessage(d, m, read) {
  d.className = `msg${m.mine ? ' mine' : ''}${m.from_archive ? ' archive' : ''}`;
  if (!d.firstChild) d.innerHTML = '<span class="who"></span><span class="text"></span><span class="seq"></span><span class="read"></span>';
  const part = (name) => /** @type {HTMLElement} */ (d.querySelector(`.${name}`));
  setText(part('who'), m.mine ? 'you' : nameOf(m.sender) || short(m.sender));
  if (m.object.kind === 'audio' && m.object.blob) fillVoice(part('text'), m);
  else setText(part('text'), m.object.text || `(${m.object.kind})`);
  setText(part('seq'), m.seq == null ? 'pending' : `#${m.seq}${m.mine && m.delivered && Object.keys(m.delivered).length ? ' ✓✓' : ''}`);
  setText(part('read'), (read ? 'read' : '') + (m.mine && m.played && Object.keys(m.played).length ? ' · played' : ''));
}

/** A voice message: its player, the button that fetches it from elsewhere, or what became of it.
 *  @param {HTMLElement} text @param {TimelineEntry} m */
function fillVoice(text, m) {
  const id = m.object.id, at = mediaKey(m.group, m), st = media[at];
  // a try of our own mailbox again, after the first, leaves the button there: it took a press with it
  const elsewhere = st?.ask && st.state !== 'ready' && st.state !== 'failed' && (st.state !== 'fetching' || st.attempt > 1) ? st.ask : null;
  const waiting = elsewhere && st.state !== 'ask';
  const length = ` ${Math.round((m.object.duration_ms || 0) / 1000)} s${m.object.purpose === 'voicemail' ? ` voicemail${m.object.session ? ` for call ${short(m.object.session)}` : ''}` : ''}`;
  rebuildIf(text, JSON.stringify([st?.state === 'ready' ? st.url : null, elsewhere, waiting, st?.state === 'failed' ? st.why : null, length]), () => {
    if (st?.state === 'ready') {
      // one player per message, kept when its row is built again (replacing it mid-play aborts the playback)
      if (!st.el) {
        const a = document.createElement('audio'); a.controls = true; a.src = st.url; a.dataset.id = id; a.dataset.sender = m.mine ? '' : m.sender;
        a.onplay = () => { if (!m.mine) driveMailbox(messenger.played(m.group, id, now())).catch(() => {}); };   // M§10.4
        st.el = a;
      }
      text.append(st.el);
    } else if (elsewhere) {
      // it lies at a host that is none of our mailboxes: shown with its size, fetched when the person asks
      text.textContent = `(voice message at ${elsewhere}, ${bytesText(m.object.blob.size)}${waiting ? '; waiting for your mailbox\'s copy' : ''}) `;
      const go = document.createElement('button'); go.type = 'button'; go.className = 'fetch'; go.textContent = `Load from ${elsewhere}`;
      go.onclick = () => askedForBlob(m.group, m);
      text.append(go);
    } else text.textContent = st?.state === 'failed' ? `(voice message: ${st.why})` : '(voice message, fetching…)';
    text.append(length);
  });
  // what waited only for our mailbox to bind, or for somebody here to become a contact, is taken up again
  if (st?.state === 'ask' && ((!st.bound && mailboxInfo) || (!st.known && conversationKnown(m.group)))) { delete media[at]; setTimeout(() => fetchBlob(m.group, m), 0); }
  if (!st) setTimeout(() => fetchBlob(m.group, m), 0);
}

function renderMessages() {
  const mb = mailboxOf();
  const status = !mb ? 'no mailbox: set one under Settings → Network (the operator may serve a default)'
    : !messenger ? `mailbox ${mb.uri}: messaging not started`
    : !mailboxInfo ? `mailbox ${mb.uri} (${short(mb.did)}): connecting…`
    : `mailbox ${mb.uri} (${short(mb.did)}): bound · personal group ${messenger.personal() ? 'yes' : devices.length > 1 ? 'waiting to be added by another device (M§12.3)' : 'pending'} · this device's MLS state is kept in this browser's storage`;
  $('mailbox-status').textContent = status;
  // M§5.7: a release that waits is shown on every device of the identity until it is cancelled or takes effect
  const releaseAt = messenger?.release_at();
  $('mailbox-release').classList.toggle('hidden', releaseAt === undefined);
  $('mailbox-release-text').textContent = releaseAt === undefined ? '' : `One of your devices asked this mailbox to release you: on ${new Date(releaseAt * 1000).toLocaleString()} it deletes everything it holds for you.`;
  $('btn-keep-mailbox').disabled = !mailboxInfo;
  const convs = messenger ? messenger.conversations(now()).filter((c) => c.kind !== 'personal') : [];
  const rows = convs.map((c) => ({
    group: c.group, active: c.group === activeConv,
    name: c.peer ? nameOf(c.peer) || '(unnamed)' : c.kind === 'group' ? groupName(c) : c.kind,
    did: c.peer || c.group,
    meta: `${c.members.length} identit${c.members.length === 1 ? 'y' : 'ies'}, epoch ${c.epoch}${c.pending ? `, ${c.pending} pending` : ''}${c.hub_down ? ', hub unreachable' : ''}${c.predecessors?.length ? ', continued from a group whose hub is gone' : ''}`,
  }));
  const ul = $('conv-list');
  rebuildIf(ul, JSON.stringify(rows), () => {
    if (!rows.length) ul.innerHTML = '<li class="muted small">none yet: open a contact and choose Message</li>';
    for (const r of rows) {
      const li = document.createElement('li');
      li.className = r.active ? 'active' : '';
      li.innerHTML = '<span class="name"></span> <code class="did"></code> <span class="muted small meta"></span>';
      li.querySelector('.name').textContent = r.name;
      li.querySelector('.did').textContent = r.did;
      li.querySelector('.meta').textContent = r.meta;
      li.onclick = () => { activeConv = r.group; renderMessages(); };
      ul.append(li);
    }
  });
  const rl = $('msg-request-list');
  const reqs = messenger ? Object.entries(/** @type {Record<string, IntroductionRequest>} */ (messenger.requests())) : [];
  rl.innerHTML = reqs.length ? '' : '<li class="muted small">none</li>';
  for (const [id, r] of reqs) { const li = document.createElement('li'); li.innerHTML = '<code class="did"></code> <span class="small purpose"></span>'; li.querySelector('.did').textContent = r.from; li.querySelector('.purpose').textContent = `“${r.purpose}” (${id})`; rl.append(li); }
  if (activeConv && !convs.some((c) => c.group === activeConv)) {
    const next = convs.find((c) => c.predecessors?.includes(activeConv));   // M§7.5: the conversation moved on
    if (next) activeConv = next.group;
  }
  const conv = convs.find((c) => c.group === activeConv);
  $('thread-title').textContent = conv ? (conv.peer ? nameOf(conv.peer) || '(unnamed)' : conv.kind === 'group' ? groupName(conv) : conv.kind) : 'no conversation open';
  // M§7.3: a group's members, each removable by any member identity; any contact not in it can be added
  const isGroup = conv?.kind === 'group';
  $('group-members').classList.toggle('hidden', !isGroup);
  if (isGroup) {
    const members = conv.members.map((m) => [m, m === identity.identity ? 'you ' : `${nameOf(m) || short(m)} `]);
    // M§6.8 (2.0, spec-gap 220): every leaf is shown; one that does not authenticate is shown as such, never left out
    const unverified = (conv.leaves || []).filter((l) => !l.authenticated).map((l) => `${l.identity ? `${nameOf(l.identity) || short(l.identity)}: ` : ''}device ${short(l.device)} (not verified) `);
    const ml = $('group-member-list');
    rebuildIf(ml, JSON.stringify([conv.group, members, unverified]), () => {
      for (const [m, label] of members) {
        const span = document.createElement('span'); span.className = 'member';
        span.textContent = label;
        if (m !== identity.identity) { const b = document.createElement('button'); b.type = 'button'; b.textContent = 'Remove'; b.dataset.member = m; b.onclick = () => removeMember(conv.group, m); span.append(b); }
        ml.append(span, ' ');
      }
      for (const label of unverified) { const span = document.createElement('span'); span.className = 'member unverified'; span.textContent = label; ml.append(span, ' '); }
    });
    const candidates = contacts.filter((c) => !conv.members.includes(c.did)).map((c) => [c.did, c.name || short(c.did)]);
    const sel = $('add-member-select');
    rebuildIf(sel, JSON.stringify([conv.group, candidates]), () => {
      for (const [did, label] of candidates) { const o = document.createElement('option'); o.value = did; o.textContent = label; sel.append(o); }
    });
    $('btn-add-member').disabled = !sel.options.length;
    $('btn-add-member').onclick = () => sel.value && addMember(conv.group, sel.value);
  }
  $('thread-did').textContent = conv?.peer || '';
  // C§5: a recorded conversation says who records; C§9: with the record-keeper, only call records go there
  const recorders = (conv?.recorders || []).map((r) => `${r.subject === identity.identity ? 'you' : nameOf(r.subject) || short(r.subject)} (device ${short(r.device)})`);
  const keeperConv = conv && conv.peer && conv.peer === settings.record_keeper;
  $('thread-meta').textContent = conv ? `group ${conv.group} · hub ${short(conv.hub.did)} (${conv.hub.did === mb?.did ? 'our mailbox' : 'their mailbox'}) · epoch ${conv.epoch}`
    + (conv.recorded ? ` · ⏺ RECORDED by ${recorders.join(', ')} (C§5)${keeperConv ? ': your record-keeper; call records go here (C§9)' : ''}` : '') : '';
  $('thread-meta').classList.toggle('warn', !!conv?.recorded);
  // C§5: content and receipts wait until the user accepts every recorder present; a new recorder asks again
  const ask = conv && conv.recorders_pending?.length && !messenger.is_recorder();
  $('recording-ask').classList.toggle('hidden', !ask);
  $('btn-leave').classList.toggle('hidden', !conv || conv.kind === 'personal');
  if (conv) $('btn-leave').onclick = () => leaveConversation(conv.group);
  // M§7.4: any member may move the group to another hub; this client offers its own mailbox
  $('btn-move-hub').classList.toggle('hidden', !conv || conv.kind === 'personal' || conv.hub.did === mb?.did);
  if (conv) $('btn-move-hub').onclick = () => moveHub(conv.group);
  if (ask) {
    $('btn-decline-recording').onclick = () => leaveConversation(conv.group);
    $('recording-ask-text').textContent = `${conv.recorders_pending.map((r) => `${nameOf(r.subject) || short(r.subject)} records this conversation on device ${short(r.device)}`).join('; ')}. `
      + 'Nothing you write, and no receipt, is sent here until you accept. Declining is leaving the conversation (C§5, M§7).';
    $('btn-accept-recording').onclick = () => acceptRecording(conv.group);
  }
  const th = $('thread');
  const timeline = conv ? /** @type {TimelineEntry[]} */ (messenger.timeline(conv.group)) : [];
  const thread = timeline.filter((m) => !m.call);
  // M§10.3: each identity's watermark is a content id; the seq it names is the thread's
  const marks = conv ? /** @type {Record<string, string>} */ (messenger.read_marks(conv.group)) : {};
  const seqOf = (id) => thread.find((m) => m.object.id === id)?.seq ?? -1;
  const theirRead = Math.max(-1, ...Object.entries(marks).filter(([who]) => who !== identity.identity).map(([, id]) => seqOf(id)));
  // M§7.3: roster changes, each before the first message the hub ordered after it
  const roster = conv ? /** @type {RosterEntry[]} */ (messenger.roster_log(conv.group)) : [];
  /** @type {{ id: string, fill: (d: HTMLElement) => void }[]} */
  const lines = [];
  const rosterRow = (r) => ({ id: `roster ${r.group} ${r.epoch}`, fill: (d) => { d.className = 'msg roster muted small'; setText(d, rosterLine(r)); d.dataset.epoch = r.epoch; } });
  let ri = 0;
  for (const m of timeline) {
    while (ri < roster.length && m.seq != null && m.group === roster[ri].group && roster[ri].seq != null && roster[ri].seq < m.seq) lines.push(rosterRow(roster[ri++]));
    if (m.call) {
      // M§13.3: this identity's call events for the peer, interleaved by the pinned rule
      lines.push({ id: `call ${m.call.session}`, fill: (d) => {
        d.className = 'msg call';
        setText(d, `${m.call.outcome === 'declined' ? 'Declined call' : 'Missed call'} · ${new Date(m.call.at * 1000).toLocaleTimeString()}`);
        d.dataset.session = m.call.session;
      } });
      continue;
    }
    lines.push({ id: `message ${mediaKey(m.group, m)}`, fill: (d) => fillMessage(d, m, m.mine && m.seq != null && m.seq <= theirRead) });
  }
  while (ri < roster.length) lines.push(rosterRow(roster[ri++]));
  // a conversation opens at its end, and follows it while it is in view: who has scrolled back stays there
  const atEnd = () => th.scrollHeight - th.scrollTop - th.clientHeight < 40, followed = atEnd(), shown = th.clientHeight ? conv?.group || '' : '', opened = th.dataset.group !== shown;
  th.dataset.group = shown;   // none while the page shows something else: coming back opens it again
  const last = thread[thread.length - 1], wrote = !!last?.mine && th.dataset.last !== last.object.id;
  th.dataset.last = last?.object.id || '';
  syncRows(th, lines);
  if (opened || followed || wrote) th.scrollTop = th.scrollHeight;
  $('thread-marks').textContent = conv ? Object.entries(marks).map(([who, id]) => `${who === identity.identity ? 'you' : nameOf(who) || short(who)} read through #${seqOf(id)}`).join(' · ') : '';
  const canWrite = conv && conv.may_send !== false && !messenger.is_recorder();   // C§5: a recorder never speaks; nor does content reach one not accepted
  $('compose-text').disabled = !canWrite; $('compose-send').disabled = !canWrite;
  $('compose-voice').disabled = !canWrite || !blobEndpoint();
  renderRecords();
  // M§10.3: the end of the thread is on screen, so its last content is read; the machine decides whether a watermark goes out
  const read = [...thread].reverse().find((m) => m.seq != null && m.object.object === 'content');
  if (conv && read && atEnd() && !$('view-messages').classList.contains('hidden') && lastRead[conv.group] !== read.object.id) {
    lastRead[conv.group] = read.object.id;
    setTimeout(() => { if (messenger) driveMailbox(messenger.read_through(conv.group, read.object.id, now())).catch(() => {}); }, 0);
  }
}

async function boot() {
  await init();
  const done = await onlyPage();
  await openStorage();
  if (!storageKept) done();   // what this page has is its own: another shares nothing with it
  settings = (await store.get(key('settings'))) || {};
  if (settings.tn_nodes && !settings.nodes) { settings.nodes = settings.tn_nodes; delete settings.tn_nodes; }   // stage 4's name
  try {
    const r = await fetch('config.json');
    if (r.ok) { served = await r.json(); log(`operator defaults from ${location.origin}/config.json: ${Object.keys(served).join(', ') || 'none'}`, 'spec-gap 114'); }
  } catch { /* no operator config: every setting is the person's or built in */ }
  contacts = (await store.get(key('contacts'))) || [];
  purposes = (await store.get(key('purposes'))) || {};
  grantAudiences = (await store.get(key('grant-audiences'))) || {};
  links = (await store.get(key('links'))) || [];
  identity = await store.get(key('identity'));
  devices = (await store.get(key('devices'))) || [];
  revoked = (await store.get(key('revoked'))) || [];
  documents = (await store.get(key('documents'))) || {};
  hintSeq = (await store.get(key('hint_seq'))) || 0;

  const left = await upgradeFrom1();
  // a mailbox the person set under 1.0 is named by its 1.0 DID, which no mailbox answers to now (M§4.2): the
  // operator's serves until they set one again
  if (/^did:key:/.test(settings.mailbox?.did || '')) {
    log(`the mailbox set under DSIP 1.0 (${settings.mailbox.uri}, ${short(settings.mailbox.did)}) is dropped: its DID is a 1.0 name`, 'M§4.2');
    delete settings.mailbox; await saveSettings();
  }
  const fresh = !identity;
  if (fresh) {
    if (left) { $('welcome-note').textContent = left; $('welcome-note').classList.remove('hidden'); }
    // §7.3: no key is made until the person chooses: a new identity here, or an existing one from its file
    show('welcome');
    await new Promise((resolve) => {
      $('welcome-continue').onclick = async () => {
        identity = JSON.parse(create_identity(null, null, $('welcome-name').value.trim(), now()));
        await store.set(key('identity'), identity); resolve();
      };
      // an enrolled browser goes on as it would after loading again, with what the file brought
      $('welcome-import').onclick = () => $('import-file').click();
      $('import-file').onchange = async (e) => { const f = e.target.files[0]; if (f) await importFromText(await f.text(), resolve); };
    });
    identity = await store.get(key('identity'));
    devices = (await store.get(key('devices'))) || [];
    revoked = (await store.get(key('revoked'))) || [];
  }

  if (!devices.some((d) => d.device === identity.device)) { devices.unshift({ device: identity.device, enrolled: Math.floor(now()) }); await store.set(key('devices'), devices); }
  renderHeader();
  renderSettings();
  const link = takeContactLink();
  // §7.4 "Lifetime": a delegation due for renewal is renewed before this device binds anywhere, and hourly after
  await renewDelegation();
  setInterval(() => { renewDelegation().catch((e) => log(`delegation: ${e.message || e}`, '§7.4')); }, 3600 * 1000);
  await startEngine();
  renderContacts();
  renderLinks();
  show('contacts');
  if (link) askContactLink(link);
  log(`identity ${identity.identity}`, '§7.3');
  log(`device   ${identity.device} (delegated, §7.4)`);

  for (const b of /** @type {NodeListOf<HTMLButtonElement>} */ (document.querySelectorAll('nav button[data-view]'))) b.onclick = () => { if (!call) { show(b.dataset.view); if (b.dataset.view === 'messages') renderMessages(); } else notify('finish the call first'); };
  $('btn-log-toggle').onclick = () => { $('log-panel').classList.toggle('hidden'); $('log').scrollTop = $('log').scrollHeight; };
  $('me-did').onclick = () => navigator.clipboard?.writeText(identity.identity).then(() => notify('your DID is on the clipboard'));
  // the form is read and cleared before the save is awaited: clearing after it wiped whatever was typed meanwhile
  $('contact-add').onsubmit = async (e) => {
    e.preventDefault();
    const [name, did, number] = ['contact-name', 'contact-did', 'contact-number'].map((id) => { const v = $(id).value; $(id).value = ''; return v; });
    await addContact(name, did, number);
  };
  $('call-number').onsubmit = (e) => { e.preventDefault(); callNumber($('call-tn').value); };
  $('set-did-web-use').onclick = () => useDidWeb($('set-did-web').value);
  $('btn-did-doc').onclick = downloadDidDocument;
  $('set-binding-save').onclick = () => saveBinding($('set-binding').value);
  $('set-numbers-save').onclick = saveNumbers;
  $('btn-add-document').onclick = async () => { await addDocument($('set-document').value); $('set-document').value = ''; };
  $('introduce-form').onsubmit = (e) => { e.preventDefault(); sendIntroduction($('introduce-form').dataset.to, $('introduce-purpose').value.trim()); };
  $('introduce-cancel').onclick = () => $('introduce-form').classList.add('hidden');
  $('compose').onsubmit = async (e) => { e.preventDefault(); const t = $('compose-text').value; $('compose-text').value = ''; if (!(await sendText(t)) && !$('compose-text').value) $('compose-text').value = t; };   // what was not sent is there to send again
  $('compose-voice').onclick = () => toggleVoice();
  $('btn-keep-mailbox').onclick = () => mailboxRelease(false);
  $('btn-new-group').onclick = () => {
    const ul = $('group-picker-list'); ul.innerHTML = '';
    for (const c of contacts) { const li = document.createElement('li'); li.innerHTML = '<label><input type="checkbox"> <span></span></label>'; li.querySelector('input').value = c.did; li.querySelector('span').textContent = c.name || short(c.did); ul.append(li); }
    if (!contacts.length) ul.innerHTML = '<li class="muted small">no contacts yet</li>';
    $('group-picker').classList.remove('hidden');
  };
  $('btn-cancel-group').onclick = () => $('group-picker').classList.add('hidden');
  $('btn-create-group').onclick = () => {
    const dids = [.../** @type {NodeListOf<HTMLInputElement>} */ (document.querySelectorAll('#group-picker-list input:checked'))].map((i) => i.value);
    $('group-picker').classList.add('hidden');
    if (dids.length) createGroup(dids);
  };
  $('btn-voicemail').onclick = leaveVoicemail;
  $('btn-contact-link').onclick = newContactLink;
  $('btn-accept').onclick = () => accept(false);
  $('btn-accept-video').onclick = () => accept(false, true);
  $('btn-screen').onclick = () => accept(true);
  $('btn-decline').onclick = decline;
  $('btn-hangup').onclick = hangup;
  $('btn-hold').onclick = () => { if (call) engine.call(call.hold?.ours ? 'resume' : 'hold', call.sid); };
  $('btn-add-video').onclick = () => sendUpdate(false);
  $('btn-escalate').onclick = () => sendUpdate(true);
  $('btn-answer-update').onclick = answerUpdate;
  $('btn-reject-update').onclick = rejectUpdate;
  $('set-name-save').onclick = async () => { if (!mayReload()) return; identity.display_name = $('set-name').value.trim(); await store.set(key('identity'), identity); location.reload(); };
  $('set-first-contact').onchange = async (e) => { if (!mayReload()) return; settings.first_contact_required = e.target.checked; await saveSettings(); location.reload(); };
  $('set-seal-presence').onchange = async (e) => { if (!mayReload()) return; settings.seal_presence = e.target.checked; await saveSettings(); location.reload(); };
  $('set-recording-accept').onchange = async (e) => { if (!mayReload()) return; settings.recording_accept = e.target.value; await saveSettings(); location.reload(); };
  $('presence-select').onchange = async (e) => { settings.presence = e.target.value || null; await saveSettings(); presenceSet(settings.presence); };
  $('audience-form').onsubmit = async (e) => {
    e.preventDefault();
    const name = $('audience-name').value.trim();
    if (!/^[a-z][a-z0-9-]{0,63}$/.test(name)) { $('audience-status').textContent = 'a-z, 0-9 and -, starting with a letter (P§6)'; return; }
    $('audience-status').textContent = '';
    $('audience-name').value = '';
    await audienceSet(name, $('audience-state').value);
  };
  for (const id of ['in-recording', 'call-recording']) {
    $(`${id}-accept`).onclick = () => callRecording(true);
    $(`${id}-decline`).onclick = () => callRecording(false);
  }
  $('set-record-keeper-save').onclick = () => setRecordKeeper($('set-record-keeper').value.trim());
  $('btn-become-keeper').onclick = becomeRecordKeeper;
  $('set-read-disclosed').onchange = async (e) => { settings.read_disclosed = e.target.checked; await saveSettings(); if (messenger) { messenger.set_read_disclosed(settings.read_disclosed, now()); await driveMailbox([]); } log(`read receipts ${settings.read_disclosed ? 'disclosed to the conversation' : 'kept to your own devices'}`, 'M§10.5'); };
  $('set-network-save').onclick = async () => {
    settings.relay = $('set-relay').value.trim();
    try { settings.ice = $('set-ice').value.trim() ? JSON.parse($('set-ice').value) : undefined; } catch { return alert('ICE servers must be a JSON array'); }
    settings.nodes = noneable($('set-nodes').value, true);
    settings.publish_hint = $('set-publish-hint').checked;
    const mbUri = noneable($('set-mailbox').value), mbDid = didFromInput($('set-mailbox-did').value);
    settings.mailbox = mbUri === null ? null : mbUri ? { uri: mbUri, did: mbDid } : undefined;
    await saveSettings(); ice = null; renderSettings(); connect(); startMessaging();
  };
  $('btn-export').onclick = exportToFile;
  $('device-add').onsubmit = async (e) => {
    e.preventDefault();
    const did = didFromInput($('device-did').value);
    if (!DID_DSIP_SPELLING.test(did)) return alert('a device DID is did:dsip: and 52 characters of a–z and 2–7 (§7.2)');
    if (!devices.some((d) => d.device === did)) devices.push({ device: did });
    await store.set(key('devices'), devices);
    $('device-did').value = '';
    renderDevices();
    reconcileDevices();   // M§12.3: with a mailbox, the new device joins the personal group and every conversation
  };
  $('btn-import').onclick = () => $('import-file').click();
  $('import-file').onchange = async (e) => { const f = e.target.files[0]; if (f) await importFromText(await f.text()); };
}

/** Settled once the page is up (test/hook.js, which the headless suites append to this file, waits for it). */
const booted = boot().catch(cannotStart);
