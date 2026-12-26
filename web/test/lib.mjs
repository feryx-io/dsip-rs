// Shared by the headless tests: launch a browser with fake media, make a person (a fresh storage context, so a fresh
// identity), and small waits. Env: BROWSER=firefox|chromium, URL=https://127.0.0.1:8443/.
import { execFileSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { chromium, firefox } from 'playwright';
import { exportIdentity } from '../host/identity-file.js';

export const URL = process.env.URL || 'https://127.0.0.1:8443/';
export const which = process.env.BROWSER || 'firefox';
export const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

export function checker() {
  let failures = 0;
  const check = (name, ok, extra = '') => { console.log(`[${ok ? 'PASS' : 'FAIL'}] ${name} ${extra}`); if (!ok) failures++; };
  check.failures = () => failures;
  check.fail = (msg) => { console.log(`[FAIL] ${msg}`); failures++; };
  return check;
}

/** A browser whose pages all have limits (`limited`), whoever opens them. SIGTERM is this file's (`stopped`), not
 *  Playwright's, which would close the browser before its pages were asked anything. */
export async function launch() {
  const browser = await start();
  const newContext = browser.newContext.bind(browser);
  browser.newContext = async (options) => {
    const ctx = await newContext(options);
    const newPage = ctx.newPage.bind(ctx);
    ctx.newPage = async () => limited(await newPage());
    return ctx;
  };
  const close = browser.close.bind(browser);
  browser.close = async () => {
    let timer;
    const late = new Promise((r) => { timer = setTimeout(() => r(console.log('  the browser did not close within 15 s')), 15000); });
    await Promise.race([close(), late]).finally(() => clearTimeout(timer));
  };
  process.once('SIGTERM', stopped);
  return browser;
}

function start() {
  if (which === 'chromium') {
    return chromium.launch({ headless: true, handleSIGTERM: false, args: ['--use-fake-ui-for-media-stream', '--use-fake-device-for-media-stream',
      '--disable-features=WebRtcHideLocalIpsWithMdns', '--ignore-certificate-errors', '--autoplay-policy=no-user-gesture-required'] });
  }
  return firefox.launch({ headless: true, handleSIGTERM: false, firefoxUserPrefs: {
    'media.navigator.streams.fake': true, 'media.navigator.permission.disabled': true,
    'media.peerconnection.ice.obfuscate_host_addresses': false, 'network.websocket.allowInsecureFromHTTPS': true,
    'media.autoplay.default': 0, 'media.autoplay.blocking_policy': 0,
    // The relay sends Cross-Origin-Opener-Policy, for which Firefox loads the page in another process; Playwright then misses
    // the load of some pages (7 of 219; none of 252 with this). The header is still sent, and Chromium still acts on it.
    'browser.tabs.remote.useCrossOriginOpenerPolicy': false,
  } });
}

/** What a page may take to answer, unless the test says otherwise. */
const ANSWER_MS = 30000;
/** Each page's name, for errors: its person's, once openPage has it. */
const names = new WeakMap();

/** `evaluate` for a function that may answer with a promise: the page writes down what came of it, and the test asks until it
 *  is there. Impl: the browser is not made to wait for the promise, since Chromium at times loses the answer ("Promise was
 *  collected", which Playwright words as a navigation) although the promise settled. Playwright sends a function as its
 *  source, so the one it is given says another. */
async function answerOf(evaluate, fn, arg) {
  if (typeof fn !== 'function') return evaluate(fn, arg);
  const source = `(arg) => {
    const answer = (${fn}
    )(arg);
    if (typeof answer?.then !== 'function') return { value: answer };
    const answers = (window.testAnswers ??= new Map()), id = Math.random();
    answers.set(id, null);
    answer.then((value) => answers.set(id, { value }), (error) => answers.set(id, { error }));
    return { id };
  }`;
  const { id, value } = await evaluate(Object.assign(() => {}, { toString: () => source }), arg);
  if (id === undefined) return value;
  for (let wait = 5; ; wait = Math.min(wait * 2, 100)) {
    const got = await evaluate((id) => {
      const answers = window.testAnswers, a = answers?.get(id);
      if (!answers?.has(id)) return { left: true };
      if (a) answers.delete(id);
      if (a && 'error' in a) throw a.error;
      return a;
    }, id);
    if (got?.left) throw new Error('the page was left before it answered');
    if (got) return got.value;
    await sleep(wait);
  }
}

/** `page`, with a limit on all that waits for it. Playwright gives `evaluate` and a locator's `count` none, and the one of
 *  `waitForFunction` is not kept when the page gets stuck during the wait: having run out, it first undoes in the page
 *  what it set up there, and waits for that. Page and locators both go through the main frame, so its methods are the ones wrapped; each may take its own timeout and 5 s
 *  more, so that Playwright's error comes first where there is one. `page.evaluate(fn, arg, { timeout })` asks for
 *  another limit than 30 s. */
function limited(page) {
  names.set(page, `page ${pages.push(page)}`);
  const within = (what, ms, work) => {
    const step = new Error().stack.split('\n').map((l) => /([\w-]+\.mjs:\d+):\d+\)?$/.exec(l)?.[1]).find((l) => l && !l.startsWith('lib.mjs'));
    let timer;
    work.catch(() => {});   // given up, it may still fail later
    const limit = new Promise((_, no) => { timer = setTimeout(() => no(new Error(`${names.get(page)}: the page did not answer ${what} within ${ms / 1000} s${step ? ` (${step})` : ''}`)), ms); });
    return Promise.race([work, limit]).finally(() => clearTimeout(timer));
  };
  const frame = page.mainFrame();
  const evaluateIn = frame.evaluate.bind(frame);
  const evaluate = (fn, arg) => answerOf(evaluateIn, fn, arg);
  page.evaluate = (fn, arg, { timeout = ANSWER_MS } = {}) => within('evaluate', timeout, evaluate(fn, arg));
  const limit = (on, name) => {
    const f = on[name].bind(on);
    on[name] = (...args) => {
      const own = args.find((a) => typeof a?.timeout === 'number')?.timeout ?? ANSWER_MS;
      const what = typeof args[0] === 'string' ? `${name} ${args[0]}` : name;
      return within(what, own + 5000, f(...args));
    };
  };
  for (const name of ['evaluate', 'evaluateHandle', 'waitForFunction', 'waitForSelector', 'waitForNavigation', 'goto', 'click', 'fill', 'press', 'check', 'uncheck',
    'selectOption', 'setInputFiles', 'textContent', 'innerText', 'innerHTML', 'inputValue', 'getAttribute', 'isVisible', 'isHidden', 'isChecked', 'isEnabled', 'isDisabled', '_queryCount']) limit(frame, name);
  for (const name of ['reload', 'close', 'bringToFront']) limit(page, name);
  return page;
}

/** run.sh ends a suite that is over its time with SIGTERM: what each page can still say, and what the suite started
 *  (the browser, a mailbox) is stopped with it. */
async function stopped() {
  console.log('  stopped before it was done; its pages:');
  await Promise.race([dump(...pages.filter((p) => !p.isClosed()).map((page) => ({ page, name: names.get(page) }))), sleep(40000)]);
  try { execFileSync('pkill', ['-TERM', '-P', String(process.pid)]); } catch { /* nothing left to stop */ }
  process.exit(1);
}

/** Every page opened, so a click that hangs on one can be compared with a click on another (clickDiag). */
const pages = [];
/** Each page's own `click`, before diagnoseClicks wrapped it: the probes use it, so they never probe themselves. */
const rawClick = new WeakMap();

/** A `page.click` that times out says which parts of the browser still take input (clickDiag) in its error. */
function diagnoseClicks(page) {
  const click = page.click.bind(page);
  rawClick.set(page, click);
  page.click = async (selector, options) => {
    try { return await click(selector, options); } catch (e) {
      if (!/Timeout \d+ms exceeded/.test(e.message)) throw e;
      const page_state = await pageDiag(page);
      const input = await clickDiag(page, selector);
      e.message = `${e.message.split('\n')[0]} (${selector}); page: ${JSON.stringify(page_state)}; input: ${JSON.stringify(input)}\n${e.message}`;
      throw e;
    }
  };
}

/** Submit form `#id` the way a person does from the keyboard: Enter in its first input. Implicit submission runs the
 *  same submit handler as a click on its submit button, without the mouse.
 *  Impl: Firefox CI has hung on clicks of form submit buttons (#162, #165, #167, #172): Playwright logs "performing
 *  click action" and nothing after; the page's timer keeps running and the mouse-down never reaches the page (focus
 *  stays on the input). Firefox's automation sends every mouse event of every page through one activation chain
 *  (window focus, tab switch, compositor flush) before delivering it; key presses do not use that chain. */
export async function submit(page, id) {
  await page.locator(`#${id} input`).first().press('Enter');
}

/** A fresh browser context (fresh storage, so a fresh identity) with a page at `url`, on the welcome screen. The page's
 *  Content-Security-Policy is off, since Playwright's `evaluate` needs the `eval` it refuses; with `policy` it is on, the
 *  test keeps to the DOM, and the page says on its console what the policy refused (headers.mjs). `init` runs in the page
 *  before its own scripts; `welcome: false` does not wait for the welcome screen. */
export async function openPage(browser, name, url = URL, { policy = false, init = null, welcome = true } = {}) {
  const ctx = await browser.newContext({ ignoreHTTPSErrors: true, bypassCSP: !policy, permissions: which === 'chromium' ? ['camera', 'microphone'] : [] });
  if (policy) await ctx.addInitScript(() => document.addEventListener('securitypolicyviolation', (e) => console.warn(`policy refused ${e.effectiveDirective} ${e.blockedURI}`)));
  if (init) await ctx.addInitScript(init);
  await ctx.addInitScript(heartbeat);
  await ctx.addInitScript(socketTap);
  const page = await ctx.newPage();
  names.set(page, name);
  diagnoseClicks(page);
  page.on('pageerror', (e) => console.log(`  [${name}] page error: ${e.message}`));
  page.on('console', (m) => { if (m.type() === 'error') console.log(`  [${name}] console: ${m.text()}`); });
  // a load that does not end (seen once, in presence.mjs): what it still waits for, and whether the relay answers meanwhile
  const open = new Set();
  page.on('request', (r) => open.add(r)); page.on('requestfinished', (r) => open.delete(r)); page.on('requestfailed', (r) => open.delete(r));
  await page.goto(url).catch(async (e) => {
    const at = Date.now();
    const relay = await page.context().request.get(new globalThis.URL(url).origin + '/style.css', { timeout: 10000 }).then((r) => `${r.status()} in ${Date.now() - at} ms`, (x) => x.message.split('\n')[0]);
    const state = await Promise.race([page.evaluate(() => document.readyState), sleep(3000).then(() => 'no answer from the page')]).catch((x) => x.message.split('\n')[0]);
    console.log(`  [${name}] the page did not load: not finished ${[...open].map((r) => r.url()).join(' ') || 'nothing'}; document ${state}; the relay asked now: ${relay}`);
    throw e;
  });
  if (welcome) await page.waitForSelector('#view-welcome:not(.hidden)');
  return { ctx, page };
}

/** A fresh browser context at `url` (default: the client's root), through the welcome screen, bound to the relay. */
export async function person(browser, name, url = URL) {
  const { ctx, page } = await openPage(browser, name, url);
  await page.fill('#welcome-name', name);
  await page.click('#welcome-continue');
  await ready(page);
  await published(page);
  const did = await page.evaluate(() => window.dsip.identity());
  return { ctx, page, did, name };
}

/** An identity file for an identity the CLI made (`dsip identity init`, did:web or did:key): its identity seed under
 *  `pass`, so a browser enrols as a device of it (the keys the fixture's documents and bindings name). */
export async function identityFile(dir, name, pass) {
  const meta = JSON.parse(readFileSync(`${dir}/identity.json`, 'utf8'));
  const seed = readFileSync(`${dir}/controller.key`, 'utf8').trim();
  return exportIdentity({ controller_seed_hex: seed, identity: meta.identity, display_name: name || meta.display_name }, pass);
}

/** A fresh browser context enrolled as a device of the identity in `file` (the welcome screen's import, passphrase
 *  answered through the dialog), bound to the relay. The dialog handler stays: later prompts get `pass` too. */
export async function enrolled(browser, name, file, pass, url = URL) {
  const { ctx, page } = await openPage(browser, name, url);
  page.on('dialog', (d) => d.accept(pass));
  await page.setInputFiles('#import-file', { name: 'identity.dsip-identity', mimeType: 'application/json', buffer: Buffer.from(file) });
  await ready(page);
  const did = await page.evaluate(() => window.dsip.identity());
  return { ctx, page, did, name };
}

/** A test's hold on what a page's sockets receive, from before the page's own scripts run: while
 *  `window.__tap.hold(text, url)` is true of a frame, the frame is kept back, until `window.__tap.release()` delivers
 *  what was kept, in order, or `window.__tap.drop()` loses it (a mailbox that never delivered it). Unset, it does
 *  nothing. */
function socketTap() {
  const Native = window.WebSocket;
  const tap = { hold: null, held: [] };
  tap.release = () => { tap.hold = null; for (const h of tap.held.splice(0)) h.fn.call(h.ws, h.ev); };
  tap.drop = () => { tap.hold = null; return tap.held.splice(0).length; };
  window.__tap = tap;
  window.WebSocket = class extends Native {
    set onmessage(fn) {
      super.onmessage = fn && ((ev) => {
        if (tap.hold && tap.hold(ev.data, this.url)) { tap.held.push({ fn, ev, ws: this }); return undefined; }
        return fn.call(this, ev);
      });
    }
    get onmessage() { return super.onmessage; }
  };
}

/** Keep back, on `p`'s sockets, every `items` frame carrying an item of `cls` in `group` (any group when null; M§5.4:
 *  a live push is one item): `window.__tap.release()` or `.drop()` ends it. */
export async function holdItems(p, cls, group = null) {
  await p.page.evaluate(([c, g]) => {
    window.__tap.held.length = 0;
    window.__tap.hold = (text) => {
      try {
        const f = JSON.parse(text);
        const b = f.payload.replace(/-/g, '+').replace(/_/g, '/');
        const body = JSON.parse(atob(b + '='.repeat((4 - (b.length % 4)) % 4)));
        return body.type === 'items' && (body.items || []).some((i) => i.class === c && (!g || i.group === g));
      } catch { return false; }
    };
  }, [cls, group]);
}

/** How many frames `p`'s sockets are keeping back. */
export const heldCount = (p) => p.page.evaluate(() => window.__tap.held.length);

/** A page timer every 250 ms: the longest gap between ticks says how long the main thread was ever held (pageDiag). */
function heartbeat() {
  window.__beat = Date.now(); window.__maxGap = 0;
  setInterval(() => { const n = Date.now(); window.__maxGap = Math.max(window.__maxGap, n - window.__beat); window.__beat = n; }, 250);
}

/** What the page is doing, for a failure report: whether it answers at all within 5 s (a held main thread does not),
 *  how long since its timer last ran, the longest gap so far, and the log's last lines. */
export async function pageDiag(page) {
  const probe = page.evaluate(() => ({
    readyState: document.readyState, since_beat_ms: window.__beat ? Date.now() - window.__beat : null, max_gap_ms: window.__maxGap ?? null,
    focused: document.activeElement?.id || document.activeElement?.tagName || null, view: document.querySelector('main > section:not(.hidden)')?.id || null,
    log_tail: (document.getElementById('log')?.textContent || '').trim().split('\n').slice(-4).map((l) => l.trim().slice(0, 160)),
  })).catch((e) => ({ evaluate_error: e.message.split('\n')[0] }));
  return Promise.race([probe, sleep(5000).then(() => ({ unresponsive: 'the page did not answer an evaluate within 5 s: its main thread is held' }))]);
}

/** After a click on `page` timed out: which parts of the browser still take input. Firefox's automation (Juggler) runs
 *  every mouse event of every page through one activation chain; typing does not use it. So: a key press on the same
 *  page, a click on another page, bringing the page to the front, and the same click again, each bounded by 5 s. */
export async function clickDiag(page, selector, keyTarget) {
  const out = {};
  const timed = async (name, f) => {
    const t = Date.now();
    out[name] = await Promise.race([f().then(() => `${Date.now() - t} ms`, (e) => `failed: ${e.message.split('\n')[0]}`),
      sleep(5500).then(() => 'no answer in 5.5 s')]);
  };
  if (keyTarget) await timed('key_same_page', () => page.press(keyTarget, 'Shift', { timeout: 5000 }));
  const other = pages.find((p) => p !== page && !p.isClosed());
  const raw = (p) => rawClick.get(p) || p.click.bind(p);
  if (other) await timed('click_other_page', () => raw(other)('nav button[data-view=contacts]', { timeout: 5000 }));
  await timed('bring_to_front', () => page.bringToFront());
  await timed('same_click_again', () => raw(page)(selector, { timeout: 5000, trial: true }));
  return out;
}

/** The contacts screen is up and the relay is bound (after a reload too). */
export async function ready(page) {
  await page.waitForSelector('#view-contacts:not(.hidden)');
  await page.waitForFunction(() => window.dsip && window.dsip.relay(), null, { timeout: 15000 });
}

/** Where the page publishes a reachability hint, a node has taken it: who calls this person finds their key (§10.4). */
export async function published(page) {
  if (!(await page.evaluate(() => /published on the nodes/.test(window.dsip.network())))) return;
  await page.waitForFunction(() => /hint published → .*accepted/.test(document.getElementById('log').textContent), null, { timeout: 15000 });
}

export const until = (page, fn, arg = null, timeout = 20000) => page.waitForFunction(fn, arg, { timeout });
/** For `addInitScript`: the page finds no Web Locks. */
export const withoutLocks = () => { Object.defineProperty(Navigator.prototype, 'locks', { value: undefined }); };
/** Until what `page` has asked to be stored so far is stored. */
export const saved = (page) => page.evaluate(() => window.dsip.saved());
export const state = (p) => p.page.evaluate(() => window.dsip.state());
export const logOf = (p) => p.page.textContent('#log');

/** Add `other` as a contact on `p`'s contacts screen. */
export async function addContact(p, other) {
  await p.page.fill('#contact-name', other.name);
  await p.page.fill('#contact-did', other.did);
  await submit(p.page, 'contact-add');
  await p.page.waitForFunction((did) => window.dsip.contacts().includes(did), other.did);
  // its row is drawn once it is stored: a page left before that has not kept it
  await p.page.locator('#contact-list li', { has: p.page.locator(`code.did:text-is("${other.did}")`) }).first().waitFor({ state: 'attached' });
}

/** Click the first button labelled `label` in `other`'s contact row. */
export async function rowButton(p, other, label) {
  const row = p.page.locator('#contact-list li', { has: p.page.locator(`code.did:text-is("${other.did}")`) });
  await row.locator(`button:text-is("${label}")`).click();
}

/** On failure: the last lines of everyone's log, so the cause is in the test output. */
export async function dump(...people) {
  for (const p of people) {
    if (!p) continue;
    const ask = (fn) => p.page.evaluate(fn, null, { timeout: 3000 });
    const lines = (await p.page.textContent('#log', { timeout: 3000 }).catch(() => '')).trim().split('\n');
    console.log(`--- ${p.name} (${await ask(() => window.dsip.state()).catch(() => '?')}) note: ${await ask(() => window.dsip.note()).catch(() => '')}`);
    // whether this page's main thread was ever held, and for how long (the heartbeat of openPage): a hung click
    // with a long max_gap_ms is the page; with a short one it is the browser or the driver
    const d = await pageDiag(p.page);
    console.log(`    page: ${d.unresponsive || d.evaluate_error || `max_gap_ms=${d.max_gap_ms} since_beat_ms=${d.since_beat_ms} view=${d.view} focused=${d.focused}`}`);
    for (const l of lines.slice(-(process.env.DUMP_ALL ? 999 : 14))) console.log('   ' + l);
  }
}

/** Click Call in `other`'s contact row on `p`. The contact list re-renders on many events, and a click that lands
 *  mid-render places no call, so confirm one started and click once more if not. */
export async function placeCall(p, other) {
  await rowButton(p, other, 'Call');
  if (!(await until(p.page, () => window.dsip.state() !== null, null, 3000).then(() => true, () => false))) {
    console.log(`  note: ${p.name}'s Call click placed no call; clicking again`);
    await rowButton(p, other, 'Call');
  }
}
