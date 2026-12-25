// People update one at a time. Two people who know each other, on the client and services of the release before DSIP's 30-day
// bound on a device delegation (v2026.12.20: their devices' delegations last a year), then the services of this checkout,
// then its client: first one of them, then the other. What waited is delivered, they write and call in every combination,
// and nothing sent on the way is lost. Run by test/upgrade.sh, which fetches that release.
//
// The operator's transition settings are on: `--hello-uri optional` and `--delegation-lifetime optional` at the services,
// `delegation_lifetime` and `grant_claims` in the client's config.json (web/README.md; spec-gaps 219, 231, 242).
import { spawn } from 'node:child_process';
import { connect } from 'node:net';
import { readFileSync, writeFileSync, openSync, existsSync } from 'node:fs';
import { launch, person, ready, until, addContact, rowButton, placeCall, checker, dump, sleep, submit, logOf } from './lib.mjs';

const { D, OLDBIN, NEWBIN, OLDWEB, NEWWEB } = process.env;
const P = Number(process.env.PORT || 18443), [RELAY, MBX_A, MBX_B, NODE] = [P, P + 1000, P + 1001, P + 2000];
const URL = `https://127.0.0.1:${RELAY}/`;
const TRANSITION = ['--hello-uri', 'optional', '--delegation-lifetime', 'optional'];
const check = checker();
let procs = [];

// ---- the services: `old`, the release's, or `new`, this checkout's, over the same state
function run(gen, name, tag, args) {
  const out = openSync(`${D}/${name}${tag}-${gen}.log`, 'a');
  const p = spawn(`${gen === 'old' ? OLDBIN : NEWBIN}/${name}`, args, { stdio: ['ignore', out, out] });
  p.on('exit', (code) => { if (!p.stopping) console.log(`  ${name}${tag} (${gen}) ended by itself: ${code}`); });
  procs.push(p);
}
async function stop() {
  for (const p of procs) { p.stopping = true; p.kill('SIGTERM'); }
  await Promise.all(procs.map((p) => p.exitCode !== null || p.signalCode ? 0 : Promise.race([new Promise((r) => p.once('exit', r)), sleep(8000).then(() => p.kill('SIGKILL'))])));
  procs = [];
}
async function listening(port) {
  for (let i = 0; i < 100; i++) {
    if (await new Promise((r) => { const s = connect(port, '127.0.0.1', () => { s.destroy(); r(true); }); s.on('error', () => r(false)); })) return;
    await sleep(200);
  }
  throw new Error(`nothing listens on ${port}`);
}
async function start(gen) {
  const now = gen === 'new', node = `http://127.0.0.1:${NODE}`;
  run(gen, 'dsip-node', '', ['--http', `127.0.0.1:${NODE}`, '--overlay-listen', `/ip4/127.0.0.1/tcp/${P + 3000}`, '--state-dir', `${D}/node`, '--http-requests-per-ip-per-min', '0',
    ...(now ? ['--delegation-lifetime', 'optional'] : [])]);
  const first = !existsSync(`${D}/mbx-a/cert.pem`);
  for (const [n, port] of [['a', MBX_A], ['b', MBX_B]]) {
    run(gen, 'dsip-mailbox', `-${n}`, ['--listen', `127.0.0.1:${port}`, '--state', `${D}/mbx-${n}`, '--serve-any', '16', '--hints-node', node, '--ca', `${D}/mbx-ca.pem`,
      ...(now ? [...TRANSITION, '--serve-uri', `wss://127.0.0.1:${port}/dsip`] : [])]);
  }
  for (const port of [MBX_A, MBX_B, NODE]) await listening(port);
  if (first) writeFileSync(`${D}/mbx-ca.pem`, readFileSync(`${D}/mbx-a/cert.pem`, 'utf8') + readFileSync(`${D}/mbx-b/cert.pem`, 'utf8'));
  writeFileSync(`${D}/client.json`, JSON.stringify({ nodes: [`https://127.0.0.1:${RELAY}`], publish_hint: true, mailbox: { uri: `wss://127.0.0.1:${MBX_A}/dsip`, did: readFileSync(`${D}/mbx-a/service.did`, 'utf8').trim() },
    ...(now ? { delegation_lifetime: 'optional', grant_claims: 'omitted' } : {}) }));
  run(gen, 'dsip-relay', '', ['--listen', `127.0.0.1:${RELAY}`, '--state', `${D}/relay`, '--www', now ? NEWWEB : OLDWEB, '--client-config', `${D}/client.json`, '--node-proxy', `127.0.0.1:${NODE}`,
    ...(now ? [...TRANSITION, '--serve-uri', `wss://127.0.0.1:${RELAY}/dsip`] : [])]);
  await listening(RELAY);
}

// ---- what two people do
const bound = (p) => until(p.page, () => !!window.dsip.mailbox() && !!window.dsip.personalGroup(), null, 60000);
const conv = (p, o) => p.page.evaluate((d) => window.dsip.conversations().find((c) => c.kind === 'direct' && c.peer === d)?.group || null, o.did);
const has = (p, o, text, ms = 60000) => conv(p, o).then((g) => until(p.page, ([g, t]) => window.dsip.thread(g).some((m) => m.object.text === t), [g, text], ms)).then(() => true, () => false);
async function say(from, to, text) {
  await from.page.evaluate((g) => window.dsip.openConversation(g), await conv(from, to));
  await from.page.evaluate((t) => { window.dsip.sendText(t); }, text);
}
async function chat(step, a, b) {
  for (const [f, t] of [[a, b], [b, a]]) {
    const text = `${step}: ${f.name} to ${t.name}`;
    await say(f, t, text);
    check(`${step}: a message, ${f.name} → ${t.name}`, await has(t, f, text));
  }
}
async function call(step, a, b) {
  const what = `${step}: a call, ${a.name} → ${b.name}`;
  try {
    for (const p of [a, b]) await p.page.click('nav button[data-view=contacts]');
    await placeCall(a, b);
    await b.page.waitForSelector('#view-incoming:not(.hidden)', { timeout: 30000 });
    await b.page.click('#btn-accept');
    for (const p of [a, b]) await until(p.page, () => window.dsip.state() === 'ACTIVE');
    for (const p of [a, b]) await until(p.page, async () => (await window.dsip.inboundPackets()) > 20);
    await a.page.click('#btn-hangup');
    for (const p of [a, b]) await until(p.page, () => window.dsip.state() === null);
    check(what, true);
  } catch (e) { check(what, false, `${e.message.split('\n')[0]}; ${await a.page.evaluate(() => window.dsip.note())}`); throw e; }
}
/** An old page may publish two hints in one second, and a node takes the first of them only (spec-gap 233), which names no
 *  mailbox: publish again, alone in its second. */
async function republish(p) {
  await sleep(2100);
  const n = (await logOf(p)).split('+ mailbox').length;
  await p.page.evaluate(() => { window.dsip.setNetwork({ publish: true }); });
  await until(p.page, (n) => document.getElementById('log').textContent.split('+ mailbox').length > n, n, 30000);
}
async function away(p) { await p.page.evaluate(() => window.dsip.saved()); await p.page.goto('about:blank'); }
async function back(p) { await p.page.goto(URL); await ready(p.page); await bound(p); }

let browser, alice, bob;
try {
  await start('old');
  browser = await launch();
  // the driver's polling needs eval, which the page's policy refuses after a navigation
  const context = browser.newContext.bind(browser);
  browser.newContext = (o) => context({ ...o, bypassCSP: true });
  alice = await person(browser, 'Alice', URL); bob = await person(browser, 'Bob', URL);
  await bound(alice);
  // Bob at another mailbox: a hub, and what one mailbox deposits at the other
  const didB = readFileSync(`${D}/mbx-b/service.did`, 'utf8').trim();
  await bob.page.evaluate((m) => window.dsip.setMailbox(m), { uri: `wss://127.0.0.1:${MBX_B}/dsip`, did: didB });
  await until(bob.page, (d) => window.dsip.mailbox() === d && !!window.dsip.personalGroup(), didB, 60000);
  await until(bob.page, () => /hint published → .*mailbox .*accepted/.test(document.getElementById('log').textContent), null, 30000);
  await sleep(2000);
  await addContact(alice, bob); await addContact(bob, alice);
  await rowButton(alice, bob, 'Introduce'); await submit(alice.page, 'introduce-form');
  await until(bob.page, () => window.dsip.requests().length === 1);
  await bob.page.click('#request-list button:text-is("Grant")');
  await until(alice.page, (d) => window.dsip.contactStatus(d) === 'they granted you', bob.did);
  await rowButton(alice, bob, 'Message');
  await until(bob.page, (d) => window.dsip.conversations().some((c) => c.kind === 'direct' && c.peer === d), alice.did, 40000);
  await chat('the old release', alice, bob);
  const lasts = await alice.page.evaluate(async () => { const d = JSON.parse((await (await import('./host/store.js')).store.get('identity')).delegation); const p = JSON.parse(atob(d.payload.replace(/-/g, '+').replace(/_/g, '/'))); return (p.expires_at - p.issued_at) / 86400; });
  check('the old client\'s delegation lasts longer than 30 days: this test is about something', lasts > 30, `${lasts} days`);
  await away(bob);
  await say(alice, bob, 'while the services were old'); await sleep(3000);
  await stop();

  console.log('== the services updated; Bob on the new page, Alice still on the old one');
  await start('new');
  await back(bob);
  await until(alice.page, () => window.dsip.relay() && window.dsip.mailbox(), null, 90000);
  await republish(alice);
  check('what waited in the old mailbox reaches the new page', await has(bob, alice, 'while the services were old'));
  await chat('one of them updated', alice, bob);
  await call('one of them updated', alice, bob); await call('one of them updated', bob, alice);

  console.log('== Alice on the new page too');
  await say(alice, bob, 'the last from the old page');
  check('the last message of the old page arrives', await has(bob, alice, 'the last from the old page'));
  await away(alice); await back(alice);
  await chat('both updated', alice, bob);
  await call('both updated', alice, bob); await call('both updated', bob, alice);
  const thread = await bob.page.evaluate((g) => window.dsip.thread(g).map((m) => m.object.text).filter(Boolean), await conv(bob, alice));
  check('nothing is lost or doubled', thread.length === 8 && new Set(thread).size === 8, JSON.stringify(thread));
} catch (e) { check.fail(e.message.split('\n').slice(0, 3).join(' ')); await dump(alice, bob); }
await stop();
await Promise.race([browser?.close(), sleep(8000)]);
console.log(`${check.failures()} failure(s)`);
process.exit(check.failures() ? 1 : 0);
