// What the page fetches from an address a peer named, in the browser (host/outbound.js by itself: outbound.mjs). A server
// this test runs stands for a host nobody here uses. An attachment there waits for a click that shows the host and the
// size; a body longer than declared, and a redirect, are given up; one in a conversation with nobody known waits even
// at our own mailbox. A did:web document is fetched under the same bounds. Run by test/run.sh.
import { createServer } from 'node:https';
import { readFileSync } from 'node:fs';
import { launch, person, until, addContact, rowButton, checker, dump, sleep, submit, logOf, which } from './lib.mjs';

const { FIXTURE } = process.env;
const check = checker();
const asked = [], sent = {}, serve = new Map();
const cors = { 'access-control-allow-origin': '*' };
const server = createServer({ cert: readFileSync(`${FIXTURE}/relay/cert.pem`), key: readFileSync(`${FIXTURE}/relay/key.pem`) }, (req, res) => {
  asked.push({ path: req.url, cookie: req.headers.cookie, referer: req.headers.referer });
  const what = serve.get(req.url);
  if (Buffer.isBuffer(what)) { res.writeHead(200, cors); return res.end(what); }
  if (what === 'endless') {
    res.writeHead(200, cors); sent[req.url] = 0;
    // at most 5 MB/s: sent as fast as it goes, how much is under way when the page gives up depends on the machine alone
    const more = setInterval(() => {
      if (res.destroyed || sent[req.url] >= 200 << 20) { clearInterval(more); return res.destroyed || res.end(); }
      if (!res.writableNeedDrain) { sent[req.url] += 1 << 20; res.write(Buffer.alloc(1 << 20)); }
    }, 200);
    return more;
  }
  if (what?.to) { res.writeHead(302, { ...cors, location: what.to }); return res.end(); }
  res.writeHead(404, cors); return res.end();
});
await new Promise((r) => server.listen(0, '127.0.0.1', r));
const HOST = `127.0.0.1:${server.address().port}`, BASE = `https://${HOST}/b`;
const count = (path) => asked.filter((a) => a.path === path).length;

const browser = await launch();
let alice, bob;
const bound = (p) => until(p.page, () => !!window.dsip.mailbox() && !!window.dsip.personalGroup(), null, 30000);
const audio = (p, sha) => p.page.evaluate((s) => { const c = window.dsip.conversations().find((x) => x.kind === 'direct'); const m = c && window.dsip.thread(c.group).find((x) => x.object.blob?.sha256 === s); return m ? { id: m.object.id, ...(window.dsip.media(m.object.id) || {}), el: undefined } : null; }, sha);
const reaches = async (p, sha, state, ms = 20000) => { for (let i = 0; i < ms / 250; i++) { const a = await audio(p, sha); if (a?.state === state) return a; await sleep(250); } return audio(p, sha); };
try {
  alice = await person(browser, 'Alice'); bob = await person(browser, 'Bob');
  await bound(alice); await bound(bob);
  // his mailbox has KeyPackages to give once they are uploaded, after his personal group is made (M§5.5)
  await until(bob.page, () => /◇ key_packages_uploaded/.test(document.getElementById('log').textContent), null, 30000);
  await addContact(alice, bob);
  await rowButton(alice, bob, 'Introduce');
  await submit(alice.page, 'introduce-form');
  await until(bob.page, () => window.dsip.requests().length === 1, null, 30000);
  await bob.page.click('#request-list button:text-is("Grant")');
  await until(alice.page, (did) => window.dsip.contactStatus(did) === 'they granted you', bob.did, 30000);
  await rowButton(alice, bob, 'Message');
  await until(alice.page, (did) => window.dsip.conversations().some((c) => c.kind === 'direct' && c.members.includes(did)), bob.did, 30000);
  await until(bob.page, () => window.dsip.conversations().some((c) => c.kind === 'direct'), null, 30000);
  const group = await alice.page.evaluate(() => window.dsip.conversations().find((c) => c.kind === 'direct').group);
  await bob.page.click('nav button[data-view=messages]');
  await bob.page.evaluate((g) => window.dsip.openConversation(g), group);
  const from = (size) => alice.page.evaluate(([g, b, n]) => window.dsip.sendAudioAt(g, b, n), [group, BASE, size]);
  /** The row of the message whose blob is `sha`, by its button. */
  const button = () => bob.page.locator('#thread button.fetch').last();

  // 1. an attachment at a host that is none of the mailboxes in use
  const one = await from(null);
  serve.set(`/b/${one.sha256}`, Buffer.from(one.sealed, 'base64url'));
  await bob.page.waitForSelector('#thread button.fetch', { timeout: 20000 });
  await sleep(6000);   // the retries for our own mailbox's copy go on meanwhile
  check('an attachment elsewhere is not fetched by itself', count(`/b/${one.sha256}`) === 0);
  check('its host and size are shown, with a button', (await button().textContent()) === `Load from ${HOST}` && (await bob.page.textContent('#thread')).includes(`voice message at ${HOST}, 4 kB`), await bob.page.textContent('#thread'));
  // a render that changes nothing leaves the thread as it is, and where it was scrolled to; a press goes on across one
  await bob.page.evaluate(() => {
    const th = document.getElementById('thread'), w = /** @type {any} */ (window);
    th.style.cssText = 'height: 60px; min-height: 0; overflow-y: scroll'; th.scrollTop = 0;
    w.gone = 0; w.watch = new MutationObserver((l) => { for (const c of l) w.gone += c.removedNodes.length; });
    w.watch.observe(th, { childList: true, subtree: true });
  });
  await sleep(6000);   // the messaging timer renders every 5 s
  const still = await bob.page.evaluate(() => { const th = document.getElementById('thread'), w = /** @type {any} */ (window); w.watch.disconnect(); const at = [w.gone, th.scrollTop, th.scrollHeight > th.clientHeight]; th.style.cssText = ''; return at; });
  check('nothing in the thread is replaced or scrolled while nothing changes', still[0] === 0 && still[1] === 0 && still[2], JSON.stringify(still));
  // left and come back to, a conversation opens at its end
  const end = await bob.page.evaluate(async () => {
    const th = document.getElementById('thread'), nav = (v) => /** @type {HTMLElement} */ (document.querySelector(`nav button[data-view=${v}]`)).click();
    th.style.cssText = 'height: 60px; min-height: 0; overflow-y: scroll'; th.scrollTop = 0;
    nav('contacts'); nav('messages');
    const at = [th.scrollTop, th.scrollHeight - th.clientHeight]; th.style.cssText = ''; return at;
  });
  check('come back to, the conversation opens at its end', end[1] > 0 && end[1] - end[0] < 2, JSON.stringify(end));
  await button().hover();
  await bob.page.mouse.down();
  await sleep(6000);
  await bob.page.mouse.up();
  const got = await reaches(bob, one.sha256, 'ready');
  check('a press on the button counts though the page rendered before its release', got?.state === 'ready', JSON.stringify(got));
  const keys = await bob.page.evaluate(() => window.dsip.mediaKeys());
  check('a blob is known by its conversation, its sender and its id', keys.length === 1 && keys[0][0] === group && keys[0][1] === alice.did && keys[0][2] === got.id, JSON.stringify(keys));
  check('asked for, it is fetched from there, verified and opened', got?.state === 'ready' && got.from === `${BASE}/${one.sha256}` && count(`/b/${one.sha256}`) === 1, JSON.stringify(got));
  const how = asked.find((a) => a.path === `/b/${one.sha256}`);
  check('without a cookie or a referrer', how && !how.cookie && !how.referer, JSON.stringify(how));

  // 2. a body that goes on past the declared size
  const two = await from(null);
  serve.set(`/b/${two.sha256}`, 'endless');
  await until(bob.page, (n) => document.querySelectorAll('#thread button.fetch').length === n, 1, 20000);
  await button().click();
  const long = await reaches(bob, two.sha256, 'failed');
  await sleep(500);
  check('a body longer than declared is given up, and not tried again', long?.state === 'failed' && /mismatch/.test(long.why) && count(`/b/${two.sha256}`) === 1, JSON.stringify(long));
  check('without having been read whole', sent[`/b/${two.sha256}`] < 32 << 20, `${sent[`/b/${two.sha256}`]} bytes sent`);

  // 3. a redirect
  const three = await from(null);
  serve.set(`/b/${three.sha256}`, { to: '/elsewhere' });
  serve.set('/elsewhere', Buffer.from(three.sealed, 'base64url'));
  await until(bob.page, (n) => document.querySelectorAll('#thread button.fetch').length === n, 1, 20000);
  await button().click();
  await reaches(bob, three.sha256, 'retry');
  check('a redirect is not followed', count(`/b/${three.sha256}`) >= 1 && count('/elsewhere') === 0);

  // 4. one that says it is larger than the page opens
  const four = await from(64 << 20);
  const big = await reaches(bob, four.sha256, 'failed');
  check('one declared larger than the page opens is not fetched, and it says so', big?.state === 'failed' && /67\.1 MB, more than this page opens \(33\.6 MB\)/.test(big.why) && count(`/b/${four.sha256}`) === 0, JSON.stringify(big));

  // 5. a conversation with nobody Bob knows: no contact, no grant of his, nothing he wrote
  await bob.page.click('nav button[data-view=contacts]');
  await addContact(bob, alice);
  await rowButton(bob, alice, 'Revoke grant');
  await until(bob.page, (did) => !/you granted/.test(window.dsip.contactStatus(did)), alice.did, 10000);
  await rowButton(bob, alice, 'Remove');
  await until(bob.page, (did) => !window.dsip.contacts().includes(did), alice.did, 10000);
  await bob.page.click('nav button[data-view=messages]');
  await alice.page.click('nav button[data-view=messages]');
  await alice.page.evaluate((g) => window.dsip.openConversation(g), group);
  const voice = await alice.page.evaluate(() => window.dsip.recordVoice(1200));
  const waits = await reaches(bob, voice.sha256, 'ask');
  await sleep(1500);
  check('among people he does not know, one at his own mailbox waits too', (await audio(bob, voice.sha256))?.state === 'ask', JSON.stringify(waits));
  await bob.page.click('nav button[data-view=contacts]');
  await addContact(bob, alice);
  await bob.page.click('nav button[data-view=messages]');
  const known = await reaches(bob, voice.sha256, 'ready');
  check('once she is a contact it is fetched, from his mailbox', known?.state === 'ready' && !known.from.includes(HOST), JSON.stringify(known));

  // 6. a did:web document
  const web = `did:web:${HOST.replace(':', '%3A').replace('127.0.0.1', 'localhost')}`;
  serve.set('/a/did.json', { to: '/b/did.json' }); serve.set('/b/did.json', Buffer.from('{}')); serve.set('/c/did.json', 'endless');
  const resolve = async (did) => { await bob.page.evaluate((d) => window.dsip.resolveDid(d), did); return (await logOf(bob)).split('\n').filter((l) => l.includes(`resolve`) && l.includes(did)).pop() || ''; };
  check('a document is fetched', /resolved did:web/.test(await resolve(`${web}:b`)) && count('/b/did.json') === 1, await resolve(`${web}:b`));
  // before the host fails below: one that did is left alone for a minute
  const member = (did, ms) => bob.page.evaluate(([d, n]) => window.dsip.memberDocument(d, n), [did, ms]);
  setTimeout(() => serve.set('/m/did.json', Buffer.from(JSON.stringify({ id: `${web}:m`, verificationMethod: [] }))), 1500);
  const doc = await member(`${web}:m`, 15000);
  check("a member's document is asked for until it is there (M§6.2)", doc?.id === `${web}:m` && count('/m/did.json') > 1, `${JSON.stringify(doc)} ${count('/m/did.json')}`);
  serve.set('/n/did.json', Buffer.from(JSON.stringify({ id: `${web}:m`, verificationMethod: [] })));
  check("and another's is not taken for it", (await member(`${web}:n`, 1500)) === null && count('/n/did.json') > 0);
  const over = await resolve(`${web}:c`);
  check('one over the bound is given up', /could not resolve .*over 262144 bytes/.test(over) && sent['/c/did.json'] < 32 << 20, over);
  const before = count('/b/did.json');
  check('a redirect to another is not followed', /could not resolve/.test(await resolve(`${web}:a`)) && count('/a/did.json') === 1 && count('/b/did.json') === before);
  const inside = await resolve('did:web:printer.local');
  check('a host on a private network is not asked', /printer\.local is not asked: a name on a private network/.test(inside), inside);
} catch (e) {
  check.fail(e.stack || e.message);
  await dump(...[alice, bob].filter(Boolean));
}
await browser.close();
server.closeAllConnections(); server.close();
console.log(`\n${which} fetching: ${check.failures()} failure(s)`);
process.exit(check.failures() ? 1 : 0);
