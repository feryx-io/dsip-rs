// Headless test of a call whose key was not found (§10.4 "A key that was not found", spec-gap 257):
//   1. Alice calls a DID no node knows: she is asked, with the focus on Cancel, and nothing has been sent; Escape and
//      Cancel place no call.
//   2. "Call anyway" sends that one invite in clear; the next call asks again.
//   3. Bob has published nothing. "Try again" asks the nodes again; "Call anyway" reaches him, and both call screens say
//      for as long as the call lasts that its start was not sealed.
//   4. Bob calls while Alice is being asked about another call: the question closes and his call rings.
//   5. Carol's hint is there, and the node refuses the first question (429): Alice is not asked, and the call is sealed.
// Run by test/run.sh.
import { launch, person, openPage, ready, until, addContact, rowButton, checker, dump, which } from './lib.mjs';

const check = checker();
const NOBODY = { name: 'Nobody', did: 'did:dsip:' + 'a'.repeat(52) };

/** What `page` sends to its relays from now on: the payloads of its signed frames. */
function sentBy(page) {
  const sent = [];
  page.on('websocket', (ws) => ws.on('framesent', ({ payload }) => {
    try { sent.push(JSON.parse(Buffer.from(JSON.parse(payload).payload, 'base64url').toString())); } catch { /* not a signed frame */ }
  }));
  return sent;
}
const invites = (sent, to) => sent.filter((p) => p.type === 'invite' && p.to === to);

/** A person who publishes no hint: the nodes do not hear of them. */
async function unpublished(browser, name) {
  const { ctx, page } = await openPage(browser, name);
  await ctx.route('**/dsip/v1/hints', (r) => (r.request().method() === 'POST' ? r.abort() : r.continue()));
  const sent = sentBy(page);
  await page.fill('#welcome-name', name);
  await page.click('#welcome-continue');
  await ready(page);
  return { ctx, page, name, sent, did: await page.evaluate(() => window.dsip.identity()) };
}

const shown = (p, id) => p.page.waitForSelector(`#${id}:not(.hidden)`, { timeout: 20000 });
const hidden = (p, id) => p.page.waitForSelector(`#${id}`, { state: 'hidden', timeout: 20000 });
const visible = (p, id) => p.page.evaluate((i) => !document.getElementById(i).classList.contains('hidden'), id);
const idle = (p) => until(p.page, () => window.dsip.state() === null);
/** Call `other` and wait for the question. */
async function asked(p, other) {
  await p.page.waitForSelector('#view-contacts:not(.hidden)', { timeout: 20000 });
  await rowButton(p, other, 'Call');
  await shown(p, 'view-clear-ask');
}

const browser = await launch();
let alice, bob, carol;
try {
  alice = await unpublished(browser, 'Alice');
  bob = await unpublished(browser, 'Bob');
  carol = await person(browser, 'Carol');
  // the page asks about its contacts for their presence too: until step 5 it hears nothing of Carol
  let carolAt = 'away', refused = 0;
  await alice.ctx.route(`**/dsip/v1/hints/${encodeURIComponent(carol.did)}`, (r) => {
    if (carolAt === 'away') return r.abort();
    if (carolAt === 'there') return r.continue();
    carolAt = 'there'; refused++;
    return r.fulfill({ status: 429, headers: { 'retry-after': '1' }, body: 'rate-limited' });
  });
  await addContact(alice, NOBODY); await addContact(alice, bob); await addContact(alice, carol);

  // 1. asked before anything is sent
  await asked(alice, NOBODY);
  check('1: a key that was not found is said and asked about', (await alice.page.textContent('#clear-did')) === NOBODY.did && (await alice.page.textContent('#clear-name')) === 'Nobody');
  check('1: Cancel is the default', (await alice.page.evaluate(() => document.activeElement.id)) === 'clear-cancel');
  check('1: nothing was sent', invites(alice.sent, NOBODY.did).length === 0);
  await alice.page.keyboard.press('Escape');
  await hidden(alice, 'view-clear-ask'); await idle(alice);
  await asked(alice, NOBODY);
  await alice.page.keyboard.press('Enter');
  await hidden(alice, 'view-clear-ask'); await idle(alice);
  check('1: Escape, and Enter where the focus is, place no call', invites(alice.sent, NOBODY.did).length === 0);

  // 2. the choice is for one call
  await asked(alice, NOBODY);
  await alice.page.click('#clear-anyway');
  await until(alice.page, () => /→ invite/.test(document.getElementById('log').textContent));
  await idle(alice);
  const [inClear, ...more] = invites(alice.sent, NOBODY.did);
  check('2: "Call anyway" sends the invite in clear', more.length === 0 && !!inClear?.transports && !inClear.sealed);
  await asked(alice, NOBODY);
  check('2: the next call asks again', invites(alice.sent, NOBODY.did).length === 1);
  await alice.page.click('#clear-cancel');
  await idle(alice);

  // 3. a person who can be reached, whose key no node has
  await asked(alice, bob);
  const lookups = () => alice.page.evaluate((s) => document.getElementById('log').textContent.split(s).length - 1, 'was not found');
  const before = await lookups();
  await alice.page.click('#clear-again');
  await until(alice.page, (n) => document.getElementById('log').textContent.split('was not found').length - 1 > n, before);
  await shown(alice, 'view-clear-ask');
  check('3: "Try again" asks the nodes again, and then the person', invites(alice.sent, bob.did).length === 0);
  await alice.page.click('#clear-anyway');
  await shown(bob, 'view-incoming');
  await shown(alice, 'call-clear');
  await bob.page.click('#btn-accept');
  for (const p of [alice, bob]) await until(p.page, () => window.dsip.state() === 'ACTIVE');
  await shown(bob, 'call-clear');
  check('3: both call screens say that its start was not sealed', (await visible(alice, 'call-clear')) && /not sealed/.test(await bob.page.textContent('#call-clear')));
  const answer = bob.sent.find((p) => p.type === 'answer');
  check('3: Bob\'s answer is sealed: Alice\'s key came with her invite', !!answer?.sealed && !answer.transports);
  await until(alice.page, async () => (await window.dsip.inboundPackets()) > 20);
  check('3: and go on saying it during the call', (await visible(alice, 'call-clear')) && (await visible(bob, 'call-clear')));
  await alice.page.click('#btn-hangup');
  await idle(alice); await idle(bob);
  const later = alice.sent.filter((p) => p.type === 'info');
  check('3: what Alice sent during the call was sealed to his device', later.every((p) => p.sealed), `${later.length} info`);

  // 4. a call that comes in closes the question (Alice's key came to Bob with her call)
  await addContact(bob, alice);
  await asked(alice, NOBODY);
  await bob.page.waitForSelector('#view-contacts:not(.hidden)', { timeout: 20000 });
  await rowButton(bob, alice, 'Call');
  await shown(alice, 'view-incoming');
  check('4: an incoming call closes the question; nothing was sent for it', !(await visible(alice, 'view-clear-ask')) && invites(alice.sent, NOBODY.did).length === 1);
  check('4: Bob, who holds her key by now, was not asked', !(await visible(bob, 'view-clear-ask')) && !(await visible(bob, 'call-clear')));
  await alice.page.click('#btn-decline');
  await idle(alice); await idle(bob);

  // 5. a refusal for a moment is not the end of the lookup
  carolAt = 'busy';
  await alice.page.waitForSelector('#view-contacts:not(.hidden)', { timeout: 20000 });
  await rowButton(alice, carol, 'Call');
  await shown(carol, 'view-incoming');
  const [toCarol] = invites(alice.sent, carol.did);
  check('5: the node refused once and was asked again; the invite is sealed', refused === 1 && !!toCarol?.sealed && !toCarol.transports && /: 429 from [^]*: 1 record/.test(await alice.page.textContent('#log')));
  await carol.page.click('#btn-accept');
  for (const p of [alice, carol]) await until(p.page, () => window.dsip.state() === 'ACTIVE' && window.dsip.sealed() === true);
  check('5: no notice on a sealed call', !(await visible(alice, 'call-clear')) && !(await visible(carol, 'call-clear')));
  await alice.page.click('#btn-hangup');
  await idle(alice); await idle(carol);
} catch (e) {
  check.fail(`exception: ${e.stack || e}`);
  await dump(alice, bob, carol);
} finally {
  await browser.close();
}
console.log(`\n${which} clear-call: ${check.failures()} failure(s)`);
process.exit(check.failures() ? 1 : 0);
