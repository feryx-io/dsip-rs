// One tab at a time uses what the browser keeps (host/one-page.js). A second tab of the same profile starts nothing and
// writes nothing while the first runs, goes on when that one is closed, and has it give way when the person says so,
// except in a call; what one tab did is there in the next. Run by test/run.sh.
import { addContact, placeCall, launch, person, ready, until, checker, dump, sleep, saved, URL, which } from './lib.mjs';

const check = checker();
const browser = await launch();
const people = [];
const elsewhere = (page) => page.waitForSelector('#view-elsewhere:not(.hidden)', { timeout: 15000 }).then(() => true, () => false);
const log = (page, re) => page.evaluate((r) => new RegExp(r).test(document.getElementById('log').textContent), re);
/** Whether the thread of `group` has the message, as the page's messenger keeps it: the personal group is not on the screen. */
const has = (page, group) => until(page, (g) => window.dsip.thread(g).some((m) => m.object.text === 'from the second tab'), group, 10000).then(() => true, () => false);
try {
  const alice = await person(browser, 'Alice'); people.push(alice);
  const first = alice.page;
  await until(first, () => !!window.dsip.personalGroup());
  const second = await alice.ctx.newPage();
  second.on('pageerror', (e) => console.log(`  [Alice, tab 2] page error: ${e.message}`));
  await second.goto(URL);
  check('a second tab says that DSIP is open in another', await elsewhere(second));
  await sleep(3000);
  check('it binds nowhere and makes no identity', !(await log(second, '→ hello|← hello|identity did:')) && !(await second.isVisible('#view-welcome')) && !(await second.evaluate(() => !!window.dsip)));
  check('the first tab goes on, bound', !!(await first.evaluate(() => window.dsip.relay())) && !/elsewhere/.test(await first.textContent('#relay-status')));

  await second.click('#elsewhere-use');
  await ready(second);
  check('asked to, the first gives way and waits', await elsewhere(first));
  check('the second is the same device', (await second.evaluate(() => window.dsip.identity())) === alice.did);
  const gid = await second.evaluate(() => window.dsip.personalGroup());
  await second.evaluate(async (g) => { window.dsip.openConversation(g); await window.dsip.sendText('from the second tab'); }, gid);
  check('a message is sent in it', await has(second, gid));
  await saved(second);
  await second.close();
  await ready(first);
  check('the first goes on when the second is closed', (await first.evaluate(() => window.dsip.identity())) === alice.did);
  check('and has what was sent there', await has(first, gid));

  // in a call the first does not give way
  const bob = await person(browser, 'Bob'); people.push(bob);
  await first.click('nav button[data-view=contacts]');
  await addContact(alice, bob);
  await placeCall(alice, bob);
  await until(first, () => window.dsip.state() !== null);
  const third = await alice.ctx.newPage();
  await third.goto(URL);
  await elsewhere(third);
  await third.click('#elsewhere-use');
  check('in a call it does not, and the other tab says why', await third.waitForSelector('#elsewhere-busy:not(.hidden)', { timeout: 10000 }).then(() => true, () => false)
    && (await first.evaluate(() => window.dsip.state())) !== null);
} catch (e) {
  check.fail(e.stack || e.message);
  await dump(...people);
}
await browser.close();
console.log(`\n${which} one-page: ${check.failures()} failure(s)`);
process.exit(check.failures() ? 1 : 0);
