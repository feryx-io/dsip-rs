// Headless mailbox release test (M§4.1, M§4.3, M§5.7; 2.0, spec-gap 237): one of Alice's devices asks her mailbox to release
// her identity. Nothing is deleted for 604,800 s: her other device, bound all the while, is told when it will be, shows
// it, and cancels it; both devices then show nothing any more, and both are still served. Run by test/run.sh.
import { launch, person, enrolled, until, checker, dump, logOf } from './lib.mjs';

const MAILBOX_A_DID = process.env.MAILBOX_A_DID;
const T_RELEASE = 604800;
const check = checker();
const browser = await launch();
let alice, laptop;
const bound = (p) => until(p.page, (d) => window.dsip.mailbox() === d, MAILBOX_A_DID, 20000);
const releaseAt = (p) => p.page.evaluate(() => window.dsip.releaseAt());
// the client knows of a change at once, and shows and logs it once its state is stored
const notice = (p, there) => until(p.page, (t) => document.getElementById('mailbox-release').classList.contains('hidden') === !t, there, 20000);
const logged = (p, re) => until(p.page, (src) => new RegExp(src).test(document.getElementById('log').textContent), re.source, 20000);
const shown = (p) => p.page.evaluate(() => !document.getElementById('mailbox-release').classList.contains('hidden'));
try {
  alice = await person(browser, 'Alice');
  await bound(alice);
  await until(alice.page, () => !!window.dsip.personalGroup(), null, 20000);
  const file = await alice.page.evaluate(() => window.dsip.exportIdentity('correct horse battery'));
  laptop = await enrolled(browser, 'Alice laptop', file, 'correct horse battery');
  await bound(laptop);
  check('no release waits, and nothing is shown', (await releaseAt(alice)) === null && (await releaseAt(laptop)) === null && !(await shown(alice)) && !(await shown(laptop)));

  const asked = Date.now() / 1000;
  await alice.page.evaluate(() => window.dsip.releaseMailbox());
  await until(alice.page, () => window.dsip.releaseAt() !== null, null, 20000);
  const at = await releaseAt(alice);
  check('the device that asked is told when the release takes effect: in 604,800 s', Math.abs(at - asked - T_RELEASE) < 30, `${at - asked}`);
  await until(laptop.page, () => window.dsip.releaseAt() !== null, null, 30000);
  check('the other device, bound all along, is told the same time', (await releaseAt(laptop)) === at);
  await logged(laptop, /◇ release_waiting /); await logged(alice, /◇ release_waiting /);
  check('and that it did not ask', /◇ release_waiting .*asked_here=false/.test(await logOf(laptop)) && /◇ release_waiting .*asked_here=true/.test(await logOf(alice)));
  await laptop.page.click('nav button[data-view=messages]');
  await notice(laptop, true);
  check('it shows it, with a way to keep the mailbox', (await shown(laptop)) && /deletes everything it holds/.test(await laptop.page.textContent('#mailbox-release-text')));

  await until(laptop.page, () => !document.getElementById('btn-keep-mailbox').disabled, null, 20000);
  await laptop.page.click('#btn-keep-mailbox');
  await until(laptop.page, () => window.dsip.releaseAt() === null, null, 20000);
  await until(alice.page, () => window.dsip.releaseAt() === null, null, 30000);
  await notice(laptop, false); await notice(alice, false);
  check('cancelled on the other device, it is over on both', !(await shown(laptop)) && !(await shown(alice)));
  await logged(laptop, /◇ release_over /); await logged(alice, /◇ release_over /);
  check('and both say it was cancelled', /◇ release_over .*due=false/.test(await logOf(laptop)) && /◇ release_over .*due=false/.test(await logOf(alice)));
  await bound(alice); await bound(laptop);
  check('both are still served', !!(await alice.page.evaluate(() => window.dsip.personalGroup())) && !/not-served/.test(await logOf(alice)));
} catch (e) {
  check('mailbox release', false, e.message);
  await dump(alice); await dump(laptop);
}
await browser.close();
console.log(`${process.env.BROWSER || 'firefox'} mailbox-release: ${check.failures()} failure(s)`);
process.exit(check.failures() ? 1 : 0);
