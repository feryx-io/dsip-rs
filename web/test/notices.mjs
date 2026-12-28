// What the page says and keeps: a notice is seen on whatever screen is up, and one of a failure stays until it is dismissed;
// text that was not sent is still there; the log is bounded and a line of it is one line; a blob is known by its message, not
// by its content id alone; and an identity taken in from a file leaves nothing of the messages before. Run by test/run.sh.
import { launch, person, ready, until, checker, dump, saved, which } from './lib.mjs';

const check = checker();
const browser = await launch();
let alice, bob;
const bound = (p) => until(p.page, () => !!window.dsip.mailbox() && !!window.dsip.personalGroup(), null, 30000);
const notices = (p) => p.page.evaluate(() => window.dsip.notices());
try {
  [alice, bob] = await Promise.all([person(browser, 'Alice'), person(browser, 'Bob')]);
  await Promise.all([bound(alice), bound(bob)]);

  // 1. notices
  await alice.page.click('nav button[data-view=messages]');
  await alice.page.evaluate(() => { window.dsip.notify('it passed'); window.dsip.notify('it failed', true); window.dsip.notify('it failed', true); });
  const said = (await notices(alice)).filter((n) => /^it /.test(n.text));
  check('a notice is shown on the Messages screen, once', said.length === 2 && said[1].stays && !said[0].stays && await alice.page.isVisible('.notice:has-text("it failed")'), JSON.stringify(said));
  await alice.page.click('.notice:has-text("it failed") button');
  check('and goes when it is dismissed', !(await notices(alice)).some((n) => n.text === 'it failed'));
  await alice.page.evaluate(() => { for (let i = 0; i < 9; i++) window.dsip.notify(`failure ${i}`, true); });
  check('no more than a few at once, the latest among them', (await notices(alice)).length === 4 && (await notices(alice)).at(-1).text === 'failure 8', JSON.stringify(await notices(alice)));

  // 2. text that cannot be sent: there is no such conversation
  await alice.page.evaluate(() => {
    window.dsip.openConversation('no-such-group');
    const t = /** @type {HTMLInputElement} */ (document.getElementById('compose-text')); t.disabled = false; t.value = 'do not lose me';
    /** @type {HTMLFormElement} */ (document.getElementById('compose')).requestSubmit();
  });
  await until(alice.page, () => window.dsip.notices().some((n) => /^not sent: /.test(n.text) && n.stays), null, 10000);
  check('text that was not sent is said, and is still there', (await alice.page.inputValue('#compose-text')) === 'do not lose me');

  // 3. the log
  const log = await alice.page.evaluate(() => {
    for (let i = 0; i < 3000; i++) window.dsip.log(`line ${i} ${'x'.repeat(5000)}`);
    window.dsip.log('one\nline\u2028only\u001b[31m');
    const t = document.getElementById('log').textContent;
    return { size: t.length, lines: t.split('\n').length - 1, last: t.trimEnd().split('\n').at(-1) };
  });
  check('the log keeps so many lines, each so long', log.lines === 2000 && log.size < 2.2e6, JSON.stringify({ ...log, last: undefined }));
  check('and a line of it is one line', log.last.endsWith('one line only [31m'), log.last);

  // 4. another identity in the browser that was Alice's
  await alice.page.evaluate(() => window.dsip.setReadDisclosed(true));
  const before = await alice.page.evaluate(() => window.dsip.personalGroup());
  const file = await bob.page.evaluate(() => window.dsip.exportIdentity('a pass phrase'));
  await saved(alice.page);
  const kept = await alice.page.evaluate(async (f) => {
    const had = !!(await window.dsip.messengerSaved());
    const who = await window.dsip.importIdentity(f, 'a pass phrase');
    return { had, who, now: (await window.dsip.messengerSaved()) ?? null };
  }, file);
  check('an identity taken in from a file leaves no messages of the one before', kept.had && kept.who === bob.did && kept.now === null, JSON.stringify({ ...kept, now: !!kept.now }));
  await alice.page.reload(); await ready(alice.page);
  await until(alice.page, () => !!window.dsip.mailbox(), null, 30000);
  check('nor its personal group, after a reload', (await alice.page.evaluate(() => window.dsip.personalGroup())) !== before && (await alice.page.evaluate(() => window.dsip.identity())) === bob.did);
} catch (e) {
  check.fail(e.stack || e.message);
  await dump(...[alice, bob].filter(Boolean));
}
await browser.close();
console.log(`\n${which} notices: ${check.failures()} failure(s)`);
process.exit(check.failures() ? 1 : 0);
