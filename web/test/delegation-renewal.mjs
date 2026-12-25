// Headless delegation renewal test (§7.4 "Lifetime"; 2.0, spec-gap 231): a device delegation lasts 30 days at most, and
// a device that holds its identity's key renews its own at half that. The renewed delegation is kept with the
// identity and is the one the device presents afterwards: in its hint's credential bundle at the hints node, in its
// leaf in the personal group (an Update, M§6.2 "Renewal"), and in the hello of its next binding. Run by test/run.sh.
// The clock is not moved: the device's delegation is issued again as of sixteen days ago (`backdateDelegation`), as
// a device that has held it that long has it.
import { readFile } from 'node:fs/promises';
import { launch, person, enrolled, ready, until, checker, dump, sleep, logOf, submit, saved } from './lib.mjs';

const MAILBOX_A_DID = process.env.MAILBOX_A_DID;
const NODE = process.env.NODE_URL;
const D_DELEGATION = 2592000;
const check = checker();
const browser = await launch();
let alice, second;

/** The signatures of the delegations in the credential bundles the node serves for `did`. */
async function published(did) {
  const r = await fetch(`${NODE}/dsip/v1/hints/${did}`);
  if (!r.ok) return [];
  const body = await r.json();
  return (body.credentials || []).map((c) => JSON.parse(c).delegation?.signature).filter(Boolean);
}

try {
  alice = await person(browser, 'Alice');
  const page = alice.page;
  await until(page, (d) => window.dsip.mailbox() === d, MAILBOX_A_DID);
  await until(page, () => !!window.dsip.personalGroup(), null, 20000);

  const fresh = await page.evaluate(() => window.dsip.delegationStatus());
  check('a new device is delegated for 30 days, and nothing is due', fresh.expires_at - fresh.issued_at === D_DELEGATION && !fresh.due && !fresh.over_bound && fresh.can_renew, JSON.stringify(fresh));
  check('nothing is renewed before half its lifetime', (await page.evaluate(() => window.dsip.renewDelegation())) === false);

  // a delegation's times are whole seconds and its signature is deterministic: one renewed within the second the
  // first was issued in is that same delegation, which the leaf already carries. Renew in a later second.
  await sleep(1100);
  // sixteen days on: past half its lifetime
  const old = await page.evaluate(() => window.dsip.backdateDelegation(16));
  const aged = await page.evaluate(() => window.dsip.delegationStatus());
  check('sixteen days on it is due for renewal', aged.due && !aged.over_bound && aged.expires_at - aged.issued_at === D_DELEGATION, JSON.stringify(aged));
  const out = await page.evaluate(async () => ({ renewed: await window.dsip.renewDelegation(), delegation: window.dsip.delegation(), status: window.dsip.delegationStatus(), leaves: window.dsip.leavesToRenew() }));
  const now = Date.now() / 1000;
  check('the device renews its own delegation, for 30 days from now', out.renewed === true && out.delegation !== old
    && Math.abs(out.status.issued_at - (now - 60)) < 30 && out.status.expires_at - out.status.issued_at === D_DELEGATION && !out.status.due, JSON.stringify(out.status));
  check('and says so', /delegation renewed for 30 days/.test(await logOf(alice)));
  // §7.4, §13.2 (2.0, spec-gap 234): a binding lasts as long as the delegation its hello presented, so the device
  // says hello again on the connections it has, and stays bound on them
  const said = await logOf(alice);
  check('it says hello again to its relay and its mailbox with the renewed delegation', /hello\s+again to the relay/.test(said) && /hello\s+again to the mailbox/.test(said));
  let relayLog = '';
  for (let i = 0; i < 20 && !relayLog.includes('said hello again'); i++) { await sleep(250); relayLog = await readFile(`${process.env.FIXTURE}/relay.log`, 'utf8').catch(() => ''); }
  check('the relay takes it on the connection it has', relayLog.includes('said hello again'));
  await sleep(500);
  check('and the device stays bound', await page.evaluate(() => !!window.dsip.relay() && !!window.dsip.mailbox()));
  const renewedSig = JSON.parse(out.delegation).signature;

  // its hint's credential bundle at the node holds the renewed delegation
  let bundles = [];
  for (let i = 0; i < 40 && !bundles.includes(renewedSig); i++) { await sleep(500); bundles = await published(alice.did); }
  check('the credential bundle its hint names holds the renewed delegation (profile §2.1)', bundles.includes(renewedSig), `${bundles.length} bundle(s)`);

  // its leaf in the personal group follows: an Update commit, on the messenger's tick
  check('its leaf in the personal group still carried the one before', out.leaves.length === 1, JSON.stringify(out.leaves));
  const followed = await until(page, () => window.dsip.leavesToRenew().length === 0, null, 40000).then(() => true, () => false);
  check('an Update puts the renewed delegation in its leaf (M§6.2 "Renewal")', followed, JSON.stringify(await page.evaluate(() => window.dsip.leavesToRenew())));

  // kept with the identity: after a reload the device binds to its relay and its mailbox under the renewed delegation
  await saved(page);   // the Messenger's state with the merged commit is stored
  await page.reload();
  await ready(page);
  await until(page, (d) => window.dsip.mailbox() === d, MAILBOX_A_DID);
  const after = await page.evaluate(() => ({ delegation: window.dsip.delegation(), relay: !!window.dsip.relay(), leaves: window.dsip.leavesToRenew() }));
  check('after a reload it holds the renewed delegation, binds under it, and renews nothing more', after.delegation === out.delegation && after.relay && after.leaves.length === 0, JSON.stringify({ relay: after.relay, leaves: after.leaves }));

  // M§12.3 (2.0, spec-gap 256): a second browser that holds no identity key, its delegation past half its lifetime. The
  // first renews it in the personal group, unasked; the second takes it, presents it, and its leaf follows
  const PASS = 'correct horse battery';
  second = await enrolled(browser, 'Alice-2', await page.evaluate((p) => window.dsip.exportIdentity(p), PASS), PASS);
  const other = await second.page.evaluate(() => window.dsip.device());
  await page.click('nav button[data-view=settings]');
  await page.fill('#device-did', other);
  await submit(page, 'device-add');
  await until(second.page, () => !!window.dsip.personalGroup(), null, 90000);
  const given = await second.page.evaluate(() => window.dsip.agedWithoutKey(16));
  const lacks = await second.page.evaluate(() => window.dsip.delegationStatus());
  check('the second browser holds no identity key, and its delegation is due', !lacks.can_renew && lacks.due, JSON.stringify(lacks));
  const taken = await until(second.page, (d) => window.dsip.delegation() !== d, given, 90000).then(() => true, () => false);
  const st = await second.page.evaluate(() => window.dsip.delegationStatus());
  check('the first browser renews it in the personal group (M§12.3)', taken && !st.due && st.expires_at - st.issued_at === D_DELEGATION, JSON.stringify(st));
  check('and shows which device it renewed', /delegation_renewal_sent/.test(await logOf(alice)));
  // it holds the renewal, keeps it, and then says hello: what it says comes a moment after what it holds
  await until(second.page, () => /hello\s+again to the mailbox/.test(document.getElementById('log').textContent), null, 20000).catch(() => {});
  const saidToo = await logOf(second);
  check('the second says hello again to its relay and its mailbox', /renewed by another device/.test(saidToo) && /hello\s+again to the relay/.test(saidToo) && /hello\s+again to the mailbox/.test(saidToo));
  check('its leaves follow', await until(second.page, () => window.dsip.leavesToRenew().length === 0, null, 40000).then(() => true, () => false));
  const sig = JSON.parse(await second.page.evaluate(() => window.dsip.delegation())).signature;
  let served = [];
  for (let i = 0; i < 40 && !served.includes(sig); i++) { await sleep(500); served = await published(alice.did); }
  check('its hint\'s credential bundle holds the renewal', served.includes(sig), `${served.length} bundle(s)`);
  await saved(second.page);
  await second.page.reload();
  await ready(second.page);
  await until(second.page, (d) => window.dsip.mailbox() === d, MAILBOX_A_DID);
  check('after a reload it holds the renewal still', JSON.parse(await second.page.evaluate(() => window.dsip.delegation())).signature === sig);
} catch (e) {
  check('delegation renewal', false, e.message);
  await dump(...[alice, second].filter(Boolean));
}
await browser.close();
console.log(`${process.env.BROWSER || 'firefox'} delegation-renewal: ${check.failures()} failure(s)`);
process.exit(check.failures() ? 1 : 0);
