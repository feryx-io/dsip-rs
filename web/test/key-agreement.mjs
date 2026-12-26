// After a device is revoked (§7.3, P§12.5, M§12.4; 2.0, spec-gap 236). Bob has three browsers on one identity, all in
// his personal group, and seals his presence, with a family audience Alice is granted. He revokes the third as lost:
// his identity's key agreement key is replaced, every presence key changes with it, the family audience goes on under
// another tag, and Alice's grant is followed, so she reads him as before. The second browser is given the new key in
// the personal group; the third is not. A change made while the relay is away is finished once it binds again, after a
// reload too. Run by test/run.sh.
import { launch, person, enrolled, ready, until, checker, dump, addContact, rowButton, submit, which, saved } from './lib.mjs';

const PASS = 'correct horse battery';
const check = checker();
const logOf = (p) => p.page.textContent('#log');
const logs = (p, re, timeout = 30000) => p.page.waitForFunction((src) => new RegExp(src).test(document.getElementById('log').textContent), re.source, { timeout })
  .then(() => true, () => false);
const key = (p) => p.page.evaluate(() => window.dsip.keyAgreement());
const device = (p) => p.page.evaluate(() => window.dsip.device());
const reads = (p, did, state, timeout = 30000) => p.page.waitForFunction(([d, s]) => {
  const v = window.dsip.presence(d);
  return v && v.source === 'record' && v.state === s && !v.unreadable;
}, [did, state], { timeout }).then(() => true, () => false);
const personal = (p, n) => until(p.page, (k) => window.dsip.conversations().some((c) => c.kind === 'personal' && c.members.length >= 1) && new RegExp(k).test(document.getElementById('log').textContent), n, 60000);
async function sealOn(p) {
  await p.page.evaluate(() => window.dsip.setSealPresence(true));
  await p.page.reload();
  await ready(p.page);
}
/** `p` revokes `gone`, with the reason the prompt is answered with. */
async function revoke(p, gone, reason) {
  p.page.once('dialog', (d) => d.accept(reason));
  await p.page.click('nav button[data-view=settings]');
  const row = p.page.locator('#device-list li', { has: p.page.locator(`code.did:text-is("${gone}")`) });
  await row.locator('button:text-is("Revoke")').click();
  await until(p.page, (d) => window.dsip.revoked().includes(d), gone);
}

const browser = await launch();
let alice, bob, bob2, bob3;
try {
  alice = await person(browser, 'Alice');
  bob = await person(browser, 'Bob');
  await addContact(alice, bob); await addContact(bob, alice);
  await personal(bob, '◇ personal ');
  await sealOn(bob);
  const loaded = bob.page.waitForEvent('load');
  await bob.page.evaluate(() => window.dsip.setAudience('family', 'dnd')).catch(() => {});
  await loaded; await ready(bob.page);
  await rowButton(alice, bob, 'Introduce');
  await alice.page.fill('#introduce-purpose', 'hello');
  await submit(alice.page, 'introduce-form');
  await until(bob.page, () => window.dsip.requests().length >= 1, null, 30000);
  await bob.page.locator('#request-list select.grant-audience').selectOption('family');
  await bob.page.click('#request-list button:text-is("Grant")');
  await until(alice.page, (did) => window.dsip.contactStatus(did) === 'they granted you', bob.did, 30000);
  await alice.page.evaluate((did) => window.dsip.watchPresence(did), bob.did);
  check('Alice reads Bob\'s family record', await reads(alice, bob.did, 'dnd'));

  // the two other browsers join the identity, and Bob's first adds them to the personal group (M§12.3)
  const add = async (name) => {
    const file = await bob.page.evaluate((p) => window.dsip.exportIdentity(p), PASS);
    const p = await enrolled(browser, name, file, PASS);
    const d = await device(p);
    await bob.page.click('nav button[data-view=settings]');
    await bob.page.fill('#device-did', d);
    await submit(bob.page, 'device-add');
    await until(p.page, () => window.dsip.conversations().some((c) => c.kind === 'personal'), null, 90000);
    return p;
  };
  bob2 = await add('Bob-2');
  bob3 = await add('Bob-3');
  const lost = await device(bob3);
  const before = await bob.page.evaluate(() => window.dsip.sealing().audiences.family);
  check('no key agreement key was delegated before', (await key(bob)) === null && (await key(bob3)) === null);

  const grants = async () => ((await logOf(bob)).match(/→ grant [^\n]*with presence keys/g) || []).length;
  const granted = await grants();
  await revoke(bob, lost, 'lost');
  await until(bob.page, () => window.dsip.keyAgreement() !== null);
  const now1 = await key(bob);
  check('Bob\'s identity has a new key agreement key, withheld from the lost browser (§7.3)', !!now1.key && now1.withheld.includes(lost), JSON.stringify(now1));
  const after = await bob.page.waitForFunction((t) => { const n = window.dsip.sealing().audiences.family; return n !== t && n; }, before, { timeout: 20000 }).then((h) => h.jsonValue(), () => before);
  check('the family audience goes on under another tag (P§12.1, P§12.5)', /^k-[a-z2-7]{16}$/.test(after) && after !== before, `${before} ${after}`);
  check('its record is sealed under that tag', await logs(bob, new RegExp(`sealed under ${after}\\.\\d+ for audience family`)));
  check('Alice\'s grant is followed, with the new keys (P§12.3, P§12.5)', await logs(bob, /the identity has a new key agreement key/) && (await grants()) > granted);
  check('the lost browser is removed from the personal group and the key passed on after it (M§12.4)', await logs(bob, /◇ key_agreement_key_sent/, 60000));
  const same = await bob2.page.waitForFunction((k) => window.dsip.keyAgreement()?.key === k, now1.key, { timeout: 60000 }).then(() => true, () => false);
  check('Bob\'s second browser holds the new key', same, JSON.stringify(await key(bob2)));
  check('the lost browser was not given it', (await key(bob3)) === null && !/key_agreement_key/.test(await logOf(bob3)), JSON.stringify(await key(bob3)));
  check('the mailbox ended the lost browser\'s binding, and refuses its hello: it stops there (§7.4, M§12.4)', await logs(bob3, /mailbox refused our hello: delegation-revoked; not reconnecting/, 60000));
  // `busy`, which counts before the relay's word that his second browser, with no record, is available (P§4)
  await bob.page.evaluate(() => window.dsip.setAudience('family', 'busy'));
  check('Alice reads what Bob says next, under the new keys (P§12.4)', await reads(alice, bob.did, 'busy', 60000),
    JSON.stringify(await alice.page.evaluate((d) => window.dsip.presence(d), bob.did)));
  check('Alice learns the new key from Bob\'s hint (§7.3, DHT Hints Profile §2.1)',
    await alice.page.waitForFunction(async ([d, k]) => { await window.dsip.discover(d); return window.dsip.peerKeyAgreement(d) === k; }, [bob.did, now1.key], { timeout: 30000, polling: 2000 }).then(() => true, () => false),
    String(await alice.page.evaluate((d) => window.dsip.peerKeyAgreement(d), bob.did)));

  // M§12.4 (2.0, spec-gap 251): the second browser's page stopped before its identity took what its messaging device held
  await saved(bob2.page);
  await bob2.page.evaluate(() => window.dsip.changeStoredIdentity((id) => { delete id.key_agreement; }));
  await bob2.page.reload();
  await ready(bob2.page);
  check('a key the page had not taken when it stopped is taken at the next start (M§12.4)',
    await bob2.page.waitForFunction((k) => window.dsip.keyAgreement()?.key === k, now1.key, { timeout: 30000 }).then(() => true, () => false), JSON.stringify(await key(bob2)));

  // a change made while no relay is reached: the page is loaded again before it is, and finishes it then
  const relayUrl = process.env.URL.replace(/^https/, 'wss') + 'dsip';
  await bob.page.evaluate(() => window.dsip.setNetwork({ relay: 'wss://127.0.0.1:1/dsip' }));
  await until(bob.page, () => !/^relay did/.test(window.dsip.relayText()), null, 20000);
  await revoke(bob, await device(bob2), 'retired');
  await until(bob.page, (k) => window.dsip.keyAgreement().key !== k, now1.key);
  const now2 = await key(bob);
  await saved(bob.page);
  // the relay's answer to the hello takes longer than a tick of the engine, which makes the change's grants: they wait for it
  await bob.page.addInitScript(([url, ms]) => {
    const Real = window.WebSocket;
    window.WebSocket = class extends Real {
      set onmessage(f) {
        let after = this.url === url ? new Promise((r) => { this.addEventListener('message', () => setTimeout(r, ms), { once: true }); }) : Promise.resolve();
        super.onmessage = (ev) => { after = after.then(() => f(ev)); };
      }
    };
  }, [relayUrl, 1500]);
  await bob.page.reload();
  await bob.page.waitForSelector('#view-contacts:not(.hidden)');
  await bob.page.evaluate((u) => window.dsip.setNetwork({ relay: u }), relayUrl);
  await ready(bob.page);
  check('the key replaced away from the relay is still the one held after a reload', (await key(bob)).key === now2.key && now2.key !== now1.key);
  await bob.page.evaluate(() => window.dsip.setAudience('family', 'dnd'));
  await alice.page.evaluate((did) => window.dsip.watchPresence(did), bob.did);
  check('and Alice, sent the keys once the relay bound again, reads Bob (P§12.5)', await reads(alice, bob.did, 'dnd', 60000),
    JSON.stringify(await alice.page.evaluate((d) => window.dsip.presence(d), bob.did)));
  check('no record of Bob\'s was refused', !/our presence record[^\n]* was refused/.test(await logOf(bob)));

  // M§12.4: a page that stopped between taking a key and replacing it once more: an unaccounted device in what is stored.
  // The relay may put off a record of a page loaded again this soon (P§9 `policy.rate-limited`); the page sends it later
  const other = await device(alice);
  await saved(bob.page);
  await bob.page.evaluate((d) => window.dsip.changeStoredIdentity((id) => { id.key_agreement.due = { [d]: Math.floor(Date.now() / 1000) }; }), other);
  await bob.page.reload();
  await ready(bob.page);
  await bob.page.waitForFunction((k) => window.dsip.keyAgreement().key !== k, now2.key, { timeout: 30000 }).catch(() => {});
  const now3 = await key(bob);
  check('a key left due to be replaced is replaced at the next start, and accounts for the device',
    now3.key !== now2.key && now3.withheld.includes(other) && now3.withheld.includes(lost) && now3.due.length === 0, JSON.stringify(now3));
  await saved(bob.page);
  await bob.page.reload();
  await ready(bob.page);
  await until(bob.page, () => !!window.dsip.mailbox());
  check('and once', (await key(bob)).key === now3.key);
} catch (e) {
  check.fail(e.message);
  await dump(...[alice, bob, bob2, bob3].filter(Boolean));
} finally {
  await browser.close();
}
console.log(`\n${which} key-agreement: ${check.failures()} failure(s)`);
process.exit(check.failures() ? 1 : 0);
