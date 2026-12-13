// A browser that ran this client under DSIP 1.0, and a hello no retry can mend. Run by test/run.sh.
//
// 1. The browser holds a 1.0 identity (did:key names, 32-byte seeds, a 1.0 delegation). 2.0 names a key by its record
//    (did:dsip, §7.2) and does not negotiate with 1.0 (§11.4): the client makes the identity again from the 1.0
//    identity seed, sets aside what it kept for 1.0, and binds. Before, it sent a hello under the seed's 2.0 key with
//    the 1.0 delegation, and the relay refused it `signer-mismatch`, every 15 seconds for as long as the tab was open.
// 2. A browser that was a device without the identity's key cannot do that: it is asked to set up again.
// 3. A hello refused for the key or the delegation it carries is refused again however often it is sent: the client
//    stops reconnecting and says so (as it did for a revoked delegation only).
import { launch, person, ready, until, checker, dump, sleep, which } from './lib.mjs';

const check = checker();
const kept = (page, k) => page.evaluate(async (k) => (await import('./host/store.js')).store.get(k), k);
const keep = (page, k, v) => page.evaluate(async ([k, v]) => (await import('./host/store.js')).store.set(k, v), [k, v]);
const refusals = (page, what) => page.evaluate((what) => (document.getElementById('log').textContent.match(new RegExp(`✗ ${what} refused our hello`, 'g')) || []).length, what);

// A 1.0 identity as this client kept it: names of 1.0 keys, each key its 32-byte seed. The delegation is whatever
// frame 1.0 signed: nothing reads it now.
const SEED = 'a1'.repeat(32);
const OLD = {
  identity: 'did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK', device: 'did:key:z6MkpTHR8VNsBxYAAWHut2Geadd9jSwuBV8xRoAnwWsdvktH',
  kid: 'did:key:z6MkpTHR8VNsBxYAAWHut2Geadd9jSwuBV8xRoAnwWsdvktH#z6MkpTHR8VNsBxYAAWHut2Geadd9jSwuBV8xRoAnwWsdvktH',
  controller_seed_hex: SEED, device_seed_hex: 'b2'.repeat(32), display_name: 'Alice of 1.0', delegation: '{"protected":"e30","payload":"e30","signature":"AA"}',
};
const OLD_CONTACTS = [{ name: 'Bob of 1.0', did: 'did:key:z6MkuBLrjSGt1PPADAvuv6rmvj4FfSAfffJotC6K8ZEorYmv' }];

const browser = await launch();
const people = [];
try {
  // 1: the identity is made again from the 1.0 seed
  const alice = await person(browser, 'Alice'); people.push(alice);
  await keep(alice.page, 'identity', OLD);
  await keep(alice.page, 'contacts', OLD_CONTACTS);
  await keep(alice.page, 'settings', { ...(await kept(alice.page, 'settings') || {}), mailbox: { uri: 'wss://mailbox.example/dsip', did: 'did:key:z6MkuBLrjSGt1PPADAvuv6rmvj4FfSAfffJotC6K8ZEorYmv' } });
  await alice.page.reload();
  await ready(alice.page);   // bound at the relay: the hello was accepted
  const now = await alice.page.evaluate(() => window.dsip.identity());
  const expected = await alice.page.evaluate(async (seed) => JSON.parse((await import('./pkg/dsip_wasm.js')).create_identity(seed, null, '', Date.now() / 1000)).identity, SEED);
  check('a 1.0 identity is made again from its seed: a did:dsip name, bound at the relay', /^did:dsip:/.test(now) && now === expected, `${now} / ${expected}`);
  const stored = await kept(alice.page, 'identity');
  check('the new identity is kept, with the name the person had', stored.identity === now && stored.display_name === 'Alice of 1.0' && /^did:dsip:/.test(stored.device), JSON.stringify({ ...stored, controller_seed_hex: '…', device_seed_hex: '…', delegation: '…' }));
  check('what was kept for 1.0 is set aside, not lost', (await kept(alice.page, 'dsip-1.0.identity'))?.identity === OLD.identity
    && (await kept(alice.page, 'dsip-1.0.contacts'))?.[0]?.name === 'Bob of 1.0' && !(await kept(alice.page, 'contacts'))?.length);
  check('a mailbox named by its 1.0 DID is dropped from the settings', (await kept(alice.page, 'settings'))?.mailbox === undefined, JSON.stringify(await kept(alice.page, 'settings')));
  check('the log says what happened', /the DSIP 1\.0 identity did:key:\S+ is now did:dsip:/.test(await alice.page.textContent('#log')));
  await alice.page.reload();
  await ready(alice.page);
  check('it is the same identity and device at the next start', (await alice.page.evaluate(() => window.dsip.identity())) === now
    && (await kept(alice.page, 'identity')).device === stored.device);

  // 2: a device without the identity's key is set up again
  const dev = await person(browser, 'Device'); people.push(dev);
  const { controller_seed_hex: _none, ...keyless } = OLD;
  await keep(dev.page, 'identity', keyless);
  await dev.page.reload();
  await dev.page.waitForSelector('#view-welcome:not(.hidden)');
  check('a 1.0 device without the identity key is asked to set up again', /earlier version of DSIP/.test(await dev.page.textContent('#welcome-note'))
    && !(await kept(dev.page, 'identity')) && (await kept(dev.page, 'dsip-1.0.identity'))?.device === OLD.device, await dev.page.textContent('#welcome-note'));
  await dev.page.fill('#welcome-name', 'Device');
  await dev.page.click('#welcome-continue');
  await ready(dev.page);
  check('and a new identity made there binds', /^did:dsip:/.test(await dev.page.evaluate(() => window.dsip.identity())));

  // 3: a hello that cannot verify is not sent again and again
  const bob = await person(browser, 'Bob'); people.push(bob);
  const carol = await person(browser, 'Carol'); people.push(carol);
  await keep(bob.page, 'identity', { ...(await kept(bob.page, 'identity')), delegation: (await kept(carol.page, 'identity')).delegation });
  await bob.page.reload();
  check('a hello whose delegation names another device is refused signer-mismatch, and the page says it has stopped',
    await until(bob.page, () => /refused our hello: signer-mismatch \(not reconnecting/.test(document.getElementById('relay-status').textContent), null, 15000)
      .then(() => true, () => false), await bob.page.textContent('#relay-status'));
  await sleep(8000);   // the backoff's first steps (1 s, 2 s, 4 s): it would have been refused four times by now
  check('it was sent to the relay once', (await refusals(bob.page, 'relay')) === 1, String(await refusals(bob.page, 'relay')));
  check('and to the mailbox once at most', (await refusals(bob.page, 'mailbox')) <= 1, String(await refusals(bob.page, 'mailbox')));
} catch (e) {
  check.fail(e.message);
  await dump(...people);
}
await browser.close();
console.log(`\n${which} upgrade-from-1: ${check.failures()} failure(s)`);
if (check.failures()) process.exit(1);
