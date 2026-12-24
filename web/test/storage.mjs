// What the browser keeps (host/store.js), looked at from outside it: every record encrypted under a key that cannot be
// taken out, a store in clear from before moved whole whatever moment the page goes away, the identity and the messages
// there after a reload, a record that does not decrypt left alone, and a window that cannot keep a key writing nothing.
// Run by test/run.sh.
import { launch, openPage, person, enrolled, ready, until, addContact, rowButton, checker, dump, sleep, submit, URL as ORIGIN, which } from './lib.mjs';

const check = checker();
const browser = await launch();
const people = [];
const BLANK = `${ORIGIN}style.css`;   // the same origin without the page: nothing has the database open

/** Everything of the origin as it lies in the browser: each record's fields, bytes as Latin-1 text, a key as what it says of
 *  itself; `text` is all of it in one string to look for secrets in. */
const raw = (page) => page.evaluate(async () => {
  const plain = async (v) => {
    if (v instanceof CryptoKey) return { key: v.algorithm.name, extractable: v.extractable, exported: await crypto.subtle.exportKey('raw', v).then(() => true, () => false) };
    if (v instanceof ArrayBuffer || ArrayBuffer.isView(v)) return Array.from(new Uint8Array(v.buffer || v), (b) => String.fromCharCode(b)).join('');
    if (v && typeof v === 'object') { const o = Array.isArray(v) ? [] : {}; for (const k of Object.keys(v)) o[k] = await plain(v[k]); return o; }
    return v;
  };
  const wait = (r) => new Promise((ok, no) => { r.onsuccess = () => ok(r.result); r.onerror = () => no(r.error); });
  const db = await wait(indexedDB.open('dsip'));
  const stores = {};
  for (const s of db.objectStoreNames) {
    const [names, values] = await Promise.all([wait(db.transaction(s).objectStore(s).getAllKeys()), wait(db.transaction(s).objectStore(s).getAll())]);
    stores[s] = {};
    for (let i = 0; i < names.length; i++) stores[s][names[i]] = await plain(values[i]);
  }
  const version = db.version;
  db.close();
  const local = Object.fromEntries(Object.entries(localStorage));
  return { version, stores, local, text: JSON.stringify([stores, local]) };
});
/** The page's records as it reads them. */
const records = (page) => page.evaluate(async () => {
  const { store } = await import('./host/store.js');
  const out = {};
  const db = await new Promise((ok) => { const r = indexedDB.open('dsip'); r.onsuccess = () => ok(r.result); });
  const at = db.objectStoreNames.contains('sealed') ? 'sealed' : 'kv';
  const names = await new Promise((ok) => { const r = db.transaction(at).objectStore(at).getAllKeys(); r.onsuccess = () => ok(r.result); });
  db.close();
  for (const n of names) out[n] = await store.get(n);
  return out;
});
/** Put the store back as the client before wrote it: version 1, `kv` in clear, and `local` in localStorage. */
const putClear = (page, kv, local = {}) => page.evaluate(async ([kv, local]) => {
  await new Promise((ok, no) => { const r = indexedDB.deleteDatabase('dsip'); r.onsuccess = ok; r.onerror = no; r.onblocked = no; });
  const db = await new Promise((ok, no) => { const r = indexedDB.open('dsip', 1); r.onupgradeneeded = () => r.result.createObjectStore('kv'); r.onsuccess = () => ok(r.result); r.onerror = no; });
  await new Promise((ok, no) => { const t = db.transaction('kv', 'readwrite'); for (const [k, v] of Object.entries(kv)) t.objectStore('kv').put(v, k); t.oncomplete = ok; t.onabort = no; });
  db.close();
  for (const [k, v] of Object.entries(local)) localStorage.setItem(`dsip.${k}`, JSON.stringify(v));
}, [kv, local]);
/** Change one stored record as it lies there. */
const tamper = (page, store, name, how) => page.evaluate(async ([store, name, how]) => {
  const db = await new Promise((ok) => { const r = indexedDB.open('dsip'); r.onsuccess = () => ok(r.result); });
  await new Promise((ok, no) => {
    const t = db.transaction(store, 'readwrite'), s = t.objectStore(store);
    if (how === 'delete') s.delete(name);
    else s.get(name).onsuccess = (e) => { const v = e.target.result; if (how === 'flip') new Uint8Array(v.data)[5] ^= 1; s.put(v, how === 'flip' ? name : how); };
    t.oncomplete = ok; t.onabort = no;
  });
  db.close();
}, [store, name, how]);
const thread = (p) => p.page.evaluate(() => { const c = window.dsip.conversations().find((x) => x.kind === 'direct'); return c ? window.dsip.thread(c.group).map((m) => m.object.text) : []; });
const say = async (p, text) => p.page.evaluate(async (t) => { window.dsip.openConversation(window.dsip.conversations().find((x) => x.kind === 'direct').group); await window.dsip.sendText(t); }, text);
const hears = (p, text) => until(p.page, (t) => { const c = window.dsip.conversations().find((x) => x.kind === 'direct'); return !!c && window.dsip.thread(c.group).some((m) => m.object.text === t); }, text, 30000).then(() => true, () => false);
const bound = (p) => until(p.page, () => !!window.dsip.mailbox() && !!window.dsip.personalGroup(), null, 30000);

try {
  // 1. a person with a contact, a conversation and a contact link: none of it in clear
  const alice = await person(browser, 'Alice'), bob = await person(browser, 'Bob');
  people.push(alice, bob);
  await bound(alice); await bound(bob);
  // his mailbox has KeyPackages to give once they are uploaded, after his personal group is made (M§5.5)
  await until(bob.page, () => /◇ key_packages_uploaded/.test(document.getElementById('log').textContent), null, 30000);
  await addContact(alice, { name: 'Bob of the contact list', did: bob.did });
  await rowButton(alice, bob, 'Introduce');
  await submit(alice.page, 'introduce-form');
  await until(bob.page, () => window.dsip.requests().length === 1, null, 30000);
  await bob.page.click('#request-list button:text-is("Grant")');
  await until(alice.page, (did) => window.dsip.contactStatus(did) === 'they granted you', bob.did, 30000);
  await rowButton(alice, bob, 'Message');
  await until(alice.page, (did) => window.dsip.conversations().some((c) => c.kind === 'direct' && c.members.includes(did)), bob.did, 30000);
  await say(alice, 'the words Alice wrote');
  check('a message goes through', await hears(bob, 'the words Alice wrote'));
  await alice.page.click('nav button[data-view=settings]');
  await alice.page.click('#btn-contact-link');
  await until(alice.page, () => window.dsip.links().length === 1);
  await alice.page.evaluate(() => window.dsip.saved());
  await sleep(500);
  const was = await records(alice.page);
  const secrets = [was.identity.controller_seed_hex, was.identity.device_seed_hex, was.links[0].token, 'Bob of the contact list', 'the words Alice wrote', 'seed_hex', alice.did];
  const leaks = (r) => secrets.filter((s) => r.text.includes(s)).map((s) => s.slice(0, 16));
  let r = await raw(alice.page);
  check('everything kept is encrypted: no key, name, message or link in clear in IndexedDB or localStorage', leaks(r).length === 0 && !Object.keys(r.stores.kv).length && !Object.keys(r.local).some((k) => k.startsWith('dsip.')),
    `${Object.keys(r.stores.sealed || r.stores.kv).join(' ')}; found ${JSON.stringify(leaks(r))}`);
  check('the records are there: the identity and the messenger among them', ['identity', 'messenger', 'contacts', 'engine.contacts', 'links'].every((n) => r.stores.sealed[n]?.v === 1));
  check('the key cannot be taken out of the browser by script', r.stores.keys.storage?.extractable === false && r.stores.keys.storage.exported === false, JSON.stringify(r.stores.keys));
  const ivs = await alice.page.evaluate(async () => {
    const { store } = await import('./host/store.js'), ivs = new Set();
    const db = await new Promise((ok) => { const q = indexedDB.open('dsip'); q.onsuccess = () => ok(q.result); });
    for (let i = 0; i < 20; i++) { await store.set('test', 'the same'); ivs.add(await new Promise((ok) => { const q = db.transaction('sealed').objectStore('sealed').get('test'); q.onsuccess = () => ok([...q.result.iv].join()); })); }
    // asked for all at once, the largest first: the last one asked for is the one that stays
    for (let i = 20; i >= 0; i--) store.set('test', { i, pad: 'x'.repeat(i * 50000) });
    const last = await store.get('test');
    await store.del('test'); db.close();
    return { fresh: ivs.size, last: last.i, gone: (await store.get('test')) === undefined };
  });
  check('every write has an IV of its own, and writes land in the order they were asked for', ivs.fresh === 20 && ivs.last === 0 && ivs.gone, JSON.stringify(ivs));

  // 2. the same person as the client before kept them: in clear, one record in localStorage only, and one there that the
  //    database's own overrides. The page goes away before it could write anything, then after it had
  const stale = { ...was.identity, display_name: 'an older copy' };
  const { links, ...kv } = was;
  await alice.page.goto(BLANK);
  await putClear(alice.page, kv, { links, identity: stale });
  await alice.ctx.addInitScript(() => {
    const stop = localStorage.getItem('test-stop');
    if (stop === 'before') crypto.subtle.encrypt = () => new Promise(() => {});
    if (stop === 'after') Storage.prototype.removeItem = function () { throw new Error('the page went away here'); };
  });
  await alice.page.evaluate(() => localStorage.setItem('test-stop', 'before'));
  await alice.page.goto(ORIGIN);
  await sleep(1500);
  await alice.page.goto(BLANK);
  r = await raw(alice.page);
  check('gone before the move: all of it is still there in clear', r.stores.kv.identity?.controller_seed_hex === was.identity.controller_seed_hex && !!r.stores.kv.messenger && !!r.local['dsip.links'] && !Object.keys(r.stores.sealed).length);
  await alice.page.evaluate(() => localStorage.setItem('test-stop', 'after'));
  await alice.page.goto(ORIGIN);
  await sleep(1500);
  await alice.page.goto(BLANK);
  r = await raw(alice.page);
  check('gone after the move, before localStorage was cleared: encrypted records, none in clear in the database', !!r.stores.sealed.identity && !!r.stores.sealed.messenger && !!r.stores.sealed.links && !Object.keys(r.stores.kv).length && !!r.local['dsip.links']);
  await alice.page.evaluate(() => localStorage.setItem('test-stop', ''));
  await alice.page.goto(ORIGIN);
  await ready(alice.page); await bound(alice);
  r = await raw(alice.page);
  check('then the clear copies are gone from both places', leaks(r).length === 0 && !Object.keys(r.stores.kv).length && !Object.keys(r.local).some((k) => k.startsWith('dsip.')), `${JSON.stringify(leaks(r))} ${Object.keys(r.local)}`);
  let now = await records(alice.page);
  check('the identity, the contact, the link and the messages are the ones there were', now.identity.controller_seed_hex === was.identity.controller_seed_hex && now.identity.device === was.identity.device
    && (await alice.page.textContent('#me-name')) === 'Alice' && now.links[0].token === was.links[0].token && now.contacts[0].name === 'Bob of the contact list' && (await thread(alice)).join() === 'the words Alice wrote', JSON.stringify(await thread(alice)));
  check('the older copy of the identity was set aside, not used and not lost', Object.entries(now).some(([k, v]) => /^set-aside\.\d+\.identity$/.test(k) && v.display_name === 'an older copy'), Object.keys(now).join(' '));
  await say(bob, 'after the move');
  check('her messages go on where they were', await hears(alice, 'after the move'));
  await say(alice, 'and back');
  check('and Bob reads what she sends', await hears(bob, 'and back'));

  // 3. a reload; and the write of her messages failing: nothing leaves that was not stored
  await alice.page.evaluate(() => window.dsip.saved());
  await alice.page.reload();
  await ready(alice.page); await bound(alice);
  check('a reload keeps the identity and the messages', (await alice.page.evaluate(() => window.dsip.identity())) === alice.did && (await thread(alice)).join() === 'the words Alice wrote,after the move,and back', JSON.stringify(await thread(alice)));
  await alice.page.evaluate(() => window.dsip.saved());
  await alice.page.evaluate(() => {
    const put = IDBObjectStore.prototype.put;
    IDBObjectStore.prototype.put = function (v, k) { if (k === 'messenger' && window.__full !== false) throw new DOMException('the disk is full', 'QuotaExceededError'); return put.call(this, v, k); };
  });
  await say(alice, 'not stored, so not sent');
  await until(alice.page, () => !document.getElementById('page-note').classList.contains('hidden'), null, 5000).catch(() => {});
  check('a write that fails is said', /could not store/.test(await alice.page.textContent('#page-note-text')), await alice.page.textContent('#page-note-text'));
  await alice.page.click('#page-note-ok');
  check('and the notice goes when it is dismissed', !(await alice.page.isVisible('#page-note')));
  await sleep(1500);
  check('and what was made of it does not leave', !(await thread(bob)).includes('not stored, so not sent'));
  await alice.page.evaluate(() => { window.__full = false; });
  await say(alice, 'stored again');
  check('once it can store again, messages go again', await hears(bob, 'stored again'), JSON.stringify(await thread(bob)));

  // 4. the client before, run again on this browser: it cannot open the store, so it writes an identity of its own to
  //    localStorage; and a page of it that is still open holds the move up
  await alice.page.evaluate(() => window.dsip.saved());
  await alice.page.goto(BLANK);
  check('the client before cannot open the encrypted store', (await alice.page.evaluate(() => new Promise((ok) => { const q = indexedDB.open('dsip', 1); q.onsuccess = () => ok('opened'); q.onerror = () => ok(q.error.name); }))) === 'VersionError');
  await alice.page.evaluate(() => { localStorage.setItem('dsip.identity', '{"identity":"did:dsip:other","controller_seed_hex":"0ther"}'); localStorage.setItem('dsip.purposes', '{"x":{"purpose":"theirs"}}'); });
  await alice.page.goto(ORIGIN);
  await ready(alice.page);
  now = await records(alice.page);
  check('back on this one, the identity is the one it had, and what the other wrote is set aside', now.identity.identity === alice.did && !now.purposes?.x
    && Object.keys(now).filter((k) => /^set-aside\..*\.(identity|purposes)$/.test(k)).length === 3 && !(await raw(alice.page)).text.includes('0ther'), Object.keys(now).join(' '));
  const cara = await openPage(browser, 'Cara', BLANK, { welcome: false });
  await putClear(cara.page, { identity: was.identity, settings: { mailbox: null } });
  await cara.page.evaluate(() => new Promise((ok) => { const q = indexedDB.open('dsip', 1); q.onsuccess = () => { window.__db = q.result; ok(); }; }));
  const second = await cara.ctx.newPage();
  await second.goto(ORIGIN);
  check('a page from before still open: the new one waits and says so', await second.waitForFunction(() => /open in another tab/.test(document.getElementById('page-note-text').textContent), null, { timeout: 10000 }).then(() => true, () => false)
    && !(await second.isVisible('#view-welcome')));
  await cara.page.close();
  await ready(second);
  check('and goes on once it is closed', (await second.evaluate(() => window.dsip.identity())) === alice.did && !(await second.isVisible('#page-note')));
  await cara.ctx.close();

  // 5. a record that does not decrypt: said, left as it is, and no identity is made in its place
  const dora = await person(browser, 'Dora'); people.push(dora);
  await bound(dora);
  await dora.page.evaluate(() => window.dsip.saved());
  await dora.page.goto(BLANK);
  await tamper(dora.page, 'sealed', 'messenger', 'flip');
  const messenger = async () => JSON.stringify((await raw(dora.page)).stores.sealed.messenger), kept = await messenger();
  await dora.page.goto(ORIGIN);
  await ready(dora.page);
  check('only the messages do not decrypt: she is who she was, and is told messages are off', await until(dora.page, () => /Messages are off/.test(document.getElementById('page-note-text').textContent), null, 15000).then(() => true, () => false)
    && (await dora.page.evaluate(() => window.dsip.identity())) === dora.did);
  await sleep(1000);
  check('and their record is left as it is', (await messenger()) === kept);
  for (const [what, change] of [
    ['a record that was changed', (p) => tamper(p, 'sealed', 'identity', 'flip')],
    ['a record under the name of another', (p) => tamper(p, 'sealed', 'contacts', 'identity')],
    ['the key gone', (p) => tamper(p, 'keys', 'storage', 'delete')],
  ]) {
    await dora.page.goto(BLANK);
    await dora.page.evaluate(async () => { (await import('./host/store.js')).store.set('contacts', []); }).catch(() => {});
    await sleep(300);
    await dora.page.goto(BLANK);
    await change(dora.page);
    const before = (await raw(dora.page)).text;
    await dora.page.goto(ORIGIN);
    const said = await dora.page.waitForSelector('#view-unreadable:not(.hidden)', { timeout: 15000 }).then(() => true, () => false);
    await sleep(500);
    check(`${what}: the page says so and offers no new identity`, said && !(await dora.page.isVisible('#view-welcome')), await dora.page.textContent('#unreadable-text'));
    check(`${what}: nothing kept was changed`, (await raw(dora.page)).text === before);
  }

  // 6. a window that cannot keep a key, or anything: it works for as long as it is open, and writes nothing
  const file = await bob.page.evaluate(() => window.dsip.exportIdentity('correct horse battery'));
  for (const [what, without] of [
    ['no IndexedDB', () => { Object.defineProperty(window, 'indexedDB', { value: undefined }); }],
    ['a key that cannot be stored', () => {
      const add = IDBObjectStore.prototype.add;
      IDBObjectStore.prototype.add = function (v, k) { if (v instanceof CryptoKey) throw new DOMException('CryptoKey object could not be cloned', 'DataCloneError'); return add.call(this, v, k); };
    }],
  ]) {
    const eve = await openPage(browser, 'Eve', ORIGIN, { init: without }); people.push({ ...eve, name: 'Eve' });
    check(`${what}: said before anything is made`, /cannot keep keys safely/.test(await eve.page.textContent('#page-note-text')) && await eve.page.isVisible('#page-note'));
    let asked = '';
    eve.page.on('dialog', (d) => { asked = d.message(); d.accept('correct horse battery'); });
    await eve.page.setInputFiles('#import-file', { name: 'bob.dsip-identity', mimeType: 'application/json', buffer: Buffer.from(file) });
    await ready(eve.page);
    check(`${what}: an identity file works, and the page is bound`, (await eve.page.evaluate(() => window.dsip.identity())) === bob.did);
    await eve.page.click('nav button[data-view=settings]');
    asked = '';
    await eve.page.click('#set-first-contact', { noWaitAfter: true });
    await sleep(500);
    check(`${what}: a setting that needs the page loaded again is not taken`, /keeps nothing/.test(asked) && !(await eve.page.isChecked('#set-first-contact')) && (await eve.page.evaluate(() => window.dsip.identity())) === bob.did, asked);
    const look = await eve.ctx.newPage();   // the same storage, seen by a page that has IndexedDB
    await look.goto(BLANK);
    const kept = what === 'no IndexedDB' ? { text: JSON.stringify(await look.evaluate(() => Object.entries(localStorage))), stores: {} } : await raw(look);
    check(`${what}: nothing was written`, !/seed_hex|did:dsip/.test(kept.text) && Object.values(kept.stores).every((s) => !Object.keys(s).length), kept.text.slice(0, 200));
    await eve.page.reload();
    check(`${what}: loaded again, it starts anew`, await eve.page.waitForSelector('#view-welcome:not(.hidden)', { timeout: 10000 }).then(() => true, () => false));
    await eve.ctx.close();
  }
} catch (e) {
  check.fail(e.stack || e.message);
  await dump(...people.filter((p) => !p.page.isClosed()));
}
await browser.close();
console.log(`\n${which} storage: ${check.failures()} failure(s)`);
process.exit(check.failures() ? 1 : 0);
