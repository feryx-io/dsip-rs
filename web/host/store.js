// @ts-check
// Browser storage for the client: every record it keeps (the identity with its keys, the Messenger's state, contacts,
// grants, links, settings) in IndexedDB, encrypted with AES-GCM under a key WebCrypto made here and does not hand out.
// Nothing in this file is normative.
//
// A record is `{v: 1, iv, data}` under its name: a fresh random IV at every write, the JSON text as the plaintext and the
// name as associated data, so that a record is read under the name it was written for and no other. The key lies beside
// the records, as a CryptoKey that is not extractable. What that protects, and what it does not, is in README.md
// ("What the browser keeps").
//
// Records in clear, as this client wrote them before (database version 1, or localStorage), are read once, written
// encrypted, and only then removed. The database's version is 2, so that a page from before cannot open it, and one that
// still has it open holds the change up until it is closed: the two never write side by side.
//
// Where IndexedDB is missing, or cannot keep a CryptoKey (some private windows), nothing is written at all: what the page
// stores is kept in memory until it goes away.
//
// Spec: none (infrastructure).

const DB = 'dsip', CLEAR = 'kv', SEALED = 'sealed', KEYS = 'keys', KEY = 'storage';
const LOCAL = 'dsip.';   // the prefix of the localStorage items of the client before
const enc = new TextEncoder(), dec = new TextDecoder();

/** @typedef {{ v: number, iv: Uint8Array<ArrayBuffer>, data: ArrayBuffer }} Sealed */
/** What `open` found: whether records are kept past this page; how many records were in clear (`kept`: moved to encrypted
 *  ones; not `kept`: left as they are); and the names under which records of an earlier client that disagree with what is
 *  held were set aside.
 *  @typedef {{ kept: boolean, clear: number, aside: string[] }} Opened */
/** @typedef {{ db: IDBDatabase, key: CryptoKey } | null} Kept */

/** What this browser keeps is there and cannot be read. Nothing was changed: the caller must not write over it. */
export class Unreadable extends Error {
  /** @param {string} record @param {string} why */
  constructor(record, why) { super(`${record}: ${why}`); this.name = 'Unreadable'; this.record = record; }
}

/** One transaction over `stores`; resolves with `fn`'s request's result once it is complete.
 *  @param {IDBDatabase} db @param {string[]} stores @param {IDBTransactionMode} mode
 *  @param {(t: IDBTransaction) => IDBRequest | void} fn @returns {Promise<any>} */
function tx(db, stores, mode, fn) {
  return new Promise((resolve, reject) => {
    const t = db.transaction(stores, mode);
    const r = fn(t) || null;
    t.oncomplete = () => resolve(r?.result);
    t.onabort = () => reject(t.error || new Error('the write was given up'));
  });
}

/** @param {() => void} [blocked] a page from before the encryption has the database open @returns {Promise<IDBDatabase>} */
function openDb(blocked) {
  return new Promise((resolve, reject) => {
    const req = indexedDB.open(DB, 2);
    req.onupgradeneeded = () => { for (const s of [CLEAR, SEALED, KEYS]) if (!req.result.objectStoreNames.contains(s)) req.result.createObjectStore(s); };
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error);
    req.onblocked = () => blocked?.();
  });
}

/** @param {CryptoKey} key @param {string} name @param {string} text @returns {Promise<Sealed>} */
async function seal(key, name, text) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  return { v: 1, iv, data: await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: enc.encode(name) }, key, enc.encode(text)) };
}

/** @param {CryptoKey} key @param {string} name @param {Sealed} record */
async function unseal(key, name, record) {
  if (record?.v !== 1) throw new Unreadable(name, 'written by a later version of this page');
  try { return dec.decode(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: record.iv, additionalData: enc.encode(name) }, key, record.data)); }
  catch { throw new Unreadable(name, 'it does not decrypt under the key this browser holds'); }
}

/** The key, made at first use. Of two pages that make one at the same time the first to store it wins, and both use that.
 *  @param {IDBDatabase} db @returns {Promise<CryptoKey>} */
async function storageKey(db) {
  const held = () => tx(db, [KEYS], 'readonly', (t) => t.objectStore(KEYS).get(KEY));
  let key = await held();
  if (key === undefined) {
    // records without the key that opens them: another key would not, and is not made beside them
    if (await tx(db, [SEALED], 'readonly', (t) => t.objectStore(SEALED).count())) throw new Unreadable('storage', 'the key its records are encrypted under is gone');
    const made = await crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
    await tx(db, [KEYS], 'readwrite', (t) => t.objectStore(KEYS).add(made, KEY)).catch((e) => { if (e?.name !== 'ConstraintError') throw e; });
    key = await held();   // as it comes back: a browser that cannot keep one is found out here
  }
  if (key instanceof CryptoKey) return key;
  if (await tx(db, [SEALED], 'readonly', (t) => t.objectStore(SEALED).count())) throw new Unreadable('storage', 'the key its records are encrypted under is not one any more');
  await tx(db, [KEYS], 'readwrite', (t) => t.objectStore(KEYS).delete(KEY));
  throw new Error('this browser does not keep a key');
}

/** What the client before kept in clear, as JSON text by name: in the database, and in localStorage.
 *  @param {IDBDatabase | null} db */
async function clearRecords(db) {
  /** @type {Map<string, string>} */
  const kv = new Map(), local = new Map();
  if (db) {
    const [names, values] = await Promise.all([tx(db, [CLEAR], 'readonly', (t) => t.objectStore(CLEAR).getAllKeys()), tx(db, [CLEAR], 'readonly', (t) => t.objectStore(CLEAR).getAll())]);
    names.forEach((/** @type {string} */ n, /** @type {number} */ i) => { const text = JSON.stringify(values[i]); if (text !== undefined) kv.set(n, text); });
  }
  try {
    for (const item of Object.keys(localStorage)) if (item.startsWith(LOCAL)) try { local.set(item.slice(LOCAL.length), JSON.stringify(JSON.parse(localStorage.getItem(item) ?? ''))); } catch { /* not a record */ }
  } catch { /* no localStorage */ }
  return { kv, local };
}

/** Move what is in clear to encrypted records: all of it in one transaction, which also removes the database's clear
 *  copies, and localStorage's only after that. A page that goes away at any point leaves either copy whole, and the next
 *  one goes on from there.
 *
 *  localStorage was written only while the database could not be opened, and the client before read it only when the
 *  database had no such record. So a record there counts when nothing else is held; otherwise it is from an earlier client
 *  that was run again after this one, and is set aside under another name, unless it says the same.
 *  @param {IDBDatabase} db @param {CryptoKey} key @returns {Promise<Opened>} */
async function takeClear(db, key) {
  const { kv, local } = await clearRecords(db);
  if (!kv.size && !local.size) return { kept: true, clear: 0, aside: [] };
  /** @type {string[]} */
  const names = await tx(db, [SEALED], 'readonly', (t) => t.objectStore(SEALED).getAllKeys());
  /** @type {[string, Sealed][]} */
  const fromKv = [];
  /** @type {[string, Sealed][]} */
  const fromLocal = [];
  /** @type {string[]} */
  const aside = [];
  for (const [name, text] of kv) fromKv.push([name, await seal(key, name, text)]);
  for (const [name, text] of local) {
    if (!names.length && !kv.has(name)) { fromLocal.push([name, await seal(key, name, text)]); continue; }
    let said = kv.get(name) === text;
    for (const n of names) {   // what is held under this name, or was set aside from it
      if (said || (n !== name && !(n.startsWith('set-aside.') && n.endsWith(`.${name}`)))) continue;
      said = (await unseal(key, n, await tx(db, [SEALED], 'readonly', (t) => t.objectStore(SEALED).get(n))).catch(() => null)) === text;
    }
    if (said) continue;
    const other = `set-aside.${Date.now()}.${name}`;
    aside.push(other);
    fromLocal.push([other, await seal(key, other, text)]);
  }
  await tx(db, [CLEAR, SEALED], 'readwrite', (t) => {
    const clear = t.objectStore(CLEAR), sealed = t.objectStore(SEALED);
    // another page may have done this since, and have written more: only what is still there, or not yet, is taken
    for (const [name, record] of fromKv) { const g = clear.get(name); g.onsuccess = () => { if (g.result !== undefined) { sealed.put(record, name); clear.delete(name); } }; }
    for (const [name, record] of fromLocal) { const g = sealed.count(name); g.onsuccess = () => { if (!g.result) sealed.put(record, name); }; }
  });
  for (const name of local.keys()) localStorage.removeItem(LOCAL + name);
  return { kept: true, clear: kv.size + local.size, aside };
}

/** The records of a page that keeps nothing. @type {Map<string, string>} */
const memory = new Map();
/** The database of a page that keeps nothing, when it opened. @type {IDBDatabase | null} */
let unused = null;
/** @type {(e: unknown) => void} */
let failed = () => {};
/** @type {Promise<{ kept: Kept, opened: Opened }> | null} */
let started = null;

/** @param {() => void} [blocked] @returns {Promise<{ kept: Kept, opened: Opened }>} */
async function start(blocked) {
  /** @type {IDBDatabase | null} */
  let db = null;
  try {
    if (!globalThis.crypto?.subtle) throw new Error('no WebCrypto');
    db = await openDb(blocked);
    const key = await storageKey(db);
    return { kept: { db, key }, opened: await takeClear(db, key) };
  } catch (e) {
    const name = /** @type {any} */ (e)?.name;
    if (name === 'VersionError') throw new Unreadable('storage', 'written by a later version of this page');
    if (e instanceof Unreadable) throw e;
    // an encrypted record, or one that could not be moved: it is there, and this page is not to start as if it were not
    if (db && await tx(db, [KEYS], 'readonly', (t) => t.objectStore(KEYS).count())) throw new Unreadable('storage', /** @type {any} */ (e)?.message || String(e));
    const { kv, local } = await clearRecords(db);
    for (const [k, text] of [...local, ...kv]) memory.set(k, text);
    unused = db;
    return { kept: null, opened: { kept: false, clear: memory.size, aside: [] } };
  }
}
const ready = () => (started ??= start());

/** The Messenger's state in clear that an earlier client left is behind once this page has made more of it: starting from
 *  it again would use a ratchet generation twice, so it goes, although nothing takes its place. Everything else there is
 *  left: it is the only copy. @param {string} name */
async function dropStale(name) {
  if (!/(^|\.)messenger$/.test(name)) return;
  try { localStorage.removeItem(LOCAL + name); } catch { /* no localStorage */ }
  if (unused) await tx(unused, [CLEAR], 'readwrite', (t) => t.objectStore(CLEAR).delete(name)).catch(() => {});
}

/** Reads and writes are served one at a time, in the order they were asked for: encrypting takes longer for one record
 *  than for another, and a later state must not be overtaken by an earlier one. */
let queue = Promise.resolve();
/** @template T @param {() => Promise<T>} step @returns {Promise<T>} */
function inTurn(step) {
  const p = queue.then(step);
  queue = p.then(() => {}, () => {});
  return p;
}
/** A write that fails is said to whoever opened the store, and to the caller when it waits for it.
 *  @param {() => Promise<void>} step */
function write(step) {
  const p = inTurn(step);
  p.catch((e) => failed(e));
  return p;
}

export const store = {
  /** Open the storage, moving what is in clear. `blocked` is called when a page from before the encryption is still open
   *  (in another tab): this waits for it to close. `failing` is called with the error of every write that fails later.
   *  @param {{ blocked?: () => void, failing?: (e: unknown) => void }} [on] @returns {Promise<Opened>} */
  async open(on = {}) {
    failed = on.failing || failed;
    return (await (started ??= start(on.blocked))).opened;
  },
  /** The record `name`, or undefined when there is none. Throws `Unreadable` when it is there and does not decrypt.
   *  @param {string} name @returns {Promise<any>} */
  get(name) {
    return inTurn(async () => {
      const { kept } = await ready();
      if (!kept) { const text = memory.get(name); return text === undefined ? undefined : JSON.parse(text); }
      const record = await tx(kept.db, [SEALED], 'readonly', (t) => t.objectStore(SEALED).get(name));
      return record === undefined ? undefined : JSON.parse(await unseal(kept.key, name, record));
    });
  },
  /** Resolves once `value`, as it is now, is stored; rejects when it could not be.
   *  @param {string} name @param {unknown} value */
  set(name, value) {
    const text = JSON.stringify(value);
    return write(async () => {
      const { kept } = await ready();
      if (!kept) { memory.set(name, text); await dropStale(name); return; }
      const record = await seal(kept.key, name, text);
      await tx(kept.db, [SEALED], 'readwrite', (t) => t.objectStore(SEALED).put(record, name));
    });
  },
  /** @param {string} name */
  del(name) {
    return write(async () => {
      const { kept } = await ready();
      if (!kept) { memory.delete(name); return; }
      await tx(kept.db, [SEALED], 'readwrite', (t) => t.objectStore(SEALED).delete(name));
    });
  },
};
