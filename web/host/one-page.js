// @ts-check
// One page at a time uses what this browser keeps. The Messenger's state and the contact file are held in the page and
// written whole, so of two pages that run on them each writes over what the other did: messages it acknowledged, group
// epochs, a grant it withdrew; and both encrypt under the same ratchet generations. The page that holds the lock runs;
// another waits until that one is closed, or has it give way.
//
// Spec: none (infrastructure).

/** Resolves once this page is the only one that uses the storage slot `name`, and it stays so until the page is gone, or
 *  until it calls what this resolves with. `waiting` is called when another page has it, with a function that asks that
 *  page to give way; `busy` when it answered that it cannot now. `asked` is called in the page that runs, when another
 *  asks: it returns whether it gives way, which it does by loading itself again (it then waits in its turn).
 *
 *  Impl: a browser without Web Locks (from before 2022) runs without, as every page did.
 *  @param {string} name
 *  @param {{ waiting: (ask: () => void) => void, busy: () => void, asked: () => boolean }} on
 *  @returns {Promise<() => void>} */
export async function onePage(name, on) {
  const locks = globalThis.navigator?.locks;
  if (!locks) return () => {};
  const said = new BroadcastChannel(name);
  /** @param {LockOptions} how @returns {Promise<(() => void) | null>} */
  const take = (how) => new Promise((resolve, reject) => {
    locks.request(name, how, (lock) => (lock ? new Promise((/** @type {(v?: unknown) => void} */ over) => resolve(() => over())) : resolve(null))).catch(reject);
  });
  let release = await take({ ifAvailable: true });
  if (!release) {
    said.onmessage = (e) => { if (e.data === 'busy') on.busy(); };
    on.waiting(() => said.postMessage('give way'));
    release = await take({});
  }
  said.onmessage = (e) => { if (e.data === 'give way' && !on.asked()) said.postMessage('busy'); };
  const over = release || (() => {});
  return () => { said.close(); over(); };
}
