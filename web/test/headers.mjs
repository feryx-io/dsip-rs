// What the relay's answers tell the browser, and that the client's page does all it does within it. Run by test/run.sh.
//
// Every other suite runs its pages with the Content-Security-Policy off: Playwright evaluates its helpers in the page
// with `eval`, which the policy refuses. Here it is on, so everything is read and done through the DOM, and whatever the
// policy refuses is reported by the page itself (`securitypolicyviolation`). The page is the one relay B serves: the client
// as it is released, without the hook the other suites read the page through (test/hook.js).
import { launch, openPage, submit, checker, URL as ORIGIN, which, rowButton } from './lib.mjs';

const check = checker();
const RELEASED = process.env.RELEASED || 'https://127.0.0.1:8444/';
process.env.NODE_TLS_REJECT_UNAUTHORIZED = '0';   // the relay's certificate is self-signed in the lab

for (const path of ['', 'app.js', 'host/store.js', 'pkg/dsip_wasm_bg.wasm', 'config.json', 'turn', 'dsip/v1/node', 'no-such-file']) {
  const h = (await fetch(ORIGIN + path)).headers;
  const csp = h.get('content-security-policy') || '';
  check(`/${path} carries the headers`, /default-src 'self'; script-src 'self' 'wasm-unsafe-eval';/.test(csp) && /frame-ancestors 'none'/.test(csp) && !/'unsafe-(inline|eval)'/.test(csp)
    && h.get('x-content-type-options') === 'nosniff' && h.get('referrer-policy') === 'no-referrer' && h.get('cross-origin-opener-policy') === 'same-origin'
    && /camera=\(self\), microphone=\(self\), display-capture=\(self\)/.test(h.get('permissions-policy') || '') && !h.has('strict-transport-security'), csp ? '' : 'none');
}

const browser = await launch();
const reports = [];
const people = [];
/** Wait until `sel` has text matching `re`; false when it does not come. */
const says = (p, sel, re, timeout = 30000) => p.page.locator(sel).filter({ hasText: re }).first().waitFor({ state: 'attached', timeout }).then(() => true, () => false);

async function strict(name) {
  const { ctx, page } = await openPage(browser, name, RELEASED, { policy: true });
  const p = { ctx, page, name };
  people.push(p);
  page.on('console', (m) => { if (/^policy refused|Content.Security.Policy/i.test(m.text())) reports.push(`${name}: ${m.text()}`); });
  await page.fill('#welcome-name', name);
  await page.click('#welcome-continue');
  check(`${name}: the engine runs and the relay binds the page`, await says(p, '#relay-status', /^relay did:dsip:/));
  p.did = await page.textContent('#me-did');
  return p;
}
const add = async (p, other) => {
  await p.page.fill('#contact-name', other.name);
  await p.page.fill('#contact-did', other.did);
  await submit(p.page, 'contact-add');
  await says(p, '#contact-list code.did', other.did);
};
try {
  const alice = await strict('Alice'), bob = await strict('Bob');
  await add(alice, bob);
  await rowButton(alice, bob, 'Introduce');
  await alice.page.fill('#introduce-purpose', 'hello');
  await submit(alice.page, 'introduce-form');
  await bob.page.click('#request-list button:text-is("Grant")', { timeout: 30000 });
  check('Alice: granted', await says(alice, '#contact-list .status', 'they granted you'));

  // a call with video: the camera and the microphone, the ICE servers from /turn, the peer connection
  await rowButton(alice, bob, 'Video');
  await bob.page.click('#btn-accept-video', { timeout: 30000 });
  check('a call: both sides ACTIVE', await says(alice, '#call-state', /^ACTIVE$/) && await says(bob, '#call-state', /^ACTIVE$/));
  check('its media flows', await says(alice, '#log', /webrtc: connected/) && await says(bob, '#log', /webrtc: connected/));
  await alice.page.click('#btn-hangup');
  await alice.page.waitForSelector('#view-contacts:not(.hidden)', { timeout: 15000 });

  // messages: the mailbox's socket, a voice message through the blob endpoint, played from a blob: URL
  await says(alice, '#log', /mailbox .* bound us/); await says(bob, '#log', /mailbox .* bound us/);
  await rowButton(alice, bob, 'Message');
  await says(alice, '#log', /◇ committed .*added=/);
  await alice.page.click('#conv-list li');
  await alice.page.fill('#compose-text', 'hello under the policy');
  await alice.page.click('#compose-send');
  await bob.page.click('nav button[data-view=messages]');
  await bob.page.click('#conv-list li:not(.muted)', { timeout: 30000 });
  check('a message arrives', await says(bob, '#thread .text', 'hello under the policy'));
  await alice.page.click('#compose-voice');
  await says(alice, '#compose-voice-state', /recording/);
  await new Promise((r) => setTimeout(r, 1200));
  await alice.page.click('#compose-voice');
  const heard = await bob.page.waitForSelector('#thread audio[src^="blob:"]', { state: 'attached', timeout: 30000 }).then(() => true, () => false);
  check('a voice message is fetched, opened and has its player', heard);
  await new Promise((r) => setTimeout(r, 1500));   // the player reads its source by now, and what is refused is reported
  check('the policy refused nothing', reports.length === 0, reports.join(' | ').slice(0, 600));

  // and it does refuse: what the page itself never does
  await alice.page.locator('#log').evaluate((el) => { const i = document.createElement('img'); i.setAttribute('onerror', 'document.title = "ran"'); i.src = 'https://127.0.0.1:1/x.png'; el.append(i); }).catch(() => {});
  await new Promise((r) => setTimeout(r, 500));
  check('an inline handler and an image from elsewhere are refused', reports.length > 0 && (await alice.page.title()) === 'DSIP', `${reports.length} report(s)`);

  // the hook: on the page the other suites load, and not on the released one, whatever its address says
  for (const [url, there] of [[ORIGIN, true], [RELEASED, false], [`${RELEASED}?test=1&hook=1&debug=1&dsip=1`, false], [`${RELEASED}?as=test#hook`, false]]) {
    const { ctx, page } = await openPage(browser, 'Hook', url);
    await page.fill('#welcome-name', 'Hook');
    await page.click('#welcome-continue');
    await page.locator('#relay-status').filter({ hasText: /^relay did:dsip:/ }).waitFor({ state: 'attached', timeout: 30000 });
    await new Promise((r) => setTimeout(r, 300));
    const has = await page.evaluate(() => typeof window.dsip);
    check(`window.dsip is ${there ? '' : 'not '}on ${url.replace(ORIGIN, 'the tested page').replace(RELEASED, 'the released page')}`, has === (there ? 'object' : 'undefined'), has);
    await ctx.close();
  }
  const files = await Promise.all(['app.js', 'test/hook.js'].map((f) => fetch(RELEASED + f)));
  check('the released files do not have it', files[0].status === 200 && !(await files[0].text()).includes('window).dsip') && files[1].status === 404);
} catch (e) {
  check.fail(e.message);
  for (const p of people) console.log(`--- ${p.name}\n${((await p.page.textContent('#log').catch(() => '')) || '').split('\n').slice(-14).join('\n')}`);
}
await browser.close();
console.log(`\n${which} headers: ${check.failures()} failure(s)`);
process.exit(check.failures() ? 1 : 0);
