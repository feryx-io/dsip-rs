// Headless call test: two browsers (two storage contexts, so two identities) call each other through a relay that
// serves the client. Drives the screens through the DOM, like a person would; reads state through `window.dsip`.
// Run by test/run.sh (which starts the relay); helpers and env in lib.mjs.
import { launch, openPage, person, until, state, checker, dump, which, URL, submit } from './lib.mjs';

const check = checker();
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

const browser = await launch();
let alice, bob;
try {
  // the welcome screen makes nothing until a choice: no identity stored while it waits (§7.3)
  {
    const { ctx, page } = await openPage(browser, 'Undecided');
    const stored = await page.evaluate(() => new Promise((res) => {
      const r = indexedDB.open('dsip');
      r.onsuccess = () => { const g = r.result.transaction('sealed').objectStore('sealed').get('identity'); g.onsuccess = () => res(g.result ?? null); g.onerror = () => res('error'); };
      r.onerror = () => res('error');
    }));
    check('welcome: no identity is made or stored before the person chooses', stored === null, JSON.stringify(stored)?.slice(0, 80));
    await ctx.close();
  }
  alice = await person(browser, 'Alice');
  bob = await person(browser, 'Bob');
  check('two identities, both bound to the relay', alice.did !== bob.did && alice.did.startsWith('did:dsip:'), `${alice.did.slice(0, 24)}… / ${bob.did.slice(0, 24)}…`);
  check('header shows the name and the DID', (await alice.page.textContent('#me-name')) === 'Alice' && (await alice.page.textContent('#me-did')) === alice.did);

  // Alice adds Bob and calls him
  await alice.page.fill('#contact-name', 'Bob');
  await alice.page.fill('#contact-did', bob.did);
  await submit(alice.page, 'contact-add');
  await alice.page.waitForSelector('#contact-list li .name:text("Bob")');
  // §7.2 (DSIP spec-gap 246): a did:dsip has one spelling; what a person types in another case is lowercased before
  // it is a DID, and what is not a did:dsip in any case is not added
  const typed = async (did) => {
    await alice.page.fill('#contact-name', 'Bob');
    await alice.page.fill('#contact-did', did);
    await submit(alice.page, 'contact-add');
    await alice.page.waitForFunction(() => document.getElementById('contact-did').value === '');
    return JSON.stringify(await alice.page.evaluate(() => window.dsip.contacts()));
  };
  check('a did:dsip typed in upper case is the same contact, in its one spelling', (await typed(`  did:dsip:${bob.did.slice(9).toUpperCase()} `)) === JSON.stringify([bob.did]));
  check('a did:dsip of another length is not added', (await typed(bob.did.slice(0, -1))) === JSON.stringify([bob.did]));
  await alice.page.click('#contact-list li button:text("Call")');
  await alice.page.waitForSelector('#view-call:not(.hidden)');
  check('Alice: call screen names the callee and shows a basis line', (await alice.page.textContent('#call-peer-did')) === bob.did && (await alice.page.textContent('#call-basis')).length > 0,
    await alice.page.textContent('#call-basis'));

  // Bob sees the incoming screen with the caller's basis and the unknown-identity line
  await bob.page.waitForSelector('#view-incoming:not(.hidden)');
  check('Bob: incoming screen shows the caller DID and the §18.1 basis', (await bob.page.textContent('#in-did')) === alice.did && (await bob.page.textContent('#in-basis')).length > 0,
    await bob.page.textContent('#in-basis'));
  check('Bob: unknown identity is said so', (await bob.page.textContent('#in-contact')).includes('unknown'));
  check('Alice: ringing shown', await alice.page.waitForFunction(() => document.getElementById('call-state').textContent === 'PROCEEDING', null, { timeout: 10000 }).then(() => true, () => false));
  await bob.page.click('#btn-accept');

  await until(alice.page, () => window.dsip.state() === 'ACTIVE');
  await until(bob.page, () => window.dsip.state() === 'ACTIVE');
  check('both ACTIVE', (await state(alice)) === 'ACTIVE' && (await state(bob)) === 'ACTIVE');
  const same = (await alice.page.evaluate(() => window.dsip.session())) === (await bob.page.evaluate(() => window.dsip.session()));
  check('one session id on both sides', same);

  // media: inbound RTP on both sides (fake devices send real packets)
  let a = 0, b = 0;
  for (let i = 0; i < 60 && !(a > 20 && b > 20); i++) { await sleep(500); a = await alice.page.evaluate(() => window.dsip.inboundPackets()); b = await bob.page.evaluate(() => window.dsip.inboundPackets()); }
  check('media flows both ways (inbound RTP packets)', a > 20 && b > 20, `alice ${a}, bob ${b}`);

  // every info frame was accepted by the relay (an empty or malformed candidate would come back as a refusal)
  check('no frame of either side was refused by the relay', !/routing-refused|schema-invalid/.test(await alice.page.textContent('#log') + await bob.page.textContent('#log')));

  // hang up: both end, both are back at contacts and can call again
  await alice.page.click('#btn-hangup');
  await until(alice.page, () => window.dsip.state() === null);
  await until(bob.page, () => window.dsip.state() === null);
  check('hangup ends on both sides', true);
  await alice.page.waitForSelector('#view-contacts:not(.hidden)', { timeout: 5000 });
  await bob.page.waitForSelector('#view-contacts:not(.hidden)', { timeout: 5000 });
  const bobLog = await bob.page.textContent('#log');
  check('Bob\'s log records the bye as ended', /◆ ended/.test(bobLog));

  // second call the other way (Bob adds Alice): the client is reusable after a call
  await bob.page.fill('#contact-name', 'Alice');
  await bob.page.fill('#contact-did', alice.did);
  await submit(bob.page, 'contact-add');
  await bob.page.click('#contact-list li button:text("Call")');
  await alice.page.waitForSelector('#view-incoming:not(.hidden)');
  check('Alice: a known contact is not flagged unknown', !(await alice.page.textContent('#in-contact')).includes('unknown'));
  await alice.page.click('#btn-decline');
  await until(bob.page, () => window.dsip.state() === null);
  check('decline ends the second call for the caller', /ended .*user\.declined/.test(await bob.page.textContent('#log')));

  // a video call: the descriptors and the SDP both carry video (B§2.1); both sides receive a video track
  await bob.page.click('#contact-list li button:text("Video")');
  await alice.page.waitForSelector('#view-incoming:not(.hidden)');
  check('Alice: the incoming screen says it is a video call', /video call/.test(await alice.page.textContent('#in-media')));
  await alice.page.click('#btn-accept-video');
  await until(alice.page, () => window.dsip.state() === 'ACTIVE');
  await until(bob.page, () => window.dsip.state() === 'ACTIVE');
  await until(alice.page, () => window.dsip.remoteKinds().includes('video'));
  await until(bob.page, () => window.dsip.remoteKinds().includes('video'));
  check('video call: both sides receive audio and video', JSON.stringify(await alice.page.evaluate(() => window.dsip.remoteKinds())) === '["audio","video"]');
  await bob.page.click('#btn-hangup');
  await until(alice.page, () => window.dsip.state() === null);
  const camera = (p) => p.page.evaluate(() => /** @type {any} */ (document.getElementById('local')).srcObject?.getVideoTracks().filter((t) => t.readyState === 'live').length ?? 0);
  const idle = (p) => p.page.waitForSelector('#view-contacts:not(.hidden)', { timeout: 5000 });

  // answered without video, or screened, the camera stays off
  await idle(bob);
  await bob.page.click('#contact-list li button:text("Video")');
  await alice.page.waitForSelector('#view-incoming:not(.hidden)');
  await alice.page.click('#btn-accept');
  await until(alice.page, () => window.dsip.remoteKinds().includes('video'));
  check('a video call answered plainly shows theirs and sends none', (await camera(alice)) === 0 && !(await bob.page.evaluate(() => window.dsip.remoteKinds())).includes('video'));
  await bob.page.click('#btn-hangup');
  await until(alice.page, () => window.dsip.state() === null);
  await idle(bob);
  await bob.page.click('#contact-list li button:text("Video")');
  await alice.page.waitForSelector('#view-incoming:not(.hidden)');
  await alice.page.click('#btn-screen');
  await until(alice.page, () => window.dsip.state() === 'ACTIVE');
  await until(bob.page, () => window.dsip.state() === 'ACTIVE');
  await alice.page.click('#btn-escalate');
  await until(bob.page, () => window.dsip.remoteKinds().includes('audio'));
  await until(alice.page, () => window.dsip.mode() === '');
  check('a video call screened, then answered for real, starts no camera', (await camera(alice)) === 0 && (await bob.page.evaluate(() => window.dsip.state())) === 'ACTIVE');
  await bob.page.click('#btn-hangup');
  await until(alice.page, () => window.dsip.state() === null);

  // a call that ends while its leg is being made, or before it is answered, leaves no leg and no microphone behind
  await bob.page.evaluate(() => {
    const w = /** @type {any} */ (window), devices = navigator.mediaDevices, open = devices.getUserMedia.bind(devices), Pc = w.RTCPeerConnection;
    w.legs = { pcs: [], tracks: [], wait: 0 };
    w.RTCPeerConnection = class extends Pc { constructor(...a) { super(...a); w.legs.pcs.push(this); } };
    devices.getUserMedia = async (c) => { await new Promise((r) => setTimeout(r, w.legs.wait)); const s = await open(c); w.legs.tracks.push(...s.getTracks()); return s; };
  });
  const left = () => bob.page.evaluate(() => { const l = /** @type {any} */ (window).legs; return { made: l.pcs.length, asked: l.tracks.length, open: l.pcs.filter((p) => p.signalingState !== 'closed').length, live: l.tracks.filter((t) => t.readyState !== 'ended').length }; });
  await bob.page.waitForSelector('#view-contacts:not(.hidden)', { timeout: 5000 });
  await bob.page.click('#contact-list li button:text("Call")');
  await alice.page.waitForSelector('#view-incoming:not(.hidden)');
  await alice.page.click('#btn-decline');
  await until(bob.page, () => window.dsip.state() === null);
  let l = await left();
  check('a declined call leaves no leg and no microphone on', l.made === 1 && l.asked > 0 && l.open === 0 && l.live === 0, JSON.stringify(l));
  await bob.page.waitForSelector('#view-contacts:not(.hidden)', { timeout: 5000 });
  await bob.page.evaluate(() => { /** @type {any} */ (window).legs.wait = 1500; });
  await bob.page.click('#contact-list li button:text("Call")');
  await bob.page.waitForFunction(() => /** @type {any} */ (window).legs.pcs.length === 2);
  await bob.page.click('#btn-hangup');
  await sleep(2500);
  l = await left();
  check('a call given up while the microphone was asked for turns it off again', l.made === 2 && l.open === 0 && l.live === 0, JSON.stringify(l));
  await bob.page.evaluate(() => { /** @type {any} */ (window).legs.wait = 0; });
  await bob.page.waitForSelector('#view-contacts:not(.hidden)', { timeout: 5000 });
  await until(alice.page, () => window.dsip.state() === null);

  // an audio call moved to video by an update (§12.9, B§2): the video joins the audio, it does not replace it, on
  // both sides (a person reported two-way video and no audio after "Add video")
  for (const heldBetween of [false, true]) {
    await bob.page.click('#contact-list li button:text("Call")');
    await alice.page.waitForSelector('#view-incoming:not(.hidden)');
    await alice.page.click('#btn-accept');
    await until(alice.page, () => window.dsip.state() === 'ACTIVE');
    await until(bob.page, () => window.dsip.state() === 'ACTIVE');
    await until(alice.page, () => window.dsip.remoteKinds().includes('audio'));
    await bob.page.click('#btn-add-video');
    await alice.page.waitForSelector('#btn-answer-update:not(.hidden)', { timeout: 15000 });
    check('Alice: while Bob\'s video offer waits, "Add video" is not offered (one update at a time, §12.8)', !(await alice.page.isVisible('#btn-add-video')));
    check('Alice: the call says what is offered', /offer to add video/.test(await alice.page.textContent('#call-note')));
    await alice.page.click('#btn-reject-update');
    await until(bob.page, () => /update_rejected .*user.declined/.test(document.getElementById('log').textContent));
    await bob.page.waitForSelector('#btn-add-video:not(.hidden)');
    check('kept to audio: Bob\'s camera is off again, and the call goes on', (await camera(bob)) === 0 && (await bob.page.evaluate(() => window.dsip.state())) === 'ACTIVE');
    // a picture, not only a video track: Chromium once left the camera of the offer after a refused one dark
    const sees = (p) => p.page.waitForFunction(() => { const v = /** @type {any} */ (document.getElementById('remote')).srcObject?.getVideoTracks()[0]; return !!v && !v.muted && v.readyState === 'live'; }, null, { timeout: 10000 }).then(() => true, () => false);
    const button = (p, text) => p.page.waitForFunction((t) => document.getElementById('btn-hold').textContent === t, text);
    // an offer in between does not bring the refused camera up again (§12.8 "Hold")
    if (heldBetween) {
      await bob.page.click('#btn-hold');
      await button(bob, 'Resume');
      await alice.page.waitForSelector('#call-hold:not(.hidden)');
      check('a hold after the refusal does not ask for the video again', !(await alice.page.isVisible('#btn-answer-update')));
      await bob.page.click('#btn-hold');
      await alice.page.waitForSelector('#call-hold', { state: 'hidden' });
      await bob.page.waitForSelector('#btn-add-video:not(.hidden)');
      check('nor does the resume', !(await alice.page.isVisible('#btn-answer-update')));
    }
    await bob.page.click('#btn-add-video');
    await alice.page.waitForSelector('#btn-answer-update:not(.hidden)', { timeout: 15000 });
    await alice.page.click('#btn-answer-update');
    await until(alice.page, () => window.dsip.remoteKinds().includes('video'));
    await alice.page.waitForSelector('#btn-add-video:not(.hidden)');
    check('accepted: Alice sees Bob, and her camera stays off', (await camera(alice)) === 0 && !(await bob.page.evaluate(() => window.dsip.remoteKinds())).includes('video'));
    await alice.page.click('#btn-add-video');
    await until(bob.page, () => window.dsip.remoteKinds().includes('video'));
    check('Bob is not asked for the video he offered himself', !(await bob.page.isVisible('#btn-answer-update')));
    const kinds = async (p) => JSON.stringify(await p.page.evaluate(() => window.dsip.remoteKinds()));
    check('moved to video: Alice receives audio and video', (await kinds(alice)) === '["audio","video"]', await kinds(alice));
    check('moved to video: Bob receives audio and video', (await kinds(bob)) === '["audio","video"]', await kinds(bob));

    check('moved to video: each sees a picture', (await sees(alice)) && (await sees(bob)));

    // §12.8 "Hold" (spec-gap 270): nothing of either side's devices goes out; resumed, the voices go on and the cameras wait
    const packets = (p) => p.page.evaluate(() => window.dsip.inboundPackets());
    const still = async (p) => { const n = await packets(p); await sleep(1000); return (await packets(p)) - n; };
    const flows = async (p) => { const n = await packets(p); for (let i = 0; i < 40; i++) { await sleep(250); if ((await packets(p)) > n + 20) return true; } return false; };
    await alice.page.click('#btn-hold');
    await button(alice, 'Resume');
    await bob.page.waitForSelector('#call-hold:not(.hidden)');
    await sleep(700);
    const quiet = await Promise.all([still(alice), still(bob)]);
    check('on hold nothing is sent either way, and both cameras are off', quiet.every((n) => n === 0) && (await camera(alice)) === 0 && (await camera(bob)) === 0, `packets ${quiet}`);
    await alice.page.click('#btn-hold');
    await bob.page.waitForSelector('#call-hold', { state: 'hidden' });
    check('resumed: both hear each other again', (await flows(alice)) && (await flows(bob)));
    check('resumed: the cameras stay off until turned on', (await camera(alice)) === 0 && (await camera(bob)) === 0);
    await alice.page.click('#btn-add-video');
    check('Alice\'s camera comes back by her choice', (await sees(bob)) && (await camera(alice)) === 1 && (await camera(bob)) === 0);
    await bob.page.click('#btn-hangup');
    await until(alice.page, () => window.dsip.state() === null);
    await until(bob.page, () => window.dsip.state() === null);
  }

  // export and import: a third browser imports Alice's identity file and is Alice
  const file = await alice.page.evaluate(() => window.dsip.exportIdentity('correct horse battery'));
  check('export is an encrypted identity file naming the identity', JSON.parse(file)['dsip-identity'] === 1 && JSON.parse(file).identity === alice.did && !file.includes('seed_hex'));
  const ctxC = await browser.newContext({ ignoreHTTPSErrors: true, bypassCSP: true });
  const pageC = await ctxC.newPage();
  pageC.on('dialog', (d) => d.accept('correct horse battery'));
  await pageC.goto(URL);
  await pageC.waitForSelector('#view-welcome:not(.hidden)');
  await pageC.setInputFiles('#import-file', { name: 'alice.dsip-identity', mimeType: 'application/json', buffer: Buffer.from(file) });
  await pageC.waitForSelector('#view-contacts:not(.hidden)', { timeout: 15000 });
  await pageC.waitForFunction(() => window.dsip && window.dsip.relay(), null, { timeout: 15000 });
  check('import restores the identity (same DID, name)', (await pageC.evaluate(() => window.dsip.identity())) === alice.did && (await pageC.textContent('#me-name')) === 'Alice');
  const wrong = await pageC.evaluate(async (f) => { try { await window.dsip.importIdentity(f, 'wrong passphrase'); return 'accepted'; } catch (e) { return e.message; } }, file);
  check('wrong passphrase is refused', /wrong passphrase/.test(wrong), wrong);

  // persistence: reload keeps the identity and the contacts
  await alice.page.reload();
  await alice.page.waitForSelector('#view-contacts:not(.hidden)');
  check('reload keeps identity and contacts', (await alice.page.evaluate(() => window.dsip.identity())) === alice.did && (await alice.page.evaluate(() => window.dsip.contacts())).includes(bob.did));
} catch (e) {
  check.fail(e.message);
  await dump(alice, bob);
} finally {
  await browser.close();
}
console.log(`\n${which} call: ${check.failures()} failure(s)`);
process.exit(check.failures() ? 1 : 0);
