// Headless first-contact test (stage 2): a stranger's call is refused until introduced; introductions, requests with
// their purpose, grants, screening with escalation, a contact link that grants at once, and an ignored introduction.
import { launch, person, ready, until, state, logOf, addContact, rowButton, checker, dump, which, submit, sleep, URL } from './lib.mjs';

const check = checker();
const browser = await launch();
let alice, bob;
try {
  alice = await person(browser, 'Alice');
  bob = await person(browser, 'Bob');

  // Bob requires first contact (the setting reloads the page)
  await bob.page.click('nav button[data-view=settings]');
  // the change handler reloads the page, so click without waiting for the post-click state and wait for the load
  await Promise.all([bob.page.waitForNavigation({ waitUntil: 'load' }), bob.page.click('#set-first-contact', { noWaitAfter: true })]);
  await ready(bob.page);
  await bob.page.click('nav button[data-view=settings]');
  check('Bob: first contact required is on after the reload', await bob.page.isChecked('#set-first-contact'));
  await bob.page.click('nav button[data-view=contacts]');

  // Alice, a stranger, calls: refused without ringing; she is told to introduce herself
  await addContact(alice, bob);
  await rowButton(alice, bob, 'Call');
  await until(alice.page, () => window.dsip.state() === null);
  check('Alice: the call ends with the first-contact guidance', /require an introduction/.test(await alice.page.evaluate(() => window.dsip.note())), await alice.page.evaluate(() => window.dsip.note()));
  check('Alice: an Introduce button is offered', await alice.page.isVisible('#btn-introduce-after'));
  check('Bob: nothing rang', !(await bob.page.isVisible('#view-incoming')) && /refused a call .* first contact required/.test(await logOf(bob)));

  // Alice introduces herself with a purpose
  await alice.page.click('#btn-introduce-after');
  await alice.page.waitForSelector('#introduce-form:not(.hidden)');
  check('Alice: the introduce form names Bob', (await alice.page.textContent('#introduce-did')) === bob.did);
  await alice.page.fill('#introduce-purpose', 'Lunch on Friday?');
  await submit(alice.page, 'introduce-form');
  await until(alice.page, (did) => window.dsip.contactStatus(did) === 'introduction sent, waiting', bob.did);
  check('Alice: contact shows the introduction pending', true);

  // Bob sees a request with the purpose and the basis; grants it
  await until(bob.page, () => window.dsip.requests().length === 1);
  // the list is drawn after the engine holds the request: wait for the drawing, not just the state
  await until(bob.page, () => /Self-issued/.test(document.getElementById('request-list').textContent), null, 10000).catch(() => {});
  const reqText = await bob.page.textContent('#request-list');
  check('Bob: the request shows who, the purpose as a claim, and the basis', reqText.includes(alice.did) && reqText.includes('Lunch on Friday?') && reqText.includes('Self-issued'), reqText.replace(/\s+/g, ' ').slice(0, 160));
  check('Bob: an introduction never rings', !(await bob.page.isVisible('#view-incoming')) && (await state(bob)) === null);
  await bob.page.click('#request-list button:text-is("Grant")');
  await until(alice.page, (did) => window.dsip.contactStatus(did) === 'they granted you', bob.did);
  // M§5.7 (spec-gap 241): it came over the relay, so her messaging device lists it at her mailbox, which accepts it
  await until(alice.page, async (did) => {
    await window.dsip.saved();
    const held = (await window.dsip.messengerSaved())?.state?.held_grants?.grants || {};
    return Object.values(held).some((g) => g.from === did && g.known);
  }, bob.did);
  check('Alice: the grant is listed at her mailbox', true);
  check('Alice: holds the grant', true);
  await until(bob.page, () => window.dsip.requests().length === 0);

  // what a row shows is text, whatever it is made of: here the label of the audience Bob's grant to Alice carries
  await addContact(bob, alice);
  await bob.page.evaluate(async () => {
    const { store } = await import('./host/store.js');
    await window.dsip.saved();
    const [id] = Object.keys(JSON.parse(await store.get('engine.contacts')).grants_issued);
    await store.set('grant-audiences', { [id]: '<img src=x onerror="document.title=1">' });
  });
  await bob.page.reload();
  await ready(bob.page);
  check('Bob: a label with markup in it is shown as text', (await bob.page.evaluate((d) => window.dsip.contactStatus(d), alice.did)).includes('<img src=x') && (await bob.page.locator('#contact-list img').count()) === 0,
    await bob.page.evaluate((d) => window.dsip.contactStatus(d), alice.did));

  // Now the call rings; Bob screens, then answers for real
  await rowButton(alice, bob, 'Call');
  await bob.page.waitForSelector('#view-incoming:not(.hidden)');
  check('Bob: the incoming screen says the caller is granted', /granted/.test(await bob.page.textContent('#in-contact')), await bob.page.textContent('#in-contact'));
  await bob.page.click('#btn-screen');
  await until(alice.page, () => window.dsip.state() === 'ACTIVE');
  await until(bob.page, () => window.dsip.state() === 'ACTIVE');
  await until(alice.page, () => /screening/.test(window.dsip.mode()));
  check('Alice: told the call was answered in screening mode (§14.4)', true);
  check('Bob: his screen says nothing of his is sent', /screening/.test(await bob.page.evaluate(() => window.dsip.mode())));
  check('Bob: can answer for real', await bob.page.isVisible('#btn-escalate'));
  await bob.page.click('#btn-escalate');
  await until(alice.page, () => document.getElementById('btn-answer-update').offsetParent !== null);
  check('Alice: the escalation arrives as an update to answer', true);
  await alice.page.click('#btn-answer-update');
  await until(bob.page, () => /media apply_update/.test(document.getElementById('log').textContent));
  check('Bob: the escalation is applied', true);
  check('both sides: screening mode is cleared', (await alice.page.evaluate(() => window.dsip.mode())) === '' && (await bob.page.evaluate(() => window.dsip.mode())) === '');
  await alice.page.click('#btn-hangup');
  await until(bob.page, () => window.dsip.state() === null);
  await until(alice.page, () => window.dsip.state() === null);

  // A contact link: Carol opens it and is granted without a request
  await bob.page.click('nav button[data-view=settings]');
  await bob.page.click('#btn-contact-link');
  await until(bob.page, () => window.dsip.links().length === 1);
  const link = (await bob.page.evaluate(() => window.dsip.links()))[0];
  check('Bob: the link names Bob and carries a token', link.includes(encodeURIComponent(bob.did)) && /token=[A-Za-z0-9_-]{20,}/.test(link));
  // opening it does nothing by itself: it asks, with the DID whole and the name as the link's suggestion
  const carol = await person(browser, 'Carol', `${link}<b>x</b>`);
  await carol.page.waitForSelector('#link-ask:not(.hidden)');
  check('Carol: the link asks first, showing the whole DID and the name as a suggestion', (await carol.page.textContent('#link-did')) === bob.did && (await carol.page.inputValue('#link-name')) === 'Bob<b>x</b>'
    && /nobody has checked it/.test(await carol.page.textContent('#link-suggested')), await carol.page.textContent('#link-ask'));
  check('Carol: the link is out of the address bar', !/contact|token/.test(carol.page.url()), carol.page.url());
  const quiet = async (p) => { await sleep(2000); return (await p.page.evaluate(async () => (await (await import('./host/store.js')).store.get('contacts')) || [])).length === 0
    && !/→ introduction|introduction sent/.test(await logOf(p)) && (await bob.page.evaluate(() => window.dsip.requests().length + window.dsip.contacts().filter((d) => d === window.__asked).length)) === 0; };
  await bob.page.evaluate((d) => { window.__asked = d; }, carol.did);
  check('Carol: nothing is sent and nothing is stored before she agrees', await quiet(carol));
  await carol.page.click('#link-no');
  check('Carol: "Not now" leaves it at that', await quiet(carol) && !(await carol.page.isVisible('#link-ask')));
  await carol.page.reload();
  await ready(carol.page);
  check('Carol: loaded again, the page does not ask again', !(await carol.page.isVisible('#link-ask')));
  await addContact(carol, { name: 'My Bob', did: bob.did });
  await carol.page.goto(link);
  await ready(carol.page);
  await carol.page.waitForSelector('#link-ask:not(.hidden)');
  check('Carol: for a contact she has, no name is asked', /Already in your contacts as “My Bob”/.test(await carol.page.textContent('#link-known')) && !(await carol.page.isVisible('#link-name')));
  await carol.page.click('#link-ask button[type=submit]');
  await until(bob.page, () => /used your contact link: granted/.test(document.getElementById('log').textContent));
  check('Bob: the token introduction was granted at once', (await bob.page.evaluate(() => window.dsip.requests())).length === 0 && (await bob.page.evaluate(() => window.dsip.contacts())).includes(carol.did));
  await until(carol.page, (did) => window.dsip.contactStatus(did) === 'they granted you', bob.did);
  check('Carol: holds the grant, Bob in her contacts under the name she gave him', (await carol.page.locator('#contact-list li .name').allTextContents()).join() === 'My Bob', (await carol.page.locator('#contact-list li .name').allTextContents()).join());
  // someone new agrees, with a name of their own
  await bob.page.click('#btn-contact-link');
  await until(bob.page, () => window.dsip.links().length === 2);
  const finn = await person(browser, 'Finn', (await bob.page.evaluate(() => window.dsip.links()))[1]);
  await finn.page.waitForSelector('#link-ask:not(.hidden)');
  await finn.page.fill('#link-name', 'Bob from work');
  await finn.page.click('#link-ask button[type=submit]');
  await finn.page.waitForSelector('#contact-list code.did');
  await until(finn.page, (did) => window.dsip.contactStatus(did) === 'they granted you', bob.did);
  check('Finn: agreed, he is granted at once, and Bob has the name Finn chose', (await finn.page.textContent('#contact-list li .name')) === 'Bob from work');
  const gail = await person(browser, 'Gail', `${URL}?contact=${encodeURIComponent(bob.did.slice(0, -1))}&token=abc`);
  check('Gail: a link whose DID is none says so', /contact link does not work/.test(await gail.page.textContent('#page-note-text')) && !(await gail.page.isVisible('#link-ask')));
  await bob.page.click('nav button[data-view=settings]');
  check('Bob: the link shows as used', /used/.test(await bob.page.textContent('#contact-links')) && !/unused/.test(await bob.page.textContent('#contact-links')));
  await bob.page.click('nav button[data-view=contacts]');
  await rowButton(carol, bob, 'Call');
  await bob.page.waitForSelector('#view-incoming:not(.hidden)');
  check('Carol: her call rings at Bob', true);
  await bob.page.click('#btn-decline');
  await until(carol.page, () => window.dsip.state() === null);

  // Dave introduces himself; Bob ignores
  const dave = await person(browser, 'Dave');
  await addContact(dave, bob);
  await rowButton(dave, bob, 'Introduce');
  await dave.page.fill('#introduce-purpose', 'Selling something');
  await submit(dave.page, 'introduce-form');
  await until(bob.page, () => window.dsip.requests().length === 1);
  await bob.page.click('#request-list button:text-is("Ignore")');
  await until(dave.page, () => /introduction of yours was declined/.test(document.getElementById('log').textContent));
  check('Dave: told the introduction was declined', true);
  await until(bob.page, () => window.dsip.requests().length === 0);

  // a reload keeps the requests surface working: Eve introduces, Bob reloads, then grants
  const eve = await person(browser, 'Eve');
  await addContact(eve, bob);
  await rowButton(eve, bob, 'Introduce');
  await eve.page.fill('#introduce-purpose', 'Old friend');
  await submit(eve.page, 'introduce-form');
  await until(bob.page, () => window.dsip.requests().length === 1);
  // the request is in storage once drawn (its purpose stored) and the contact file's write has finished
  await until(bob.page, () => document.getElementById('request-list').textContent.includes('Old friend'));
  await bob.page.evaluate(() => window.dsip.saved());
  await bob.page.reload();
  await ready(bob.page);
  check('Bob: the request survives a reload with its purpose', (await bob.page.evaluate(() => window.dsip.requests())).length === 1 && (await bob.page.textContent('#request-list')).includes('Old friend'));
  await bob.page.click('#request-list button:text-is("Grant")');
  await until(eve.page, (did) => window.dsip.contactStatus(did) === 'they granted you', bob.did);
  check('Eve: granted after Bob\'s reload', true);
} catch (e) {
  check.fail(e.message);
  await dump(alice, bob);
} finally {
  await browser.close();
}
console.log(`\n${which} first-contact: ${check.failures()} failure(s)`);
process.exit(check.failures() ? 1 : 0);
