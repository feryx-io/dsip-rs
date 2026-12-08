// Headless test: the browser in a group too large to inline its ratchet tree (M§6.4; 2.0, spec-gap 209). In 2.0 a
// leaf is about 14 KB in the tree, so the Welcome that makes the tenth leaf leaves its tree out and names it as a blob. Mailbox D,
// which this test starts, serves eight native devices (dsip-msg, did:web) and enrols the two browsers; it admits
// KeyPackage fetches without a grant (M§5.7 `open`).
//   1. Alice's browser creates a group with the eight at once. One commit cannot carry them all, so her device adds
//      what fits and commits again (M§7.2, spec-gap 212). Every native device joins.
//   2. Alice adds Bob, another browser, found through his reachability hint: the Welcome would pass MAX_MLS_BYTES
//      with the tree inline, so her browser uploads the tree to the mailbox before the deposit goes; his welcome
//      names it, his browser fetches it, and he joins.
//   3. Alice writes; Bob and a native device read it.
// Run by test/run.sh (FIXTURE, MAILBOX_BIN, NODE_URL; dsip-msg sits beside dsip-mailbox).
import { spawn } from 'node:child_process';
import { readFileSync, appendFileSync, rmSync, existsSync, mkdirSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { launch, person, until, checker, dump, logOf, sleep } from './lib.mjs';

const { FIXTURE, MAILBOX_BIN, NODE_URL } = process.env;
const MSG_BIN = join(dirname(MAILBOX_BIN), 'dsip-msg');
const MBX_D = '127.0.0.1:9447';
const NATIVES = [0, 1, 2, 3, 4, 5, 6, 7].map((i) => `did:web:n${i}.tree.example`);
const check = checker();
const browser = await launch();
let alice, bob, mbxD;
const devices = [];

/** dsip-msg on stdin/stdout: `cmd` writes a command, `seen(re)` waits for an output line. */
function msgDevice(args) {
  const p = spawn(MSG_BIN, args, { stdio: ['pipe', 'pipe', 'pipe'] });
  let text = '';
  p.stdout.on('data', (d) => { text += d; });
  p.stderr.on('data', (d) => { text += d; });
  const seen = async (re, ms = 30000) => { for (let t = 0; t < ms; t += 200) { const m = text.match(re); if (m) return m; await sleep(200); } return null; };
  return { p, out: () => text, cmd: (c) => p.stdin.write(`${c}\n`), seen, stop: () => { try { p.stdin.end(); } catch {} p.kill(); } };
}

try {
  // 0. Mailbox D and the eight native devices, each with a document naming D
  const dir = `${FIXTURE}/tree-${process.env.BROWSER || 'firefox'}`;
  rmSync(dir, { recursive: true, force: true });
  mkdirSync(dir, { recursive: true });
  const docOf = (i) => `${dir}/n${i}.json`;
  mbxD = spawn(MAILBOX_BIN, ['--listen', MBX_D, '--state', `${dir}/mbx-d`, ...NATIVES.flatMap((did, i) => ['--owner', did, '--resolver-file', docOf(i)]),
    '--serve-any', '8', '--admit', 'open', '--hints-node', NODE_URL, '--ca', `${FIXTURE}/mbx-ca.pem`], { stdio: 'ignore' });
  for (let i = 0; i < 80 && !existsSync(`${dir}/mbx-d/service.did`); i++) await sleep(250);
  await sleep(500);
  appendFileSync(`${FIXTURE}/mbx-ca.pem`, readFileSync(`${dir}/mbx-d/cert.pem`));
  const MAILBOX_D_DID = readFileSync(`${dir}/mbx-d/service.did`, 'utf8').trim();
  for (const [i, did] of NATIVES.entries()) {
    const wrote = msgDevice(['--state', `${dir}/n${i}`, '--identity', did, '--write-doc', docOf(i), '--mailbox-did', MAILBOX_D_DID, '--mailbox-uri', `wss://${MBX_D}/dsip`]);
    if (!(await wrote.seen(/OK wrote/, 10000))) check.fail(`native ${i}: no document: ${wrote.out()}`);
    wrote.stop();
  }
  for (const [i, did] of NATIVES.entries()) {
    const d = msgDevice(['--state', `${dir}/n${i}`, '--identity', did, ...NATIVES.flatMap((_, j) => ['--resolver-file', docOf(j)]), '--ca', `${dir}/mbx-d/cert.pem`]);
    devices.push(d);
    if (!(await d.seen(/OK connected/))) check.fail(`native ${i}: not bound: ${d.out()}`);
    d.cmd('kp 2');
    if (!(await d.seen(/OK uploaded 2 key packages/))) check.fail(`native ${i}: no KeyPackages: ${d.out()}`);
    d.cmd('live');
  }
  check('eight native devices bound to mailbox D with KeyPackages up (M§5.5)', check.failures() === 0);

  // 1. Alice's browser, at mailbox D, creates the group with all eight
  alice = await person(browser, 'Alice');
  for (let i = 0; i < NATIVES.length; i++) await alice.page.evaluate((text) => window.dsip.addDocument(text), readFileSync(docOf(i), 'utf8'));
  await alice.page.evaluate(({ uri, did }) => window.dsip.setMailbox({ uri, did }), { uri: `wss://${MBX_D}/dsip`, did: MAILBOX_D_DID });
  await until(alice.page, (d) => window.dsip.mailbox() === d, MAILBOX_D_DID, 20000);
  await alice.page.evaluate((dids) => window.dsip.createGroup(dids), NATIVES);
  await until(alice.page, () => window.dsip.conversations().some((c) => c.kind === 'group' && c.members.length === 9), null, 90000);
  const conv = await alice.page.evaluate(() => window.dsip.conversations().find((c) => c.kind === 'group'));
  check('Alice: a group of nine identities, made over more than one commit (M§7.2, spec-gap 212)', conv.members.length === 9 && conv.epoch > 1, JSON.stringify(conv));
  const joins = await Promise.all(devices.map((d) => d.seen(/^JOINED (\S+) kind=group/m, 60000)));
  check('every native device joined from its welcome', joins.every((j) => !!j), joins.map((j) => j?.[0] || 'no').join(' | '));

  // 2. Bob, another browser at mailbox D: added as the tenth leaf, his welcome's tree is a blob his browser fetches
  bob = await person(browser, 'Bob');
  for (let i = 0; i < NATIVES.length; i++) await bob.page.evaluate((text) => window.dsip.addDocument(text), readFileSync(docOf(i), 'utf8'));
  await bob.page.evaluate(({ uri, did }) => window.dsip.setMailbox({ uri, did }), { uri: `wss://${MBX_D}/dsip`, did: MAILBOX_D_DID });
  await until(bob.page, (d) => window.dsip.mailbox() === d, MAILBOX_D_DID, 20000);
  await sleep(1500);   // his reachability hint now names mailbox D (M§4.2)
  await alice.page.evaluate(({ g, did }) => window.dsip.addMember(g, did), { g: conv.group, did: bob.did });
  await until(bob.page, (g) => window.dsip.conversations().some((c) => c.group === g && c.members.length === 10), conv.group, 60000);
  check('Bob: joined the group of ten from a welcome', true);
  const up = (await logOf(alice)).match(/ratchet tree [0-9a-f]{12}… \(\d+ B\) uploaded/g) || [];
  check('Alice: her browser uploaded the ratchet tree before the deposit that names it (M§6.4)', up.length >= 1, `${up.length} uploads`);
  const blog = await logOf(bob);
  check('Bob: the welcome named its ratchet tree and his browser fetched it (M§6.4)', /◇ tree_wanted/.test(blog) && /ratchet tree of \S+ fetched from https:/.test(blog),
    blog.split('\n').filter((l) => /tree/.test(l)).join(' | '));

  // 3. the group works
  await alice.page.click('nav button[data-view=messages]');
  await alice.page.evaluate((g) => window.dsip.openConversation(g), conv.group);
  await alice.page.fill('#compose-text', 'ten of us');
  await alice.page.click('#compose-send');
  await until(bob.page, (g) => window.dsip.thread(g).some((m) => m.object.text === 'ten of us'), conv.group, 30000);
  check('Bob: reads what Alice writes', true);
  check('a native device reads it too', !!(await devices[7].seen(new RegExp(`^RECV ${alice.did}: ten of us$`, 'm'))), devices[7].out().split('\n').slice(-8).join('\n'));
} catch (e) {
  check.fail(`${e.message.split('\n')[0]}`);
  for (const [i, d] of devices.entries()) console.log(`--- dsip-msg ${i}\n${d.out().split('\n').slice(-12).join('\n')}`);
  await dump(alice);
  await dump(bob);
} finally {
  for (const d of devices) d.stop();
  mbxD?.kill();
  await browser.close();
}
console.log(`\n${process.env.BROWSER || 'firefox'} messaging-tree: ${check.failures()} failure(s)`);
process.exit(check.failures() ? 1 : 0);
