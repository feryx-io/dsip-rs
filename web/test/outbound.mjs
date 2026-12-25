// What the page fetches from an address somebody else named (host/outbound.js), in Node, against a server that answers
// badly: which hosts are public, a body over the bound given up without being read whole, a redirect, a slow answer, and
// the turns. No browser and no relay: `node web/test/outbound.mjs [a directory with cert.pem and key.pem]`.
import { createServer } from 'node:https';
import { execFileSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { ask, notPublic, Refused, Turns } from '../host/outbound.js';

let failures = 0;
const check = (what, ok, more = '') => { console.log(`[${ok ? 'PASS' : 'FAIL'}] ${what} ${ok ? '' : more}`.trimEnd()); if (!ok) failures++; };
const kind = (p) => p.then(() => 'answered', (e) => (e instanceof Refused ? e.kind : `${e}`));

// 1. hosts, in the spellings a URL takes
const table = {
  null: ['example.com', 'EXAMPLE.com', 'example.com.', 'example.com:8443', 'a.b.example.org', 'xn--bcher-kva.example', 'localhost.example.com', 'local.example.com', 'notlocalhost.com', 'internal.com', 'arpa.example', '127.0.0.1.example.com'],
  'an IP address': ['192.0.2.1', '8.8.8.8', '10.0.0.1', '192.168.1.1:8443', '169.254.169.254', '0.0.0.0', '3232235777', '0xc0a80101', '0300.0250.01.01', '192.168.257', '１９２.168.1.1',
    '[2001:db8::1]', '[::]', '[fe80::1]', '[fd00::1]', '[::ffff:127.0.0.1]', '[::ffff:7f00:1]', '[64:ff9b::7f00:1]', '[2606:4700::1111]',
    '127.0.0.1', '127.1', '127.0.1', '2130706433', '0x7f.1', '0x7f000001', '017700000001', '127.255.255.254', '127.0.0.1.', '１２７.0.0.1', '127。0。0。1', '%31%32%37.0.0.1', '[::1]', '[0:0:0:0:0:0:0:1]'],
  'this machine': ['localhost', 'LOCALHOST', 'localhost.', 'localhost:8443', 'a.localhost', 'a.b.localhost.', 'ｌocalhost', 'local%68ost'],
  'a name without a domain': ['router', 'intranet:8443', 'router.', 'mylocal'],
  'a name on a private network': ['printer.local', 'printer.LOCAL.', 'db.internal', 'metadata.google.internal', 'nas.home.arpa', 'a.nas.home.arpa.'],
};
for (const [why, hosts] of Object.entries(table)) {
  const wrong = hosts.filter((h) => String(notPublic(`https://${h}/`, 'dsip.example.com')) !== why);
  check(`${why === 'null' ? 'public' : why}: ${hosts.length} spellings`, !wrong.length, wrong.map((h) => `${h}: ${notPublic(`https://${h}/`, 'dsip.example.com')}`).join(', '));
}
const loop = ['localhost', '127.0.0.1:8443', '127.1', '[::1]', 'a.localhost'], others = ['192.168.1.1', 'router', 'printer.local', '[::ffff:127.0.0.1]', '0.0.0.0'];
for (const page of ['localhost', '127.0.0.1', '[::1]']) check(`a page at ${page}: loopback hosts are asked, other private ones not`, loop.every((h) => !notPublic(`https://${h}/`, page)) && others.every((h) => notPublic(`https://${h}/`, page)));
for (const page of ['', 'dsip.example.com', '192.168.1.1', '127.0.0.1.example.com', 'localhost.example.com']) check(`a page at ${page || '(none)'}: no loopback host is asked`, loop.every((h) => notPublic(`https://${h}/`, page)));

// 2. a server that answers badly
let dir = process.argv[2], made = null;
if (!dir) {
  dir = made = mkdtempSync(join(tmpdir(), 'dsip-outbound-'));
  execFileSync('openssl', ['req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '2', '-subj', '/CN=localhost', '-keyout', join(dir, 'key.pem'), '-out', join(dir, 'cert.pem')], { stdio: 'ignore' });
}
process.env.NODE_TLS_REJECT_UNAUTHORIZED = '0';
process.removeAllListeners('warning');
const sent = {}, seen = {};
const server = createServer({ cert: readFileSync(join(dir, 'cert.pem')), key: readFileSync(join(dir, 'key.pem')) }, (req, res) => {
  const path = req.url;
  seen[path] = req; sent[path] = 0;
  const pour = (total) => {   // 64 KiB at a time, as the reader takes it
    const piece = Buffer.alloc(65536);
    const more = () => { while (!res.destroyed && sent[path] < total) { sent[path] += piece.length; if (!res.write(piece)) return res.once('drain', more); } if (!res.destroyed) res.end(); };
    more();
  };
  if (path === '/ok') return res.end('hello');
  if (path === '/exact') return res.end(Buffer.alloc(1000));
  if (path === '/endless') return pour(200 << 20);
  if (path === '/says') { res.writeHead(200, { 'content-length': 200 << 20 }); return pour(200 << 20); }
  if (path === '/away') { res.writeHead(302, { location: '/ok' }); return res.end(); }
  if (path === '/missing') { res.writeHead(404); return pour(200 << 20); }
  if (path === '/slow') { res.write('a'); return undefined; }
  return undefined;   // /silent: no head either
});
await new Promise((r) => server.listen(0, '127.0.0.1', r));
const at = `https://127.0.0.1:${server.address().port}`;
const bounds = { max: 1000, seconds: 2 };
const ok = await ask(`${at}/ok`, bounds);
check('an answer is read', ok.status === 200 && ok.ok && ok.text() === 'hello');
check('no cookie and no referrer goes with it', !seen['/ok'].headers.cookie && !seen['/ok'].headers.referer);
check('a body of just the bound is read', (await ask(`${at}/exact`, bounds)).bytes.length === 1000);
check('one byte more is not', await kind(ask(`${at}/exact`, { ...bounds, max: 999 })) === 'too-long');
check('an endless body is given up at the bound', await kind(ask(`${at}/endless`, { ...bounds, seconds: 20 })) === 'too-long');
check('one that says it is longer is not read', await kind(ask(`${at}/says`, { ...bounds, seconds: 20 })) === 'too-long');
const missing = await ask(`${at}/missing`, { ...bounds, seconds: 20 });
check('of an error only the beginning is read', missing.status === 404 && !missing.ok && missing.bytes.length === 1024);
await new Promise((r) => setTimeout(r, 300));
const poured = ['/endless', '/says', '/missing'].map((p) => sent[p]);
check('and none of the three was sent whole', poured.every((n) => n < 32 << 20) && ['/endless', '/says', '/missing'].every((p) => seen[p].destroyed || seen[p].socket.destroyed), poured.join(' '));
seen['/ok'] = null;
check('a redirect is refused, and not followed', await kind(ask(`${at}/away`, bounds)) === 'exchange' && !seen['/ok']);
let t = Date.now();
check('a body that does not end is given up in time', await kind(ask(`${at}/slow`, { ...bounds, seconds: 1 })) === 'time' && Date.now() - t < 2500);
check('so is an answer that does not begin', await kind(ask(`${at}/silent`, { ...bounds, seconds: 1 })) === 'time');
check('only https is asked', await kind(ask('http://example.com/', bounds)) === 'url' && await kind(ask('//x', bounds)) === 'url' && await kind(ask('https://a:b@example.com/', bounds)) === 'url');
seen['/ok'] = null;
check('a host that is not public is not asked for a document', await kind(ask(`${at}/ok`, { ...bounds, publicOnly: true })) === 'host' && !seen['/ok']);

// 3. turns
const hosts = () => ({ busy: new Set(), failed: new Map() });
{
  const turns = new Turns(2, 100, hosts());
  let under = 0, most = 0;
  const step = async () => { under++; most = Math.max(most, under); await new Promise((r) => setTimeout(r, 40)); under--; };
  await Promise.all(['a', 'b', 'c', 'd', 'e'].map((h) => turns.take(h, step)));
  check('so many at once', most === 2, String(most));
  most = 0;
  await Promise.all([1, 2, 3].map(() => turns.take('a', step)));
  check('one to a host at a time', most === 1, String(most));
}
{
  const turns = new Turns(1, 3, hosts());
  const got = [];
  for (let i = 0; i < 5; i++) got.push(await kind(turns.take(`h${i}`, async () => {})));
  check('so many in a minute', got.join() === 'answered,answered,answered,busy,busy', got.join());
}
{
  const shared = hosts(), turns = new Turns(4, 100, shared, 0.1);
  let asked = 0;
  const gone = () => turns.take('gone.example', async () => { asked++; throw new Refused('exchange', 'no'); });
  check('a host that could not be reached is left alone for a while, by the others too', await kind(gone()) === 'exchange' && await kind(gone()) === 'busy' && await kind(new Turns(4, 100, shared).take('gone.example', async () => { asked++; })) === 'busy' && asked === 1);
  const long = turns.take('slow.example', () => new Promise((r) => setTimeout(r, 400)));
  check('what finds no turn in time is not made', await kind(turns.take('slow.example', async () => { asked++; })) === 'busy' && asked === 1);
  await long;
  check('and the host has its turn again after', await kind(turns.take('slow.example', async () => {})) === 'answered');
}
server.closeAllConnections(); server.close();
if (made) rmSync(made, { recursive: true });
console.log(`\noutbound: ${failures} failure(s)`);
process.exit(failures ? 1 : 0);
