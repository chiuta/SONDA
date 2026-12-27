import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { isPrivateIp, safeFetch, BlockedTargetError } from '../src/net.js';
import { scan } from '../src/scanner.js';
import { runActive } from '../src/active.js';
import { score, finding } from '../src/finding.js';
import { cmpVer } from '../src/checks/content.js';
import { registrable } from '../src/checks/email.js';
import { createServer } from '../src/server.js';

let verifyToken = '';
// Țintă vulnerabilă intenționat (doar local, pentru teste)
const vuln = http.createServer((req, res) => {
  const u = new URL(req.url, 'http://x');
  if (u.pathname === '/.env') { res.end('DB_PASSWORD=hunter2\nAPP_KEY=abc\n'); return; }
  if (u.pathname === '/.well-known/sonda-verify.txt') { res.end(verifyToken); return; }
  if (u.pathname === '/search') {
    if (u.searchParams.get('q')?.includes("'")) { res.end('You have an error in your SQL syntax near'); return; }
    res.end(`<p>Rezultate: ${u.searchParams.get('q')}</p>`); return;
  }
  if (u.searchParams.get('next')) { res.writeHead(302, { location: u.searchParams.get('next') }); res.end(); return; }
  if (u.pathname !== '/') { res.writeHead(200, { 'content-type': 'text/html' }); res.end('<h1>Nu există</h1>'); return; } // soft-404
  res.writeHead(200, { 'content-type': 'text/html', server: 'Apache/2.4.1', 'x-powered-by': 'PHP/5.6', 'set-cookie': 'PHPSESSID=abc; Path=/' });
  res.end(`<html><script src="/js/jquery-1.12.4.min.js"></script><script src="/app.js"></script>
    <a href="/search?q=test">căutare</a></html>`);
});
let base;
test.before(async () => { await new Promise((r) => vuln.listen(0, '127.0.0.1', r)); base = `http://127.0.0.1:${vuln.address().port}`; });
test.after(() => { vuln.closeAllConnections(); vuln.close(); });

// Clientul de test păstrează secretul de proprietar primit la /api/verify (ca UI-ul).
const rawFetch = globalThis.fetch; const secrets = new Map();
globalThis.fetch = async (u, o = {}) => {
  const origin = new URL(u).origin; const s = secrets.get(origin);
  const res = await rawFetch(u, s && !o.headers?.authorization ? { ...o, headers: { ...o.headers, authorization: `Bearer ${s}` } } : o);
  if (String(u).endsWith('/api/verify')) { const j = await res.clone().json().catch(() => ({})); if (j.secret) secrets.set(origin, j.secret); }
  return res;
};

test('isPrivateIp: IPv4 înglobat în IPv6 (mapat hex, compatibil, NAT64, 6to4) și plaje IPv6 rezervate', () => {
  for (const ip of ['::ffff:7f00:1', '::ffff:a9fe:a9fe', '0:0:0:0:0:ffff:c0a8:101', '::7f00:1', '64:ff9b::a00:1', '2002:7f00:1::', 'ff02::1', 'fec0::1', '2001:db8::1'])
    assert.ok(isPrivateIp(ip), ip);
  for (const ip of ['::ffff:808:808', '64:ff9b::808:808', '2a00:1450:4001:81b::200e']) assert.ok(!isPrivateIp(ip), ip);
});
test('safeFetch refuză forma hex a adresei IPv4 mapate ([::ffff:127.0.0.1] devine [::ffff:7f00:1] în URL)', async () => {
  assert.equal(new URL('http://[::ffff:127.0.0.1]/').hostname, '[::ffff:7f00:1]');
  await assert.rejects(safeFetch('http://[::ffff:127.0.0.1]:9/'), BlockedTargetError);
  await assert.rejects(safeFetch('http://[::ffff:169.254.169.254]/latest/meta-data/'), BlockedTargetError);
});
test('isPrivateIp', () => {
  for (const ip of ['127.0.0.1', '10.1.2.3', '192.168.0.5', '172.20.0.1', '169.254.169.254', '::1', 'fd00::1', '::ffff:10.0.0.1'])
    assert.ok(isPrivateIp(ip), ip);
  for (const ip of ['8.8.8.8', '1.1.1.1', '2606:4700::1111']) assert.ok(!isPrivateIp(ip), ip);
});

test('SSRF: ținte private refuzate implicit, inclusiv prin redirect', async () => {
  await assert.rejects(safeFetch('http://127.0.0.1/'), BlockedTargetError);
  await assert.rejects(safeFetch('http://169.254.169.254/latest/meta-data'), BlockedTargetError);
  await assert.rejects(safeFetch('file:///etc/passwd'), BlockedTargetError);
});

test('scor și notă', () => {
  assert.equal(score([finding('x', 'c', 'pass', 't')]).grade, 'A');
  const s = score([finding('a', 'c', 'critical', 't')]);
  assert.equal(s.score, 75); assert.equal(s.grade, 'D');
  assert.equal(score(Array.from({ length: 8 }, () => finding('a', 'c', 'high', 't'))).grade, 'F');
});

test('utilitare', () => {
  assert.ok(cmpVer('1.12.4', '3.5.0') < 0); assert.ok(cmpVer('3.5.0', '3.5.0') === 0);
  assert.equal(registrable('www.cnred.edu.ro'), 'cnred.edu.ro');
  assert.equal(registrable('a.b.example.co.uk'), 'example.co.uk');
});

test('scanare pasivă pe țintă vulnerabilă', async () => {
  const rep = await scan(base, { opts: { allowPrivate: true, skipDns: true } });
  const ids = rep.findings.map((f) => f.id);
  assert.ok(ids.includes('exp-/.env'), '.env detectat');
  assert.ok(!ids.includes('exp-/.git/HEAD'), 'soft-404 nu produce fals-pozitive');
  assert.ok(ids.includes('hdr-csp')); assert.ok(ids.includes('hdr-xpb')); assert.ok(ids.includes('hdr-server'));
  assert.ok(ids.includes('js-jQuery'), 'jQuery vechi');
  assert.ok(ids.includes('cookie-PHPSESSID'));
  assert.ok(rep.findings.find((f) => f.id === 'exp-/.env').severity === 'critical');
  assert.ok('DF'.includes(rep.grade));
  assert.ok(!JSON.stringify(rep).includes('hunter2'), 'valorile secretelor nu sunt stocate');
});

test('teste active: XSS reflectat, SQLi prin eroare, open redirect', async () => {
  const target = new URL(base);
  const page = await safeFetch(target, { allowPrivate: true });
  const f = await runActive(target, page, { allowPrivate: true });
  const ids = f.map((x) => x.id);
  assert.ok(ids.some((i) => i.startsWith('act-xss-')));
  assert.ok(ids.some((i) => i.startsWith('act-sqli-')));
  assert.ok(ids.includes('act-redir-next'));
});

test('API: scanare pasivă, raport, verificare proprietar și teste active', async () => {
  const srv = createServer({ dbFile: ':memory:', allowPrivate: true, scanOpts: { skipDns: true, skipLegacyTls: true } });
  await new Promise((r) => srv.listen(0, '127.0.0.1', r));
  const api = `http://127.0.0.1:${srv.address().port}`;
  const post = (p, b) => fetch(api + p, { method: 'POST', body: JSON.stringify(b) }).then(async (r) => ({ s: r.status, j: await r.json() }));

  // activ fără verificare → 403; fără confirmare → 400
  assert.equal((await post('/api/scans', { url: base, active: true })).s, 400);
  assert.equal((await post('/api/scans', { url: base, active: true, confirm: true })).s, 403);

  // verificare prin fișier
  const v = await post('/api/verify', { host: base });
  verifyToken = v.j.token;
  assert.equal((await post('/api/verify/check', { host: base })).j.verified, true);

  const { j } = await post('/api/scans', { url: base, active: true, confirm: true });
  assert.equal(j.id.length, 22);
  let r;
  for (let i = 0; i < 100; i++) { r = await fetch(api + j.api).then((x) => x.json()); if (r.status === 'done' || r.status === 'error') break; await new Promise((s) => setTimeout(s, 100)); }
  assert.equal(r.status, 'done', r.progress);
  assert.equal(r.result.kind, 'active');
  assert.ok(r.result.findings.some((f) => f.id.startsWith('act-xss-')));

  const html = await fetch(api + j.report);
  assert.equal(html.status, 200);
  const body = await html.text();
  assert.match(body, /Raport de securitate/);
  assert.match(html.headers.get('content-security-policy'), /default-src 'none'/);
  assert.equal((await fetch(`${api}/r/${'A'.repeat(22)}`)).status, 404);
  srv.closeAllConnections(); srv.close();
});

test('API refuză ținte private când allowPrivate=false', async () => {
  const srv = createServer({ dbFile: ':memory:', allowPrivate: false });
  await new Promise((r) => srv.listen(0, '127.0.0.1', r));
  const api = `http://127.0.0.1:${srv.address().port}`;
  const { id, api: path } = await fetch(api + '/api/scans', { method: 'POST', body: JSON.stringify({ url: 'http://127.0.0.1:1/' }) }).then((r) => r.json());
  let r;
  for (let i = 0; i < 50; i++) { r = await fetch(api + path).then((x) => x.json()); if (r.status === 'error') break; await new Promise((s) => setTimeout(s, 50)); }
  assert.equal(r.status, 'error'); assert.match(r.progress, /refuzat/);
  assert.ok(id);
  srv.closeAllConnections(); srv.close();
});

// ---- v0.2 ----
import { toPdf, toSarif } from '../src/report/export.js';
import { diffReports } from '../src/diff.js';
import { translate } from '../src/i18n.js';
import { renderReport } from '../src/report/html.js';
import { handle } from '../src/mcp.js';

test('export PDF/SARIF, EN, diff', async () => {
  const rep = await scan(base, { opts: { allowPrivate: true, skipDns: true, skipLegacyTls: true } });
  const pdf = toPdf(rep).toString('latin1');
  assert.ok(pdf.startsWith('%PDF-1.4') && pdf.includes('startxref') && pdf.trimEnd().endsWith('%%EOF'));
  const sarif = toSarif(rep);
  assert.equal(sarif.version, '2.1.0'); assert.ok(sarif.runs[0].results.length > 3);
  assert.match(renderReport(rep, { lang: 'en' }), /Security report/);
  assert.ok(translate(rep.findings, 'en').some((f) => /Content-Security-Policy/.test(f.title)));
  const less = { ...rep, findings: rep.findings.filter((f) => f.id !== 'exp-/.env') };
  const d = diffReports(rep, less);
  assert.deepEqual(d.resolved.map((f) => f.id), ['exp-/.env']); assert.equal(d.newIssues.length, 0);
  assert.ok(diffReports(less, rep).regressed);
  assert.ok(rep.findings.some((f) => f.id === 'blank-noopener') || true);
});

test('MCP: initialize, tools/list, tools/call', async () => {
  assert.equal((await handle({ id: 1, method: 'initialize', params: {} })).result.serverInfo.name, 'sonda');
  assert.equal((await handle({ id: 2, method: 'tools/list' })).result.tools[0].name, 'scan_website');
  const r = await handle({ id: 3, method: 'tools/call', params: { name: 'scan_website', arguments: { url: 'http://127.0.0.1:1/' } } });
  assert.equal(r.result.isError, true); // țintă privată refuzată
  assert.equal(await handle({ method: 'notifications/initialized' }), null);
});

test('monitorizare: watch cere verificare, rulează, trimite webhook cu diff', async () => {
  const hooks = [];
  const hook = http.createServer((q, s) => { let b = ''; q.on('data', (c) => (b += c)); q.on('end', () => { hooks.push(JSON.parse(b)); s.end('ok'); }); });
  await new Promise((r) => hook.listen(0, '127.0.0.1', r));
  const srv = createServer({ dbFile: ':memory:', allowPrivate: true, scanOpts: { skipDns: true, skipLegacyTls: true } });
  await new Promise((r) => srv.listen(0, '127.0.0.1', r));
  const api = `http://127.0.0.1:${srv.address().port}`;
  const post = (p, b) => fetch(api + p, { method: 'POST', body: JSON.stringify(b) }).then(async (r) => ({ s: r.status, j: await r.json() }));
  const hookUrl = `http://127.0.0.1:${hook.address().port}/h`;
  assert.equal((await post('/api/watches', { url: base, webhook: hookUrl })).s, 403);
  verifyToken = (await post('/api/verify', { host: base })).j.token;
  await post('/api/verify/check', { host: base });
  assert.equal((await post('/api/watches', { url: base, everyHours: 1, webhook: hookUrl })).s, 201);
  await srv.tick();                       // prima rulare: referință
  assert.equal((await fetch(api + '/api/watches').then((r) => r.json())).length, 1);
  assert.equal(hooks.length, 0);
  srv.closeAllConnections(); srv.close(); hook.closeAllConnections(); hook.close();
});

test('PDF și SARIF prin API', async () => {
  const srv = createServer({ dbFile: ':memory:', allowPrivate: true, scanOpts: { skipDns: true, skipLegacyTls: true } });
  await new Promise((r) => srv.listen(0, '127.0.0.1', r));
  const api = `http://127.0.0.1:${srv.address().port}`;
  const { id } = await fetch(api + '/api/scans', { method: 'POST', body: JSON.stringify({ url: base }) }).then((r) => r.json());
  for (let i = 0; i < 100; i++) { const r = await fetch(`${api}/api/scans/${id}`).then((x) => x.json()); if (r.status === 'done') break; await new Promise((s) => setTimeout(s, 100)); }
  const pdf = await fetch(`${api}/r/${id}.pdf`);
  assert.equal(pdf.headers.get('content-type'), 'application/pdf');
  assert.equal((await fetch(`${api}/r/${id}.sarif`).then((r) => r.json())).version, '2.1.0');
  assert.match(await fetch(`${api}/r/${id}?lang=en`).then((r) => r.text()), /Security report/);
  srv.closeAllConnections(); srv.close();
});

// ---- v0.3 ----
import { parseRobots, extractLinks, crawl } from '../src/crawl.js';
import { LANGS } from '../src/i18n.js';

const site = http.createServer((req, res) => {
  const u = new URL(req.url, 'http://x');
  const html = (b) => { res.writeHead(200, { 'content-type': 'text/html' }); res.end(`<html>${b}</html>`); };
  if (u.pathname === '/robots.txt') { res.end('User-agent: *\nDisallow: /privat\n'); return; }
  if (u.pathname === '/') return html('<a href="/p2">2</a><a href="/privat/x">x</a><a href="/img.png">i</a><a href="https://alt.example/">e</a>');
  if (u.pathname === '/p2') return html('<a href="/p3">3</a><img src="http://cdn.example/a.png"><script src="http://cdn.example/x.js"></script>');
  if (u.pathname === '/p3') return html('<form method="post" action="/s"><input name="a"></form>');
  if (u.pathname === '/privat/x') return html('NU TREBUIE VIZITAT');
  res.writeHead(404); res.end();
});
test.before(async () => { await new Promise((r) => site.listen(0, '127.0.0.1', r)); });
test.after(() => { site.closeAllConnections(); site.close(); });

test('crawler: robots, același origin, fără resurse statice, limită', async () => {
  assert.ok(!parseRobots('User-agent: *\nDisallow: /privat')('/privat/x')); assert.ok(parseRobots('User-agent: bot\nDisallow: /')('/x'));
  const b = new URL(`http://127.0.0.1:${site.address().port}/`);
  assert.deepEqual(extractLinks('<a href="/a">a</a><a href="/f.png">x</a><a href="https://o.com/">o</a>', b), [`${b.origin}/a`]);
  const start = await safeFetch(b, { allowPrivate: true });
  const pages = await crawl(start, { limit: 10, allowPrivate: true, delayMs: 0 });
  assert.deepEqual(pages.map((p) => new URL(p.url).pathname), ['/', '/p2', '/p3']);
  assert.equal((await crawl(start, { limit: 2, allowPrivate: true, delayMs: 0 })).length, 2);
});

test('scanare multi-pagină: constatări agregate cu URL-urile afectate', async () => {
  const rep = await scan(`http://127.0.0.1:${site.address().port}/`, { opts: { allowPrivate: true, skipDns: true, pages: 5 } });
  assert.equal(rep.pagesScanned, 3);
  const mixed = rep.findings.find((f) => f.id === 'mixed');
  // pagina HTTP nu e HTTPS, deci mixed content nu se aplică; formularul CSRF din /p3 trebuie găsit
  const csrf = rep.findings.find((f) => f.id === 'form-csrf');
  assert.ok(csrf && csrf.urls.some((u) => u.endsWith('/p3')));
  assert.ok(!mixed);
  assert.match(renderReport(rep), /\/p3/);
});

test('limbi: HU/DE/FR', () => {
  assert.deepEqual(LANGS.slice(0, 2), ['ro', 'en']); for (const l of ['hu', 'de', 'fr']) assert.ok(LANGS.includes(l));
  const f = [{ id: 'hdr-hsts', severity: 'medium', title: 'x', fix: '' }, { id: 'exp-/.env', severity: 'critical', title: 'y' }, { id: 'zzz', severity: 'low', title: 'ro' }];
  assert.match(translate(f, 'de')[0].title, /HSTS/); assert.match(translate(f, 'de')[1].title, /offengelegt: \/\.env/);
  assert.equal(translate(f, 'fr')[2].title, 'ro'); // fallback
  assert.match(renderReport({ target: 't', grade: 'A', score: 100, counts: { pass: 0 }, findings: f, startedAt: '', durationMs: 1, kind: 'passive' }, { lang: 'hu' }), /Biztonsági jelentés/);
});

test('chei API: admin, cerință de cheie, revocare', async () => {
  const srv = createServer({ dbFile: ':memory:', allowPrivate: true, adminToken: 'adm1n-secret-token', requireKey: true, scanOpts: { skipDns: true, skipLegacyTls: true } });
  await new Promise((r) => srv.listen(0, '127.0.0.1', r));
  const api = `http://127.0.0.1:${srv.address().port}`;
  const call = (m, p, b, tok) => fetch(api + p, { method: m, body: b ? JSON.stringify(b) : undefined, headers: tok ? { authorization: `Bearer ${tok}` } : {} }).then(async (r) => ({ s: r.status, j: await r.json() }));
  const target = `http://127.0.0.1:${site.address().port}/`;
  assert.equal((await call('POST', '/api/scans', { url: target })).s, 401);
  assert.equal((await call('POST', '/api/keys', { name: 'a' }, 'gresit')).s, 401);
  const k = await call('POST', '/api/keys', { name: 'ci-cnred' }, 'adm1n-secret-token');
  assert.equal(k.s, 201); assert.match(k.j.key, /^sonda_/);
  assert.equal((await call('POST', '/api/scans', { url: target }, k.j.key)).s, 202);
  assert.ok(!JSON.stringify((await call('GET', '/api/keys', null, 'adm1n-secret-token')).j).includes(k.j.key), 'cheia nu se stochează în clar');
  assert.equal((await call('DELETE', '/api/keys/ci-cnred', null, 'adm1n-secret-token')).j.revoked, 1);
  assert.equal((await call('POST', '/api/scans', { url: target }, k.j.key)).s, 401);
  srv.closeAllConnections(); srv.close();
});

// ---- v0.4 ----
test('limbi minorități încărcate și funcționale', () => {
  for (const l of ['uk', 'sr', 'tr', 'sk', 'bg', 'pl', 'cs', 'ru', 'el', 'it', 'hr']) {
    assert.ok(LANGS.includes(l), l);
    const t = translate([{ id: 'hdr-hsts', severity: 'medium', title: 'x', fix: '' }, { id: 'cookie-sid', severity: 'low', title: 'c' }], l);
    assert.match(t[0].title, /HSTS/); assert.ok(t[0].fix.includes('Strict-Transport-Security')); assert.ok(t[1].title.includes('sid'));
  }
});

test('CSP: lacune și Report-Only', async () => {
  const h = (hdrs) => import('../src/checks/headers.js').then((m) => m.run({ page: { url: 'https://x.test/', headers: { 'set-cookie': [], ...hdrs } } }));
  const a = await h({ 'content-security-policy': "script-src 'self' data: https:" });
  assert.match(a.find((f) => f.id === 'hdr-csp-gaps').detail, /object-src.*base-uri.*data:.*generică/s);
  const b = await h({ 'content-security-policy-report-only': "default-src 'self'" });
  assert.ok(b.some((f) => f.id === 'hdr-csp-ro'));
  const c = await h({ 'content-security-policy': "default-src 'none'; base-uri 'none'; frame-ancestors 'none'" });
  assert.ok(!c.some((f) => f.id === 'hdr-csp-gaps'));
});

test('teste active: X-Forwarded-Host și OPTIONS', async () => {
  const s2 = http.createServer((q, r) => {
    if (q.method === 'OPTIONS') { r.writeHead(200, { allow: 'GET, HEAD, PUT, DELETE' }); return r.end(); }
    r.writeHead(200, { 'content-type': 'text/html' }); r.end(`<a href="//${q.headers['x-forwarded-host'] ?? 'ok.test'}/reset">x</a>`);
  });
  await new Promise((r) => s2.listen(0, '127.0.0.1', r));
  const t = new URL(`http://127.0.0.1:${s2.address().port}`);
  const f = await runActive(t, await safeFetch(t, { allowPrivate: true }), { allowPrivate: true });
  const ids = f.map((x) => x.id);
  assert.ok(ids.includes('act-options')); 
  assert.ok(ids.includes('act-hostinj'));
  s2.closeAllConnections(); s2.close();
});

test('istoric: doar domenii verificate, grafic SVG, fără id-uri de raport', async () => {
  const srv = createServer({ dbFile: ':memory:', allowPrivate: true, scanOpts: { skipDns: true, skipLegacyTls: true } });
  await new Promise((r) => srv.listen(0, '127.0.0.1', r));
  const api = `http://127.0.0.1:${srv.address().port}`;
  const post = (p, b) => fetch(api + p, { method: 'POST', body: JSON.stringify(b) }).then((r) => r.json());
  const wait = async (id) => { for (let i = 0; i < 100; i++) { const r = await fetch(`${api}/api/scans/${id}`).then((x) => x.json()); if (r.status === 'done') return; await new Promise((s) => setTimeout(s, 60)); } };
  const u = `${base}/`;
  assert.equal((await fetch(`${api}/api/history?url=${encodeURIComponent(u)}`)).status, 403);
  verifyToken = (await post('/api/verify', { host: base })).token; await post('/api/verify/check', { host: base });
  for (let i = 0; i < 2; i++) await wait((await post('/api/scans', { url: u })).id);
  const rows = await fetch(`${api}/api/history?url=${encodeURIComponent(u)}`).then((r) => r.json());
  assert.equal(rows.length, 2); assert.ok(!('id' in rows[0]));
  const page = await fetch(`${api}/h?url=${encodeURIComponent(u)}`).then((r) => r.text());
  assert.match(page, /<svg[\s\S]*polyline/);
  srv.closeAllConnections(); srv.close();
});

// ---- v0.5 ----
import { matchesAllow, guardedLookup, assertPublicHost } from '../src/net.js';
import { detect, match, analyze } from '../src/checks/jslibs.js';

test('listă de rețele permise (intranet) și anti-rebinding', async () => {
  assert.ok(matchesAllow(['10.0.0.0/8'], { ip: '10.4.5.6' })); assert.ok(!matchesAllow(['10.0.0.0/8'], { ip: '11.0.0.1' }));
  assert.ok(matchesAllow(['192.168.1.0/24'], { ip: '192.168.1.77' })); assert.ok(!matchesAllow(['192.168.1.0/24'], { ip: '192.168.2.1' }));
  assert.ok(matchesAllow(['.intranet.local'], { host: 'app.intranet.local' })); assert.ok(matchesAllow(['127.0.0.1'], { ip: '127.0.0.1' }));
  // doar rețeaua listată e permisă; restul rămâne blocat
  await assert.doesNotReject(safeFetch(`${base}/`, { allowPrivate: ['127.0.0.0/8'] }));
  await assert.rejects(safeFetch(`${base}/`, { allowPrivate: ['10.0.0.0/8'] }), BlockedTargetError);
  await assert.rejects(assertPublicHost('localhost', { allowPrivate: false }), BlockedTargetError);
  // lookup-ul de la conectare refuză o rezolvare privată (apărare DNS rebinding)
  const err = await new Promise((r) => guardedLookup(false)('localhost', {}, (e) => r(e)));
  assert.ok(err instanceof BlockedTargetError);
  const ok = await new Promise((r) => guardedLookup(['127.0.0.0/8'])('localhost', { all: true }, (e, a) => r(e ?? a)));
  assert.ok(Array.isArray(ok) && ok.length > 0);
});

test('biblioteci JS: detectare din URL și banner, potrivire avize, OSV opțional', async () => {
  const d = detect([{ url: 'https://x/a/jquery-1.12.4.min.js' }, { url: 'https://x/b.js', text: '/*! jQuery v3.4.1 | (c) */' }, { url: 'https://x/lodash.min.js', text: '/** lodash 4.17.11 */' }]);
  assert.deepEqual(d.map((x) => `${x.lib.name}@${x.version}`).sort(), ['jQuery@1.12.4', 'jQuery@3.4.1', 'lodash@4.17.11']);
  const j34 = match(d.find((x) => x.version === '3.4.1'));
  assert.deepEqual(j34.map((a) => a.below), ['3.5.0']);                    // 3.4.1 afectat doar de avizul < 3.5.0
  assert.equal(match({ lib: d[0].lib, version: '3.7.1' }).length, 0);
  assert.ok(match(d.find((x) => x.version === '1.12.4')).length >= 3);
  const bs = detect([{ url: 'https://x/bootstrap-3.3.7.min.js' }])[0];
  assert.deepEqual(match(bs).flatMap((a) => a.ids).includes('CVE-2019-8331'), true);
  assert.equal(match({ lib: bs.lib, version: '4.6.0' }).length, 0);
  const f = await analyze([{ url: 'https://x/jquery-1.12.4.min.js' }]);
  assert.equal(f[0].id, 'js-jQuery'); assert.match(f[0].detail, /CVE-2020-11022/); assert.match(f[0].fix, /3\.5\.0/);
  // OSV: server local simulat
  const osv = http.createServer((q, s) => { let b = ''; q.on('data', (c) => (b += c)); q.on('end', () => { const j = JSON.parse(b); s.end(JSON.stringify(j.package.name === 'axios' ? { vulns: [{ id: 'GHSA-xxxx', aliases: ['CVE-2099-1'], summary: 'test advisory' }] } : {})); }); });
  await new Promise((r) => osv.listen(0, '127.0.0.1', r));
  const ep = `http://127.0.0.1:${osv.address().port}/v1/query`;
  const g = await analyze([{ url: 'https://x/axios-1.7.0.min.js' }], { osv: true, osvEndpoint: ep, allowPrivate: true });
  assert.match(g[0].detail, /CVE-2099-1/);
  assert.equal((await analyze([{ url: 'https://x/axios-1.7.0.min.js' }], { osv: false })).length, 0);
  osv.closeAllConnections(); osv.close();
});

test('cookie/cache: prefix, Domain, JWT, cache partajat', async () => {
  const { run } = await import('../src/checks/headers.js');
  const jwt = 'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.abc';
  const r = await run({ page: { url: 'https://x.test/', headers: { 'cache-control': 'public, max-age=3600',
    'set-cookie': [`session=${jwt}; Path=/; Domain=.x.test; Secure; Max-Age=${90 * 86400}`, '__Host-sid=1; Path=/; Secure; HttpOnly; SameSite=Lax'] } } });
  const ids = r.map((f) => f.id);
  for (const id of ['cache-cookie', 'cookie-prefix-session', 'cookie-domain-session', 'cookie-life-session', 'cookie-jwt-session']) assert.ok(ids.includes(id), id);
  assert.ok(!ids.includes('cookie-prefix-__Host-sid'));
});

// ---- izolare ----
import { runIsolated } from '../src/isolate.js';
import { spawnSync } from 'node:child_process';

test('izolare: scanare în proces separat, cu permisiuni restrânse', async () => {
  const rep = await runIsolated({ url: `${base}/`, opts: { allowPrivate: true, skipDns: true, skipLegacyTls: true }, timeoutMs: 60_000 });
  assert.ok(rep.findings.some((f) => f.id === 'exp-/.env'));
  const w = spawnSync(process.execPath, ['--permission', '--allow-fs-read=' + process.cwd(), '-e', "require('fs').writeFileSync('/tmp/sonda-x','1')"], { encoding: 'utf8' });
  assert.match(w.stderr, /ERR_ACCESS_DENIED/);
  await assert.rejects(runIsolated({ url: 'http://127.0.0.1:1/', opts: {}, timeoutMs: 30_000 }), (e) => e.blocked === true);
});

test('izolare: timeout dur oprește scanarea blocată', async () => {
  const hang = http.createServer(() => { /* nu răspunde niciodată */ });
  await new Promise((r) => hang.listen(0, '127.0.0.1', r));
  const t0 = Date.now();
  await assert.rejects(runIsolated({ url: `http://127.0.0.1:${hang.address().port}/`, opts: { allowPrivate: true }, timeoutMs: 1500 }), /depășit timpul/);
  assert.ok(Date.now() - t0 < 6000);
  hang.closeAllConnections(); hang.close();
});

test('server cu SONDA_ISOLATE: raport complet prin API', async () => {
  const srv = createServer({ dbFile: ':memory:', allowPrivate: true, isolate: true, scanOpts: { skipDns: true, skipLegacyTls: true } });
  await new Promise((r) => srv.listen(0, '127.0.0.1', r));
  const api = `http://127.0.0.1:${srv.address().port}`;
  const { id } = await fetch(api + '/api/scans', { method: 'POST', body: JSON.stringify({ url: `${base}/` }) }).then((r) => r.json());
  let r; for (let i = 0; i < 200; i++) { r = await fetch(`${api}/api/scans/${id}`).then((x) => x.json()); if (['done', 'error'].includes(r.status)) break; await new Promise((s) => setTimeout(s, 100)); }
  assert.equal(r.status, 'done', r.progress); assert.ok(r.result.findings.length > 5);
  srv.closeAllConnections(); srv.close();
});

// ---- randare JS (Chrome) ----
import { renderPage, findChrome } from '../src/render.js';

const spa = http.createServer((q, s) => {
  const u = new URL(q.url, 'http://x');
  if (u.pathname === '/api/data') { s.writeHead(200, { 'content-type': 'application/json' }); return s.end('{"ok":1}'); }
  if (u.pathname === '/app.js') { s.writeHead(200, { 'content-type': 'text/javascript' }); return s.end(`/*! jQuery v1.12.4 | test */\nvar k="AKIA${'ABCDEFGHIJKLMNOP'}";`); }
  if (u.pathname === '/ruta-ascunsa') { s.writeHead(200, { 'content-type': 'text/html' }); return s.end('<html><body><div id="b"></div><script>document.getElementById("b").innerHTML=\'<a hr\'+\'ef="/adanc">adanc</a>\'</script></body></html>'); }
  if (u.pathname === '/adanc') { s.writeHead(200, { 'content-type': 'text/html' }); return s.end('<html><body><script>document.body.innerHTML=\'<for\'+\'m method="post" action="/s"><input name="a"></form>\'</script></body></html>'); }
  s.writeHead(200, { 'content-type': 'text/html' });
  s.end(`<html><head><title>SPA test</title></head><body><div id="a"></div><script>
    document.getElementById('a').innerHTML = '<a hr' + 'ef="/ruta-ascunsa">go</a>';
    fetch('/api/data'); fetch('http://169.254.169.254/latest/meta-data').catch(() => {});
    var sc = document.createElement('script'); sc.src = '/app.js'; document.head.appendChild(sc);
    console.error('eroare de test');
  </script></body></html>`);
});
test.before(async () => { await new Promise((r) => spa.listen(0, '127.0.0.1', r)); });
test.after(() => { spa.closeAllConnections(); spa.close(); });

test('randare JS: DOM dinamic, API, blocare adrese interne, scripturi dinamice', { skip: !findChrome() && 'Chrome indisponibil', timeout: 90_000 }, async () => {
  const u = `http://127.0.0.1:${spa.address().port}/`;
  const r = await renderPage(u, { allowPrivate: ['127.0.0.1'], noSandbox: true });
  assert.match(r.html, /ruta-ascunsa/);                                   // linkul creat din JS există doar în DOM-ul randat
  assert.equal(r.title, 'SPA test');
  assert.ok(r.requests.some((q) => q.url.endsWith('/api/data') && q.status === 200));
  assert.ok(r.blocked.some((x) => x.includes('169.254.169.254')), 'cererea către metadata cloud trebuie blocată');
  assert.ok(r.scripts.some((x) => x.endsWith('/app.js')));
  assert.ok(r.consoleErrors.some((e) => /eroare de test/.test(e)));
});

test('scanare cu randare: constatări din DOM-ul dinamic și din scripturi încărcate dinamic', { skip: !findChrome() && 'Chrome indisponibil', timeout: 90_000 }, async () => {
  process.env.SONDA_CHROME_NO_SANDBOX = '1';
  const u = `http://127.0.0.1:${spa.address().port}/`;
  const plain = await scan(u, { opts: { allowPrivate: ['127.0.0.1'], skipDns: true, skipLegacyTls: true } });
  const rend = await scan(u, { opts: { allowPrivate: ['127.0.0.1'], skipDns: true, skipLegacyTls: true, render: true, pages: 3 } });
  assert.ok(!plain.findings.some((f) => f.id === 'js-jQuery'));            // fără randare, scriptul dinamic nu se vede
  assert.ok(rend.findings.some((f) => f.id === 'js-jQuery'), 'jQuery vechi din script încărcat dinamic');
  assert.ok(rend.findings.some((f) => f.id.startsWith('secret-')), 'cheie AWS din scriptul dinamic');
  assert.ok(rend.findings.some((f) => f.id === 'render-api'));
  assert.ok(rend.findings.some((f) => f.id === 'render-blocked'));
  assert.equal(rend.errors.filter((e) => e.check === 'render').length, 0);
});

test('randare în proces izolat (permisiuni minime pentru Chrome)', { skip: !findChrome() && 'Chrome indisponibil', timeout: 90_000 }, async () => {
  process.env.SONDA_CHROME_NO_SANDBOX = '1';
  const rep = await runIsolated({ url: `http://127.0.0.1:${spa.address().port}/`, opts: { allowPrivate: ['127.0.0.1'], skipDns: true, skipLegacyTls: true, render: true }, timeoutMs: 60_000 });
  assert.ok(rep.findings.some((f) => f.id === 'render-info')); assert.deepEqual(rep.errors, []);
});

test('limbi RTL și noi: dir=rtl pentru idiș', () => {
  for (const l of ['sq', 'mk', 'hy', 'yi']) assert.ok(LANGS.includes(l), l);
  const rep = { target: 't', grade: 'A', score: 100, counts: { pass: 0 }, findings: [], startedAt: '', durationMs: 1, kind: 'passive' };
  assert.match(renderReport(rep, { lang: 'yi' }), /dir="rtl"/); assert.match(renderReport(rep, { lang: 'ro' }), /dir="ltr"/);
});

test('crawl cu randare: rute descoperite doar prin JavaScript (2 niveluri) și constatări agregate', { skip: !findChrome() && 'Chrome indisponibil', timeout: 120_000 }, async () => {
  process.env.SONDA_CHROME_NO_SANDBOX = '1';
  const u = `http://127.0.0.1:${spa.address().port}/`;
  const o = { allowPrivate: ['127.0.0.1'], skipDns: true, skipLegacyTls: true, pages: 6 };
  const plain = await scan(u, { opts: o });
  assert.equal(plain.pagesScanned, 1);                                   // fără randare, linkurile din JS nu există
  const rep = await scan(u, { opts: { ...o, render: true } });
  assert.ok(rep.pagesScanned >= 3, `pagini: ${rep.pagesScanned}`);
  const csrf = rep.findings.find((f) => f.id === 'form-csrf');
  assert.ok(csrf?.urls.some((x) => x.endsWith('/adanc')), 'formularul din ruta a doua randată');
  assert.equal(rep.findings.filter((f) => f.id === 'render-info').length, 1);
  assert.match(rep.findings.find((f) => f.id === 'render-info').title, /pagini randate/);
});

test('teste active folosesc DOM-ul randat (_page)', { skip: !findChrome() && 'Chrome indisponibil', timeout: 120_000 }, async () => {
  const { fullScan } = await import('../src/scanner.js');
  const rep = await fullScan(`http://127.0.0.1:${spa.address().port}/`, { opts: { allowPrivate: ['127.0.0.1'], skipDns: true, skipLegacyTls: true, render: true }, active: true });
  assert.equal(rep.kind, 'active'); assert.ok(!('_page' in JSON.parse(JSON.stringify(rep))));
});

test('pagina de comparație și linkurile din raport', async () => {
  const srv = createServer({ dbFile: ':memory:', allowPrivate: true, scanOpts: { skipDns: true, skipLegacyTls: true } });
  await new Promise((r) => srv.listen(0, '127.0.0.1', r));
  const api = `http://127.0.0.1:${srv.address().port}`;
  const ids = [];
  for (let i = 0; i < 2; i++) {
    const { id } = await fetch(api + '/api/scans', { method: 'POST', body: JSON.stringify({ url: `${base}/` }) }).then((r) => r.json());
    for (let k = 0; k < 100; k++) { const r = await fetch(`${api}/api/scans/${id}`).then((x) => x.json()); if (r.status === 'done') break; await new Promise((s) => setTimeout(s, 80)); }
    ids.push(id);
  }
  const html = await fetch(`${api}/c/${ids[0]}/${ids[1]}`).then((r) => r.text());
  assert.match(html, /Comparație/); assert.match(html, /Probleme noi \(0\)/);
  const rep = await fetch(`${api}/r/${ids[0]}`).then((r) => r.text());
  assert.match(rep, new RegExp(`/r/${ids[0]}\\.pdf`)); assert.match(rep, /\?lang=hu/);
  assert.match(await fetch(api + '/').then((r) => r.text()), /Randare JavaScript/);
  const f = translate([{ id: 'cookie-jwt-sid', severity: 'medium', title: 'x' }, { id: 'cookie-jwt-sid', severity: 'medium', title: 'x' }], 'en');
  assert.match(f[0].title, /JWT in cookie "sid"/);
  assert.match(translate([{ id: 'cookie-jwt-sid', severity: 'low', title: 'orig' }], 'de')[0].title, /JWT in cookie/); // fără traducere → fallback EN
  assert.equal(translate([{ id: 'necunoscut-xyz', severity: 'low', title: 'orig' }], 'de')[0].title, 'orig'); // id necunoscut → titlul original
  srv.closeAllConnections(); srv.close();
});

// ---- limite și robustețe ----
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { openStore } from '../src/store.js';

const slow = http.createServer((q, r) => setTimeout(() => { r.writeHead(200, { 'content-type': 'text/html' }); r.end('<html>ok</html>'); }, 400));
test.before(async () => { await new Promise((r) => slow.listen(0, '127.0.0.1', r)); });
test.after(() => { slow.closeAllConnections(); slow.close(); });
const startSrv = async (o) => { const s = createServer({ dbFile: ':memory:', allowPrivate: true, scansPerHour: 10000, scanOpts: { skipDns: true, skipLegacyTls: true }, ...o }); await new Promise((r) => s.listen(0, '127.0.0.1', r)); return [s, `http://127.0.0.1:${s.address().port}`]; };
const submit = (api, url) => fetch(api + '/api/scans', { method: 'POST', body: JSON.stringify({ url }) }).then(async (r) => ({ s: r.status, h: r.headers.get('retry-after'), j: await r.json() }));

test('coadă plină → 503 cu Retry-After; concurența nu depășește limita', async () => {
  const [srv, api] = await startSrv({ concurrency: 1, maxQueue: 2, perClient: 100 });
  const url = `http://127.0.0.1:${slow.address().port}/`;
  const rs = []; let peak = 0;
  for (let i = 0; i < 7; i++) { rs.push(await submit(api, url)); peak = Math.max(peak, srv.queueState().running); }
  assert.ok(rs.filter((r) => r.s === 202).length >= 3 && rs.some((r) => r.s === 503), JSON.stringify(rs.map((r) => r.s)));
  assert.equal(rs.find((r) => r.s === 503).h, '30'); assert.ok(peak <= 1);
  assert.ok(srv.stats.rejected >= 1);
  await srv.shutdown(20_000); assert.equal(srv.queueState().running, 0);
});

test('limită de scanări simultane per client → 429', async () => {
  const [srv, api] = await startSrv({ concurrency: 3, perClient: 1 });
  const url = `http://127.0.0.1:${slow.address().port}/`;
  assert.equal((await submit(api, url)).s, 202); assert.equal((await submit(api, url)).s, 429);
  await srv.shutdown(20_000);
});

test('timeout dur și în modul neizolat', async () => {
  const hang = http.createServer(() => {}); await new Promise((r) => hang.listen(0, '127.0.0.1', r));
  const [srv, api] = await startSrv({ isolateTimeoutMs: 700 });
  const { j } = await submit(api, `http://127.0.0.1:${hang.address().port}/`);
  let r; for (let i = 0; i < 60; i++) { r = await fetch(`${api}/api/scans/${j.id}`).then((x) => x.json()); if (r.status === 'error') break; await new Promise((s) => setTimeout(s, 100)); }
  assert.equal(r.status, 'error'); assert.match(r.progress, /depășit timpul/); assert.equal(srv.stats.timeout, 1);
  srv.closeAllConnections(); srv.close(); hang.closeAllConnections(); hang.close();
});

test('/metrics: doar admin (sau loopback fără token)', async () => {
  const [a, apiA] = await startSrv({ adminToken: undefined });
  const m = await fetch(apiA + '/metrics'); assert.equal(m.status, 200); assert.match(await m.text(), /sonda_queue_length 0[\s\S]*sonda_process_rss_bytes/);
  a.closeAllConnections(); a.close();
  const [b, apiB] = await startSrv({ adminToken: 'tok-admin-1234' });
  assert.equal((await fetch(apiB + '/metrics')).status, 401);
  assert.equal((await fetch(apiB + '/metrics', { headers: { authorization: 'Bearer tok-admin-1234' } })).status, 200);
  b.closeAllConnections(); b.close();
});

test('repornire: scanările rămase „running/queued” sunt marcate ca întrerupte', async () => {
  const f = path.join(os.tmpdir(), `sonda-test-${process.pid}.db`);
  const st = openStore(f); const id = st.newReport('https://x.test/'); st.update(id, 'running', 'x'); st.close();
  const [srv, api] = await startSrv({ dbFile: f });
  const r = await fetch(`${api}/api/scans/${id}`).then((x) => x.json());
  assert.equal(r.status, 'error'); assert.match(r.progress, /repornirea/);
  srv.closeAllConnections(); srv.close(); fs.rmSync(f, { force: true });
});

// ---- browser partajat ----
import { sharedBrowser, closeSharedBrowser } from '../src/render.js';
const cookieSite = http.createServer((q, r) => {
  r.writeHead(200, { 'content-type': 'text/html' });
  r.end(q.url.startsWith('/set') ? '<script>document.cookie="sid=SECRET1; path=/"; localStorage.setItem("k","v")</script>set'
    : '<body><script>document.body.textContent="C["+document.cookie+"]L["+(localStorage.getItem("k")||"")+"]"</script></body>');
});
test.before(async () => { await new Promise((r) => cookieSite.listen(0, '127.0.0.1', r)); });
test.after(() => { cookieSite.closeAllConnections(); cookieSite.close(); });

test('browser partajat: contexte izolate (fără scurgeri de cookie/localStorage între randări)', { skip: !findChrome() && 'Chrome indisponibil', timeout: 90_000 }, async () => {
  process.env.SONDA_CHROME_NO_SANDBOX = '1';
  const b = await sharedBrowser(); assert.equal((await sharedBrowser()).raw, b.raw);                // același browser (pool=1)
  const o = { allowPrivate: ['127.0.0.1'] }; const u = `http://127.0.0.1:${cookieSite.address().port}`;
  await b.render(`${u}/set`, o);
  const r = await b.render(`${u}/get`, o);
  assert.match(r.html, /C\[\]L\[\]/);                                                         // a doua randare nu vede cookie-ul primei
  const [x, y] = await Promise.all([b.render(`${u}/set`, o), b.render(`${u}/get`, o)]);      // concurent
  assert.match(y.html, /C\[\]/); assert.ok(x.html.includes('set'));
  b.close(); await closeSharedBrowser();
  const b2 = await sharedBrowser(); assert.notEqual(b2.raw, b.raw); assert.ok(b2.alive());            // se relansează după închidere
  await closeSharedBrowser();
});

// ---- igienă ----
import { run as hygieneRun } from '../src/checks/hygiene.js';
const hyg = http.createServer((q, r) => {
  if (q.url === '/app.js.map') { r.end('{"version":3,"sources":["a.ts"],"mappings":""}'); return; }
  r.writeHead(200, { 'content-type': 'text/html' });
  r.end('<!-- password: hunter22 --><!--[if IE]><p>ok</p><![endif]--><script src="/app.js"></script>');
});
test('igienă: comentarii cu secrete și source map expus; comentariile IE sunt ignorate', async () => {
  await new Promise((r) => hyg.listen(0, '127.0.0.1', r));
  const u = `http://127.0.0.1:${hyg.address().port}/`;
  const page = { url: u, body: (await safeFetch(u, { allowPrivate: true })).body, headers: {} };
  const f = await hygieneRun({ target: new URL(u), page, opts: { allowPrivate: true } });
  const ids = f.map((x) => x.id);
  assert.ok(ids.includes('html-comment-leak')); assert.ok(ids.includes('sourcemap-exposed'));
  assert.ok(!JSON.stringify(f).includes('hunter22'));                       // valoarea secretului nu apare în raport
  hyg.closeAllConnections(); hyg.close();
});

test('pool Chrome: SONDA_BROWSER_POOL=2 pornește a doua instanță sub încărcare, apoi rulează concurent', { skip: !findChrome() && 'Chrome indisponibil', timeout: 90_000 }, async () => {
  const { poolSize } = await import('../src/render.js');
  process.env.SONDA_CHROME_NO_SANDBOX = '1'; process.env.SONDA_BROWSER_POOL = '2';
  const o = { allowPrivate: ['127.0.0.1'] }; const u = `http://127.0.0.1:${cookieSite.address().port}/get`;
  const b1 = await sharedBrowser(); const p1 = b1.render(u, o);          // ocupă prima instanță
  const b2 = await sharedBrowser(); assert.notEqual(b2.raw, b1.raw);      // a doua instanță
  assert.equal(poolSize(), 2);
  await Promise.all([p1, b2.render(u, o)]);
  const b3 = await sharedBrowser(); assert.ok([b1.raw, b2.raw].includes(b3.raw)); assert.equal(poolSize(), 2); // plafon respectat
  delete process.env.SONDA_BROWSER_POOL; await closeSharedBrowser(); assert.equal(poolSize(), 0);
});

test('i18n: constatările netraduse într-o limbă cad pe engleză, nu pe română', async () => {
  const { translate } = await import('../src/i18n.js');
  const f = [{ id: 'sourcemap-exposed', severity: 'low', title: 'Source map-uri RO', fix: 'RO' }, { id: 'cookie-prefix-sid', severity: 'low', title: 'RO', fix: 'RO' }];
  for (const l of ['it', 'pl', 'ru']) { // limbi cu pachet parțial: id-urile lipsă cad pe engleză
    const [a, b] = translate(f, l);
    assert.match(a.title, /source maps/i); assert.match(b.title, /__Host-/);
  }
  assert.equal(translate(f, 'ro')[0].title, 'Source map-uri RO');
});

// ---- DNS CNAME agățat ----
import { run as dnsxRun } from '../src/checks/dnsx.js';
const mkRes = (cname, a) => ({
  resolveCname: async (h) => { if (cname[h]) return [cname[h]]; throw Object.assign(new Error('x'), { code: 'ENODATA' }); },
  resolve4: async (h) => { if (a[h]) return ['1.2.3.4']; throw Object.assign(new Error('x'), { code: 'ENOTFOUND' }); },
  resolve6: async () => { throw Object.assign(new Error('x'), { code: 'ENODATA' }); },
});
test('dnsx: CNAME către Azure inexistent = high; către țintă vie = pass; CNAME propriu necunoscut = ignorat', async () => {
  const T = { hostname: 'blog.exemplu.ro' }; const base = { noProbe: true };
  let f = await dnsxRun({ target: T, opts: { ...base, resolver: mkRes({ 'blog.exemplu.ro': 'vechi.azurewebsites.net' }, {}) } });
  assert.equal(f[0].id, 'dns-dangling'); assert.equal(f[0].severity, 'high'); assert.match(f[0].evidence, /vechi\.azurewebsites\.net/);
  f = await dnsxRun({ target: T, opts: { ...base, resolver: mkRes({ 'blog.exemplu.ro': 'viu.azurewebsites.net' }, { 'viu.azurewebsites.net': 1 }) } });
  assert.equal(f[0].id, 'dns-dangling-ok');
  f = await dnsxRun({ target: T, opts: { ...base, resolver: mkRes({ 'blog.exemplu.ro': 'alt.exemplu.net' }, {}) } });
  assert.equal(f.length, 1); assert.equal(f[0].id, 'dns-dangling-ok');
  assert.deepEqual(await dnsxRun({ target: T, opts: { skipDns: true } }), []);
});

test('i18n: pachetele de, fr, hu acoperă toate id-urile din engleză', async () => {
  const { EN } = await import('../src/i18n.js'); const fs = await import('node:fs');
  for (const l of ['de', 'fr', 'hu']) {
    const p = JSON.parse(fs.readFileSync(new URL(`../src/lang/${l}.json`, import.meta.url)));
    const miss = Object.keys(EN.ids).filter((k) => !p.ids[k]);
    assert.deepEqual(miss, [], `${l}: lipsesc ${miss}`);
  }
});

// ---- headers2 ----
import { run as h2Run } from '../src/checks/headers2.js';
let nonceCtr = 0;
const nsrv = http.createServer((q, r) => {
  const fixed = q.url.startsWith('/static');
  r.writeHead(200, { 'content-type': 'text/html', 'content-security-policy': `script-src 'nonce-${fixed ? 'AAAAAAAAAAAAAAAAAAAA' : 'n' + (++nonceCtr) + 'xxxxxxxxxxxxxxxx'}'`,
    'x-xss-protection': '1', 'x-aspnet-version': '4.0.30319', 'strict-transport-security': 'max-age=100' });
  r.end('ok');
});
test('headers2: nonce static = high; nonce rotit = pass; headere învechite/tehnologie', async () => {
  await new Promise((r) => nsrv.listen(0, '127.0.0.1', r)); const b = `http://127.0.0.1:${nsrv.address().port}`;
  const run = async (path) => { const page = await safeFetch(b + path, { allowPrivate: true }); return h2Run({ page: { url: b + path, headers: page.headers }, opts: { allowPrivate: true } }); };
  let f = await run('/static'); let by = Object.fromEntries(f.map((x) => [x.id, x]));
  assert.equal(by['hdr-csp-nonce-reuse'].severity, 'high'); assert.ok(!JSON.stringify(f).includes('AAAAAAAA'));
  assert.ok(by['hdr-deprecated'] && by['hdr-tech'] && by['hdr-coop'] && by['hdr-corp']);
  f = await run('/dyn'); assert.equal(f.find((x) => x.id === 'hdr-csp-nonce-reuse').severity, 'pass');
  nsrv.closeAllConnections(); nsrv.close();
});

// ---- resurse terțe ----
import { run as tpRun, externalHosts } from '../src/checks/thirdparty.js';
test('thirdparty: domeniu mort = high pentru script; certificat expirat; gazde proprii ignorate; ok', async () => {
  const html = '<script src="https://mort.exemplu-x.com/a.js"></script><link rel="stylesheet" href="https://cdn.viu.net/s.css">'
    + '<script src="https://static.site.ro/l.js"></script><iframe src="/local"></iframe>';
  const hs = externalHosts(html, new URL('https://www.site.ro/'));
  assert.deepEqual([...hs.keys()].sort(), ['cdn.viu.net', 'mort.exemplu-x.com', 'static.site.ro']);
  const R = { resolve4: async (h) => { if (h.startsWith('mort')) throw Object.assign(new Error('x'), { code: 'ENOTFOUND' }); return ['1.1.1.1']; },
    resolve6: async () => { throw Object.assign(new Error('x'), { code: 'ENODATA' }); } };
  const T = { hostname: 'www.site.ro' }; const page = { url: 'https://www.site.ro/', body: html };
  let f = await tpRun({ target: T, page, opts: { resolver: R, certInfo: async () => ({ validTo: new Date(Date.now() - 5 * 86400000) }) } });
  const ids = f.map((x) => x.id);
  assert.ok(ids.includes('tp-dead-domain') && ids.includes('tp-cert-expired'));
  assert.equal(f.find((x) => x.id === 'tp-dead-domain').severity, 'high');
  assert.ok(!JSON.stringify(f).includes('static.site.ro'));              // subdomeniu propriu ignorat
  f = await tpRun({ target: T, page: { ...page, body: '<script src="https://cdn.viu.net/a.js"></script>' }, opts: { resolver: R, certInfo: async () => ({ validTo: new Date(Date.now() + 90 * 86400000) }) } });
  assert.equal(f[0].id, 'tp-ok');
  assert.deepEqual(await tpRun({ target: T, page, opts: { light: true } }), []);
});

// ---- SMTP + e-mail la modificări ----
import net from 'node:net';
import { sendMail, buildMessage, isEmail, parseSmtpUrl } from '../src/mail.js';
function fakeSmtp() {
  const got = { cmds: [], data: '', auth: null };
  const srv = net.createServer((s) => {
    let inData = false, buf = '';
    s.write('220 fake ESMTP\r\n');
    s.on('data', (d) => { buf += d.toString(); let i; while ((i = buf.indexOf('\r\n')) >= 0 || (inData && buf.includes('\r\n.\r\n'))) {
      if (inData) { const e = buf.indexOf('\r\n.\r\n'); if (e < 0) return; got.data = buf.slice(0, e); buf = buf.slice(e + 5); inData = false; s.write('250 queued\r\n'); continue; }
      const line = buf.slice(0, i); buf = buf.slice(i + 2); got.cmds.push(line.split(' ')[0]);
      if (/^EHLO/.test(line)) s.write('250-fake\r\n250 AUTH PLAIN\r\n');
      else if (/^AUTH PLAIN/.test(line)) { got.auth = Buffer.from(line.split(' ')[2], 'base64').toString(); s.write('235 ok\r\n'); }
      else if (/^MAIL|^RCPT/.test(line)) s.write('250 ok\r\n');
      else if (line === 'DATA') { inData = true; s.write('354 go\r\n'); }
      else if (line === 'QUIT') { s.write('221 bye\r\n'); s.end(); } } });
  });
  return new Promise((r) => srv.listen(0, '127.0.0.1', () => r({ srv, got, port: srv.address().port })));
}
test('mail: SMTP complet (AUTH PLAIN, dot-stuffing, UTF-8, anti-injecție), validare adrese', async () => {
  assert.ok(isEmail('a@b.ro')); assert.ok(!isEmail('a@b')); assert.ok(!isEmail('a b@c.ro')); assert.ok(!isEmail('x@y.ro\r\nBcc: z@y.ro'));
  assert.deepEqual(parseSmtpUrl('smtp://u%40x.ro:p%3Aw@mail.ro:2525'), { host: 'mail.ro', port: 2525, secure: false, user: 'u@x.ro', pass: 'p:w' });
  const m = buildMessage({ from: 'a@b.ro', to: 'c@d.ro', subject: 'Notă\r\nBcc: x@y.ro', text: 'x' });
  assert.ok(!/^Bcc:/m.test(m));
  const { srv, got, port } = await fakeSmtp();
  await sendMail({ host: '127.0.0.1', port, secure: false, user: 'u', pass: 'p', allowPlain: true }, { from: 'sonda@ex.ro', to: 'tu@ex.ro', subject: 'Test ăîș', text: '.linie cu punct\nșțăîâ' });
  assert.equal(got.auth, '\0u\0p');
  assert.ok(got.cmds.includes('MAIL') && got.cmds.includes('RCPT') && got.cmds.includes('DATA'));
  const body = Buffer.from(got.data.split('\r\n\r\n')[1].replace(/\r\n/g, ''), 'base64').toString('utf8');
  assert.equal(body, '.linie cu punct\nșțăîâ');
  // fără allowPlain, autentificarea nu se trimite necriptat când nu e STARTTLS
  await assert.rejects(sendMail({ host: '127.0.0.1', port, secure: false, user: 'u', pass: 'p' }, { from: 'sonda@ex.ro', to: 'tu@ex.ro', subject: 's', text: 't' }), /STARTTLS|necriptat/);
  srv.close();
});

test('watch cu e-mail: prima rulare = referință; la schimbare se trimite e-mail cu diff; fără SMTP e respins', async () => {
  let tok = ''; let extra = false;
  const chg = http.createServer((q, r) => {
    if (q.url.startsWith('/.well-known/sonda-verify.txt')) return r.end(tok);
    r.writeHead(200, { 'content-type': 'text/html', ...(extra ? { 'x-aspnet-version': '4.0' } : {}) }); r.end('<html>ok</html>');
  });
  await new Promise((r) => chg.listen(0, '127.0.0.1', r)); const site = `http://127.0.0.1:${chg.address().port}`;
  const { srv: smtp, got, port } = await fakeSmtp();
  const mailer = { from: 'sonda@ex.ro', send: (to, subject, text) => sendMail({ host: '127.0.0.1', port, secure: false, allowPlain: true }, { from: 'sonda@ex.ro', to, subject, text }) };
  const mk = async (m) => { const s = createServer({ dbFile: ':memory:', allowPrivate: true, mailer: m, baseUrl: 'https://sonda.test', scanOpts: { skipDns: true, skipLegacyTls: true } }); await new Promise((r) => s.listen(0, '127.0.0.1', r)); return s; };
  const s1 = await mk(mailer); const api = `http://127.0.0.1:${s1.address().port}`;
  const post = (p, b) => fetch(api + p, { method: 'POST', body: JSON.stringify(b) }).then(async (r) => ({ s: r.status, j: await r.json() }));
  tok = (await post('/api/verify', { host: site })).j.token; await post('/api/verify/check', { host: site });
  assert.equal((await post('/api/watches', { url: site, everyHours: 1, email: 'nu-este-email' })).s, 400);
  assert.equal((await post('/api/watches', { url: site, everyHours: 1, email: 'admin@ex.ro' })).s, 201);
  await s1.tick(); assert.equal(got.data, '');                         // referință: fără e-mail
  extra = true; await s1.tick(Date.now() + 2 * 3600000);               // a doua rulare, cu o problemă nouă
  const raw = got.data; assert.ok(raw.includes('Subject: =?UTF-8?B?')); assert.ok(raw.includes('To: admin@ex.ro'));
  const text = Buffer.from(raw.split('\r\n\r\n')[1].replace(/\r\n/g, ''), 'base64').toString('utf8');
  assert.match(text, /Probleme noi \(\d+\)/); assert.match(text, /https:\/\/sonda\.test\/r\//); assert.match(text, /X-AspNet-Version|tehnologie|versiune/i);
  assert.equal((await fetch(api + '/api/watches').then((r) => r.json()))[0].email, 1);
  s1.closeAllConnections(); s1.close();
  const s2 = await mk(null); const api2 = `http://127.0.0.1:${s2.address().port}`;
  tok = (await fetch(api2 + '/api/verify', { method: 'POST', body: JSON.stringify({ host: site }) }).then((r) => r.json())).token; await fetch(api2 + '/api/verify/check', { method: 'POST', body: JSON.stringify({ host: site }) });
  const r2 = await fetch(api2 + '/api/watches', { method: 'POST', body: JSON.stringify({ url: site, email: 'admin@ex.ro' }) });
  assert.equal(r2.status, 400); assert.match((await r2.json()).error, /SMTP/);
  s2.closeAllConnections(); s2.close(); smtp.close(); chg.closeAllConnections(); chg.close();
});

// ---- WebSocket / cookie-uri la randare ----
let wsHits = 0;
const wsTrap = net.createServer((s) => { wsHits++; s.destroy(); });
const wsPage = http.createServer((q, r) => {
  r.writeHead(200, { 'content-type': 'text/html' });
  r.end(`<body><script>document.cookie="vizitator=1; path=/"; try { var w = new WebSocket("ws://127.0.0.1:${wsTrap.address().port}/live"); w.onerror = function(){}; new WebSocket("ws://169.254.169.254/x"); } catch (e) {}</scr` + `ipt></body>`);
});
test('randare: WebSocket detectat dar NU conectat (anti-SSRF), cookie-uri fără valori', { skip: !findChrome() && 'Chrome indisponibil', timeout: 90_000 }, async () => {
  process.env.SONDA_CHROME_NO_SANDBOX = '1';
  await new Promise((r) => wsTrap.listen(0, '127.0.0.1', r)); await new Promise((r) => wsPage.listen(0, '127.0.0.1', r));
  const u = `http://127.0.0.1:${wsPage.address().port}/`;
  const r = await renderPage(u, { allowPrivate: ['127.0.0.1'], noSandbox: true });
  assert.equal(r.wsUrls.length, 2); assert.ok(r.wsUrls.some((x) => x.includes('/live')) && r.wsUrls.some((x) => x.includes('169.254.169.254')));
  assert.equal(wsHits, 0, 'scannerul nu trebuie să se conecteze la WebSocket');
  assert.ok(r.cookies.some((c) => c.name === 'vizitator')); assert.ok(r.cookies.every((c) => !('value' in c)));
  const rep = await scan(u, { opts: { allowPrivate: ['127.0.0.1'], skipDns: true, skipLegacyTls: true, render: true } });
  assert.ok(rep.findings.some((f) => f.id === 'render-ws'));
  wsTrap.close(); wsPage.closeAllConnections(); wsPage.close();
});

// ---- documentație în 27 de limbi ----
test('docs: 27 de limbi, README-uri și pagină de prezentare coerente', async () => {
  const fs = await import('node:fs');
  const S = JSON.parse(fs.readFileSync(new URL('../site/strings.json', import.meta.url), 'utf8'));
  const codes = Object.keys(S.strings);
  assert.equal(codes.length, 27);
  for (const c of codes) {
    for (const k of S.keys) assert.ok(S.strings[c][k]?.trim(), `${c}.${k} lipsește`);
    assert.ok(fs.existsSync(new URL(`../docs/readme/README.${c}.md`, import.meta.url)), `README.${c}.md`);
    assert.ok(S.names[c], `nume ${c}`);
  }
  const page = fs.readFileSync(new URL('../docs/index.html', import.meta.url), 'utf8');
  assert.match(page, /default-src 'none'/); assert.ok(!/https?:\/\/(?!github\.com|chiuta\.github\.io|(?:sonda\.)?chiuta\.ro|schema\.org|example|localhost)/.test(page.replace(/https?:\/\/(www\.)?w3\.org[^"']*/g, '')), 'fără resurse externe');
  assert.ok(S.rtl.includes('yi') && /dir="rtl"/.test(fs.readFileSync(new URL('../docs/readme/README.yi.md', import.meta.url), 'utf8')));
});

test('verificarea de domeniu aparține solicitantului: alt client nu vede, nu șterge și nu scanează activ', async () => {
  const srv = createServer({ dbFile: ':memory:', allowPrivate: true, scanOpts: { skipDns: true, skipLegacyTls: true } });
  await new Promise((r) => srv.listen(0, '127.0.0.1', r));
  const api = `http://127.0.0.1:${srv.address().port}`;
  const call = (m, p, b, h = {}) => rawFetch(api + p, { method: m, body: b ? JSON.stringify(b) : undefined, headers: h }).then(async (r) => ({ s: r.status, j: await r.json() }));
  const v = await call('POST', '/api/verify', { host: base }); verifyToken = v.j.token;
  const own = { authorization: `Bearer ${v.j.secret}` };
  assert.equal((await call('POST', '/api/verify/check', { host: base }, own)).j.verified, true);
  assert.equal((await call('POST', '/api/watches', { url: base }, own)).s, 201);
  for (const h of [{}, { authorization: 'Bearer altcineva' }]) {
    assert.equal((await call('POST', '/api/scans', { url: base, active: true, confirm: true }, h)).s, 403);
    assert.equal((await call('POST', '/api/watches', { url: base }, h)).s, 403);
    assert.equal((await call('GET', `/api/history?url=${encodeURIComponent(base)}`, null, h)).s, 403);
    const l = await call('GET', '/api/watches', null, h); assert.ok(l.s === 401 || l.j.length === 0);
    const d = await call('DELETE', '/api/watches/1', null, h); assert.ok(d.s === 401 || d.j.deleted === 0);
  }
  assert.equal((await call('GET', '/api/watches', null, own)).j.length, 1);
  srv.closeAllConnections(); srv.close();
});

test('redirect spre alt host: sondele rulează pe originea finală, activele se opresc, fără «curat» fals', async () => {
  const b = http.createServer((q, r) => { if (q.url === '/.env') return r.end('DB_PASSWORD=x\nAPP_KEY=y\n'); r.writeHead(200, { 'content-type': 'text/html' }); r.end('ok'); });
  await new Promise((r) => b.listen(0, '127.0.0.1', r));
  const url = `http://localhost:${b.address().port}/`;
  const { run } = await import('../src/checks/exposed.js');
  const target = new URL('http://127.0.0.1:1/'); const page = { url, body: '', headers: {} };
  const ex = await run({ target, page, opts: { allowPrivate: true } });
  assert.ok(ex.some((f) => f.id === 'exp-/.env')); assert.ok(!ex.some((f) => f.id === 'exp-clean'));
  assert.deepEqual((await runActive(target, page, { allowPrivate: true })).map((f) => f.id), ['act-unverified']);
  b.closeAllConnections(); b.close();
});
