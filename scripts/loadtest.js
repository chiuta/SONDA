#!/usr/bin/env node
// Test de sarcină local: pornește SONDA + o țintă locală și trimite N scanări concurente.
// Utilizare: node scripts/loadtest.js [N=40] [concurrency=3] [latenta-tinta-ms=0] [--isolate] [--render] [--pages=3]
import http from 'node:http';
import { createServer } from '../src/server.js';

const pos = process.argv.slice(2).filter((a) => !a.startsWith('--')); const has = (f) => process.argv.includes(f);
const N = Number(pos[0] ?? 40), C = Number(pos[1] ?? 3), LAT = Number(pos[2] ?? 0);
const ISO = has('--isolate'), REND = has('--render'), PAGES = Number(process.argv.find((a) => a.startsWith('--pages='))?.slice(8) ?? 3);
if (REND) process.env.SONDA_CHROME_NO_SANDBOX = '1';
let VT = '';
const target = http.createServer((q, r) => setTimeout(() => {
  const u = new URL(q.url, 'http://x');
  if (u.pathname === '/.well-known/sonda-verify.txt') return r.end(VT);
  if (u.pathname === '/.env') return r.end('DB_PASSWORD=x\n');
  r.writeHead(u.pathname === '/' ? 200 : 404, { 'content-type': 'text/html', server: 'nginx/1.18.0' });
  r.end(REND ? '<html><body><div id=a></div><script>document.getElementById("a").innerHTML="<a hr"+"ef=/p2>x</a>";fetch("/api")</script></body></html>' : '<html><script src="/jquery-1.12.4.min.js"></script><a href="/p2">x</a></html>');
}, LAT));
await new Promise((r) => target.listen(0, '127.0.0.1', r));
const srv = createServer({ dbFile: ':memory:', allowPrivate: true, isolate: ISO, renderConcurrency: Number(process.env.SONDA_RENDER_CONCURRENCY ?? 1), isolateTimeoutMs: 120000, concurrency: C, maxQueue: N, perClient: N, scansPerHour: 100000, scanOpts: { skipDns: true, skipLegacyTls: true } });
await new Promise((r) => srv.listen(0, '127.0.0.1', r));
const api = `http://127.0.0.1:${srv.address().port}`;
if (REND) { /* randarea cere domeniu verificat: îl verificăm prin fișier */
  const vt = await fetch(api + '/api/verify', { method: 'POST', body: JSON.stringify({ host: `http://127.0.0.1:${target.address().port}` }) }).then((r) => r.json());
  VT = vt.token;
} const url = `http://127.0.0.1:${target.address().port}/`;

if (REND) { const h = `http://127.0.0.1:${target.address().port}`; await fetch(api + '/api/verify/check', { method: 'POST', body: JSON.stringify({ host: h }) }); }
let peakRss = 0, peakQueue = 0, peakRun = 0;
const mon = setInterval(() => { const q = srv.queueState(); peakRss = Math.max(peakRss, process.memoryUsage().rss); peakQueue = Math.max(peakQueue, q.waiting); peakRun = Math.max(peakRun, q.running); }, 20);
const t0 = Date.now();
const lat = await Promise.all(Array.from({ length: N }, async () => {
  const s = Date.now();
  const { id, api: path, error } = await fetch(api + '/api/scans', { method: 'POST', body: JSON.stringify({ url, pages: PAGES, render: REND }) }).then((r) => r.json());
  if (error) return { s: Date.now() - s, status: 'rejected' };
  for (;;) { const r = await fetch(api + path).then((x) => x.json()); if (['done', 'error'].includes(r.status)) return { s: Date.now() - s, status: r.status }; await new Promise((r) => setTimeout(r, 30)); }
}));
clearInterval(mon);
const total = Date.now() - t0; const ok = lat.filter((l) => l.status === 'done').map((l) => l.s).sort((a, b) => a - b);
const pct = (p) => ok[Math.min(ok.length - 1, Math.floor(ok.length * p))];
console.log(JSON.stringify({ N, concurrency: C, targetLatencyMs: LAT, done: ok.length, errors: lat.filter((l) => l.status === 'error').length, rejected: lat.filter((l) => l.status === 'rejected').length,
  isolate: ISO, render: REND, totalMs: total, throughputPerSec: +(ok.length / (total / 1000)).toFixed(1), p50Ms: pct(0.5), p95Ms: pct(0.95), peakRunning: peakRun, peakQueue, peakRssMB: Math.round(peakRss / 1048576) }, null, 1));
srv.closeAllConnections(); await srv.shutdown(5000); target.closeAllConnections(); target.close(); process.exit(0);
