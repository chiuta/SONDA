#!/usr/bin/env node
// Server HTTP: API REST + UI + rapoarte la link nepredictibil. Zero dependențe.
import http from 'node:http';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { scan, fullScan, normalizeTarget } from './scanner.js';
import { runIsolated } from './isolate.js';
import { findChrome, sharedBrowser, closeSharedBrowser } from './render.js';
import { runActive } from './active.js';
import { safeFetch, assertPublicHost, BlockedTargetError } from './net.js';
import { mailer as makeMailer, isEmail } from './mail.js';
import { score } from './finding.js';
import { openStore } from './store.js';
import { newToken, instructions, checkOwnership } from './ownership.js';
import { renderReport } from './report/html.js';
import { toSarif, toPdf } from './report/export.js';
import { diffReports } from './diff.js';
import { translate, normLang } from './i18n.js';
import { renderHistory, renderDiff } from './report/history.js';

const here = path.dirname(fileURLToPath(import.meta.url));
const INDEX = fs.readFileSync(path.join(here, '..', 'public', 'index.html'));

const SEC_HEADERS = {
  'x-content-type-options': 'nosniff', 'x-frame-options': 'DENY', 'referrer-policy': 'no-referrer',
  'content-security-policy': "default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'",
  'cache-control': 'no-store',
};

const VERSION = JSON.parse(fs.readFileSync(new URL('../package.json', import.meta.url))).version;
export function createServer({ dbFile = process.env.SONDA_DB ?? 'sonda.db', allowPrivate = process.env.SONDA_ALLOW_PRIVATE === '1' ? true : (process.env.SONDA_ALLOW_NETS ? process.env.SONDA_ALLOW_NETS.split(',').map((x) => x.trim()).filter(Boolean) : false),
  adminToken = process.env.SONDA_ADMIN_TOKEN, requireKey = process.env.SONDA_REQUIRE_KEY === '1',
  isolate = process.env.SONDA_ISOLATE === '1', isolateTimeoutMs = Number(process.env.SONDA_SCAN_TIMEOUT_MS ?? 180_000),
  concurrency = Number(process.env.SONDA_CONCURRENCY ?? 3), maxQueue = Number(process.env.SONDA_MAX_QUEUE ?? 50),
  perClient = Number(process.env.SONDA_PER_CLIENT ?? 3), renderConcurrency = Number(process.env.SONDA_RENDER_CONCURRENCY ?? 1),
  scansPerHour = Number(process.env.SONDA_RATE ?? 20), scanOpts = {}, mailer = makeMailer(), baseUrl = process.env.SONDA_BASE_URL ?? '' } = {}) {
  const store = openStore(dbFile);
  const rate = new Map(); // ip -> [timestamps]
  let running = 0; const waiting = [];
  const opts = { allowPrivate, ...scanOpts };
  const recovered = store.recoverStale();
  const stats = { done: 0, error: 0, rejected: 0, timeout: 0 }; const clients = new Map(); const startedAt = Date.now();
  const sharedBrowserOn = process.env.SONDA_SHARED_BROWSER !== '0';
  let rRunning = 0; const rWaiting = [];
  const rSlot = () => new Promise((res) => { if (rRunning < renderConcurrency) { rRunning++; res(); } else rWaiting.push(res); });
  const rFree = () => { const n = rWaiting.shift(); if (n) n(); else rRunning--; };

  const sha = (x) => crypto.createHash('sha256').update(x).digest('hex');
  const bearer = (req) => /^Bearer\s+(\S+)$/i.exec(req.headers.authorization ?? '')?.[1] ?? null;
  const safeEq = (a, b) => a && b && a.length === b.length && crypto.timingSafeEqual(Buffer.from(a), Buffer.from(b));
  const keyOf = (req) => { const t = bearer(req); return t ? store.keyName(sha(t)) : null; };
  const limited = (ip) => {
    const now = Date.now(); const arr = (rate.get(ip) ?? []).filter((t) => now - t < 3_600_000);
    if (arr.length >= scansPerHour) { rate.set(ip, arr); return true; }
    arr.push(now); rate.set(ip, arr); return false;
  };
  const slot = () => new Promise((res) => { if (running < concurrency) { running++; res(); } else waiting.push(res); });
  const free = () => { const n = waiting.shift(); if (n) n(); else running--; };

  async function job(id, url, active, pages = 1, render = false, client = '') {
    await slot();
    if (render) await rSlot();
    const ctrl = new AbortController(); let timedOut = false;
    const timer = setTimeout(() => { timedOut = true; ctrl.abort(); }, isolateTimeoutMs); // limită dură și în modul neizolat
    try {
      store.update(id, 'running', 'pornit');
      const o = { ...opts, pages, render };
      if (render && !isolate && sharedBrowserOn) o.browser = await sharedBrowser();
      const prog = (p) => { try { store.update(id, 'running', p.message); } catch { /* server oprit */ } };
      const rep = isolate
        ? await runIsolated({ url, opts: o, active, onProgress: prog, timeoutMs: isolateTimeoutMs })
        : await fullScan(url, { opts: o, active, onProgress: prog, signal: ctrl.signal });
      if (timedOut) throw new Error(`Scanare oprită: depășit timpul de ${isolateTimeoutMs / 1000}s`);
      store.update(id, 'done', '', rep); stats.done++;
    } catch (e) {
      stats.error++; if (timedOut || /depășit timpul/.test(e.message)) stats.timeout++;
      const msg = timedOut ? `Eroare: Scanare oprită: depășit timpul de ${isolateTimeoutMs / 1000}s` : (e instanceof BlockedTargetError || e.blocked ? `Țintă refuzată: ${e.message}` : `Eroare: ${e.message}`);
      try { store.update(id, 'error', msg); } catch { /* server oprit */ }
    } finally {
      clearTimeout(timer); if (render) rFree(); free();
      const n = (clients.get(client) ?? 1) - 1; if (n <= 0) clients.delete(client); else clients.set(client, n);
    }
  }

  async function notify(webhook, payload) {
    try { await safeFetch(webhook, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(payload), allowPrivate, maxBytes: 1024, followRedirects: false }); } catch { /* best-effort */ }
  }
  async function runWatch(w) {
    const id = store.newReport(w.url);
    try {
      const rep = await scan(w.url, { opts });
      store.update(id, 'done', '', rep);
      const prev = w.last_report ? store.get(w.last_report)?.result : null;
      store.watchDone(w.id, id);
      if (prev && w.webhook) {
        const d = diffReports(prev, rep);
        if (d.newIssues.length || d.resolved.length) await notify(w.webhook, { url: w.url, report: `/r/${id}`, grade: rep.grade, ...d });
      }
      if (prev && w.email && mailer) {
        const d = diffReports(prev, rep);
        if (d.newIssues.length || d.resolved.length) {
          const L = (a) => a.slice(0, 15).map((f) => `  [${f.severity}] ${f.title}`).join('\n') || '  —';
          try { await mailer.send(w.email, `SONDA: ${new URL(w.url).host} — nota ${rep.grade} (${d.newIssues.length} noi, ${d.resolved.length} rezolvate)`,
            `Monitorizare ${w.url}\nNota: ${rep.grade} (${rep.score}/100)\n\nProbleme noi (${d.newIssues.length}):\n${L(d.newIssues)}\n\nRezolvate (${d.resolved.length}):\n${L(d.resolved)}\n\nRaport: ${baseUrl}/r/${id}\n`); } catch { /* best-effort */ }
        }
      }
    } catch (e) { store.update(id, 'error', e.message); store.watchDone(w.id, id); }
  }
  let ticking = false;
  const tick = async (now) => { if (ticking) return; ticking = true; try { for (const w of store.dueWatches(now)) await runWatch(w); } finally { ticking = false; } };

  const json = (res, code, obj) => { res.writeHead(code, { ...SEC_HEADERS, 'content-type': 'application/json; charset=utf-8' }); res.end(JSON.stringify(obj)); };
  const readBody = (req) => new Promise((resolve, reject) => {
    let b = ''; req.on('data', (c) => { b += c; if (b.length > 8192) { reject(new Error('Corp prea mare')); req.destroy(); } });
    req.on('end', () => { try { resolve(b ? JSON.parse(b) : {}); } catch { reject(new Error('JSON invalid')); } });
  });

  const server = http.createServer(async (req, res) => {
    try {
      const url = new URL(req.url, 'http://x');
      const ip = req.socket.remoteAddress ?? '?'; let m;
      if (req.method === 'GET' && url.pathname === '/') { res.writeHead(200, { ...SEC_HEADERS, 'content-type': 'text/html; charset=utf-8' }); return res.end(INDEX); }
      if (req.method === 'GET' && url.pathname === '/metrics') {
        const loop = ['127.0.0.1', '::1', '::ffff:127.0.0.1'].includes(ip);
        if (!(adminToken ? safeEq(bearer(req), adminToken) : loop)) return json(res, 401, { error: 'Neautorizat' });
        const m = process.memoryUsage();
        const lines = [`sonda_scans_total{status="done"} ${stats.done}`, `sonda_scans_total{status="error"} ${stats.error}`, `sonda_scans_rejected_total ${stats.rejected}`,
          `sonda_scans_timeout_total ${stats.timeout}`, `sonda_queue_length ${waiting.length}`, `sonda_scans_running ${running}`, `sonda_render_running ${rRunning}`,
          `sonda_recovered_stale_total ${recovered}`, `sonda_process_rss_bytes ${m.rss}`, `sonda_process_heap_used_bytes ${m.heapUsed}`, `sonda_uptime_seconds ${Math.round((Date.now() - startedAt) / 1000)}`];
        res.writeHead(200, { ...SEC_HEADERS, 'content-type': 'text/plain; version=0.0.4' }); return res.end(lines.join('\n') + '\n');
      }
      if (req.method === 'GET' && url.pathname === '/healthz') return json(res, 200, { ok: true });
      if (req.method === 'GET' && url.pathname === '/api/version') return json(res, 200, { name: 'sonda', version: VERSION });

      if (url.pathname === '/api/keys') {
        if (!adminToken || !safeEq(bearer(req), adminToken)) return json(res, 401, { error: 'Necesită token de administrare' });
        if (req.method === 'GET') return json(res, 200, store.listKeys());
        if (req.method === 'POST') {
          const { name } = await readBody(req);
          if (!/^[\w .@-]{1,64}$/.test(name ?? '')) return json(res, 400, { error: 'Nume invalid' });
          const key = `sonda_${crypto.randomBytes(24).toString('base64url')}`;
          try { store.addKey(sha(key), name); } catch { return json(res, 409, { error: 'Nume existent' }); }
          return json(res, 201, { name, key, note: 'Cheia se afișează o singură dată.' });
        }
      }
      if (req.method === 'DELETE' && (m = url.pathname.match(/^\/api\/keys\/([\w .@-]{1,64})$/))) {
        if (!adminToken || !safeEq(bearer(req), adminToken)) return json(res, 401, { error: 'Necesită token de administrare' });
        return json(res, 200, { revoked: store.revokeKey(decodeURIComponent(m[1])) });
      }
      const apiKey = keyOf(req);
      // Verificarea de domeniu aparține solicitantului: cheia API sau, fără chei, secretul de proprietar primit la /api/verify.
      const secret = bearer(req);
      const who = apiKey ? `k:${sha(secret)}` : (!requireKey && secret ? `o:${sha(secret)}` : null);
      if (requireKey && req.method !== 'GET' && !apiKey && (url.pathname.startsWith('/api/scans') || url.pathname.startsWith('/api/watches') || url.pathname.startsWith('/api/verify')))
        return json(res, 401, { error: 'Cheie API necesară (Authorization: Bearer ...)' });
      if (req.method === 'POST' && url.pathname === '/api/scans') {
        const body = await readBody(req);
        let target; try { target = normalizeTarget(body.url); } catch { return json(res, 400, { error: 'URL/domeniu invalid' }); }
        if (body.active) {
          if (body.confirm !== true) return json(res, 400, { error: 'Testele active cer confirmarea explicită că sunteți autorizat (confirm:true).' });
          const o = store.owner(target.host, who);
          if (!o?.verified) return json(res, 403, { error: 'Domeniul nu este verificat. Folosiți /api/verify, apoi /api/verify/check.' });
        }
        if (body.render && !store.owner(target.host, who)?.verified) return json(res, 403, { error: 'Randarea JavaScript cere domeniu verificat.' });
        if (body.render && !findChrome()) return json(res, 501, { error: 'Chrome/Chromium nu este instalat pe server (CHROME_PATH).' });
        const client = apiKey ?? ip;
        if (waiting.length >= maxQueue) { stats.rejected++; res.writeHead(503, { ...SEC_HEADERS, 'content-type': 'application/json', 'retry-after': '30' }); return res.end(JSON.stringify({ error: 'Coada este plină; reîncercați în curând.' })); }
        if ((clients.get(client) ?? 0) >= perClient) { stats.rejected++; return json(res, 429, { error: `Maximum ${perClient} scanări simultane per client.` }); }
        if (limited(apiKey ?? ip)) return json(res, 429, { error: 'Prea multe scanări; reîncercați mai târziu.' });
        const id = store.newReport(target.href);
        clients.set(client, (clients.get(client) ?? 0) + 1);
        job(id, target.href, !!body.active, Math.min(Number(body.pages) || 1, store.owner(target.host, who)?.verified ? 200 : 10), !!body.render, client);
        return json(res, 202, { id, status: 'queued', report: `/r/${id}`, api: `/api/scans/${id}` });
      }

      if (req.method === 'GET' && (m = url.pathname.match(/^\/api\/scans\/([\w-]{22})$/))) {
        const r = store.get(m[1]); return r ? json(res, 200, r) : json(res, 404, { error: 'Negăsit sau expirat' });
      }
      if (req.method === 'GET' && (m = url.pathname.match(/^\/r\/([\w-]{22})\.(pdf|sarif)$/))) {
        const r = store.get(m[1]); if (!r?.result) return json(res, 404, { error: 'Negăsit' });
        if (m[2] === 'pdf') { res.writeHead(200, { ...SEC_HEADERS, 'content-type': 'application/pdf', 'content-disposition': 'attachment; filename="sonda-report.pdf"' }); return res.end(toPdf({ ...r.result, findings: translate(r.result.findings, normLang(url.searchParams.get('lang'))) })); }
        return json(res, 200, toSarif(r.result));
      }
      if (req.method === 'GET' && (m = url.pathname.match(/^\/c\/([\w-]{22})\/([\w-]{22})$/))) {
        const a = store.get(m[1]), b = store.get(m[2]);
        if (!a?.result || !b?.result) { res.writeHead(404, SEC_HEADERS); return res.end('Negăsit'); }
        res.writeHead(200, { ...SEC_HEADERS, 'content-security-policy': "default-src 'none'; style-src 'unsafe-inline'", 'content-type': 'text/html; charset=utf-8' });
        return res.end(renderDiff(diffReports(a.result, b.result), { a: m[1], b: m[2], target: b.target }));
      }
      if (req.method === 'GET' && (m = url.pathname.match(/^\/api\/diff\/([\w-]{22})\/([\w-]{22})$/))) {
        const a = store.get(m[1]), b = store.get(m[2]);
        return a?.result && b?.result ? json(res, 200, diffReports(a.result, b.result)) : json(res, 404, { error: 'Negăsit' });
      }
      if (req.method === 'GET' && (url.pathname === '/api/history' || url.pathname === '/h')) {
        let t; try { t = normalizeTarget(url.searchParams.get('url')); } catch { return json(res, 400, { error: 'URL invalid' }); }
        if (!store.owner(t.host, who)?.verified) return json(res, 403, { error: 'Istoricul este disponibil doar pentru domenii verificate.' });
        const rows = store.history(t.href);
        if (url.pathname === '/api/history') return json(res, 200, rows);
        res.writeHead(200, { ...SEC_HEADERS, 'content-security-policy': "default-src 'none'; style-src 'unsafe-inline'", 'content-type': 'text/html; charset=utf-8' });
        return res.end(renderHistory(t.href, rows));
      }
      if (url.pathname === '/api/watches') {
        if (req.method === 'GET') return who ? json(res, 200, store.listWatches(who)) : json(res, 401, { error: 'Autentificare necesară (Authorization: Bearer ...)' });
        if (req.method === 'POST') {
          const b = await readBody(req);
          let t; try { t = normalizeTarget(b.url); } catch { return json(res, 400, { error: 'URL invalid' }); }
          if (!store.owner(t.host, who)?.verified) return json(res, 403, { error: 'Monitorizarea periodică cere domeniu verificat.' });
          if (b.webhook) { try { const wu = new URL(b.webhook); if (!/^https?:$/.test(wu.protocol)) throw 0; await assertPublicHost(wu.hostname, { allowPrivate }); } catch { return json(res, 400, { error: 'Webhook invalid sau privat' }); } }
          if (b.email && (!isEmail(b.email) || !mailer)) return json(res, 400, { error: mailer ? 'Adresă de e-mail invalidă' : 'Serverul nu are SMTP configurat (SONDA_SMTP_URL)' });
          store.addWatch(t.href, Math.max(1, Math.min(720, Number(b.everyHours) || 24)), b.webhook, b.email, who);
          return json(res, 201, { ok: true });
        }
      }
      if (req.method === 'DELETE' && (m = url.pathname.match(/^\/api\/watches\/(\d+)$/))) return who ? json(res, 200, { deleted: store.delWatch(Number(m[1]), who) }) : json(res, 401, { error: 'Autentificare necesară (Authorization: Bearer ...)' });
      if (req.method === 'GET' && (m = url.pathname.match(/^\/r\/([\w-]{22})$/))) {
        const r = store.get(m[1]);
        if (!r) { res.writeHead(404, SEC_HEADERS); return res.end('Raport negăsit sau expirat (păstrare 30 de zile).'); }
        if (r.status !== 'done') { res.writeHead(200, { ...SEC_HEADERS, 'content-type': 'text/html; charset=utf-8', refresh: '2' }); return res.end(`<!doctype html><meta charset=utf-8><title>SONDA</title><p>${r.status === 'error' ? r.progress.replace(/[<&]/g, '') : 'Scanare în curs… ' + r.progress.replace(/[<&]/g, '')}`); }
        const csp = { ...SEC_HEADERS, 'content-security-policy': "default-src 'none'; style-src 'unsafe-inline'", 'content-type': 'text/html; charset=utf-8', 'x-robots-tag': 'noindex' };
        res.writeHead(200, csp); return res.end(renderReport(r.result, { id: r.id, lang: normLang(url.searchParams.get('lang')) }));
      }

      if (req.method === 'POST' && url.pathname === '/api/verify') {
        const { host } = await readBody(req);
        let h; try { h = normalizeTarget(host).host; } catch { return json(res, 400, { error: 'Domeniu invalid' }); }
        const fresh = who || requireKey ? null : crypto.randomBytes(24).toString('base64url');
        const o = store.ensureOwner(h, who ?? `o:${sha(fresh)}`, newToken());
        return json(res, 200, { verified: !!o.verified, ...instructions(h, o.token), ...(fresh ? { secret: fresh, secretNote: 'Păstrați secretul: trimiteți-l ca Authorization: Bearer la celelalte cereri.' } : {}) });
      }
      if (req.method === 'POST' && url.pathname === '/api/verify/check') {
        const { host } = await readBody(req);
        let h; try { h = normalizeTarget(host).host; } catch { return json(res, 400, { error: 'Domeniu invalid' }); }
        const o = store.owner(h, who); if (!o) return json(res, 404, { error: 'Cereți mai întâi /api/verify' });
        if (o.verified) return json(res, 200, { verified: true, method: o.method });
        const r = await checkOwnership(h, o.token, { allowPrivate });
        if (r.ok) store.markVerified(h, who, r.method);
        return json(res, 200, { verified: r.ok, method: r.method ?? null });
      }
      res.writeHead(404, SEC_HEADERS); res.end('Not found');
    } catch (e) { json(res, 400, { error: e.message }); }
  });

  const purge = setInterval(() => store.purge(), 3_600_000); purge.unref();
  const sched = setInterval(tick, Number(process.env.SONDA_TICK_MS ?? 60_000)); sched.unref();
  server.tick = tick;
  server.stats = stats; server.queueState = () => ({ running, waiting: waiting.length, renderRunning: rRunning });
  /** Oprire grațioasă: nu mai acceptă conexiuni, așteaptă scanările în curs (max waitMs). */
  server.shutdown = async (waitMs = 30_000) => {
    await new Promise((r) => server.close(r)); server.closeIdleConnections?.();
    const t0 = Date.now(); while ((running > 0 || waiting.length) && Date.now() - t0 < waitMs) await new Promise((r) => setTimeout(r, 100));
    await closeSharedBrowser();
  };
  server.on('close', () => { clearInterval(purge); clearInterval(sched); store.close(); });
  return server;
}

if (import.meta.url === `file://${process.argv[1]}`) {
  const port = Number(process.env.PORT ?? 8787); const host = process.env.HOST ?? '127.0.0.1';
  const srv = createServer();
  srv.listen(port, host, () => console.log(`SONDA ascultă pe http://${host}:${port}`));
  for (const sig of ['SIGTERM', 'SIGINT']) process.on(sig, async () => { console.log(`${sig}: oprire grațioasă…`); await srv.shutdown(); process.exit(0); });
}
