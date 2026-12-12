// Orchestratorul scanării pasive.
import { safeFetch } from './net.js';
import { score } from './finding.js';
import * as headers from './checks/headers.js';
import * as tls from './checks/tls.js';
import * as email from './checks/email.js';
import * as exposed from './checks/exposed.js';
import * as content from './checks/content.js';
import * as misc from './checks/misc.js';
import { registrable } from './checks/email.js';
import * as hygiene from './checks/hygiene.js';
import * as dnsx from './checks/dnsx.js';
import * as headers2 from './checks/headers2.js';
import * as thirdparty from './checks/thirdparty.js';
import { crawl } from './crawl.js';
import { runActive } from './active.js';
import { launchBrowser } from './render.js';
import { finding as F } from './finding.js';

export const PASSIVE = [headers, tls, email, exposed, content, misc, hygiene, dnsx, headers2, thirdparty];

export function normalizeTarget(input) {
  let s = String(input).trim();
  if (!/^https?:\/\//i.test(s)) s = `https://${s}`;
  const u = new URL(s);
  if (!u.hostname.includes('.') && !/^\[|^\d+\.\d+\.\d+\.\d+$/.test(u.hostname) && u.hostname !== 'localhost') throw new Error('Domeniu invalid');
  u.hash = '';
  return u;
}

export async function scan(input, { opts = {}, onProgress = () => {}, signal } = {}) {
  const target = normalizeTarget(input);
  const started = Date.now();
  onProgress({ step: 'fetch', message: `Descarc ${target.origin}` });
  let page = await safeFetch(target, { allowPrivate: opts.allowPrivate, signal });
  const findings = [];
  const errors = [];
  // Randare JS: un singur browser pentru pagina de start și pentru paginile din crawl (max renderMax)
  const renders = []; let browser = null; let renderBudget = Math.max(1, Number(opts.renderMax) || 25);
  const renderOne = async (pg) => {
    if (!browser || renderBudget <= 0) return pg;
    renderBudget--;
    try {
      const r = await browser.render(pg.url, { allowPrivate: opts.allowPrivate });
      renders.push({ url: pg.url, ...r });
      return { ...pg, body: r.html, rendered: true, extraScripts: r.scripts };
    } catch (e) { errors.push({ check: `render@${pg.url}`, error: e.message }); return pg; }
  };
  if (opts.render) {
    onProgress({ step: 'render', message: 'Randare JavaScript (Chrome)' });
    try { browser = opts.browser ?? await launchBrowser(); page = await renderOne(page); }
    catch (e) { errors.push({ check: 'render', error: e.message }); }
  }
  for (const mod of PASSIVE) {
    if (signal?.aborted) break;
    onProgress({ step: mod.meta.id, message: mod.meta.name });
    try { findings.push(...await mod.run({ target, page, opts })); }
    catch (e) { errors.push({ check: mod.meta.id, error: e.message }); }
  }
  // Crawl: verificări per-pagină, agregate pe id cu lista de URL-uri afectate
  const limit = Math.min(200, Math.max(1, Number(opts.pages) || 1));
  let crawled = 1;
  if (limit > 1) {
    onProgress({ step: 'crawl', message: `Crawl până la ${limit} pagini` });
    const pages = (await crawl(page, { limit, allowPrivate: opts.allowPrivate, signal, enrich: browser ? renderOne : undefined })).slice(1);
    crawled += pages.length;
    const byId = new Map(findings.map((f) => [f.id, f]));
    for (const { url, page: pg } of pages) {
      for (const mod of [headers, content, misc]) {
        try {
          const fs = await mod.run({ target, page: pg, opts: { ...opts, light: true, skipDns: true } });
          for (const f of fs) {
            if (f.severity === 'pass' || f.severity === 'info') continue;
            const ex = byId.get(f.id);
            if (ex) { ex.urls = [...new Set([...(ex.urls ?? []), url])]; }
            else { const nf = { ...f, urls: [url] }; byId.set(f.id, nf); findings.push(nf); }
          }
        } catch (e) { errors.push({ check: `${mod.meta.id}@${url}`, error: e.message }); }
      }
    }
  }
  if (!opts.browser) browser?.close(); // browserul partajat rămâne deschis
  if (renders.length) {
    const origin = new URL(page.url).origin;
    const U = (x) => { try { return new URL(x); } catch { return null; } };
    const third = new Map(); const api = new Set(); const blocked = new Set(); const cons = new Set(); let reqs = 0;
    for (const r of renders) {
      reqs += r.requests.length;
      for (const q of r.requests) { const u = U(q.url); if (!u || !/^https?:$/.test(u.protocol)) continue;
        if (u.origin !== origin) third.set(u.hostname, (third.get(u.hostname) ?? new Set()).add(r.url));
        else if (['XHR', 'Fetch'].includes(q.type)) api.add(`${q.method} ${u.pathname}`); }
      r.blocked.forEach((b) => blocked.add(b)); r.consoleErrors.forEach((c) => cons.add(c));
    }
    {
      const ws = new Set(), tpc = new Map(), insecure = new Set(); const own = registrable(new URL(page.url).hostname); const https = page.url.startsWith('https:');
      for (const r of renders) {
        (r.wsUrls ?? []).forEach((u) => ws.add(u));
        for (const c of r.cookies ?? []) { const d = c.domain.replace(/^\./, '');
          if (registrable(d) !== own) tpc.set(`${c.name}@${d}`, c); else if (https && !c.secure) insecure.add(c.name); }
      }
      const wsPlain = [...ws].filter((u) => /^ws:/i.test(u) && https);
      if (wsPlain.length) findings.push(F('render-ws-insecure', 'content', 'medium', `WebSocket necriptat (ws://) pe o pagină HTTPS (${wsPlain.length})`, { evidence: wsPlain.slice(0, 5).join('\n'), risk: 'Mesajele WebSocket circulă necriptat și pot fi interceptate/modificate; browserele pot bloca conexiunea ca mixed content.', fix: 'Folosiți wss://.' }));
      if (ws.size) findings.push(F('render-ws', 'content', 'info', `${ws.size} endpoint-uri WebSocket încercate de pagină`, { detail: [...ws].join('\n'), fix: 'Includeți-le în inventarul de securitate: autentificare la handshake, verificare Origin, limitare de rată. (Scannerul nu se conectează la WebSocket-uri.)' }));
      if (tpc.size) findings.push(F('render-3p-cookies', 'content', 'low', `${tpc.size} cookie-uri terțe setate la încărcare`, { detail: [...tpc.keys()].slice(0, 30).join('\n'), risk: 'Urmărire între site-uri; necesită consimțământ în UE (ePrivacy/GDPR).', fix: 'Eliminați trackerele sau cereți consimțământul înainte de încărcare.' }));
      if (insecure.size) findings.push(F('render-cookie-insecure', 'headers', 'low', `Cookie-uri proprii fără Secure pe site HTTPS: ${[...insecure].slice(0, 5).join(', ')}`, { fix: 'Adăugați atributul Secure.' }));
    }
    findings.push(F('render-info', 'content', 'pass', `${renders.length} pagini randate cu JavaScript (${reqs} cereri)`, { evidence: renders[0].title }));
    if (third.size) findings.push(F('render-thirdparty', 'content', 'info', `${third.size} domenii terțe contactate la încărcare`, { detail: [...third.keys()].slice(0, 30).join('\n'), risk: 'Fiecare domeniu terț primește IP-ul și referrerul vizitatorilor (confidențialitate, dependență).', fix: 'Autogăzduiți resursele sau eliminați trackerele de care nu aveți nevoie.' }));
    if (api.size) findings.push(F('render-api', 'content', 'info', `${api.size} endpoint-uri API apelate din pagini`, { detail: [...api].slice(0, 40).join('\n'), fix: 'Includeți-le în inventarul de securitate și în testele active.' }));
    if (blocked.size) findings.push(F('render-blocked', 'content', 'low', 'Paginile încearcă să contacteze adrese private/interne', { evidence: [...blocked].slice(0, 5).join('\n'), risk: 'Posibil script rău intenționat sau configurare greșită; cererile au fost blocate de scanner.' }));
    if (cons.size) findings.push(F('render-console', 'content', 'info', `${cons.size} erori JavaScript distincte în consolă`, { evidence: [...cons].slice(0, 5).join('\n') }));
  }
  const sevOrder = ['critical', 'high', 'medium', 'low', 'info', 'pass'];
  findings.sort((a, b) => sevOrder.indexOf(a.severity) - sevOrder.indexOf(b.severity));
  const result = {
    target: target.href, finalUrl: page.url, status: page.status, redirects: page.redirects,
    startedAt: new Date(started).toISOString(), durationMs: Date.now() - started, pagesScanned: crawled,
    ...score(findings), findings, errors, kind: 'passive',
  };
  Object.defineProperty(result, '_page', { value: page, enumerable: false });
  return result;
}

/** Scanare pasivă + (opțional) teste active; folosit de server și de procesul izolat. */
export async function fullScan(input, { opts = {}, active = false, onProgress = () => {}, signal } = {}) {
  const rep = await scan(input, { opts, onProgress, signal });
  if (active) {
    const target = new URL(rep.target);
    const page = rep._page ?? await safeFetch(target, { allowPrivate: opts.allowPrivate, signal });
    rep.findings.push(...await runActive(target, page, { allowPrivate: opts.allowPrivate, onProgress }));
    rep.kind = 'active';
    Object.assign(rep, score(rep.findings));
    const ord = ['critical', 'high', 'medium', 'low', 'info', 'pass'];
    rep.findings.sort((a, b) => ord.indexOf(a.severity) - ord.indexOf(b.severity));
  }
  return rep;
}
