// Randare JavaScript (SPA) prin Chrome/Chromium headless, controlat prin Chrome DevTools Protocol (WebSocket global din Node 24).
// Zero dependențe. Chrome NU este inclus: găsit prin CHROME_PATH sau căi uzuale.
// Un singur browser poate randa mai multe pagini (launchBrowser → browser.render(url) × N → browser.close()).
// Securitate: TOATE cererile browserului sunt interceptate (Fetch domain) și validate cu aceeași politică anti-SSRF ca scannerul;
// profil temporar șters la final; proces ucis la închidere. Risc rezidual: DNS rebinding în browser → folosiți randarea doar pe domenii proprii.
import { spawn } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { assertPublicHost } from './net.js';

const CANDIDATES = ['/usr/bin/google-chrome', '/usr/bin/google-chrome-stable', '/usr/bin/chromium', '/usr/bin/chromium-browser',
  '/snap/bin/chromium', '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome',
  'C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe', 'C:\\Program Files (x86)\\Google\\Chrome\\Application\\chrome.exe'];

export function findChrome() {
  if (process.env.CHROME_PATH && fs.existsSync(process.env.CHROME_PATH)) return process.env.CHROME_PATH;
  return CANDIDATES.find((p) => fs.existsSync(p)) ?? null;
}

export async function launchBrowser({ chrome = findChrome(), noSandbox = process.env.SONDA_CHROME_NO_SANDBOX === '1' || process.getuid?.() === 0 } = {}) {
  if (!chrome) throw new Error('Chrome/Chromium nu a fost găsit (setați CHROME_PATH)');
  const profile = fs.mkdtempSync(path.join(os.tmpdir(), 'sonda-chrome-'));
  const args = ['--headless=new', '--disable-gpu', '--remote-debugging-port=0', `--user-data-dir=${profile}`, '--no-first-run',
    '--no-default-browser-check', '--disable-extensions', '--disable-background-networking', '--disable-sync', '--mute-audio',
    '--disable-dev-shm-usage', ...(noSandbox ? ['--no-sandbox'] : []), 'about:blank'];
  const proc = spawn(chrome, args, { stdio: ['ignore', 'ignore', 'pipe'], detached: true }); // grup propriu de procese → se poate opri tot arborele Chrome
  const killTree = () => { try { process.kill(-proc.pid, 'SIGKILL'); } catch { try { proc.kill('SIGKILL'); } catch { /* */ } } };
  let ws;
  // dacă procesul Node se oprește brusc (process.exit/crash controlat), nu lăsăm Chrome orfan
  const onExit = () => { killTree(); try { fs.rmSync(profile, { recursive: true, force: true }); } catch { /* */ } };
  process.once('exit', onExit);
  const close = () => { process.removeListener('exit', onExit); try { ws?.close(); } catch { /* */ } killTree(); try { fs.rmSync(profile, { recursive: true, force: true }); } catch { /* */ } };
  try {
    const wsUrl = await new Promise((resolve, reject) => {
      let buf = ''; const t = setTimeout(() => reject(new Error('Chrome nu a pornit la timp')), 15_000);
      proc.stderr.on('data', (d) => { buf += d; const m = /DevTools listening on (ws:\/\/\S+)/.exec(buf); if (m) { clearTimeout(t); resolve(m[1]); } });
      proc.on('exit', (c) => reject(new Error(`Chrome oprit (cod ${c})`)));
      proc.on('error', reject);
    });
    ws = new WebSocket(wsUrl);
    await new Promise((res, rej) => { ws.onopen = res; ws.onerror = () => rej(new Error('Conexiune CDP eșuată')); });
  } catch (e) { close(); throw e; }

  let nextId = 1; const pending = new Map(); const handlers = new Map(); // cheie: `${sessionId}:${method}`
  ws.onmessage = (ev) => {
    const m = JSON.parse(ev.data);
    if (m.id && pending.has(m.id)) { const { res, rej } = pending.get(m.id); pending.delete(m.id); m.error ? rej(new Error(m.error.message)) : res(m.result); }
    else if (m.method) handlers.get(`${m.sessionId ?? ''}:${m.method}`)?.(m.params);
  };
  const send = (method, params = {}, sessionId, ms = 30_000) => new Promise((res, rej) => {
    const id = nextId++; pending.set(id, { res, rej });
    ws.send(JSON.stringify({ id, method, params, ...(sessionId ? { sessionId } : {}) }));
    setTimeout(() => { if (pending.delete(id)) rej(new Error(`CDP timeout: ${method}`)); }, ms);
  });
  const hostOk = new Map();

  async function render(url, { allowPrivate = false, timeoutMs = 30_000, settleMs = 700 } = {}) {
    const deadline = Date.now() + timeoutMs;
    // context izolat (ca „incognito”): cookie-uri/storage separate între randări, chiar pe același browser
    const { browserContextId } = await send('Target.createBrowserContext');
    const { targetId } = await send('Target.createTarget', { url: 'about:blank', browserContextId });
    const sid = (await send('Target.attachToTarget', { targetId, flatten: true })).sessionId;
    const on = (m, fn) => handlers.set(`${sid}:${m}`, fn);
    const cmd = (m, p) => send(m, p, sid, Math.max(1000, deadline - Date.now()));
    try {
      const requests = new Map(); const blocked = []; const consoleErrors = []; let inflight = 0; let lastActivity = Date.now();
      const allowed = async (u) => {
        let x; try { x = new URL(u); } catch { return false; }
        if (['data:', 'blob:', 'about:'].includes(x.protocol)) return true;
        if (!/^https?:$/.test(x.protocol)) return false;
        const key = `${x.hostname}|${JSON.stringify(allowPrivate)}`;
        if (!hostOk.has(key)) hostOk.set(key, assertPublicHost(x.hostname, { allowPrivate }).then(() => true, () => false));
        return hostOk.get(key);
      };
      on('Fetch.requestPaused', async (p) => {
        lastActivity = Date.now();
        if (await allowed(p.request.url)) cmd('Fetch.continueRequest', { requestId: p.requestId }).catch(() => {});
        else { blocked.push(p.request.url); cmd('Fetch.failRequest', { requestId: p.requestId, errorReason: 'BlockedByClient' }).catch(() => {}); }
      });
      on('Network.requestWillBeSent', (p) => { inflight++; lastActivity = Date.now(); requests.set(p.requestId, { url: p.request.url, type: p.type, method: p.request.method }); });
      on('Network.responseReceived', (p) => { const r = requests.get(p.requestId); if (r) r.status = p.response.status; });
      const fin = () => { inflight = Math.max(0, inflight - 1); lastActivity = Date.now(); };
      on('Network.loadingFinished', fin); on('Network.loadingFailed', fin);
      on('Runtime.consoleAPICalled', (p) => { if (p.type === 'error') consoleErrors.push(p.args?.map((a) => a.value ?? a.description).join(' ').slice(0, 200)); });
      on('Runtime.exceptionThrown', (p) => consoleErrors.push((p.exceptionDetails?.exception?.description ?? p.exceptionDetails?.text ?? '').split('\n')[0].slice(0, 200)));
      await cmd('Page.enable'); await cmd('Network.enable'); await cmd('Runtime.enable');
      await cmd('Network.setCacheDisabled', { cacheDisabled: true });
      await cmd('Fetch.enable', { patterns: [{ urlPattern: '*' }] });
      // WebSocket/WebTransport nu trec prin Fetch.* (nu pot fi filtrate anti-SSRF): le înlocuim în pagină cu un
      // substitut care NU se conectează, dar înregistrează încercarea (detectare fără risc).
      await cmd('Page.addScriptToEvaluateOnNewDocument', { source: `(() => { const log = (window.__sondaWS = []);
        const Fake = function (url) { try { log.push(String(new URL(String(url), location.href))); } catch { log.push(String(url)); } const e = new EventTarget();
          Object.assign(e, { url: String(url), readyState: 3, CONNECTING: 0, OPEN: 1, CLOSING: 2, CLOSED: 3, send() { throw new DOMException('closed', 'InvalidStateError'); }, close() {} });
          setTimeout(() => { try { e.dispatchEvent(new Event('error')); e.dispatchEvent(new Event('close')); typeof e.onerror === 'function' && e.onerror(new Event('error')); } catch {} }, 0); return e; };
        Fake.CONNECTING = 0; Fake.OPEN = 1; Fake.CLOSING = 2; Fake.CLOSED = 3;
        try { Object.defineProperty(window, 'WebSocket', { value: Fake, configurable: false, writable: false }); } catch {}
        try { Object.defineProperty(window, 'WebTransport', { value: undefined, configurable: false }); } catch {} })();` });
      const loaded = new Promise((res) => on('Page.loadEventFired', res));
      await cmd('Page.navigate', { url });
      await Promise.race([loaded, new Promise((r) => setTimeout(r, Math.max(1000, deadline - Date.now())))]);
      while (Date.now() < deadline && (inflight > 0 || Date.now() - lastActivity < settleMs)) await new Promise((r) => setTimeout(r, 100));
      const html = (await cmd('Runtime.evaluate', { expression: 'document.documentElement.outerHTML', returnByValue: true })).result.value ?? '';
      const title = (await cmd('Runtime.evaluate', { expression: 'document.title', returnByValue: true })).result.value ?? '';
      const all = [...requests.values()];
      const wsUrls = [...new Set((await cmd('Runtime.evaluate', { expression: 'JSON.stringify(window.__sondaWS||[])', returnByValue: true }).then((r) => JSON.parse(r.result.value || '[]')).catch(() => [])))].slice(0, 20);
      const cookies = (await cmd('Network.getAllCookies').then((r) => r.cookies ?? []).catch(() => [])).slice(0, 100).map((c) => ({ name: c.name, domain: c.domain, secure: !!c.secure, httpOnly: !!c.httpOnly, sameSite: c.sameSite ?? '' })); // fără valori
      return { html, title, requests: all, wsUrls, cookies, blocked, consoleErrors: consoleErrors.filter(Boolean).slice(0, 10), scripts: all.filter((r) => r.type === 'Script').map((r) => r.url) };
    } finally {
      for (const k of [...handlers.keys()]) if (k.startsWith(`${sid}:`)) handlers.delete(k);
      send('Target.closeTarget', { targetId }, undefined, 5000).catch(() => {});
      send('Target.disposeBrowserContext', { browserContextId }, undefined, 5000).catch(() => {});
    }
  }
  const alive = () => ws.readyState === 1 && proc.exitCode === null;
  return { render, close, alive };
}

// Pool de browsere partajate: SONDA_BROWSER_POOL=N (implicit 1). Fiecare instanță pornește leneș;
// randarea merge pe instanța cu cele mai puține randări active (izolare de crash: o instanță căzută nu afectează celelalte).
const POOL = () => Math.min(8, Math.max(1, Number(process.env.SONDA_BROWSER_POOL) || 1));
const slots = []; // { p: Promise<browser>, active: number }
export async function sharedBrowser() {
  for (let i = slots.length - 1; i >= 0; i--) { // elimină instanțele moarte
    const b = await slots[i].p.catch(() => null);
    if (!b?.alive()) slots.splice(i, 1);
  }
  let slot = slots.reduce((m, x) => (!m || x.active < m.active ? x : m), null);
  if (!slot || (slot.active > 0 && slots.length < POOL())) {
    slot = { active: 0, p: null };
    slot.p = launchBrowser().catch((e) => { const k = slots.indexOf(slot); if (k >= 0) slots.splice(k, 1); throw e; });
    slots.push(slot);
  }
  const b = await slot.p;
  // proxy care numără randările active pe instanță
  return { alive: () => b.alive(), close: () => b.close(), raw: b,
    render: async (...a) => { slot.active++; try { return await b.render(...a); } finally { slot.active--; } } };
}
export function poolSize() { return slots.length; }
export async function closeSharedBrowser() { const all = slots.splice(0); for (const x of all) (await x.p.catch(() => null))?.close(); }

/** Comoditate: o singură pagină. */
export async function renderPage(url, opts = {}) {
  const b = await launchBrowser(opts);
  try { return await b.render(url, opts); } finally { b.close(); }
}
