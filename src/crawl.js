// Crawler politicos, același origin: respectă robots.txt (User-agent: *), limită de pagini, pauză între cereri.
import { safeFetch } from './net.js';

const SKIP_EXT = /\.(?:png|jpe?g|gif|svg|webp|ico|css|js|mjs|map|pdf|zip|gz|tar|mp[34]|webm|woff2?|ttf|eot|xml|json|txt)(?:\?|$)/i;

export function parseRobots(txt) {
  const dis = []; let apply = false;
  for (const raw of txt.split(/\r?\n/)) {
    const line = raw.replace(/#.*/, '').trim(); const m = /^([\w-]+)\s*:\s*(.*)$/.exec(line); if (!m) continue;
    const k = m[1].toLowerCase();
    if (k === 'user-agent') apply = m[2].trim() === '*';
    else if (apply && k === 'disallow' && m[2].trim()) dis.push(m[2].trim());
  }
  return (path) => !dis.some((d) => path.startsWith(d.replace(/\*.*$/, '')));
}

export function extractLinks(html, base) {
  const out = new Set();
  for (const m of html.matchAll(/<a\b[^>]*\bhref=["']([^"'#]+)[^"']*["']/gi)) {
    try {
      const u = new URL(m[1], base); u.hash = '';
      if (u.origin === base.origin && /^https?:$/.test(u.protocol) && !SKIP_EXT.test(u.pathname + u.search)) out.add(u.href);
    } catch { /* ignoră */ }
  }
  return [...out];
}

/** Returnează pagini HTML (inclusiv prima) ca [{url, page}] — max `limit`. */
export async function crawl(startPage, { limit = 10, allowPrivate = false, delayMs = 100, signal, enrich } = {}) {
  const base = new URL(startPage.url);
  let allowed = () => true;
  try { const r = await safeFetch(new URL('/robots.txt', base), { allowPrivate, maxBytes: 65536, followRedirects: false }); if (r.status === 200) allowed = parseRobots(r.body); } catch { /* fără robots */ }
  const seen = new Set([base.href]); const queue = extractLinks(startPage.body, base).filter((u) => !seen.has(u));
  queue.forEach((u) => seen.add(u));
  const pages = [{ url: base.href, page: startPage }];
  while (queue.length && pages.length < limit && !signal?.aborted) {
    const u = queue.shift();
    if (!allowed(new URL(u).pathname)) continue;
    try {
      let page = await safeFetch(u, { allowPrivate, signal });
      if (page.status !== 200 || !/text\/html/i.test(page.headers['content-type'] ?? '')) continue;
      if (enrich) page = (await enrich(page)) ?? page; // ex. randare JS: înlocuiește corpul cu DOM-ul final
      pages.push({ url: page.url, page });
      for (const l of extractLinks(page.body, new URL(page.url))) if (!seen.has(l)) { seen.add(l); queue.push(l); }
    } catch { /* pagină inaccesibilă: continuăm */ }
    if (delayMs) await new Promise((r) => setTimeout(r, delayMs));
  }
  return pages;
}
