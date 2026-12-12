import { finding as F } from '../finding.js';
import { safeFetch } from '../net.js';

export const meta = { id: 'hygiene', name: 'Igienă: redirect HTTPS, comentarii HTML, source maps' };

const LEAK = [
  [/\b(?:password|parol[ăa]|passwd|pwd|secret|token)\s*[:=]\s*\S{3,}/i, 'credențiale'],
  [/\b(?:10\.\d{1,3}|192\.168|172\.(?:1[6-9]|2\d|3[01]))\.\d{1,3}\.\d{1,3}\b/, 'IP intern'],
  [/(?:[A-Za-z]:\\|\/(?:home|var|usr|etc|srv)\/)[\w .\\/-]{3,}/, 'cale de sistem'],
  [/\b(?:TODO|FIXME|HACK)\b.*\b(?:remove|delete|auth|login|admin|password)/i, 'notă de dezvoltare sensibilă'],
];

export async function run({ target, page, opts }) {
  const out = [];
  const html = page.body ?? '';
  const pageUrl = new URL(page.url);

  // 1) HTTP → HTTPS (doar când ținta e servită prin HTTPS pe portul implicit)
  if (pageUrl.protocol === 'https:' && !pageUrl.port && !opts.light) {
    try {
      const r = await safeFetch(`http://${pageUrl.hostname}/`, { allowPrivate: opts.allowPrivate, followRedirects: false, maxBytes: 2048, timeoutMs: 6000 });
      const loc = r.headers?.location ?? '';
      if (r.status >= 300 && r.status < 400 && /^https:\/\//i.test(new URL(loc || 'http://x', 'http://' + pageUrl.hostname).href))
        out.push(F('http-redirect', 'tls', 'pass', 'HTTP redirecționează către HTTPS'));
      else if (r.status < 400)
        out.push(F('http-no-redirect', 'tls', 'medium', 'Versiunea HTTP a site-ului nu redirecționează către HTTPS', { evidence: `http://${pageUrl.hostname}/ → ${r.status}`, risk: 'Utilizatorii care tastează adresa fără https:// rămân pe conexiune necriptată (interceptare, downgrade).', fix: 'Redirect 301 de la HTTP la HTTPS și antet HSTS.' }));
    } catch { /* port 80 închis: nimic de raportat */ }
  }

  // 2) Comentarii HTML cu informații sensibile (exclude comentariile condiționale IE)
  const leaks = new Map();
  for (const m of html.matchAll(/<!--(?!\[if|<!\[endif|\s*\/?noindex)([\s\S]{3,2000}?)-->/g)) {
    for (const [re, label] of LEAK) { const h = re.exec(m[1]); if (h && !leaks.has(label)) leaks.set(label, h[0].slice(0, 6) + '…'); }
  }
  if (leaks.size) out.push(F('html-comment-leak', 'content', 'low', `Comentarii HTML cu informații sensibile (${[...leaks.keys()].join(', ')})`, { evidence: `${leaks.size} tip(uri) detectate; valorile nu sunt stocate`, risk: 'Comentariile ajung la orice vizitator și pot dezvălui structură internă sau secrete.', fix: 'Eliminați comentariile din build-ul de producție.' }));

  // 3) Source maps expuse (cel mult 5 scripturi din același origin)
  if (!opts.light) {
    const scripts = [...html.matchAll(/<script\b[^>]*\bsrc=["']([^"']+)["']/gi)].map((m) => { try { return new URL(m[1], pageUrl); } catch { return null; } })
      .filter((u) => u && u.origin === pageUrl.origin && /\.js(\?|$)/i.test(u.pathname)).slice(0, 5);
    const exposed = [];
    for (const u of scripts) {
      try {
        const m = new URL(u.pathname + '.map', u);
        const r = await safeFetch(m, { allowPrivate: opts.allowPrivate, maxBytes: 4096, timeoutMs: 6000, followRedirects: false });
        if (r.status === 200 && /"version"\s*:\s*3/.test(r.body) && /"sources"\s*:/.test(r.body)) exposed.push(m.pathname);
      } catch { /* ignoră */ }
    }
    if (exposed.length) out.push(F('sourcemap-exposed', 'content', 'low', `Source map-uri JavaScript publice (${exposed.length})`, { evidence: exposed.join(', '), risk: 'Codul sursă original (comentarii, căi, logică) devine ușor de citit și de analizat pentru atacatori.', fix: 'Nu publicați fișierele .map în producție sau restricționați accesul.' }));
  }
  return out;
}
