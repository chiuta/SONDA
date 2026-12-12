import { finding as F } from '../finding.js';
import { safeFetch } from '../net.js';

export const meta = { id: 'headers2', name: 'Headere suplimentare: izolare, HSTS preload, învechite, nonce CSP' };

const NONCE = /'nonce-([A-Za-z0-9+/=_-]{8,})'/g;
const nonces = (csp) => [...(csp ?? '').matchAll(NONCE)].map((m) => m[1]);

export async function run({ page, opts }) {
  const out = [];
  const h = page.headers;
  const https = page.url.startsWith('https:');

  // Izolare cross-origin (informativ: nu toate site-urile pot activa COEP)
  if (!h['cross-origin-opener-policy']) out.push(F('hdr-coop', 'headers', 'info', 'Lipsește Cross-Origin-Opener-Policy', { risk: 'Ferestrele deschise din alte origini păstrează o referință către pagina dumneavoastră (atacuri cross-window, Spectre).', fix: 'Cross-Origin-Opener-Policy: same-origin (verificați mai întâi autentificările prin popup).' }));
  if (!h['cross-origin-resource-policy'] && !h['cross-origin-embedder-policy']) out.push(F('hdr-corp', 'headers', 'info', 'Lipsește Cross-Origin-Resource-Policy', { fix: 'Cross-Origin-Resource-Policy: same-site (sau same-origin) pentru resursele care nu trebuie încorporate de terți.' }));

  // HSTS preload
  const hsts = h['strict-transport-security'];
  if (https && hsts) {
    const age = Number(/max-age=(\d+)/i.exec(hsts)?.[1] ?? 0);
    const ok = age >= 31536000 && /includesubdomains/i.test(hsts) && /preload/i.test(hsts);
    if (!ok) out.push(F('hdr-hsts-preload', 'headers', 'info', 'HSTS nu îndeplinește cerințele listei preload', { evidence: hsts, fix: 'max-age≥31536000; includeSubDomains; preload — apoi înscriere pe hstspreload.org (doar dacă TOATE subdomeniile merg pe HTTPS).' }));
  }

  // Headere învechite sau care dezvăluie tehnologia
  const dep = [];
  if (/^\s*1/.test(h['x-xss-protection'] ?? '') && !/mode=block/i.test(h['x-xss-protection'])) dep.push('X-XSS-Protection: 1 (filtrul vechi poate introduce scurgeri; folosiți 0 + CSP)');
  if (h['public-key-pins'] || h['public-key-pins-report-only']) dep.push('Public-Key-Pins (eliminat din browsere; risc de blocare permanentă)');
  if (h['expect-ct']) dep.push('Expect-CT (învechit)');
  if (dep.length) out.push(F('hdr-deprecated', 'headers', 'low', `Headere învechite (${dep.length})`, { evidence: dep.join('; '), fix: 'Eliminați aceste headere.' }));
  const tech = ['x-aspnet-version', 'x-aspnetmvc-version', 'x-generator', 'x-drupal-cache', 'x-runtime', 'x-powered-by-plesk'].filter((k) => h[k]);
  if (tech.length) out.push(F('hdr-tech', 'headers', 'low', `Headere care dezvăluie tehnologia/versiunea (${tech.join(', ')})`, { evidence: tech.map((k) => `${k}: ${h[k]}`).join('; '), fix: 'Eliminați headerele din serverul web/aplicație.' }));

  // Nonce CSP reutilizat: un nonce static nu protejează (o a doua cerere ar trebui să dea alt nonce)
  const n1 = nonces(h['content-security-policy']);
  if (n1.length && !opts.light) {
    try {
      const r2 = await safeFetch(page.url, { allowPrivate: opts.allowPrivate, maxBytes: 4096, timeoutMs: 8000, followRedirects: true });
      const n2 = nonces(r2.headers?.['content-security-policy']);
      if (n2.length && n1.some((n) => n2.includes(n)))
        out.push(F('hdr-csp-nonce-reuse', 'headers', 'high', 'Nonce-ul CSP este identic între cereri (static)', { evidence: `${n1.length} nonce(uri); valoarea nu este stocată`, risk: 'Un nonce previzibil sau reutilizat poate fi copiat de un atacator în scriptul injectat, anulând protecția CSP.', fix: 'Generați un nonce criptografic nou (≥128 biți) la fiecare răspuns HTML; nu îl cache-uiți.' }));
      else if (n2.length) out.push(F('hdr-csp-nonce-reuse', 'headers', 'pass', 'Nonce-ul CSP se schimbă la fiecare cerere'));
    } catch { /* ignoră */ }
  }
  return out;
}
