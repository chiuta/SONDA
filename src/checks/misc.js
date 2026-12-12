import dns from 'node:dns/promises';
import { finding as F } from '../finding.js';
import { safeFetch } from '../net.js';
import { registrable } from './email.js';

export const meta = { id: 'misc', name: 'DNS CAA, security.txt, formulare, robots' };

export async function run({ target, page, opts }) {
  const out = [];
  const html = page.body;
  const pageUrl = new URL(page.url);

  // Formulare: parolă pe HTTP, lipsă token CSRF pe POST
  for (const m of html.matchAll(/<form\b([^>]*)>([\s\S]*?)<\/form>/gi)) {
    const attrs = m[1], inner = m[2];
    const method = (/method=["']?(\w+)/i.exec(attrs)?.[1] ?? 'get').toLowerCase();
    const action = /action=["']([^"']*)["']/i.exec(attrs)?.[1] ?? '';
    let actionUrl; try { actionUrl = new URL(action, pageUrl); } catch { continue; }
    const hasPwd = /type=["']?password/i.test(inner);
    if (hasPwd && (pageUrl.protocol === 'http:' || actionUrl.protocol === 'http:'))
      out.push(F('form-pwd-http', 'forms', 'high', 'Formular cu parolă trimis prin HTTP', { evidence: actionUrl.href, risk: 'Parolele circulă necriptat.', fix: 'Servirea paginii și acțiunea formularului doar prin HTTPS.' }));
    if (hasPwd && !/autocomplete=["']?(off|new-password|current-password)/i.test(inner)) { /* informativ, omis intenționat */ }
    if (method === 'post' && !/name=["']?(csrf|_token|authenticity_token|__requestverificationtoken|nonce|_wpnonce|xsrf)/i.test(inner)) {
      const cookies = (page.headers['set-cookie'] ?? []).join(';');
      if (!/samesite=(lax|strict)/i.test(cookies))
        out.push(F('form-csrf', 'forms', 'medium', 'Formular POST fără token CSRF vizibil și fără cookie SameSite', { evidence: `action=${actionUrl.pathname}`, risk: 'Cereri forțate din alte site-uri pot declanșa acțiuni în numele utilizatorului.', fix: 'Adăugați token CSRF per sesiune și cookie SameSite=Lax/Strict.' }));
    }
  }
  // target=_blank fără rel=noopener
  const blank = [...html.matchAll(/<a\b[^>]*target=["']_blank["'][^>]*>/gi)].filter((m) => !/rel=["'][^"']*(noopener|noreferrer)/i.test(m[0]));
  if (blank.length) out.push(F('blank-noopener', 'forms', 'info', `${blank.length} linkuri target=_blank fără rel=noopener`, { fix: 'Browserele moderne tratează implicit noopener; adăugați-l pentru compatibilitate.' }));

  if (!opts.skipDns) {
    // CAA
    try {
      const caa = await dns.resolveCaa(registrable(target.hostname));
      out.push(caa.length ? F('dns-caa', 'dns', 'pass', 'Înregistrări CAA prezente') : F('dns-caa', 'dns', 'info', 'Fără CAA'));
    } catch { out.push(F('dns-caa', 'dns', 'low', 'Lipsește înregistrarea DNS CAA', { risk: 'Orice autoritate de certificare poate emite certificate pentru domeniu.', fix: 'Publicați CAA: 0 issue "letsencrypt.org" (sau CA-ul folosit).' })); }
  }

  // security.txt: expirare
  try {
    const r = await safeFetch(new URL('/.well-known/security.txt', pageUrl), { allowPrivate: opts.allowPrivate, maxBytes: 8192, followRedirects: false });
    if (r.status === 200 && /Contact:/i.test(r.body)) {
      const exp = /^Expires:\s*(.+)$/im.exec(r.body)?.[1];
      if (!exp) out.push(F('sectxt-exp', 'misc', 'low', 'security.txt fără câmpul obligatoriu Expires', { fix: 'Adăugați Expires: (RFC 9116).' }));
      else if (new Date(exp) < new Date()) out.push(F('sectxt-exp', 'misc', 'low', 'security.txt expirat', { evidence: exp, fix: 'Actualizați data Expires.' }));
    }
  } catch { /* ignoră */ }

  // robots.txt: căi sensibile divulgate
  try {
    const r = await safeFetch(new URL('/robots.txt', pageUrl), { allowPrivate: opts.allowPrivate, maxBytes: 16384, followRedirects: false });
    if (r.status === 200) {
      const hits = [...r.body.matchAll(/^\s*disallow:\s*(\S*(admin|backup|private|secret|config|staging|\.sql|\.bak)\S*)/gim)].map((m) => m[1]);
      if (hits.length) out.push(F('robots-leak', 'misc', 'info', 'robots.txt dezvăluie căi sensibile', { evidence: hits.slice(0, 5).join('\n'), risk: 'robots.txt este public și servește drept hartă pentru atacatori.', fix: 'Protejați căile prin autentificare, nu prin ascundere.' }));
    }
  } catch { /* ignoră */ }

  // Redirect-uri: lanț prea lung / downgrade
  if (page.redirects.length > 2) out.push(F('redir-chain', 'misc', 'low', `Lanț de ${page.redirects.length} redirecturi până la pagină`, { evidence: page.redirects.map((r) => `${r.status} ${r.to}`).join('\n') }));
  if (page.redirects.some((r) => r.from.startsWith('https:') && r.to.startsWith('http:'))) out.push(F('redir-downgrade', 'misc', 'high', 'Redirect de la HTTPS la HTTP', { fix: 'Păstrați HTTPS pe tot lanțul.' }));
  return out;
}
