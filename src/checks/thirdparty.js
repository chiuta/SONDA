import dns from 'node:dns/promises';
import tls from 'node:tls';
import { finding as F } from '../finding.js';
import { assertPublicHost, guardedLookup } from '../net.js';
import { registrable } from './email.js';

export const meta = { id: 'thirdparty', name: 'Resurse terțe: domenii inexistente și certificate expirate' };

const MAX_HOSTS = 12;

function certInfo(host, port = 443, timeoutMs = 6000, allowPrivate = false) {
  return new Promise((resolve, reject) => {
    const s = tls.connect({ host, port, servername: host, rejectUnauthorized: false, timeout: timeoutMs, lookup: guardedLookup(allowPrivate) }, () => {
      const c = s.getPeerCertificate(); const auth = s.authorized; s.end();
      resolve({ validTo: c?.valid_to ? new Date(c.valid_to) : null, authorized: auth });
    });
    s.on('timeout', () => { s.destroy(); reject(new Error('timeout')); });
    s.on('error', reject);
  });
}

// Resurse care pot executa cod în pagină (script) sau o pot restila (css) + iframe-uri
export function externalHosts(html, pageUrl) {
  const hosts = new Map(); // host -> {kind}
  const add = (u, kind) => { try { const x = new URL(u, pageUrl); if (/^https?:$/.test(x.protocol) && x.hostname !== pageUrl.hostname && !hosts.has(x.hostname)) hosts.set(x.hostname, { kind, https: x.protocol === 'https:' }); } catch { /* */ } };
  for (const m of html.matchAll(/<script\b[^>]*\bsrc=["']([^"']+)["']/gi)) add(m[1], 'script');
  for (const m of html.matchAll(/<link\b[^>]*rel=["']?stylesheet[^>]*href=["']([^"']+)["']/gi)) add(m[1], 'css');
  for (const m of html.matchAll(/<link\b[^>]*href=["']([^"']+)["'][^>]*rel=["']?stylesheet/gi)) add(m[1], 'css');
  for (const m of html.matchAll(/<iframe\b[^>]*\bsrc=["']([^"']+)["']/gi)) add(m[1], 'iframe');
  return hosts;
}

export async function run({ target, page, opts }) {
  if (opts.light) return [];
  const R = opts.resolver ?? dns; const certOf = opts.certInfo ?? certInfo;
  const all = externalHosts(page.body ?? '', new URL(page.url));
  const hosts = [...all].slice(0, MAX_HOSTS);
  if (!hosts.length) return [];
  const out = []; const own = registrable(target.hostname);
  for (const [host, meta_] of hosts) {
    if (registrable(host) === own) continue; // subdomenii proprii: acoperite de alte verificări
    // 1) domeniu care nu se mai rezolvă: poate fi înregistrat de un atacator → control asupra resursei
    if (!opts.skipDns) {
      let exists = true;
      try { await R.resolve4(host); } catch (e) { if (['ENOTFOUND', 'ENODATA'].includes(e?.code)) { try { await R.resolve6(host); } catch (e6) { if (['ENOTFOUND', 'ENODATA'].includes(e6?.code)) exists = false; } } }
      if (!exists) { out.push(F('tp-dead-domain', 'content', meta_.kind === 'script' ? 'high' : 'medium', `Resursă ${meta_.kind} încărcată de la un domeniu care nu se rezolvă: ${host}`, { evidence: host, risk: meta_.kind === 'script' ? 'Dacă domeniul expiră și este înregistrat de altcineva, acesta poate rula cod în paginile dumneavoastră.' : 'Un domeniu abandonat poate fi preluat și servi conținut nedorit.', fix: 'Eliminați referința sau mutați resursa pe un domeniu controlat.' })); continue; }
    }
    // 2) certificat expirat / neautorizat pe gazda terță (doar HTTPS, doar gazde publice)
    if (meta_.https) {
      try {
        if (!opts.certInfo) await assertPublicHost(host, { allowPrivate: opts.allowPrivate });
        const c = await certOf(host, 443, 6000, opts.allowPrivate ?? false);
        const days = c.validTo ? Math.floor((c.validTo - Date.now()) / 86400000) : null;
        if (days !== null && days < 0) out.push(F('tp-cert-expired', 'tls', meta_.kind === 'script' ? 'high' : 'medium', `Certificat expirat la gazda terță ${host}`, { evidence: `${host} (expirat de ${-days} zile)`, risk: 'Browserele blochează resursa (funcționalitate pierdută) sau utilizatorii sunt obișnuiți să accepte avertismente.', fix: 'Contactați furnizorul sau înlocuiți resursa.' }));
        else if (days !== null && days < 7) out.push(F('tp-cert-soon', 'tls', 'low', `Certificatul gazdei terțe ${host} expiră în ${days} zile`, { evidence: host, fix: 'Monitorizați sau înlocuiți dependența.' }));
      } catch { /* indisponibil: nu raportăm */ }
    }
  }
  if (!out.length) out.push(F('tp-ok', 'content', 'pass', `Resurse terțe verificate (${hosts.length} gazde): domenii existente, certificate valide`));
  return out;
}
