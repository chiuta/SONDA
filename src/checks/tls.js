import tls from 'node:tls';
import { finding as F } from '../finding.js';
import { safeFetch, guardedLookup } from '../net.js';

export const meta = { id: 'tls', name: 'TLS/SSL și redirect HTTPS' };

function connect(host, port, extra = {}) {
  return new Promise((resolve, reject) => {
    const s = tls.connect({ host, port, servername: host, rejectUnauthorized: false, timeout: 8000, ...extra }, () => resolve(s)); // `extra.lookup` = guardedLookup: adresa e validată LA CONECTARE (anti DNS rebinding)
    s.on('error', reject);
    s.on('timeout', () => { s.destroy(); reject(new Error('timeout')); });
  });
}

export async function run({ target, opts }) {
  const out = [];
  const host = target.hostname;
  const port = Number(target.port) || 443;

  if (target.protocol === 'http:') {
    out.push(F('tls-none', 'tls', 'high', 'Site-ul este servit prin HTTP (fără TLS)', {
      risk: 'Tot traficul poate fi citit și modificat în tranzit.', fix: 'Activați HTTPS (ex. Let\'s Encrypt) și redirecționați tot traficul.' }));
    return out;
  }

  let sock;
  const lookup = guardedLookup(opts?.allowPrivate ?? false);
  try { sock = await connect(host, port, { lookup }); }
  catch (e) { return [F('tls-conn', 'tls', 'high', 'Conexiunea TLS a eșuat', { evidence: e.message })]; }

  try {
    const cert = sock.getPeerCertificate(true);
    const proto = sock.getProtocol();
    const cipher = sock.getCipher();
    const authorized = sock.authorized;

    if (!authorized) out.push(F('tls-chain', 'tls', 'critical', 'Certificat invalid sau lanț neîncredere', {
      evidence: String(sock.authorizationError), risk: 'Browserele afișează avertisment; atacurile MITM devin posibile.', fix: 'Instalați un certificat valid, cu lanțul intermediar complet.' }));
    else out.push(F('tls-chain', 'tls', 'pass', 'Certificat valid și de încredere', { evidence: `Emitent: ${cert.issuer?.O ?? cert.issuer?.CN}` }));

    if (cert.valid_to) {
      const days = Math.floor((new Date(cert.valid_to) - Date.now()) / 86_400_000);
      if (days < 0) out.push(F('tls-exp', 'tls', 'critical', 'Certificat expirat', { evidence: cert.valid_to }));
      else if (days < 14) out.push(F('tls-exp', 'tls', 'high', `Certificatul expiră în ${days} zile`, { fix: 'Reînnoiți; automatizați (certbot/ACME).' }));
      else if (days < 30) out.push(F('tls-exp', 'tls', 'low', `Certificatul expiră în ${days} zile`));
      else out.push(F('tls-exp', 'tls', 'pass', `Certificat valabil încă ${days} zile`));
    }

    if (!sock.getPeerCertificate().subject) { /* nimic */ }
    else {
      const err = tls.checkServerIdentity(host, cert);
      if (err) out.push(F('tls-host', 'tls', 'high', 'Numele certificatului nu corespunde domeniului', { evidence: err.message }));
    }

    if (proto && !['TLSv1.3', 'TLSv1.2'].includes(proto))
      out.push(F('tls-proto', 'tls', 'high', `Protocol negociat vechi: ${proto}`, { fix: 'Permiteți doar TLS 1.2 și 1.3.' }));
    else out.push(F('tls-proto', 'tls', 'pass', `Protocol negociat: ${proto}`, { evidence: cipher?.name }));

    const sig = cert.sigalg ?? '';
    if (/md5|sha1/i.test(sig)) out.push(F('tls-sig', 'tls', 'high', `Semnătură slabă a certificatului (${sig})`));
  } finally { sock.destroy(); }

  // Acceptă servirea TLS 1.0/1.1?
  if (!opts.skipLegacyTls) {
    try {
      const old = await connect(host, port, { lookup, minVersion: 'TLSv1', maxVersion: 'TLSv1.1', ciphers: 'DEFAULT:@SECLEVEL=0' });
      const p = old.getProtocol(); old.destroy();
      out.push(F('tls-legacy', 'tls', 'medium', `Serverul acceptă ${p} (depășit)`, {
        risk: 'Protocoale vulnerabile (BEAST, POODLE-TLS) și interzise de PCI-DSS.', fix: 'Dezactivați TLS 1.0 și 1.1.' }));
    } catch { out.push(F('tls-legacy', 'tls', 'pass', 'TLS 1.0/1.1 nu sunt acceptate')); }
  }

  // HTTP → HTTPS
  if (!opts.skipHttpRedirect && !target.port) {
    try {
      const r = await safeFetch(`http://${host}/`, { followRedirects: false, method: 'GET', maxBytes: 1024, allowPrivate: opts.allowPrivate });
      const to = r.headers.location ?? '';
      if ([301, 302, 307, 308].includes(r.status) && to.startsWith('https://'))
        out.push(F('tls-redir', 'tls', 'pass', 'HTTP este redirecționat către HTTPS', { evidence: `${r.status} → ${to}` }));
      else out.push(F('tls-redir', 'tls', 'medium', 'HTTP nu redirecționează către HTTPS', {
        evidence: `status ${r.status}`, fix: 'Redirecționați permanent (301) tot HTTP către HTTPS.' }));
    } catch { /* port 80 închis: acceptabil */ }
  }
  return out;
}
