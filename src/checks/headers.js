import { finding as F } from '../finding.js';

export const meta = { id: 'headers', name: 'Headere HTTP și cookie-uri' };

export async function run({ page }) {
  const out = [];
  const h = page.headers;
  const https = page.url.startsWith('https:');

  // HSTS
  if (https) {
    const v = h['strict-transport-security'];
    if (!v) out.push(F('hdr-hsts', 'headers', 'medium', 'Lipsește HSTS (Strict-Transport-Security)', {
      risk: 'Un atacator din rețea poate degrada conexiunea la HTTP (SSL-stripping).',
      fix: 'Adăugați: Strict-Transport-Security: max-age=31536000; includeSubDomains' }));
    else {
      const age = Number(/max-age=(\d+)/i.exec(v)?.[1] ?? 0);
      out.push(age < 15552000
        ? F('hdr-hsts', 'headers', 'low', 'HSTS cu max-age prea mic', { evidence: v, fix: 'Folosiți cel puțin 15552000 (180 zile), ideal 31536000.' })
        : F('hdr-hsts', 'headers', 'pass', 'HSTS prezent', { evidence: v }));
    }
  }

  // CSP
  const csp = h['content-security-policy'];
  if (!csp) out.push(F('hdr-csp', 'headers', 'medium', 'Lipsește Content-Security-Policy', {
    risk: 'Nu există o a doua linie de apărare împotriva XSS și a injecției de conținut.',
    fix: "Începeți cu: Content-Security-Policy: default-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'self'" }));
  else {
    const weak = [];
    if (/script-src[^;]*'unsafe-inline'/i.test(csp) || (/default-src[^;]*'unsafe-inline'/i.test(csp) && !/script-src/i.test(csp))) weak.push("'unsafe-inline' în script-src");
    if (/'unsafe-eval'/i.test(csp)) weak.push("'unsafe-eval'");
    if (/(script|default)-src[^;]*(\s|^)\*(\s|;|$)/i.test(csp)) weak.push('wildcard * în script-src/default-src');
    out.push(weak.length
      ? F('hdr-csp', 'headers', 'low', 'CSP slabă', { detail: weak.join('; '), evidence: csp.slice(0, 300), fix: 'Eliminați directivele nesigure; folosiți nonce sau hash pentru scripturi.' })
      : F('hdr-csp', 'headers', 'pass', 'CSP prezentă', { evidence: csp.slice(0, 200) }));
  }

  // CSP: analiză avansată
  if (csp) {
    const dirs = Object.fromEntries(csp.split(';').map((d) => d.trim()).filter(Boolean).map((d) => { const [n, ...v] = d.split(/\s+/); return [n.toLowerCase(), v]; }));
    const gaps = [];
    const scriptSrc = dirs['script-src'] ?? dirs['default-src'] ?? [];
    if (!dirs['default-src'] && !dirs['script-src']) gaps.push('niciun default-src/script-src');
    if (!dirs['object-src'] && !(dirs['default-src'] ?? []).includes("'none'")) gaps.push("object-src nesetat (folosiți 'none')");
    if (!dirs['base-uri']) gaps.push('base-uri lipsă (injecție de <base>)');
    if (scriptSrc.some((x) => /^data:$/i.test(x))) gaps.push('data: permis în script-src');
    if (scriptSrc.some((x) => /^https?:$/i.test(x))) gaps.push('schemă generică (http:/https:) în script-src');
    if (scriptSrc.some((x) => /^http:\/\//i.test(x))) gaps.push('sursă http:// în script-src');
    if (scriptSrc.includes("'unsafe-inline'") && (scriptSrc.some((x) => /^'(nonce-|sha\d+-)/.test(x)) && !scriptSrc.includes("'strict-dynamic'"))) { /* nonce prezent: unsafe-inline ignorat în browsere moderne */ }
    if (gaps.length) out.push(F('hdr-csp-gaps', 'headers', 'low', 'CSP cu lacune', { detail: gaps.join('; '), evidence: csp.slice(0, 300), fix: "Adăugați object-src 'none'; base-uri 'self'; eliminați sursele generice." }));
  } else if (h['content-security-policy-report-only']) {
    out.push(F('hdr-csp-ro', 'headers', 'low', 'CSP doar în modul Report-Only (nu blochează nimic)', { evidence: h['content-security-policy-report-only'].slice(0, 200), fix: 'După validare, treceți la Content-Security-Policy.' }));
  }

  // Clickjacking
  if (!h['x-frame-options'] && !/frame-ancestors/i.test(csp ?? '')) {
    out.push(F('hdr-xfo', 'headers', 'medium', 'Protecție anti-clickjacking absentă', {
      risk: 'Pagina poate fi încorporată într-un iframe al unui site rău intenționat.',
      fix: "X-Frame-Options: DENY (sau CSP frame-ancestors 'self')." }));
  } else out.push(F('hdr-xfo', 'headers', 'pass', 'Protecție anti-clickjacking prezentă'));

  if ((h['x-content-type-options'] ?? '').toLowerCase() !== 'nosniff')
    out.push(F('hdr-xcto', 'headers', 'low', 'Lipsește X-Content-Type-Options: nosniff', {
      risk: 'Browserul poate interpreta greșit tipul conținutului (MIME sniffing).', fix: 'X-Content-Type-Options: nosniff' }));
  else out.push(F('hdr-xcto', 'headers', 'pass', 'X-Content-Type-Options corect'));

  if (!h['referrer-policy'])
    out.push(F('hdr-ref', 'headers', 'low', 'Lipsește Referrer-Policy', {
      risk: 'URL-urile complete (cu parametri) pot ajunge la site-uri terțe.', fix: 'Referrer-Policy: strict-origin-when-cross-origin' }));
  if (!h['permissions-policy'])
    out.push(F('hdr-pp', 'headers', 'info', 'Lipsește Permissions-Policy', { fix: 'Dezactivați API-urile nefolosite: Permissions-Policy: camera=(), microphone=(), geolocation=()' }));

  // Divulgare de informații
  const server = h.server ?? '';
  if (/\d+\.\d+/.test(server)) out.push(F('hdr-server', 'headers', 'low', 'Versiunea serverului este divulgată', {
    evidence: `Server: ${server}`, risk: 'Facilitează căutarea de vulnerabilități cunoscute.', fix: 'Ascundeți versiunea (ex. server_tokens off; ServerTokens Prod).' }));
  if (h['x-powered-by']) out.push(F('hdr-xpb', 'headers', 'low', 'X-Powered-By divulgă tehnologia', {
    evidence: `X-Powered-By: ${h['x-powered-by']}`, fix: 'Eliminați headerul (ex. expose_php=Off, app.disable("x-powered-by")).' }));

  // CORS
  if (h['access-control-allow-origin'] === '*' && /true/i.test(h['access-control-allow-credentials'] ?? ''))
    out.push(F('hdr-cors', 'headers', 'high', 'CORS permisiv cu credențiale', {
      evidence: 'ACAO: * + ACAC: true', risk: 'Origini arbitrare pot citi răspunsuri autentificate.', fix: 'Specificați origini explicite; nu combinați * cu credențiale.' }));

  // Cookie-uri
  const cookies = h['set-cookie'] ?? [];
  for (const c of cookies) {
    const name = c.split('=')[0].trim();
    const flags = [];
    if (https && !/;\s*secure/i.test(c)) flags.push('Secure');
    if (!/;\s*httponly/i.test(c)) flags.push('HttpOnly');
    if (!/;\s*samesite=/i.test(c)) flags.push('SameSite');
    const sessionLike = /sess|auth|token|sid|login|jwt/i.test(name);
    if (flags.length) out.push(F(`cookie-${name}`, 'cookies', sessionLike && flags.includes('HttpOnly') ? 'medium' : 'low',
      `Cookie „${name}" fără: ${flags.join(', ')}`, {
        risk: 'Cookie-ul poate fi interceptat, citit din JavaScript sau trimis în cereri cross-site.',
        fix: 'Set-Cookie: ...; Secure; HttpOnly; SameSite=Lax' }));
    else out.push(F(`cookie-${name}`, 'cookies', 'pass', `Cookie „${name}" configurat corect`));
  }

  // Cache: răspuns cu cookie de sesiune dar fără politici de cache
  const cc = (h['cache-control'] ?? '').toLowerCase();
  if (cookies.length && !/no-store|private/.test(cc) && /public|max-age=([1-9]\d{2,})/.test(cc))
    out.push(F('cache-cookie', 'cookies', 'medium', 'Pagină cu Set-Cookie care poate fi memorată în cache partajat', {
      evidence: `Cache-Control: ${h['cache-control']}`, risk: 'Un CDN/proxy poate servi cookie-ul sau conținutul personalizat altor utilizatori.', fix: 'Cache-Control: private, no-store pentru răspunsurile cu sesiune.' }));
  if (cookies.length && !h['cache-control'] && !h.expires)
    out.push(F('cache-none', 'cookies', 'info', 'Răspuns cu Set-Cookie fără Cache-Control', { fix: 'Setați explicit Cache-Control (private/no-store pentru pagini autentificate).' }));

  // Cookie-uri: prefixe, Domain larg, expirare lungă, JWT accesibil din JS
  for (const c of cookies) {
    const name = c.split('=')[0].trim(); const val = c.slice(name.length + 1).split(';')[0];
    const sess = /sess|auth|token|sid|login|jwt/i.test(name);
    if (https && sess && !/^__(Host|Secure)-/.test(name))
      out.push(F(`cookie-prefix-${name}`, 'cookies', 'info', `Cookie de sesiune „${name}" fără prefix __Host-/__Secure-`, { fix: 'Redenumiți în __Host-<nume> (cere Secure, Path=/, fără Domain).' }));
    const dom = /;\s*domain=\.?([^;]+)/i.exec(c)?.[1];
    if (dom && sess) out.push(F(`cookie-domain-${name}`, 'cookies', 'low', `Cookie „${name}" partajat cu toate subdomeniile (Domain=${dom})`, { risk: 'Un subdomeniu compromis poate citi sau suprascrie sesiunea.', fix: 'Omiteți atributul Domain.' }));
    const maxAge = Number(/;\s*max-age=(\d+)/i.exec(c)?.[1] ?? 0);
    if (sess && maxAge > 60 * 86400) out.push(F(`cookie-life-${name}`, 'cookies', 'low', `Cookie de sesiune „${name}" valabil ${Math.round(maxAge / 86400)} zile`, { fix: 'Reduceți durata sesiunii; folosiți reînnoire (refresh) controlată.' }));
    if (/^eyJ[\w-]+\.[\w-]+\.[\w-]*$/.test(val) && !/;\s*httponly/i.test(c))
      out.push(F(`cookie-jwt-${name}`, 'cookies', 'medium', `JWT în cookie „${name}" accesibil din JavaScript`, { risk: 'Un XSS poate fura tokenul.', fix: 'Adăugați HttpOnly; Secure; SameSite.' }));
  }
  return out;
}
