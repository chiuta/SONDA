// Teste ACTIVE, ne-distructive, doar după verificarea proprietății. Fără brute-force, fără exploatare,
// fără scriere de date; markeri inofensivi, GET/OPTIONS/TRACE, maximum 20 de parametri, cereri secvențiale.
import { finding as F, score } from './finding.js';
import { safeFetch } from './net.js';

const MARK = 'sonda7x1';
const REDIR_PARAMS = ['next', 'url', 'redirect', 'redirect_uri', 'return', 'returnTo', 'continue', 'dest', 'goto'];
const SQL_ERRORS = /(you have an error in your sql syntax|warning: mysqli?_|unclosed quotation mark|quoted string not properly terminated|pg_query\(\)|sqlite3?::|ORA-\d{5}|SQLSTATE\[)/i;

function discoverParams(page) {
  const found = new Map();
  const base = new URL(page.url);
  for (const m of page.body.matchAll(/href=["']([^"'#]+\?[^"']+)["']/gi)) {
    try { const u = new URL(m[1], base); if (u.origin === base.origin) for (const k of u.searchParams.keys()) found.set(`${u.pathname}|${k}`, { path: u.pathname, param: k }); } catch { /* ignoră */ }
  }
  for (const f of page.body.matchAll(/<form\b[^>]*method=["']?get["']?[^>]*>([\s\S]*?)<\/form>/gi)) {
    const action = /action=["']([^"']*)["']/i.exec(f[0])?.[1] ?? base.pathname;
    for (const i of f[1].matchAll(/<input\b[^>]*name=["']([^"']+)["']/gi)) {
      try { const u = new URL(action, base); found.set(`${u.pathname}|${i[1]}`, { path: u.pathname, param: i[1] }); } catch { /* ignoră */ }
    }
  }
  return [...found.values()].slice(0, 20);
}

export async function runActive(target, page, { allowPrivate = false, onProgress = () => {} } = {}) {
  const final = new URL(page?.url ?? target.origin); // originea de după redirecturi
  const out = [];
  // Alt host decât cel verificat: nu trimitem teste active acolo.
  if (final.hostname !== new URL(target.origin).hostname)
    return [F('act-unverified', 'active', 'info', `Teste active nerulate: adresa redirecționează spre ${final.host}, neverificat`, { fix: 'Verificați acel domeniu și scanați-l direct.' })];
  const origin = new URL(final.origin);
  let redirected = 0;
  const get = async (u, o = {}) => { const r = await safeFetch(u, { allowPrivate, maxBytes: 200_000, followRedirects: false, ...o }); if (r.status >= 300 && r.status < 400) redirected++; return r; };

  onProgress({ step: 'active-cors', message: 'CORS reflectat' });
  try {
    const r = await get(origin, { headers: { origin: 'https://sonda-evil.example' } });
    const acao = r.headers['access-control-allow-origin'];
    if (acao === 'https://sonda-evil.example') out.push(F('act-cors', 'active', /true/i.test(r.headers['access-control-allow-credentials'] ?? '') ? 'high' : 'medium',
      'CORS reflectă orice Origin', { risk: 'Site-uri terțe pot citi răspunsuri (cu credențiale dacă ACAC=true).', fix: 'Folosiți o listă de origini permise, nu reflexie dinamică.', evidence: `ACAO: ${acao}` }));
    else out.push(F('act-cors', 'active', 'pass', 'CORS nu reflectă origini arbitrare'));
  } catch { /* ignoră */ }

  onProgress({ step: 'active-methods', message: 'Metode HTTP' });
  try {
    const r = await get(origin, { method: 'TRACE' });
    if (r.status === 200 && /TRACE/i.test(r.body)) out.push(F('act-trace', 'active', 'low', 'Metoda TRACE activă', { fix: 'Dezactivați TRACE (TraceEnable off).' }));
  } catch { /* ignoră */ }

  onProgress({ step: 'active-hostinj', message: 'Host header injection' });
  try {
    const r = await get(origin, { headers: { 'x-forwarded-host': 'sonda-evil.example' } });
    const loc = r.headers.location ?? '';
    if (/sonda-evil\.example/.test(loc) || /(?:href|src|action)=["'][^"']*sonda-evil\.example/i.test(r.body))
      out.push(F('act-hostinj', 'active', 'medium', 'X-Forwarded-Host este reflectat în linkuri/redirecturi', { risk: 'Otrăvirea cache-ului și linkuri de resetare a parolei către domeniul atacatorului.', fix: 'Nu construiți URL-uri din headere de la client; configurați un host canonic.', evidence: loc || 'în corpul paginii' }));
  } catch { /* ignoră */ }

  onProgress({ step: 'active-options', message: 'Metode permise (OPTIONS)' });
  try {
    const r = await get(origin, { method: 'OPTIONS' });
    const allow = (r.headers.allow ?? '').toUpperCase().split(/\s*,\s*/);
    const risky = allow.filter((m) => ['PUT', 'DELETE', 'PATCH', 'CONNECT', 'TRACE'].includes(m));
    if (risky.length) out.push(F('act-options', 'active', 'low', `Metode HTTP riscante anunțate: ${risky.join(', ')}`, { evidence: `Allow: ${r.headers.allow}`, fix: 'Permiteți doar metodele necesare (GET, POST, HEAD).' }));
  } catch { /* ignoră */ }

  onProgress({ step: 'active-dirlist', message: 'Listare de directoare' });
  for (const d of ['/uploads/', '/images/', '/backup/', '/files/', '/static/', '/assets/']) {
    try { const r = await get(new URL(d, origin)); if (r.status === 200 && /<title>Index of \/|Directory listing for/i.test(r.body))
      out.push(F(`act-dir${d}`, 'active', 'medium', `Listare de director activă: ${d}`, { fix: 'Dezactivați autoindex / Options -Indexes.' })); } catch { /* ignoră */ }
  }

  onProgress({ step: 'active-graphql', message: 'GraphQL' });
  for (const gp of ['/graphql', '/api/graphql', '/v1/graphql', '/query']) {
    try {
      const r = await get(new URL(gp, origin), { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ query: '{__schema{queryType{name}}}' }) });
      if (r.status === 200 && /"__schema"\s*:\s*\{/.test(r.body)) { out.push(F('gql-introspection', 'active', 'medium', `Introspecție GraphQL activă la ${gp}`, { risk: 'Schema completă a API-ului este expusă atacatorilor.', fix: 'Dezactivați introspecția în producție.', evidence: gp })); break; }
    } catch { /* ignoră */ }
  }

  onProgress({ step: 'active-redirect', message: 'Open redirect' });
  for (const p of REDIR_PARAMS) {
    try {
      const u = new URL('/', origin); u.searchParams.set(p, 'https://sonda-evil.example/');
      const r = await get(u);
      if ([301, 302, 303, 307, 308].includes(r.status) && /^https?:\/\/sonda-evil\.example/i.test(r.headers.location ?? ''))
        out.push(F(`act-redir-${p}`, 'active', 'medium', `Open redirect prin parametrul „${p}"`, { risk: 'Folosit în phishing, cu domeniul dumneavoastră de încredere.', fix: 'Validați destinația față de o listă de căi/domenii permise.', evidence: u.href }));
    } catch { /* ignoră */ }
  }

  const params = discoverParams(page);
  onProgress({ step: 'active-params', message: `Parametri descoperiți: ${params.length}` });
  for (const { path, param } of params) {
    // XSS reflectat (marker inofensiv, fără script executabil)
    try {
      const u = new URL(path, origin); u.searchParams.set(param, `${MARK}"<${MARK}>`);
      const r = await get(u);
      if (r.body.includes(`<${MARK}>`)) out.push(F(`act-xss-${path}-${param}`, 'active', 'high', `Reflexie neescapată (posibil XSS) în „${param}" la ${path}`, {
        risk: 'Markerul HTML a revenit neescapat; un atacator poate injecta script.', fix: 'Escapați la ieșire în funcție de context; adăugați CSP.', evidence: u.href }));
    } catch { /* ignoră */ }
    // SQLi bazat pe eroare (un singur apostrof)
    try {
      const u = new URL(path, origin); u.searchParams.set(param, "1'");
      const r = await get(u);
      if (SQL_ERRORS.test(r.body)) out.push(F(`act-sqli-${path}-${param}`, 'active', 'critical', `Mesaj de eroare SQL provocat de „${param}" la ${path}`, {
        risk: 'Parametrul ajunge neparametrizat într-o interogare SQL.', fix: 'Folosiți interogări parametrizate/ORM; dezactivați afișarea erorilor.', evidence: u.href }));
    } catch { /* ignoră */ }
  }
  if (!out.some((f) => f.severity !== 'pass' && f.severity !== 'info') && !redirected)
    out.push(F('act-clean', 'active', 'pass', 'Testele active nu au găsit probleme'));
  return out;
}
