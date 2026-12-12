import { finding as F } from '../finding.js';
import { safeFetch } from '../net.js';
import { analyze } from './jslibs.js';

export const meta = { id: 'content', name: 'Conținut: mixed content, JS, chei expuse, tehnologii' };

export { cmpVer } from './jslibs.js';

// Tipare de secrete (doar prefixe cu structură clară, ca să reducem fals-pozitivele)
const SECRETS = [
  { name: 'Cheie OpenAI', re: /\bsk-(?:proj-)?[A-Za-z0-9_-]{32,}\b/, sev: 'critical' },
  { name: 'Cheie Anthropic', re: /\bsk-ant-[A-Za-z0-9_-]{32,}\b/, sev: 'critical' },
  { name: 'Cheie Google API', re: /\bAIza[0-9A-Za-z_-]{35}\b/, sev: 'high' },
  { name: 'ID cheie acces AWS', re: /\bAKIA[0-9A-Z]{16}\b/, sev: 'critical' },
  { name: 'Token GitHub', re: /\bgh[pousr]_[A-Za-z0-9]{36,}\b/, sev: 'critical' },
  { name: 'Token Slack', re: /\bxox[baprs]-[A-Za-z0-9-]{10,}\b/, sev: 'high' },
  { name: 'Cheie Stripe secretă', re: /\b(?:sk|rk)_live_[0-9A-Za-z]{20,}\b/, sev: 'critical' },
  { name: 'Cheie privată', re: /-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----/, sev: 'critical' },
];

const mask = (s) => (s.length > 10 ? `${s.slice(0, 6)}…${s.slice(-2)}` : '***');

export async function run({ target, page, opts }) {
  const out = [];
  const html = page.body;
  const https = page.url.startsWith('https:');

  // Mixed content
  if (https) {
    const mixed = [...html.matchAll(/\b(?:src|href|action|data-src)=["'](http:\/\/[^"']+)["']/gi)].map((m) => m[1]);
    const active = mixed.filter((u) => /\.(js|css)(\?|$)/i.test(u) || /<(script|iframe)[^>]+/i.test(html));
    if (mixed.length) out.push(F('mixed', 'content', active.length ? 'medium' : 'low', `Mixed content: ${mixed.length} resurse HTTP pe pagină HTTPS`, {
      evidence: mixed.slice(0, 5).join('\n'), risk: 'Resursele necriptate pot fi modificate în tranzit; browserele le blochează.', fix: 'Folosiți URL-uri https:// sau relative.' }));
    else out.push(F('mixed', 'content', 'pass', 'Fără mixed content în pagina principală'));
  }

  // Scripturi: SRI + biblioteci vechi
  const scripts = [...html.matchAll(/<script\b[^>]*\bsrc=["']([^"']+)["'][^>]*>/gi)].map((m) => ({ tag: m[0], src: m[1] }));
  for (const u of page.extraScripts ?? []) if (!scripts.some((x) => x.src === u)) scripts.push({ tag: '<dinamic integrity>', src: u });
  const noSri = [];
  for (const { tag, src } of scripts) {
    let u; try { u = new URL(src, page.url); } catch { continue; }
    if (u.origin !== new URL(page.url).origin && !/\bintegrity=/i.test(tag)) noSri.push(u.href);
  }
  if (noSri.length) out.push(F('sri', 'content', 'low', `${noSri.length} scripturi externe fără Subresource Integrity`, {
    evidence: noSri.slice(0, 4).join('\n'), risk: 'Compromiterea CDN-ului ar executa cod străin pe site-ul dumneavoastră.', fix: 'Adăugați integrity="sha384-…" crossorigin="anonymous".' }));

  // Chei expuse în HTML + scripturile same-origin (max 8)
  const texts = [{ where: page.url, text: html }];
  const same = scripts.map((s) => { try { return new URL(s.src, page.url); } catch { return null; } })
    .filter((u) => u && u.origin === new URL(page.url).origin).slice(0, 8);
  if (!opts.light) await Promise.all(same.map(async (u) => {
    try { const r = await safeFetch(u, { allowPrivate: opts.allowPrivate, maxBytes: 1_500_000 }); if (r.status === 200) texts.push({ where: u.href, text: r.body }); } catch { /* ignoră */ }
  }));
  const srcList = scripts.map((x) => { try { return new URL(x.src, page.url); } catch { return null; } }).filter(Boolean)
    .map((u) => ({ url: u.href, text: texts.find((t) => t.where === u.href)?.text }));
  const libFindings = await analyze(srcList, { osv: opts.osv ?? process.env.SONDA_OSV === '1', osvEndpoint: opts.osvEndpoint, allowPrivate: opts.allowPrivate });
  out.push(...libFindings);
  if (!libFindings.length && scripts.length) out.push(F('js-ok', 'content', 'pass', 'Nicio bibliotecă JS cunoscută ca vulnerabilă detectată'));
  let leaked = false;
  for (const { where, text } of texts) {
    for (const s of SECRETS) {
      const m = s.re.exec(text);
      if (m) { leaked = true; out.push(F(`secret-${s.name}`, 'content', s.sev, `${s.name} expusă în cod public`, {
        evidence: `${where}\n${mask(m[0])}`, risk: 'Oricine poate extrage cheia și o poate folosi pe cheltuiala dumneavoastră.',
        fix: 'Revocați cheia imediat, generați alta și mutați apelurile pe server (proxy).' })); }
    }
  }
  if (!leaked && !opts.light) out.push(F('secret-none', 'content', 'pass', 'Nicio cheie API cunoscută expusă în pagină/scripturi'));

  // Tehnologii + WordPress
  const tech = new Set();
  const gen = /<meta[^>]+name=["']generator["'][^>]+content=["']([^"']+)/i.exec(html)?.[1];
  if (gen) tech.add(gen);
  if (/wp-content|wp-includes/i.test(html)) tech.add('WordPress');
  if (/\/_next\//.test(html)) tech.add('Next.js');
  if (/cdn\.shopify\.com/.test(html)) tech.add('Shopify');
  if (page.headers.server) tech.add(page.headers.server);
  if (page.headers['x-powered-by']) tech.add(page.headers['x-powered-by']);
  if (page.headers['cf-ray']) tech.add('Cloudflare');
  const uniq = [...new Map([...tech].map((t) => [t.toLowerCase(), t])).values()];
  if (uniq.length) out.push(F('tech', 'content', 'info', `Tehnologii detectate: ${uniq.join(', ')}`));

  if (!opts.light && (tech.has('WordPress') || /^WordPress/i.test(gen ?? ''))) {
    const ver = /WordPress\s+(\d+\.\d+(?:\.\d+)?)/i.exec(gen ?? '')?.[1];
    if (ver) out.push(F('wp-ver', 'wordpress', 'low', `Versiunea WordPress este vizibilă (${ver})`, { fix: 'Eliminați meta generator (remove_action("wp_head","wp_generator")).' }));
    const probes = [
      ['/xmlrpc.php', (r) => r.status === 405 || /XML-RPC server accepts POST/i.test(r.body), 'low', 'xmlrpc.php activ', 'Folosit pentru brute-force amplificat și DDoS pingback.', 'Dezactivați xmlrpc dacă nu e necesar.'],
      ['/wp-json/wp/v2/users', (r) => r.status === 200 && /"slug"\s*:/.test(r.body), 'medium', 'Enumerarea utilizatorilor prin REST API', 'Numele de utilizator pot fi colectate pentru atacuri de parole.', 'Restricționați /wp/v2/users pentru vizitatori neautentificați.'],
      ['/wp-content/debug.log', (r) => r.status === 200 && /PHP (Warning|Notice|Fatal)/.test(r.body), 'high', 'debug.log expus', 'Jurnalul poate conține căi și date sensibile.', 'Ștergeți fișierul și setați WP_DEBUG_LOG=false.'],
      ['/readme.html', (r) => r.status === 200 && /WordPress/i.test(r.body), 'info', 'readme.html divulgă versiunea', '', 'Ștergeți readme.html.'],
    ];
    await Promise.all(probes.map(async ([p, test, sev, title, risk, fix]) => {
      try { const r = await safeFetch(new URL(p, page.url), { allowPrivate: opts.allowPrivate, maxBytes: 20000, followRedirects: false }); if (test(r)) out.push(F(`wp${p}`, 'wordpress', sev, title, { risk, fix, evidence: p })); } catch { /* ignoră */ }
    }));
  }
  return out;
}
