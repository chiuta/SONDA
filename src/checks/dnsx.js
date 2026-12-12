import dns from 'node:dns/promises';
import { finding as F } from '../finding.js';
import { safeFetch } from '../net.js';
import { registrable } from './email.js';

export const meta = { id: 'dnsx', name: 'DNS: CNAME agățat (risc de subdomain takeover)' };

// Furnizori la care un CNAME orfan poate fi revendicat de altcineva (listă conservatoare).
// body = amprenta paginii „resursă nerevendicată”; nxdomain = CNAME către nume inexistent e suficient.
const PROVIDERS = [
  { name: 'GitHub Pages', re: /\.github\.io$/i, body: /There isn't a GitHub Pages site here/i },
  { name: 'Amazon S3 (website)', re: /\.s3[.-][a-z0-9.-]*amazonaws\.com$/i, body: /NoSuchBucket|The specified bucket does not exist/i },
  { name: 'Heroku', re: /\.herokuapp\.com$|\.herokudns\.com$/i, body: /No such app/i },
  { name: 'Azure App Service', re: /\.azurewebsites\.net$/i, nxdomain: true },
  { name: 'Azure CloudApp/Traffic Manager', re: /\.(cloudapp\.(net|azure\.com)|trafficmanager\.net|blob\.core\.windows\.net)$/i, nxdomain: true },
  { name: 'Fastly', re: /\.fastly\.net$/i, body: /Fastly error: unknown domain/i },
  { name: 'Shopify', re: /\.myshopify\.com$/i, body: /Sorry, this shop is currently unavailable/i },
  { name: 'Netlify', re: /\.netlify\.(app|com)$/i, body: /Not Found - Request ID/i },
  { name: 'Surge', re: /\.surge\.sh$/i, body: /project not found/i },
  { name: 'Read the Docs', re: /\.readthedocs\.io$/i, body: /unknown to Read the Docs/i },
];
const gone = (e) => ['ENOTFOUND', 'ENODATA'].includes(e?.code) || e?.code === 'NXDOMAIN';

export async function run({ target, opts }) {
  if (opts.skipDns || opts.light) return [];
  const R = opts.resolver ?? dns;
  const reg = registrable(target.hostname);
  const hosts = [...new Set([target.hostname, `www.${reg}`])];
  const out = []; let checked = 0;
  for (const host of hosts) {
    let cur = host, chain = [];
    for (let i = 0; i < 6; i++) { // urmărește lanțul CNAME
      let c; try { c = await R.resolveCname(cur); } catch { break; }
      if (!c?.length) break; cur = c[0].replace(/\.$/, ''); chain.push(cur);
    }
    if (!chain.length) continue;
    checked++;
    const prov = PROVIDERS.find((p) => chain.some((n) => p.re.test(n)));
    if (!prov) continue;
    let resolves = true;
    try { await R.resolve4(cur); } catch (e) { if (gone(e)) { try { await R.resolve6(cur); } catch (e6) { if (gone(e6)) resolves = false; } } }
    let claimable = !resolves && true, why = 'ținta CNAME nu se rezolvă';
    if (resolves && prov.body && !opts.noProbe) {
      try { const r = await safeFetch(`http://${host}/`, { allowPrivate: opts.allowPrivate, maxBytes: 8192, timeoutMs: 6000 }); if (prov.body.test(r.body)) { claimable = true; why = 'pagina furnizorului indică resursă nerevendicată'; } } catch { /* ignoră */ }
    }
    if (claimable) out.push(F('dns-dangling', 'dns', 'high', `CNAME agățat către ${prov.name}: ${host}`, { evidence: `${host} → ${chain.join(' → ')} (${why})`, risk: 'Oricine poate revendica resursa la furnizor și servi conținut pe domeniul dumneavoastră (phishing, furt de cookie-uri de sesiune).', fix: 'Ștergeți înregistrarea CNAME dacă resursa nu mai este folosită sau recreați resursa la furnizor.' }));
  }
  if (checked && !out.length) out.push(F('dns-dangling-ok', 'dns', 'pass', 'Niciun CNAME agățat către furnizori cunoscuți'));
  return out;
}
