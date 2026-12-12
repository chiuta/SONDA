// Traduceri: EN în cod; HU/DE/FR în src/lang/*.json (format: ui, ids, exp, secret, js, cookie).
// Constatările fără traducere rămân în română (fallback). Adăugați o limbă = un fișier JSON nou.
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const dir = path.join(path.dirname(fileURLToPath(import.meta.url)), 'lang');
export const EN = {
  ui: { report: 'SONDA report', title: 'Security report', score: 'Score', risk: 'Risk', fix: 'Fix', pages: 'Pages', ok: 'OK',
    sev: { critical: 'Critical', high: 'High', medium: 'Medium', low: 'Low', info: 'Info', pass: 'Pass' } },
  ids: {
    'hdr-hsts': ['HSTS (Strict-Transport-Security)', 'Add: Strict-Transport-Security: max-age=31536000; includeSubDomains'],
    'hdr-csp': ['Content-Security-Policy', "Start with: Content-Security-Policy: default-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'self'"],
    'hdr-xfo': ['Clickjacking protection', "X-Frame-Options: DENY (or CSP frame-ancestors 'self')."],
    'hdr-xcto': ['X-Content-Type-Options: nosniff', 'X-Content-Type-Options: nosniff'],
    'hdr-ref': ['Referrer-Policy missing', 'Referrer-Policy: strict-origin-when-cross-origin'],
    'hdr-pp': ['Permissions-Policy missing', 'Disable unused APIs: Permissions-Policy: camera=(), microphone=(), geolocation=()'],
    'hdr-server': ['Server version disclosed', 'Hide the version (server_tokens off; ServerTokens Prod).'],
    'hdr-xpb': ['X-Powered-By discloses technology', 'Remove the header.'],
    'hdr-cors': ['Permissive CORS with credentials', 'Use explicit origins; never combine * with credentials.'],
    'tls-none': ['Site served over HTTP (no TLS)', 'Enable HTTPS and redirect all traffic.'],
    'tls-chain': ['Certificate chain', 'Install a valid certificate with the full intermediate chain.'],
    'tls-exp': ['Certificate expiry', 'Renew and automate (certbot/ACME).'],
    'tls-host': ['Certificate name does not match domain', ''],
    'tls-proto': ['Negotiated TLS protocol', 'Allow only TLS 1.2 and 1.3.'],
    'tls-legacy': ['Legacy TLS 1.0/1.1', 'Disable TLS 1.0 and 1.1.'],
    'tls-redir': ['HTTP to HTTPS redirect', 'Permanently (301) redirect all HTTP to HTTPS.'],
    'mail-spf': ['SPF record', 'Publish v=spf1 include:<provider> -all'],
    'mail-dmarc': ['DMARC record', 'Publish _dmarc TXT: v=DMARC1; p=quarantine; rua=mailto:...'],
    'mail-dkim': ['DKIM', 'Enable DKIM signing at your mail provider.'],
    'mail-mtasts': ['MTA-STS not configured', ''],
    'mixed': ['Mixed content', 'Use https:// or relative URLs.'],
    'sri': ['External scripts without Subresource Integrity', 'Add integrity="sha384-…" crossorigin="anonymous".'],
    'secret-none': ['No known API key exposed', ''],
    'exp-sectxt': ['security.txt', 'Publish /.well-known/security.txt (RFC 9116).'],
    'exp-clean': ['No sensitive path from the checked list is exposed', ''],
    'dns-caa': ['DNS CAA record', 'Publish CAA: 0 issue "letsencrypt.org" (or your CA).'],
    'form-pwd-http': ['Password form sent over HTTP', 'Serve the page and form action over HTTPS only.'],
    'form-csrf': ['POST form without visible CSRF token or SameSite cookie', 'Add a per-session CSRF token and SameSite=Lax/Strict.'],
    'act-cors': ['CORS reflects arbitrary Origin', 'Use an allowlist of origins.'],
    'act-clean': ['Active tests found no issues', ''],
    'gql-introspection': ['GraphQL introspection enabled', 'Disable introspection in production.'],
    'hdr-csp-gaps': ['CSP has gaps', "Add object-src 'none'; base-uri 'self'; remove generic sources."],
    'hdr-csp-ro': ['CSP only in Report-Only mode (blocks nothing)', 'After validation, switch to Content-Security-Policy.'],
    'cache-cookie': ['Page with Set-Cookie may be stored in a shared cache', 'Cache-Control: private, no-store for session responses.'],
    'cache-none': ['Set-Cookie response without Cache-Control', 'Set Cache-Control explicitly (private/no-store for authenticated pages).'],
    'sectxt-exp': ['security.txt expired or missing Expires', 'Update the Expires field (RFC 9116).'],
    'http-redirect': ['HTTP redirects to HTTPS', ''],
    'http-no-redirect': ['HTTP version does not redirect to HTTPS', '301 redirect from HTTP to HTTPS plus HSTS.'],
    'html-comment-leak': ['HTML comments with sensitive information', 'Strip comments from production builds.'],
    'sourcemap-exposed': ['Public JavaScript source maps', 'Do not publish .map files in production or restrict access.'],
    'dns-dangling': ['Dangling CNAME (subdomain takeover risk)', 'Delete the CNAME if the resource is unused or recreate it at the provider.'],
    'dns-dangling-ok': ['No dangling CNAME to known providers', ''],
    'hdr-coop': ['Cross-Origin-Opener-Policy missing', 'Cross-Origin-Opener-Policy: same-origin (check popup sign-ins first).'],
    'hdr-corp': ['Cross-Origin-Resource-Policy missing', 'Cross-Origin-Resource-Policy: same-site (or same-origin) for resources third parties must not embed.'],
    'hdr-hsts-preload': ['HSTS does not meet HSTS preload requirements', 'max-age>=31536000; includeSubDomains; preload — then submit at hstspreload.org (only if ALL subdomains use HTTPS).'],
    'hdr-deprecated': ['Deprecated headers', 'Remove these headers.'],
    'hdr-tech': ['Headers disclosing technology/version', 'Remove the headers in the web server/application.'],
    'hdr-csp-nonce-reuse': ['CSP nonce is identical across requests (static)', 'Generate a fresh cryptographic nonce (>=128 bits) for every HTML response; never cache it.'],
    'tp-dead-domain': ['Resource loaded from a domain that does not resolve', 'Remove the reference or move the resource to a domain you control.'],
    'tp-cert-expired': ['Expired certificate on third-party host', 'Contact the provider or replace the resource.'],
    'tp-cert-soon': ['Third-party host certificate expires soon', 'Monitor or replace the dependency.'],
    'tp-ok': ['Third-party resources checked: domains exist, certificates valid', ''],
    'render-ws-insecure': ['Unencrypted WebSocket (ws://) on an HTTPS page', 'Use wss://.'],
    'render-ws': ['WebSocket endpoints attempted by the page', 'Add them to the security inventory: handshake authentication, Origin check, rate limiting. (The scanner never connects to WebSockets.)'],
    'render-3p-cookies': ['Third-party cookies set on load', 'Remove trackers or ask for consent before loading.'],
    'render-cookie-insecure': ['First-party cookies without Secure on an HTTPS site', 'Add the Secure attribute.'],
    'robots-leak': ['robots.txt reveals sensitive paths', 'Protect paths with authentication, not obscurity.'],
    'redir-chain': ['Long redirect chain', ''], 'redir-downgrade': ['Redirect from HTTPS to HTTP', 'Keep HTTPS along the whole chain.'],
    'act-hostinj': ['X-Forwarded-Host reflected in links/redirects', 'Do not build URLs from client headers; configure a canonical host.'],
    'act-options': ['Risky HTTP methods advertised', 'Allow only the methods you need (GET, POST, HEAD).'],
    'render-thirdparty': ['Third-party domains contacted on load', 'Self-host resources or drop trackers you do not need.'],
    'render-api': ['API endpoints called from the page', 'Include them in your security inventory and active tests.'],
    'render-blocked': ['Pages try to reach private/internal addresses', ''],
    'render-console': ['JavaScript console errors', ''], 'render-info': ['Pages rendered with JavaScript', ''],
  },
  exp: ['Exposed sensitive file: {0}', 'Remove it from the web root and rotate any secrets it contained.'],
  secret: ['{0} exposed in public code', 'Revoke the key now and move calls server-side.'],
  js: ['Outdated library: {0}', 'Update to a supported version.'],
  cookie: ['Cookie "{0}" flags', 'Set-Cookie: ...; Secure; HttpOnly; SameSite=Lax'],
};
const RO_UI = { report: 'Raport SONDA', title: 'Raport de securitate', score: 'Scor', risk: 'Risc', fix: 'Remediere', pages: 'Pagini', ok: 'OK',
  sev: { critical: 'Critic', high: 'Ridicat', medium: 'Mediu', low: 'Scăzut', info: 'Info', pass: 'Reușit' } };

export const LANGS = ['ro', 'en', ...fs.readdirSync(dir).filter((f) => f.endsWith('.json')).map((f) => f.slice(0, -5))];
const cache = { en: EN };
const pack = (l) => (cache[l] ??= LANGS.includes(l) && l !== 'ro' ? JSON.parse(fs.readFileSync(path.join(dir, `${l}.json`), 'utf8')) : null);
export const normLang = (l) => (LANGS.includes(l) ? l : 'ro');
export const ui = (l) => (l === 'ro' ? RO_UI : { ...RO_UI, ...pack(l)?.ui, sev: { ...RO_UI.sev, ...pack(l)?.ui?.sev } });
const fmt = (s, v) => s.replace('{0}', v);

export function translate(findings, lang) {
  const P = lang === 'ro' ? null : pack(lang);
  if (!P) return findings;
  return findings.map((f) => {
    const t = P.ids[f.id] ?? EN.ids[f.id]; // titlu lipsă în limba cerută → engleză (nu română)
    if (t) return { ...f, title: f.severity === 'pass' ? `${t[0]}: ${P.ui.ok}` : t[0], fix: t[1] || f.fix };
    if (f.id.startsWith('exp-/')) return { ...f, title: fmt(P.exp[0], f.id.slice(4)), fix: P.exp[1] };
    if (f.id.startsWith('secret-')) return { ...f, title: fmt(P.secret[0], f.id.slice(7)), fix: P.secret[1] };
    if (f.id.startsWith('js-')) return { ...f, title: fmt(P.js[0], f.id.slice(3)), fix: P.js[1] };
    {
      const m = /^cookie-(prefix|domain|life|jwt)-(.+)$/.exec(f.id);
      if (m) return { ...f, title: { prefix: `Session cookie "${m[2]}" without __Host-/__Secure- prefix`, domain: `Cookie "${m[2]}" shared with all subdomains`, life: `Session cookie "${m[2]}" has a very long lifetime`, jwt: `JWT in cookie "${m[2]}" readable from JavaScript` }[m[1]], fix: { prefix: 'Rename to __Host-<name>.', domain: 'Omit the Domain attribute.', life: 'Shorten the session lifetime.', jwt: 'Add HttpOnly; Secure; SameSite.' }[m[1]] };
    }
    if (/^cookie-(?!prefix-|domain-|life-|jwt-)/.test(f.id)) return { ...f, title: fmt(P.cookie[0], f.id.slice(7)), fix: P.cookie[1] };
    return f;
  });
}
