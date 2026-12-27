import { finding as F } from '../finding.js';
import { safeFetch } from '../net.js';

export const meta = { id: 'exposed', name: 'Fișiere și căi sensibile expuse' };

// Listă FIXĂ (fără brute-force). `sig` validează conținutul ca să evităm fals-pozitivele din „soft 404".
const PATHS = [
  { p: '/.env', sev: 'critical', name: 'Fișier .env (secrete de aplicație)', sig: /^[A-Z][A-Z0-9_]{2,}\s*=/m },
  { p: '/.git/HEAD', sev: 'critical', name: 'Depozit .git expus', sig: /^ref:\s*refs\//m },
  { p: '/.git/config', sev: 'critical', name: 'Configurație .git expusă', sig: /\[core\]/ },
  { p: '/.svn/entries', sev: 'high', name: 'Depozit .svn expus', sig: /^\d+\s*$|dir\n/m },
  { p: '/.hg/hgrc', sev: 'high', name: 'Depozit Mercurial expus', sig: /\[paths\]/ },
  { p: '/wp-config.php.bak', sev: 'critical', name: 'Backup wp-config', sig: /DB_PASSWORD|DB_NAME/ },
  { p: '/wp-config.php~', sev: 'critical', name: 'Backup wp-config', sig: /DB_PASSWORD|DB_NAME/ },
  { p: '/config.php.bak', sev: 'high', name: 'Backup configurație PHP', sig: /<\?php|password/i },
  { p: '/phpinfo.php', sev: 'high', name: 'phpinfo() expus', sig: /PHP Version|phpinfo\(\)/i },
  { p: '/info.php', sev: 'high', name: 'phpinfo() expus', sig: /PHP Version|phpinfo\(\)/i },
  { p: '/server-status', sev: 'medium', name: 'Apache server-status expus', sig: /Apache Server Status/i },
  { p: '/server-info', sev: 'medium', name: 'Apache server-info expus', sig: /Apache Server Information/i },
  { p: '/.DS_Store', sev: 'low', name: 'Fișier .DS_Store', sig: /Bud1/ },
  { p: '/.htpasswd', sev: 'high', name: '.htpasswd expus', sig: /^[\w.-]+:\$?(apr1|2y|\{SHA\}|[\w./]{13})/m },
  { p: '/id_rsa', sev: 'critical', name: 'Cheie privată SSH', sig: /BEGIN (RSA |OPENSSH )?PRIVATE KEY/ },
  { p: '/.aws/credentials', sev: 'critical', name: 'Credențiale AWS', sig: /aws_access_key_id/i },
  { p: '/.npmrc', sev: 'high', name: '.npmrc (poate conține token)', sig: /_authToken|registry=/ },
  { p: '/docker-compose.yml', sev: 'medium', name: 'docker-compose.yml expus', sig: /^\s*services:/m },
  { p: '/Dockerfile', sev: 'low', name: 'Dockerfile expus', sig: /^FROM\s+\S+/m },
  { p: '/composer.lock', sev: 'low', name: 'composer.lock expus (versiuni dependențe)', sig: /"packages"\s*:/ },
  { p: '/package.json', sev: 'info', name: 'package.json expus', sig: /"(name|dependencies)"\s*:/ },
  { p: '/backup.sql', sev: 'critical', name: 'Dump SQL expus', sig: /CREATE TABLE|INSERT INTO|-- MySQL dump/i },
  { p: '/dump.sql', sev: 'critical', name: 'Dump SQL expus', sig: /CREATE TABLE|INSERT INTO|-- MySQL dump/i },
  { p: '/database.sql', sev: 'critical', name: 'Dump SQL expus', sig: /CREATE TABLE|INSERT INTO|-- MySQL dump/i },
  { p: '/debug', sev: 'medium', name: 'Pagină de depanare', sig: /stack trace|debug mode|traceback/i },
  { p: '/actuator/env', sev: 'high', name: 'Spring Actuator /env expus', sig: /propertySources|activeProfiles/ },
  { p: '/actuator/heapdump', sev: 'critical', name: 'Spring Actuator heapdump expus', sig: /JAVA PROFILE|HPROF/ },
  { p: '/.well-known/security.txt', sev: 'pass', name: 'security.txt', sig: /Contact:/i, good: true },
  { p: '/robots.txt', sev: 'pass', name: 'robots.txt', sig: /(user-agent|sitemap)/i, good: true, silent: true },
];

const FIXES = {
  critical: 'Eliminați fișierul din rădăcina web ACUM și rotiți toate secretele conținute. Blocați din server (deny all pentru fișiere punct).',
  high: 'Eliminați sau blocați accesul public; verificați logurile pentru accesări anterioare.',
  medium: 'Restricționați accesul (IP allowlist sau autentificare) sau dezactivați funcția.',
  low: 'Eliminați fișierul din producție.', info: 'Verificați dacă expunerea este intenționată.',
};

export async function run({ target, page, opts }) {
  const base = new URL(new URL(page?.url ?? target.origin).origin); // originea de după redirecturi
  let redirected = 0;
  const out = [];

  // Baseline „soft 404": o cale aleatoare
  let baseline = null;
  try {
    const rnd = await safeFetch(new URL(`/sonda-${Math.random().toString(36).slice(2)}`, base), { allowPrivate: opts.allowPrivate, maxBytes: 4096 });
    baseline = { status: rnd.status, body: rnd.body };
  } catch { /* continuăm */ }

  const queue = [...PATHS];
  const worker = async () => {
    while (queue.length) {
      const item = queue.shift();
      try {
        const r = await safeFetch(new URL(item.p, base), { allowPrivate: opts.allowPrivate, maxBytes: 16384, followRedirects: false });
        if (r.status >= 300 && r.status < 400 && !item.good) redirected++;
        if (r.status !== 200) continue;
        if (baseline && baseline.status === 200 && r.body === baseline.body) continue; // soft-404 (aceeași pagină ca pentru o cale inexistentă)
        if (!item.sig.test(r.body)) continue;
        if (item.good) {
          if (!item.silent) out.push(F('exp-sectxt', 'exposed', 'pass', 'security.txt prezent'));
          continue;
        }
        out.push(F(`exp-${item.p}`, 'exposed', item.sev, `${item.name}: ${item.p}`, {
          risk: 'Informații sensibile pot fi descărcate de oricine.', fix: FIXES[item.sev],
          evidence: `HTTP 200 la ${item.p} (conținut validat prin semnătură; valorile NU sunt stocate)` }));
      } catch { /* ignorăm erori de rețea per cale */ }
    }
  };
  await Promise.all(Array.from({ length: 6 }, worker));

  if (!out.some((f) => f.id === 'exp-sectxt')) out.push(F('exp-sectxt', 'exposed', 'info', 'Lipsește /.well-known/security.txt', {
    fix: 'Publicați un security.txt (RFC 9116) cu Contact: și Expires:.' }));
  if (!out.some((f) => f.severity !== 'pass' && f.severity !== 'info' && f.id.startsWith('exp-/')) && !redirected)
    out.push(F('exp-clean', 'exposed', 'pass', 'Nicio cale sensibilă din lista verificată nu este expusă'));
  return out;
}
