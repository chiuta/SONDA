// Client SMTP minimal, fără dependențe: STARTTLS/TLS implicit, AUTH PLAIN/LOGIN, UTF-8.
// Configurare: SONDA_SMTP_URL=smtp://user:parola@gazda:587 (STARTTLS) sau smtps://user:parola@gazda:465; SONDA_MAIL_FROM=sonda@exemplu.ro
import net from 'node:net';
import tls from 'node:tls';
import os from 'node:os';

export const isEmail = (s) => typeof s === 'string' && s.length <= 254 && /^[^\s@<>()",;:\\]+@[^\s@<>()",;:\\]+\.[^\s@<>()",;:\\]{2,}$/.test(s);
const clean = (s) => String(s).replace(/[\r\n]+/g, ' ').trim(); // anti injectare de headere
const b64 = (s) => Buffer.from(s, 'utf8').toString('base64');
const wrap = (s) => s.replace(/(.{76})/g, '$1\r\n');

export function buildMessage({ from, to, subject, text, date = new Date(), id }) {
  const mid = id ?? `${Date.now().toString(36)}.${Math.random().toString(36).slice(2)}@${clean(from).split('@')[1] ?? 'sonda'}`;
  return [`From: ${clean(from)}`, `To: ${clean(to)}`, `Subject: =?UTF-8?B?${b64(clean(subject))}?=`, `Date: ${date.toUTCString()}`, `Message-ID: <${mid}>`,
    'MIME-Version: 1.0', 'Content-Type: text/plain; charset=UTF-8', 'Content-Transfer-Encoding: base64', '', wrap(b64(text))].join('\r\n');
}

export function parseSmtpUrl(u) {
  const x = new URL(u); if (!/^smtps?:$/.test(x.protocol)) throw new Error('SONDA_SMTP_URL trebuie să înceapă cu smtp:// sau smtps://');
  const secure = x.protocol === 'smtps:';
  return { host: x.hostname, port: Number(x.port) || (secure ? 465 : 587), secure, user: decodeURIComponent(x.username), pass: decodeURIComponent(x.password) };
}

// Citește răspunsuri SMTP (linii "250-..." / "250 ...") peste un socket
function reader(sock) {
  let buf = ''; const waiters = [];
  const flush = () => { for (;;) { const m = /^(\d{3})([ -])[^\n]*\n/m.exec(buf); if (!m) return; // caută un răspuns complet (ultima linie cu spațiu)
    const lines = buf.split('\n'); let end = -1; for (let i = 0; i < lines.length - 1; i++) if (/^\d{3} /.test(lines[i])) { end = i; break; }
    if (end < 0) return; const resp = lines.slice(0, end + 1).join('\n'); buf = lines.slice(end + 1).join('\n');
    const w = waiters.shift(); if (!w) return; w.resolve({ code: Number(resp.slice(0, 3)), text: resp }); } };
  sock.on('data', (d) => { buf += d.toString('utf8'); flush(); });
  const fail = (e) => { while (waiters.length) waiters.shift().reject(e); };
  sock.on('error', fail); sock.on('close', () => fail(new Error('conexiune SMTP închisă')));
  return { next: (ms = 15000) => new Promise((resolve, reject) => { const t = setTimeout(() => reject(new Error('timeout SMTP')), ms); waiters.push({ resolve: (v) => { clearTimeout(t); resolve(v); }, reject: (e) => { clearTimeout(t); reject(e); } }); flush(); }),
    swap: (s) => { sock = s; } };
}

export async function sendMail(cfg, { from, to, subject, text }) {
  if (!isEmail(to) || !isEmail(from)) throw new Error('adresă de e-mail invalidă');
  const connect = () => new Promise((resolve, reject) => {
    const s = cfg.secure ? tls.connect({ host: cfg.host, port: cfg.port, servername: cfg.host, rejectUnauthorized: cfg.rejectUnauthorized !== false }, () => resolve(s)) : net.connect({ host: cfg.host, port: cfg.port }, () => resolve(s));
    s.setTimeout(20000, () => s.destroy(new Error('timeout conexiune SMTP'))); s.once('error', reject);
  });
  let sock = await connect(); let rd = reader(sock);
  const expect = async (codes, label) => { const r = await rd.next(); if (!codes.includes(r.code)) throw new Error(`SMTP ${label}: ${r.text.slice(0, 120)}`); return r; };
  const cmd = async (line, codes, label) => { sock.write(line + '\r\n'); return expect(codes, label ?? line.split(' ')[0]); };
  try {
    await expect([220], 'banner');
    let ehlo = await cmd(`EHLO ${os.hostname().replace(/[^\w.-]/g, '') || 'sonda'}`, [250], 'EHLO');
    if (!cfg.secure && /STARTTLS/i.test(ehlo.text)) {
      await cmd('STARTTLS', [220]);
      sock.removeAllListeners('data'); // reia dialogul peste socketul TLS
      sock = tls.connect({ socket: sock, servername: cfg.host, rejectUnauthorized: cfg.rejectUnauthorized !== false }); await new Promise((r, j) => { sock.once('secureConnect', r); sock.once('error', j); });
      rd = reader(sock); ehlo = await cmd(`EHLO sonda`, [250], 'EHLO');
    } else if (!cfg.secure && cfg.user && !cfg.allowPlain) throw new Error('serverul nu oferă STARTTLS; autentificarea nu se trimite necriptat');
    if (cfg.user) {
      if (/AUTH[^\n]*PLAIN/i.test(ehlo.text)) await cmd(`AUTH PLAIN ${b64(`\0${cfg.user}\0${cfg.pass}`)}`, [235], 'AUTH');
      else { await cmd('AUTH LOGIN', [334], 'AUTH'); await cmd(b64(cfg.user), [334], 'AUTH'); await cmd(b64(cfg.pass), [235], 'AUTH'); }
    }
    await cmd(`MAIL FROM:<${from}>`, [250]); await cmd(`RCPT TO:<${to}>`, [250, 251]); await cmd('DATA', [354]);
    const body = buildMessage({ from, to, subject, text }).replace(/^\./gm, '..'); // dot-stuffing
    sock.write(body + '\r\n.\r\n'); await expect([250], 'DATA');
    await cmd('QUIT', [221]).catch(() => {});
  } finally { sock.destroy(); }
}

export function mailer(env = process.env) {
  if (!env.SONDA_SMTP_URL) return null;
  const cfg = { ...parseSmtpUrl(env.SONDA_SMTP_URL), allowPlain: env.SONDA_SMTP_ALLOW_PLAIN === '1', rejectUnauthorized: env.SONDA_SMTP_INSECURE_TLS !== '1' };
  const from = env.SONDA_MAIL_FROM ?? (isEmail(cfg.user) ? cfg.user : 'sonda@localhost.localdomain');
  return { from, send: (to, subject, text) => sendMail(cfg, { from, to, subject, text }) };
}
