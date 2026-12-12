import dns from 'node:dns/promises';
import { finding as F } from '../finding.js';

export const meta = { id: 'email', name: 'Protecție anti-spoofing e-mail (SPF/DKIM/DMARC)' };

const txt = async (name) => {
  try { return (await dns.resolveTxt(name)).map((r) => r.join('')); } catch { return []; }
};

export function registrable(host) {
  const p = host.split('.');
  // euristică simplă (fără Public Suffix List, ca să rămână fără dependențe)
  const second = ['co', 'com', 'org', 'net', 'gov', 'edu', 'ac'];
  if (p.length >= 3 && second.includes(p[p.length - 2]) && p[p.length - 1].length === 2) return p.slice(-3).join('.');
  return p.slice(-2).join('.');
}

export async function run({ target, opts }) {
  if (opts.skipDns) return [];
  const domain = registrable(target.hostname);
  const out = [];
  const mx = await dns.resolveMx(domain).catch(() => []);
  const spf = (await txt(domain)).find((t) => /^v=spf1/i.test(t));
  const dmarc = (await txt(`_dmarc.${domain}`)).find((t) => /^v=DMARC1/i.test(t));
  const handlesMail = mx.length > 0 || !!spf;

  if (!handlesMail) {
    out.push(F('mail-none', 'email', 'info', 'Domeniul nu pare să trimită/primească e-mail', {
      fix: 'Dacă nu trimiteți e-mail, publicați totuși: SPF „v=spf1 -all" și DMARC „p=reject" împotriva uzurpării.' }));
    if (!dmarc) out.push(F('mail-dmarc', 'email', 'low', 'Lipsește DMARC (domeniu fără e-mail)', { fix: 'TXT _dmarc: v=DMARC1; p=reject;' }));
    return out;
  }

  // SPF
  if (!spf) out.push(F('mail-spf', 'email', 'high', 'Lipsește SPF', {
    risk: 'Oricine poate trimite e-mailuri în numele domeniului dumneavoastră.', fix: 'TXT: v=spf1 include:<furnizor> -all' }));
  else {
    const all = /([~\-+?])all\b/i.exec(spf)?.[1];
    if (all === '+' || all === '?' ) out.push(F('mail-spf', 'email', 'high', 'SPF permisiv (+all / ?all)', { evidence: spf, fix: 'Terminați cu -all (sau cel puțin ~all).' }));
    else if (!all) out.push(F('mail-spf', 'email', 'medium', 'SPF fără mecanism „all" final', { evidence: spf }));
    else if (all === '~') out.push(F('mail-spf', 'email', 'low', 'SPF cu ~all (softfail)', { evidence: spf, fix: 'Treceți la -all după validare.' }));
    else out.push(F('mail-spf', 'email', 'pass', 'SPF strict (-all)', { evidence: spf }));
    const lookups = (spf.match(/\b(include:|a\b|mx\b|ptr\b|exists:|redirect=)/gi) ?? []).length;
    if (lookups > 10) out.push(F('mail-spf-lookups', 'email', 'medium', `SPF depășește 10 interogări DNS (${lookups})`, { fix: 'Reduceți include-urile; SPF devine invalid peste 10.' }));
  }

  // DMARC
  if (!dmarc) out.push(F('mail-dmarc', 'email', 'high', 'Lipsește DMARC', {
    risk: 'Fără politică, serverele destinatare nu știu ce să facă cu e-mailurile false.', fix: 'TXT _dmarc: v=DMARC1; p=quarantine; rua=mailto:dmarc@' + domain }));
  else {
    const p = /\bp=(\w+)/i.exec(dmarc)?.[1]?.toLowerCase();
    if (p === 'none') out.push(F('mail-dmarc', 'email', 'medium', 'DMARC în modul monitorizare (p=none)', { evidence: dmarc, fix: 'Treceți la p=quarantine apoi p=reject.' }));
    else out.push(F('mail-dmarc', 'email', 'pass', `DMARC activ (p=${p})`, { evidence: dmarc }));
    if (!/\brua=/i.test(dmarc)) out.push(F('mail-dmarc-rua', 'email', 'info', 'DMARC fără rua= (fără rapoarte agregate)'));
  }

  // DKIM — selectori uzuali
  const selectors = ['default', 'google', 'selector1', 'selector2', 'k1', 'k2', 'mail', 'dkim', 's1', 's2', 'smtp', 'mandrill', 'mxvault'];
  const found = [];
  await Promise.all(selectors.map(async (s) => {
    const r = (await txt(`${s}._domainkey.${domain}`)).find((t) => /p=/i.test(t));
    if (r) found.push(s);
  }));
  out.push(found.length
    ? F('mail-dkim', 'email', 'pass', `DKIM găsit (selector: ${found.join(', ')})`)
    : F('mail-dkim', 'email', 'low', 'Niciun selector DKIM uzual găsit', { detail: 'Verificare euristică; selectorul poate avea alt nume.', fix: 'Activați semnarea DKIM la furnizorul de e-mail.' }));

  // MTA-STS
  const sts = (await txt(`_mta-sts.${domain}`)).find((t) => /v=STSv1/i.test(t));
  if (!sts) out.push(F('mail-mtasts', 'email', 'info', 'MTA-STS nu este configurat', { fix: 'Publicați _mta-sts TXT și policy la https://mta-sts.<domeniu>/.well-known/mta-sts.txt' }));
  return out;
}
