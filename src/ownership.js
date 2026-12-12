// Verificarea proprietății: testele ACTIVE rulează doar pe domenii dovedite ca fiind ale utilizatorului.
import crypto from 'node:crypto';
import dns from 'node:dns/promises';
import { safeFetch } from './net.js';

export const newToken = () => `sonda-${crypto.randomBytes(16).toString('hex')}`;

export function instructions(host, token) {
  return {
    host, token,
    dns: { type: 'TXT', name: `_sonda-verify.${host}`, value: token },
    file: { url: `https://${host}/.well-known/sonda-verify.txt`, content: token },
    note: 'Aveți nevoie de UNA dintre cele două metode. După publicare, apelați /api/verify/check.',
  };
}

/** Returnează { ok, method } */
export async function checkOwnership(host, token, { allowPrivate = false } = {}) {
  try {
    const rec = (await dns.resolveTxt(`_sonda-verify.${host}`)).map((r) => r.join(''));
    if (rec.includes(token)) return { ok: true, method: 'dns' };
  } catch { /* trece la fișier */ }
  for (const scheme of ['https', 'http']) {
    try {
      const r = await safeFetch(`${scheme}://${host}/.well-known/sonda-verify.txt`, { allowPrivate, maxBytes: 512, followRedirects: false });
      if (r.status === 200 && r.body.trim() === token) return { ok: true, method: 'file' };
    } catch { /* încearcă următorul */ }
  }
  return { ok: false };
}
