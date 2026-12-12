// Detectare biblioteci JS (din URL și din bannerul fișierului) + potrivire cu baza curată de avize.
// Opțional (SONDA_OSV=1 / opts.osv): completare prin api.osv.dev pentru pachetele npm detectate.
import { finding as F } from '../finding.js';
import { safeFetch } from '../net.js';
import { LIBS } from '../data/js-vulns.js';

export function cmpVer(a, b) {
  const pa = String(a).split('.').map(Number), pb = String(b).split('.').map(Number);
  for (let i = 0; i < 3; i++) { const d = (pa[i] ?? 0) - (pb[i] ?? 0); if (d) return d; }
  return 0;
}
const SEV_RANK = ['info', 'low', 'medium', 'high', 'critical'];

/** scripts: [{url, text?}] → [{lib, version, via, url}] (deduplicat) */
export function detect(scripts) {
  const found = new Map();
  for (const { url, text } of scripts) {
    for (const lib of LIBS) {
      let v = null, via = null;
      for (const re of lib.url) { const m = re.exec(url); if (m) { v = m[1]; via = 'url'; break; } }
      if (!v && text) { const m = lib.banner.exec(text.slice(0, 4000)); if (m) { v = m[1]; via = 'banner'; } }
      if (v) { const k = `${lib.name}@${v}`; if (!found.has(k)) found.set(k, { lib, version: v, via, url }); }
    }
  }
  return [...found.values()];
}

export function match({ lib, version }) {
  return lib.adv.filter((a) => cmpVer(version, a.below) < 0 && (!a.from || cmpVer(version, a.from) >= 0));
}

async function osvQuery(npm, version, { endpoint, allowPrivate }) {
  try {
    const r = await safeFetch(endpoint, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ package: { name: npm, ecosystem: 'npm' }, version }), allowPrivate, maxBytes: 262144 });
    if (r.status !== 200) return [];
    return (JSON.parse(r.body).vulns ?? []).map((v) => ({ ids: [v.id, ...(v.aliases ?? []).filter((a) => /^CVE-/.test(a))].slice(0, 3), sev: 'medium', summary: (v.summary ?? v.details ?? '').slice(0, 140), below: '?' }));
  } catch { return []; }
}

export async function analyze(scripts, { osv = false, osvEndpoint = 'https://api.osv.dev/v1/query', allowPrivate = false } = {}) {
  const out = []; const dets = detect(scripts);
  for (const d of dets) {
    let adv = match(d);
    if (osv) {
      const extra = await osvQuery(d.lib.npm, d.version, { endpoint: osvEndpoint, allowPrivate });
      const known = new Set(adv.flatMap((a) => a.ids));
      adv = [...adv, ...extra.filter((e) => !e.ids.some((i) => known.has(i)))];
    }
    if (!adv.length) continue;
    const sev = adv.map((a) => a.sev).sort((x, y) => SEV_RANK.indexOf(y) - SEV_RANK.indexOf(x))[0];
    const fixed = adv.filter((a) => a.below !== '?').map((a) => a.below).sort(cmpVer).pop();
    out.push(F(`js-${d.lib.name}`, 'content', sev, `${d.lib.name} ${d.version} cu ${adv.length} aviz${adv.length > 1 ? 'e' : ''} de securitate`, {
      detail: adv.map((a) => `${a.ids.join(', ')}: ${a.summary}`).join('\n'),
      evidence: `${d.url} (versiune detectată din ${d.via === 'url' ? 'URL' : 'bannerul fișierului'})`,
      risk: 'Biblioteca conține vulnerabilități publice cunoscute.',
      fix: fixed ? `Actualizați ${d.lib.name} la ${fixed} sau mai nou (verificați și changelog-ul).` : `Actualizați ${d.lib.name} la ultima versiune întreținută.` }));
  }
  return out;
}
