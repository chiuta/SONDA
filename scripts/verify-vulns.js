// Verifică baza curată de avize (src/data/js-vulns.js) față de OSV.dev: ID-ul există și versiunea reparată declarată
// apare printre evenimentele "fixed" ale pachetului npm. Rulați manual (necesită rețea): node scripts/verify-vulns.js
import { LIBS } from '../src/data/js-vulns.js';
const base = process.env.OSV_URL ?? 'https://api.osv.dev/v1/vulns/';
let bad = 0, ok = 0, unknown = 0;
for (const lib of LIBS) for (const a of lib.adv) for (const id of a.ids) {
  if (!/^CVE-/.test(id)) { console.log(`- ${lib.name} ${id}: ignorat (nu e CVE)`); continue; }
  try {
    const r = await fetch(base + encodeURIComponent(id), { signal: AbortSignal.timeout(15000) });
    if (r.status === 404) { console.log(`✖ ${lib.name} ${id}: negăsit în OSV`); bad++; continue; }
    if (!r.ok) { console.log(`? ${lib.name} ${id}: HTTP ${r.status}`); unknown++; continue; }
    const v = await r.json();
    const fixed = new Set();
    const collect = (rec) => { for (const af of rec.affected ?? []) if (af.package?.name === lib.npm) for (const rg of af.ranges ?? []) for (const e of rg.events ?? []) if (e.fixed) fixed.add(e.fixed); };
    collect(v);
    // înregistrările CVE din OSV au adesea doar alias-uri; versiunile reparate sunt în avizul GHSA asociat
    for (const alt of [...(v.aliases ?? []), ...(v.related ?? [])].filter((x) => x.startsWith('GHSA-')))
      if (!fixed.size) { const g = await fetch(base + alt, { signal: AbortSignal.timeout(15000) }).then((x) => (x.ok ? x.json() : null)).catch(() => null); if (g) collect(g); }
    if (!fixed.size) { console.log(`? ${lib.name} ${id}: OSV nu listează versiuni reparate pentru ${lib.npm}`); unknown++; }
    else if (!fixed.has(a.below)) { console.log(`⚠ ${lib.name} ${id}: below=${a.below}, OSV fixed=[${[...fixed]}]`); bad++; }
    else { console.log(`✔ ${lib.name} ${id}`); ok++; }
  } catch (e) { console.log(`? ${lib.name} ${id}: ${e.message}`); unknown++; }
}
console.log(`\nConfirmate ${ok}, de verificat ${bad}, necunoscute ${unknown}`);
process.exit(bad ? 1 : 0);
