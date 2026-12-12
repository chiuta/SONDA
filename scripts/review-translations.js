// Flux de revizuire a traducerilor de către vorbitori nativi.
//   node scripts/review-translations.js export <lang> [out.csv]   → CSV: cheie, engleză, traducere curentă, corecție (goală)
//   node scripts/review-translations.js import <lang> <corectat.csv> → aplică coloana „corecție” (unde e completată) în src/lang/<lang>.json
//   node scripts/review-translations.js status                    → acoperirea fiecărei limbi față de engleză
import fs from 'node:fs';
import { EN, LANGS } from '../src/i18n.js';

const file = (l) => new URL(`../src/lang/${l}.json`, import.meta.url);
const load = (l) => JSON.parse(fs.readFileSync(file(l), 'utf8'));
// rânduri plate: ui.x, ui.sev.x, ids.<id>.0/1, exp/secret/js/cookie.<k>
function flat(o, p = '', out = {}) { for (const [k, v] of Object.entries(o)) { const key = p ? `${p}.${k}` : k; if (v && typeof v === 'object') flat(v, key, out); else out[key] = v; } return out; }
function setDeep(o, key, val) { const ks = key.split('.'); let c = o; for (let i = 0; i < ks.length - 1; i++) c = (c[ks[i]] ??= /^\d+$/.test(ks[i + 1]) ? [] : {}); c[ks.at(-1)] = val; }
const q = (s) => `"${String(s ?? '').replaceAll('"', '""')}"`;
function parseCsv(t) { const rows = []; let r = [], f = '', inQ = false; for (let i = 0; i < t.length; i++) { const c = t[i];
  if (inQ) { if (c === '"') { if (t[i + 1] === '"') { f += '"'; i++; } else inQ = false; } else f += c; }
  else if (c === '"') inQ = true; else if (c === ',') { r.push(f); f = ''; } else if (c === '\n') { r.push(f); rows.push(r); r = []; f = ''; } else if (c !== '\r') f += c; }
  if (f || r.length) { r.push(f); rows.push(r); } return rows; }

const [cmd, lang, arg] = process.argv.slice(2);
if (cmd === 'status') {
  const en = flat(EN);
  for (const l of LANGS.filter((x) => x !== 'ro' && x !== 'en')) { const p = flat(load(l)); const miss = Object.keys(en).filter((k) => !(k in p)); console.log(`${l.padEnd(3)} ${Object.keys(en).length - miss.length}/${Object.keys(en).length}${miss.length ? `  lipsesc ${miss.length}` : ''}`); }
} else if (cmd === 'export' && lang) {
  const en = flat(EN), p = flat(load(lang));
  const lines = ['cheie,engleza,traducere_curenta,corectie'];
  for (const [k, v] of Object.entries(en)) lines.push([k, v, p[k] ?? '', ''].map(q).join(','));
  const out = arg ?? `review-${lang}.csv`; fs.writeFileSync(out, '﻿' + lines.join('\n') + '\n'); console.log(`${out}: ${lines.length - 1} rânduri`);
} else if (cmd === 'import' && lang && arg) {
  const pack = load(lang); let n = 0;
  for (const [k, , , fix] of parseCsv(fs.readFileSync(arg, 'utf8').replace(/^﻿/, '')).slice(1)) if (k && fix?.trim()) { setDeep(pack, k, fix.trim()); n++; }
  fs.writeFileSync(file(lang), JSON.stringify(pack, null, 1) + '\n'); console.log(`${n} corecții aplicate în src/lang/${lang}.json`);
} else { console.error('Utilizare: export <lang> [out.csv] | import <lang> <fișier.csv> | status'); process.exit(2); }
