// Exporturi: SARIF 2.1.0 (CI/GitHub code scanning) și PDF minimal (fără dependențe).
const LEVEL = { critical: 'error', high: 'error', medium: 'warning', low: 'note', info: 'note' };

export function toSarif(r) {
  const items = r.findings.filter((f) => f.severity !== 'pass');
  return {
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json', version: '2.1.0',
    runs: [{
      tool: { driver: { name: 'SONDA', version: '0.2.0', informationUri: 'https://github.com/chiuta/SONDA',
        rules: items.map((f) => ({ id: f.id, name: f.title.slice(0, 80), shortDescription: { text: f.title }, help: { text: f.fix || f.title },
          properties: { category: f.category, 'security-severity': { critical: '9.5', high: '8', medium: '5.5', low: '3', info: '0' }[f.severity] } })) } },
      results: items.map((f) => ({ ruleId: f.id, level: LEVEL[f.severity], message: { text: `${f.title}${f.risk ? ` — ${f.risk}` : ''}` },
        locations: [{ physicalLocation: { artifactLocation: { uri: r.target } } }] })),
    }],
  };
}

const tr = (s) => String(s ?? '').normalize('NFD').replace(/[̀-ͯ]/g, '').replace(/ș|ş/g, 's').replace(/ț|ţ/g, 't').replace(/[^\x20-\x7e]/g, '?');
const pdfEsc = (s) => tr(s).replace(/([\\()])/g, '\\$1');

function wrap(text, n) {
  const out = []; let line = '';
  for (const w of tr(text).split(/\s+/)) {
    if ((line + ' ' + w).trim().length > n) { out.push(line); line = w; } else line = (line + ' ' + w).trim();
  }
  if (line) out.push(line);
  return out;
}

/** PDF text-only, A4, Helvetica; diacriticele sunt transliterate. Returnează Buffer. */
export function toPdf(r) {
  const lines = [];
  lines.push({ t: `SONDA - Raport de securitate`, s: 16 }, { t: r.target, s: 10 }, { t: `Nota ${r.grade}  |  Scor ${r.score}/100  |  ${r.startedAt}`, s: 11 }, { t: '', s: 8 });
  for (const f of r.findings.filter((x) => x.severity !== 'pass')) {
    for (const [i, l] of wrap(`[${f.severity.toUpperCase()}] ${f.title}`, 92).entries()) lines.push({ t: l, s: 10, b: i === 0 });
    if (f.risk) for (const l of wrap(`Risc: ${f.risk}`, 98)) lines.push({ t: `   ${l}`, s: 9 });
    if (f.fix) for (const l of wrap(`Remediere: ${f.fix}`, 98)) lines.push({ t: `   ${l}`, s: 9 });
    lines.push({ t: '', s: 5 });
  }
  const pages = []; let cur = []; let y = 800;
  for (const l of lines) { const h = l.s + 4; if (y - h < 40) { pages.push(cur); cur = []; y = 800; } cur.push({ ...l, y }); y -= h; }
  pages.push(cur);

  const objs = []; const add = (s) => objs.push(s) && objs.length;
  add('<< /Type /Catalog /Pages 2 0 R >>');
  add(`<< /Type /Pages /Kids [${pages.map((_, i) => `${5 + i * 2} 0 R`).join(' ')}] /Count ${pages.length} >>`);
  add('<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>');
  add('<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold /Encoding /WinAnsiEncoding >>');
  for (const [i, pg] of pages.entries()) {
    const content = pg.map((l) => `BT /${l.b || l.s >= 11 ? 'F2' : 'F1'} ${l.s} Tf 40 ${l.y} Td (${pdfEsc(l.t)}) Tj ET`).join('\n');
    add(`<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Resources << /Font << /F1 3 0 R /F2 4 0 R >> >> /Contents ${6 + i * 2} 0 R >>`);
    add(`<< /Length ${Buffer.byteLength(content)} >>\nstream\n${content}\nendstream`);
  }
  let out = '%PDF-1.4\n'; const offs = [];
  objs.forEach((o, i) => { offs.push(Buffer.byteLength(out)); out += `${i + 1} 0 obj\n${o}\nendobj\n`; });
  const xref = Buffer.byteLength(out);
  out += `xref\n0 ${objs.length + 1}\n0000000000 65535 f \n${offs.map((o) => `${String(o).padStart(10, '0')} 00000 n \n`).join('')}trailer\n<< /Size ${objs.length + 1} /Root 1 0 R >>\nstartxref\n${xref}\n%%EOF`;
  return Buffer.from(out, 'latin1');
}
