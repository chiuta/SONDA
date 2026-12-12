// Pagina de istoric: grafic SVG al scorului în timp (fără JS, fără dependențe).
import { esc } from './html.js';

export function renderHistory(target, rows) {
  const W = 640, H = 220, P = 36;
  const n = rows.length;
  const x = (i) => P + (n < 2 ? (W - 2 * P) / 2 : (i * (W - 2 * P)) / (n - 1));
  const y = (s) => H - P - (s / 100) * (H - 2 * P);
  const pts = rows.map((r, i) => `${x(i).toFixed(1)},${y(r.score).toFixed(1)}`).join(' ');
  const dots = rows.map((r, i) => `<circle cx="${x(i).toFixed(1)}" cy="${y(r.score).toFixed(1)}" r="4"><title>${esc(r.at)} · ${esc(r.grade)} ${r.score}/100</title></circle>`).join('');
  const grid = [0, 25, 50, 75, 100].map((s) => `<line x1="${P}" x2="${W - P}" y1="${y(s)}" y2="${y(s)}" stroke="currentColor" opacity=".15"/><text x="4" y="${y(s) + 4}" font-size="11" fill="currentColor">${s}</text>`).join('');
  const rowsHtml = [...rows].reverse().map((r) => `<tr><td>${esc(r.at.slice(0, 16).replace('T', ' '))}</td><td>${esc(r.grade)}</td><td>${r.score}</td><td>${r.counts.critical + r.counts.high}</td><td>${r.pages}</td></tr>`).join('');
  return `<!doctype html><html lang="ro"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="robots" content="noindex">
<title>Istoric SONDA — ${esc(target)}</title><style>body{font:16px/1.5 system-ui,sans-serif;max-width:700px;margin:1rem auto;padding:0 1rem}
svg{width:100%;height:auto;color:#456}polyline{fill:none;stroke:#0a7d2c;stroke-width:2.5}circle{fill:#0a7d2c}
table{border-collapse:collapse;width:100%}td,th{border-bottom:1px solid #8883;padding:.3rem .5rem;text-align:left}
@media(prefers-color-scheme:dark){body{background:#121212;color:#eee}}</style></head><body>
<h1>Istoric: ${esc(target)}</h1>
${n ? `<svg viewBox="0 0 ${W} ${H}" role="img" aria-label="Scor în timp">${grid}<polyline points="${pts}"/>${dots}</svg>` : '<p>Nicio scanare încă.</p>'}
<table><tr><th>Data (UTC)</th><th>Notă</th><th>Scor</th><th>Critice+ridicate</th><th>Pagini</th></tr>${rowsHtml}</table></body></html>`;
}

export function renderDiff(d, { a, b, target }) {
  const li = (arr) => arr.length ? `<ul>${arr.map((f) => `<li><b>${esc(f.severity)}</b> ${esc(f.title)}</li>`).join('')}</ul>` : '<p>—</p>';
  return `<!doctype html><html lang="ro"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="robots" content="noindex">
<title>Comparație SONDA</title><style>body{font:16px/1.5 system-ui,sans-serif;max-width:760px;margin:1rem auto;padding:0 1rem}
.n{color:#b3261e}.r{color:#0a7d2c}@media(prefers-color-scheme:dark){body{background:#121212;color:#eee}}</style></head><body>
<h1>Comparație: ${esc(target ?? '')}</h1>
<p>Nota ${esc(d.gradeBefore)} → <b>${esc(d.gradeAfter)}</b> (${d.scoreDelta >= 0 ? '+' : ''}${d.scoreDelta} puncte)${d.regressed ? ' · <b class="n">regresie: probleme noi critice/ridicate</b>' : ''}</p>
<h2 class="n">Probleme noi (${d.newIssues.length})</h2>${li(d.newIssues)}
<h2 class="r">Rezolvate (${d.resolved.length})</h2>${li(d.resolved)}
<p><a href="/r/${esc(a)}">Raport A</a> · <a href="/r/${esc(b)}">Raport B</a></p></body></html>`;
}
