// Randare raport HTML (autonom, fără JS). Tot conținutul dinamic este escapat.
export const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));

const LABEL = { critical: 'Critic', high: 'Ridicat', medium: 'Mediu', low: 'Scăzut', info: 'Info', pass: 'Reușit' };
const CAT = { headers: 'Headere HTTP', cookies: 'Cookie-uri', tls: 'TLS / HTTPS', email: 'E-mail', exposed: 'Căi expuse', content: 'Conținut', wordpress: 'WordPress', active: 'Teste active', forms: 'Formulare', dns: 'DNS', misc: 'Diverse' };

import { translate, ui, normLang } from '../i18n.js';

export function renderReport(r, { id, lang = 'ro' } = {}) {
  lang = normLang(lang); const U = ui(lang); const LB = U.sev;
  const rows = translate(r.findings, lang).map((f) => `
    <details class="f ${esc(f.severity)}"${['critical', 'high'].includes(f.severity) ? ' open' : ''}>
      <summary><span class="b ${esc(f.severity)}">${LB[f.severity]}</span> ${esc(f.title)} <small>${esc(CAT[f.category] ?? f.category)}</small></summary>
      ${f.detail ? `<p>${esc(f.detail)}</p>` : ''}
      ${f.risk ? `<p><b>${U.risk}:</b> ${esc(f.risk)}</p>` : ''}
      ${f.fix ? `<p><b>${U.fix}:</b> ${esc(f.fix)}</p>` : ''}
      ${f.evidence ? `<pre>${esc(f.evidence)}</pre>` : ''}
      ${f.urls?.length ? `<p><b>${U.pages} (${f.urls.length}):</b></p><pre>${esc(f.urls.slice(0, 20).join('\n'))}</pre>` : ''}
    </details>`).join('');
  return `<!doctype html><html lang="${lang}" dir="${U.dir ?? 'ltr'}"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><meta name="robots" content="noindex">
<title>${U.report} — ${esc(r.target)}</title><style>
body{font:16px/1.5 system-ui,sans-serif;max-width:860px;margin:0 auto;padding:1rem;color:#1a1a1a;background:#fff}
h1{font-size:1.3rem;word-break:break-all}.grade{font-size:4rem;font-weight:800;line-height:1}
.sum{display:flex;gap:1.5rem;align-items:center;margin:1rem 0;flex-wrap:wrap}
.A,.B{color:#0a7d2c}.C{color:#a66f00}.D,.F{color:#b3261e}
.f{border:1px solid #ddd;border-radius:8px;margin:.5rem 0;padding:.5rem .8rem}.f summary{cursor:pointer}
.b{display:inline-block;min-width:4.2rem;text-align:center;border-radius:4px;padding:0 .4rem;color:#fff;font-size:.8rem}
.b.critical{background:#7a0b0b}.b.high{background:#b3261e}.b.medium{background:#c26a00}.b.low{background:#a68a00}.b.info{background:#456}.b.pass{background:#0a7d2c}
small{color:#666;margin-left:.5rem}pre{background:#f4f4f4;padding:.5rem;overflow:auto;white-space:pre-wrap;word-break:break-all}
@media(prefers-color-scheme:dark){body{background:#121212;color:#eee}.f{border-color:#333}pre{background:#1e1e1e}small{color:#aaa}}
</style></head><body>
<h1>${U.title}: ${esc(r.target)}</h1>
<div class="sum"><div class="grade ${esc(r.grade)}">${esc(r.grade)}</div>
<div>${U.score} ${r.score}/100<br>${Object.entries(r.counts).filter(([, n]) => n).map(([s, n]) => `${LB[s]}: ${n}`).join(' · ')}<br>
<small>${esc(r.startedAt)} · ${r.durationMs} ms · scanare ${r.kind === 'active' ? 'pasivă + activă' : 'pasivă'}${id ? ` · ID ${esc(id)}` : ''}</small></div></div>
${rows}
${r.errors?.length ? `<p><small>Verificări incomplete: ${esc(r.errors.map((e) => e.check).join(', '))}</small></p>` : ''}
${id ? `<p><small><a href="/r/${esc(id)}.pdf?lang=${esc(lang)}">PDF</a> · <a href="/r/${esc(id)}.sarif">SARIF</a> · ${['ro','en','hu','de','fr'].map((l) => `<a href="/r/${esc(id)}?lang=${l}">${l.toUpperCase()}</a>`).join(' ')}</small></p>` : ''}
<p><small>Generat de SONDA (Apache-2.0). Raportul reflectă doar ce este vizibil extern la momentul scanării.</small></p>
</body></html>`;
}
