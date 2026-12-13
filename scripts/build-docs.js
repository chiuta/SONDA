// Generează din site/strings.json: README-urile traduse (docs/readme/README.<cod>.md) și pagina de prezentare (docs/index.html).
//   node scripts/build-docs.js
import fs from 'node:fs';
import { createHash } from 'node:crypto';
const root = new URL('../', import.meta.url);
const S = JSON.parse(fs.readFileSync(new URL('site/strings.json', root), 'utf8'));
const REPO = 'https://github.com/chiuta/SONDA';
const codes = Object.keys(S.strings);
const esc = (s) => s.replace(/[&<>"]/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' }[c]));
const nav = (cur, prefix) => codes.map((c) => (c === cur ? `**${S.names[c]}**` : `[${S.names[c]}](${prefix}${c}.md)`)).join(' · ');
const START = '```bash\nnpm start                      # http://localhost:8080\nnode src/cli.js example.com    # CLI\nnode src/cli.js example.com --html report.html --pdf report.pdf --sarif report.sarif\n```';

fs.mkdirSync(new URL('docs/readme/', root), { recursive: true });
for (const c of codes) {
  const t = S.strings[c]; const rtl = S.rtl.includes(c);
  const body = `${rtl ? '<div dir="rtl">\n\n' : ''}# SONDA\n\n${nav(c, 'README.')}\n\n${t.tagline}\n\n## ${t.features}\n\n- ${t.f1}\n- ${t.f2}\n- ${t.f3}\n- ${t.f4}\n- ${t.f5}\n\n## ${t.start}\n\n${START}\n\n## ${t.safety}\n\n${t.safety_text}\n\n## ${t.license}\n\n${t.license_text}\n\n- [${t.full}](../../README.md)\n- [${t.site}](https://chiuta.github.io/SONDA/?lang=${c})\n${c === 'en' || c === 'ro' ? '' : `\n> ${t.note}\n`}${rtl ? '\n</div>\n' : ''}`;
  fs.writeFileSync(new URL(`docs/readme/README.${c}.md`, root), body);
}

// ---- pagina de prezentare (un singur fișier HTML, fără dependențe externe) ----
const css = `:root{--bg:#0b1020;--fg:#e8ecf5;--mut:#9aa7c7;--card:#141b34;--acc:#4cc9f0;--acc2:#b5179e;--ok:#4ade80}
@media(prefers-color-scheme:light){:root{--bg:#f6f8fc;--fg:#10162b;--mut:#4a5675;--card:#fff;--acc:#0b6fa4;--acc2:#a1127f;--ok:#15803d}}
*{box-sizing:border-box}body{margin:0;font:16px/1.6 system-ui,-apple-system,Segoe UI,Roboto,sans-serif;background:var(--bg);color:var(--fg)}
a{color:var(--acc)}header{padding:56px 20px 28px;text-align:center;background:radial-gradient(1200px 400px at 50% -10%,color-mix(in srgb,var(--acc) 25%,transparent),transparent)}
.logo{margin:0;line-height:1.5;font-size:56px;letter-spacing:.2em;font-weight:800;background:linear-gradient(90deg,var(--acc),var(--acc2));-webkit-background-clip:text;background-clip:text;color:transparent}
.tag{max-width:760px;margin:12px auto 0;color:var(--mut);font-size:19px}
.btns{margin-top:22px;display:flex;gap:12px;justify-content:center;flex-wrap:wrap}.btn{padding:10px 18px;border-radius:10px;border:1px solid var(--acc);text-decoration:none;font-weight:600}
.btn.p{background:var(--acc);color:var(--bg)}main{max-width:980px;margin:0 auto;padding:12px 20px 60px}
h2{margin:36px 0 12px;font-size:24px}.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(260px,1fr));gap:14px}
.card{background:var(--card);border:1px solid color-mix(in srgb,var(--mut) 25%,transparent);border-radius:14px;padding:16px 18px}
pre{background:var(--card);border:1px solid color-mix(in srgb,var(--mut) 25%,transparent);border-radius:12px;padding:14px;overflow:auto;direction:ltr;text-align:left}
code{font-family:ui-monospace,Menlo,Consolas,monospace;font-size:14px}
.langs{display:flex;flex-wrap:wrap;gap:8px;justify-content:center;margin:18px auto 0;max-width:900px}
.langs button{background:var(--card);color:var(--fg);border:1px solid color-mix(in srgb,var(--mut) 35%,transparent);border-radius:999px;padding:5px 12px;cursor:pointer;font:inherit;font-size:14px}
.langs button[aria-pressed=true]{background:var(--acc);color:var(--bg);border-color:var(--acc)}
.note{color:var(--mut);font-size:14px;border-inline-start:3px solid var(--acc2);padding-inline-start:12px;margin-top:28px}
footer{text-align:center;color:var(--mut);padding:24px;font-size:14px}`;
const features = ['f1', 'f2', 'f3', 'f4', 'f5'];
let html = `<!doctype html>
<html lang="en" dir="ltr"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>SONDA — website security assessment</title><meta name="description" content="${esc(S.strings.en.tagline)}">
<link rel="canonical" href="https://sonda.chiuta.ro/">
<meta name="referrer" content="strict-origin-when-cross-origin">
<meta property="og:type" content="website"><meta property="og:site_name" content="SONDA"><meta property="og:title" content="SONDA — website security assessment">
<meta property="og:description" content="${esc(S.strings.en.tagline)}"><meta property="og:url" content="https://sonda.chiuta.ro/"><meta property="og:locale" content="en_US">
<meta name="twitter:card" content="summary">
<script type="application/ld+json">{"@context": "https://schema.org", "@type": "SoftwareApplication", "name": "SONDA", "description": "Clean-room platform for assessing and debugging website security, similar to scan.now. Node.js 24+, zero dependencies.", "url": "https://sonda.chiuta.ro/", "applicationCategory": "SecurityApplication", "operatingSystem": "Linux, macOS, Windows (Node.js 24+)", "inLanguage": "en", "isAccessibleForFree": true, "offers": {"@type": "Offer", "price": "0", "priceCurrency": "EUR"}, "license": "https://github.com/chiuta/SONDA/blob/main/LICENSE", "author": {"@type": "Person", "name": "Alexandru-Ionuț Chiuță", "alternateName": "Alexio", "url": "https://chiuta.ro/"}}</script>
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; base-uri 'none'; img-src data:">
<style>${css}</style></head><body>
<header><h1 class="logo">SONDA</h1><p class="tag" id="tagline"></p>
<div class="btns"><a class="btn p" href="${REPO}">GitHub</a><a class="btn" id="readme" href="${REPO}#readme"></a></div>
<nav class="langs" id="langs" aria-label="Language"></nav></header>
<main><h2 id="h-features"></h2><div class="grid" id="features"></div>
<h2 id="h-start"></h2><pre><code>npm start                      # http://localhost:8080
node src/cli.js example.com    # CLI
node src/cli.js example.com --html report.html --pdf report.pdf --sarif report.sarif</code></pre>
<h2 id="h-safety"></h2><div class="card" id="safety"></div>
<h2 id="h-license"></h2><div class="card" id="license"></div>
<p class="note" id="note"></p></main>
<footer>© Alexio · Apache-2.0 · <a href="${REPO}">${REPO.replace('https://', '')}</a></footer>
<script>
var D=${JSON.stringify({ names: S.names, rtl: S.rtl, strings: S.strings }).replace(/</g, '\\u003c')};
var codes=Object.keys(D.strings),F=${JSON.stringify(features)};
function pick(){var q=new URLSearchParams(location.search).get('lang');if(q&&D.strings[q])return q;try{var s=localStorage.getItem('sonda-lang');if(s&&D.strings[s])return s}catch(e){}
var n=(navigator.languages||[navigator.language||'en']);for(var i=0;i<n.length;i++){var b=String(n[i]).toLowerCase().split('-')[0];if(b==='tt')b='crh';if(D.strings[b])return b}return 'en'}
function set(c){var t=D.strings[c];document.documentElement.lang=c;document.documentElement.dir=D.rtl.indexOf(c)>=0?'rtl':'ltr';
document.getElementById('tagline').textContent=t.tagline;document.getElementById('h-features').textContent=t.features;document.getElementById('h-start').textContent=t.start;
document.getElementById('h-safety').textContent=t.safety;document.getElementById('safety').textContent=t.safety_text;document.getElementById('h-license').textContent=t.license;document.getElementById('license').textContent=t.license_text;
var rd=document.getElementById('readme');rd.textContent=t.full;document.getElementById('note').textContent=(c==='en'||c==='ro')?'':t.note;document.getElementById('note').style.display=(c==='en'||c==='ro')?'none':'';
var f=document.getElementById('features');f.textContent='';F.forEach(function(k){var d=document.createElement('div');d.className='card';d.textContent=t[k];f.appendChild(d)});
Array.prototype.forEach.call(document.querySelectorAll('#langs button'),function(b){b.setAttribute('aria-pressed',b.dataset.c===c)});
document.title='SONDA — '+t.features;try{localStorage.setItem('sonda-lang',c)}catch(e){}}
var nv=document.getElementById('langs');codes.forEach(function(c){var b=document.createElement('button');b.type='button';b.dataset.c=c;b.textContent=D.names[c];b.lang=c;b.onclick=function(){set(c);history.replaceState(null,'','?lang='+c)};nv.appendChild(b)});
set(pick());
</script></body></html>`;
fs.mkdirSync(new URL('docs/', root), { recursive: true });
// script-src pe hash-uri SHA-256 (fără 'unsafe-inline'); scripturile type=application/ld+json sunt date, nu cod
const scriptHashes = [...html.matchAll(/<script>([\s\S]*?)<\/script>/g)].map((m) => `'sha256-${createHash('sha256').update(m[1]).digest('base64')}'`);
html = html.replace("script-src 'unsafe-inline'", `script-src ${scriptHashes.join(' ')}`);
fs.writeFileSync(new URL('docs/index.html', root), html);
console.log(`${codes.length} README-uri + docs/index.html`);
