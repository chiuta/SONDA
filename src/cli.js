#!/usr/bin/env node
import fs from 'node:fs';
import { scan } from './scanner.js';
import { renderReport } from './report/html.js';
import { translate } from './i18n.js';
import { toSarif, toPdf } from './report/export.js';

const args = process.argv.slice(2);
if (args.includes('--version')) { console.log(JSON.parse(fs.readFileSync(new URL('../package.json', import.meta.url))).version); process.exit(0); }
const flag = (n) => { const i = args.indexOf(n); if (i < 0) return null; return args.splice(i, 1) && true; };
const opt = (n) => { const i = args.indexOf(n); if (i < 0) return null; return args.splice(i, 2)[1]; };
const asJson = flag('--json'); const html = opt('--html'); const failOn = opt('--fail-on'); const priv = flag('--allow-private');
const nets = []; for (let i = args.indexOf('--allow-net'); i >= 0; i = args.indexOf('--allow-net')) nets.push(...args.splice(i, 2)[1].split(','));
const sarif = opt('--sarif'); const pdf = opt('--pdf'); const lang = opt('--lang') ?? 'ro';
const render = flag('--render');
const pagesN = Number(opt('--pages') ?? 1);
const url = args[0];
if (!url) { console.error('Utilizare: sonda <url|domeniu> [--json] [--html fișier.html] [--fail-on high|medium|...] [--sarif f.sarif] [--pdf f.pdf] [--lang ro|en|hu|de|fr] [--render] [--allow-private | --allow-net 10.0.0.0/8,intranet.local]'); process.exit(2); }

const rep = await scan(url, { opts: { allowPrivate: priv ? true : (nets.length ? nets : false), pages: pagesN, render: !!render }, onProgress: (p) => !asJson && process.stderr.write(`· ${p.message}\n`) });
if (html) fs.writeFileSync(html, renderReport(rep, { lang }));
if (sarif) fs.writeFileSync(sarif, JSON.stringify(toSarif(rep), null, 2));
if (pdf) fs.writeFileSync(pdf, toPdf({ ...rep, findings: translate(rep.findings, lang) }));
if (asJson) console.log(JSON.stringify(rep, null, 2));
else {
  console.log(`\n${rep.target}  →  nota ${rep.grade} (${rep.score}/100)`);
  for (const f of rep.findings.filter((x) => x.severity !== 'pass')) console.log(`  [${f.severity.toUpperCase().padEnd(8)}] ${f.title}${f.fix ? `\n             ↳ ${f.fix}` : ''}`);
}
const order = ['critical', 'high', 'medium', 'low', 'info'];
if (failOn && rep.findings.some((f) => order.indexOf(f.severity) !== -1 && order.indexOf(f.severity) <= order.indexOf(failOn))) process.exit(1);
