#!/usr/bin/env node
// Server MCP (stdio, JSON-RPC 2.0 pe linii) — expune SONDA agenților AI. Doar scanare pasivă.
import readline from 'node:readline';
import { scan } from './scanner.js';
import { translate } from './i18n.js';

const TOOLS = [{
  name: 'scan_website',
  description: 'Scanare PASIVĂ de securitate a unui site public (headere, TLS, e-mail, căi expuse, JS, chei). Folosiți doar pe site-uri proprii sau autorizate.',
  inputSchema: { type: 'object', properties: { url: { type: 'string' }, lang: { type: 'string', enum: ['ro', 'en'] }, minSeverity: { type: 'string', enum: ['critical', 'high', 'medium', 'low', 'info'] } }, required: ['url'] },
}];
const ORDER = ['critical', 'high', 'medium', 'low', 'info'];

export async function handle(msg) {
  const { id, method, params } = msg;
  const ok = (result) => ({ jsonrpc: '2.0', id, result });
  const err = (code, message) => ({ jsonrpc: '2.0', id, error: { code, message } });
  if (method === 'initialize') return ok({ protocolVersion: params?.protocolVersion ?? '2025-06-18', capabilities: { tools: {} }, serverInfo: { name: 'sonda', version: '0.2.0' } });
  if (method === 'tools/list') return ok({ tools: TOOLS });
  if (method === 'tools/call') {
    if (params?.name !== 'scan_website') return err(-32602, 'Unealtă necunoscută');
    const { url, lang = 'en', minSeverity = 'low' } = params.arguments ?? {};
    try {
      const rep = await scan(url, { opts: {} });
      const lim = ORDER.indexOf(minSeverity);
      const items = translate(rep.findings, lang).filter((f) => ORDER.indexOf(f.severity) !== -1 && ORDER.indexOf(f.severity) <= lim);
      const text = [`${rep.target} → grade ${rep.grade} (${rep.score}/100)`, ...items.map((f) => `- [${f.severity}] ${f.title}${f.fix ? ` | fix: ${f.fix}` : ''}`)].join('\n');
      return ok({ content: [{ type: 'text', text }], structuredContent: { grade: rep.grade, score: rep.score, findings: items } });
    } catch (e) { return ok({ isError: true, content: [{ type: 'text', text: `Eroare: ${e.message}` }] }); }
  }
  if (method?.startsWith('notifications/')) return null;
  return id === undefined ? null : err(-32601, 'Metodă necunoscută');
}

if (import.meta.url === `file://${process.argv[1]}`) {
  const rl = readline.createInterface({ input: process.stdin });
  rl.on('line', async (line) => {
    if (!line.trim()) return;
    let m; try { m = JSON.parse(line); } catch { return; }
    const r = await handle(m); if (r) process.stdout.write(`${JSON.stringify(r)}\n`);
  });
}
