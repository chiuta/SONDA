// Proces copil pentru scanări izolate. Rulat cu --permission (doar citire din directorul proiectului),
// memorie limitată; părintele îl oprește la depășirea timpului.
import { fullScan } from './scanner.js';

process.on('message', async (m) => {
  try {
    const rep = await fullScan(m.url, { opts: m.opts, active: m.active, onProgress: (p) => process.send({ progress: p.message }) });
    process.send({ result: rep }, () => process.exit(0));
  } catch (e) {
    process.send({ error: e.message, blocked: e.constructor?.name === 'BlockedTargetError' }, () => process.exit(0));
  }
});
process.send({ ready: true });
