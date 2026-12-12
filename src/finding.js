// Structura unui rezultat + scorul A–F.
export const SEV = ['critical', 'high', 'medium', 'low', 'info', 'pass'];
const WEIGHT = { critical: 25, high: 15, medium: 7, low: 3, info: 0, pass: 0 };

export function finding(id, category, severity, title, { detail = '', risk = '', fix = '', evidence = '' } = {}) {
  return { id, category, severity, title, detail, risk, fix, evidence };
}

export function score(findings) {
  let penalty = 0;
  const counts = Object.fromEntries(SEV.map((s) => [s, 0]));
  for (const f of findings) { counts[f.severity]++; penalty += WEIGHT[f.severity]; }
  const value = Math.max(0, 100 - penalty);
  let grade = value >= 90 ? 'A' : value >= 80 ? 'B' : value >= 70 ? 'C' : value >= 55 ? 'D' : 'F';
  if (counts.critical && 'ABC'.includes(grade)) grade = 'D'; // o problemă critică plafonează nota la D
  return { score: value, grade, counts };
}
