// Compară două rapoarte: ce e nou, ce s-a rezolvat, cum s-a schimbat nota.
const bad = (f) => f.severity !== 'pass' && f.severity !== 'info';
export function diffReports(prev, next) {
  const key = (f) => f.id;
  const p = new Map(prev.findings.filter(bad).map((f) => [key(f), f]));
  const n = new Map(next.findings.filter(bad).map((f) => [key(f), f]));
  return {
    newIssues: [...n.values()].filter((f) => !p.has(key(f))),
    resolved: [...p.values()].filter((f) => !n.has(key(f))),
    gradeBefore: prev.grade, gradeAfter: next.grade, scoreDelta: next.score - prev.score,
    regressed: [...n.values()].some((f) => !p.has(key(f)) && ['critical', 'high'].includes(f.severity)),
  };
}
