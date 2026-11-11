import type { Finding, Severity } from './types.js';

const RANK: Record<Severity, number> = { low: 0, medium: 1, high: 2, critical: 3 };

export function severityRank(s: Severity): number {
  return RANK[s];
}

export function exitCode(
  findings: Finding[],
  opts: { failOn: Severity; strictNetwork: boolean },
): 0 | 1 {
  const threshold = severityRank(opts.failOn);
  for (const f of findings) {
    if (f.ruleId === 'rule-error') return 1;
    if (f.ruleId === 'lookup-unverified') {
      if (opts.strictNetwork) return 1;
      continue;
    }
    if (f.diagnostic) continue;
    if (severityRank(f.severity) >= threshold) return 1;
  }
  return 0;
}
