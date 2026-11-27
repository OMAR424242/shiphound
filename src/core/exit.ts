import type { Finding, Severity } from './types.js';

const RANK: Record<Severity, number> = { low: 0, medium: 1, high: 2, critical: 3 };

export function severityRank(s: Severity): number {
  return RANK[s];
}

/** Number of findings that make the run fail; `exitCode` is 1 exactly when this is above 0. */
export function countBlocking(
  findings: Finding[],
  opts: { failOn: Severity; strictNetwork: boolean },
): number {
  const threshold = severityRank(opts.failOn);
  let n = 0;
  for (const f of findings) {
    if (f.ruleId === 'rule-error' || f.ruleId === 'scan-incomplete') n += 1;
    else if (f.ruleId === 'lookup-unverified') {
      if (opts.strictNetwork) n += 1;
    } else if (f.diagnostic !== true && severityRank(f.severity) >= threshold) n += 1;
  }
  return n;
}

export function exitCode(
  findings: Finding[],
  opts: { failOn: Severity; strictNetwork: boolean },
): 0 | 1 {
  return countBlocking(findings, opts) > 0 ? 1 : 0;
}
