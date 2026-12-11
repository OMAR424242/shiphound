import { fingerprint } from '../../core/fingerprint.js';
import type { Finding, ProjectModel, SecretCandidate } from '../../core/types.js';

/**
 * One critical finding per candidate of `kind`. The fingerprint uses the candidate's ordinal
 * among same-kind, same-variable, same-file candidates; never `redacted` or secret material.
 */
export function secretFindings(
  ruleId: string,
  kind: SecretCandidate['kind'],
  model: ProjectModel,
  describe: (c: SecretCandidate) => string,
  hint: string,
): Finding[] {
  const seen = new Map<string, number>();
  const findings: Finding[] = [];
  for (const c of model.secrets) {
    if (c.kind !== kind) continue;
    const group = `${c.at.file}\0${c.variable ?? ''}`;
    const n = seen.get(group) ?? 0;
    seen.set(group, n + 1);
    findings.push({
      ruleId,
      severity: 'critical',
      message: describe(c),
      file: c.at.file,
      line: c.at.line,
      fingerprint: fingerprint(ruleId, c.at.file, `${kind}\0${c.variable ?? ''}\0${n}`),
      hint,
    });
  }
  return findings;
}
