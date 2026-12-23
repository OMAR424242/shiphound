import { fingerprint } from '../../core/fingerprint.js';
import type { Finding, ProjectModel, SecretCandidate } from '../../core/types.js';

const DEMO_MESSAGE =
  'This is the public demo service-role key that every local Supabase install shares. It is harmless locally and opens no hosted project.';
const DEMO_HINT =
  'Nothing to change for local development. If you self-host Supabase, generate your own JWT secret and keys before deploying.';

/**
 * One critical finding per candidate of `kind`. The fingerprint uses the candidate's ordinal
 * among same-kind, same-variable, same-file candidates; never `redacted` or secret material.
 * The public local demo key is reported as low instead.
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
      severity: c.localDemo ? 'low' : 'critical',
      message: c.localDemo ? DEMO_MESSAGE : describe(c),
      file: c.at.file,
      line: c.at.line,
      fingerprint: fingerprint(ruleId, c.at.file, `${kind}\0${c.variable ?? ''}\0${n}`),
      hint: c.localDemo ? DEMO_HINT : hint,
    });
  }
  return findings;
}
