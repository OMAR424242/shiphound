import { fingerprint } from '../../core/fingerprint.js';
import type { Finding, PolicyInfo, Rule } from '../../core/types.js';
import { policyLabel, reachesApiRoles } from './policy-shared.js';

const ID = 'supabase/permissive-policy';
function clauses(using: boolean | undefined, check: boolean | undefined): string {
  if (using && check) return 'using and with check';
  return using ? 'using' : 'with check';
}

function describe(p: PolicyInfo): string | undefined {
  const command = p.command === 'all' ? 'ALL commands' : p.command.toUpperCase();
  if (p.usingTrue || p.checkTrue) {
    const roles =
      p.roles.length === 0
        ? 'PUBLIC'
        : [...p.roles]
            .sort()
            .map((r) => (r === 'public' ? 'PUBLIC' : r))
            .join(', ');
    return `${policyLabel(p)} allows ${command} to ${roles} with an always-true ${clauses(p.usingTrue, p.checkTrue)} expression.`;
  }
  if (p.usingSignedInOnly || p.checkSignedInOnly) {
    return `${policyLabel(p)} allows ${command} on every row to any signed-in user: its ${clauses(p.usingSignedInOnly, p.checkSignedInOnly)} expression only checks that someone is signed in.`;
  }
  return undefined;
}

export const permissivePolicy: Rule = {
  id: ID,
  title: 'RLS policy allows everything',
  defaultSeverity: 'high',
  docs: 'supabasepermissive-policy',
  check(model) {
    const findings: Finding[] = [];
    // Deliberately not filtered by exposedSchemas: storage.objects is exposed via the Storage API.
    for (const p of model.schema.policies) {
      if (!p.permissive || !reachesApiRoles(p)) continue;
      const message = describe(p);
      if (message === undefined) continue;
      findings.push({
        ruleId: ID,
        severity: p.command === 'select' ? 'medium' : 'high',
        message,
        file: p.at.file,
        line: p.at.line,
        fingerprint: fingerprint(ID, p.at.file, `${p.schema}\0${p.table}\0${p.name}`),
        hint: `${p.usingTrue || p.checkTrue ? 'Replace true with' : 'Add'} an ownership check, e.g. using ((select auth.uid()) = user_id).`,
      });
    }
    return findings;
  },
};
