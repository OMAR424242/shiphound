import { fingerprint } from '../../core/fingerprint.js';
import type { Finding, PolicyInfo, Rule } from '../../core/types.js';
import { ident } from './sql-ident.js';

const ID = 'supabase/permissive-policy';
const API_ROLES = new Set(['anon', 'authenticated', 'public']);

const reachesApiRoles = (p: PolicyInfo): boolean =>
  p.roles.length === 0 || p.roles.some((r) => API_ROLES.has(r));

function expressions(p: PolicyInfo): string {
  if (p.usingTrue && p.checkTrue) return 'using and with check';
  return p.usingTrue ? 'using' : 'with check';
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
      if (!p.permissive || !(p.usingTrue || p.checkTrue) || !reachesApiRoles(p)) continue;
      const command = p.command === 'all' ? 'ALL commands' : p.command.toUpperCase();
      const roles =
        p.roles.length === 0
          ? 'PUBLIC'
          : [...p.roles]
              .sort()
              .map((r) => (r === 'public' ? 'PUBLIC' : r))
              .join(', ');
      findings.push({
        ruleId: ID,
        severity: p.command === 'select' ? 'medium' : 'high',
        message: `Policy "${p.name.replaceAll('"', '""')}" on ${ident(p.schema)}.${ident(p.table)} allows ${command} to ${roles} with an always-true ${expressions(p)} expression.`,
        file: p.at.file,
        line: p.at.line,
        fingerprint: fingerprint(ID, p.at.file, `${p.schema}\0${p.table}\0${p.name}`),
        hint: 'Replace true with an ownership check, e.g. using ((select auth.uid()) = user_id).',
      });
    }
    return findings;
  },
};
