import { fingerprint } from '../../core/fingerprint.js';
import type { Finding, Rule, Severity, TableInfo } from '../../core/types.js';

const ID = 'supabase/rls-disabled';

function ident(s: string): string {
  return /^[a-z_][a-z0-9_]*$/.test(s) ? s : `"${s.replaceAll('"', '""')}"`;
}

function describe(t: TableInfo, qualified: string): { severity: Severity; message: string } {
  if (t.grantedTo.size > 0) {
    const roles = [...t.grantedTo]
      .sort()
      .map((r) => (r === 'public' ? 'PUBLIC' : r))
      .join(', ');
    return {
      severity: 'critical',
      message: `Table ${qualified} has row-level security disabled and is granted to ${roles} (reachable through the Data API).`,
    };
  }
  if (t.defaultsRevoked) {
    return {
      severity: 'low',
      message: `Table ${qualified} has row-level security disabled, but Data API access appears revoked.`,
    };
  }
  return {
    severity: 'high',
    message: `Table ${qualified} has row-level security disabled; on projects that auto-grant new tables it is readable with the public key.`,
  };
}

export const rlsDisabled: Rule = {
  id: ID,
  title: 'Row-level security disabled on an exposed table',
  defaultSeverity: 'high',
  docs: 'supabaserls-disabled',
  check(model, ctx) {
    const findings: Finding[] = [];
    for (const t of model.schema.tables.values()) {
      if (t.rlsEnabled || !ctx.config.exposedSchemas.includes(t.schema)) continue;
      const qualified = `${ident(t.schema)}.${ident(t.name)}`;
      const { severity, message } = describe(t, qualified);
      findings.push({
        ruleId: ID,
        severity,
        message,
        file: t.at.file,
        line: t.at.line,
        fingerprint: fingerprint(ID, t.at.file, `${t.schema}.${t.name}`),
        hint: `alter table ${qualified} enable row level security;`,
      });
    }
    return findings;
  },
};
