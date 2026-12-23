import { fingerprint } from '../../core/fingerprint.js';
import type { Finding, Rule, SchemaState, ViewInfo } from '../../core/types.js';
import { ident } from './sql-ident.js';

const ID = 'supabase/view-bypasses-rls';
const AUTH_USERS = 'auth.users';

/** Everyone who can query `view` could already read all of `table` through its own policies. */
function alreadyReadable(schema: SchemaState, table: string, view: ViewInfo): boolean {
  const anonCanQuery =
    !view.anonRevoked || view.grantedTo.has('anon') || view.grantedTo.has('public');
  return schema.policies.some(
    (p) =>
      `${p.schema}.${p.table}` === table &&
      p.permissive &&
      p.usingTrue &&
      (p.command === 'select' || p.command === 'all') &&
      (p.roles.length === 0 ||
        p.roles.some((r) => r === 'public' || r === 'anon') ||
        (p.roles.includes('authenticated') && !anonCanQuery)),
  );
}

/** The protected tables whose rows `view` shows, following the views it is built on. */
function exposedTables(
  schema: SchemaState,
  views: Map<string, ViewInfo>,
  view: ViewInfo,
): string[] {
  const exposed: string[] = [];
  const pending = new Set(view.checksCaller ? [] : view.reads);
  for (const name of pending) {
    const inner = views.get(name);
    if (inner) {
      if (!inner.checksCaller) for (const read of inner.reads) pending.add(read);
    } else if (
      name === AUTH_USERS ||
      (schema.tables.get(name)?.rlsEnabled && !alreadyReadable(schema, name, view))
    ) {
      exposed.push(name);
    }
  }
  return exposed.sort();
}

export const viewBypassesRls: Rule = {
  id: ID,
  title: 'View shows rows that row-level security protects',
  defaultSeverity: 'high',
  docs: 'supabaseview-bypasses-rls',
  check(model, ctx) {
    const findings: Finding[] = [];
    const views = new Map(model.schema.views.map((v) => [`${v.schema}.${v.name}`, v]));
    for (const v of model.schema.views) {
      if (v.securityInvoker || !ctx.config.exposedSchemas.includes(v.schema)) continue;
      if (v.defaultsRevoked && v.grantedTo.size === 0) continue;
      const tables = exposedTables(model.schema, views, v);
      if (tables.length === 0) continue;
      const view = `${ident(v.schema)}.${ident(v.name)}`;
      const sources = tables.map((t) => t.split('.').map(ident).join('.')).join(', ');
      findings.push({
        ruleId: ID,
        severity: tables.includes(AUTH_USERS) ? 'critical' : 'high',
        message: `View ${view} ignores the row-level security of ${sources} and shows its rows to anyone who can query the view.`,
        file: v.at.file,
        line: v.at.line,
        fingerprint: fingerprint(ID, v.at.file, `${v.schema}\0${v.name}`),
        // PostgreSQL has no security_invoker for materialized views
        hint: v.materialized
          ? `revoke all on ${view} from anon, authenticated;`
          : `alter view ${view} set (security_invoker = true);`,
      });
    }
    return findings;
  },
};
