import { fingerprint } from '../../core/fingerprint.js';
import type { Finding, FunctionInfo, Rule, Severity } from '../../core/types.js';
import { ident } from './sql-ident.js';

const ID = 'supabase/security-definer-function';

/** Who can call the function through the API; undefined when nobody can. */
function audience(f: FunctionInfo): { severity: Severity; who: string } | undefined {
  const { public: everyone, anon, authenticated } = f.execute;
  // most functions that only read are public on purpose: statistics, leaderboards, previews
  const writes = f.access === 'write';
  if (everyone === 'granted' || anon === 'granted') {
    return { severity: writes ? 'high' : 'low', who: 'anyone with the public key can call it' };
  }
  if (authenticated === 'granted') {
    return { severity: writes ? 'medium' : 'low', who: 'any signed-in user can call it' };
  }
  if (anon === 'default' || authenticated === 'default') {
    return {
      severity: 'low',
      who: 'older Supabase projects still let API users call it, because revoking from PUBLIC leaves their direct grants',
    };
  }
  return undefined;
}

export const securityDefinerFunction: Rule = {
  id: ID,
  title: 'Function anyone can call bypasses row-level security',
  defaultSeverity: 'high',
  docs: 'supabasesecurity-definer-function',
  check(model, ctx) {
    const findings: Finding[] = [];
    for (const f of model.schema.functions) {
      if (!f.securityDefiner || !ctx.config.exposedSchemas.includes(f.schema)) continue;
      if (f.checksCaller || f.access === 'none' || f.returns === 'trigger') continue;
      // yes/no helpers must stay callable for the policies that use them
      if (f.returns === 'boolean' && f.access === 'read') continue;
      const reach = audience(f);
      if (!reach) continue;
      const name = `${ident(f.schema)}.${ident(f.name)}`;
      const does = f.access === 'write' ? 'changes' : 'reads';
      findings.push({
        ruleId: ID,
        severity: reach.severity,
        message: `Function ${name} ${does} data with its owner's rights and never checks who is calling; ${reach.who}.`,
        file: f.at.file,
        line: f.at.line,
        fingerprint: fingerprint(ID, f.at.file, `${f.schema}\0${f.name}\0${f.args.join()}`),
        hint: `revoke execute on function ${name}(${f.args.join(', ')}) from public, anon, authenticated;`,
      });
    }
    return findings;
  },
};
