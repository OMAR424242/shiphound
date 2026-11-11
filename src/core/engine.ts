import { fingerprint } from './fingerprint.js';
import { sanitize } from './sanitize.js';
import type { Finding, ProjectModel, Rule, RuleContext } from './types.js';

function ruleError(id: string, err: unknown): Finding {
  const raw = (err as { message?: unknown } | null | undefined)?.message ?? err;
  return {
    ruleId: 'rule-error',
    severity: 'critical',
    file: '.',
    line: 1,
    diagnostic: true,
    message: `rule ${id} crashed: ${sanitize(String(raw))}`,
    fingerprint: fingerprint('rule-error', '.', id),
  };
}

async function runOne(rule: Rule, model: ProjectModel, ctx: RuleContext): Promise<Finding[]> {
  const override = ctx.config.rules[rule.id]?.severity;
  try {
    const found = await rule.check(model, ctx);
    return found.map((f) => ({
      ...f,
      severity: override ?? (f.severity as Finding['severity'] | undefined) ?? rule.defaultSeverity,
    }));
  } catch (err) {
    return [ruleError(rule.id, err)];
  }
}

function cmp(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}

export async function runRules(
  rules: Rule[],
  model: ProjectModel,
  ctx: RuleContext,
): Promise<Finding[]> {
  const enabled = rules.filter((r) => ctx.config.rules[r.id]?.enabled !== false);
  const batches = await Promise.all(enabled.map((r) => runOne(r, model, ctx)));
  const seen = new Set<string>();
  const out: Finding[] = [];
  for (const f of batches.flat()) {
    if (seen.has(f.fingerprint)) continue;
    seen.add(f.fingerprint);
    out.push(f);
  }
  return out.sort(
    (a, b) =>
      cmp(a.file, b.file) ||
      a.line - b.line ||
      cmp(a.ruleId, b.ruleId) ||
      cmp(a.message, b.message),
  );
}
