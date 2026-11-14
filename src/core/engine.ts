import { fingerprint } from './fingerprint.js';
import { sanitize } from './sanitize.js';
import type { Finding, ProjectModel, Rule, RuleContext } from './types.js';

function describe(err: unknown): string {
  try {
    const msg = (err as { message?: unknown } | null | undefined)?.message;
    if (msg !== undefined && msg !== null) return String(msg);
  } catch {
    // fall through
  }
  try {
    return String(err);
  } catch {
    return 'unknown error';
  }
}

function ruleError(id: string, err: unknown): Finding {
  return {
    ruleId: 'rule-error',
    severity: 'critical',
    file: '.',
    line: 1,
    diagnostic: true,
    message: `rule ${id} crashed: ${sanitize(describe(err))}`,
    fingerprint: fingerprint('rule-error', '.', id),
  };
}

async function runOne(rule: Rule, model: ProjectModel, ctx: RuleContext): Promise<Finding[]> {
  const override = ctx.config.rules[rule.id]?.severity;
  try {
    const found: unknown = await rule.check(model, ctx);
    if (!Array.isArray(found)) throw new Error('returned non-array');
    return (found as Finding[]).map((f) =>
      f.diagnostic === true
        ? f
        : {
            ...f,
            severity:
              override ?? (f.severity as Finding['severity'] | undefined) ?? rule.defaultSeverity,
          },
    );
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
