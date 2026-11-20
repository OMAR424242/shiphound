import { fingerprint } from './fingerprint.js';
import { depKey, isAllowed, registryLabel } from './deps.js';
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

/** Report order: file, line, rule id, message. */
export function compareFindings(a: Finding, b: Finding): number {
  return (
    cmp(a.file, b.file) || a.line - b.line || cmp(a.ruleId, b.ruleId) || cmp(a.message, b.message)
  );
}

function unverifiedDiagnostics(model: ProjectModel, ctx: RuleContext): Finding[] {
  const reasons = new Map<string, string>();
  for (const u of ctx.registry.unverified()) reasons.set(`${u.ecosystem}:${u.name}`, u.reason);
  const out: Finding[] = [];
  for (const d of model.dependencies) {
    if (isAllowed(d.name, ctx.config.allowPackages)) continue;
    const key = depKey(d);
    const reason = reasons.get(key);
    if (reason === undefined) continue;
    out.push({
      ruleId: 'lookup-unverified',
      severity: 'low',
      diagnostic: true,
      file: d.at.file,
      line: d.at.line,
      message: `Could not verify ${registryLabel(d.ecosystem)} package '${d.name}' (${reason}).`,
      fingerprint: fingerprint('lookup-unverified', d.at.file, key),
    });
  }
  return out;
}

function safeUnverified(model: ProjectModel, ctx: RuleContext): Finding[] {
  try {
    return unverifiedDiagnostics(model, ctx);
  } catch (err) {
    return [ruleError('lookup-unverified', err)];
  }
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
  const diagnostics = safeUnverified(model, ctx);
  for (const f of [...batches.flat(), ...diagnostics]) {
    if (seen.has(f.fingerprint)) continue;
    seen.add(f.fingerprint);
    out.push(f);
  }
  return out.sort(compareFindings);
}
