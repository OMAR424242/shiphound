import { describe, expect, it } from 'vitest';
import { runRules } from '../../src/core/engine.js';
import type { Config } from '../../src/core/config.js';
import { fingerprint } from '../../src/core/fingerprint.js';
import type { Finding, ProjectModel, Rule, RuleContext } from '../../src/core/types.js';
import { allRules } from '../../src/rules/index.js';
import { stubRegistry } from '../helpers/stub-registry.js';

const model: ProjectModel = {
  root: '/x',
  schema: { tables: new Map(), policies: [], buckets: [], views: [], functions: [] },
  secrets: [],
  dependencies: [],
};

function config(rules: Config['rules'] = {}): Config {
  return {
    failOn: 'high',
    minPackageAgeDays: 14,
    exposedSchemas: ['public'],
    ignore: [],
    clientGlobs: [],
    serverGlobs: [],
    allowPackages: [],
    rules,
  };
}
const ctx = (rules: Config['rules'] = {}): RuleContext => ({
  config: config(rules),
  registry: stubRegistry(),
});

function finding(ruleId: string, file: string, line: number, key = '', msg = 'm'): Finding {
  return {
    ruleId,
    severity: 'low',
    message: msg,
    file,
    line,
    fingerprint: fingerprint(ruleId, file, key || String(line)),
  };
}

function rule(id: string, check: Rule['check'], defaultSeverity: Rule['defaultSeverity'] = 'high') {
  return { id, title: id, defaultSeverity, docs: id, check } satisfies Rule;
}

describe('runRules', () => {
  it('collects and sorts findings by file, line, ruleId', async () => {
    const a = rule('supabase/a', () => [
      finding('supabase/a', 'b.sql', 2),
      finding('supabase/a', 'a.sql', 10),
    ]);
    const b = rule('supabase/b', () => [
      finding('supabase/b', 'a.sql', 9),
      finding('supabase/b', 'a.sql', 10),
    ]);
    const out = await runRules([a, b], model, ctx());
    expect(out.map((f) => `${f.file}:${f.line}:${f.ruleId}`)).toEqual([
      'a.sql:9:supabase/b',
      'a.sql:10:supabase/a',
      'a.sql:10:supabase/b',
      'b.sql:2:supabase/a',
    ]);
  });

  it('sorts line numerically and by code unit, not locale', async () => {
    const r = rule('supabase/a', () => [
      finding('supabase/a', 'a', 10),
      finding('supabase/a', 'a', 2),
      finding('supabase/a', 'B', 1),
      finding('supabase/a', 'a', 2, 'k2', 'a-msg'),
    ]);
    const out = await runRules([r], model, ctx());
    expect(out.map((f) => `${f.file}:${f.line}:${f.message}`)).toEqual([
      'B:1:m',
      'a:2:a-msg',
      'a:2:m',
      'a:10:m',
    ]);
  });

  it('does not invoke disabled rules', async () => {
    let called = false;
    const r = rule('supabase/a', () => {
      called = true;
      return [];
    });
    await runRules([r], model, ctx({ 'supabase/a': { enabled: false } }));
    expect(called).toBe(false);
  });

  it('applies severity override to every finding of the rule', async () => {
    const r = rule('supabase/a', () => [
      finding('supabase/a', 'a', 1),
      finding('supabase/a', 'a', 2),
    ]);
    const out = await runRules([r], model, ctx({ 'supabase/a': { severity: 'critical' } }));
    expect(out.map((f) => f.severity)).toEqual(['critical', 'critical']);
  });

  it("keeps a finding's own severity without override and defaults when unset", async () => {
    const r = rule(
      'supabase/a',
      () => [
        { ...finding('supabase/a', 'a', 1), severity: 'medium' },
        { ...finding('supabase/a', 'a', 2), severity: undefined } as unknown as Finding,
      ],
      'high',
    );
    const out = await runRules([r], model, ctx());
    expect(out.map((f) => f.severity)).toEqual(['medium', 'high']);
  });

  it('collapses duplicate fingerprints, keeping the first', async () => {
    const r = rule('supabase/a', () => [
      finding('supabase/a', 'a', 1, 'same', 'first'),
      finding('supabase/a', 'a', 1, 'same', 'second'),
    ]);
    const out = await runRules([r], model, ctx());
    expect(out).toHaveLength(1);
    expect(out[0]?.message).toBe('first');
  });

  it('awaits async rules', async () => {
    const r = rule('deps/a', async () => {
      await Promise.resolve();
      return [finding('deps/a', 'package.json', 3)];
    });
    expect(await runRules([r], model, ctx())).toHaveLength(1);
  });

  it('turns a sync throw into a rule-error diagnostic and still runs the others', async () => {
    const bad = rule('supabase/bad', () => {
      throw new Error('boom\nat stack');
    });
    const good = rule('supabase/good', () => [finding('supabase/good', 'a', 1)]);
    const out = await runRules([bad, good], model, ctx({ 'supabase/bad': { severity: 'low' } }));
    const err = out.find((f) => f.ruleId === 'rule-error');
    expect(err).toEqual({
      ruleId: 'rule-error',
      severity: 'critical',
      file: '.',
      line: 1,
      diagnostic: true,
      message: 'rule supabase/bad crashed: boomat stack',
      fingerprint: fingerprint('rule-error', '.', 'supabase/bad'),
    });
    expect(out.filter((f) => f.ruleId === 'rule-error')).toHaveLength(1);
    expect(out.some((f) => f.ruleId === 'supabase/good')).toBe(true);
  });

  it('turns an async rejection (including non-Error) into a rule-error diagnostic', async () => {
    const bad = rule('deps/bad', () => Promise.reject('plain string'));
    const out = await runRules([bad], model, ctx());
    expect(out).toHaveLength(1);
    expect(out[0]?.message).toBe('rule deps/bad crashed: plain string');
  });
});

describe('runRules robustness', () => {
  it('never applies the severity override to diagnostic findings', async () => {
    const r = rule('supabase/a', () => [
      finding('supabase/a', 'a', 1),
      { ...finding('supabase/a', 'a', 2), diagnostic: true, severity: 'medium' },
    ]);
    const out = await runRules([r], model, ctx({ 'supabase/a': { severity: 'critical' } }));
    expect(out.map((f) => f.severity)).toEqual(['critical', 'medium']);
  });

  it('turns a non-array return into a rule-error', async () => {
    const bad = rule('supabase/bad', () => undefined as unknown as Finding[]);
    const out = await runRules([bad], model, ctx());
    expect(out).toHaveLength(1);
    expect(out[0]?.ruleId).toBe('rule-error');
    expect(out[0]?.message).toBe('rule supabase/bad crashed: returned non-array');
  });

  it('survives an unstringifiable rejection and keeps other results', async () => {
    const bad = rule('deps/bad', () => Promise.reject(Object.create(null)));
    const good = rule('supabase/good', () => [finding('supabase/good', 'a', 1)]);
    const out = await runRules([bad, good], model, ctx());
    expect(out.map((f) => f.ruleId).sort()).toEqual(['rule-error', 'supabase/good']);
    expect(out.find((f) => f.ruleId === 'rule-error')?.message).toBe(
      'rule deps/bad crashed: unknown error',
    );
  });
});

describe('allRules', () => {
  it('has well-formed, unique ids', () => {
    const ids = allRules.map((r) => r.id);
    for (const id of ids) expect(id).toMatch(/^(supabase|deps)\/[a-z-]+$/);
    expect(new Set(ids).size).toBe(ids.length);
  });
});
