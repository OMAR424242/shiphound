import picomatch from 'picomatch';
import { describe, expect, it, vi } from 'vitest';
import { runRules } from '../../../src/core/engine.js';
import type { Config } from '../../../src/core/config.js';
import type { Dependency, ProjectModel, Rule, RuleContext } from '../../../src/core/types.js';
import { isAllowed } from '../../../src/core/deps.js';
import { allRules } from '../../../src/rules/index.js';
import { depsNotFound } from '../../../src/rules/deps/not-found.js';
import { depsRecentlyPublished } from '../../../src/rules/deps/recently-published.js';
import { scriptedRegistry, type ScriptedRegistry } from '../../helpers/stub-registry.js';

const DAY = 86_400_000;
const ago = (days: number): Date => new Date(Date.now() - days * DAY - 1000);

function dep(name: string, over: Partial<Dependency> = {}): Dependency {
  return {
    ecosystem: 'npm',
    name,
    spec: '^1.0.0',
    at: { file: 'package.json', line: 5 },
    ...over,
  };
}
function modelOf(...dependencies: Dependency[]): ProjectModel {
  return {
    root: '/x',
    schema: { tables: new Map(), policies: [], buckets: [], views: [], functions: [] },
    secrets: [],
    dependencies,
  };
}
function ctx(registry: ScriptedRegistry, over: Partial<Config> = {}): RuleContext {
  return {
    config: {
      failOn: 'high',
      minPackageAgeDays: 14,
      exposedSchemas: ['public'],
      ignore: [],
      clientGlobs: [],
      serverGlobs: [],
      allowPackages: [],
      rules: {},
      ...over,
    } as Config,
    registry,
  };
}

describe('deps/not-found', () => {
  it('flags a missing package as high at its location', async () => {
    const reg = scriptedRegistry({ 'npm:ghost-pkg': { status: 'not-found' } });
    const out = await depsNotFound.check(modelOf(dep('ghost-pkg')), ctx(reg));
    expect(out).toHaveLength(1);
    expect(out[0]).toMatchObject({
      ruleId: 'deps/not-found',
      severity: 'high',
      file: 'package.json',
      line: 5,
      message: "Package 'ghost-pkg' does not exist on npm; it may be hallucinated or misspelled.",
      hint: 'Remove it or fix the name. Never install a package suggested by an AI without checking it exists.',
    });
  });

  it('uses PyPI label for pypi', async () => {
    const reg = scriptedRegistry({ 'pypi:nope': { status: 'not-found' } });
    const out = await depsNotFound.check(modelOf(dep('nope', { ecosystem: 'pypi' })), ctx(reg));
    expect(out[0]?.message).toContain('on PyPI;');
  });

  it('gives the private-package hint for scoped npm names', async () => {
    const reg = scriptedRegistry({ 'npm:@acme/x': { status: 'not-found' } });
    const out = await depsNotFound.check(modelOf(dep('@acme/x')), ctx(reg));
    expect(out[0]?.hint).toBe(
      'Private package? Add its scope to allowPackages (e.g. "@acme/*") or map it in .npmrc.',
    );
  });

  it('makes no lookup for allowlisted names (glob and exact)', async () => {
    const reg = scriptedRegistry({ 'npm:@acme/x': { status: 'not-found' } });
    const c = ctx(reg, { allowPackages: ['@acme/*', 'exact-one'] });
    const out = await depsNotFound.check(modelOf(dep('@acme/x'), dep('exact-one')), c);
    expect(out).toEqual([]);
    expect(reg.calls).toEqual([]);
  });

  it('matches PyPI allowPackages entries after PEP 503 normalization (M3)', async () => {
    const reg = scriptedRegistry({
      'pypi:my-pkg': { status: 'not-found' },
      'pypi:Other.Lib': { status: 'not-found' },
      'npm:my-pkg': { status: 'not-found' },
    });
    const pypi = { ecosystem: 'pypi' as const, at: { file: 'requirements.txt', line: 1 } };
    const c = ctx(reg, { allowPackages: ['My_Pkg', 'other-lib'] });
    const out = await depsNotFound.check(
      modelOf(dep('my-pkg', pypi), dep('Other.Lib', pypi), dep('my-pkg')),
      c,
    );
    // npm names are not normalized: only the npm my-pkg is reported
    expect(out.map((f) => f.file)).toEqual(['package.json']);
    expect(reg.calls).toEqual(['npm:my-pkg']);
  });

  it('yields nothing for found and unverified', async () => {
    const reg = scriptedRegistry({
      'npm:ok': { status: 'found', createdAt: ago(900) },
      'npm:flaky': { status: 'unverified', reason: 'timeout' },
    });
    expect(await depsNotFound.check(modelOf(dep('ok'), dep('flaky')), ctx(reg))).toEqual([]);
  });

  it('looks up once but reports each manifest occurrence', async () => {
    const reg = scriptedRegistry({ 'npm:ghost': { status: 'not-found' } });
    const m = modelOf(dep('ghost'), dep('ghost', { at: { file: 'web/package.json', line: 3 } }));
    const out = await depsNotFound.check(m, ctx(reg));
    expect(out).toHaveLength(2);
    expect(new Set(out.map((f) => f.fingerprint)).size).toBe(2);
    expect(reg.calls).toEqual(['npm:ghost']);
  });
});

describe('deps/recently-published', () => {
  it('flags a package published 3 days ago as medium', async () => {
    const reg = scriptedRegistry({ 'npm:fresh': { status: 'found', createdAt: ago(3) } });
    const out = await depsRecentlyPublished.check(modelOf(dep('fresh')), ctx(reg));
    expect(out).toHaveLength(1);
    expect(out[0]).toMatchObject({
      ruleId: 'deps/recently-published',
      severity: 'medium',
      message: "Package 'fresh' was first published 3 days ago on npm (threshold: 14 days).",
      hint: 'Check the publisher and source repository before installing; brand-new packages are a common slopsquatting vector.',
    });
  });

  it('uses singular day for 1 and clamps future dates to 0', async () => {
    const reg = scriptedRegistry({
      'npm:one': { status: 'found', createdAt: ago(1) },
      'npm:future': { status: 'found', createdAt: new Date(Date.now() + 5 * DAY) },
    });
    const out = await depsRecentlyPublished.check(modelOf(dep('one'), dep('future')), ctx(reg));
    expect(out[0]?.message).toContain('1 day ago');
    expect(out[1]?.message).toContain('0 days ago');
  });

  it('ignores 30-day-old packages, flips with minPackageAgeDays 60', async () => {
    const reg = scriptedRegistry({ 'npm:mid': { status: 'found', createdAt: ago(30) } });
    expect(await depsRecentlyPublished.check(modelOf(dep('mid')), ctx(reg))).toEqual([]);
    const out = await depsRecentlyPublished.check(
      modelOf(dep('mid')),
      ctx(reg, { minPackageAgeDays: 60 }),
    );
    expect(out).toHaveLength(1);
    expect(out[0]?.message).toContain('(threshold: 60 days)');
  });

  it('no finding for null createdAt, not-found or unverified', async () => {
    const reg = scriptedRegistry({
      'npm:a': { status: 'found', createdAt: null },
      'npm:b': { status: 'not-found' },
      'npm:c': { status: 'unverified', reason: 'network' },
    });
    const out = await depsRecentlyPublished.check(modelOf(dep('a'), dep('b'), dep('c')), ctx(reg));
    expect(out).toEqual([]);
  });

  it('skips allowlisted names without lookup', async () => {
    const reg = scriptedRegistry({ 'npm:fresh': { status: 'found', createdAt: ago(1) } });
    const out = await depsRecentlyPublished.check(
      modelOf(dep('fresh')),
      ctx(reg, { allowPackages: ['fre*'] }),
    );
    expect(out).toEqual([]);
    expect(reg.calls).toEqual([]);
  });
});

describe('lookup-unverified diagnostics via runRules', () => {
  it('emits one diagnostic per occurrence with the reason, and no deps finding', async () => {
    const reg = scriptedRegistry({
      'pypi:flaky': { status: 'unverified', reason: 'rate-limited' },
    });
    const m = modelOf(
      dep('flaky', { ecosystem: 'pypi' }),
      dep('flaky', { ecosystem: 'pypi', at: { file: 'sub/requirements.txt', line: 2 } }),
    );
    const out = await runRules(allRules, m, ctx(reg));
    expect(out.filter((f) => f.ruleId.startsWith('deps/'))).toEqual([]);
    const diags = out.filter((f) => f.ruleId === 'lookup-unverified');
    expect(diags).toHaveLength(2);
    expect(diags[0]).toMatchObject({
      severity: 'low',
      diagnostic: true,
      message: "Could not verify PyPI package 'flaky' (rate-limited).",
    });
    expect(reg.calls).toEqual(['pypi:flaky']);
  });

  it('skips allowlisted names', async () => {
    const reg = scriptedRegistry({ 'npm:@acme/x': { status: 'unverified', reason: 'offline' } });
    reg.lookup('npm', '@acme/x').catch(() => undefined);
    const out = await runRules(
      allRules,
      modelOf(dep('@acme/x')),
      ctx(reg, { allowPackages: ['@acme/*'] }),
    );
    expect(out).toEqual([]);
  });
});

describe('runRules unverified step hardening', () => {
  it('turns a throwing registry.unverified() into one rule-error and keeps other findings', async () => {
    const reg = scriptedRegistry({ 'npm:ghost': { status: 'not-found' } });
    reg.unverified = () => {
      throw new Error('boom');
    };
    const out = await runRules(allRules, modelOf(dep('ghost')), ctx(reg));
    expect(out.filter((f) => f.ruleId === 'rule-error')).toHaveLength(1);
    expect(out.some((f) => f.ruleId === 'deps/not-found')).toBe(true);
  });

  it('keeps lookup-unverified at low when a deps rule severity is overridden', async () => {
    const reg = scriptedRegistry({ 'npm:flaky': { status: 'unverified', reason: 'timeout' } });
    const out = await runRules(
      allRules,
      modelOf(dep('flaky')),
      ctx(reg, { rules: { 'deps/not-found': { severity: 'critical' } } }),
    );
    expect(out.find((f) => f.ruleId === 'lookup-unverified')?.severity).toBe('low');
  });

  it('emits no diagnostics and makes no lookups when both deps rules are disabled', async () => {
    const reg = scriptedRegistry({ 'npm:flaky': { status: 'unverified', reason: 'timeout' } });
    const out = await runRules(
      allRules,
      modelOf(dep('flaky')),
      ctx(reg, {
        rules: {
          'deps/not-found': { enabled: false },
          'deps/recently-published': { enabled: false },
        },
      }),
    );
    expect(reg.calls).toEqual([]);
    expect(out.filter((f) => f.ruleId === 'lookup-unverified')).toEqual([]);
  });

  it('emits diagnostics for lookups made by a non-deps rule', async () => {
    const reg = scriptedRegistry({ 'npm:flaky': { status: 'unverified', reason: 'timeout' } });
    const custom: Rule = {
      id: 'custom/looker',
      title: 'looker',
      defaultSeverity: 'low',
      docs: 'customlooker',
      async check(model, c) {
        for (const d of model.dependencies) await c.registry.lookup(d.ecosystem, d.name);
        return [];
      },
    };
    const out = await runRules([custom], modelOf(dep('flaky')), ctx(reg));
    expect(out.filter((f) => f.ruleId === 'lookup-unverified')).toHaveLength(1);
  });
});

describe('isAllowed globs', () => {
  it('normalizes PyPI names and entries (lowercase, runs of -_. to -) (M3)', () => {
    expect(isAllowed('my-pkg', ['My_Pkg'], 'pypi')).toBe(true);
    expect(isAllowed('My__Pkg', ['my-*'], 'pypi')).toBe(true);
    expect(isAllowed('my-pkg', ['My_Pkg'], 'npm')).toBe(false);
    expect(isAllowed('my-pkg', ['My_Pkg'])).toBe(false);
  });
  it('** matches scoped names', () => {
    expect(isAllowed('@acme/x', ['@acme/**'])).toBe(true);
  });
  it('plain * matches unscoped but not scoped names', () => {
    expect(isAllowed('lodash', ['*'])).toBe(true);
    expect(isAllowed('@acme/x', ['*'])).toBe(false);
  });
  it('invalid globs do not throw and match nothing', () => {
    expect(isAllowed('lodash', ['[', '{a'])).toBe(false);
  });
  it('a throwing matcher yields false for that entry and later entries are still checked', () => {
    // picomatch does not throw on any string pattern we could find, so force it.
    const spy = vi.spyOn(picomatch, 'isMatch').mockImplementation((_n, p) => {
      if (p === 'bad') throw new Error('boom');
      return p === 'good';
    });
    try {
      expect(isAllowed('lodash', ['bad'])).toBe(false);
      expect(isAllowed('lodash', ['bad', 'good'])).toBe(true);
    } finally {
      spy.mockRestore();
    }
  });
});
