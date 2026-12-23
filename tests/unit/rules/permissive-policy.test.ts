import { describe, expect, it } from 'vitest';
import { runRules } from '../../../src/core/engine.js';
import type { Config } from '../../../src/core/config.js';
import type { PolicyInfo, ProjectModel, RuleContext } from '../../../src/core/types.js';
import { permissivePolicy } from '../../../src/rules/supabase/permissive-policy.js';
import { allRules } from '../../../src/rules/index.js';
import { stubRegistry } from '../../helpers/stub-registry.js';

function policy(over: Partial<PolicyInfo> = {}): PolicyInfo {
  return {
    schema: 'public',
    table: 'notes',
    name: 'p',
    command: 'all',
    roles: ['anon'],
    usingTrue: true,
    checkTrue: false,
    permissive: true,
    at: { file: 'supabase/migrations/001.sql', line: 5 },
    ...over,
  };
}
function modelOf(...policies: PolicyInfo[]): ProjectModel {
  return {
    root: '/x',
    schema: { tables: new Map(), policies, buckets: [], views: [], functions: [] },
    secrets: [],
    dependencies: [],
  };
}
function ctx(over: Partial<Config> = {}): RuleContext {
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
    },
    registry: stubRegistry(),
  };
}
const run = async (m: ProjectModel, c = ctx()) => await permissivePolicy.check(m, c);

describe('supabase/permissive-policy', () => {
  it('is registered with the expected metadata', () => {
    expect(allRules).toContain(permissivePolicy);
    expect(permissivePolicy.id).toBe('supabase/permissive-policy');
    expect(permissivePolicy.defaultSeverity).toBe('high');
    expect(permissivePolicy.docs).toBe('supabasepermissive-policy');
  });

  it('flags FOR ALL to anon using (true) as high with the exact message and hint', async () => {
    const [f, ...rest] = await run(modelOf(policy()));
    expect(rest).toHaveLength(0);
    expect(f).toMatchObject({
      ruleId: 'supabase/permissive-policy',
      severity: 'high',
      file: 'supabase/migrations/001.sql',
      line: 5,
      message:
        'Policy "p" on public.notes allows ALL commands to anon with an always-true using expression.',
      hint: 'Replace true with an ownership check, e.g. using ((select auth.uid()) = user_id).',
    });
  });

  it('select is medium', async () => {
    const [f] = await run(modelOf(policy({ command: 'select' })));
    expect(f?.severity).toBe('medium');
    expect(f?.message).toContain('allows SELECT to anon');
  });

  it('insert with check (true) and no roles is high, to PUBLIC', async () => {
    const [f] = await run(
      modelOf(policy({ command: 'insert', roles: [], usingTrue: false, checkTrue: true })),
    );
    expect(f?.severity).toBe('high');
    expect(f?.message).toBe(
      'Policy "p" on public.notes allows INSERT to PUBLIC with an always-true with check expression.',
    );
  });

  it('names both expressions when both are true', async () => {
    const [f] = await run(modelOf(policy({ command: 'update', checkTrue: true })));
    expect(f?.message).toContain('an always-true using and with check expression.');
  });

  it('sorts roles and uppercases public', async () => {
    const [f] = await run(modelOf(policy({ roles: ['public', 'authenticated', 'anon'] })));
    expect(f?.message).toContain('to anon, authenticated, PUBLIC with');
  });

  it('ignores policies only for other roles', async () => {
    expect(await run(modelOf(policy({ roles: ['service_role'] })))).toHaveLength(0);
    expect(await run(modelOf(policy({ roles: ['postgres'] })))).toHaveLength(0);
    expect(await run(modelOf(policy({ roles: ['service_role', 'anon'] })))).toHaveLength(1);
  });

  it('ignores policies without an always-true expression', async () => {
    expect(await run(modelOf(policy({ usingTrue: false, checkTrue: false })))).toHaveLength(0);
  });

  it('restrictive policies are not findings', async () => {
    expect(await run(modelOf(policy({ permissive: false })))).toHaveLength(0);
  });

  it('is not filtered by exposedSchemas: storage.objects policies count', async () => {
    const [f] = await run(
      modelOf(policy({ schema: 'storage', table: 'objects', command: 'select' })),
    );
    expect(f).toMatchObject({ severity: 'medium' });
    expect(f?.message).toContain('on storage.objects allows SELECT');
  });

  it('quotes identifiers and doubles quotes in the policy name', async () => {
    const [f] = await run(modelOf(policy({ name: 'a"b', table: 'Notes' })));
    expect(f?.message).toContain('Policy "a""b" on public."Notes" allows');
  });

  it('fingerprints per schema.table.name, stable across line changes', async () => {
    const two = await run(modelOf(policy({ name: 'a' }), policy({ name: 'b' })));
    expect(two[0]?.fingerprint).not.toBe(two[1]?.fingerprint);
    const l1 = await run(modelOf(policy({ at: { file: 'm.sql', line: 1 } })));
    const l9 = await run(modelOf(policy({ at: { file: 'm.sql', line: 9 } })));
    expect(l1[0]?.fingerprint).toBe(l9[0]?.fingerprint);
  });

  it('a config severity override applies via the engine', async () => {
    const c = ctx({ rules: { 'supabase/permissive-policy': { severity: 'low' } } });
    const out = await runRules([permissivePolicy], modelOf(policy()), c);
    expect(out).toHaveLength(1);
    expect(out[0]?.severity).toBe('low');
  });

  it('policy "p.x" on t and policy x on "t.p" keep distinct fingerprints (I5)', async () => {
    const { extractSchema } = await import('../../../src/extractors/schema.js');
    const text = [
      'create table public.t (id int);',
      'create table public."t.p" (id int);',
      'create policy "p.x" on public.t for all to anon using (true);',
      'create policy x on public."t.p" for all to anon using (true);',
    ].join('\n');
    const { schema } = await extractSchema([
      { path: 'm.sql', absPath: '/r/m.sql', kind: 'sql', text, tracked: true },
    ]);
    const found = await runRules([permissivePolicy], { ...modelOf(), schema }, ctx());
    expect(found).toHaveLength(2);
    expect(new Set(found.map((f) => f.fingerprint)).size).toBe(2);
  });
});
