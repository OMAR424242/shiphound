import { describe, expect, it } from 'vitest';
import { runRules } from '../../../src/core/engine.js';
import type { Config } from '../../../src/core/config.js';
import type { ApiRole, ProjectModel, RuleContext, TableInfo } from '../../../src/core/types.js';
import { rlsDisabled } from '../../../src/rules/supabase/rls-disabled.js';
import { allRules } from '../../../src/rules/index.js';
import { extractSchema } from '../../../src/extractors/schema.js';
import { stubRegistry } from '../../helpers/stub-registry.js';

function table(over: Partial<Omit<TableInfo, 'grantedTo'>> & { grantedTo?: ApiRole[] } = {}) {
  const { grantedTo, ...rest } = over;
  return {
    schema: 'public',
    name: 'notes',
    rlsEnabled: false,
    at: { file: 'supabase/migrations/001.sql', line: 3 },
    grantedTo: new Set<ApiRole>(grantedTo ?? []),
    defaultsRevoked: false,
    ...rest,
  } satisfies TableInfo;
}
function modelOf(...tables: TableInfo[]): ProjectModel {
  return {
    root: '/x',
    schema: {
      tables: new Map(tables.map((t) => [`${t.schema}.${t.name}`, t])),
      policies: [],
      buckets: [],
      views: [],
      functions: [],
    },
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
const run = async (m: ProjectModel, c = ctx()) => await rlsDisabled.check(m, c);

describe('supabase/rls-disabled', () => {
  it('is registered with the expected metadata', () => {
    expect(allRules).toContain(rlsDisabled);
    expect(rlsDisabled.id).toBe('supabase/rls-disabled');
    expect(rlsDisabled.defaultSeverity).toBe('high');
    expect(rlsDisabled.docs).toBe('supabaserls-disabled');
  });

  it('flags a table without RLS as high at its location', async () => {
    const [f, ...rest] = await run(modelOf(table()));
    expect(rest).toHaveLength(0);
    expect(f).toMatchObject({
      ruleId: 'supabase/rls-disabled',
      severity: 'high',
      file: 'supabase/migrations/001.sql',
      line: 3,
      message:
        'Table public.notes has row-level security disabled; on projects that auto-grant new tables it is readable with the public key.',
      hint: 'alter table public.notes enable row level security;',
    });
  });

  it('is critical when granted, listing sorted roles with PUBLIC uppercased', async () => {
    const [f] = await run(modelOf(table({ grantedTo: ['public', 'authenticated', 'anon'] })));
    expect(f?.severity).toBe('critical');
    expect(f?.message).toBe(
      'Table public.notes has row-level security disabled and is granted to anon, authenticated, PUBLIC (reachable through the Data API).',
    );
  });

  it('is critical for a single anon grant', async () => {
    const [f] = await run(modelOf(table({ grantedTo: ['anon'] })));
    expect(f?.severity).toBe('critical');
    expect(f?.message).toContain('granted to anon (reachable');
  });

  it('is low when defaults are revoked and nothing is granted', async () => {
    const [f] = await run(modelOf(table({ defaultsRevoked: true })));
    expect(f?.severity).toBe('low');
    expect(f?.message).toBe(
      'Table public.notes has row-level security disabled, but Data API access appears revoked.',
    );
  });

  it('an explicit grant wins over defaultsRevoked', async () => {
    const [f] = await run(modelOf(table({ defaultsRevoked: true, grantedTo: ['authenticated'] })));
    expect(f?.severity).toBe('critical');
  });

  it('skips tables with RLS enabled', async () => {
    expect(await run(modelOf(table({ rlsEnabled: true })))).toHaveLength(0);
  });

  it('honors exposedSchemas', async () => {
    const m = modelOf(table({ schema: 'private' }));
    expect(await run(m)).toHaveLength(0);
    const out = await run(m, ctx({ exposedSchemas: ['private'] }));
    expect(out).toHaveLength(1);
    expect(out[0]?.hint).toBe('alter table private.notes enable row level security;');
  });

  it('gives distinct fingerprints per table, stable across line changes', async () => {
    const two = await run(modelOf(table({ name: 'a' }), table({ name: 'b' })));
    expect(two).toHaveLength(2);
    expect(two[0]?.fingerprint).not.toBe(two[1]?.fingerprint);
    const l1 = await run(modelOf(table({ at: { file: 'm.sql', line: 1 } })));
    const l9 = await run(modelOf(table({ at: { file: 'm.sql', line: 9 } })));
    expect(l1[0]?.fingerprint).toBe(l9[0]?.fingerprint);
  });

  it('double-quotes identifiers that need it, in message and hint', async () => {
    const [f] = await run(modelOf(table({ name: 'Notes' }), table({ name: '1st' })));
    expect(f?.message).toContain('Table public."Notes" has');
    expect(f?.hint).toBe('alter table public."Notes" enable row level security;');
    const out = await run(modelOf(table({ name: '1st' })));
    expect(out[0]?.hint).toBe('alter table public."1st" enable row level security;');
  });

  it('escapes embedded double quotes', async () => {
    const [f] = await run(modelOf(table({ name: 'a"b' })));
    expect(f?.hint).toBe('alter table public."a""b" enable row level security;');
  });

  it('a config severity override replaces the computed severity via the engine', async () => {
    const c = ctx({ rules: { 'supabase/rls-disabled': { severity: 'low' } } });
    const out = await runRules([rlsDisabled], modelOf(table({ grantedTo: ['anon'] })), c);
    expect(out).toHaveLength(1);
    expect(out[0]?.severity).toBe('low');
  });

  it('keeps the fingerprint stable when blank lines shift the finding (end to end)', async () => {
    const file = (text: string) => ({
      path: 'm.sql',
      absPath: '/r/m.sql',
      kind: 'sql' as const,
      text,
      tracked: true,
    });
    const find = async (text: string) => {
      const { schema } = await extractSchema([file(text)]);
      return await run({ ...modelOf(), schema });
    };
    const a = await find('create table notes (id int);');
    const b = await find('\n\n\n-- moved\n\ncreate table notes (id int);');
    expect(a[0]?.line).toBe(1);
    expect(b[0]?.line).toBe(6);
    expect(a[0]?.fingerprint).toBe(b[0]?.fingerprint);
  });

  it('"a.b".c and a."b.c" keep distinct fingerprints (I5)', async () => {
    const one = table({ schema: 'a.b', name: 'c' });
    const two = table({ schema: 'a', name: 'b.c' });
    const model: ProjectModel = {
      ...modelOf(),
      schema: {
        tables: new Map([
          ['one', one],
          ['two', two],
        ]),
        policies: [],
        buckets: [],
        views: [],
        functions: [],
      },
    };
    const found = await runRules([rlsDisabled], model, ctx({ exposedSchemas: ['a', 'a.b'] }));
    expect(found).toHaveLength(2);
    expect(new Set(found.map((f) => f.fingerprint)).size).toBe(2);
  });
});
