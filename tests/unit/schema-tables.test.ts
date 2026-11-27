import { describe, expect, it } from 'vitest';
import { extractSchema } from '../../src/extractors/schema.js';
import { buildModel } from '../../src/core/model.js';
import { fingerprint } from '../../src/core/fingerprint.js';
import type { ScannedFile } from '../../src/core/types.js';
import { testConfig } from '../helpers/config.js';

const sql = (path: string, text: string): ScannedFile => ({
  path,
  absPath: `/r/${path}`,
  kind: 'sql',
  text,
  tracked: true,
});
const run = async (...files: ScannedFile[]) => (await extractSchema(files)).schema.tables;

describe('extractSchema tables and RLS', () => {
  it('enable in a later file sets rlsEnabled', async () => {
    const t = await run(
      sql('a/001.sql', 'create table notes (id int);'),
      sql('a/002.sql', 'alter table notes enable row level security;'),
    );
    expect(t.get('public.notes')?.rlsEnabled).toBe(true);
  });

  it('never enabled stays false at the correct line and file, with R14 defaults', async () => {
    const t = await run(sql('a/001.sql', '-- hi\n\ncreate table notes (id int);'));
    const n = t.get('public.notes');
    expect(n?.rlsEnabled).toBe(false);
    expect(n?.at).toEqual({ file: 'a/001.sql', line: 3 });
    expect(n?.grantedTo.size).toBe(0);
    expect(n?.defaultsRevoked).toBe(false);
  });

  it('keys quoted, qualified and default-schema names', async () => {
    const t = await run(
      sql(
        'a.sql',
        'create table if not exists "public"."Notes" (a int);\ncreate table x (a int);\ncreate table other.x (a int);',
      ),
    );
    expect([...t.keys()].sort()).toEqual(['other.x', 'public.Notes', 'public.x']);
  });

  it('excludes temp tables', async () => {
    const t = await run(sql('a.sql', 'create temp table t (a int); create table u (a int);'));
    expect([...t.keys()]).toEqual(['public.u']);
  });

  it('ignores comments mentioning enable row level security', async () => {
    const t = await run(
      sql(
        'a.sql',
        'create table x (a int);\n-- alter table x enable row level security;\n/* alter table x enable row level security; */',
      ),
    );
    expect(t.get('public.x')?.rlsEnabled).toBe(false);
  });

  it('CRLF gives the same line numbers as LF', async () => {
    const lf = await run(sql('a.sql', 'select 1;\n\ncreate table x (a int);'));
    const crlf = await run(sql('a.sql', 'select 1;\r\n\r\ncreate table x (a int);'));
    expect(lf.get('public.x')?.at.line).toBe(3);
    expect(crlf.get('public.x')?.at.line).toBe(3);
  });

  it('ONLY form enables, later disable turns it off', async () => {
    const t = await run(
      sql('1.sql', 'create table x (a int); alter table only x enable row level security;'),
      sql('2.sql', 'alter table x disable row level security;'),
    );
    expect(t.get('public.x')?.rlsEnabled).toBe(false);
  });

  it('drop table removes tables, including multiple and IF EXISTS', async () => {
    const t = await run(
      sql(
        'a.sql',
        'create table a (i int); create table s.b (i int); create table c (i int);\ndrop table a, s.b; drop table if exists nope;',
      ),
    );
    expect([...t.keys()]).toEqual(['public.c']);
  });

  it('rename re-keys and keeps at', async () => {
    const t = await run(
      sql('1.sql', 'create table a (i int);\nalter table a rename to b;'),
      sql('2.sql', 'alter table b enable row level security;'),
    );
    expect(t.has('public.a')).toBe(false);
    const b = t.get('public.b');
    expect(b?.rlsEnabled).toBe(true);
    expect(b?.name).toBe('b');
    expect(b?.at).toEqual({ file: '1.sql', line: 1 });
  });

  it('set schema re-keys', async () => {
    const t = await run(sql('a.sql', 'create table x (a int); alter table x set schema private;'));
    expect([...t.keys()]).toEqual(['private.x']);
    expect(t.get('private.x')?.schema).toBe('private');
  });

  it('alter or rename on unknown table is a no-op', async () => {
    const t = await run(
      sql(
        'a.sql',
        'alter table g enable row level security; alter table g rename to h; alter table g set schema z;',
      ),
    );
    expect(t.size).toBe(0);
  });

  it('create if not exists keeps the original entry', async () => {
    const t = await run(
      sql('a.sql', 'create table x (a int);\ncreate table if not exists x (a int);'),
    );
    expect(t.get('public.x')?.at.line).toBe(1);
  });

  it('dollar-quoted DO block creates nothing', async () => {
    const t = await run(sql('a.sql', "do $$ begin execute 'create table z (a int)'; end $$;"));
    expect(t.size).toBe(0);
  });

  it('broken file yields one parse-error and is skipped', async () => {
    const { schema, diagnostics } = await extractSchema([
      sql('1.sql', 'create table x (a int);'),
      sql('2.sql', 'create tabel secret_token_abc ((;'),
    ]);
    expect(schema.tables.has('public.x')).toBe(true);
    expect(diagnostics).toEqual([
      {
        ruleId: 'parse-error',
        severity: 'medium',
        diagnostic: true,
        file: '2.sql',
        line: 1,
        message: 'could not parse SQL; file skipped',
        fingerprint: fingerprint('parse-error', '2.sql', 'sql'),
      },
    ]);
  });

  it('replays by code-unit path order (002 before 010; uppercase before lowercase)', async () => {
    const t = await run(
      sql('m/010_b.sql', 'alter table x enable row level security;'),
      sql('m/002_a.sql', 'create table x (a int);'),
    );
    expect(t.get('public.x')?.rlsEnabled).toBe(true);
    const u = await run(
      sql('b.sql', 'alter table x enable row level security;'),
      sql('B.sql', 'create table x (a int);'),
    );
    expect(u.get('public.x')?.rlsEnabled).toBe(true);
  });

  it('ignores non-sql files', async () => {
    const t = await run({ ...sql('a.txt', 'create table x (a int);'), kind: 'text' });
    expect(t.size).toBe(0);
  });
});

describe('non-table objects and CTAS', () => {
  it.each([
    'alter table t rename column a to b;',
    'alter index t rename to j;',
    'alter view t rename to w;',
    'alter sequence t set schema x;',
    'drop view t;',
    'drop index t;',
  ])('leaves table t untouched: %s', async (stmt) => {
    const t = await run(
      sql('a.sql', 'create table t (a int);\nalter table t enable row level security;\n' + stmt),
    );
    expect([...t.keys()]).toEqual(['public.t']);
    const info = t.get('public.t');
    expect(info?.rlsEnabled).toBe(true);
    expect(info?.at).toEqual({ file: 'a.sql', line: 1 });
  });

  it('view rename does not overwrite an existing table', async () => {
    const t = await run(
      sql(
        'a.sql',
        'create table t (a int); alter table t enable row level security;\ncreate table t2 (a int);\nalter view t2 rename to t;',
      ),
    );
    expect(t.get('public.t')?.rlsEnabled).toBe(true);
    expect(t.get('public.t')?.at).toEqual({ file: 'a.sql', line: 1 });
    expect(t.has('public.t2')).toBe(true);
  });

  it('create table as registers a table that can later enable RLS', async () => {
    const a = await run(sql('a.sql', '\ncreate table public.r as select 1 as x;'));
    expect(a.get('public.r')?.rlsEnabled).toBe(false);
    expect(a.get('public.r')?.at.line).toBe(2);
    const b = await run(
      sql('a.sql', 'create table public.r as select 1 as x;'),
      sql('b.sql', 'alter table r enable row level security;'),
    );
    expect(b.get('public.r')?.rlsEnabled).toBe(true);
  });

  it('excludes temp CTAS and materialized views', async () => {
    const t = await run(
      sql('a.sql', 'create temp table q as select 1; create materialized view m as select 1;'),
    );
    expect(t.size).toBe(0);
  });
});

describe('extractSchema adversarial probes', () => {
  it('replays equal-prefix filenames in code-unit order (10_ before 2_)', async () => {
    // Supabase names migrations with a fixed-width timestamp, where code-unit order equals
    // chronological order. Unpadded numeric prefixes misorder, which the README documents.
    // Chronologically 2_ (create) precedes 10_ (enable RLS); code-unit order replays 10_ first.
    const t = await run(
      sql('m/10_a.sql', 'alter table notes enable row level security;'),
      sql('m/2_a.sql', 'create table notes (id int);'),
    );
    expect(t.get('public.notes')?.rlsEnabled).toBe(false);
  });

  it('replays fixed-width Supabase timestamps chronologically', async () => {
    const t = await run(
      sql('m/20240101120001_rls.sql', 'alter table notes enable row level security;'),
      sql('m/20240101120000_create.sql', 'create table notes (id int);'),
    );
    expect(t.get('public.notes')?.rlsEnabled).toBe(true);
  });

  it('folds unquoted identifiers across create and alter, but not quoted ones', async () => {
    const t = await run(
      sql(
        'a.sql',
        'create table Notes (id int);\nalter table NOTES enable row level security;\n' +
          'create table "Todos" (id int);\nalter table todos enable row level security;',
      ),
    );
    expect(t.get('public.notes')?.rlsEnabled).toBe(true);
    expect(t.get('public.Todos')?.rlsEnabled).toBe(false);
    expect(t.has('public.todos')).toBe(false);
  });

  it('records a policy that precedes its create table in file order', async () => {
    const { schema } = await extractSchema([
      sql(
        'a.sql',
        'create policy p on notes for select to anon using (true);\n' +
          'create table notes (id int);\nalter table notes enable row level security;',
      ),
    ]);
    expect(schema.tables.get('public.notes')?.rlsEnabled).toBe(true);
    expect(schema.policies.map((p) => [p.table, p.name, p.at.line])).toEqual([['notes', 'p', 1]]);
  });

  it('keeps RLS on a renamed table when the old name is dropped afterwards', async () => {
    const t = await run(
      sql(
        'a.sql',
        'create table a (id int);\nalter table a enable row level security;\n' +
          'alter table a rename to b;\ndrop table if exists a;',
      ),
    );
    expect(t.has('public.a')).toBe(false);
    expect(t.get('public.b')?.rlsEnabled).toBe(true);
  });

  it('does not see grants inside DO blocks (documented limitation)', async () => {
    const t = await run(
      sql(
        'a.sql',
        'create table t (id int);\n' +
          "do $$ begin execute 'grant select on public.t to anon'; end $$;\n" +
          'do $$ begin grant select on public.t to anon; end $$;',
      ),
    );
    expect(t.get('public.t')?.grantedTo.size).toBe(0);
  });

  it('parses a single statement close to the 1 MiB cap with the right line', async () => {
    const pad = 'x'.repeat(1024 * 1024 - 200);
    const text = `create table big (id int);\ninsert into big values ('${pad}');\ncreate table after_it (id int);`;
    expect(text.length).toBeGreaterThan(1024 * 1024 - 200);
    const t0 = performance.now();
    const { schema, diagnostics } = await extractSchema([sql('big.sql', text)]);
    expect(performance.now() - t0).toBeLessThan(5000);
    expect(diagnostics).toEqual([]);
    expect(schema.tables.get('public.after_it')?.at.line).toBe(3);
  });
});

describe('buildModel', () => {
  it('wires the schema extractor and root', async () => {
    const { model, diagnostics } = await buildModel(
      [sql('a.sql', 'create table x (a int);')],
      testConfig(),
      '/repo',
    );
    expect(diagnostics).toEqual([]);
    expect(model.root).toBe('/repo');
    expect(model.schema.tables.has('public.x')).toBe(true);
    expect(model.secrets).toEqual([]);
    expect(model.dependencies).toEqual([]);
    expect((await buildModel([], testConfig())).model.root).toBe('');
  });
});
