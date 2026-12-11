import { describe, expect, it } from 'vitest';
import { extractSchema } from '../../src/extractors/schema.js';
import { extractTomlBuckets } from '../../src/extractors/toml.js';
import { buildModel } from '../../src/core/model.js';
import { fingerprint } from '../../src/core/fingerprint.js';
import { testConfig } from '../helpers/config.js';
import type { ScannedFile } from '../../src/core/types.js';

const file = (path: string, text: string, kind: ScannedFile['kind'] = 'sql'): ScannedFile => ({
  path,
  absPath: `/r/${path}`,
  kind,
  text,
  tracked: true,
});
const toml = (text: string) => file('supabase/config.toml', text, 'toml');
const schemaOf = async (...texts: string[]) =>
  (await extractSchema(texts.map((t, i) => file(`m/${String(i).padStart(3, '0')}.sql`, t)))).schema;
const NOTES = 'create table notes (id int, user_id uuid);\n';

describe('policies', () => {
  it('records command, roles and a constant-true USING', async () => {
    const s = await schemaOf(NOTES + 'create policy p on notes for select to anon using (true);');
    expect(s.policies).toEqual([
      {
        schema: 'public',
        table: 'notes',
        name: 'p',
        command: 'select',
        roles: ['anon'],
        usingTrue: true,
        checkTrue: false,
        permissive: true,
        at: { file: 'm/000.sql', line: 2 },
      },
    ]);
  });

  it('records permissive: false only for AS RESTRICTIVE', async () => {
    const s = await schemaOf(
      NOTES +
        'create policy r on notes as restrictive for select to anon using (true);\n' +
        'create policy d on notes for select to anon using (true);\n' +
        'create policy e on notes as permissive for select to anon using (true);',
    );
    expect(s.policies.map((p) => [p.name, p.permissive])).toEqual([
      ['r', false],
      ['d', true],
      ['e', true],
    ]);
  });

  it('no TO clause, or TO public, gives roles [] and command all', async () => {
    const s = await schemaOf(
      NOTES +
        'create policy a on notes using (user_id = auth.uid());\n' +
        'create policy b on notes to anon, public using (true);',
    );
    expect(s.policies.map((p) => [p.name, p.command, p.roles])).toEqual([
      ['a', 'all', []],
      ['b', 'all', []],
    ]);
  });

  it('usingTrue/checkTrue only for the boolean constant true, in any parentheses', async () => {
    const s = await schemaOf(
      NOTES +
        'create policy a on notes using (user_id = auth.uid());\n' +
        'create policy b on notes for insert with check (true);\n' +
        'create policy c on notes using (1=1) with check (false);\n' +
        'create policy d on notes using (((true))) with check ((true));\n' +
        "create policy e on notes using ('true');",
    );
    expect(s.policies.map((p) => [p.name, p.usingTrue, p.checkTrue])).toEqual([
      ['a', false, false],
      ['b', false, true],
      ['c', false, false],
      ['d', true, true],
      ['e', false, false],
    ]);
  });

  it('ignores a comment containing using (true)', async () => {
    const s = await schemaOf(
      NOTES +
        '-- create policy p on notes using (true);\n/* create policy q on notes using (true); */',
    );
    expect(s.policies).toEqual([]);
  });

  it('drop policy [if exists] removes only the named policy on that table', async () => {
    const s = await schemaOf(
      NOTES +
        'create table other.notes (id int);\n' +
        'create policy p on notes using (true);\n' +
        'create policy q on notes using (true);\n' +
        'create policy p on other.notes using (true);',
      'drop policy p on notes; drop policy if exists missing on notes;',
    );
    expect(s.policies.map((p) => `${p.schema}.${p.table}.${p.name}`)).toEqual([
      'public.notes.q',
      'other.notes.p',
    ]);
  });

  it('records a policy created before its table, and keeps the latest per key', async () => {
    const s = await schemaOf(
      'create policy p on later using (true);',
      'create policy p on later using (false);',
      'create table later (id int);',
    );
    expect(s.policies.map((p) => [p.table, p.usingTrue, p.at.file])).toEqual([
      ['later', false, 'm/001.sql'],
    ]);
  });

  it('policies follow their table on rename and set schema, and go on drop table', async () => {
    const s = await schemaOf(
      NOTES +
        'create table gone (id int);\n' +
        'create policy p on notes using (true);\n' +
        'create policy g on gone using (true);',
      'alter table notes rename to memos; alter table memos set schema priv; drop table gone;',
    );
    expect(s.policies.map((p) => `${p.schema}.${p.table}.${p.name}`)).toEqual(['priv.memos.p']);
  });
});

describe('grants (R36)', () => {
  const granted = async (...texts: string[]) => {
    const s = await schemaOf(...texts);
    return Object.fromEntries([...s.tables].map(([k, t]) => [k, [...t.grantedTo].sort()]));
  };

  it('grant select to anon is tracked; a later revoke all removes it', async () => {
    expect(await granted(NOTES, 'grant select on public.notes to anon;')).toEqual({
      'public.notes': ['anon'],
    });
    expect(
      await granted(
        NOTES,
        'grant select on public.notes to anon;',
        'revoke all on public.notes from anon;',
      ),
    ).toEqual({ 'public.notes': [] });
  });

  it('PUBLIC arrives as a special role and multiple tables/roles are handled', async () => {
    expect(
      await granted(
        NOTES + 'create table t2 (a int);',
        'grant insert, update on table notes, t2 to authenticated, PUBLIC, service_role;',
      ),
    ).toEqual({
      'public.notes': ['authenticated', 'public'],
      'public.t2': ['authenticated', 'public'],
    });
  });

  it('revoke removes only the named privileges; grant all expands to every privilege', async () => {
    expect(
      await granted(
        NOTES,
        'grant select, insert on notes to anon;',
        'revoke select on notes from anon;',
      ),
    ).toEqual({ 'public.notes': ['anon'] });
    expect(
      await granted(
        NOTES,
        'grant all privileges on notes to anon;',
        'revoke select, insert, update, delete, truncate, references on notes from anon;',
      ),
    ).toEqual({ 'public.notes': ['anon'] });
    expect(
      await granted(
        NOTES,
        'grant all on notes to anon;',
        'revoke select, insert, update, delete, truncate, references, trigger on notes from anon;',
      ),
    ).toEqual({ 'public.notes': [] });
  });

  it('on all tables in schema applies only to tables existing at that point', async () => {
    expect(
      await granted(
        'create table a (x int); create table other.c (x int);',
        'grant select on all tables in schema public to authenticated;',
        'create table b (x int);',
      ),
    ).toEqual({ 'public.a': ['authenticated'], 'other.c': [], 'public.b': [] });
    expect(
      await granted(
        'create table a (x int); grant select on a to anon;',
        'revoke all on all tables in schema public from anon;',
        'create table b (x int); grant select on b to anon;',
      ),
    ).toEqual({ 'public.a': [], 'public.b': ['anon'] });
  });

  it('a grant on a missing table is a no-op; column grants count as select', async () => {
    expect(
      await granted(
        'grant select on notes to anon;',
        NOTES,
        'grant select (id) on notes to authenticated;',
      ),
    ).toEqual({ 'public.notes': ['authenticated'] });
  });

  it('grants follow renames, and a dropped and recreated table starts clean', async () => {
    expect(
      await granted(
        NOTES + 'grant select on notes to anon;',
        'alter table notes rename to memos;',
        'create table x (a int); grant select on x to anon; drop table x; create table x (a int);',
      ),
    ).toEqual({ 'public.memos': ['anon'], 'public.x': [] });
  });

  it('ignores non-table grants', async () => {
    expect(await granted(NOTES, 'grant usage on schema public to anon;')).toEqual({
      'public.notes': [],
    });
  });
});

describe('defaultsRevoked (R37)', () => {
  const revoked = async (...texts: string[]) => {
    const s = await schemaOf(...texts);
    return Object.fromEntries([...s.tables].map(([k, t]) => [k, t.defaultsRevoked]));
  };
  const ADP =
    'alter default privileges in schema public revoke select on tables from anon, authenticated;';

  it('(a) applies to tables created after it, not before', async () => {
    expect(await revoked('create table before (a int);', ADP, 'create table t (a int);')).toEqual({
      'public.before': false,
      'public.t': true,
    });
  });

  it('(a) is per schema, global without IN SCHEMA, cumulative, and ignores FOR ROLE', async () => {
    expect(await revoked(ADP, 'create table other.t (a int);')).toEqual({ 'other.t': false });
    expect(
      await revoked(
        'alter default privileges revoke all on tables from anon;',
        'alter default privileges for role postgres in schema other revoke insert on tables from authenticated;',
        'create table other.t (a int); create table public.u (a int);',
      ),
    ).toEqual({ 'other.t': true, 'public.u': false });
  });

  it('(a) needs both roles, and a later default grant clears it for that role', async () => {
    expect(
      await revoked(
        'alter default privileges in schema public revoke all on tables from anon;',
        'create table t (a int);',
      ),
    ).toEqual({ 'public.t': false });
    expect(
      await revoked(
        ADP,
        'alter default privileges in schema public grant select on tables to authenticated;',
        'create table t (a int);',
      ),
    ).toEqual({ 'public.t': false });
    expect(
      await revoked(
        ADP,
        'alter default privileges grant select on tables to anon;',
        'create table t (a int);',
      ),
    ).toEqual({ 'public.t': false });
    expect(
      await revoked(
        ADP,
        'alter default privileges in schema public revoke select on sequences from anon;',
        'create table t (a int);',
      ),
    ).toEqual({ 'public.t': true });
  });

  it('(b) revoke all from both roles on the table, cumulative', async () => {
    expect(
      await revoked(
        NOTES + 'grant select on notes to anon;',
        'revoke all on notes from anon;',
        'revoke all privileges on notes from authenticated;',
      ),
    ).toEqual({ 'public.notes': true });
    expect(
      await revoked(
        NOTES,
        'revoke select, insert, update, delete on notes from anon, authenticated;',
        'revoke truncate, references, trigger on notes from anon, authenticated;',
      ),
    ).toEqual({ 'public.notes': true });
  });

  it('(b) is not met by one role or a partial revoke, and a later grant clears it', async () => {
    expect(await revoked(NOTES, 'revoke all on notes from anon;')).toEqual({
      'public.notes': false,
    });
    expect(await revoked(NOTES, 'revoke select on notes from anon, authenticated;')).toEqual({
      'public.notes': false,
    });
    expect(
      await revoked(
        NOTES,
        'revoke all on notes from anon, authenticated;',
        'grant select on notes to authenticated;',
      ),
    ).toEqual({ 'public.notes': false });
  });
});

describe('buckets (R39)', () => {
  it('multi-row insert reads public by column position, with ON CONFLICT', async () => {
    const s = await schemaOf(
      "insert into storage.buckets (name, public, id) values ('A', true, 'a'), ('B', 'False', 'b')\non conflict (id) do nothing;",
    );
    expect(s.buckets).toEqual([
      { id: 'a', public: true, at: { file: 'm/000.sql', line: 1 } },
      { id: 'b', public: false, at: { file: 'm/000.sql', line: 1 } },
    ]);
  });

  it("accepts 'true', 't', 'f' case-insensitively; skips no column list and non-literals", async () => {
    const s = await schemaOf(
      "insert into storage.buckets (id, public) values ('x', 'T'), ('y', 'TRUE'), ('z', 'f');\n" +
        "insert into storage.buckets values ('nolist', 'nolist', true);\n" +
        "insert into storage.buckets (id, public) values ('expr', not false), ('str', 'yes');\n" +
        "insert into other.buckets (id, public) values ('o', true);",
    );
    expect(s.buckets.map((b) => [b.id, b.public])).toEqual([
      ['x', true],
      ['y', true],
      ['z', false],
    ]);
  });

  it('later insert or update replaces public and at, keyed by id', async () => {
    const s = await schemaOf(
      "insert into storage.buckets (id, public) values ('a', false);",
      "update storage.buckets set public = true where id = 'a';",
    );
    expect(s.buckets).toEqual([{ id: 'a', public: true, at: { file: 'm/001.sql', line: 1 } }]);
  });

  it("update without a simple id equality uses id '(unknown)'", async () => {
    const s = await schemaOf(
      'update storage.buckets set public = true;\n' +
        "update storage.buckets set public = true where id = 'a' and true;\n" +
        "update storage.buckets set public = 't' where 'b' = id;\n" +
        "update storage.buckets set name = 'n' where id = 'c';",
    );
    expect(s.buckets.map((b) => [b.id, b.public, b.at.line])).toEqual([
      ['(unknown)', true, 2],
      ['b', true, 3],
    ]);
  });
});

describe('config.toml buckets', () => {
  it('reads [storage.buckets.<id>] with the header line', () => {
    const r = extractTomlBuckets(
      toml(
        '[api]\nport = 1\n\n[storage.buckets.images]\npublic = true\n[storage.buckets."my.docs"]\n' +
          'public = false\n[ storage.buckets.bare ]\n',
      ),
    );
    expect(r.diagnostics).toEqual([]);
    expect(r.buckets).toEqual([
      { id: 'images', public: true, at: { file: 'supabase/config.toml', line: 4 } },
      { id: 'my.docs', public: false, at: { file: 'supabase/config.toml', line: 6 } },
      { id: 'bare', public: false, at: { file: 'supabase/config.toml', line: 8 } },
    ]);
  });

  it('does not match a header that only starts with the id', () => {
    const r = extractTomlBuckets(
      toml('[storage.buckets.images2]\npublic = false\n[storage.buckets.images]\npublic = true\n'),
    );
    expect(r.buckets.map((b) => [b.id, b.at.line])).toEqual([
      ['images2', 1],
      ['images', 3],
    ]);
  });

  it('falls back to line 1 without a header, and skips non-boolean public', () => {
    const r = extractTomlBuckets(
      toml('[storage.buckets]\ninline = { public = true }\nodd = { public = "yes" }\nflat = 1\n'),
    );
    expect(r.buckets).toEqual([
      { id: 'inline', public: true, at: { file: 'supabase/config.toml', line: 1 } },
    ]);
    expect(extractTomlBuckets(toml('[api]\nport = 1\n'))).toEqual({ buckets: [], diagnostics: [] });
  });

  it('malformed toml gives a parse-error diagnostic without parser text', () => {
    const r = extractTomlBuckets(toml('[storage.buckets.images\npublic = = true'));
    expect(r.buckets).toEqual([]);
    expect(r.diagnostics).toEqual([
      {
        ruleId: 'parse-error',
        severity: 'medium',
        diagnostic: true,
        file: 'supabase/config.toml',
        line: 1,
        message: 'could not parse TOML; file skipped',
        fingerprint: fingerprint('parse-error', 'supabase/config.toml', 'toml'),
      },
    ]);
  });

  it('buildModel merges SQL and toml buckets, keeping both for the same id', async () => {
    const { model, diagnostics } = await buildModel(
      [
        toml('[storage.buckets.a]\npublic = true\n'),
        file('m/001.sql', "insert into storage.buckets (id, public) values ('a', false);"),
      ],
      testConfig(),
    );
    expect(diagnostics).toEqual([]);
    expect(model.schema.buckets.map((b) => [b.id, b.public, b.at.file])).toEqual([
      ['a', false, 'm/001.sql'],
      ['a', true, 'supabase/config.toml'],
    ]);
  });

  it('buildModel surfaces toml parse errors', async () => {
    const { diagnostics } = await buildModel([toml('= nope')], testConfig());
    expect(diagnostics.map((d) => d.message)).toEqual(['could not parse TOML; file skipped']);
  });
});

describe('replay scales linearly on hostile input (M1)', () => {
  it('16k TOML buckets in under 1500 ms', () => {
    const text = Array.from(
      { length: 16_000 },
      (_, i) => `[storage.buckets.b${i}]\npublic = true\n`,
    ).join('');
    const t0 = performance.now();
    const { buckets } = extractTomlBuckets(toml(text));
    expect(performance.now() - t0).toBeLessThan(1500);
    expect(buckets).toHaveLength(16_000);
    expect(buckets[15_999]).toMatchObject({ id: 'b15999', at: { line: 31_999 } });
  });

  it('20k policies (each re-created once) in under 1500 ms', async () => {
    const sql =
      NOTES +
      Array.from(
        { length: 20_000 },
        (_, i) => `create policy p${i % 10_000} on notes for all to anon using (true);`,
      ).join('\n');
    const t0 = performance.now();
    const s = await schemaOf(sql);
    expect(performance.now() - t0).toBeLessThan(1500);
    expect(s.policies).toHaveLength(10_000);
    expect(s.policies[0]).toMatchObject({ name: 'p0', at: { line: 10_002 } });
  });

  it('20k bucket upserts in under 1500 ms', async () => {
    const sql = Array.from(
      { length: 20_000 },
      (_, i) =>
        `insert into storage.buckets (id, public) values ('b${i % 10_000}', ${i % 2 === 0});`,
    ).join('\n');
    const t0 = performance.now();
    const s = await schemaOf(sql);
    expect(performance.now() - t0).toBeLessThan(1500);
    expect(s.buckets).toHaveLength(10_000);
    expect(s.buckets[0]).toMatchObject({ id: 'b0', public: true, at: { line: 10_001 } });
  });
});
