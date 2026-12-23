import { describe, expect, it } from 'vitest';
import { extractSchema } from '../../src/extractors/schema.js';
import type { ScannedFile } from '../../src/core/types.js';

const file = (path: string, text: string): ScannedFile => ({
  path,
  absPath: `/r/${path}`,
  kind: 'sql',
  text,
  tracked: true,
});
const extract = (...texts: string[]) =>
  extractSchema(texts.map((t, i) => file(`m/${String(i).padStart(3, '0')}.sql`, t)));
const schemaOf = async (...texts: string[]) => (await extract(...texts)).schema;

describe('ALTER POLICY', () => {
  const base =
    'create table notes (id int, user_id uuid);\n' +
    'create policy p on notes using (true) with check (true);\n';

  it('replaces the roles and keeps the expressions', async () => {
    const [p] = (await schemaOf(base, 'alter policy p on public.notes to service_role;')).policies;
    expect(p).toMatchObject({ roles: ['service_role'], usingTrue: true, checkTrue: true });
  });

  it('replaces only the expressions it names and points at the new line', async () => {
    const [p] = (await schemaOf(base, '\nalter policy p on notes using (auth.uid() = user_id);'))
      .policies;
    expect(p).toMatchObject({
      roles: [],
      usingTrue: false,
      checkTrue: true,
      at: { file: 'm/001.sql', line: 2 },
    });
  });

  it('can make a safe policy permissive', async () => {
    const [p] = (
      await schemaOf(
        'create table notes (id int); create policy p on notes using (id = 1);',
        'alter policy p on notes using (true);',
      )
    ).policies;
    expect(p?.usingTrue).toBe(true);
  });

  it('follows ALTER POLICY ... RENAME TO, so a later drop by the new name works', async () => {
    const s = await schemaOf(base, 'alter policy p on notes rename to q; drop policy q on notes;');
    expect(s.policies).toEqual([]);
  });

  it('ignores a policy that was never created', async () => {
    expect((await schemaOf('alter policy p on notes using (true);')).policies).toEqual([]);
  });
});

describe('event trigger that enables RLS on new tables', () => {
  const fn = (body = "execute format('alter table %s enable row level security', cmd.id);") =>
    `create function auto_rls() returns event_trigger language plpgsql as $$ begin ${body} end $$;\n`;
  const trigger = 'create event trigger t on ddl_command_end execute function auto_rls();\n';
  const rls = async (...sql: string[]) =>
    (await schemaOf(...sql)).tables.get('public.a')?.rlsEnabled;

  it('counts tables created afterwards as protected', async () => {
    expect(await rls(fn() + trigger, 'create table a (id int);')).toBe(true);
  });

  it('recognises a trigger created inside a DO block', async () => {
    const block = `do $$ begin if true then ${trigger} end if; end $$;`;
    expect(await rls(fn() + block, 'create table a (id int);')).toBe(true);
  });

  it('does not protect tables created before it', async () => {
    expect(await rls('create table a (id int);', fn() + trigger)).toBe(false);
  });

  it('needs the trigger, not just the function', async () => {
    expect(await rls(fn(), 'create table a (id int);')).toBe(false);
  });

  it('ignores event triggers whose function does something else', async () => {
    expect(await rls(fn("raise notice 'x';") + trigger, 'create table a (id int);')).toBe(false);
  });

  it('ignores a comment that only mentions enabling RLS', async () => {
    const sql = fn('-- todo: enable row level security\n null;') + trigger;
    expect(await rls(sql, 'create table a (id int);')).toBe(false);
  });

  it('stops after the trigger is dropped', async () => {
    expect(await rls(fn() + trigger + 'drop event trigger t;', 'create table a (id int);')).toBe(
      false,
    );
  });

  it('applies only to the schema the function filters on', async () => {
    const body =
      "if cmd.schema_name = 'api' then execute 'alter table x enable row level security'; end if;";
    expect(await rls(fn(body) + trigger, 'create table a (id int);')).toBe(false);
  });

  it('still honours a later DISABLE', async () => {
    const sql = 'create table a (id int); alter table a disable row level security;';
    expect(await rls(fn() + trigger, sql)).toBe(false);
  });
});

describe('transactions', () => {
  it('discards statements that are rolled back', async () => {
    const s = await schemaOf(
      'begin; create table probe (id int); rollback; create table b (id int);',
    );
    expect([...s.tables.keys()]).toEqual(['public.b']);
  });

  it('keeps committed statements and those outside a transaction', async () => {
    const s = await schemaOf(
      'create table a (id int); begin; create table b (id int); commit; begin; create table c (id int); rollback;',
    );
    expect([...s.tables.keys()]).toEqual(['public.a', 'public.b']);
  });

  it('treats a lone ROLLBACK as ending a transaction opened by the including script', async () => {
    expect((await schemaOf('create table probe (id int); rollback;')).tables.size).toBe(0);
  });

  it('does not discard work on ROLLBACK TO SAVEPOINT', async () => {
    const s = await schemaOf(
      'begin; create table a (id int); savepoint s; rollback to savepoint s; commit;',
    );
    expect(s.tables.size).toBe(1);
  });

  it('keeps an unfinished transaction, so a missing COMMIT cannot hide a table', async () => {
    expect((await schemaOf('begin; create table a (id int);')).tables.size).toBe(1);
  });
});

describe('SQL that is not part of the deployed schema', () => {
  it.each(['tests', 'test', '__tests__', 'fixtures', '__fixtures__'])(
    'skips files under a %s directory',
    async (dir) => {
      const { schema } = await extractSchema([
        file(`supabase/${dir}/a.sql`, 'create table a (id int);'),
      ]);
      expect(schema.tables.size).toBe(0);
    },
  );

  it('does not skip a file merely named like one', async () => {
    const { schema } = await extractSchema([
      file('supabase/migrations/001_fixtures.sql', 'create table a (id int);'),
    ]);
    expect(schema.tables.size).toBe(1);
  });
});

describe('psql meta-commands', () => {
  it('reads a script that uses them and keeps line numbers', async () => {
    const { schema, diagnostics } = await extract(
      '\\set ON_ERROR_STOP on\n\\c postgres\ncreate table a (id int);',
    );
    expect(diagnostics).toEqual([]);
    expect(schema.tables.get('public.a')?.at.line).toBe(3);
  });

  it('still reports a file that is broken for another reason', async () => {
    const { diagnostics } = await extract('\\set x 1\ncreate tabel a (id int);');
    expect(diagnostics.map((d) => d.ruleId)).toEqual(['parse-error']);
  });
});
