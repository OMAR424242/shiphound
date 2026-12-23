import { describe, expect, it } from 'vitest';
import type { FileKind, ScannedFile } from '../../src/core/types.js';
import { extractSchema } from '../../src/extractors/schema.js';
import { extractSecrets } from '../../src/extractors/secrets.js';
import { testConfig } from '../helpers/config.js';
import { fakeSecretKey } from '../helpers/fake-keys.js';

// Each case is a false alarm found by scanning public projects the rules were not written against.

const file = (path: string, text: string, kind: FileKind): ScannedFile => ({
  path,
  absPath: `/r/${path}`,
  kind,
  text,
  tracked: true,
});
const sql = (path: string, text: string) => file(path, text, 'sql');
const secrets = (path: string, text: string) =>
  extractSecrets([file(path, text, 'source')], testConfig());

async function tables(...files: ScannedFile[]): Promise<Record<string, boolean>> {
  const { schema } = await extractSchema(files);
  return Object.fromEntries([...schema.tables.values()].map((t) => [t.name, t.rlsEnabled]));
}

describe('SQL the Supabase CLI never applies', () => {
  it('ignores folders nested inside supabase/migrations', async () => {
    const found = await tables(
      sql(
        'supabase/migrations/001_a.sql',
        'create table a (); alter table a enable row level security;',
      ),
      sql('supabase/migrations/old/001_a.sql', 'alter table a disable row level security;'),
      sql('apps/web/supabase/migrations/old/002_b.sql', 'create table b ();'),
    );
    expect(found).toEqual({ a: true });
  });

  it('still reads nested folders elsewhere', async () => {
    expect(await tables(sql('supabase/schemas/core/a.sql', 'create table a ();'))).toEqual({
      a: false,
    });
  });
});

describe('SQLite migrations', () => {
  it('skips the whole folder when one of its files says SQLite', async () => {
    const { schema, diagnostics } = await extractSchema([
      sql('src/db/migrations/0001.sql', '-- self-hosted SQLite schema\ncreate table a ();'),
      sql('src/db/migrations/0002.sql', 'create table b ();'),
      sql('shared/sqlite_migrations/0001.sql', 'create table c (id integer autoincrement);'),
      sql('db/other/0001.sql', 'create table d ();'),
    ]);
    expect([...schema.tables.values()].map((t) => t.name)).toEqual(['d']);
    expect(diagnostics).toEqual([]);
  });

  it('never skips the supabase folder, whatever its comments mention', async () => {
    const text = '-- moved here from SQLite\ncreate table a ();';
    expect(await tables(sql('supabase/migrations/001_a.sql', text))).toEqual({ a: false });
  });
});

it('follows a table that replaces a view of the same name', async () => {
  const found = await tables(
    sql('supabase/migrations/001_a.sql', 'create view profiles as select 1 as id;'),
    sql(
      'supabase/schema.sql',
      'create table if not exists profiles (); alter table profiles enable row level security;',
    ),
  );
  expect(found).toEqual({ profiles: true });
});

describe('service-role names that hold no key', () => {
  const PUBLIC_NAME = 'NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY';

  it.each(['tests/smoke.ts', 'src/__tests__/a.ts', 'src/env.test.ts', 'src/env.spec.tsx'])(
    'ignores a name mentioned in the test file %s',
    (path) => {
      expect(secrets(path, `assert.ok(!env.includes('${PUBLIC_NAME}'));`)).toEqual([]);
    },
  );

  it('still reports a real key in a test file', () => {
    expect(secrets('tests/a.ts', `const k = '${fakeSecretKey()}';`)).toHaveLength(1);
  });

  it('ignores a name shown as a label in client code', () => {
    const text = `'use client'\nconst row = { label: 'SUPABASE_SERVICE_ROLE_KEY', passed: true };`;
    expect(secrets('app/setup/page.tsx', text)).toEqual([]);
  });

  it('reports a real read even when a label comes first', () => {
    const text = `'use client'\nconst row = { label: 'SUPABASE_SERVICE_ROLE_KEY' };\nuse(process.env['SUPABASE_SERVICE_ROLE_KEY']);`;
    expect(secrets('app/setup/page.tsx', text)).toMatchObject([
      { kind: 'client-ref', at: { line: 3 } },
    ]);
  });
});

it('ignores an sb_secret_ placeholder too short to be a key', () => {
  const placeholder = 'sb_' + 'secret_' + 'do_not_disclose';
  expect(secrets('src/a.ts', `const k = '${placeholder}';`)).toEqual([]);
});
