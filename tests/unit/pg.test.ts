import { describe, expect, it } from 'vitest';
import { parseSql, SqlParseError } from '../../src/extractors/pg.js';

describe('parseSql', () => {
  it('maps only syntax errors to SqlParseError and rethrows other failures unchanged', async () => {
    const boom = new Error('wasm failed to load');
    await expect(parseSql('select 1;', () => Promise.reject(boom))).rejects.toBe(boom);
    await expect(parseSql('select 1;', () => Promise.reject(boom))).rejects.not.toBeInstanceOf(
      SqlParseError,
    );
  });

  it('parses thousands of statements in linear time with correct lines', async () => {
    const n = 5000;
    const sql = Array.from(
      { length: n },
      (_, i) => `-- café ☕ padding padding padding ${i}\ninsert into public.t values (${i});`,
    ).join('\n');
    expect(sql.length).toBeGreaterThan(300_000);
    const t0 = performance.now();
    const stmts = await parseSql(sql);
    expect(performance.now() - t0).toBeLessThan(1500);
    expect(stmts).toHaveLength(n);
    expect(stmts[n - 1]!.line).toBe(2 * n);
    expect(stmts[0]!.line).toBe(2);
  });

  it('parses a create table statement at line 1', async () => {
    const stmts = await parseSql('create table public.t(id int);');
    expect(stmts).toHaveLength(1);
    expect(Object.keys(stmts[0]!.node)).toContain('CreateStmt');
    expect(stmts[0]!.line).toBe(1);
  });

  it('reports 1-based start lines for statements separated by blank lines', async () => {
    const stmts = await parseSql('create table a(id int);\n\ncreate table b(id int);');
    expect(stmts.map((s) => s.line)).toEqual([1, 3]);
  });

  it('skips leading comments when computing the start line', async () => {
    const stmts = await parseSql('-- header\n/* block\ncomment */\ncreate table a(id int);');
    expect(stmts.map((s) => s.line)).toEqual([4]);
  });

  it('handles nested block comments before a statement', async () => {
    const stmts = await parseSql('/* a /* b */ c */\n\ncreate table a(id int);');
    expect(stmts.map((s) => s.line)).toEqual([3]);
  });

  it('converts UTF-8 byte offsets to characters after non-ASCII comments', async () => {
    const sql = '-- café ☕\ncreate table a(id int);\n-- ☕☕ ünï\ncreate table b(id int);';
    const stmts = await parseSql(sql);
    expect(stmts.map((s) => s.line)).toEqual([2, 4]);
  });

  it('gives the same lines for CRLF and LF input', async () => {
    const lf = 'create table a(id int);\n\ncreate table b(id int);\n';
    const crlf = lf.replace(/\n/g, '\r\n');
    const a = await parseSql(lf);
    const b = await parseSql(crlf);
    expect(b.map((s) => s.line)).toEqual(a.map((s) => s.line));
    expect(b.map((s) => s.line)).toEqual([1, 3]);
  });

  it('rejects invalid SQL with SqlParseError', async () => {
    await expect(parseSql('create tabel x')).rejects.toBeInstanceOf(SqlParseError);
  });

  it.each([[''], ['  \n\t'], ['-- only a comment\n'], ['/* a */ -- b\r\n']])(
    'returns [] without calling the library for trivia-only input %j',
    async (sql) => {
      const neverCalled = () => Promise.reject(new Error('library must not be called'));
      expect(await parseSql(sql, neverCalled)).toEqual([]);
    },
  );

  it('returns no statements for empty input', async () => {
    expect(await parseSql('  \n-- nothing\n')).toEqual([]);
  });

  it.each([
    ['alter table x enable row level security;', 'AlterTableStmt'],
    ['create policy "p" on public.t for select to anon using (true);', 'CreatePolicyStmt'],
    ['grant select on public.t to anon;', 'GrantStmt'],
    ['do $$ begin end $$;', 'DoStmt'],
  ])('parses Supabase-style SQL: %s', async (sql, key) => {
    const stmts = await parseSql(sql);
    expect(stmts).toHaveLength(1);
    expect(Object.keys(stmts[0]!.node)).toEqual([key]);
  });
});
