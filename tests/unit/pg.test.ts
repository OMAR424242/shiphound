import { describe, expect, it } from 'vitest';
import { parseSql, SqlParseError } from '../../src/extractors/pg.js';

describe('parseSql', () => {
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
