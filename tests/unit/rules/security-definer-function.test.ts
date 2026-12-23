import { describe, expect, it } from 'vitest';
import { allRules } from '../../../src/rules/index.js';
import { securityDefinerFunction as rule } from '../../../src/rules/supabase/security-definer-function.js';
import { checkSql } from '../../helpers/sql-model.js';

const fn = (body: string, { name = 'f', args = 'uid uuid', returns = 'void' } = {}) =>
  `create function ${name}(${args}) returns ${returns} language plpgsql security definer as $$ begin ${body} end $$;\n`;
const WRITE = 'delete from orders where user_id = uid;';
const READ = 'return query select * from orders where user_id = uid;';
const check = (...sql: string[]) => checkSql(rule, ...sql);

describe('supabase/security-definer-function', () => {
  it('is registered', () => expect(allRules).toContain(rule));

  it('flags one that writes and that anyone can call', async () => {
    const [f, ...rest] = await check(fn(WRITE));
    expect(rest).toEqual([]);
    expect(f).toMatchObject({
      severity: 'high',
      message:
        "Function public.f changes data with its owner's rights and never checks who is calling; anyone with the public key can call it.",
      hint: 'revoke execute on function public.f(uuid) from public, anon, authenticated;',
    });
  });

  it('is low for one that only reads, because most are public on purpose', async () => {
    const [f] = await check(fn(READ, { returns: 'setof orders' }));
    expect(f?.severity).toBe('low');
    expect(f?.message).toContain('reads data');
  });

  it('is medium when only signed-in users can call it', async () => {
    const [f] = await check(
      fn(WRITE),
      'revoke all on function f(uuid) from public, anon; grant execute on function f(uuid) to authenticated;',
    );
    expect(f?.severity).toBe('medium');
    expect(f?.message).toContain('any signed-in user');
  });

  it('is low when only PUBLIC was revoked, because older projects also grant anon directly', async () => {
    const [f] = await check(fn(WRITE), 'revoke execute on function f(uuid) from public;');
    expect(f?.severity).toBe('low');
    expect(f?.message).toContain('older Supabase projects');
  });

  it.each([
    [
      'access fully revoked',
      fn(WRITE) + 'revoke all on function f(uuid) from public, anon, authenticated;',
    ],
    [
      'revoked for the whole schema',
      fn(WRITE) + 'revoke all on all functions in schema public from public, anon, authenticated;',
    ],
    ['a caller check', fn(`if auth.uid() <> uid then raise exception 'no'; end if; ${WRITE}`)],
    [
      'a check inside a helper',
      fn('return (select auth.uid()) = uid;', { name: 'mine', returns: 'boolean' }) +
        fn(`if not mine(uid) then return; end if; ${WRITE}`),
    ],
    ['request settings', fn(`perform current_setting('request.jwt.claims', true); ${WRITE}`)],
    [
      'a secret token as proof of access',
      fn('update invites set used = true where token_hash = p_token_hash;', {
        args: 'p_token_hash text',
      }),
    ],
    ['SECURITY INVOKER', fn(WRITE).replace('security definer', '')],
    ['ALTER to invoker', fn(WRITE) + 'alter function f(uuid) security invoker;'],
    ['a dropped function', fn(WRITE) + 'drop function f(uuid);'],
    ['a moved function', fn(WRITE) + 'alter function f(uuid) set schema private;'],
    ['an unexposed schema', fn(WRITE, { name: 'private.f' })],
    ['a trigger function', fn(WRITE, { args: '', returns: 'trigger' })],
    [
      'a yes/no helper for policies',
      fn('return exists (select 1 from orders);', { returns: 'boolean' }),
    ],
    ['one that touches no table', fn('return 1;', { returns: 'int' })],
    ['words in a comment', fn(`-- delete from orders\n return 1;`, { returns: 'int' })],
  ])('accepts %s', async (_, sql) => expect(await check(sql)).toEqual([]));

  it('is not fooled by a caller check that is only a comment', async () => {
    expect(await check(fn(`-- todo: check auth.uid()\n ${WRITE}`))).toHaveLength(1);
  });

  it('keeps grants across CREATE OR REPLACE but not across DROP', async () => {
    const revoke = 'revoke all on function f(uuid) from public, anon, authenticated;';
    const replace = fn(WRITE).replace('create', 'create or replace');
    expect(await check(fn(WRITE) + revoke, replace)).toEqual([]);
    expect(await check(fn(WRITE) + revoke, 'drop function f(uuid);' + fn(WRITE))).toHaveLength(1);
  });

  it('applies a revoke only to the overload it names', async () => {
    const other = fn(WRITE, { args: 'uid uuid, reason text' });
    const revoke = 'revoke all on function f(uuid) from public, anon, authenticated;';
    const found = await check(fn(WRITE) + other + revoke);
    expect(found.map((f) => f.hint)).toEqual([
      'revoke execute on function public.f(uuid, text) from public, anon, authenticated;',
    ]);
  });

  it('honours default privileges, which only remove PUBLIC when set globally', async () => {
    const roles =
      'alter default privileges in schema public revoke execute on functions from anon, authenticated, public;';
    const global = 'alter default privileges revoke execute on functions from public;';
    expect((await check(roles, fn(WRITE)))[0]?.severity).toBe('high');
    expect(await check(roles + global, fn(WRITE))).toEqual([]);
  });

  it('matches a revoke that also lists OUT arguments, as pg_dump writes it', async () => {
    const sql = `create function f(uid uuid, out n int) language plpgsql security definer as $$ begin ${WRITE} end $$;`;
    const revoke =
      'revoke all on function f(uid uuid, out n int) from public, anon, authenticated;';
    expect(await check(sql)).toHaveLength(1);
    expect(await check(sql, revoke)).toEqual([]);
  });

  describe('stays fast on hostile input', () => {
    const timed = async (sql: string): Promise<number> => {
      const t0 = performance.now();
      await check(sql);
      return performance.now() - t0;
    };
    it.each([
      ['one very long word', fn('a'.repeat(300_000))],
      ['comments that never close', fn('/*'.repeat(150_000))],
      [
        'a long chain of helpers',
        Array.from({ length: 4000 }, (_, i) => fn(`perform f${i + 1}();`, { name: `f${i}` })).join(
          '',
        ),
      ],
    ])('%s', async (_, sql) => expect(await timed(sql)).toBeLessThan(3000), 60_000);
  });

  it('reads SQL-standard bodies', async () => {
    const sql =
      'create function g() returns void language sql security definer begin atomic delete from orders; end;';
    expect(await check(sql)).toHaveLength(1);
  });
});
