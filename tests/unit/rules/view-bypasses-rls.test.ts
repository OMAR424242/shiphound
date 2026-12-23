import { describe, expect, it } from 'vitest';
import { allRules } from '../../../src/rules/index.js';
import { viewBypassesRls as rule } from '../../../src/rules/supabase/view-bypasses-rls.js';
import { checkSql } from '../../helpers/sql-model.js';

const TABLE =
  'create table orders (id int, user_id uuid); alter table orders enable row level security;' +
  'create policy own on orders for select using (auth.uid() = user_id);';
const VIEW = 'create view v as select * from orders;';
const check = (...sql: string[]) => checkSql(rule, TABLE, ...sql);

describe('supabase/view-bypasses-rls', () => {
  it('is registered', () => expect(allRules).toContain(rule));

  it('flags a view over a table with RLS', async () => {
    const [f, ...rest] = await check(VIEW);
    expect(rest).toEqual([]);
    expect(f).toMatchObject({
      severity: 'high',
      message:
        'View public.v ignores the row-level security of public.orders and shows its rows to anyone who can query the view.',
      hint: 'alter view public.v set (security_invoker = true);',
      file: 'supabase/migrations/002.sql',
    });
  });

  it('is critical when the view exposes auth.users', async () => {
    const [f] = await check('create view people as select id, email from auth.users;');
    expect(f?.severity).toBe('critical');
    expect(f?.message).toContain('auth.users');
  });

  it('finds tables in joins, subqueries and CTEs, and through other views', async () => {
    expect(await check('create view v as select 1 from x join orders o on true;')).toHaveLength(1);
    expect(
      await check('create view v as with c as (select * from orders) select * from c;'),
    ).toHaveLength(1);
    const nested = await check(VIEW, 'create view w as select * from v;');
    expect(nested.map((f) => f.message.split(' ')[1])).toEqual(['public.v', 'public.w']);
  });

  it.each([
    [
      'security_invoker at creation',
      'create view v with (security_invoker) as select * from orders;',
    ],
    [
      'security_invoker = on',
      'create view v with (security_invoker = on) as select * from orders;',
    ],
    ['ALTER VIEW later', VIEW + 'alter view v set (security_invoker = true);'],
    ['a dropped view', VIEW + 'drop view v;'],
    [
      'a view that filters by the caller',
      'create view v as select * from orders where user_id = auth.uid();',
    ],
    ['access revoked', VIEW + 'revoke all on v from anon, authenticated;'],
    ['SELECT revoked', VIEW + 'revoke select on v from anon, authenticated;'],
    ['an unexposed schema', 'create view private.v as select * from orders;'],
    ['a table without RLS', 'create table open (id int); create view v as select * from open;'],
    [
      'a CTE that shadows the table',
      'create view v as with orders as (select 1) select * from orders;',
    ],
  ])('accepts %s', async (_, sql) => expect(await check(sql)).toEqual([]));

  it('accepts a view over rows the table already shows to everyone', async () => {
    const open = 'create policy pub on orders for select using (true);';
    expect(await check(open, VIEW)).toEqual([]);
  });

  it('flags a view for anon when only signed-in users may read the table', async () => {
    const open = 'create policy pub on orders for select to authenticated using (true);';
    expect(await check(open, VIEW)).toHaveLength(1);
    const signedInOnly =
      VIEW + 'revoke all on v from anon, authenticated; grant select on v to authenticated;';
    expect(await check(open, signedInOnly)).toEqual([]);
  });

  it('notices that CREATE OR REPLACE VIEW drops security_invoker', async () => {
    const safe = 'create view v with (security_invoker = true) as select * from orders;';
    expect(await check(safe, 'create or replace view v as select id from orders;')).toHaveLength(1);
  });

  it('flags a materialized view with a fix that works for it', async () => {
    const [f] = await check('create materialized view v as select * from orders;');
    expect(f?.hint).toBe('revoke all on public.v from anon, authenticated;');
  });

  it('sees RLS that is enabled after the view is created', async () => {
    const sql = 'create table t (id int); create view v as select * from t;';
    expect(await check(sql, 'alter table t enable row level security;')).toHaveLength(1);
  });

  it('stays fast on a long chain of views', async () => {
    const chain = Array.from(
      { length: 4000 },
      (_, i) => `create view v${i + 1} as select * from v${i};`,
    );
    const t0 = performance.now();
    const found = await check('create view v0 as select * from orders;' + chain.join(''));
    expect(performance.now() - t0).toBeLessThan(5000);
    expect(found).toHaveLength(4001);
  }, 60_000);
});
