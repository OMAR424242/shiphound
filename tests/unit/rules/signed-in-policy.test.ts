import { describe, expect, it } from 'vitest';
import { permissivePolicy } from '../../../src/rules/supabase/permissive-policy.js';
import { checkSql } from '../../helpers/sql-model.js';

const policy = (clauses: string) =>
  checkSql(permissivePolicy, `create policy p on notes ${clauses};`);

describe('supabase/permissive-policy: conditions every signed-in user meets', () => {
  it.each([
    'auth.uid() is not null',
    '(select auth.uid()) is not null',
    "auth.role() = 'authenticated'",
    "'authenticated'::text = (select auth.role())",
    "(auth.jwt() ->> 'role') = 'authenticated'",
    "auth.uid() is not null and auth.role() = 'authenticated'",
    'auth.uid() = user_id or auth.uid() is not null',
  ])('flags an update policy using (%s)', async (expr) => {
    const [f, ...rest] = await policy(`for update using (${expr})`);
    expect(rest).toEqual([]);
    expect(f?.severity).toBe('high');
    expect(f?.message).toBe(
      'Policy "p" on public.notes allows UPDATE on every row to any signed-in user: its using expression only checks that someone is signed in.',
    );
  });

  it('is medium for a read-only policy', async () => {
    const [f] = await policy('for select using (auth.uid() is not null)');
    expect(f?.severity).toBe('medium');
  });

  it('checks WITH CHECK too', async () => {
    const [f] = await policy('for insert to authenticated with check (auth.uid() is not null)');
    expect(f?.message).toContain('with check expression');
  });

  it.each([
    'auth.uid() = user_id',
    'auth.uid() is not null and auth.uid() = user_id',
    "auth.role() = 'service_role'",
    'auth.uid() is null',
    'exists (select 1 from members m where m.user_id = auth.uid())',
    'published_at is not null',
  ])('accepts using (%s)', async (expr) => {
    expect(await policy(`for update using (${expr})`)).toEqual([]);
  });

  it('ignores restrictive policies, which only narrow access', async () => {
    expect(await policy('as restrictive for update using (auth.uid() is not null)')).toEqual([]);
  });

  it('follows ALTER POLICY', async () => {
    const create = 'create policy p on notes for update using (auth.uid() is not null);';
    const alter = 'alter policy p on notes using (auth.uid() = user_id);';
    expect(await checkSql(permissivePolicy, create, alter)).toEqual([]);
  });
});
