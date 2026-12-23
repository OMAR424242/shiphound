import { describe, expect, it } from 'vitest';
import { allRules } from '../../../src/rules/index.js';
import { userMetadataPolicy as rule } from '../../../src/rules/supabase/user-metadata-policy.js';
import { checkSql } from '../../helpers/sql-model.js';

const policy = (clauses: string) => checkSql(rule, `create policy p on notes ${clauses};`);

describe('supabase/user-metadata-policy', () => {
  it('is registered', () => expect(allRules).toContain(rule));

  it.each([
    "((auth.jwt() -> 'user_metadata' ->> 'role') = 'admin')",
    "((select auth.jwt()) #>> '{user_metadata,role}' = 'admin')",
    "(exists (select 1 from auth.users u where u.id = auth.uid() and u.raw_user_meta_data ->> 'role' = 'admin'))",
  ])('flags using %s', async (expr) => {
    const [f, ...rest] = await policy(`for delete using ${expr}`);
    expect(rest).toEqual([]);
    expect(f).toMatchObject({
      severity: 'high',
      message:
        'Policy "p" on public.notes trusts user_metadata, which users can edit on their own account.',
      file: 'supabase/migrations/001.sql',
      line: 1,
    });
  });

  it('flags WITH CHECK and restrictive policies', async () => {
    const expr = "((auth.jwt() -> 'user_metadata' ->> 'org') = org)";
    expect(await policy(`for insert with check ${expr}`)).toHaveLength(1);
    expect(await policy(`as restrictive for select using ${expr}`)).toHaveLength(1);
  });

  it.each([
    "((auth.jwt() -> 'app_metadata' ->> 'role') = 'admin')",
    '(auth.uid() = user_id)',
    "(note = 'about user_metadata')",
  ])('accepts using %s', async (expr) => expect(await policy(`using ${expr}`)).toEqual([]));

  it('ignores policies only for the service role', async () => {
    const expr = "((auth.jwt() -> 'user_metadata' ->> 'role') = 'admin')";
    expect(await policy(`to service_role using ${expr}`)).toEqual([]);
  });

  it('follows ALTER POLICY and DROP POLICY', async () => {
    const bad = "create policy p on notes using ((auth.jwt() -> 'user_metadata' ->> 'r') = 'a');";
    expect(await checkSql(rule, bad, 'alter policy p on notes using (id = 1);')).toEqual([]);
    expect(await checkSql(rule, bad, 'drop policy p on notes;')).toEqual([]);
  });
});
