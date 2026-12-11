import type { Rule } from '../../core/types.js';
import { secretFindings } from './service-role-shared.js';

const ID = 'supabase/service-role-in-code';

export const serviceRoleInCode: Rule = {
  id: ID,
  title: 'Service-role key hard-coded in source',
  defaultSeverity: 'critical',
  docs: 'supabaseservice-role-in-code',
  check(model) {
    return secretFindings(
      ID,
      'code-literal',
      model,
      (c) =>
        `A Supabase service-role key (${c.redacted}) is hard-coded here; it bypasses row-level security.`,
      'Rotate this key in the Supabase dashboard now, then load it from a server-only environment variable.',
    );
  },
};
