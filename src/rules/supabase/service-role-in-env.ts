import type { Rule } from '../../core/types.js';
import { secretFindings } from './service-role-shared.js';

const ID = 'supabase/service-role-in-env';

export const serviceRoleInEnv: Rule = {
  id: ID,
  title: 'Service-role key in an env file git would commit',
  defaultSeverity: 'critical',
  docs: 'supabaseservice-role-in-env',
  check(model) {
    return secretFindings(
      ID,
      'env-literal',
      model,
      (c) =>
        `A Supabase service-role key (${c.redacted}) is in this env file, which is tracked or not gitignored${c.variable ? ` as ${c.variable}` : ''}.`,
      'Rotate this key in the Supabase dashboard now, then load it from a server-only environment variable.',
    );
  },
};
