import type { Rule } from '../../core/types.js';
import { secretFindings } from './service-role-shared.js';

const ID = 'supabase/service-role-in-client';

export const serviceRoleInClient: Rule = {
  id: ID,
  title: 'Service-role key referenced in client code',
  defaultSeverity: 'critical',
  docs: 'supabaseservice-role-in-client',
  check(model) {
    return secretFindings(
      ID,
      'client-ref',
      model,
      (c) =>
        `${c.variable ?? c.redacted} is referenced in client-side code; a service-role key must never reach the browser.`,
      'Use the service-role key only in server code (API routes, server actions, edge functions); use the publishable/anon key in the browser.',
    );
  },
};
