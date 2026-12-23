import { fingerprint } from '../../core/fingerprint.js';
import type { Rule } from '../../core/types.js';
import { policyLabel, reachesApiRoles } from './policy-shared.js';

const ID = 'supabase/user-metadata-policy';

export const userMetadataPolicy: Rule = {
  id: ID,
  title: 'RLS policy trusts metadata that users can edit',
  defaultSeverity: 'high',
  docs: 'supabaseuser-metadata-policy',
  check(model) {
    return model.schema.policies
      .filter((p) => (p.usingUserMetadata || p.checkUserMetadata) && reachesApiRoles(p))
      .map((p) => ({
        ruleId: ID,
        severity: 'high',
        message: `${policyLabel(p)} trusts user_metadata, which users can edit on their own account.`,
        file: p.at.file,
        line: p.at.line,
        fingerprint: fingerprint(ID, p.at.file, `${p.schema}\0${p.table}\0${p.name}`),
        hint: 'Read the role from app_metadata, which only the server can change, or from a table that users cannot write to.',
      }));
  },
};
