import { fingerprint } from '../../core/fingerprint.js';
import type { Finding, Rule } from '../../core/types.js';

const ID = 'supabase/public-bucket';
const UNKNOWN = '(unknown)';

export const publicBucket: Rule = {
  id: ID,
  title: 'Storage bucket is public',
  defaultSeverity: 'medium',
  docs: 'supabasepublic-bucket',
  check(model) {
    const findings: Finding[] = [];
    for (const b of model.schema.buckets) {
      if (!b.public) continue;
      const unknown = b.id === UNKNOWN;
      findings.push({
        ruleId: ID,
        severity: 'medium',
        message: unknown
          ? 'A storage bucket is made public here, but its id could not be determined.'
          : `Storage bucket '${b.id}' is public: anyone with the URL can read its files.`,
        file: b.at.file,
        line: b.at.line,
        fingerprint: fingerprint(ID, b.at.file, unknown ? `${UNKNOWN}\0${b.at.line}` : b.id),
        hint: 'Make the bucket private and serve files through signed URLs or storage policies.',
      });
    }
    return findings;
  },
};
