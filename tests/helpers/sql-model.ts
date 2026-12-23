import type { Finding, ProjectModel, Rule, ScannedFile } from '../../src/core/types.js';
import { extractSchema } from '../../src/extractors/schema.js';
import { testConfig } from './config.js';
import { stubRegistry } from './stub-registry.js';

/** Runs one rule over real SQL, one migration file per argument. */
export async function checkSql(rule: Rule, ...migrations: string[]): Promise<Finding[]> {
  const files = migrations.map((text, i): ScannedFile => {
    const path = `supabase/migrations/${String(i + 1).padStart(3, '0')}.sql`;
    return { path, absPath: `/r/${path}`, kind: 'sql', text, tracked: true };
  });
  const { schema, diagnostics } = await extractSchema(files);
  if (diagnostics.length > 0) throw new Error(`test SQL did not parse: ${files[0]?.text}`);
  const model: ProjectModel = { root: '/r', schema, secrets: [], dependencies: [] };
  return rule.check(model, { config: testConfig(), registry: stubRegistry() });
}
