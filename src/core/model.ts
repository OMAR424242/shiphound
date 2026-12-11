import { extractDependencies } from '../extractors/manifest.js';
import { extractSchema } from '../extractors/schema.js';
import { extractSecrets } from '../extractors/secrets.js';
import { extractTomlBuckets } from '../extractors/toml.js';
import type { Config } from './config.js';
import type { Finding, ProjectModel, ScannedFile } from './types.js';

export async function buildModel(
  files: ScannedFile[],
  config: Config,
  root = '',
): Promise<{ model: ProjectModel; diagnostics: Finding[] }> {
  const { schema, diagnostics } = await extractSchema(files);
  for (const file of files.filter((f) => f.kind === 'toml')) {
    const toml = extractTomlBuckets(file);
    schema.buckets.push(...toml.buckets);
    diagnostics.push(...toml.diagnostics);
  }
  const manifests = extractDependencies(files);
  diagnostics.push(...manifests.diagnostics);
  return {
    model: {
      root,
      schema,
      secrets: extractSecrets(files, config),
      dependencies: manifests.dependencies,
    },
    diagnostics,
  };
}
