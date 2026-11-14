import { extractSchema } from '../extractors/schema.js';
import type { Config } from './config.js';
import type { Finding, ProjectModel, ScannedFile } from './types.js';

export async function buildModel(
  files: ScannedFile[],
  _config: Config,
  root = '',
): Promise<{ model: ProjectModel; diagnostics: Finding[] }> {
  const { schema, diagnostics } = await extractSchema(files);
  return { model: { root, schema, secrets: [], dependencies: [] }, diagnostics };
}
