// Writes shiphound.schema.json from the zod schema in src/core/config.ts.
// `--check` exits 1 if the committed file differs. Node >= 22.18 strips types natively,
// so the TS source is imported directly (no tsx/esbuild step needed).
import { readFileSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = join(dirname(fileURLToPath(import.meta.url)), '..');
const target = join(root, 'shiphound.schema.json');
const { configJsonSchema } = await import(join(root, 'src/core/config.ts'));
const generated = JSON.stringify(configJsonSchema(), null, 2) + '\n';

if (process.argv.includes('--check')) {
  let current = '';
  try {
    current = readFileSync(target, 'utf8');
  } catch {
    // missing file counts as a mismatch
  }
  if (current !== generated) {
    console.error('shiphound.schema.json is out of date. Run `npm run schema`.');
    process.exit(1);
  }
} else {
  writeFileSync(target, generated);
  console.log('wrote shiphound.schema.json');
}
