// Imports a TypeScript source file from src/. The sources use NodeNext-style `.js` imports
// that Node's type stripping cannot resolve to `.ts`, so esbuild bundles the entry point to a
// throwaway file first.
import { build } from 'esbuild';
import { randomUUID } from 'node:crypto';
import { rmSync } from 'node:fs';
import { join } from 'node:path';
import { pathToFileURL } from 'node:url';

export async function loadTs(root, entry) {
  // inside node_modules so that external packages still resolve
  const out = join(root, 'node_modules', `.shiphound-${randomUUID()}.mjs`);
  try {
    await build({
      entryPoints: [join(root, entry)],
      outfile: out,
      bundle: true,
      packages: 'external',
      format: 'esm',
      platform: 'node',
      logLevel: 'silent',
    });
    return await import(pathToFileURL(out).href);
  } finally {
    rmSync(out, { force: true });
  }
}
