// Bundles src/cli.ts into dist/cli.js (ESM, node22) and copies the parser WASM beside it.
import { build } from 'esbuild';
import { chmodSync, copyFileSync, mkdirSync, readFileSync, rmSync } from 'node:fs';
import { createRequire } from 'node:module';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = join(dirname(fileURLToPath(import.meta.url)), '..');
const out = join(root, 'dist');
const require = createRequire(import.meta.url);
const pkg = JSON.parse(readFileSync(join(root, 'package.json'), 'utf8'));

rmSync(out, { recursive: true, force: true });
mkdirSync(out, { recursive: true });

// The library is CommonJS and its emscripten loader resolves the .wasm via __dirname,
// so the banner restores require/__dirname/__filename (see ADR 0001).
await build({
  entryPoints: [join(root, 'src/cli.ts')],
  outfile: join(out, 'cli.js'),
  bundle: true,
  platform: 'node',
  format: 'esm',
  target: 'node22',
  minify: false,
  sourcemap: false,
  legalComments: 'none',
  logLevel: 'warning',
  define: { __SHIPHOUND_VERSION__: JSON.stringify(pkg.version) },
  banner: {
    js: [
      '#!/usr/bin/env node',
      "import { createRequire as __cr } from 'node:module';",
      "import { fileURLToPath as __fu } from 'node:url';",
      "import { dirname as __dn } from 'node:path';",
      'const require = __cr(import.meta.url);',
      'const __filename = __fu(import.meta.url);',
      'const __dirname = __dn(__filename);',
    ].join('\n'),
  },
});

const wasmSrc = join(dirname(require.resolve('@libpg-query/parser')), 'libpg-query.wasm');
copyFileSync(wasmSrc, join(out, 'libpg-query.wasm'));
chmodSync(join(out, 'cli.js'), 0o755);
console.log(`built dist/cli.js (${pkg.version})`);
