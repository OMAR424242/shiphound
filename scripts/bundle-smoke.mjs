// Proves src/extractors/pg.ts survives esbuild bundling and still runs under plain node.
// The parser's WASM is loaded from disk at runtime (next to the bundle), so we copy it.
import { build } from 'esbuild';
import { spawnSync } from 'node:child_process';
import { copyFileSync, mkdirSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = join(dirname(fileURLToPath(import.meta.url)), '..');
const out = join(root, 'dist-smoke');
const require = createRequire(import.meta.url);

rmSync(out, { recursive: true, force: true });
mkdirSync(out, { recursive: true });

const entry = join(out, 'entry.ts');
writeFileSync(
  entry,
  `import { parseSql } from '${join(root, 'src/extractors/pg.ts').replaceAll('\\', '/')}';
const stmts = await parseSql('create table public.t(id int);\\n\\ngrant select on public.t to anon;');
const keys = stmts.map((s) => Object.keys(s.node)[0] + '@' + s.line).join(',');
if (keys !== 'CreateStmt@1,GrantStmt@3') throw new Error('unexpected parse result: ' + keys);
console.log('bundle ran: ' + keys);
`,
);

// ESM output (the shipped CLI is ESM). The library is CommonJS and its emscripten loader
// resolves the .wasm via __dirname, so the banner restores require/__dirname.
const bundle = join(out, 'bundle.mjs');
await build({
  entryPoints: [entry],
  outfile: bundle,
  bundle: true,
  platform: 'node',
  format: 'esm',
  banner: {
    js: [
      "import { createRequire as __cr } from 'node:module';",
      "import { fileURLToPath as __fu } from 'node:url';",
      "import { dirname as __dn } from 'node:path';",
      'const require = __cr(import.meta.url);',
      'const __filename = __fu(import.meta.url);',
      'const __dirname = __dn(__filename);',
    ].join('\n'),
  },
  target: 'node22',
  logLevel: 'warning',
});

const wasmSrc = join(dirname(require.resolve('@libpg-query/parser')), 'libpg-query.wasm');
copyFileSync(wasmSrc, join(out, 'libpg-query.wasm'));

// Run from a different cwd so only the bundle's own directory can satisfy the load.
const run = spawnSync(process.execPath, [bundle], { cwd: tmpdir(), encoding: 'utf8' });
if (run.status !== 0) {
  console.error(run.stdout, run.stderr);
  throw new Error('bundled file failed to run');
}
process.stdout.write(run.stdout);
const kb = (f) => (statSync(f).size / 1024).toFixed(0);
console.log(
  `bundle.mjs ${kb(bundle)} KB + libpg-query.wasm ${kb(join(out, 'libpg-query.wasm'))} KB`,
);
console.log('OK');
