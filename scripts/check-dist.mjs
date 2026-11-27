// Rebuilds dist/ and fails if it differs from what is committed.
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const root = fileURLToPath(new URL('..', import.meta.url));
const run = (cmd, args) => spawnSync(cmd, args, { cwd: root, stdio: 'inherit' });

const build = run(process.execPath, ['scripts/build.mjs']);
if (build.status !== 0) process.exit(build.status ?? 1);

if (run('git', ['diff', '--exit-code', '--', 'dist']).status !== 0) {
  console.error('check-dist: dist/ is stale. Run `npm run build` and commit the result.');
  process.exit(1);
}
