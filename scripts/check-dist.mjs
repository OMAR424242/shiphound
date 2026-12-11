// Rebuilds dist/ and fails if it differs from what is committed (modified, deleted or
// untracked files). Usage: node scripts/check-dist.mjs [cwd]
// CHECK_DIST_BUILD overrides the build script path (used by tests).
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const root = fileURLToPath(new URL('..', import.meta.url));
const cwd = process.argv[2] ?? root;
const buildScript =
  process.env['CHECK_DIST_BUILD'] ?? fileURLToPath(new URL('build.mjs', import.meta.url));

const build = spawnSync(process.execPath, [buildScript], { cwd, stdio: 'inherit' });
if (build.status !== 0) process.exit(build.status ?? 1);

const status = spawnSync('git', ['status', '--porcelain', '--', 'dist'], {
  cwd,
  encoding: 'utf8',
});
if (status.status !== 0) {
  console.error('check-dist: git status failed');
  process.exit(2);
}
if (status.stdout.trim() !== '') {
  console.error(
    `check-dist: dist/ is stale. Run \`npm run build\` and commit the result.\n${status.stdout}`,
  );
  process.exit(1);
}
