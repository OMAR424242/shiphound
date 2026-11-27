// `npm run demo`: scans the planted-flaw fixture offline so you can see a report without
// writing any code. Exits 0 when the scan ran, even though the scan itself exits 1.
import { spawnSync } from 'node:child_process';
import { existsSync } from 'node:fs';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { materializeFixture } from './materialize-fixture.mjs';

const root = join(dirname(fileURLToPath(import.meta.url)), '..');
const cli = join(root, 'dist', 'cli.js');
const npm = process.platform === 'win32' ? 'npm.cmd' : 'npm';

if (!existsSync(cli)) {
  console.log('dist/cli.js is missing; building first...');
  const build = spawnSync(npm, ['run', 'build'], {
    cwd: root,
    stdio: 'inherit',
    shell: process.platform === 'win32',
  });
  if (build.status !== 0) process.exit(build.status ?? 1);
}

const tmp = await mkdtemp(join(tmpdir(), 'shiphound-demo-'));
try {
  await materializeFixture('vulnerable-app', tmp);
  console.log('Scanning a sample app with planted flaws (fake keys, generated on the fly).');
  console.log('Running offline: Supabase rules run in full; dependencies show as unverified.\n');
  const scan = spawnSync(process.execPath, [cli, 'scan', tmp, '--offline'], { stdio: 'inherit' });
  console.log(
    `\nscan exited with code ${scan.status} (1 means findings at or above fail-on, as intended here).`,
  );
} finally {
  await rm(tmp, { recursive: true, force: true });
}
