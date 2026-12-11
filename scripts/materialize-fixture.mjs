// Copies tests/fixtures/<name> into destDir and writes the secret-bearing files, using
// values assembled at call time by fake-keys.mjs, so the repository never holds a
// secret-shaped literal.
//
// Tracked-ness (R28): the copy is `git init`-ed and everything, `.env` included, is
// `git add`-ed, so the scanner sees the env file as tracked. (The scanner reads
// `git ls-files`, so this does not depend on any .gitignore.)
import { execFileSync } from 'node:child_process';
import { cp, mkdir, writeFile } from 'node:fs/promises';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { fakeAnonJwt, fakeSecretKey, fakeServiceRoleJwt } from './fake-keys.mjs';

const FIXTURES = join(dirname(fileURLToPath(import.meta.url)), '..', 'tests', 'fixtures');

/**
 * Generated files per fixture: path -> (keys) => text. Line numbers here are part of the
 * contract with tests/fixtures/vulnerable-app.expected.json.
 */
const GENERATED = {
  'vulnerable-app': {
    '.env': (k) =>
      [
        'NEXT_PUBLIC_SUPABASE_URL=https://fakeprojectref.supabase.co',
        `NEXT_PUBLIC_SUPABASE_ANON_KEY=${k.anon}`,
        `SUPABASE_SERVICE_ROLE_KEY=${k.serviceRole}`,
        `SUPABASE_SECRET_KEY=${k.secretKey}`,
        '',
      ].join('\n'),
    'src/server-key.ts': (k) =>
      [
        '// Hard-coded on purpose: this fixture must trip service-role-in-code.',
        `export const SERVICE_KEY = '${k.serviceRole}';`,
        '',
      ].join('\n'),
  },
  'clean-app': {},
};

/**
 * @param {string} name fixture directory name under tests/fixtures
 * @param {string} destDir existing or new directory to copy into
 * @returns {Promise<{ secrets: string[] }>} raw secrets written, for leak assertions
 */
export async function materializeFixture(name, destDir) {
  const generated = GENERATED[name];
  if (!generated) throw new Error(`Unknown fixture: ${name}`);
  await cp(join(FIXTURES, name), destDir, { recursive: true });

  const keys = {
    serviceRole: fakeServiceRoleJwt(),
    secretKey: fakeSecretKey(),
    anon: fakeAnonJwt(),
  };
  for (const [path, render] of Object.entries(generated)) {
    const target = join(destDir, path);
    await mkdir(dirname(target), { recursive: true });
    await writeFile(target, render(keys));
  }

  execFileSync('git', ['init', '-q'], { cwd: destDir, stdio: 'pipe' });
  execFileSync('git', ['add', '-A', '-f'], { cwd: destDir, stdio: 'pipe' }); // pipe: keep Windows CRLF warnings out of test output
  return { secrets: Object.keys(generated).length > 0 ? [keys.serviceRole, keys.secretKey] : [] };
}
