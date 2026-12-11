import { spawnSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';

const SCRIPT = fileURLToPath(new URL('../../scripts/check-dist.mjs', import.meta.url));

let repo: string;

function git(...args: string[]): void {
  spawnSync('git', ['-c', 'user.name=t', '-c', 'user.email=t@t', ...args], { cwd: repo });
}

beforeEach(() => {
  repo = mkdtempSync(join(tmpdir(), 'shiphound-dist-'));
  git('init', '-q');
  mkdirSync(join(repo, 'dist'));
  writeFileSync(join(repo, 'dist', 'cli.js'), 'one\n');
  // stub build: rewrites dist/cli.js, then applies an optional extra step from the env
  writeFileSync(
    join(repo, 'build.mjs'),
    `import { writeFileSync } from 'node:fs';
writeFileSync('dist/cli.js', process.env.STUB_CLI ?? 'one\\n');
if (process.env.STUB_EXTRA) writeFileSync('dist/extra.js', 'x\\n');
`,
  );
  git('add', '-A');
  git('commit', '-q', '-m', 'init');
});
afterEach(() => rmSync(repo, { recursive: true, force: true }));

function run(env: Record<string, string> = {}): { code: number | null; err: string } {
  const r = spawnSync(process.execPath, [SCRIPT, repo], {
    encoding: 'utf8',
    env: { ...process.env, CHECK_DIST_BUILD: join(repo, 'build.mjs'), ...env },
  });
  return { code: r.status, err: r.stderr };
}

describe('check-dist', () => {
  it('passes when the rebuild matches the committed dist', () => {
    expect(run().code).toBe(0);
  });

  it('fails when a tracked file changes', () => {
    const r = run({ STUB_CLI: 'two\n' });
    expect(r.code).toBe(1);
    expect(r.err).toContain('dist/cli.js');
  });

  it('fails on a new untracked file in dist', () => {
    const r = run({ STUB_EXTRA: '1' });
    expect(r.code).toBe(1);
    expect(r.err).toContain('dist/extra.js');
  });
});
