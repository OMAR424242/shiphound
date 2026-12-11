import { execFile } from 'node:child_process';
import { readFile } from 'node:fs/promises';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { startFakeRegistry } from '../helpers/fake-registry.js';
import type { FakeRegistry } from '../helpers/fake-registry.js';
import { makeSandbox } from '../helpers/run-cli.js';
import type { Sandbox } from '../helpers/run-cli.js';

const ACTION = fileURLToPath(new URL('../../dist/action.js', import.meta.url));

let registry: FakeRegistry;
const sandboxes: Sandbox[] = [];
beforeAll(async () => {
  registry = await startFakeRegistry();
});
afterAll(async () => {
  await registry.close();
  await Promise.all(sandboxes.map((s) => s.cleanup()));
});

async function runAction(fixture: string) {
  const s = await makeSandbox(fixture);
  sandboxes.push(s);
  const summary = join(s.dir, 'summary.md');
  const output = join(s.dir, 'output.txt');
  const env: NodeJS.ProcessEnv = {
    PATH: process.env['PATH'],
    HOME: process.env['HOME'],
    GITHUB_WORKSPACE: s.repo,
    GITHUB_OUTPUT: output,
    GITHUB_STEP_SUMMARY: summary,
    'INPUT_SARIF-FILE': s.sarif,
    SHIPHOUND_CACHE_DIR: s.cache,
    SHIPHOUND_NPM_URL: registry.npmUrl,
    SHIPHOUND_PYPI_URL: registry.pypiUrl,
  };
  const r = await new Promise<{ code: number; stdout: string }>((resolve) => {
    execFile(process.execPath, [ACTION], { env, encoding: 'utf8' }, (err, stdout) => {
      resolve({ code: err ? (typeof err.code === 'number' ? err.code : 2) : 0, stdout });
    });
  });
  return {
    ...r,
    s,
    summary: await readFile(summary, 'utf8'),
    output: await readFile(output, 'utf8'),
  };
}

describe('dist/action.js', () => {
  it('exits 0 on the clean fixture', async () => {
    const r = await runAction('clean-app');
    expect(r.code, r.stdout).toBe(0);
    expect(r.stdout).toBe('');
    expect(r.summary).toContain('No findings');
    expect(r.output).toContain('findings-count=0');
  });

  it('exits 1 on vulnerable-app with one fixed error line, after writing summary, outputs and SARIF', async () => {
    const r = await runAction('vulnerable-app');
    expect(r.code, r.stdout).toBe(1);
    const lines = r.stdout.trimEnd().split('\n');
    expect(lines.filter((l) => l.startsWith('::'))).toHaveLength(1);
    expect(lines.at(-1)).toMatch(
      /^::error::shiphound found [1-9]\d* finding\(s\) at or above high$/,
    );
    expect(r.stdout).toContain('File: .env');
    for (const secret of r.s.secrets) expect(r.stdout).not.toContain(secret);
    expect(r.summary).toContain('| Severity | Rule | Location | Message |');
    expect(r.output).toMatch(/findings-count=[1-9]/);
    expect(await readFile(r.s.sarif, 'utf8')).toContain('"version": "2.1.0"');
    for (const secret of r.s.secrets) expect(r.summary).not.toContain(secret);
  });
});
