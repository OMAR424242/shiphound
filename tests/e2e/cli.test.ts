import { readFileSync } from 'node:fs';
import { mkdir, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import { Ajv } from 'ajv';
import addFormats from 'ajv-formats';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { startFakeRegistry } from '../helpers/fake-registry.js';
import type { FakeRegistry } from '../helpers/fake-registry.js';
import { compareExpected, makeSandbox, readSarif, runCli, toExpected } from '../helpers/run-cli.js';
import type { Expected, Sandbox } from '../helpers/run-cli.js';
import { allRules } from '../../src/rules/index.js';

const schema = JSON.parse(
  readFileSync(new URL('../fixtures/sarif-schema-2.1.0.json', import.meta.url), 'utf8'),
) as object;
const ajv = new Ajv({ strict: false, allErrors: true });
addFormats.default(ajv);
const validateSarif = ajv.compile(schema);

const expected = JSON.parse(
  readFileSync(new URL('../fixtures/vulnerable-app.expected.json', import.meta.url), 'utf8'),
) as Expected[];

let registry: FakeRegistry;
const sandboxes: Sandbox[] = [];
const sandbox = async (fixture?: string): Promise<Sandbox> => {
  const s = await makeSandbox(fixture);
  sandboxes.push(s);
  return s;
};

beforeAll(async () => {
  registry = await startFakeRegistry();
});
afterAll(async () => {
  await registry.close();
  await Promise.all(sandboxes.map((s) => s.cleanup()));
});

describe('shiphound scan (built CLI)', () => {
  it('vulnerable-app: exit 1 and findings match the expected list', async () => {
    const s = await sandbox('vulnerable-app');
    const r = await runCli(['scan', s.repo, '--sarif-file', s.sarif], { cache: s.cache, registry });
    expect(r.code, r.stderr).toBe(1);

    const sarif = await readSarif(s.sarif);
    expect(toExpected(sarif.results).sort(compareExpected)).toEqual(expected);
    // table without RLS that is granted to anon must stay critical, not drop to high
    expect(r.stdout).toMatch(/^\s+2\s+CRITICAL\s+supabase\/rls-disabled\s/m);
  });

  it('vulnerable-app: every rule fires, plus a parse-error', () => {
    const fired = new Set(expected.map((e) => e.ruleId));
    for (const rule of allRules) expect(fired, rule.id).toContain(rule.id);
    expect(fired).toContain('parse-error');
  });

  it('writes SARIF that validates against the 2.1.0 schema even when the exit code is 1', async () => {
    const s = await sandbox('vulnerable-app');
    const r = await runCli(['scan', s.repo, '--sarif-file', s.sarif], { cache: s.cache, registry });
    expect(r.code).toBe(1);
    const { text } = await readSarif(s.sarif);
    const ok = validateSarif(JSON.parse(text));
    expect(ok, JSON.stringify(validateSarif.errors)).toBe(true);
  });

  it('clean-app: exit 0 with zero findings and zero diagnostics', async () => {
    const s = await sandbox('clean-app');
    const r = await runCli(['scan', s.repo, '--sarif-file', s.sarif], { cache: s.cache, registry });
    expect(r.code, r.stdout + r.stderr).toBe(0);
    expect(r.stdout).toContain('No findings');
    expect((await readSarif(s.sarif)).results).toEqual([]);
  });

  it('exits 2 for an invalid shiphound.config.json', async () => {
    const s = await sandbox();
    await mkdir(s.repo, { recursive: true });
    await writeFile(join(s.repo, 'shiphound.config.json'), '{"notAKey": true}');
    const r = await runCli(['scan', s.repo], { cache: s.cache, registry });
    expect(r.code).toBe(2);
    expect(r.stderr).toContain('unknown key');
  });

  it('exits 2 for a nonexistent path', async () => {
    const s = await sandbox();
    const r = await runCli(['scan', join(s.dir, 'does-not-exist')], { cache: s.cache, registry });
    expect(r.code).toBe(2);
    expect(r.stderr).toContain('Path does not exist');
  });

  it('--fail-on critical ignores high-only findings (default threshold still fails)', async () => {
    const s = await sandbox();
    await mkdir(join(s.repo, 'supabase', 'migrations'), { recursive: true });
    await writeFile(
      join(s.repo, 'supabase', 'migrations', '001.sql'),
      'create table public.t (id int);\n',
    );
    const high = await runCli(['scan', s.repo], { cache: s.cache, registry });
    expect(high.code).toBe(1);
    expect(high.stdout).toContain('HIGH');
    const r = await runCli(['scan', s.repo, '--fail-on', 'critical'], { cache: s.cache, registry });
    expect(r.code).toBe(0);
    expect(r.stdout).toContain('HIGH');
  });

  it('--offline with a cold cache: clean-app exits 0 and lists unverified packages', async () => {
    const s = await sandbox('clean-app');
    registry.requests.length = 0;
    const r = await runCli(['scan', s.repo, '--offline'], { cache: s.cache, registry });
    expect(r.code, r.stdout + r.stderr).toBe(0);
    expect(r.stdout).toContain('Unverified packages (could not be checked)');
    expect(r.stdout).toContain('(offline)');
    expect(registry.requests).toEqual([]);
  });

  it('--offline --strict-network with a cold cache exits 1', async () => {
    const s = await sandbox('clean-app');
    registry.requests.length = 0;
    const r = await runCli(['scan', s.repo, '--offline', '--strict-network'], {
      cache: s.cache,
      registry,
    });
    expect(r.code).toBe(1);
    expect(r.stdout).toContain('Unverified packages');
    expect(r.stdout).toContain('(offline)');
    expect(registry.requests).toEqual([]);
  });
});
