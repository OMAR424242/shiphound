import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { allRules } from '../../src/rules/index.js';
import { runScan, SarifWriteError, UsageError } from '../../src/scan.js';
import { scriptedRegistry } from '../helpers/stub-registry.js';

let dir: string;
beforeEach(() => {
  dir = mkdtempSync(join(tmpdir(), 'shiphound-scan-'));
});
afterEach(() => {
  rmSync(dir, { recursive: true, force: true });
});

function put(rel: string, text: string): void {
  const f = join(dir, rel);
  mkdirSync(dirname(f), { recursive: true });
  writeFileSync(f, text);
}
const BAD_SQL = 'create table public.notes (id int primary key, body text);\n';
const base = { offline: true, strictNetwork: false } as const;
const deps = () => ({ registry: scriptedRegistry({}), env: {} as NodeJS.ProcessEnv });

describe('runScan', () => {
  it('exits 0 on a clean repo', async () => {
    put('README.md', '# hi\n');
    const out = await runScan({ root: dir, ...base }, deps());
    expect(out.exitCode).toBe(0);
    expect(out.report.findings).toEqual([]);
  });

  it('exits 0 on an empty directory', async () => {
    const out = await runScan({ root: dir, ...base }, deps());
    expect(out.exitCode).toBe(0);
    expect(out.report.filesScanned).toBe(0);
  });

  it('exits 1 for a table without RLS', async () => {
    put('supabase/migrations/001.sql', BAD_SQL);
    const out = await runScan({ root: dir, ...base }, deps());
    expect(out.exitCode).toBe(1);
    expect(out.report.findings.map((f) => f.ruleId)).toContain('supabase/rls-disabled');
  });

  it('failOn critical makes the same repo exit 0', async () => {
    put('supabase/migrations/001.sql', BAD_SQL);
    const out = await runScan({ root: dir, failOn: 'critical', ...base }, deps());
    expect(out.report.findings.length).toBeGreaterThan(0);
    expect(out.exitCode).toBe(0);
  });

  it('rejects a missing path and a file path with UsageError', async () => {
    await expect(runScan({ root: join(dir, 'nope'), ...base }, deps())).rejects.toBeInstanceOf(
      UsageError,
    );
    put('f.txt', 'x');
    await expect(runScan({ root: join(dir, 'f.txt'), ...base }, deps())).rejects.toBeInstanceOf(
      UsageError,
    );
  });

  it('writes SARIF into a nested new directory on an exit-1 run', async () => {
    put('supabase/migrations/001.sql', BAD_SQL);
    const out = await runScan(
      { root: dir, sarifFile: join(dir, 'out/deep/r.sarif'), ...base },
      deps(),
    );
    expect(out.exitCode).toBe(1);
    const text = readFileSync(join(dir, 'out/deep/r.sarif'), 'utf8');
    expect(text.endsWith('\n')).toBe(true);
    expect((JSON.parse(text) as { version: string }).version).toBe('2.1.0');
    expect(out.sarif).toBeDefined();
  });

  it('does not write SARIF when not requested', async () => {
    await runScan({ root: dir, ...base }, deps());
    expect(existsSync(join(dir, 'r.sarif'))).toBe(false);
  });

  it('reports configNotes sorted for disabled rules and severity overrides', async () => {
    put(
      'shiphound.config.json',
      JSON.stringify({
        rules: {
          'supabase/rls-disabled': { severity: 'low' },
          'deps/recently-published': { enabled: false },
        },
      }),
    );
    const out = await runScan({ root: dir, ...base }, deps());
    expect(out.report.configNotes).toEqual([
      'Rule deps/recently-published is disabled',
      'Rule supabase/rls-disabled severity set to low',
    ]);
  });

  it('lists unverified packages from the registry in the report', async () => {
    put('package.json', JSON.stringify({ dependencies: { leftpadd: '1.0.0' } }));
    const registry = scriptedRegistry({
      'npm:leftpadd': { status: 'unverified', reason: 'network' },
    });
    const out = await runScan({ root: dir, ...base }, { registry, env: {} });
    expect(out.report.unverified).toEqual([
      { ecosystem: 'npm', name: 'leftpadd', reason: 'network' },
    ]);
    expect(out.exitCode).toBe(0);
    expect(out.blocking).toBe(0);
    const strict = await runScan(
      { root: dir, ...base, strictNetwork: true },
      { registry, env: {} },
    );
    expect(strict.exitCode).toBe(1);
    expect(strict.blocking).toBe(1);
    expect(strict.failOn).toBe('high');
  });

  it('throws SarifWriteError carrying the outcome when the target is unwritable', async () => {
    put('supabase/migrations/001.sql', BAD_SQL);
    put('blocker', 'file');
    const err = await runScan(
      { root: dir, sarifFile: join(dir, 'blocker/x/r.sarif'), ...base },
      deps(),
    ).catch((e: unknown) => e);
    expect(err).toBeInstanceOf(SarifWriteError);
    const e = err as SarifWriteError;
    expect(e.code).toMatch(/^E[A-Z]+$/);
    expect(e.outcome.exitCode).toBe(1);
    expect(e.outcome.report.findings.length).toBeGreaterThan(0);
  });

  it('writes SARIF even when a rule crashes', async () => {
    const crash = {
      ...allRules[0]!,
      id: 'test/crash',
      check: () => Promise.reject(new Error('boom')),
    };
    allRules.push(crash);
    try {
      const target = join(dir, 'crash.sarif');
      const out = await runScan({ root: dir, sarifFile: target, ...base }, deps());
      expect(out.report.findings.some((f) => f.ruleId === 'rule-error')).toBe(true);
      expect(out.exitCode).toBe(1);
      expect(existsSync(target)).toBe(true);
    } finally {
      allRules.pop();
    }
  });

  it('resolves --config against root and sarifFile against cwd', async () => {
    put(
      'sub/cfg.json',
      JSON.stringify({ rules: { 'deps/recently-published': { enabled: false } } }),
    );
    const prev = process.cwd();
    const cwd = mkdtempSync(join(tmpdir(), 'shiphound-cwd-'));
    process.chdir(cwd);
    try {
      const out = await runScan(
        { root: dir, configPath: 'sub/cfg.json', sarifFile: 'rel/out.sarif', ...base },
        deps(),
      );
      expect(out.report.configNotes).toEqual(['Rule deps/recently-published is disabled']);
      expect(existsSync(join(cwd, 'rel/out.sarif'))).toBe(true);
      expect(existsSync(join(dir, 'rel/out.sarif'))).toBe(false);
    } finally {
      process.chdir(prev);
      rmSync(cwd, { recursive: true, force: true });
    }
  });
});
