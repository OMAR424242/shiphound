import { spawnSync } from 'node:child_process';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { ConfigError, loadConfig } from '../../src/core/config.js';

let root: string;
beforeEach(async () => {
  root = await mkdtemp(join(tmpdir(), 'shiphound-config-'));
});
afterEach(async () => {
  await rm(root, { recursive: true, force: true });
});
const write = (name: string, body: string) => writeFile(join(root, name), body);
const writeCfg = (obj: unknown) => write('shiphound.config.json', JSON.stringify(obj));

describe('loadConfig defaults', () => {
  it('uses defaults when no file exists', async () => {
    const c = await loadConfig({ root });
    expect(c.failOn).toBe('high');
    expect(c.minPackageAgeDays).toBe(14);
    expect(c.exposedSchemas).toEqual(['public']);
    expect(c.ignore).toEqual([]);
    expect(c.clientGlobs).toEqual([]);
    expect(c.allowPackages).toEqual([]);
    expect(c.rules).toEqual({});
    expect(c.serverGlobs).toEqual([
      '**/app/**/route.{ts,js}',
      '**/pages/api/**',
      'supabase/functions/**',
      '**/*.server.{ts,js}',
      'server/**',
      '**/middleware.{ts,js}',
    ]);
  });
});

describe('loadConfig file merging', () => {
  it('merges file values over defaults, replacing arrays', async () => {
    await writeCfg({
      minPackageAgeDays: 0,
      exposedSchemas: ['public', 'api'],
      allowPackages: ['@acme/*'],
      rules: { 'supabase/public-bucket': { enabled: false, severity: 'low' } },
    });
    const c = await loadConfig({ root });
    expect(c.failOn).toBe('high');
    expect(c.minPackageAgeDays).toBe(0);
    expect(c.exposedSchemas).toEqual(['public', 'api']);
    expect(c.allowPackages).toEqual(['@acme/*']);
    expect(c.serverGlobs).toContain('server/**');
    expect(c.rules['supabase/public-bucket']).toEqual({ enabled: false, severity: 'low' });
  });

  it('replaces default serverGlobs rather than concatenating', async () => {
    await writeCfg({ serverGlobs: ['only/**'] });
    expect((await loadConfig({ root })).serverGlobs).toEqual(['only/**']);
  });

  it('accepts and ignores a $schema key', async () => {
    await writeCfg({ $schema: './shiphound.schema.json', failOn: 'low' });
    const c = await loadConfig({ root });
    expect(c.failOn).toBe('low');
    expect('$schema' in c).toBe(false);
  });

  it('opts.failOn beats the file', async () => {
    await writeCfg({ failOn: 'medium' });
    expect((await loadConfig({ root })).failOn).toBe('medium');
    expect((await loadConfig({ root, failOn: 'low' })).failOn).toBe('low');
  });

  it('resolves an explicit configPath relative to root', async () => {
    await write('custom.json', JSON.stringify({ failOn: 'critical' }));
    expect((await loadConfig({ root, configPath: 'custom.json' })).failOn).toBe('critical');
  });
});

describe('loadConfig errors', () => {
  it('rejects a misspelled rule id and suggests the closest real one', async () => {
    await writeCfg({ rules: { 'supabase/rls-disable': { enabled: false } } });
    const err = await loadConfig({ root }).catch((e: unknown) => e);
    expect(err).toBeInstanceOf(ConfigError);
    expect((err as Error).message).toContain(
      'unknown rule "supabase/rls-disable" (did you mean "supabase/rls-disabled"?)',
    );
  });

  it('lists the valid rule ids when nothing is close', async () => {
    await writeCfg({ rules: { zzz: { severity: 'low' } } });
    const err = await loadConfig({ root }).catch((e: unknown) => e);
    expect(err).toBeInstanceOf(ConfigError);
    expect((err as Error).message).toContain('unknown rule "zzz"');
    expect((err as Error).message).toContain('deps/not-found');
  });

  it('rejects an unknown top-level key, naming key and file', async () => {
    await writeCfg({ unknownKey: 1 });
    const err = await loadConfig({ root }).catch((e: unknown) => e);
    expect(err).toBeInstanceOf(ConfigError);
    expect((err as Error).message).toContain('unknownKey');
    expect((err as Error).message).toContain('shiphound.config.json');
  });

  it('rejects an unknown key inside a rules entry', async () => {
    await writeCfg({ rules: { 'supabase/public-bucket': { severity: 'low', bogus: true } } });
    const err = await loadConfig({ root }).catch((e: unknown) => e);
    expect(err).toBeInstanceOf(ConfigError);
    expect((err as Error).message).toContain('bogus');
  });

  it('rejects an invalid severity with its path', async () => {
    await writeCfg({ failOn: 'urgent' });
    const err = await loadConfig({ root }).catch((e: unknown) => e);
    expect(err).toBeInstanceOf(ConfigError);
    expect((err as Error).message).toContain('failOn');
    await writeCfg({ rules: { 'supabase/public-bucket': { severity: 'urgent' } } });
    await expect(loadConfig({ root })).rejects.toThrow(/rules\.supabase\/public-bucket\.severity/);
  });

  it('rejects empty glob and package strings', async () => {
    for (const key of ['clientGlobs', 'serverGlobs', 'ignore', 'allowPackages']) {
      await writeCfg({ [key]: ['ok/**', ''] });
      const err = await loadConfig({ root }).catch((e: unknown) => e);
      expect(err, key).toBeInstanceOf(ConfigError);
      expect((err as Error).message).toContain(`${key}.1`);
    }
  });

  it('rejects bad minPackageAgeDays', async () => {
    for (const v of [-1, 1.5, '3']) {
      await writeCfg({ minPackageAgeDays: v });
      await expect(loadConfig({ root })).rejects.toThrow(/minPackageAgeDays/);
    }
  });

  it('rejects invalid JSON', async () => {
    await write('shiphound.config.json', '{ "SECRET_TOKEN_ECHO" nope');
    const err = await loadConfig({ root }).catch((e: unknown) => e);
    expect(err).toBeInstanceOf(ConfigError);
    expect((err as Error).message).toMatch(/^invalid JSON in .*shiphound\.config\.json$/);
    expect((err as Error).message).not.toContain('SECRET_TOKEN_ECHO');
  });

  it('rejects a non-object root', async () => {
    await write('shiphound.config.json', '[]');
    await expect(loadConfig({ root })).rejects.toBeInstanceOf(ConfigError);
  });

  it('rejects a missing explicit configPath', async () => {
    const err = await loadConfig({ root, configPath: 'nope.json' }).catch((e: unknown) => e);
    expect(err).toBeInstanceOf(ConfigError);
    expect((err as Error).message).toContain('nope.json');
  });
});

describe('shiphound.schema.json', () => {
  const run = (...args: string[]) =>
    spawnSync(process.execPath, ['scripts/gen-schema.mjs', ...args], { encoding: 'utf8' });

  it('matches the generated schema (gen-schema --check)', () => {
    const r = run('--check');
    expect(r.stderr).toBe('');
    expect(r.status).toBe(0);
  });
});
