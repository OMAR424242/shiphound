import { mkdtempSync, rmSync, writeFileSync, mkdirSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { main, parseCliArgs } from '../../src/cli.js';
import { UsageError } from '../../src/scan.js';
import { scriptedRegistry } from '../helpers/stub-registry.js';

describe('parseCliArgs', () => {
  it('defaults', () => {
    const r = parseCliArgs(['scan'], {});
    expect(r.command).toBe('scan');
    expect(r.options).toMatchObject({
      offline: false,
      strictNetwork: false,
      color: expect.any(Boolean) as boolean,
    });
    expect(r.options.root).toBe('.');
    expect(r.options.failOn).toBeUndefined();
  });

  it('handles every flag', () => {
    const r = parseCliArgs(
      [
        'scan',
        'some/dir',
        '--config',
        'c.json',
        '--fail-on',
        'medium',
        '--sarif-file',
        'o.sarif',
        '--offline',
        '--strict-network',
        '--no-color',
      ],
      {},
    );
    expect(r.options).toEqual({
      root: 'some/dir',
      configPath: 'c.json',
      failOn: 'medium',
      sarifFile: 'o.sarif',
      offline: true,
      strictNetwork: true,
      color: false,
    });
  });

  it('honors NO_COLOR', () => {
    expect(parseCliArgs(['scan'], { NO_COLOR: '1' }).options.color).toBe(false);
  });

  it('--help and --version', () => {
    expect(parseCliArgs(['--help'], {}).command).toBe('help');
    expect(parseCliArgs(['--version'], {}).command).toBe('version');
    expect(parseCliArgs([], {}).command).toBe('help');
  });

  it('rejects unknown flags, bad severity, unknown command, extra args', () => {
    expect(() => parseCliArgs(['scan', '--bogus'], {})).toThrow(UsageError);
    expect(() => parseCliArgs(['scan', '--fail-on', 'huge'], {})).toThrow(UsageError);
    expect(() => parseCliArgs(['frobnicate'], {})).toThrow(UsageError);
    expect(() => parseCliArgs(['scan', 'a', 'b'], {})).toThrow(UsageError);
  });
});

describe('main', () => {
  let dir: string;
  let out: string;
  let err: string;
  const io = () => ({
    stdout: (s: string) => void (out += s),
    stderr: (s: string) => void (err += s),
    isTTY: true,
    registry: scriptedRegistry({}),
  });
  beforeEach(() => {
    dir = mkdtempSync(join(tmpdir(), 'shiphound-cli-'));
    out = '';
    err = '';
  });
  afterEach(() => {
    rmSync(dir, { recursive: true, force: true });
  });
  const bad = (): void => {
    mkdirSync(join(dir, 'supabase/migrations'), { recursive: true });
    writeFileSync(join(dir, 'supabase/migrations/1.sql'), 'create table public.t (id int);\n');
  };

  it('--version prints version and exits 0', async () => {
    expect(await main(['--version'], {}, io())).toBe(0);
    expect(out).toMatch(/^\S+\n$/);
  });

  it('--help lists every flag', async () => {
    expect(await main(['--help'], {}, io())).toBe(0);
    for (const f of [
      '--config',
      '--fail-on',
      '--sarif-file',
      '--offline',
      '--strict-network',
      '--no-color',
      '--help',
      '--version',
    ])
      expect(out).toContain(f);
  });

  it('unknown flag gives exit 2 and a stderr message', async () => {
    expect(await main(['scan', '--bogus'], {}, io())).toBe(2);
    expect(err).toMatch(/^shiphound: /);
    expect(out).toBe('');
  });

  it('missing path gives exit 2', async () => {
    expect(await main(['scan', join(dir, 'nope'), '--offline'], {}, io())).toBe(2);
    expect(err).toMatch(/^shiphound: /);
  });

  it('bad config gives exit 2', async () => {
    writeFileSync(join(dir, 'shiphound.config.json'), '{nope');
    expect(await main(['scan', dir, '--offline'], {}, io())).toBe(2);
    expect(err).toMatch(/^shiphound: /);
  });

  it('a hostile config key cannot forge lines or escapes on stderr (I1b)', async () => {
    writeFileSync(
      join(dir, 'shiphound.config.json'),
      JSON.stringify({ 'x\n::error::FORGED\u001b[31m': 1 }),
    );
    expect(await main(['scan', dir, '--offline'], {}, io())).toBe(2);
    expect(err).toMatch(/^shiphound: /);
    expect(err.endsWith('\n')).toBe(true);
    expect(err.slice(0, -1)).not.toContain('\n');
    expect(err).not.toContain('\u001b');
    for (const line of err.split('\n')) expect(line).not.toMatch(/^::/);
  });

  it('findings give exit 1 with a trailing newline, colored on a TTY', async () => {
    bad();
    expect(await main(['scan', dir, '--offline'], {}, io())).toBe(1);
    expect(out).toContain('supabase/rls-disabled');
    expect(out.endsWith('\n')).toBe(true);
    expect(out).toContain('\u001b[');
  });

  it('NO_COLOR and --no-color give no ESC', async () => {
    bad();
    await main(['scan', dir, '--offline'], { NO_COLOR: '1' }, io());
    expect(out).not.toContain('\u001b');
    out = '';
    await main(['scan', dir, '--offline', '--no-color'], {}, io());
    expect(out).not.toContain('\u001b');
  });

  it('SARIF write failure: report on stdout, message on stderr, exit 2, no stack', async () => {
    bad();
    writeFileSync(join(dir, 'blocker'), 'file');
    const target = join(dir, 'blocker', 'x', 'r.sarif');
    expect(await main(['scan', dir, '--offline', '--sarif-file', target], {}, io())).toBe(2);
    expect(out).toContain('supabase/rls-disabled');
    expect(err).toMatch(/^shiphound: cannot write SARIF file .*r\.sarif \(E[A-Z]+\)\n$/);
    expect(err).not.toContain(' at ');
  });

  it('help says --config is relative to the scanned path', async () => {
    await main(['--help'], {}, io());
    expect(out).toContain('relative to the scanned path');
  });

  it('unexpected error: generic message, stack only with SHIPHOUND_DEBUG', async () => {
    const boom = { ...io(), registry: undefined, run: () => Promise.reject(new Error('kaboom')) };
    expect(await main(['scan', dir], {}, boom)).toBe(2);
    expect(err).toBe('shiphound: unexpected error\n');
    err = '';
    expect(await main(['scan', dir], { SHIPHOUND_DEBUG: '1' }, boom)).toBe(2);
    expect(err).toContain('kaboom');
  });
});
