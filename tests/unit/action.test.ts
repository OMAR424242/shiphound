import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { readInputs, runAction, writeOutputs } from '../../src/action.js';
import { UsageError } from '../../src/scan.js';
import { scriptedRegistry } from '../helpers/stub-registry.js';

let dir: string;
beforeEach(() => {
  dir = mkdtempSync(join(tmpdir(), 'shiphound-action-'));
});
afterEach(() => {
  rmSync(dir, { recursive: true, force: true });
});

describe('readInputs', () => {
  it('applies defaults', () => {
    expect(readInputs({})).toEqual({
      sarifFile: 'shiphound.sarif',
      offline: false,
      strictNetwork: false,
    });
  });

  it('parses every input, keeping hyphens in the names', () => {
    expect(
      readInputs({
        'INPUT_FAIL-ON': 'medium',
        INPUT_CONFIG: 'cfg/s.json',
        'INPUT_SARIF-FILE': 'out.sarif',
        INPUT_OFFLINE: 'true',
        'INPUT_STRICT-NETWORK': 'true',
      }),
    ).toEqual({
      failOn: 'medium',
      config: 'cfg/s.json',
      sarifFile: 'out.sarif',
      offline: true,
      strictNetwork: true,
    });
  });

  it('treats empty strings as unset', () => {
    expect(readInputs({ 'INPUT_FAIL-ON': '', INPUT_OFFLINE: 'false' }).failOn).toBeUndefined();
  });

  it('rejects an invalid fail-on and non-boolean booleans', () => {
    expect(() => readInputs({ 'INPUT_FAIL-ON': 'severe' })).toThrow(UsageError);
    expect(() => readInputs({ INPUT_OFFLINE: 'yes' })).toThrow(/true or false/);
    expect(() => readInputs({ 'INPUT_STRICT-NETWORK': 'TRUE' })).toThrow(UsageError);
  });
});

describe('writeOutputs', () => {
  it('appends both keys', () => {
    const f = join(dir, 'out');
    writeFileSync(f, 'existing=1\n');
    writeOutputs(f, { sarifFile: 'a.sarif', findingsCount: 3 });
    expect(readFileSync(f, 'utf8')).toBe('existing=1\nsarif-file=a.sarif\nfindings-count=3\n');
  });

  it('cannot be tricked into a second key by a newline in the path', () => {
    const f = join(dir, 'out');
    writeOutputs(f, { sarifFile: 'a\nevil=1', findingsCount: 0 });
    expect(
      readFileSync(f, 'utf8')
        .split('\n')
        .filter((l) => l.startsWith('evil')),
    ).toEqual([]);
  });

  it('is a no-op without a file', () => {
    expect(() => writeOutputs(undefined, { sarifFile: 'a', findingsCount: 0 })).not.toThrow();
  });
});

const BAD_SQL = 'create table public.notes (id int primary key, body text);\n';

function setup(files: Record<string, string>): NodeJS.ProcessEnv {
  const ws = join(dir, 'ws');
  mkdirSync(ws, { recursive: true });
  for (const [rel, text] of Object.entries(files)) writeFileSync(join(ws, rel), text);
  return {
    GITHUB_WORKSPACE: ws,
    GITHUB_OUTPUT: join(dir, 'output'),
    GITHUB_STEP_SUMMARY: join(dir, 'summary'),
    INPUT_OFFLINE: 'true',
    'INPUT_SARIF-FILE': join(dir, 'out.sarif'),
  };
}
const io = () => {
  const out: string[] = [];
  return { out, io: { stdout: (t: string) => void out.push(t), registry: scriptedRegistry({}) } };
};

describe('runAction', () => {
  it('writes summary and outputs before failing, with exactly one fixed ::error:: line', async () => {
    const env = setup({ 'a.sql': BAD_SQL });
    const { out, io: aio } = io();
    const code = await runAction(env, aio);
    expect(code).toBe(1);
    expect(readFileSync(env['GITHUB_STEP_SUMMARY'] as string, 'utf8')).toContain('## shiphound');
    const outputs = readFileSync(env['GITHUB_OUTPUT'] as string, 'utf8');
    expect(outputs).toContain(`sarif-file=${dir}/out.sarif`);
    expect(outputs).toMatch(/findings-count=[1-9]/);
    expect(existsSync(join(dir, 'out.sarif'))).toBe(true);
    const errors = out
      .join('')
      .split('\n')
      .filter((l) => l.startsWith('::'));
    expect(errors).toHaveLength(1);
    expect(errors[0]).toMatch(/^::error::shiphound found \d+ finding\(s\) at or above high$/);
  });

  it('prints the colour-free report to stdout before the single ::error:: line (M6)', async () => {
    const env = setup({ 'a.sql': BAD_SQL });
    const { out, io: aio } = io();
    expect(await runAction(env, aio)).toBe(1);
    const text = out.join('');
    // eslint-disable-next-line no-control-regex
    expect(text).not.toMatch(/\u001b/);
    expect(text).toContain('a.sql');
    expect(text).toContain('rls-disabled');
    const lines = text.split('\n').filter((l) => l !== '');
    expect(lines.filter((l) => l.startsWith('::'))).toHaveLength(1);
    expect(lines[lines.length - 1]?.startsWith('::error::')).toBe(true);
  });

  it('exits 0 with no ::error:: for a clean workspace', async () => {
    const env = setup({ 'README.md': '# hi\n' });
    const { out, io: aio } = io();
    expect(await runAction(env, aio)).toBe(0);
    expect(out).toEqual([]);
    expect(readFileSync(env['GITHUB_OUTPUT'] as string, 'utf8')).toContain('findings-count=0');
  });

  it('input fail-on: critical beats config failOn: low', async () => {
    const env = setup({
      'a.sql':
        'create table public.n (id int);\ngrant select on public.n to anon;\nalter table public.n enable row level security;\ncreate policy p on public.n for select to anon using (true);\n',
      'shiphound.config.json': '{"failOn":"low"}',
    });
    const first = io();
    expect(await runAction(env, first.io)).toBe(1);
    expect(first.out.join('')).toContain('at or above low');
    const second = io();
    expect(await runAction({ ...env, 'INPUT_FAIL-ON': 'critical' }, second.io)).toBe(0);
    expect(second.out).toEqual([]);
  });

  it('counts lookup-unverified findings under strict-network', async () => {
    const env = setup({ 'package.json': JSON.stringify({ dependencies: { leftpadd: '1.0.0' } }) });
    const out: string[] = [];
    const registry = scriptedRegistry({
      'npm:leftpadd': { status: 'unverified', reason: 'network' },
    });
    const code = await runAction(
      { ...env, INPUT_OFFLINE: 'false', 'INPUT_STRICT-NETWORK': 'true' },
      { stdout: (t) => void out.push(t), registry },
    );
    expect(code).toBe(1);
    expect(out.join('')).toMatch(/\n::error::shiphound found 1 finding\(s\) at or above high\n$/);
  });

  it('resolves the config input relative to the workspace', async () => {
    const env = setup({ 'a.sql': BAD_SQL, 'c.json': '{"ignore":["*.sql"]}' });
    const { io: aio } = io();
    expect(await runAction({ ...env, INPUT_CONFIG: 'c.json' }, aio)).toBe(0);
  });

  it('exits 2 with a sanitized, encoded message for a bad config path', async () => {
    const env = setup({});
    const { out, io: aio } = io();
    const code = await runAction({ ...env, INPUT_CONFIG: 'x%\n::error::evil.json' }, aio);
    expect(code).toBe(2);
    const lines = out.join('').split('\n').filter(Boolean);
    expect(lines).toHaveLength(1);
    expect(lines[0]).toMatch(/^::error::shiphound: /);
    expect(lines[0]).not.toContain('\n');
    expect(lines[0]).toContain('%25');
  });

  it('exits 2 when GITHUB_WORKSPACE is unset', async () => {
    const { out, io: aio } = io();
    expect(await runAction({}, aio)).toBe(2);
    expect(out.join('')).toBe('::error::shiphound: GITHUB_WORKSPACE is not set\n');
  });

  it('reports an unwritable SARIF file but still writes summary and outputs', async () => {
    const env = setup({ 'a.sql': BAD_SQL });
    writeFileSync(join(dir, 'blocker'), 'x');
    const { out, io: aio } = io();
    const code = await runAction(
      { ...env, 'INPUT_SARIF-FILE': join(dir, 'blocker', 'x.sarif') },
      aio,
    );
    expect(code).toBe(2);
    expect(out.join('')).toMatch(
      /^::error::shiphound could not write the SARIF file \([A-Z]+\)\n$/,
    );
    expect(readFileSync(env['GITHUB_STEP_SUMMARY'] as string, 'utf8')).toContain('## shiphound');
    expect(readFileSync(env['GITHUB_OUTPUT'] as string, 'utf8')).toContain('findings-count=');
  });

  it('reports an unexpected error without details', async () => {
    const env = setup({});
    const out: string[] = [];
    const code = await runAction(env, {
      stdout: (t) => void out.push(t),
      run: () => Promise.reject(new Error('secret path /x')),
    });
    expect(code).toBe(2);
    expect(out.join('')).toBe('::error::shiphound: unexpected error\n');
  });
});
