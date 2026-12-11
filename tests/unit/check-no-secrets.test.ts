import { spawnSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';

const SCRIPT = fileURLToPath(new URL('../../scripts/check-no-secrets.mjs', import.meta.url));

let repo: string;

beforeEach(() => {
  repo = mkdtempSync(join(tmpdir(), 'shiphound-secrets-'));
  spawnSync('git', ['init', '-q'], { cwd: repo });
});
afterEach(() => rmSync(repo, { recursive: true, force: true }));

function track(rel: string, content: string | Buffer): void {
  const abs = join(repo, rel);
  mkdirSync(dirname(abs), { recursive: true });
  writeFileSync(abs, content);
  spawnSync('git', ['add', '-f', rel], { cwd: repo });
}

function run(): { code: number | null; out: string } {
  const r = spawnSync(process.execPath, [SCRIPT, repo], { encoding: 'utf8' });
  return { code: r.status, out: r.stdout + r.stderr };
}

// Built at runtime so this file never holds a key-shaped literal.
const jwtKey = ['eyJ', 'a'.repeat(30), '.eyJ', 'b'.repeat(10)].join('');
const secretKey = 'sb_' + 'secret_' + 'c'.repeat(20);

describe('check-no-secrets', () => {
  it('fails on a planted JWT and prints file:line but never the key', () => {
    track('src/a.ts', `// ok\n\nconst k = '${jwtKey}';\n`);
    const { code, out } = run();
    expect(code).toBe(1);
    expect(out).toContain('src/a.ts:3');
    expect(out).not.toContain(jwtKey);
    expect(out).not.toContain('a'.repeat(30));
  });

  it('fails on a planted sb_secret_ key without printing it', () => {
    track('.env', `X=1\nKEY=${secretKey}\n`);
    const { code, out } = run();
    expect(code).toBe(1);
    expect(out).toContain('.env:2');
    expect(out).not.toContain(secretKey);
  });

  it('passes on the bare prefix, prose and an empty repo', () => {
    expect(run()).toEqual({ code: 0, out: '' });
    track('README.md', 'keys start with sb_secret_ and JWTs with eyJ\n');
    expect(run()).toEqual({ code: 0, out: '' });
  });

  it('skips binary files and .wasm', () => {
    track('blob.bin', Buffer.concat([Buffer.from([0]), Buffer.from(secretKey)]));
    track('m.wasm', secretKey);
    expect(run()).toEqual({ code: 0, out: '' });
  });

  it('exits 2 with a short message outside a git repository', () => {
    const plain = mkdtempSync(join(tmpdir(), 'shiphound-nogit-'));
    try {
      const r = spawnSync(process.execPath, [SCRIPT, plain], { encoding: 'utf8' });
      expect(r.status).toBe(2);
      expect(r.stderr).toBe('check-no-secrets: git ls-files failed\n');
    } finally {
      rmSync(plain, { recursive: true, force: true });
    }
  });
});
