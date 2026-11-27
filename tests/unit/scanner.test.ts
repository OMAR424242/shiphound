import { execFileSync } from 'node:child_process';
import { existsSync, mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { basename, dirname, isAbsolute, join } from 'node:path';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { loadConfig } from '../../src/core/config.js';
import type { Config } from '../../src/core/config.js';
import { fingerprint } from '../../src/core/fingerprint.js';
import { buildModel } from '../../src/core/model.js';
import { scanRepo } from '../../src/core/scanner.js';

let root: string;
let config: Config;

function put(rel: string, content: string | Buffer = ''): void {
  const abs = join(root, rel);
  mkdirSync(dirname(abs), { recursive: true });
  writeFileSync(abs, content);
}

function gitAvailable(): boolean {
  try {
    execFileSync('git', ['--version'], { stdio: 'ignore' });
    return true;
  } catch {
    return false;
  }
}

beforeEach(async () => {
  root = mkdtempSync(join(tmpdir(), 'shiphound-scan-'));
  config = await loadConfig({ root });
});

afterEach(() => {
  rmSync(root, { recursive: true, force: true });
});

describe('scanRepo classification', () => {
  it('classifies each kind', async () => {
    put('db/a.sql', 'select 1;');
    put('.env', 'A=1');
    put('.env.local', 'A=1');
    put('.env.example', 'A=');
    put('src/a.ts', '');
    put('src/b.tsx', '');
    put('src/c.js', '');
    put('src/d.jsx', '');
    put('src/e.mjs', '');
    put('src/f.cjs', '');
    put('src/g.vue', '');
    put('src/h.svelte', '');
    put('src/i.astro', '');
    put('package.json', '{}');
    put('requirements.txt', '');
    put('requirements-dev.txt', '');
    put('pyproject.toml', '');
    put('supabase/config.toml', '');
    put('other/config.toml', '');
    put('sub/supabase/config.toml', '');
    put('.npmrc', '');
    put('config.yaml', 'a: 1');
    const { files } = await scanRepo(root, config);
    const kinds = Object.fromEntries(files.map((f) => [f.path, f.kind]));
    expect(kinds).toEqual({
      '.env': 'env',
      '.env.example': 'env',
      '.env.local': 'env',
      '.npmrc': 'npmrc',
      'config.yaml': 'text',
      'db/a.sql': 'sql',
      'other/config.toml': 'text',
      'package.json': 'manifest',
      'pyproject.toml': 'manifest',
      'requirements-dev.txt': 'manifest',
      'requirements.txt': 'manifest',
      'src/a.ts': 'source',
      'src/b.tsx': 'source',
      'src/c.js': 'source',
      'src/d.jsx': 'source',
      'src/e.mjs': 'source',
      'src/f.cjs': 'source',
      'src/g.vue': 'source',
      'src/h.svelte': 'source',
      'src/i.astro': 'source',
      'sub/supabase/config.toml': 'text',
      'supabase/config.toml': 'toml',
    });
  });

  it('returns sorted forward-slash relative paths and native absolute paths', async () => {
    put('z/b.ts', '');
    put('a/b/c.ts', '');
    put('m.ts', '');
    const { files } = await scanRepo(root, config);
    const paths = files.map((f) => f.path);
    expect(paths).toEqual([...paths].sort());
    expect(paths).toContain('a/b/c.ts');
    for (const f of files) {
      expect(f.path).not.toContain('\\');
      expect(isAbsolute(f.absPath)).toBe(true);
      expect(f.absPath).toBe(join(root, ...f.path.split('/')));
    }
  });

  it('skips binary files silently', async () => {
    put('logo.png', Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x00, 0x01, 0x02]));
    put('a.txt', 'hi');
    const { files, diagnostics } = await scanRepo(root, config);
    expect(files.map((f) => f.path)).toEqual(['a.txt']);
    expect(diagnostics).toEqual([]);
  });

  it('strips BOM and normalizes CRLF', async () => {
    put('a.sql', '﻿select 1;\r\nselect 2;\r\n');
    const { files } = await scanRepo(root, config);
    expect(files[0]?.text).toBe('select 1;\nselect 2;\n');
  });
});

describe('scanRepo exclusions', () => {
  it('never returns node_modules, .git or lockfiles at any depth', async () => {
    put('node_modules/x.js', '');
    put('packages/a/node_modules/y.js', '');
    put('.git/x', 'x');
    put('sub/.git/z', 'z');
    put('package-lock.json', '{}');
    put('pnpm-lock.yaml', '');
    put('yarn.lock', '');
    put('poetry.lock', '');
    put('bun.lockb', 'x');
    put('apps/web/package-lock.json', '{}');
    put('keep.js', '');
    const { files } = await scanRepo(root, config);
    expect(files.map((f) => f.path)).toEqual(['keep.js']);
  });

  it('applies config.ignore globs', async () => {
    put('tests/a.ts', '');
    put('src/a.ts', '');
    const { files } = await scanRepo(root, { ...config, ignore: ['tests/**'] });
    expect(files.map((f) => f.path)).toEqual(['src/a.ts']);
  });

  it('terminates on a symlink loop', async () => {
    put('a/file.ts', '');
    try {
      symlinkSync(root, join(root, 'a', 'loop'), 'dir');
      symlinkSync(join(root, 'a', 'file.ts'), join(root, 'link.ts'), 'file');
    } catch {
      return; // symlink creation denied (Windows)
    }
    const { files } = await scanRepo(root, config);
    expect(files.map((f) => f.path)).toEqual(['a/file.ts']);
  });
});

describe('scanRepo caps and errors', () => {
  it('skips over-size files with a parse-error diagnostic', async () => {
    put('big.sql', 'a'.repeat(Math.floor(1.1 * 1024 * 1024)));
    put('small.sql', 'a');
    const { files, diagnostics } = await scanRepo(root, config);
    expect(files.map((f) => f.path)).toEqual(['small.sql']);
    expect(diagnostics).toHaveLength(1);
    expect(diagnostics[0]).toMatchObject({
      ruleId: 'parse-error',
      severity: 'medium',
      diagnostic: true,
      file: 'big.sql',
      line: 1,
      fingerprint: fingerprint('parse-error', 'big.sql', 'size-cap'),
    });
    expect(diagnostics[0]?.message).toMatch(/size/i);
  });

  it('skips an over-size binary silently (I4)', async () => {
    const bin = Buffer.alloc(Math.floor(1.2 * 1024 * 1024), 0x41);
    bin[3] = 0;
    put('model.bin', bin);
    const { files, diagnostics } = await scanRepo(root, config);
    expect(files).toEqual([]);
    expect(diagnostics).toEqual([]);
  });

  it('honours a maxBytes override', async () => {
    put('a.txt', '12345');
    const { files, diagnostics } = await scanRepo(root, config, { maxBytes: 4 });
    expect(files).toEqual([]);
    expect(diagnostics).toHaveLength(1);
  });

  it('caps the file count and emits one scan-incomplete diagnostic (I3)', async () => {
    for (const n of ['d', 'a', 'c', 'b', 'e']) put(`${n}.txt`, n);
    const { files, diagnostics } = await scanRepo(root, config, { maxFiles: 3 });
    expect(files.map((f) => f.path)).toEqual(['a.txt', 'b.txt', 'c.txt']);
    expect(diagnostics).toEqual([
      {
        ruleId: 'scan-incomplete',
        severity: 'high',
        diagnostic: true,
        file: '.',
        line: 1,
        message: 'file limit reached: 2 files not scanned',
        fingerprint: fingerprint('scan-incomplete', '.', 'cap'),
      },
    ]);
  });

  it('fills the cap by kind priority: sql, env, toml, manifest, npmrc, source, text (I3)', async () => {
    put('a.txt', 'x');
    put('a.ts', '');
    put('.npmrc', '');
    put('package.json', '{}');
    put('supabase/config.toml', '');
    put('.env', 'A=1');
    put('zz/supabase/migrations/001.sql', 'create table t (id int);');
    put('aa/002.sql', '');
    const order = async (maxFiles: number): Promise<string[]> =>
      (await scanRepo(root, config, { maxFiles })).files.map((f) => f.path);
    expect(await order(1)).toEqual(['aa/002.sql']);
    expect(await order(2)).toEqual(['aa/002.sql', 'zz/supabase/migrations/001.sql']);
    expect(await order(3)).toEqual(['.env', 'aa/002.sql', 'zz/supabase/migrations/001.sql']);
    expect((await order(7)).sort()).toEqual(
      [
        '.env',
        '.npmrc',
        'a.ts',
        'aa/002.sql',
        'package.json',
        'supabase/config.toml',
        'zz/supabase/migrations/001.sql',
      ].sort(),
    );
  });

  it('gitignored files do not consume the cap (no git work tree) (I3)', async () => {
    put('.gitignore', '.venv/\n');
    for (let i = 0; i < 10; i++) put(`.venv/lib/m${i}.py`, 'x');
    put('supabase/migrations/001.sql', 'create table t (id int);');
    const { files, diagnostics } = await scanRepo(root, config, { maxFiles: 3 });
    expect(files.map((f) => f.path)).toEqual(['.gitignore', 'supabase/migrations/001.sql']);
    expect(diagnostics).toEqual([]);
  });

  it('reports unreadable files without throwing', async () => {
    if (process.platform === 'win32' || process.getuid?.() === 0) return;
    put('secret.txt', 'x');
    const { chmodSync } = await import('node:fs');
    chmodSync(join(root, 'secret.txt'), 0o000);
    const { files, diagnostics } = await scanRepo(root, config);
    expect(files).toEqual([]);
    expect(diagnostics).toHaveLength(1);
    expect(diagnostics[0]?.message).toMatch(/unreadable/);
  });
});

describe('scanRepo tracked (no git work tree)', () => {
  it('uses .gitignore via the ignore package; ignored files are not returned', async () => {
    put('.gitignore', '.env\nbuild/\n');
    put('.env', 'A=1');
    put('sub/.env.local', 'A=1');
    put('build/out.js', '');
    const { files } = await scanRepo(root, config);
    const tracked = Object.fromEntries(files.map((f) => [f.path, f.tracked]));
    expect(tracked['.env']).toBeUndefined();
    expect(tracked['build/out.js']).toBeUndefined();
    expect(tracked['sub/.env.local']).toBe(true);
    expect(tracked['.gitignore']).toBe(true);
  });

  it('marks a non-ignored .env as tracked', async () => {
    put('.env', 'A=1');
    const { files } = await scanRepo(root, config);
    expect(files.find((f) => f.path === '.env')?.tracked).toBe(true);
  });

  it('honours nested .gitignore files', async () => {
    put('pkg/.gitignore', 'local.env\n');
    put('pkg/local.env', 'A=1');
    put('local.env', 'A=1');
    const { files } = await scanRepo(root, config);
    const tracked = Object.fromEntries(files.map((f) => [f.path, f.tracked]));
    expect(tracked['pkg/local.env']).toBeUndefined();
    expect(tracked['local.env']).toBe(true);
  });
});

describe.skipIf(!gitAvailable())('scanRepo tracked (git work tree)', () => {
  it('does not return git-ignored files', async () => {
    execFileSync('git', ['init', '-q'], { cwd: root });
    put('.gitignore', 'ignored/.env\n');
    put('ignored/.env', 'A=1');
    put('kept/.env', 'A=1');
    const { files } = await scanRepo(root, config);
    const tracked = Object.fromEntries(files.map((f) => [f.path, f.tracked]));
    expect(tracked['ignored/.env']).toBeUndefined();
    expect(tracked['kept/.env']).toBe(true);
  });
});

describe.skipIf(!gitAvailable())('scanRepo cap (git work tree)', () => {
  it('git-ignored files do not consume the cap; tracked and nested-repo files stay (I3)', async () => {
    execFileSync('git', ['init', '-q'], { cwd: root });
    put('.gitignore', '.venv/\n*.log\n');
    for (let i = 0; i < 10; i++) put(`.venv/lib/m${i}.py`, 'x');
    put('debug.log', 'x');
    put('kept.log', 'x');
    execFileSync('git', ['add', '-f', 'kept.log'], { cwd: root });
    put('nested/n.txt', 'x');
    execFileSync('git', ['init', '-q'], { cwd: join(root, 'nested') });
    put('supabase/migrations/001.sql', 'create table t (id int);');
    const { files, diagnostics } = await scanRepo(root, config, { maxFiles: 4 });
    expect(files.map((f) => f.path)).toEqual([
      '.gitignore',
      'kept.log',
      'nested/n.txt',
      'supabase/migrations/001.sql',
    ]);
    expect(diagnostics).toEqual([]);
  });
});

describe('scanRepo mixed line endings', () => {
  it('gives the same model lines for a file mixing CRLF and LF', async () => {
    const stmts = [
      'create table a (id int);',
      'create table b (id int);',
      'create table c (id int);',
    ];
    put('lf.sql', stmts.join('\n'));
    put('mixed.sql', `${stmts[0]}\r\n\r\n${stmts[1]}\n\r\n${stmts[2]}\r\n`);
    const { files } = await scanRepo(root, config);
    const mixed = files.filter((f) => f.path === 'mixed.sql');
    expect(mixed[0]?.text).not.toContain('\r');
    const { model, diagnostics } = await buildModel(mixed, config, root);
    expect(diagnostics).toEqual([]);
    expect([...model.schema.tables.values()].map((t) => [t.name, t.at.line])).toEqual([
      ['a', 1],
      ['b', 3],
      ['c', 5],
    ]);
  });
});

describe.skipIf(!gitAvailable() || process.platform === 'win32')(
  'scanRepo git hardening (C1)',
  () => {
    const marker = (): string => join(root, '..', `${basename(root)}-pwned`);
    afterEach(() => rmSync(marker(), { force: true }));

    it('does not run core.fsmonitor from the scanned work tree config', async () => {
      execFileSync('git', ['init', '-q'], { cwd: root });
      put('a.txt', 'a');
      execFileSync('git', ['add', 'a.txt'], { cwd: root });
      execFileSync('git', ['config', 'core.fsmonitor', `touch '${marker()}'; false`], {
        cwd: root,
      });
      const { files } = await scanRepo(root, config);
      expect(files.map((f) => f.path)).toContain('a.txt');
      expect(existsSync(marker())).toBe(false);
    });

    it('treats a committed gitdir-shaped directory as no repo and parses .gitignore', async () => {
      mkdirSync(join(root, 'objects'));
      mkdirSync(join(root, 'refs'));
      put('HEAD', 'ref: refs/heads/main\n');
      put(
        'config',
        `[core]\n\tbare = false\n\tworktree = .\n\tfsmonitor = "touch '${marker()}'; false"\n`,
      );
      put('.gitignore', 'ignored.txt\n');
      put('ignored.txt', 'x');
      put('sub/kept.txt', 'k');
      for (const dir of [root, join(root, 'sub')]) {
        const { files } = await scanRepo(dir, config);
        const paths = files.map((f) => f.path);
        expect(paths).not.toContain('ignored.txt');
        expect(paths.some((p) => p.endsWith('kept.txt'))).toBe(true);
      }
      expect(existsSync(marker())).toBe(false);
    });

    it('ignores GIT_DIR and GIT_CONFIG_* inherited from the parent environment', async () => {
      execFileSync('git', ['init', '-q'], { cwd: root });
      put('secret.env', 'A=1');
      execFileSync('git', ['add', 'secret.env'], { cwd: root });
      put('.gitignore', 'secret.env\n');
      const saved = { ...process.env };
      process.env.GIT_DIR = join(root, 'no-such-git-dir');
      process.env.GIT_CONFIG_COUNT = '1';
      process.env.GIT_CONFIG_KEY_0 = 'core.fsmonitor';
      process.env.GIT_CONFIG_VALUE_0 = `touch '${marker()}'; false`;
      try {
        const { files } = await scanRepo(root, config);
        // tracked despite matching .gitignore: only git (not the fallback) knows that
        expect(files.find((f) => f.path === 'secret.env')?.tracked).toBe(true);
      } finally {
        for (const k of ['GIT_DIR', 'GIT_CONFIG_COUNT', 'GIT_CONFIG_KEY_0', 'GIT_CONFIG_VALUE_0'])
          if (saved[k] === undefined) delete process.env[k];
          else process.env[k] = saved[k];
      }
      expect(existsSync(marker())).toBe(false);
    });
  },
);
