import { describe, expect, it } from 'vitest';
import { extractDependencies, findLine } from '../../src/extractors/manifest.js';
import { isValidNpmName, isValidPypiName } from '../../src/registry/names.js';
import type { FileKind, ScannedFile } from '../../src/core/types.js';

function f(path: string, text: string, kind: FileKind = 'manifest'): ScannedFile {
  return { path, absPath: `/r/${path}`, kind, text, tracked: true };
}
const pkg = (obj: unknown, path = 'package.json'): ScannedFile =>
  f(path, JSON.stringify(obj, null, 2));
const names = (files: ScannedFile[]): string[] =>
  extractDependencies(files).dependencies.map((d) => d.name);

describe('name validation', () => {
  it('npm', () => {
    for (const ok of ['react', '@acme/x', 'a-b_c.d~e', '0abc'])
      expect(isValidNpmName(ok)).toBe(true);
    for (const bad of [
      '',
      '../../evil',
      '.hidden',
      '_x',
      'Upper',
      'a b',
      'a\u001bb',
      '@a/b/c',
      '@a',
      'a/b',
      'a..b',
      'x'.repeat(215),
    ])
      expect(isValidNpmName(bad)).toBe(false);
  });
  it('pypi', () => {
    for (const ok of ['a', 'Flask_SQLAlchemy', 'a.b-c']) expect(isValidPypiName(ok)).toBe(true);
    for (const bad of ['', '-a', 'a-', '../x', 'a b', 'a\u001b'])
      expect(isValidPypiName(bad)).toBe(false);
  });
});

describe('package.json', () => {
  it('reads all four sections and skips non-registry specs', () => {
    const files = [
      pkg({
        dependencies: {
          a: '^1',
          w: 'workspace:*',
          fi: 'file:../x',
          li: 'link:../x',
          g1: 'git+https://x/y.git',
          g2: 'git://x/y',
          g3: 'github:o/r',
          h1: 'http://x/y.tgz',
          h2: 'https://x/y.tgz',
        },
        devDependencies: { b: '1' },
        optionalDependencies: { c: '1' },
        peerDependencies: { d: '1' },
      }),
    ];
    expect(names(files)).toEqual(expect.arrayContaining(['a', 'b', 'c', 'd']));
    expect(names(files)).toHaveLength(4);
  });
  it('resolves npm: aliases', () => {
    const r = extractDependencies([pkg({ dependencies: { alias: 'npm:real@^1' } })]);
    expect(r.dependencies).toMatchObject([{ name: 'real', spec: '^1' }]);
  });
  it('skips scopes mapped to a custom registry in same or parent dir', () => {
    const rc = f(
      '.npmrc',
      '@acme:registry=https://npm.acme.dev/\n@pub:registry=https://registry.npmjs.org/\n',
      'npmrc',
    );
    const deps = { '@acme/x': '1', '@pub/y': '1', plain: '1' };
    expect(names([rc, pkg({ dependencies: deps })])).toEqual(['@pub/y', 'plain']);
    expect(names([rc, pkg({ dependencies: deps }, 'apps/web/package.json')])).toEqual([
      '@pub/y',
      'plain',
    ]);
    const sub = f('apps/.npmrc', '@acme:registry=https://npm.acme.dev/\n', 'npmrc');
    expect(names([sub, pkg({ dependencies: deps })])).toHaveLength(3);
  });
  it('parses a BOM-prefixed file', () => {
    const r = extractDependencies([f('package.json', '﻿{"dependencies":{"a":"1"}}')]);
    expect(r.diagnostics).toEqual([]);
    expect(r.dependencies.map((d) => d.name)).toEqual(['a']);
  });
  it('invalid JSON gives one diagnostic, others unaffected', () => {
    const r = extractDependencies([
      f('package.json', '{nope'),
      pkg({ dependencies: { a: '1' } }, 'b/package.json'),
    ]);
    expect(r.diagnostics).toHaveLength(1);
    expect(r.diagnostics[0]).toMatchObject({
      ruleId: 'parse-error',
      severity: 'medium',
      diagnostic: true,
      line: 1,
      message: 'could not parse package.json; file skipped',
    });
    expect(r.dependencies.map((d) => d.name)).toEqual(['a']);
  });
  it('hostile names are dropped with one sanitized diagnostic', () => {
    const r = extractDependencies([
      pkg({
        dependencies: { '../../evil': '1', 'x\u001by': '1', ok: '1' },
        devDependencies: { '../../evil': '1' },
      }),
    ]);
    expect(r.dependencies.map((d) => d.name)).toEqual(['ok']);
    expect(r.diagnostics).toHaveLength(2);
    for (const d of r.diagnostics) {
      expect(d).toMatchObject({
        severity: 'low',
        message: 'skipped dependency with an invalid package name',
      });
      expect(JSON.stringify(d)).not.toContain('evil');
    }
  });
  it('locates the key in its section', () => {
    const r = extractDependencies([
      f('package.json', '{\n"name": "a",\n"dependencies": {\n"a": "1"\n}\n}'),
    ]);
    expect(r.dependencies[0]?.at.line).toBe(4);
  });
});

describe('requirements', () => {
  it('normalizes, strips extras/specifiers/markers/hashes, skips options', () => {
    const txt = [
      '# c',
      '',
      'Flask_SQLAlchemy[async]>=3 ; python_version>"3.8"',
      'requests==2.0 \\',
      '  --hash=sha256:abc',
      '-e .',
      '--no-binary :all:',
      'foo @ https://x/y.whl',
      'git+https://x/y.git#egg=z',
      'https://x/y.tgz',
    ].join('\n');
    const r = extractDependencies([f('requirements.txt', txt)]);
    expect(r.dependencies.map((d) => [d.name, d.at.line])).toEqual([
      ['flask-sqlalchemy', 3],
      ['requests', 4],
    ]);
    expect(r.diagnostics).toEqual([]);
  });
  it('handles CRLF', () => {
    const r = extractDependencies([f('requirements.txt', 'a==1\r\nb==2\r\n')]);
    expect(r.dependencies.map((d) => [d.name, d.at.line])).toEqual([
      ['a', 1],
      ['b', 2],
    ]);
  });
  it('follows -r among scanned files at the included line, listing once per file', () => {
    const files = [
      f('requirements.txt', '-r base.txt\n--requirement missing.txt\nx==1\nshared==1\n'),
      f('base.txt', '# base\nshared==1\nbase-dep==1\n', 'text'),
      f('sub/requirements-dev.txt', '-r ../base.txt\n'),
    ];
    const r = extractDependencies(files);
    expect(r.dependencies.map((d) => [d.name, d.at.file, d.at.line])).toEqual([
      ['shared', 'base.txt', 2],
      ['base-dep', 'base.txt', 3],
      ['x', 'requirements.txt', 3],
      ['shared', 'requirements.txt', 4],
    ]);
  });
  it('terminates on -r cycles', () => {
    const files = [
      f('requirements.txt', '-r requirements-b.txt\na==1\n'),
      f('requirements-b.txt', '-r requirements.txt\nb==1\n'),
    ];
    expect(names(files).sort()).toEqual(['a', 'b']);
  });
  it('private index options give no dependencies, without inheritance', () => {
    for (const opt of ['--extra-index-url https://x', '--index-url=https://x', '-i https://x']) {
      expect(names([f('requirements.txt', `${opt}\na==1\n`)])).toEqual([]);
    }
    const files = [
      f('requirements.txt', '-r requirements-priv.txt\na==1\n'),
      f('requirements-priv.txt', '--extra-index-url https://x\nb==1\n'),
    ];
    expect(names(files)).toEqual(['a']);
  });
  it('invalid names are diagnosed', () => {
    const r = extractDependencies([f('requirements.txt', 'ev$l\nok\n')]);
    expect(r.dependencies.map((d) => d.name)).toEqual(['ok']);
    expect(r.diagnostics).toHaveLength(1);
  });
});

describe('pyproject.toml', () => {
  it('reads PEP 621 and poetry tables', () => {
    const toml = [
      '[project]',
      'dependencies = ["Django>=4", "foo @ https://x/y.whl"]',
      '[project.optional-dependencies]',
      'dev = ["pytest_cov[x]>=1"]',
      '[tool.poetry.dependencies]',
      'python = "^3.11"',
      'requests = "^2"',
      'local = { path = "../l" }',
      'gitdep = { git = "https://x/y" }',
      'urldep = { url = "https://x/y" }',
      'withver = { version = "^1", extras = ["a"] }',
      '[tool.poetry.group.test.dependencies]',
      'hypothesis = "*"',
    ].join('\n');
    const r = extractDependencies([f('pyproject.toml', toml)]);
    expect(r.dependencies.map((d) => d.name).sort()).toEqual([
      'django',
      'hypothesis',
      'pytest-cov',
      'requests',
      'withver',
    ]);
  });
  it('invalid TOML gives one diagnostic', () => {
    const r = extractDependencies([f('pyproject.toml', '[[[')]);
    expect(r.diagnostics).toMatchObject([
      { message: 'could not parse pyproject.toml; file skipped' },
    ]);
  });
});

describe('findLine', () => {
  it('matches whole tokens, defaults to 1', () => {
    expect(findLine('react-dom\nreact\n', 'react')).toBe(2);
    expect(findLine('a\nb\n', 'zzz')).toBe(1);
  });
});

describe('hardening', () => {
  it('skips registry-bypassing npm specs', () => {
    const bad = [
      'user/repo',
      'user/repo#main',
      'gitlab:a/b',
      'bitbucket:a/b',
      'gist:abc',
      'ssh://git@h/x.git',
      'git@github.com:a/b.git',
      'git+ssh://git@h/x',
      'catalog:',
      'patch:x@1#p',
      './l',
      '../l',
      '/abs',
      '~/h',
      'x.tgz',
      'x.tar.gz',
    ];
    const deps = Object.fromEntries(bad.map((v, i) => [`p${i}`, v]));
    deps.ok = '^1';
    deps.al = 'npm:@s/real@1';
    expect(names([pkg({ dependencies: deps })]).sort()).toEqual(['@s/real', 'ok']);
  });
  it('skips PEP 508 direct references and local paths silently', () => {
    const r = extractDependencies([
      f(
        'requirements.txt',
        'foo[x] @ https://h/p.whl\nbar @ file:///x\n./local\n../x\n/abs\nfile:rel\nok\n',
      ),
    ]);
    expect(r.dependencies.map((d) => d.name)).toEqual(['ok']);
    expect(r.diagnostics).toEqual([]);
  });
  it('uses exact lines in requirements, not comments', () => {
    const r = extractDependencies([f('requirements.txt', '# flask is nice\nflask==1\n')]);
    expect(r.dependencies[0]?.at.line).toBe(2);
  });
  it('bounds -r depth', () => {
    const files = [f('requirements.txt', '-r r1.txt\n')];
    for (let i = 1; i < 50; i++) files.push(f(`r${i}.txt`, `-r r${i + 1}.txt\nd${i}==1\n`, 'text'));
    const r = extractDependencies(files);
    expect(r.diagnostics.filter((d) => d.message.includes('depth limit'))).toHaveLength(1);
    expect(r.diagnostics[0]).toMatchObject({ severity: 'low', line: 1 });
  });
  it('handles 200 chained top-level files quickly', () => {
    const files: ScannedFile[] = [];
    for (let i = 0; i < 200; i++)
      files.push(
        f(
          `requirements-${String(i).padStart(3, '0')}.txt`,
          `-r requirements-${String(i + 1).padStart(3, '0')}.txt\nd${i}==1\n`,
        ),
      );
    const t = Date.now();
    const r = extractDependencies(files);
    expect(Date.now() - t).toBeLessThan(1000);
    expect(r.dependencies.length).toBeGreaterThan(100);
  });
  it('scales linearly on 1 MiB requirements.txt', () => {
    let text = '';
    for (let i = 0; text.length < 1024 * 1024; i++) text += `p${i}==1\n`;
    const t = Date.now();
    const r = extractDependencies([f('requirements.txt', text)]);
    expect(Date.now() - t).toBeLessThan(2000);
    expect(r.dependencies.length).toBeGreaterThan(50000);
  });
  it('scales linearly on 1 MiB package.json', () => {
    const d: Record<string, string> = {};
    let size = 0;
    for (let i = 0; size < 1024 * 1024; i++) {
      d[`p${i}`] = '1';
      size += 14 + String(i).length;
    }
    const t = Date.now();
    const r = extractDependencies([pkg({ dependencies: d })]);
    expect(Date.now() - t).toBeLessThan(2000);
    expect(r.dependencies.length).toBeGreaterThan(30000);
  });
  it('keeps tilde ranges and skips ~/ paths', () => {
    expect(names([pkg({ dependencies: { lodash: '~4.17.0', x: '~1', y: '~/h' } })]).sort()).toEqual(
      ['lodash', 'x'],
    );
  });
  it('-r results do not depend on file order', () => {
    const long: ScannedFile[] = [f('requirements.txt', '-r l1.txt\n')];
    for (let i = 1; i < 10; i++)
      long.push(f(`l${i}.txt`, `-r ${i === 9 ? 't' : `l${i + 1}`}.txt\n`, 'text'));
    const rest = [f('t.txt', '-r u.txt\nt-dep==1\n', 'text'), f('u.txt', 'u-dep==1\n', 'text')];
    const longRoot = long[0] as ScannedFile;
    const shortRoot = f('requirements-short.txt', '-r t.txt\n');
    const a = extractDependencies([longRoot, shortRoot, ...long.slice(1), ...rest]);
    const b = extractDependencies([shortRoot, longRoot, ...long.slice(1), ...rest]);
    expect(a.dependencies.map((d) => d.name).sort()).toEqual(['t-dep', 'u-dep']);
    expect(b).toEqual(a);
  });
});
