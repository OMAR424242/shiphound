import { describe, expect, it } from 'vitest';
import { extractSecrets } from '../../src/extractors/secrets.js';
import { buildModel } from '../../src/core/model.js';
import type { Config } from '../../src/core/config.js';
import type { FileKind, ScannedFile, SecretCandidate } from '../../src/core/types.js';
import { testConfig as cfg } from '../helpers/config.js';
import { fakeAnonJwt, fakeSecretKey, fakeServiceRoleJwt } from '../helpers/fake-keys.js';

function file(path: string, text: string, kind: FileKind = 'source', tracked = true): ScannedFile {
  return { path, absPath: `/repo/${path}`, kind, text, tracked };
}

function run(files: ScannedFile[], config: Config = cfg()): SecretCandidate[] {
  return extractSecrets(files, config);
}

const REF = 'const key = process.env.SUPABASE_SERVICE_ROLE_KEY;\n';

describe('extractSecrets: code-literal', () => {
  it('flags a service-role JWT in a .ts file', () => {
    const out = run([file('src/a.ts', `\nconst k = "${fakeServiceRoleJwt()}";\n`)]);
    expect(out).toEqual([
      { kind: 'code-literal', at: { file: 'src/a.ts', line: 2 }, redacted: 'eyJhbG…[redacted]' },
    ]);
  });

  it('ignores an anon-role JWT', () => {
    expect(run([file('src/a.ts', `const k = "${fakeAnonJwt()}";`)])).toEqual([]);
  });

  it('flags an sb_ secret key', () => {
    const out = run([file('src/a.ts', `const k = '${fakeSecretKey()}';`)]);
    expect(out).toHaveLength(1);
    expect(out[0]).toMatchObject({ kind: 'code-literal', at: { line: 1 } });
  });

  it('ignores sb_publishable_ keys', () => {
    const key = 'sb_' + 'publishable_' + 'abcdefghij1234567890';
    expect(run([file('src/a.ts', `const k = '${key}';`)])).toEqual([]);
  });

  it('flags service-role JWTs in config.yaml and index.html', () => {
    const jwt = fakeServiceRoleJwt();
    const out = run([
      file('config.yaml', `supabase:\n  key: ${jwt}\n`, 'text'),
      file('index.html', `<html>\n<script>\nwindow.k='${jwt}'\n</script>`, 'text'),
    ]);
    expect(out.map((c) => [c.kind, c.at.file, c.at.line])).toEqual([
      ['code-literal', 'config.yaml', 2],
      ['code-literal', 'index.html', 3],
    ]);
  });

  it('scans toml, manifest and sql files too', () => {
    const jwt = fakeServiceRoleJwt();
    const out = run([
      file('supabase/config.toml', `key = "${jwt}"`, 'toml'),
      file('package.json', `{"k": "${jwt}"}`, 'manifest'),
      file(
        'supabase/migrations/x.sql',
        `select net.http_post(\n  url := 'https://x.supabase.co/functions/v1/f',\n  headers := '{"Authorization": "Bearer ${jwt}"}'::jsonb\n);`,
        'sql',
      ),
    ]);
    expect(out.map((c) => [c.kind, c.at.file, c.at.line])).toEqual([
      ['code-literal', 'supabase/config.toml', 1],
      ['code-literal', 'package.json', 1],
      ['code-literal', 'supabase/migrations/x.sql', 3],
    ]);
  });

  it('runs in linear time on long runs that look like key prefixes', () => {
    const size = 256 * 1024;
    const inputs = [
      'eyJ'.repeat(size / 3),
      ('sb_' + 'secret_').repeat(size / 10),
      'SERVICE_ROLE'.repeat(size / 12) + 'x',
    ];
    for (const text of inputs) {
      const start = performance.now();
      run([file('src/big.ts', `"use client";\n${text}`)]);
      expect(performance.now() - start).toBeLessThan(1000);
    }
    const env = `K=a${' '.repeat(size)}b`;
    const start = performance.now();
    run([file('.env', env, 'env'), file('src/s.ts', '\n'.repeat(size) + 'x')]);
    expect(performance.now() - start).toBeLessThan(1000);
  });

  it('never throws on a malformed JWT payload', () => {
    const bad = ['eyJ' + 'hbGciOiJIUzI1NiJ9', 'eyJ' + 'not-json___', 'sig'].join('.');
    expect(run([file('src/a.ts', bad)])).toEqual([]);
  });

  it('reports one candidate per occurrence with correct lines', () => {
    const jwt = fakeServiceRoleJwt();
    const out = run([file('src/a.ts', `a\n${jwt}\nb\nc ${jwt} ${jwt}\n`)]);
    expect(out.map((c) => c.at.line)).toEqual([2, 4, 4]);
  });

  it('scans .npmrc files for literals (M4)', () => {
    const out = run([file('.npmrc', `//x.example/:_authToken=${fakeSecretKey()}\n`, 'npmrc')]);
    expect(out.map((c) => [c.kind, c.at.file, c.at.line])).toEqual([['code-literal', '.npmrc', 1]]);
  });

  it('does not report literals in env files as code-literal', () => {
    const out = run([file('.env', `X=${fakeSecretKey()}`, 'env', false)]);
    expect(out).toEqual([]);
  });
});

describe('extractSecrets: client-ref', () => {
  it('flags a reference in a "use client" file', () => {
    const out = run([file('components/A.tsx', `"use client";\n\n${REF}`)]);
    expect(out).toEqual([
      {
        kind: 'client-ref',
        at: { file: 'components/A.tsx', line: 3 },
        redacted: 'SUPABASE_SERVICE_ROLE_KEY',
        variable: 'SUPABASE_SERVICE_ROLE_KEY',
      },
    ]);
  });

  it('accepts comments and whitespace before the directive', () => {
    const text = `\n  // header\n/* block\n comment */\n'use client'\n${REF}`;
    expect(run([file('components/A.tsx', text)])).toHaveLength(1);
  });

  it('skips a shebang, prologue directives and a trailing comment', () => {
    for (const head of [
      '#!/usr/bin/env node\n"use client";\n',
      "'use strict';\n'use client'\n",
      '"use client" // c\n',
      '"use client"; /* c */\n',
    ]) {
      expect(run([file('src/a.tsx', head + REF)]), head).toHaveLength(1);
    }
  });

  it('finds the directive after a long leading comment', () => {
    const text = `/* ${'x'.repeat(100)} */\n'use client';\n${REF}`;
    expect(run([file('src/a.tsx', text)])).toHaveLength(1);
  });

  it('ignores a directive string that is part of an expression', () => {
    expect(run([file('src/a.tsx', `"use client".trim();\n${REF}`)])).toEqual([]);
  });

  it('ignores a "use client" that is not the first statement', () => {
    const text = `import x from 'y';\n"use client";\n${REF}`;
    expect(run([file('components/A.tsx', text)])).toEqual([]);
  });

  it('ignores an unmarked file with default config', () => {
    expect(run([file('src/app.ts', REF)])).toEqual([]);
  });

  it('flags an unmarked file matching clientGlobs', () => {
    const out = run([file('src/app.ts', REF)], cfg({ clientGlobs: ['src/**'] }));
    expect(out).toHaveLength(1);
    expect(out[0]?.variable).toBe('SUPABASE_SERVICE_ROLE_KEY');
  });

  it('matches clientGlobs against dot paths', () => {
    const out = run([file('.app/x.ts', REF)], cfg({ clientGlobs: ['**/*.ts'] }));
    expect(out).toHaveLength(1);
  });

  it('ignores a "use client" file under serverGlobs', () => {
    expect(run([file('app/api/admin/route.ts', `"use client";\n${REF}`)])).toEqual([]);
  });

  it('ignores app/api/admin/route.ts', () => {
    expect(run([file('app/api/admin/route.ts', REF)])).toEqual([]);
  });

  it('ignores a "use client" clientGlobs file that imports server-only', () => {
    const text = `"use client";\nimport 'server-only';\n${REF}`;
    expect(run([file('src/a.ts', text)], cfg({ clientGlobs: ['src/**'] }))).toEqual([]);
    const dq = `"use client";\nimport "server-only";\n${REF}`;
    expect(run([file('src/a.ts', dq)], cfg({ clientGlobs: ['src/**'] }))).toEqual([]);
  });

  it('does not treat a commented-out server-only import as a server marker', () => {
    for (const marker of [
      "// import 'server-only';",
      "/* import 'server-only' */",
      "x(); import 'server-only';",
    ]) {
      const text = `"use client";\n${marker}\n${REF}`;
      expect(run([file('src/a.tsx', text)]), marker).toHaveLength(1);
    }
  });

  it('treats a leading "use server" directive as a server marker', () => {
    expect(
      run([file('src/a.ts', `'use server'\n${REF}`)], cfg({ clientGlobs: ['src/**'] })),
    ).toEqual([]);
  });

  it('flags NEXT_PUBLIC_ service-role identifiers in any file, even server routes', () => {
    const text = 'const k = process.env.NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY;\n';
    const out = run([file('app/api/x/route.ts', `import 'server-only';\n${text}`)]);
    expect(out).toEqual([
      {
        kind: 'client-ref',
        at: { file: 'app/api/x/route.ts', line: 2 },
        redacted: 'NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY',
        variable: 'NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY',
      },
    ]);
  });

  it('flags REACT_APP_ service-role identifiers', () => {
    const out = run([file('src/x.js', 'process.env.REACT_APP_SERVICE_ROLE_KEY')]);
    expect(out.map((c) => c.variable)).toEqual(['REACT_APP_SERVICE_ROLE_KEY']);
  });

  it('reports one candidate per distinct identifier per file, at the first occurrence', () => {
    const text = `"use client";\na(SUPABASE_SERVICE_ROLE_KEY)\nb(SERVICE_ROLE)\nc(SUPABASE_SERVICE_ROLE_KEY)\n`;
    const out = run([file('src/x.tsx', text)]);
    expect(out.map((c) => [c.variable, c.at.line])).toEqual([
      ['SUPABASE_SERVICE_ROLE_KEY', 2],
      ['SERVICE_ROLE', 3],
    ]);
  });

  it('only scans source files for identifiers', () => {
    const text = 'NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY=x';
    expect(run([file('README.md', text, 'text'), file('.env', text, 'env')])).toEqual([]);
  });
});

describe('extractSecrets: env-literal', () => {
  it('flags double-quoted, export and trailing-comment variants in a tracked .env', () => {
    const jwt = fakeServiceRoleJwt();
    const text = [
      `SUPABASE_SERVICE_ROLE_KEY="${jwt}"`,
      `export SUPABASE_SERVICE_ROLE_KEY=${jwt}`,
      `SUPABASE_SERVICE_ROLE_KEY=${jwt} # prod key`,
      `SINGLE='${fakeSecretKey()}'`,
    ].join('\n');
    const out = run([file('.env', text, 'env')]);
    expect(out.map((c) => [c.kind, c.at.line, c.variable])).toEqual([
      ['env-literal', 1, 'SUPABASE_SERVICE_ROLE_KEY'],
      ['env-literal', 2, 'SUPABASE_SERVICE_ROLE_KEY'],
      ['env-literal', 3, 'SUPABASE_SERVICE_ROLE_KEY'],
      ['env-literal', 4, 'SINGLE'],
    ]);
    expect(out[0]?.redacted).toBe('eyJhbG…[redacted]');
  });

  it('parses CRLF .env files', () => {
    const jwt = fakeServiceRoleJwt();
    const text = `A="${jwt}"\r\nB=${jwt}\r\nC=${fakeSecretKey()} # c\r\n`;
    const out = run([file('.env', text, 'env')]);
    expect(out.map((c) => [c.at.line, c.variable])).toEqual([
      [1, 'A'],
      [2, 'B'],
      [3, 'C'],
    ]);
  });

  it('scans .env.example, .env.sample and .env.template as code-literals, not env-literals (M4)', () => {
    const text = `SUPABASE_SERVICE_ROLE_KEY=${fakeServiceRoleJwt()}`;
    const files = ['.env.example', 'app/.env.sample', '.env.local.template'].map((p) =>
      file(p, text, 'env'),
    );
    expect(run(files).map((c) => [c.kind, c.at.file, c.at.line])).toEqual([
      ['code-literal', '.env.example', 1],
      ['code-literal', 'app/.env.sample', 1],
      ['code-literal', '.env.local.template', 1],
    ]);
  });

  it('ignores an untracked .env', () => {
    const text = `SUPABASE_SERVICE_ROLE_KEY=${fakeServiceRoleJwt()}`;
    expect(run([file('.env', text, 'env', false)])).toEqual([]);
  });

  it('ignores empty values, anon keys and KEY =VALUE lines', () => {
    const text = [
      'SUPABASE_SERVICE_ROLE_KEY=',
      'EMPTY=""',
      `ANON=${fakeAnonJwt()}`,
      `SUPABASE_SERVICE_ROLE_KEY =${fakeServiceRoleJwt()}`,
      `# SUPABASE_SERVICE_ROLE_KEY=${fakeServiceRoleJwt()}`,
    ].join('\n');
    expect(run([file('.env', text, 'env')])).toEqual([]);
  });
});

describe('extractSecrets: redaction', () => {
  it('never exposes a full fake key in any candidate field', () => {
    const jwt = fakeServiceRoleJwt();
    const sk = fakeSecretKey();
    const out = run([
      file('src/a.ts', `"use client";\n${jwt}\n${sk}\n${REF}`),
      file('.env', `A=${jwt}\nB="${sk}"`, 'env'),
    ]);
    expect(out.map((c) => c.kind).sort()).toEqual([
      'client-ref',
      'code-literal',
      'code-literal',
      'env-literal',
      'env-literal',
    ]);
    const json = JSON.stringify(out);
    expect(json).not.toContain(jwt);
    expect(json).not.toContain(sk);
    expect(json).not.toContain(jwt.split('.')[1]);
    for (const c of out) {
      expect(c.redacted.endsWith('…[redacted]') || c.kind === 'client-ref').toBe(true);
    }
  });
});

describe('buildModel', () => {
  it('wires extractSecrets into model.secrets', async () => {
    const { model } = await buildModel([file('src/a.ts', fakeSecretKey())], cfg());
    expect(model.secrets.map((c) => c.kind)).toEqual(['code-literal']);
  });
});
