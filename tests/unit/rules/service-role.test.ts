import { describe, expect, it } from 'vitest';
import { runRules } from '../../../src/core/engine.js';
import type { Config } from '../../../src/core/config.js';
import type {
  ProjectModel,
  Rule,
  RuleContext,
  ScannedFile,
  SecretCandidate,
} from '../../../src/core/types.js';
import { extractSecrets } from '../../../src/extractors/secrets.js';
import { allRules } from '../../../src/rules/index.js';
import { serviceRoleInClient } from '../../../src/rules/supabase/service-role-in-client.js';
import { serviceRoleInCode } from '../../../src/rules/supabase/service-role-in-code.js';
import { serviceRoleInEnv } from '../../../src/rules/supabase/service-role-in-env.js';
import { testConfig } from '../../helpers/config.js';
import {
  fakeSecretKey,
  fakeServiceRoleJwt,
  localDemoServiceRoleJwt,
} from '../../helpers/fake-keys.js';
import { stubRegistry } from '../../helpers/stub-registry.js';

const REDACTED = 'eyJhbG…[redacted]';

function modelOf(...secrets: SecretCandidate[]): ProjectModel {
  return {
    root: '/x',
    schema: { tables: new Map(), policies: [], buckets: [], views: [], functions: [] },
    secrets,
    dependencies: [],
  };
}
function ctx(config: Config = testConfig()): RuleContext {
  return { config, registry: stubRegistry() };
}
const code = (over: Partial<SecretCandidate> = {}): SecretCandidate => ({
  kind: 'code-literal',
  at: { file: 'src/a.ts', line: 3 },
  redacted: REDACTED,
  ...over,
});
const client = (over: Partial<SecretCandidate> = {}): SecretCandidate => ({
  kind: 'client-ref',
  at: { file: 'src/c.tsx', line: 5 },
  redacted: 'SUPABASE_SERVICE_ROLE_KEY',
  variable: 'SUPABASE_SERVICE_ROLE_KEY',
  ...over,
});
const env = (over: Partial<SecretCandidate> = {}): SecretCandidate => ({
  kind: 'env-literal',
  at: { file: '.env', line: 2 },
  redacted: REDACTED,
  variable: 'SUPABASE_SERVICE_ROLE_KEY',
  ...over,
});
const run = async (rule: Rule, m: ProjectModel) => await rule.check(m, ctx());

describe('supabase service-role rules', () => {
  it('are registered with the expected metadata', () => {
    const meta = [
      [serviceRoleInCode, 'supabase/service-role-in-code', 'supabaseservice-role-in-code'],
      [serviceRoleInClient, 'supabase/service-role-in-client', 'supabaseservice-role-in-client'],
      [serviceRoleInEnv, 'supabase/service-role-in-env', 'supabaseservice-role-in-env'],
    ] as const;
    for (const [rule, id, docs] of meta) {
      expect(allRules).toContain(rule);
      expect(rule.id).toBe(id);
      expect(rule.defaultSeverity).toBe('critical');
      expect(rule.docs).toBe(docs);
    }
  });

  it('each candidate kind yields exactly one critical finding from exactly one rule', async () => {
    const m = modelOf(code(), client(), env());
    const rules = [serviceRoleInCode, serviceRoleInClient, serviceRoleInEnv];
    const counts = await Promise.all(rules.map(async (r) => (await run(r, m)).length));
    expect(counts).toEqual([1, 1, 1]);
    for (const r of rules) {
      const [f] = await run(r, m);
      expect(f?.severity).toBe('critical');
      expect(f?.ruleId).toBe(r.id);
    }
  });

  it('code: exact message, hint and location', async () => {
    const [f] = await run(serviceRoleInCode, modelOf(code()));
    expect(f).toMatchObject({
      file: 'src/a.ts',
      line: 3,
      message: `A Supabase service-role key (${REDACTED}) is hard-coded here; it bypasses row-level security.`,
      hint: 'Rotate this key in the Supabase dashboard now, then load it from a server-only environment variable.',
    });
  });

  it('client: exact message and hint', async () => {
    const [f] = await run(serviceRoleInClient, modelOf(client()));
    expect(f).toMatchObject({
      file: 'src/c.tsx',
      line: 5,
      message:
        'SUPABASE_SERVICE_ROLE_KEY is referenced in client-side code; a service-role key must never reach the browser.',
      hint: 'Use the service-role key only in server code (API routes, server actions, edge functions); use the publishable/anon key in the browser.',
    });
  });

  it('env: title says the file is one git would commit (L1)', () => {
    expect(serviceRoleInEnv.title).toBe('Service-role key in an env file git would commit');
  });

  it('env: exact message with and without a variable', async () => {
    const [a] = await run(serviceRoleInEnv, modelOf(env()));
    expect(a?.message).toBe(
      `A Supabase service-role key (${REDACTED}) is in this env file, which is tracked or not gitignored as SUPABASE_SERVICE_ROLE_KEY.`,
    );
    expect(a?.hint).toBe(
      'Rotate this key in the Supabase dashboard now, then load it from a server-only environment variable.',
    );
    const [b] = await run(serviceRoleInEnv, modelOf(env({ variable: undefined })));
    expect(b?.message).toBe(
      `A Supabase service-role key (${REDACTED}) is in this env file, which is tracked or not gitignored.`,
    );
  });

  it('no candidates yields no findings', async () => {
    for (const r of [serviceRoleInCode, serviceRoleInClient, serviceRoleInEnv]) {
      expect(await run(r, modelOf())).toHaveLength(0);
    }
  });

  it('two different literals in one file get different fingerprints', async () => {
    const out = await run(
      serviceRoleInCode,
      modelOf(
        code({ at: { file: 'src/a.ts', line: 1 } }),
        code({ at: { file: 'src/a.ts', line: 9 } }),
      ),
    );
    expect(out).toHaveLength(2);
    expect(out[0]?.fingerprint).not.toBe(out[1]?.fingerprint);
  });

  it('fingerprints are stable across line moves and ignore redacted text', async () => {
    const a = await run(serviceRoleInCode, modelOf(code({ at: { file: 'x.ts', line: 1 } })));
    const b = await run(
      serviceRoleInCode,
      modelOf(code({ at: { file: 'x.ts', line: 40 }, redacted: 'other…[redacted]' })),
    );
    expect(a[0]?.fingerprint).toBe(b[0]?.fingerprint);
  });

  it('client fingerprints differ per variable and per file', async () => {
    const out = await run(
      serviceRoleInClient,
      modelOf(
        client(),
        client({ variable: 'OTHER_SERVICE_ROLE', redacted: 'OTHER_SERVICE_ROLE' }),
        client({ at: { file: 'src/d.tsx', line: 5 } }),
      ),
    );
    expect(new Set(out.map((f) => f.fingerprint)).size).toBe(3);
  });

  it('engine run over extracted secrets never leaks a full fake key', async () => {
    const jwt = fakeServiceRoleJwt();
    const sk = fakeSecretKey();
    const f = (path: string, kind: ScannedFile['kind'], text: string): ScannedFile => ({
      path,
      absPath: `/repo/${path}`,
      kind,
      text,
      tracked: true,
    });
    const files = [
      f('src/a.ts', 'source', `const k = "${jwt}";\nconst s = '${sk}';\n`),
      f('.env', 'env', `SUPABASE_SERVICE_ROLE_KEY=${jwt}\n`),
      f('src/c.tsx', 'source', `'use client';\nconst k = process.env.SUPABASE_SERVICE_ROLE_KEY;\n`),
    ];
    const config = testConfig();
    const model = modelOf(...extractSecrets(files, config));
    const findings = await runRules(
      [serviceRoleInCode, serviceRoleInClient, serviceRoleInEnv],
      model,
      ctx(config),
    );
    expect(findings.length).toBeGreaterThanOrEqual(4);
    const json = JSON.stringify(findings);
    expect(json).not.toContain(jwt);
    expect(json).not.toContain(sk);
  });
});

describe('the public local demo key', () => {
  const scan = (name: string, text: string, kind: ScannedFile['kind']) =>
    extractSecrets(
      [{ path: name, absPath: `/r/${name}`, kind, text, tracked: true }],
      testConfig(),
    );

  it('is low severity in code, with advice that does not say to rotate it', async () => {
    const secrets = scan('e2e/env.ts', `const k = '${localDemoServiceRoleJwt()}';`, 'source');
    const [f] = await run(serviceRoleInCode, modelOf(...secrets));
    expect(f).toMatchObject({ severity: 'low', line: 1 });
    expect(f?.message).toContain('every local Supabase install');
    expect(f?.hint).not.toMatch(/rotate/i);
  });

  it('is low severity in an env file', async () => {
    const secrets = scan('.env', `SERVICE_KEY=${localDemoServiceRoleJwt()}\n`, 'env');
    const [f] = await run(serviceRoleInEnv, modelOf(...secrets));
    expect(f?.severity).toBe('low');
  });

  it('is not trusted by its issuer alone: a different signature stays critical', async () => {
    const forged = localDemoServiceRoleJwt().slice(0, -4) + 'AAAA';
    const secrets = scan('a.ts', `const k = '${forged}';`, 'source');
    const [f] = await run(serviceRoleInCode, modelOf(...secrets));
    expect(f?.severity).toBe('critical');
  });
});
