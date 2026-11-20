import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { startFakeRegistry } from '../helpers/fake-registry.js';
import type { FakeRegistry } from '../helpers/fake-registry.js';
import { makeSandbox, readSarif, readTree, runCli } from '../helpers/run-cli.js';
import type { Sandbox } from '../helpers/run-cli.js';

let registry: FakeRegistry;
let s: Sandbox;

beforeAll(async () => {
  registry = await startFakeRegistry();
  s = await makeSandbox('vulnerable-app');
});
afterAll(async () => {
  await registry.close();
  await s.cleanup();
});

describe('secret redaction (built CLI)', () => {
  it('never prints, writes or caches a raw secret', async () => {
    expect(s.secrets.length).toBeGreaterThan(0);
    const r = await runCli(['scan', s.repo, '--sarif-file', s.sarif], { cache: s.cache, registry });
    expect(r.code).toBe(1);
    // the scan really did find the secrets, so absence below is meaningful
    expect(r.stdout).toContain('supabase/service-role-in-env');
    expect(r.stdout).toContain('supabase/service-role-in-code');

    const sarif = await readSarif(s.sarif);
    const cacheFiles = await readTree(s.cache);
    expect(cacheFiles.length).toBeGreaterThan(0);

    const surfaces = [r.stdout, r.stderr, sarif.text, ...cacheFiles];
    for (const secret of s.secrets) {
      expect(secret.length).toBeGreaterThan(20);
      // the whole value plus the part a partial redaction could leak: a JWT's payload
      // segment, or an sb_secret_ key's suffix after its first 6 characters
      const parts = secret.startsWith('eyJ') ? [secret.split('.')[1] ?? ''] : [secret.slice(6)];
      for (const part of parts) expect(part.length).toBeGreaterThan(10);
      for (const needle of [secret, ...parts]) {
        for (const text of surfaces) expect(text.includes(needle)).toBe(false);
      }
    }
  });
});
