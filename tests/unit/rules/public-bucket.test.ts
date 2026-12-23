import { describe, expect, it } from 'vitest';
import { runRules } from '../../../src/core/engine.js';
import type { Config } from '../../../src/core/config.js';
import type { BucketInfo, ProjectModel, RuleContext } from '../../../src/core/types.js';
import { publicBucket } from '../../../src/rules/supabase/public-bucket.js';
import { allRules } from '../../../src/rules/index.js';
import { stubRegistry } from '../../helpers/stub-registry.js';

function bucket(over: Partial<BucketInfo> = {}): BucketInfo {
  return { id: 'avatars', public: true, at: { file: 'supabase/config.toml', line: 12 }, ...over };
}
function modelOf(...buckets: BucketInfo[]): ProjectModel {
  return {
    root: '/x',
    schema: { tables: new Map(), policies: [], buckets, views: [], functions: [] },
    secrets: [],
    dependencies: [],
  };
}
function ctx(over: Partial<Config> = {}): RuleContext {
  return {
    config: {
      failOn: 'high',
      minPackageAgeDays: 14,
      exposedSchemas: ['public'],
      ignore: [],
      clientGlobs: [],
      serverGlobs: [],
      allowPackages: [],
      rules: {},
      ...over,
    },
    registry: stubRegistry(),
  };
}
const run = async (m: ProjectModel, c = ctx()) => await publicBucket.check(m, c);

describe('supabase/public-bucket', () => {
  it('is registered with the expected metadata', () => {
    expect(allRules).toContain(publicBucket);
    expect(publicBucket.id).toBe('supabase/public-bucket');
    expect(publicBucket.defaultSeverity).toBe('medium');
    expect(publicBucket.docs).toBe('supabasepublic-bucket');
  });

  it('flags a public bucket as medium with the exact message and hint', async () => {
    const [f, ...rest] = await run(modelOf(bucket()));
    expect(rest).toHaveLength(0);
    expect(f).toMatchObject({
      ruleId: 'supabase/public-bucket',
      severity: 'medium',
      file: 'supabase/config.toml',
      line: 12,
      message: "Storage bucket 'avatars' is public: anyone with the URL can read its files.",
      hint: 'Make the bucket private and serve files through signed URLs or storage policies.',
    });
  });

  it('skips private buckets', async () => {
    expect(await run(modelOf(bucket({ public: false })))).toHaveLength(0);
  });

  it('uses the unknown-id message and line-based fingerprints', async () => {
    const out = await run(
      modelOf(
        bucket({ id: '(unknown)', at: { file: 'm.sql', line: 3 } }),
        bucket({ id: '(unknown)', at: { file: 'm.sql', line: 8 } }),
      ),
    );
    expect(out).toHaveLength(2);
    expect(out[0]?.message).toBe(
      'A storage bucket is made public here, but its id could not be determined.',
    );
    expect(out[0]?.fingerprint).not.toBe(out[1]?.fingerprint);
  });

  it('fingerprints known ids stably across line changes and distinctly per id', async () => {
    const a = await run(modelOf(bucket({ at: { file: 'c.toml', line: 1 } })));
    const b = await run(modelOf(bucket({ at: { file: 'c.toml', line: 9 } })));
    const c = await run(modelOf(bucket({ id: 'docs', at: { file: 'c.toml', line: 1 } })));
    expect(a[0]?.fingerprint).toBe(b[0]?.fingerprint);
    expect(a[0]?.fingerprint).not.toBe(c[0]?.fingerprint);
  });

  it('a config severity override applies via the engine', async () => {
    const c = ctx({ rules: { 'supabase/public-bucket': { severity: 'low' } } });
    const out = await runRules([publicBucket], modelOf(bucket()), c);
    expect(out).toHaveLength(1);
    expect(out[0]?.severity).toBe('low');
  });

  it('a bucket named like the unknown-id key keeps its own fingerprint (I5)', async () => {
    const at = { file: 'm.sql', line: 3 };
    const found = await runRules(
      [publicBucket],
      modelOf(bucket({ id: '(unknown)', at }), bucket({ id: '(unknown):3', at })),
      ctx(),
    );
    expect(found).toHaveLength(2);
    expect(new Set(found.map((f) => f.fingerprint)).size).toBe(2);
  });
});
