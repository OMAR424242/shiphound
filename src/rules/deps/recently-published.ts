import { fingerprint } from '../../core/fingerprint.js';
import type { Finding, Rule } from '../../core/types.js';
import { depKey, isAllowed, registryLabel } from '../../core/deps.js';

const ID = 'deps/recently-published';
const DAY_MS = 86_400_000;

export const depsRecentlyPublished: Rule = {
  id: ID,
  title: 'Dependency was published very recently',
  defaultSeverity: 'medium',
  docs: 'depsrecently-published',
  async check(model, ctx) {
    const findings: Finding[] = [];
    const min = ctx.config.minPackageAgeDays;
    const created = new Map<string, Date | null>();
    for (const d of model.dependencies) {
      if (isAllowed(d.name, ctx.config.allowPackages, d.ecosystem)) continue;
      const key = depKey(d);
      let createdAt = created.get(key);
      if (createdAt === undefined) {
        const r = await ctx.registry.lookup(d.ecosystem, d.name);
        createdAt = r.status === 'found' ? r.createdAt : null;
        created.set(key, createdAt);
      }
      if (createdAt === null) continue;
      const now = Date.now();
      if (createdAt.getTime() <= now - min * DAY_MS) continue;
      const n = Math.max(0, Math.floor((now - createdAt.getTime()) / DAY_MS));
      findings.push({
        ruleId: ID,
        severity: 'medium',
        message: `Package '${d.name}' was first published ${n} ${n === 1 ? 'day' : 'days'} ago on ${registryLabel(d.ecosystem)} (threshold: ${min} days).`,
        file: d.at.file,
        line: d.at.line,
        fingerprint: fingerprint(ID, d.at.file, key),
        hint: 'Check the publisher and source repository before installing; brand-new packages are a common slopsquatting vector.',
      });
    }
    return findings;
  },
};
