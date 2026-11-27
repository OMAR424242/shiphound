import { fingerprint } from '../../core/fingerprint.js';
import type { Finding, Rule } from '../../core/types.js';
import { depKey, isAllowed, registryLabel } from '../../core/deps.js';

const ID = 'deps/not-found';

export const depsNotFound: Rule = {
  id: ID,
  title: 'Dependency does not exist in the registry',
  defaultSeverity: 'high',
  docs: 'depsnot-found',
  async check(model, ctx) {
    const findings: Finding[] = [];
    const results = new Map<string, boolean>();
    for (const d of model.dependencies) {
      if (isAllowed(d.name, ctx.config.allowPackages, d.ecosystem)) continue;
      const key = depKey(d);
      let missing = results.get(key);
      if (missing === undefined) {
        missing = (await ctx.registry.lookup(d.ecosystem, d.name)).status === 'not-found';
        results.set(key, missing);
      }
      if (!missing) continue;
      findings.push({
        ruleId: ID,
        severity: 'high',
        message: `Package '${d.name}' does not exist on ${registryLabel(d.ecosystem)}; it may be hallucinated or misspelled.`,
        file: d.at.file,
        line: d.at.line,
        fingerprint: fingerprint(ID, d.at.file, key),
        hint:
          d.ecosystem === 'npm' && d.name.startsWith('@')
            ? 'Private package? Add its scope to allowPackages (e.g. "@acme/*") or map it in .npmrc.'
            : 'Remove it or fix the name. Never install a package suggested by an AI without checking it exists.',
      });
    }
    return findings;
  },
};
