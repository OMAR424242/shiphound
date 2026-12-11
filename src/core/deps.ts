import picomatch from 'picomatch';
import { normalizePypiName } from '../registry/names.js';
import type { Dependency } from './types.js';

/**
 * True when `name` equals an allowPackages entry or matches it as a picomatch glob.
 * Note: a plain `*` does not cross `/`, so it matches `lodash` but not `@acme/x`;
 * use `@acme/*` or `**` for scoped names. Invalid globs match nothing.
 * For PyPI, the name and each entry are compared after PEP 503 normalization.
 */
export function isAllowed(
  name: string,
  allowPackages: string[],
  ecosystem: Dependency['ecosystem'] = 'npm',
): boolean {
  const norm = ecosystem === 'pypi' ? normalizePypiName : (s: string): string => s;
  const target = norm(name);
  return allowPackages.some((entry) => {
    const p = norm(entry);
    if (p === target) return true;
    try {
      return picomatch.isMatch(target, p, { dot: true });
    } catch {
      // defensive: picomatch does not currently throw on malformed string globs
      return false;
    }
  });
}

export function registryLabel(eco: Dependency['ecosystem']): string {
  return eco === 'npm' ? 'npm' : 'PyPI';
}

export function depKey(d: Pick<Dependency, 'ecosystem' | 'name'>): string {
  return `${d.ecosystem}\0${d.name}`;
}
