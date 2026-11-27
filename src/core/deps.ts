import picomatch from 'picomatch';
import type { Dependency } from './types.js';

/**
 * True when `name` equals an allowPackages entry or matches it as a picomatch glob.
 * Note: a plain `*` does not cross `/`, so it matches `lodash` but not `@acme/x`;
 * use `@acme/*` or `**` for scoped names. Invalid globs match nothing.
 */
export function isAllowed(name: string, allowPackages: string[]): boolean {
  return allowPackages.some((p) => {
    if (p === name) return true;
    try {
      return picomatch.isMatch(name, p, { dot: true });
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
