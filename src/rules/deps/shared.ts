import picomatch from 'picomatch';
import type { Dependency } from '../../core/types.js';

export function isAllowed(name: string, allowPackages: string[]): boolean {
  return allowPackages.some((p) => p === name || picomatch.isMatch(name, p, { dot: true }));
}

export function registryLabel(eco: Dependency['ecosystem']): string {
  return eco === 'npm' ? 'npm' : 'PyPI';
}

export function depKey(d: Pick<Dependency, 'ecosystem' | 'name'>): string {
  return `${d.ecosystem}:${d.name}`;
}
