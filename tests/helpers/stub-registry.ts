import type { Ecosystem, LookupResult, RegistryClient } from '../../src/registry/types.js';

export function stubRegistry(
  result: LookupResult = { status: 'found', createdAt: null },
): RegistryClient {
  return {
    lookup: () => Promise.resolve(result),
    unverified: () => [],
  };
}

export interface ScriptedRegistry extends RegistryClient {
  calls: string[];
}

/** Scripted fake keyed by `${eco}:${name}`; memoizes and records each distinct lookup. */
export function scriptedRegistry(
  script: Record<string, LookupResult>,
  fallback: LookupResult = { status: 'found', createdAt: null },
): ScriptedRegistry {
  const calls: string[] = [];
  const reg: ScriptedRegistry = {
    calls,
    lookup(eco: Ecosystem, name: string) {
      const key = `${eco}:${name}`;
      if (!calls.includes(key)) calls.push(key); // memoized like the real client
      return Promise.resolve(script[`${eco}:${name}`] ?? fallback);
    },
    unverified() {
      const out: ReturnType<RegistryClient['unverified']> = [];
      for (const [k, r] of Object.entries(script)) {
        if (r.status !== 'unverified' || !calls.includes(k)) continue;
        const i = k.indexOf(':');
        out.push({ ecosystem: k.slice(0, i) as Ecosystem, name: k.slice(i + 1), reason: r.reason });
      }
      return out;
    },
  };
  return reg;
}
