import type { LookupResult, RegistryClient } from '../../src/registry/types.js';

export function stubRegistry(
  result: LookupResult = { status: 'found', createdAt: null },
): RegistryClient {
  return {
    lookup: () => Promise.resolve(result),
    unverified: () => [],
  };
}
