export type Ecosystem = 'npm' | 'pypi';
export type UnverifiedReason =
  'rate-limited' | 'timeout' | 'network' | 'server-error' | 'offline' | 'too-large';
export type LookupResult =
  | { status: 'found'; createdAt: Date | null }
  | { status: 'not-found' }
  | { status: 'unverified'; reason: UnverifiedReason };
export interface RegistryClient {
  lookup(eco: Ecosystem, name: string): Promise<LookupResult>;
  unverified(): Array<{ ecosystem: Ecosystem; name: string; reason: UnverifiedReason }>;
}
export interface LookupCache {
  get(key: string): LookupResult | undefined;
  set(key: string, r: LookupResult): void;
}
