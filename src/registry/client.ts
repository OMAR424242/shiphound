import { VERSION } from '../core/meta.js';
import { isValidNpmName, isValidPypiName, normalizePypiName } from './names.js';
import { npmCreatedAt, npmRequest } from './npm.js';
import type { RegistryRequest } from './npm.js';
import { pypiCreatedAt, pypiRequest } from './pypi.js';
import type {
  Ecosystem,
  LookupCache,
  LookupResult,
  RegistryClient,
  UnverifiedReason,
} from './types.js';

export interface RegistryOptions {
  offline: boolean;
  needCreatedAt: boolean;
  maxBodyBytes?: number;
  baseUrls?: { npm: string; pypi: string };
  sleep?: (ms: number) => Promise<void>;
  /** Jitter source in [0, 1); defaults to Math.random. */
  random?: () => number;
  cache?: LookupCache;
  concurrency?: number;
  timeoutMs?: number;
  maxAttempts?: number;
  retryAfterCapMs?: number;
  breakerThreshold?: number;
}

const BACKOFF_BASE_MS = 500;
const JITTER_MAX_MS = 250;

type Attempt =
  | { kind: 'response'; status: number; body: string; retryAfter: string | null }
  | { kind: 'too-large' }
  | { kind: 'timeout' }
  | { kind: 'network' };

class Semaphore {
  private free: number;
  private readonly waiters: Array<() => void> = [];
  constructor(slots: number) {
    this.free = Math.max(1, slots);
  }
  async acquire(): Promise<void> {
    if (this.free > 0) {
      this.free--;
      return;
    }
    await new Promise<void>((resolve) => this.waiters.push(resolve));
  }
  release(): void {
    const next = this.waiters.shift();
    if (next) next();
    else this.free++;
  }
}

/** Seconds or HTTP-date to milliseconds; null when absent or unparseable. */
function parseRetryAfter(value: string | null): number | null {
  if (value === null) return null;
  const v = value.trim();
  if (/^\d+$/.test(v)) return Number(v) * 1000;
  const at = Date.parse(v);
  return Number.isNaN(at) ? null : Math.max(0, at - Date.now());
}

/** Reads the decompressed body, counting bytes as they stream. Null when over the cap. */
async function readCapped(res: Response, maxBytes: number): Promise<string | null> {
  const reader = res.body?.getReader();
  if (!reader) return '';
  const chunks: Uint8Array[] = [];
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.byteLength;
    if (total > maxBytes) {
      void reader.cancel().catch(() => undefined);
      return null;
    }
    chunks.push(value);
  }
  return Buffer.concat(chunks).toString('utf8');
}

async function discard(res: Response): Promise<void> {
  try {
    await res.body?.cancel();
  } catch {
    // nothing to release
  }
}

export function createRegistryClient(opts: RegistryOptions): RegistryClient {
  const bases = {
    npm: (opts.baseUrls?.npm ?? 'https://registry.npmjs.org').replace(/\/+$/, ''),
    pypi: (opts.baseUrls?.pypi ?? 'https://pypi.org').replace(/\/+$/, ''),
  };
  const maxBodyBytes = opts.maxBodyBytes ?? 64 * 1024 * 1024;
  const timeoutMs = opts.timeoutMs ?? 10_000;
  const maxAttempts = Math.max(1, opts.maxAttempts ?? 3);
  const retryAfterCapMs = opts.retryAfterCapMs ?? 30_000;
  const breakerThreshold = opts.breakerThreshold ?? 5;
  const sleep = opts.sleep ?? ((ms: number) => new Promise<void>((r) => setTimeout(r, ms)));
  const random = opts.random ?? Math.random;
  const semaphore = new Semaphore(opts.concurrency ?? 8);
  const memo = new Map<string, Promise<LookupResult>>();
  const failed = new Map<
    string,
    { ecosystem: Ecosystem; name: string; reason: UnverifiedReason }
  >();
  let consecutiveNetworkFailures = 0;

  const unverified = (reason: UnverifiedReason): LookupResult => ({ status: 'unverified', reason });
  const backoff = (attempt: number): number =>
    BACKOFF_BASE_MS * 2 ** attempt + random() * JITTER_MAX_MS;

  async function attemptOnce(req: RegistryRequest): Promise<Attempt> {
    // One signal per attempt, passed to fetch, so it also aborts the body read.
    const signal = AbortSignal.timeout(timeoutMs);
    try {
      const res = await fetch(req.url, {
        method: req.method,
        headers: { 'user-agent': `shiphound/${VERSION}`, accept: 'application/json' },
        signal,
        redirect: 'manual', // a redirect is never followed, so it can never become not-found
      });
      const retryAfter = res.headers.get('retry-after');
      if (res.status !== 200 || req.method === 'HEAD') {
        await discard(res);
        return { kind: 'response', status: res.status, body: '', retryAfter };
      }
      const body = await readCapped(res, maxBodyBytes);
      if (body === null) return { kind: 'too-large' };
      return { kind: 'response', status: res.status, body, retryAfter };
    } catch {
      return { kind: signal.aborted ? 'timeout' : 'network' };
    }
  }

  async function fetchWithRetries(eco: Ecosystem, name: string): Promise<LookupResult> {
    const req =
      eco === 'npm'
        ? npmRequest(bases.npm, name, opts.needCreatedAt)
        : pypiRequest(bases.pypi, name);
    const parse = eco === 'npm' ? npmCreatedAt : pypiCreatedAt;
    let last: UnverifiedReason = 'network';
    for (let attempt = 0; attempt < maxAttempts; attempt++) {
      const more = attempt + 1 < maxAttempts;
      const a = await attemptOnce(req);
      // Any HTTP response proves the network works, whatever its status.
      if (a.kind === 'too-large' || a.kind === 'response') consecutiveNetworkFailures = 0;
      if (a.kind === 'too-large') {
        return unverified('too-large');
      }
      if (a.kind !== 'response') {
        last = a.kind;
        if (more) await sleep(backoff(attempt));
        continue;
      }
      if (a.status === 200) {
        return { status: 'found', createdAt: opts.needCreatedAt ? parse(a.body) : null };
      }
      if (a.status === 404) {
        return { status: 'not-found' };
      }
      if (a.status === 429 || a.status >= 500) {
        last = a.status === 429 ? 'rate-limited' : 'server-error';
        if (more) {
          const hinted = parseRetryAfter(a.retryAfter);
          await sleep(hinted === null ? backoff(attempt) : Math.min(hinted, retryAfterCapMs));
        }
        continue;
      }
      return unverified('server-error'); // other 4xx and unexpected statuses: no retry
    }
    if (last === 'network' || last === 'timeout') consecutiveNetworkFailures++;
    return unverified(last);
  }

  async function resolve(eco: Ecosystem, name: string, cacheKey: string): Promise<LookupResult> {
    const valid = eco === 'npm' ? isValidNpmName(name) : isValidPypiName(name);
    if (!valid) return unverified('network'); // defense in depth; no request is made
    let cached: LookupResult | undefined;
    try {
      cached = opts.cache?.get(cacheKey);
    } catch {
      // a broken cache must not affect the lookup
    }
    // A found/null entry came from a HEAD-only lookup; it cannot answer a createdAt need.
    if (cached && !(opts.needCreatedAt && cached.status === 'found' && cached.createdAt === null)) {
      return cached;
    }
    if (opts.offline) return unverified('offline');
    await semaphore.acquire();
    try {
      if (consecutiveNetworkFailures >= breakerThreshold) return unverified('offline');
      const result = await fetchWithRetries(eco, name);
      if (result.status !== 'unverified') {
        try {
          opts.cache?.set(cacheKey, result);
        } catch {
          // a broken cache must not affect the result
        }
      }
      return result;
    } finally {
      semaphore.release();
    }
  }

  return {
    lookup(eco, name) {
      const norm = eco === 'pypi' ? normalizePypiName(name) : name;
      const key = `${eco}:${norm}`;
      let p = memo.get(key);
      if (!p) {
        // the persistent cache is shared across runs, so its key includes the registry URL
        p = resolve(eco, name, `${eco}:${bases[eco]}:${norm}`)
          .catch((): LookupResult => unverified('network'))
          .then((r) => {
            if (r.status === 'unverified' && !failed.has(key)) {
              failed.set(key, { ecosystem: eco, name, reason: r.reason });
            }
            return r;
          });
        memo.set(key, p);
      }
      return p;
    },
    unverified() {
      return [...failed.values()];
    },
  };
}
