import { mkdirSync, readFileSync, renameSync, rmSync, writeFileSync } from 'node:fs';
import { homedir } from 'node:os';
import { join, posix, win32 } from 'node:path';
import { randomBytes } from 'node:crypto';
import type { LookupCache, LookupResult } from './types.js';

const FOUND_TTL_MS = 24 * 3_600_000;
const NOT_FOUND_TTL_MS = 3_600_000;
const FILE_NAME = 'lookups-v1.json';

interface Entry {
  status: 'found' | 'not-found';
  createdAt?: string | null;
  storedAt: number;
}

function isPlainObject(v: unknown): v is Record<string, unknown> {
  return typeof v === 'object' && v !== null && !Array.isArray(v);
}

function validEntry(v: unknown): Entry | undefined {
  if (!isPlainObject(v)) return undefined;
  const { status, createdAt, storedAt } = v;
  if (typeof storedAt !== 'number' || !Number.isFinite(storedAt)) return undefined;
  if (status === 'not-found') return { status, storedAt };
  if (status !== 'found') return undefined;
  if (createdAt === null) return { status, createdAt: null, storedAt };
  if (typeof createdAt !== 'string' || Number.isNaN(Date.parse(createdAt))) return undefined;
  return { status, createdAt, storedAt };
}

const MAX_FUTURE_SKEW_MS = 60_000;

function ttlOf(e: Entry): number {
  return e.status === 'found' ? FOUND_TTL_MS : NOT_FOUND_TTL_MS;
}

function load(file: string, nowMs: number): Map<string, Entry> {
  const entries = new Map<string, Entry>();
  let parsed: unknown;
  try {
    parsed = JSON.parse(readFileSync(file, 'utf8'));
  } catch {
    return entries; // missing, unreadable or corrupt: start empty
  }
  if (!isPlainObject(parsed)) return entries;
  for (const [key, raw] of Object.entries(parsed)) {
    const e = validEntry(raw);
    if (!e) continue;
    const age = nowMs - e.storedAt;
    // prune expired entries and ones stamped implausibly far in the future
    if (age > ttlOf(e) || age < -MAX_FUTURE_SKEW_MS) continue;
    entries.set(key, e);
  }
  return entries;
}

export function createFileCache(dir: string, now: () => number = Date.now): LookupCache {
  const file = join(dir, FILE_NAME);
  let entries: Map<string, Entry> | undefined;
  const loaded = (): Map<string, Entry> => (entries ??= load(file, now()));

  function persist(map: Map<string, Entry>): void {
    mkdirSync(dir, { recursive: true, mode: 0o700 });
    const tmp = join(dir, `.${FILE_NAME}.${process.pid}.${randomBytes(6).toString('hex')}.tmp`);
    try {
      writeFileSync(tmp, JSON.stringify(Object.fromEntries(map)), { mode: 0o600 });
      renameSync(tmp, file);
    } catch (err) {
      rmSync(tmp, { force: true });
      throw err;
    }
  }

  return {
    get(key) {
      const e = loaded().get(key);
      if (!e) return undefined;
      const age = now() - e.storedAt;
      if (age < 0 || age > ttlOf(e)) return undefined;
      if (e.status === 'not-found') return { status: 'not-found' };
      return { status: 'found', createdAt: e.createdAt ? new Date(e.createdAt) : null };
    },
    set(key, r: LookupResult) {
      if (r.status === 'unverified') return;
      try {
        const map = loaded();
        map.set(
          key,
          r.status === 'found'
            ? {
                status: 'found',
                createdAt: r.createdAt ? r.createdAt.toISOString() : null,
                storedAt: now(),
              }
            : { status: 'not-found', storedAt: now() },
        );
        persist(map);
      } catch {
        // a cache that cannot be written must never fail a lookup
      }
    },
  };
}

export function defaultCacheDir(
  env: NodeJS.ProcessEnv = process.env,
  platform: NodeJS.Platform = process.platform,
): string {
  // Use the target platform's path rules, not the host's, so the result is
  // correct for `platform` even when computed on a different OS.
  if (platform === 'win32') {
    const base =
      env['LOCALAPPDATA'] || win32.join(env['USERPROFILE'] || homedir(), 'AppData', 'Local');
    return win32.join(base, 'shiphound');
  }
  const home = env['HOME'] || homedir();
  if (platform === 'darwin') return posix.join(home, 'Library', 'Caches', 'shiphound');
  return posix.join(env['XDG_CACHE_HOME'] || posix.join(home, '.cache'), 'shiphound');
}
