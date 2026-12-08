import {
  chmodSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  readdirSync,
  rmSync,
  statSync,
  writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { createFileCache, defaultCacheDir } from '../../src/registry/cache.js';

const HOUR = 3_600_000;
let root: string;
let dir: string;
let file: string;

beforeEach(() => {
  root = mkdtempSync(join(tmpdir(), 'shiphound-cache-'));
  dir = join(root, 'c');
  file = join(dir, 'lookups-v1.json');
});

afterEach(() => {
  chmodSync(root, 0o700);
  rmSync(root, { recursive: true, force: true });
});

describe('createFileCache', () => {
  it('round-trips found (with Date revived), null createdAt and not-found', () => {
    const cache = createFileCache(dir, () => 1000);
    const d = new Date('2020-05-06T07:08:09.000Z');
    cache.set('npm:a', { status: 'found', createdAt: d });
    cache.set('npm:b', { status: 'found', createdAt: null });
    cache.set('pypi:c', { status: 'not-found' });
    const fresh = createFileCache(dir, () => 2000);
    const a = fresh.get('npm:a');
    expect(a).toEqual({ status: 'found', createdAt: d });
    expect(a?.status === 'found' && a.createdAt instanceof Date).toBe(true);
    expect(fresh.get('npm:b')).toEqual({ status: 'found', createdAt: null });
    expect(fresh.get('pypi:c')).toEqual({ status: 'not-found' });
    expect(fresh.get('npm:missing')).toBeUndefined();
  });

  it('found expires after 24h + 1ms, not before', () => {
    let t = 0;
    const cache = createFileCache(dir, () => t);
    cache.set('npm:a', { status: 'found', createdAt: null });
    t = 24 * HOUR;
    expect(cache.get('npm:a')).toBeDefined();
    t = 24 * HOUR + 1;
    expect(cache.get('npm:a')).toBeUndefined();
  });

  it('not-found expires after 1h + 1ms, not before', () => {
    let t = 0;
    const cache = createFileCache(dir, () => t);
    cache.set('npm:a', { status: 'not-found' });
    t = HOUR;
    expect(cache.get('npm:a')).toEqual({ status: 'not-found' });
    t = HOUR + 1;
    expect(cache.get('npm:a')).toBeUndefined();
  });

  it('never stores unverified', () => {
    const cache = createFileCache(dir, () => 0);
    cache.set('npm:a', { status: 'unverified', reason: 'network' });
    expect(cache.get('npm:a')).toBeUndefined();
    expect(createFileCache(dir, () => 0).get('npm:a')).toBeUndefined();
  });

  it('writes the documented file format with a private directory and no temp leftovers', () => {
    const cache = createFileCache(dir, () => 42);
    cache.set('npm:a', { status: 'found', createdAt: new Date('2020-01-01T00:00:00.000Z') });
    const raw = JSON.parse(readFileSync(file, 'utf8')) as Record<string, unknown>;
    expect(raw['npm:a']).toEqual({
      status: 'found',
      createdAt: '2020-01-01T00:00:00.000Z',
      storedAt: 42,
    });
    expect(readdirSync(dir)).toEqual(['lookups-v1.json']);
    if (process.platform !== 'win32') {
      expect(statSync(dir).mode & 0o077).toBe(0);
    }
  });

  it('a corrupt file is a miss without throwing and is rewritten on the next set', () => {
    mkdirSync(dir, { recursive: true });
    writeFileSync(file, '{not json');
    const cache = createFileCache(dir, () => 0);
    expect(cache.get('npm:a')).toBeUndefined();
    cache.set('npm:b', { status: 'not-found' });
    expect(JSON.parse(readFileSync(file, 'utf8'))).toHaveProperty('npm:b');
    expect(createFileCache(dir, () => 0).get('npm:b')).toEqual({ status: 'not-found' });
  });

  it('a non-object JSON file is treated as empty', () => {
    mkdirSync(dir, { recursive: true });
    writeFileSync(file, '[1,2,3]');
    expect(createFileCache(dir, () => 0).get('npm:a')).toBeUndefined();
  });

  it('loads only valid entries from a hostile file', () => {
    mkdirSync(dir, { recursive: true });
    writeFileSync(
      file,
      JSON.stringify({
        'npm:ok': { status: 'found', createdAt: '2020-01-01T00:00:00.000Z', storedAt: 0 },
        'npm:ok-null': { status: 'found', createdAt: null, storedAt: 0 },
        'npm:ok-nf': { status: 'not-found', storedAt: 0 },
        'npm:unverified': { status: 'unverified', reason: 'network', storedAt: 0 },
        'npm:baddate': { status: 'found', createdAt: 'not a date', storedAt: 0 },
        'npm:numdate': { status: 'found', createdAt: 12345, storedAt: 0 },
        'npm:nostored': { status: 'found', createdAt: null },
        'npm:strstored': { status: 'found', createdAt: null, storedAt: '0' },
        'npm:status-type': { status: 7, storedAt: 0 },
        'npm:null': null,
        'npm:string': 'found',
        'npm:array': [],
      }),
    );
    const cache = createFileCache(dir, () => 0);
    expect(cache.get('npm:ok')).toEqual({
      status: 'found',
      createdAt: new Date('2020-01-01T00:00:00.000Z'),
    });
    expect(cache.get('npm:ok-null')).toEqual({ status: 'found', createdAt: null });
    expect(cache.get('npm:ok-nf')).toEqual({ status: 'not-found' });
    for (const k of [
      'npm:unverified',
      'npm:baddate',
      'npm:numdate',
      'npm:nostored',
      'npm:strstored',
      'npm:status-type',
      'npm:null',
      'npm:string',
      'npm:array',
    ]) {
      expect(cache.get(k)).toBeUndefined();
    }
  });

  it('a future-stamped entry is a miss, in memory and when loaded', () => {
    let t = HOUR;
    const cache = createFileCache(dir, () => t);
    cache.set('npm:a', { status: 'found', createdAt: null });
    t = 0; // clock went back an hour
    expect(cache.get('npm:a')).toBeUndefined();
    expect(createFileCache(dir, () => 0).get('npm:a')).toBeUndefined();
  });

  it('a not-found entry with storedAt 1e300 is a miss', () => {
    mkdirSync(dir, { recursive: true });
    writeFileSync(file, JSON.stringify({ 'npm:a': { status: 'not-found', storedAt: 1e300 } }));
    expect(createFileCache(dir, () => 0).get('npm:a')).toBeUndefined();
  });

  it('prunes expired entries on load so the file shrinks on the next write', () => {
    mkdirSync(dir, { recursive: true });
    writeFileSync(
      file,
      JSON.stringify({
        'npm:old': { status: 'not-found', storedAt: 0 },
        'npm:fresh': { status: 'not-found', storedAt: 2 * HOUR },
      }),
    );
    const cache = createFileCache(dir, () => 2 * HOUR + 1000);
    cache.set('npm:new', { status: 'not-found' });
    expect(Object.keys(JSON.parse(readFileSync(file, 'utf8'))).sort()).toEqual([
      'npm:fresh',
      'npm:new',
    ]);
  });

  it('a failed write does not throw, keeps the value in memory and leaves no temp file', () => {
    mkdirSync(join(dir, 'lookups-v1.json'), { recursive: true }); // rename onto a directory fails
    const cache = createFileCache(dir, () => 0);
    expect(() => cache.set('npm:a', { status: 'not-found' })).not.toThrow();
    expect(cache.get('npm:a')).toEqual({ status: 'not-found' });
    expect(readdirSync(dir).filter((n) => n.endsWith('.tmp'))).toEqual([]);
  });

  it('a __proto__ key loads safely without polluting Object.prototype', () => {
    mkdirSync(dir, { recursive: true });
    writeFileSync(
      file,
      '{"__proto__":{"status":"not-found","storedAt":0,"polluted":true},"npm:a":{"status":"not-found","storedAt":0}}',
    );
    const cache = createFileCache(dir, () => 0);
    expect(cache.get('npm:a')).toEqual({ status: 'not-found' });
    cache.set('npm:b', { status: 'not-found' });
    expect(({} as Record<string, unknown>)['polluted']).toBeUndefined();
    expect(({} as Record<string, unknown>)['status']).toBeUndefined();
  });

  it('set with an Invalid Date does not throw', () => {
    const cache = createFileCache(dir, () => 0);
    expect(() => cache.set('npm:a', { status: 'found', createdAt: new Date(NaN) })).not.toThrow();
    expect(cache.get('npm:a')).toBeUndefined();
  });

  it.skipIf(process.platform === 'win32' || process.getuid?.() === 0)(
    'set into a read-only directory does not throw',
    () => {
      mkdirSync(dir, { recursive: true });
      chmodSync(dir, 0o500);
      const cache = createFileCache(dir, () => 0);
      expect(() => cache.set('npm:a', { status: 'not-found' })).not.toThrow();
      expect(cache.get('npm:a')).toEqual({ status: 'not-found' });
      chmodSync(dir, 0o700);
    },
  );
});

describe('defaultCacheDir', () => {
  it('uses the target platform path rules, not the host', () => {
    expect(defaultCacheDir({ USERPROFILE: 'C:\\Users\\u' }, 'win32')).toBe(
      'C:\\Users\\u\\AppData\\Local\\shiphound',
    );
    expect(defaultCacheDir({ HOME: '/home/u' }, 'linux')).toBe('/home/u/.cache/shiphound');
  });

  it('windows uses LOCALAPPDATA', () => {
    expect(defaultCacheDir({ LOCALAPPDATA: 'C:\\Users\\u\\AppData\\Local' }, 'win32')).toBe(
      'C:\\Users\\u\\AppData\\Local\\shiphound',
    );
  });

  it('macOS uses ~/Library/Caches', () => {
    expect(defaultCacheDir({ HOME: '/Users/u' }, 'darwin')).toBe(
      '/Users/u/Library/Caches/shiphound',
    );
  });

  it('linux prefers XDG_CACHE_HOME, else ~/.cache', () => {
    expect(defaultCacheDir({ XDG_CACHE_HOME: '/x', HOME: '/home/u' }, 'linux')).toBe(
      '/x/shiphound',
    );
    expect(defaultCacheDir({ HOME: '/home/u' }, 'linux')).toBe('/home/u/.cache/shiphound');
    expect(defaultCacheDir({ XDG_CACHE_HOME: '', HOME: '/home/u' }, 'linux')).toBe(
      '/home/u/.cache/shiphound',
    );
  });
});
