import { createServer } from 'node:http';
import type { IncomingMessage, Server, ServerResponse } from 'node:http';
import type { AddressInfo } from 'node:net';
import { gzipSync } from 'node:zlib';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { createRegistryClient } from '../../src/registry/client.js';
import type { RegistryOptions } from '../../src/registry/client.js';
import type { LookupResult } from '../../src/registry/types.js';

interface Hit {
  method: string;
  url: string;
  headers: IncomingMessage['headers'];
}
type Handler = (req: IncomingMessage, res: ServerResponse, hitNo: number) => void;

let server: Server;
let base: string;
let hits: Hit[];
let handler: Handler;

beforeEach(async () => {
  hits = [];
  handler = (_req, res) => {
    res.writeHead(404).end();
  };
  server = createServer((req, res) => {
    hits.push({ method: req.method ?? '', url: req.url ?? '', headers: req.headers });
    handler(req, res, hits.length);
  });
  await new Promise<void>((r) => server.listen(0, '127.0.0.1', r));
  base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
});

afterEach(async () => {
  server.closeAllConnections();
  await new Promise<void>((r) => server.close(() => r()));
});

const json = (res: ServerResponse, body: unknown, status = 200): void => {
  res.writeHead(status, { 'content-type': 'application/json' }).end(JSON.stringify(body));
};

function make(over: Partial<RegistryOptions> = {}) {
  const sleep = vi.fn((ms: number) => Promise.resolve(ms).then(() => undefined));
  const client = createRegistryClient({
    offline: false,
    needCreatedAt: true,
    baseUrls: { npm: base, pypi: base },
    sleep,
    random: () => 0,
    timeoutMs: 2000,
    ...over,
  });
  return { client, sleep };
}

const unv = (reason: string): LookupResult =>
  ({ status: 'unverified', reason }) as unknown as LookupResult;

describe('found / not-found', () => {
  it('npm 200 gives found with time.created', async () => {
    handler = (_q, res) =>
      json(res, { name: 'zod', time: { created: '2020-03-07T12:00:00.000Z' } });
    const { client } = make();
    expect(await client.lookup('npm', 'zod')).toEqual({
      status: 'found',
      createdAt: new Date('2020-03-07T12:00:00.000Z'),
    });
    expect(hits[0]?.method).toBe('GET');
    expect(hits[0]?.url).toBe('/zod');
  });

  it('PyPI 200 gives the earliest upload_time_iso_8601 across all files', async () => {
    handler = (_q, res) =>
      json(res, {
        releases: {
          '1.0': [{ upload_time_iso_8601: '2021-05-01T00:00:00.000000Z' }],
          '0.9': [
            { upload_time_iso_8601: '2019-01-02T03:04:05.000000Z' },
            { upload_time_iso_8601: '2020-01-01T00:00:00.000000Z' },
          ],
          '0.1': [],
        },
      });
    const { client } = make();
    expect(await client.lookup('pypi', 'Foo_Bar.baz')).toEqual({
      status: 'found',
      createdAt: new Date('2019-01-02T03:04:05.000Z'),
    });
    expect(hits[0]?.url).toBe('/pypi/foo-bar-baz/json');
  });

  it('PyPI with no files gives found with null createdAt', async () => {
    handler = (_q, res) => json(res, { releases: {} });
    expect(await make().client.lookup('pypi', 'empty')).toEqual({
      status: 'found',
      createdAt: null,
    });
  });

  it('needCreatedAt false sends HEAD and returns found with null createdAt', async () => {
    handler = (_q, res) => res.writeHead(200).end();
    const { client } = make({ needCreatedAt: false });
    expect(await client.lookup('npm', 'zod')).toEqual({ status: 'found', createdAt: null });
    expect(hits[0]?.method).toBe('HEAD');
  });

  it('HEAD 404 gives not-found', async () => {
    const { client } = make({ needCreatedAt: false });
    expect(await client.lookup('npm', 'nope')).toEqual({ status: 'not-found' });
    expect(hits[0]?.method).toBe('HEAD');
  });

  it('encodes a scoped npm name as @scope%2Fname', async () => {
    handler = (_q, res) => json(res, { time: { created: '2021-01-01T00:00:00Z' } });
    await make().client.lookup('npm', '@supabase/supabase-js');
    expect(hits[0]?.url).toBe('/@supabase%2Fsupabase-js');
  });

  it('200 with invalid JSON is found with null createdAt', async () => {
    handler = (_q, res) => res.writeHead(200).end('<html>not json');
    expect(await make().client.lookup('npm', 'zod')).toEqual({ status: 'found', createdAt: null });
  });

  it.each([{}, { time: {} }, { time: { created: 5 } }, { time: { created: 'garbage' } }, null])(
    '200 with missing or malformed time.created (%j) is found with null createdAt',
    async (body) => {
      handler = (_q, res) => json(res, body);
      expect(await make().client.lookup('npm', 'zod')).toEqual({
        status: 'found',
        createdAt: null,
      });
    },
  );

  it('sends User-Agent shiphound/<version>', async () => {
    await make().client.lookup('npm', 'zod');
    expect(hits[0]?.headers['user-agent']).toMatch(/^shiphound\/\S+$/);
  });

  it('404 gives not-found with a single request and no sleep', async () => {
    const { client, sleep } = make();
    expect(await client.lookup('npm', 'nope')).toEqual({ status: 'not-found' });
    expect(hits).toHaveLength(1);
    expect(sleep).not.toHaveBeenCalled();
  });

  it('other 4xx gives server-error with no retry', async () => {
    handler = (_q, res) => res.writeHead(403).end();
    const { client, sleep } = make();
    expect(await client.lookup('npm', 'zod')).toEqual(unv('server-error'));
    expect(hits).toHaveLength(1);
    expect(sleep).not.toHaveBeenCalled();
  });
});

describe('invalid names, offline and cache', () => {
  it('invalid names return unverified network with no request', async () => {
    const { client } = make();
    expect(await client.lookup('npm', 'Bad Name')).toEqual(unv('network'));
    expect(await client.lookup('npm', '@scope/a/b')).toEqual(unv('network'));
    expect(await client.lookup('pypi', '../etc')).toEqual(unv('network'));
    expect(hits).toHaveLength(0);
    expect(client.unverified()).toHaveLength(3);
  });

  it('offline returns unverified offline with no request', async () => {
    const { client } = make({ offline: true });
    expect(await client.lookup('npm', 'zod')).toEqual(unv('offline'));
    expect(hits).toHaveLength(0);
    expect(client.unverified()).toEqual([{ ecosystem: 'npm', name: 'zod', reason: 'offline' }]);
  });

  it('consults and populates the cache but never stores unverified', async () => {
    const store = new Map<string, LookupResult>();
    const cache = {
      get: vi.fn((k: string) => store.get(k)),
      set: vi.fn((k: string, r: LookupResult) => void store.set(k, r)),
    };
    store.set(`npm:${base}:cached`, {
      status: 'found',
      createdAt: new Date('2020-01-01T00:00:00Z'),
    });
    handler = (req, res) => {
      if (req.url === '/gone') res.writeHead(404).end();
      else if (req.url === '/flaky') res.writeHead(403).end();
      else json(res, { time: { created: '2020-01-01T00:00:00Z' } });
    };
    const { client } = make({ cache });
    expect(await client.lookup('npm', 'cached')).toEqual({
      status: 'found',
      createdAt: new Date('2020-01-01T00:00:00Z'),
    });
    expect(hits).toHaveLength(0);
    await client.lookup('npm', 'live');
    await client.lookup('npm', 'gone');
    await client.lookup('npm', 'flaky');
    expect(cache.set).toHaveBeenCalledTimes(2);
    expect(store.get(`npm:${base}:gone`)).toEqual({ status: 'not-found' });
    expect(store.has(`npm:${base}:flaky`)).toBe(false);
  });

  const memCache = (seed: Record<string, LookupResult>) => {
    const store = new Map<string, LookupResult>(Object.entries(seed));
    return {
      store,
      cache: {
        get: (k: string) => store.get(k),
        set: (k: string, r: LookupResult) => void store.set(k, r),
      },
    };
  };

  it('a HEAD-only cache entry (found/null) does not satisfy needCreatedAt: one GET', async () => {
    const { cache } = memCache({ [`npm:${base}:headonly`]: { status: 'found', createdAt: null } });
    handler = (_req, res) => json(res, { time: { created: '2020-01-01T00:00:00Z' } });
    const { client } = make({ cache, needCreatedAt: true });
    expect(await client.lookup('npm', 'headonly')).toEqual({
      status: 'found',
      createdAt: new Date('2020-01-01T00:00:00Z'),
    });
    expect(hits.map((h) => h.method)).toEqual(['GET']);
  });

  it('a found/null cache entry satisfies a lookup that does not need createdAt', async () => {
    const { cache } = memCache({ [`npm:${base}:headonly`]: { status: 'found', createdAt: null } });
    const { client } = make({ cache, needCreatedAt: false });
    expect(await client.lookup('npm', 'headonly')).toEqual({ status: 'found', createdAt: null });
    expect(hits).toHaveLength(0);
  });

  it('offline answers from the cache with no request', async () => {
    const { cache } = memCache({
      [`npm:${base}:warm`]: { status: 'found', createdAt: new Date('2021-01-01T00:00:00Z') },
      [`pypi:${base}:gone`]: { status: 'not-found' },
    });
    const { client } = make({ cache, offline: true });
    expect(await client.lookup('npm', 'warm')).toEqual({
      status: 'found',
      createdAt: new Date('2021-01-01T00:00:00Z'),
    });
    expect(await client.lookup('pypi', 'gone')).toEqual({ status: 'not-found' });
    expect(hits).toHaveLength(0);
  });

  it('offline with a cold cache is unverified offline with no request', async () => {
    const { cache } = memCache({});
    const { client } = make({ cache, offline: true });
    expect(await client.lookup('npm', 'cold')).toEqual(unv('offline'));
    expect(hits).toHaveLength(0);
  });

  it('a not-found cached against one base URL is a miss against another (M2)', async () => {
    const { cache } = memCache({});
    handler = (req, res) => {
      if (req.url?.startsWith('/mirror/')) json(res, { time: { created: '2020-01-01T00:00:00Z' } });
      else res.writeHead(404).end();
    };
    const a = make({ cache }).client;
    expect(await a.lookup('npm', 'pkg')).toEqual({ status: 'not-found' });
    const b = make({ cache, baseUrls: { npm: `${base}/mirror`, pypi: base } }).client;
    expect(await b.lookup('npm', 'pkg')).toEqual({
      status: 'found',
      createdAt: new Date('2020-01-01T00:00:00Z'),
    });
    expect(hits.map((h) => h.url)).toEqual(['/pkg', '/mirror/pkg']);
  });

  it('offline treats a HEAD-only entry as a miss when createdAt is needed', async () => {
    const { cache } = memCache({ [`npm:${base}:headonly`]: { status: 'found', createdAt: null } });
    const { client } = make({ cache, offline: true, needCreatedAt: true });
    expect(await client.lookup('npm', 'headonly')).toEqual(unv('offline'));
    expect(hits).toHaveLength(0);
  });
});

describe('body size cap', () => {
  it('body over maxBodyBytes gives too-large', async () => {
    handler = (_q, res) => json(res, { pad: 'x'.repeat(1000) });
    const { client } = make({ maxBodyBytes: 100 });
    expect(await client.lookup('npm', 'big')).toEqual(unv('too-large'));
    expect(hits).toHaveLength(1);
  });

  it('counts decompressed bytes, not the small compressed size or Content-Length', async () => {
    const gz = gzipSync(Buffer.from(JSON.stringify({ pad: 'a'.repeat(50000) })));
    handler = (_q, res) => {
      res.writeHead(200, { 'content-encoding': 'gzip', 'content-length': String(gz.length) });
      res.end(gz);
    };
    expect(gz.length).toBeLessThan(500);
    const { client } = make({ maxBodyBytes: 1000 });
    expect(await client.lookup('npm', 'bomb')).toEqual(unv('too-large'));
  });

  it('body within the cap is accepted', async () => {
    handler = (_q, res) => json(res, { time: { created: '2020-01-01T00:00:00Z' } });
    const { client } = make({ maxBodyBytes: 1000 });
    expect((await client.lookup('npm', 'ok')).status).toBe('found');
  });
});

describe('retries', () => {
  it('429 with Retry-After: 2 then 200 sleeps 2000', async () => {
    handler = (_q, res, n) => {
      if (n === 1) res.writeHead(429, { 'retry-after': '2' }).end();
      else json(res, {});
    };
    const { client, sleep } = make();
    expect((await client.lookup('npm', 'zod')).status).toBe('found');
    expect(sleep.mock.calls).toEqual([[2000]]);
  });

  it('Retry-After: 999 is capped at 30000', async () => {
    handler = (_q, res, n) => {
      if (n === 1) res.writeHead(429, { 'retry-after': '999' }).end();
      else json(res, {});
    };
    const { client, sleep } = make();
    await client.lookup('npm', 'zod');
    expect(sleep.mock.calls).toEqual([[30000]]);
  });

  it('honors retryAfterCapMs option', async () => {
    handler = (_q, res, n) => {
      if (n === 1) res.writeHead(429, { 'retry-after': '10' }).end();
      else json(res, {});
    };
    const { client, sleep } = make({ retryAfterCapMs: 1500 });
    await client.lookup('npm', 'zod');
    expect(sleep.mock.calls).toEqual([[1500]]);
  });

  it('accepts a Retry-After HTTP-date (clamped when far away, zero when past)', async () => {
    const mk = (date: string) => {
      handler = (_q, res, n) => {
        if (n === 1) res.writeHead(503, { 'retry-after': date }).end();
        else json(res, {});
      };
      hits = [];
      return make();
    };
    const far = mk(new Date(Date.now() + 3_600_000).toUTCString());
    await far.client.lookup('npm', 'a');
    expect(far.sleep.mock.calls).toEqual([[30000]]);
    const past = mk(new Date(Date.now() - 3_600_000).toUTCString());
    await past.client.lookup('npm', 'b');
    expect(past.sleep.mock.calls).toEqual([[0]]);
    const near = mk(new Date(Date.now() + 10_000).toUTCString());
    await near.client.lookup('npm', 'c');
    const ms = near.sleep.mock.calls[0]?.[0] ?? -1;
    expect(ms).toBeGreaterThan(7000);
    expect(ms).toBeLessThanOrEqual(10000);
  });

  it('an unparseable Retry-After falls back to backoff', async () => {
    handler = (_q, res, n) => {
      if (n === 1) res.writeHead(429, { 'retry-after': 'soon' }).end();
      else json(res, {});
    };
    const { client, sleep } = make();
    await client.lookup('npm', 'zod');
    expect(sleep.mock.calls).toEqual([[500]]);
  });

  it('429 three times gives rate-limited after 3 attempts', async () => {
    handler = (_q, res) => res.writeHead(429).end();
    const { client, sleep } = make();
    expect(await client.lookup('npm', 'zod')).toEqual(unv('rate-limited'));
    expect(hits).toHaveLength(3);
    expect(sleep.mock.calls).toEqual([[500], [1000]]);
  });

  it('500 then 200 gives found', async () => {
    handler = (_q, res, n) => {
      if (n === 1) res.writeHead(500).end();
      else json(res, {});
    };
    expect((await make().client.lookup('npm', 'zod')).status).toBe('found');
    expect(hits).toHaveLength(2);
  });

  it('500 three times gives server-error', async () => {
    handler = (_q, res) => res.writeHead(500).end();
    expect(await make().client.lookup('npm', 'zod')).toEqual(unv('server-error'));
    expect(hits).toHaveLength(3);
  });

  it('adds jitter of up to 250 ms from the injected random', async () => {
    handler = (_q, res) => res.writeHead(500).end();
    const { client, sleep } = make({ random: () => 0.5 });
    await client.lookup('npm', 'zod');
    expect(sleep.mock.calls).toEqual([[625], [1125]]);
  });

  it('retries a dropped connection and reports network when it keeps failing', async () => {
    handler = (req) => req.socket.destroy();
    const { client } = make();
    expect(await client.lookup('npm', 'zod')).toEqual(unv('network'));
    expect(hits).toHaveLength(3);
  });

  it('connection refused gives network', async () => {
    const dead = createServer();
    await new Promise<void>((r) => dead.listen(0, '127.0.0.1', r));
    const port = (dead.address() as AddressInfo).port;
    await new Promise<void>((r) => dead.close(() => r()));
    const { client } = make({ baseUrls: { npm: `http://127.0.0.1:${port}`, pypi: base } });
    expect(await client.lookup('npm', 'zod')).toEqual(unv('network'));
  });
});

describe('timeouts', () => {
  it('a response that never starts gives timeout', async () => {
    handler = () => undefined;
    const { client } = make({ timeoutMs: 100 });
    expect(await client.lookup('npm', 'zod')).toEqual(unv('timeout'));
    expect(hits).toHaveLength(3);
  });

  it('headers sent but body stalled still gives timeout', async () => {
    handler = (_q, res) => {
      res.writeHead(200, { 'content-type': 'application/json' });
      res.write('{"time":');
      res.flushHeaders();
    };
    const { client } = make({ timeoutMs: 150, maxAttempts: 1 });
    expect(await client.lookup('npm', 'zod')).toEqual(unv('timeout'));
  });
});

describe('circuit breaker', () => {
  it('after 5 consecutive network failures later lookups are offline with no hits', async () => {
    handler = (req) => req.socket.destroy();
    const { client } = make({ maxAttempts: 1 });
    for (let i = 0; i < 5; i++) {
      expect(await client.lookup('npm', `pkg-${i}`)).toEqual(unv('network'));
    }
    const before = hits.length;
    expect(await client.lookup('npm', 'later')).toEqual(unv('offline'));
    expect(await client.lookup('pypi', 'later')).toEqual(unv('offline'));
    expect(hits).toHaveLength(before);
  });

  it('timeouts count toward the breaker', async () => {
    handler = () => undefined;
    const { client } = make({ maxAttempts: 1, timeoutMs: 50, breakerThreshold: 2 });
    await client.lookup('npm', 'a');
    await client.lookup('npm', 'b');
    expect(await client.lookup('npm', 'c')).toEqual(unv('offline'));
  });

  it('a 404 resets the count', async () => {
    handler = (req, res) => {
      if (req.url?.startsWith('/bad')) req.socket.destroy();
      else res.writeHead(404).end();
    };
    const { client } = make({ maxAttempts: 1 });
    for (let i = 0; i < 4; i++) await client.lookup('npm', `bad${i}`);
    expect(await client.lookup('npm', 'gone')).toEqual({ status: 'not-found' });
    for (let i = 4; i < 8; i++)
      expect(await client.lookup('npm', `bad${i}`)).toEqual(unv('network'));
    expect(await client.lookup('npm', 'gone2')).toEqual({ status: 'not-found' });
  });

  it('rate-limit and server-error responses do not trip the breaker', async () => {
    handler = (req, res) => res.writeHead(req.url === '/fine' ? 404 : 500).end();
    const { client } = make({ maxAttempts: 1 });
    for (let i = 0; i < 8; i++) {
      expect(await client.lookup('npm', `err-${i}`)).toEqual(unv('server-error'));
    }
    expect(await client.lookup('npm', 'fine')).toEqual({ status: 'not-found' });
  });
});

describe('concurrency, memoization, unverified()', () => {
  it('300 distinct names never exceed 8 concurrent connections', async () => {
    let inflight = 0;
    let max = 0;
    handler = (_q, res) => {
      inflight++;
      max = Math.max(max, inflight);
      setTimeout(() => {
        inflight--;
        res.writeHead(404).end();
      }, 5);
    };
    const { client } = make();
    const names = Array.from({ length: 300 }, (_, i) => `pkg-${i}`);
    const results = await Promise.all(names.map((n) => client.lookup('npm', n)));
    expect(results.every((r) => r.status === 'not-found')).toBe(true);
    expect(max).toBeGreaterThan(1);
    expect(max).toBeLessThanOrEqual(8);
  });

  it('honors the concurrency option', async () => {
    let inflight = 0;
    let max = 0;
    handler = (_q, res) => {
      inflight++;
      max = Math.max(max, inflight);
      setTimeout(() => {
        inflight--;
        res.writeHead(404).end();
      }, 5);
    };
    const { client } = make({ concurrency: 2 });
    await Promise.all(Array.from({ length: 20 }, (_, i) => client.lookup('npm', `p${i}`)));
    expect(max).toBeLessThanOrEqual(2);
  });

  it('duplicate concurrent lookups hit the server once and share the result', async () => {
    handler = (_q, res) => setTimeout(() => json(res, {}), 20);
    const { client } = make();
    const rs = await Promise.all(Array.from({ length: 5 }, () => client.lookup('npm', 'zod')));
    expect(hits).toHaveLength(1);
    expect(new Set(rs.map((r) => JSON.stringify(r))).size).toBe(1);
  });

  it('results are memoized for the run, including failures', async () => {
    handler = (_q, res) => res.writeHead(500).end();
    const { client } = make({ maxAttempts: 1 });
    await client.lookup('npm', 'zod');
    await client.lookup('npm', 'zod');
    expect(hits).toHaveLength(1);
  });

  it('the same name in different ecosystems is looked up separately', async () => {
    const { client } = make();
    await client.lookup('npm', 'requests');
    await client.lookup('pypi', 'requests');
    expect(hits.map((h) => h.url)).toEqual(['/requests', '/pypi/requests/json']);
  });

  it('unverified() lists each failed name once in first-failure order, never not-found', async () => {
    handler = (req, res) => {
      if (req.url === '/gone') res.writeHead(404).end();
      else if (req.url === '/ok') json(res, {});
      else res.writeHead(500).end();
    };
    const { client } = make({ maxAttempts: 1 });
    await client.lookup('npm', 'b');
    await client.lookup('npm', 'gone');
    await client.lookup('npm', 'ok');
    await client.lookup('pypi', 'a');
    await client.lookup('npm', 'b');
    expect(client.unverified()).toEqual([
      { ecosystem: 'npm', name: 'b', reason: 'server-error' },
      { ecosystem: 'pypi', name: 'a', reason: 'server-error' },
    ]);
  });
});

describe('fix round 1', () => {
  it('any HTTP response resets the breaker (network x4, 500, network x4)', async () => {
    handler = (req, res) => {
      if (req.url === '/five') res.writeHead(500).end();
      else req.socket.destroy();
    };
    const { client } = make({ maxAttempts: 1 });
    for (let i = 0; i < 4; i++) await client.lookup('npm', `n${i}`);
    expect(await client.lookup('npm', 'five')).toEqual(unv('server-error'));
    for (let i = 4; i < 8; i++) expect(await client.lookup('npm', `n${i}`)).toEqual(unv('network'));
  });

  it('a mid-retry 500 resets the breaker too', async () => {
    handler = (req, res, n) => {
      if (req.url === '/mixed' && n % 2 === 0) res.writeHead(500).end();
      else req.socket.destroy();
    };
    const { client } = make({ maxAttempts: 2 });
    for (let i = 0; i < 4; i++) await client.lookup('npm', `n${i}`);
    await client.lookup('npm', 'mixed');
    for (let i = 4; i < 8; i++)
      expect((await client.lookup('npm', `n${i}`)).status).toBe('unverified');
    expect(await client.lookup('npm', 'last')).not.toEqual(unv('offline'));
  });

  it('throwing cache get/set still returns the server result', async () => {
    handler = (_q, res) => json(res, { time: { created: '2020-01-01T00:00:00Z' } });
    const cache = {
      get: () => {
        throw new Error('boom');
      },
      set: () => {
        throw new Error('boom');
      },
    };
    const { client } = make({ cache });
    expect(await client.lookup('npm', 'zod')).toEqual({
      status: 'found',
      createdAt: new Date('2020-01-01T00:00:00Z'),
    });
  });

  it('a throwing sleep gives unverified network, memoized and listed', async () => {
    handler = (_q, res) => res.writeHead(500).end();
    const { client } = make({
      sleep: () => {
        throw new Error('sleep broke');
      },
    });
    expect(await client.lookup('npm', 'zod')).toEqual(unv('network'));
    const hitsAfterFirst = hits.length;
    expect(await client.lookup('npm', 'zod')).toEqual(unv('network'));
    expect(hits).toHaveLength(hitsAfterFirst);
    expect(client.unverified()).toEqual([{ ecosystem: 'npm', name: 'zod', reason: 'network' }]);
  });

  it('a redirect is never followed and gives server-error with no retry', async () => {
    handler = (req, res) => {
      if (req.url === '/moved') res.writeHead(302, { location: '/target' }).end();
      else res.writeHead(404).end();
    };
    const { client, sleep } = make();
    expect(await client.lookup('npm', 'moved')).toEqual(unv('server-error'));
    expect(hits.map((h) => h.url)).toEqual(['/moved']);
    expect(sleep).not.toHaveBeenCalled();
  });

  it('40 concurrent lookups against a dead port give only network or offline', async () => {
    const dead = createServer();
    await new Promise<void>((r) => dead.listen(0, '127.0.0.1', r));
    const port = (dead.address() as AddressInfo).port;
    await new Promise<void>((r) => dead.close(() => r()));
    const url = `http://127.0.0.1:${port}`;
    const { client } = make({ baseUrls: { npm: url, pypi: url }, maxAttempts: 1, concurrency: 4 });
    const results = await Promise.all(
      Array.from({ length: 40 }, (_, i) => client.lookup('npm', `dead-${i}`)),
    );
    for (const r of results) {
      expect(r.status).toBe('unverified');
      expect(['network', 'offline']).toContain((r as { reason: string }).reason);
    }
    const networkCount = results.filter(
      (r) => (r as { reason: string }).reason === 'network',
    ).length;
    expect(networkCount).toBeGreaterThanOrEqual(5);
    expect(
      results.filter((r) => (r as { reason: string }).reason === 'offline').length,
    ).toBeGreaterThan(0);
    expect(await client.lookup('npm', 'after')).toEqual(unv('offline'));
  });
});
