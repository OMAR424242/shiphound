import { createServer } from 'node:http';
import type { Server } from 'node:http';
import type { AddressInfo } from 'node:net';

/** Names with special behaviour; every other package was "created" in 2020. */
export const MISSING_NPM = 'shiphound-missing-pkg';
export const NEW_NPM = 'shiphound-new-pkg';
export const MISSING_PYPI = 'shiphound-missing-py';
export const NEW_PYPI = 'shiphound-fresh-py';
const MISSING_SCOPE = '@acme/'; // 404s, so only an allowPackages glob keeps it from being flagged

const OLD = '2020-03-01T00:00:00.000Z';
const DAY_MS = 86_400_000;

export interface FakeRegistry {
  npmUrl: string;
  pypiUrl: string;
  /** Every request seen, as `METHOD path`. */
  requests: string[];
  close: () => Promise<void>;
}

const yesterday = (): string => new Date(Date.now() - DAY_MS).toISOString();

function json(
  res: import('node:http').ServerResponse,
  status: number,
  body: unknown,
  head: boolean,
): void {
  res.writeHead(status, { 'content-type': 'application/json' });
  res.end(head ? undefined : JSON.stringify(body));
}

/** Serves npm packuments (GET and HEAD) and PyPI `/pypi/<name>/json` on an ephemeral port. */
export async function startFakeRegistry(): Promise<FakeRegistry> {
  const requests: string[] = [];
  const server: Server = createServer((req, res) => {
    const method = req.method ?? 'GET';
    const head = method === 'HEAD';
    const path = (req.url ?? '/').split('?')[0] ?? '/';
    requests.push(`${method} ${path}`);

    const pypi = /^\/pypi\/([^/]+)\/json$/.exec(path);
    if (pypi) {
      const name = decodeURIComponent(pypi[1] ?? '');
      if (name === MISSING_PYPI) return json(res, 404, { message: 'Not Found' }, head);
      const uploaded = name === NEW_PYPI ? yesterday() : OLD;
      return json(
        res,
        200,
        { info: { name }, releases: { '1.0.0': [{ upload_time_iso_8601: uploaded }] } },
        head,
      );
    }

    const name = decodeURIComponent(path.slice(1));
    if (name === '' || name === MISSING_NPM || name.startsWith(MISSING_SCOPE)) {
      return json(res, 404, { error: 'Not found' }, head);
    }
    const created = name === NEW_NPM ? yesterday() : OLD;
    return json(res, 200, { name, time: { created } }, head);
  });

  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  return {
    npmUrl: base,
    pypiUrl: base,
    requests,
    close: () =>
      new Promise<void>((resolve, reject) => {
        server.closeAllConnections();
        server.close((err) => (err ? reject(err) : resolve()));
      }),
  };
}
