import { execFile } from 'node:child_process';
import { mkdtemp, readFile, readdir, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { materializeFixture } from '../../scripts/materialize-fixture.mjs';
import type { FakeRegistry } from './fake-registry.js';

const CLI = fileURLToPath(new URL('../../dist/cli.js', import.meta.url));

const WINDOWS_ENV = [
  'SystemRoot',
  'WINDIR',
  'TEMP',
  'TMP',
  'USERPROFILE',
  'APPDATA',
  'LOCALAPPDATA',
];

export interface CliResult {
  code: number;
  stdout: string;
  stderr: string;
}

export interface Sandbox {
  dir: string;
  repo: string;
  cache: string;
  sarif: string;
  secrets: string[];
  cleanup: () => Promise<void>;
}

/** A temp dir holding a materialized fixture copy (or an empty repo dir), a cache dir and a SARIF path. */
export async function makeSandbox(fixture?: string): Promise<Sandbox> {
  const dir = await mkdtemp(join(tmpdir(), 'shiphound-e2e-'));
  const repo = join(dir, 'repo');
  const secrets = fixture ? (await materializeFixture(fixture, repo)).secrets : [];
  return {
    dir,
    repo,
    cache: join(dir, 'cache'),
    sarif: join(dir, 'out.sarif'),
    secrets,
    cleanup: () => rm(dir, { recursive: true, force: true }),
  };
}

export function runCli(
  args: string[],
  opts: { cache: string; registry: FakeRegistry },
): Promise<CliResult> {
  // never let an e2e run reach the real npm/PyPI
  if (!opts.registry) throw new Error('runCli requires a fake registry');
  // Windows child processes need these to start; absent (undefined) elsewhere.
  const passthrough: NodeJS.ProcessEnv = {};
  for (const name of WINDOWS_ENV) {
    const value = process.env[name];
    if (value !== undefined) passthrough[name] = value;
  }
  const env: NodeJS.ProcessEnv = {
    ...passthrough,
    PATH: process.env['PATH'],
    HOME: process.env['HOME'],
    NO_COLOR: '1',
    SHIPHOUND_CACHE_DIR: opts.cache,
    SHIPHOUND_NPM_URL: opts.registry.npmUrl,
    SHIPHOUND_PYPI_URL: opts.registry.pypiUrl,
  };
  return new Promise((resolve) => {
    execFile(process.execPath, [CLI, ...args], { env, encoding: 'utf8' }, (err, stdout, stderr) => {
      const code = err ? (typeof err.code === 'number' ? err.code : 2) : 0;
      resolve({ code, stdout, stderr });
    });
  });
}

export interface SarifResult {
  ruleId: string;
  locations: {
    physicalLocation: { artifactLocation: { uri: string }; region: { startLine: number } };
  }[];
}

export async function readSarif(path: string): Promise<{ text: string; results: SarifResult[] }> {
  const text = await readFile(path, 'utf8');
  const log = JSON.parse(text) as { runs: { results: SarifResult[] }[] };
  return { text, results: log.runs[0]?.results ?? [] };
}

export interface Expected {
  ruleId: string;
  file: string;
  line: number;
}

export function toExpected(results: SarifResult[]): Expected[] {
  return results.map((r) => ({
    ruleId: r.ruleId,
    file: r.locations[0]?.physicalLocation.artifactLocation.uri ?? '',
    line: r.locations[0]?.physicalLocation.region.startLine ?? 0,
  }));
}

export const compareExpected = (a: Expected, b: Expected): number =>
  a.file.localeCompare(b.file) || a.line - b.line || a.ruleId.localeCompare(b.ruleId);

/** Text of every file under dir (empty when dir does not exist). */
export async function readTree(dir: string): Promise<string[]> {
  let entries;
  try {
    entries = await readdir(dir, { recursive: true, withFileTypes: true });
  } catch {
    return [];
  }
  const out: string[] = [];
  for (const e of entries) {
    if (e.isFile()) out.push(await readFile(join(e.parentPath, e.name), 'utf8'));
  }
  return out;
}
