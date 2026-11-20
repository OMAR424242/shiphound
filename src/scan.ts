import { mkdir, stat, writeFile } from 'node:fs/promises';
import { dirname, resolve } from 'node:path';
import { loadConfig } from './core/config.js';
import { compareFindings, runRules } from './core/engine.js';
import { countBlocking, exitCode } from './core/exit.js';
import { REPO_URL, VERSION } from './core/meta.js';
import { buildModel } from './core/model.js';
import { scanRepo } from './core/scanner.js';
import type { Severity } from './core/types.js';
import { createFileCache, defaultCacheDir } from './registry/cache.js';
import { createRegistryClient } from './registry/client.js';
import type { RegistryClient } from './registry/types.js';
import { renderSarif } from './reporters/sarif.js';
import type { ScanReport } from './reporters/terminal.js';
import { allRules } from './rules/index.js';

export interface ScanOptions {
  root: string;
  configPath?: string;
  failOn?: Severity;
  sarifFile?: string;
  offline: boolean;
  strictNetwork: boolean;
}

export interface ScanOutcome {
  exitCode: 0 | 1;
  failOn: Severity;
  blocking: number;
  report: ScanReport;
  sarif?: object;
}

export class UsageError extends Error {
  override name = 'UsageError';
}

/** The SARIF file could not be written; carries the finished outcome so the report is not lost. */
export class SarifWriteError extends Error {
  override name = 'SarifWriteError';
  constructor(
    readonly outcome: ScanOutcome,
    readonly target: string,
    readonly code: string,
  ) {
    super(`cannot write SARIF file ${target} (${code})`);
  }
}

export interface ScanDeps {
  registry?: RegistryClient;
  env?: NodeJS.ProcessEnv;
}

async function assertDirectory(root: string): Promise<void> {
  let isDir = false;
  try {
    isDir = (await stat(root)).isDirectory();
  } catch {
    throw new UsageError(`Path does not exist: ${root}`);
  }
  if (!isDir) throw new UsageError(`Path is not a directory: ${root}`);
}

export async function runScan(opts: ScanOptions, deps: ScanDeps = {}): Promise<ScanOutcome> {
  const env = deps.env ?? process.env;
  const root = resolve(opts.root);
  await assertDirectory(root);

  const config = await loadConfig({
    root,
    ...(opts.configPath !== undefined && { configPath: opts.configPath }),
    ...(opts.failOn !== undefined && { failOn: opts.failOn }),
  });
  const { files, diagnostics: scanDiagnostics } = await scanRepo(root, config);
  const { model, diagnostics: modelDiagnostics } = await buildModel(files, config, root);

  const npm = env['SHIPHOUND_NPM_URL'];
  const pypi = env['SHIPHOUND_PYPI_URL'];
  const registry =
    deps.registry ??
    createRegistryClient({
      offline: opts.offline,
      needCreatedAt: config.rules['deps/recently-published']?.enabled !== false,
      cache: createFileCache(env['SHIPHOUND_CACHE_DIR'] || defaultCacheDir(env)),
      baseUrls: {
        npm: npm || 'https://registry.npmjs.org',
        pypi: pypi || 'https://pypi.org',
      },
    });

  const ruleFindings = await runRules(allRules, model, { config, registry });
  const findings = [...scanDiagnostics, ...modelDiagnostics, ...ruleFindings].sort(compareFindings);

  const configNotes: string[] = [];
  for (const [id, rule] of Object.entries(config.rules)) {
    if (rule.enabled === false) configNotes.push(`Rule ${id} is disabled`);
    if (rule.severity !== undefined)
      configNotes.push(`Rule ${id} severity set to ${rule.severity}`);
  }
  configNotes.sort();

  const report: ScanReport = {
    findings,
    unverified: registry.unverified(),
    filesScanned: files.length,
    configNotes,
  };
  const code = exitCode(findings, { failOn: config.failOn, strictNetwork: opts.strictNetwork });

  const gate = { failOn: config.failOn, strictNetwork: opts.strictNetwork };
  const outcome: ScanOutcome = {
    exitCode: code,
    failOn: config.failOn,
    blocking: countBlocking(findings, gate),
    report,
  };
  if (opts.sarifFile !== undefined) {
    const sarif = renderSarif(report, allRules, { repoUrl: REPO_URL, version: VERSION });
    const target = resolve(process.cwd(), opts.sarifFile);
    outcome.sarif = sarif;
    try {
      await mkdir(dirname(target), { recursive: true });
      await writeFile(target, JSON.stringify(sarif, null, 2) + '\n');
    } catch (err) {
      const code = (err as NodeJS.ErrnoException).code;
      throw new SarifWriteError(outcome, target, typeof code === 'string' ? code : 'UNKNOWN');
    }
  }
  return outcome;
}
