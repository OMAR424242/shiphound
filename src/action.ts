import { appendFileSync, realpathSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { ConfigError, loadConfig } from './core/config.js';
import { sanitize } from './core/sanitize.js';
import { severityRank } from './core/exit.js';
import type { Severity } from './core/types.js';
import { renderSummary } from './reporters/summary.js';
import {
  runScan,
  SarifWriteError,
  UsageError,
  type ScanOptions,
  type ScanOutcome,
} from './scan.js';
import type { RegistryClient } from './registry/types.js';

const SEVERITIES: readonly string[] = ['critical', 'high', 'medium', 'low'];

export interface ActionInputs {
  failOn?: Severity;
  config?: string;
  sarifFile: string;
  offline: boolean;
  strictNetwork: boolean;
}

function input(env: NodeJS.ProcessEnv, name: string): string | undefined {
  const raw = env[`INPUT_${name.toUpperCase()}`]?.trim();
  return raw === undefined || raw === '' ? undefined : raw;
}

function bool(env: NodeJS.ProcessEnv, name: string): boolean {
  const raw = input(env, name);
  if (raw === undefined || raw === 'false') return false;
  if (raw === 'true') return true;
  throw new UsageError(`Invalid ${name} input '${raw}' (use true or false)`);
}

export function readInputs(env: NodeJS.ProcessEnv): ActionInputs {
  const failOn = input(env, 'fail-on');
  if (failOn !== undefined && !SEVERITIES.includes(failOn)) {
    throw new UsageError(`Invalid fail-on input '${failOn}' (use ${SEVERITIES.join(', ')})`);
  }
  const config = input(env, 'config');
  return {
    sarifFile: input(env, 'sarif-file') ?? 'shiphound.sarif',
    offline: bool(env, 'offline'),
    strictNetwork: bool(env, 'strict-network'),
    ...(failOn !== undefined && { failOn: failOn as Severity }),
    ...(config !== undefined && { config }),
  };
}

export function writeOutputs(
  file: string | undefined,
  o: { sarifFile: string; findingsCount: number },
): void {
  if (file === undefined || file === '') return;
  // sanitize strips newlines, so the value cannot smuggle an extra key
  appendFileSync(
    file,
    `sarif-file=${sanitize(o.sarifFile, 1000)}\nfindings-count=${o.findingsCount}\n`,
  );
}

/** GitHub workflow-command data encoding, applied after sanitize(). */
export function escapeCommandData(text: string): string {
  return sanitize(text).replace(/%/g, '%25').replace(/\r/g, '%0D').replace(/\n/g, '%0A');
}

export interface ActionIo {
  stdout: (text: string) => void;
  registry?: RegistryClient | undefined;
  run?: (opts: ScanOptions) => Promise<ScanOutcome>;
}

function countBlocking(outcome: ScanOutcome, failOn: Severity, strictNetwork: boolean): number {
  const threshold = severityRank(failOn);
  let n = 0;
  for (const f of outcome.report.findings) {
    if (f.ruleId === 'rule-error') n += 1;
    else if (f.ruleId === 'lookup-unverified') {
      if (strictNetwork) n += 1;
    } else if (f.diagnostic !== true && severityRank(f.severity) >= threshold) n += 1;
  }
  return n;
}

function emit(report: ScanOutcome['report'], env: NodeJS.ProcessEnv, sarifFile: string): void {
  const summaryFile = env['GITHUB_STEP_SUMMARY'];
  if (summaryFile) appendFileSync(summaryFile, renderSummary(report));
  const findingsCount = report.findings.filter((f) => f.diagnostic !== true).length;
  writeOutputs(env['GITHUB_OUTPUT'], { sarifFile, findingsCount });
}

export async function runAction(env: NodeJS.ProcessEnv, io: ActionIo): Promise<number> {
  try {
    const inputs = readInputs(env);
    const workspace = env['GITHUB_WORKSPACE'];
    if (!workspace) throw new UsageError('GITHUB_WORKSPACE is not set');
    const opts: ScanOptions = {
      root: workspace,
      sarifFile: inputs.sarifFile,
      offline: inputs.offline,
      strictNetwork: inputs.strictNetwork,
      ...(inputs.config !== undefined && { configPath: inputs.config }),
      ...(inputs.failOn !== undefined && { failOn: inputs.failOn }),
    };
    let outcome: ScanOutcome;
    try {
      outcome = io.run
        ? await io.run(opts)
        : await runScan(opts, { env, ...(io.registry && { registry: io.registry }) });
    } catch (err) {
      if (err instanceof SarifWriteError) {
        emit(err.outcome.report, env, inputs.sarifFile);
        io.stdout(
          `::error::shiphound could not write the SARIF file (${escapeCommandData(err.code)})\n`,
        );
        return 2;
      }
      throw err;
    }
    emit(outcome.report, env, inputs.sarifFile);
    if (outcome.exitCode === 0) return 0;
    const failOn =
      inputs.failOn ??
      (await loadConfig({
        root: workspace,
        ...(inputs.config !== undefined && { configPath: inputs.config }),
      }).then(
        (c) => c.failOn,
        () => 'high' as Severity,
      ));
    const n = countBlocking(outcome, failOn, inputs.strictNetwork);
    io.stdout(`::error::shiphound found ${n} finding(s) at or above ${failOn}\n`);
    return 1;
  } catch (err) {
    if (err instanceof UsageError || err instanceof ConfigError) {
      io.stdout(`::error::shiphound: ${escapeCommandData(err.message)}\n`);
    } else {
      io.stdout('::error::shiphound: unexpected error\n');
    }
    return 2;
  }
}

function isEntrypoint(): boolean {
  const entry = process.argv[1];
  if (entry === undefined) return false;
  try {
    return realpathSync(entry) === realpathSync(fileURLToPath(import.meta.url));
  } catch {
    return false;
  }
}

if (isEntrypoint()) {
  process.exitCode = await runAction(process.env, {
    stdout: (t) => void process.stdout.write(t),
  });
}
