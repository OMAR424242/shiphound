import { realpathSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { parseArgs } from 'node:util';
import { ConfigError } from './core/config.js';
import { VERSION } from './core/meta.js';
import { sanitize } from './core/sanitize.js';
import type { Severity } from './core/types.js';
import type { RegistryClient } from './registry/types.js';
import { renderTerminal } from './reporters/terminal.js';
import {
  runScan,
  SarifWriteError,
  UsageError,
  type ScanOptions,
  type ScanOutcome,
} from './scan.js';

const SEVERITIES: readonly string[] = ['critical', 'high', 'medium', 'low'];

export const HELP = `shiphound ${VERSION}
Scan a repo for Supabase misconfigurations and suspicious npm/PyPI dependencies.

Usage:
  shiphound scan [path] [options]

Options:
  --config <file>       Config file, resolved relative to the scanned path
                        (default: shiphound.config.json in the scanned path)
  --fail-on <severity>  Exit 1 at or above critical | high | medium | low (default: high)
  --sarif-file <file>   Also write a SARIF 2.1.0 report to this file
  --offline             Skip registry lookups (no network)
  --strict-network      Exit 1 when a package could not be verified
  --no-color            Disable colored output (NO_COLOR is also honored)
  --help                Show this help
  --version             Print the version

Exit codes: 0 no blocking findings, 1 findings at or above the threshold, 2 usage or config error.
`;

export type CliOptions = ScanOptions & { color: boolean };

export function parseCliArgs(
  argv: string[],
  env: NodeJS.ProcessEnv = process.env,
  isTTY: boolean = process.stdout.isTTY === true,
): { command: 'scan' | 'help' | 'version'; options: CliOptions } {
  let parsed;
  try {
    parsed = parseArgs({
      args: argv,
      allowPositionals: true,
      strict: true,
      options: {
        config: { type: 'string' },
        'fail-on': { type: 'string' },
        'sarif-file': { type: 'string' },
        offline: { type: 'boolean' },
        'strict-network': { type: 'boolean' },
        'no-color': { type: 'boolean' },
        help: { type: 'boolean' },
        version: { type: 'boolean' },
      },
    });
  } catch (err) {
    throw new UsageError((err as Error).message);
  }
  const { values, positionals } = parsed;
  const failOn = values['fail-on'];
  if (failOn !== undefined && !SEVERITIES.includes(failOn)) {
    throw new UsageError(`Invalid --fail-on value '${failOn}' (use ${SEVERITIES.join(', ')})`);
  }
  const [command, ...rest] = positionals;
  if (command !== undefined && command !== 'scan') {
    throw new UsageError(`Unknown command '${command}'`);
  }
  if (rest.length > 1) throw new UsageError('Only one path may be given');

  const options: CliOptions = {
    root: rest[0] ?? '.',
    offline: values.offline === true,
    strictNetwork: values['strict-network'] === true,
    color: values['no-color'] !== true && !env['NO_COLOR'] && isTTY,
    ...(values.config !== undefined && { configPath: values.config }),
    ...(failOn !== undefined && { failOn: failOn as Severity }),
    ...(values['sarif-file'] !== undefined && { sarifFile: values['sarif-file'] }),
  };
  const wanted = values.help ? 'help' : values.version ? 'version' : command;
  return { command: wanted ?? 'help', options };
}

export interface CliIo {
  stdout: (text: string) => void;
  stderr: (text: string) => void;
  isTTY: boolean;
  /** Test hooks. */
  registry?: RegistryClient | undefined;
  run?: (opts: ScanOptions) => Promise<ScanOutcome>;
}

export async function main(argv: string[], env: NodeJS.ProcessEnv, io: CliIo): Promise<number> {
  try {
    const { command, options } = parseCliArgs(argv, env, io.isTTY);
    if (command === 'help') {
      io.stdout(HELP);
      return 0;
    }
    if (command === 'version') {
      io.stdout(`${VERSION}\n`);
      return 0;
    }
    const outcome = io.run
      ? await io.run(options)
      : await runScan(options, { env, ...(io.registry && { registry: io.registry }) });
    io.stdout(renderTerminal(outcome.report, { color: options.color }) + '\n');
    return outcome.exitCode;
  } catch (err) {
    if (err instanceof SarifWriteError) {
      const color = !env['NO_COLOR'] && io.isTTY && !argv.includes('--no-color');
      io.stdout(renderTerminal(err.outcome.report, { color }) + '\n');
      io.stderr(`shiphound: ${sanitize(err.message, 1000)}\n`);
      return 2;
    }
    if (err instanceof UsageError || err instanceof ConfigError) {
      io.stderr(`shiphound: ${sanitize(err.message, 1000)}\n`);
    } else {
      io.stderr('shiphound: unexpected error\n');
      if (env['SHIPHOUND_DEBUG'] === '1') {
        io.stderr(`${err instanceof Error ? (err.stack ?? err.message) : String(err)}\n`);
      }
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
  process.exitCode = await main(process.argv.slice(2), process.env, {
    stdout: (t) => void process.stdout.write(t),
    stderr: (t) => void process.stderr.write(t),
    isTTY: process.stdout.isTTY === true,
  });
}
