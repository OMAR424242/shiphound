import { readFile } from 'node:fs/promises';
import { resolve } from 'node:path';
import { z } from 'zod';
import { allRules } from '../rules/index.js';
import type { Severity } from './types.js';

export interface Config {
  failOn: Severity;
  minPackageAgeDays: number;
  exposedSchemas: string[];
  ignore: string[];
  clientGlobs: string[];
  serverGlobs: string[];
  /** Entries may be globs (`@acme/*`); matching is done by the consumer. */
  allowPackages: string[];
  rules: Record<string, { enabled?: boolean; severity?: Severity }>;
}

export class ConfigError extends Error {
  override name = 'ConfigError';
}

export const CONFIG_FILE_NAME = 'shiphound.config.json';

const ruleIds: readonly string[] = allRules.map((r) => r.id);

const severity = z.enum(['critical', 'high', 'medium', 'low']);
const globs = z.array(z.string());
const nonEmptyGlobs = z.array(z.string().min(1));

/** Shape of `shiphound.config.json`: every key optional, unknown keys rejected. */
export const configFileSchema = z.strictObject({
  $schema: z.string().optional().describe('Path or URL of the JSON Schema; ignored.'),
  failOn: severity.optional().describe('Lowest severity that makes the scan fail.'),
  minPackageAgeDays: z
    .number()
    .int()
    .min(0)
    .optional()
    .describe('Packages published more recently than this many days are flagged.'),
  exposedSchemas: globs.optional().describe('Postgres schemas exposed through the API.'),
  ignore: nonEmptyGlobs.optional().describe('Glob patterns of paths to skip.'),
  clientGlobs: nonEmptyGlobs.optional().describe('Glob patterns of files treated as client code.'),
  serverGlobs: nonEmptyGlobs.optional().describe('Glob patterns of files treated as server code.'),
  allowPackages: nonEmptyGlobs
    .optional()
    .describe('Package names or globs exempt from package checks.'),
  rules: z
    .partialRecord(
      z.enum(ruleIds),
      z.strictObject({
        enabled: z.boolean().optional(),
        severity: severity.optional(),
      }),
    )
    .optional()
    .describe('Per-rule overrides keyed by rule id.'),
});

export function configJsonSchema(): Record<string, unknown> {
  return {
    ...z.toJSONSchema(configFileSchema),
    title: 'shiphound configuration',
    description: 'Configuration file for the shiphound scanner (shiphound.config.json).',
  };
}

export const DEFAULT_SERVER_GLOBS: readonly string[] = [
  '**/app/**/route.{ts,js}',
  '**/pages/api/**',
  'supabase/functions/**',
  '**/*.server.{ts,js}',
  'server/**',
  '**/middleware.{ts,js}',
];

function defaults(): Config {
  return {
    failOn: 'high',
    minPackageAgeDays: 14,
    exposedSchemas: ['public'],
    ignore: [],
    clientGlobs: [],
    serverGlobs: [...DEFAULT_SERVER_GLOBS],
    allowPackages: [],
    rules: {},
  };
}

/** Levenshtein distance; inputs are short ids, so the full table is fine. */
function editDistance(a: string, b: string): number {
  let prev = Array.from({ length: b.length + 1 }, (_, j) => j);
  for (let i = 1; i <= a.length; i++) {
    const row = [i];
    for (let j = 1; j <= b.length; j++) {
      const substitution = prev[j - 1]! + (a[i - 1] === b[j - 1] ? 0 : 1);
      row.push(Math.min(prev[j]! + 1, row[j - 1]! + 1, substitution));
    }
    prev = row;
  }
  return prev[b.length]!;
}

const MAX_TYPO_DISTANCE = 3;
const MAX_ID_LENGTH = 100; // the config is untrusted: never compare or echo a huge key

function unknownRule(key: string): string {
  const id = key.length > MAX_ID_LENGTH ? `${key.slice(0, MAX_ID_LENGTH)}...` : key;
  const [closest] = ruleIds
    .map((known) => ({ known, distance: editDistance(id, known) }))
    .sort((a, b) => a.distance - b.distance);
  return closest && closest.distance <= MAX_TYPO_DISTANCE
    ? `unknown rule "${id}" (did you mean "${closest.known}"?)`
    : `unknown rule "${id}" (valid rules: ${ruleIds.join(', ')})`;
}

function formatIssues(error: z.ZodError): string {
  return error.issues
    .map((issue) => {
      const base = issue.path.map(String).join('.');
      if (issue.code === 'unrecognized_keys') {
        if (base === 'rules') return issue.keys.map(unknownRule).join('; ');
        return issue.keys.map((k) => `unknown key "${base ? `${base}.${k}` : k}"`).join(', ');
      }
      return `${base || '(root)'}: ${issue.message}`;
    })
    .join('; ');
}

export async function loadConfig(opts: {
  root: string;
  configPath?: string;
  failOn?: Severity;
}): Promise<Config> {
  const explicit = opts.configPath !== undefined;
  const file = resolve(opts.root, opts.configPath ?? CONFIG_FILE_NAME);
  const config = defaults();

  let text: string | undefined;
  try {
    text = await readFile(file, 'utf8');
  } catch (err) {
    const code = (err as NodeJS.ErrnoException).code;
    if (code === 'ENOENT' && !explicit) text = undefined;
    else if (code === 'ENOENT') throw new ConfigError(`Config file not found: ${file}`);
    else throw new ConfigError(`Cannot read config file ${file}: ${(err as Error).message}`);
  }

  if (text !== undefined) {
    let raw: unknown;
    try {
      raw = JSON.parse(text);
    } catch {
      // the parser's message can echo file content, so it is deliberately not included
      throw new ConfigError(`invalid JSON in ${file}`);
    }
    const parsed = configFileSchema.safeParse(raw);
    if (!parsed.success) {
      throw new ConfigError(`Invalid config ${file}: ${formatIssues(parsed.error)}`);
    }
    for (const [key, value] of Object.entries(parsed.data)) {
      if (key !== '$schema' && value !== undefined)
        (config as unknown as Record<string, unknown>)[key] = value;
    }
  }

  if (opts.failOn !== undefined) config.failOn = opts.failOn;
  return config;
}
