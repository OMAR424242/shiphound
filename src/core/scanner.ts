import { execFile } from 'node:child_process';
import { lstat, readFile } from 'node:fs/promises';
import { basename, join, posix, resolve } from 'node:path';
import { promisify } from 'node:util';
import fg from 'fast-glob';
import ignore from 'ignore';
import type { Config } from './config.js';
import { fingerprint } from './fingerprint.js';
import type { FileKind, Finding, ScannedFile } from './types.js';

export interface ScanResult {
  files: ScannedFile[];
  diagnostics: Finding[];
}

export interface ScanLimits {
  maxFiles?: number;
  maxBytes?: number;
}

const MAX_FILES = 20000;
const MAX_BYTES = 1024 * 1024;
const BINARY_SNIFF_BYTES = 8192;
const CONCURRENCY = 32;

const LOCKFILES = ['package-lock.json', 'pnpm-lock.yaml', 'yarn.lock', 'poetry.lock', 'bun.lockb'];
const ALWAYS_IGNORED = [
  '**/node_modules/**',
  '**/.git/**',
  '**/.git',
  ...LOCKFILES.map((l) => `**/${l}`),
];
const SOURCE_EXT = new Set(['ts', 'tsx', 'js', 'jsx', 'mjs', 'cjs', 'vue', 'svelte', 'astro']);

const execFileAsync = promisify(execFile);

/**
 * The scanned repo is untrusted: never let its config run commands (core.fsmonitor), never
 * discover a committed gitdir-shaped directory as a repo, and never inherit git state from
 * the parent environment.
 */
const GIT_SAFE_ARGS = ['-c', 'core.fsmonitor=false', '-c', 'safe.bareRepository=explicit'];
const GIT_ENV_DROP = new Set([
  'GIT_DIR',
  'GIT_WORK_TREE',
  'GIT_INDEX_FILE',
  'GIT_CONFIG_PARAMETERS',
  'GIT_CONFIG_COUNT',
]);

function gitEnv(): NodeJS.ProcessEnv {
  const env: NodeJS.ProcessEnv = {};
  for (const [k, v] of Object.entries(process.env)) {
    const key = k.toUpperCase();
    if (GIT_ENV_DROP.has(key) || /^GIT_CONFIG_(KEY|VALUE)_\d+$/.test(key)) continue;
    env[k] = v;
  }
  return env;
}

function git(args: string[], cwd: string): Promise<{ stdout: string }> {
  return execFileAsync('git', [...GIT_SAFE_ARGS, ...args], {
    cwd,
    env: gitEnv(),
    maxBuffer: 256 * 1024 * 1024,
  });
}

function classify(path: string): FileKind {
  const name = basename(path);
  if (name === '.env' || name.startsWith('.env.')) return 'env';
  if (name === '.npmrc') return 'npmrc';
  if (name === 'package.json' || name === 'pyproject.toml' || /^requirements.*\.txt$/.test(name))
    return 'manifest';
  if (path === 'supabase/config.toml') return 'toml';
  const dot = name.lastIndexOf('.');
  const ext = dot > 0 ? name.slice(dot + 1).toLowerCase() : '';
  if (ext === 'sql') return 'sql';
  if (SOURCE_EXT.has(ext)) return 'source';
  return 'text';
}

function diag(file: string, message: string, key: string): Finding {
  return {
    ruleId: 'parse-error',
    severity: 'medium',
    message,
    file,
    line: 1,
    fingerprint: fingerprint('parse-error', file, key),
    diagnostic: true,
  };
}

/** Paths git does not ignore (tracked or untracked-but-not-ignored), or undefined outside a work tree. */
async function gitVisiblePaths(root: string): Promise<Set<string> | undefined> {
  try {
    const inside = await git(['rev-parse', '--is-inside-work-tree'], root);
    if (inside.stdout.trim() !== 'true') return undefined;
    const list = await git(['ls-files', '-z', '--cached', '--others', '--exclude-standard'], root);
    return new Set(list.stdout.split('\0').filter((p) => p !== ''));
  } catch {
    return undefined;
  }
}

/** Fallback: root and nested .gitignore files applied with the `ignore` package. */
async function buildGitignoreMatcher(root: string): Promise<(path: string) => boolean> {
  const gitignores = (
    await fg('**/.gitignore', {
      cwd: root,
      dot: true,
      onlyFiles: true,
      followSymbolicLinks: false,
      ignore: ['**/node_modules/**', '**/.git/**'],
    })
  ).sort();
  const matchers: { dir: string; ig: ReturnType<typeof ignore> }[] = [];
  for (const rel of gitignores) {
    try {
      const text = await readFile(join(root, rel), 'utf8');
      const dir = posix.dirname(rel);
      matchers.push({ dir: dir === '.' ? '' : dir, ig: ignore().add(text) });
    } catch {
      // unreadable .gitignore: treat as absent
    }
  }
  return (path) =>
    matchers.some(({ dir, ig }) => {
      if (dir === '') return ig.ignores(path);
      if (!path.startsWith(`${dir}/`)) return false;
      return ig.ignores(path.slice(dir.length + 1));
    });
}

type Outcome = { file: ScannedFile } | { diagnostic: Finding } | undefined;

export async function scanRepo(
  root: string,
  config: Config,
  limits: ScanLimits = {},
): Promise<ScanResult> {
  const maxFiles = limits.maxFiles ?? MAX_FILES;
  const maxBytes = limits.maxBytes ?? MAX_BYTES;
  const absRoot = resolve(root);
  const diagnostics: Finding[] = [];

  const found = await fg('**/*', {
    cwd: absRoot,
    dot: true,
    onlyFiles: true,
    followSymbolicLinks: false,
    ignore: [...ALWAYS_IGNORED, ...config.ignore],
  });
  found.sort();
  let candidates = found;
  if (found.length > maxFiles) {
    candidates = found.slice(0, maxFiles);
    diagnostics.push(
      diag(
        '.',
        `Repository has ${found.length} files; only the first ${maxFiles} were scanned (file-count cap).`,
        'file-cap',
      ),
    );
  }

  const gitVisible = await gitVisiblePaths(absRoot);
  const isIgnored = gitVisible ? undefined : await buildGitignoreMatcher(absRoot);
  const isTracked = (path: string): boolean =>
    gitVisible ? gitVisible.has(path) : !isIgnored!(path);

  async function load(path: string): Promise<Outcome> {
    const absPath = join(absRoot, ...path.split('/'));
    try {
      const st = await lstat(absPath);
      if (!st.isFile()) return undefined; // symlinks and specials are not followed
      if (st.size > maxBytes) {
        return {
          diagnostic: diag(
            path,
            `File skipped: ${st.size} bytes exceeds the ${maxBytes}-byte size cap.`,
            'size-cap',
          ),
        };
      }
      const buf = await readFile(absPath);
      if (buf.subarray(0, BINARY_SNIFF_BYTES).includes(0)) return undefined;
      const text = buf.toString('utf8').replace(/^﻿/, '').replace(/\r\n/g, '\n');
      return {
        file: { path, absPath, kind: classify(path), text, tracked: isTracked(path) },
      };
    } catch (err) {
      return {
        diagnostic: diag(
          path,
          `File skipped: unreadable (${(err as NodeJS.ErrnoException).code ?? 'error'}).`,
          'unreadable',
        ),
      };
    }
  }

  const outcomes: Outcome[] = new Array<Outcome>(candidates.length);
  let next = 0;
  const worker = async (): Promise<void> => {
    while (next < candidates.length) {
      const i = next++;
      outcomes[i] = await load(candidates[i]!);
    }
  };
  await Promise.all(Array.from({ length: Math.min(CONCURRENCY, candidates.length) }, worker));

  const files: ScannedFile[] = [];
  for (const o of outcomes) {
    if (!o) continue;
    if ('file' in o) files.push(o.file);
    else diagnostics.push(o.diagnostic);
  }
  return { files, diagnostics };
}
