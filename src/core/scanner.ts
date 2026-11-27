import { execFile } from 'node:child_process';
import { lstat, open, readFile } from 'node:fs/promises';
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

/** Kinds that carry Supabase and dependency findings are scanned first when the cap bites. */
const KIND_PRIORITY: Record<FileKind, number> = {
  sql: 0,
  env: 1,
  toml: 2,
  manifest: 3,
  npmrc: 4,
  source: 5,
  text: 6,
};

const byPath = (a: string, b: string): number => (a < b ? -1 : a > b ? 1 : 0);

function scanIncomplete(skipped: number): Finding {
  return {
    ruleId: 'scan-incomplete',
    severity: 'high',
    message: `file limit reached: ${skipped} files not scanned`,
    file: '.',
    line: 1,
    fingerprint: fingerprint('scan-incomplete', '.', 'cap'),
    diagnostic: true,
  };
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

interface GitView {
  /** Paths git does not ignore (tracked or untracked-but-not-ignored). */
  visible: Set<string>;
  /** Untracked paths git ignores; directories end with '/'. */
  ignored: Set<string>;
}

/** What git sees under root, or undefined outside a work tree. */
async function gitView(root: string): Promise<GitView | undefined> {
  try {
    const inside = await git(['rev-parse', '--is-inside-work-tree'], root);
    if (inside.stdout.trim() !== 'true') return undefined;
    const list = await git(['ls-files', '-z', '--cached', '--others', '--exclude-standard'], root);
    const ignored = await git(
      ['ls-files', '-z', '--others', '--ignored', '--exclude-standard', '--directory'],
      root,
    );
    const split = (out: string): Set<string> => new Set(out.split('\0').filter((p) => p !== ''));
    return { visible: split(list.stdout), ignored: split(ignored.stdout) };
  } catch {
    return undefined;
  }
}

function isGitIgnored(ignored: Set<string>, path: string): boolean {
  if (ignored.has(path)) return true;
  for (let i = path.indexOf('/'); i !== -1; i = path.indexOf('/', i + 1)) {
    if (ignored.has(path.slice(0, i + 1))) return true;
  }
  return false;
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

async function looksBinary(absPath: string): Promise<boolean> {
  const fh = await open(absPath, 'r');
  try {
    const head = Buffer.alloc(BINARY_SNIFF_BYTES);
    const { bytesRead } = await fh.read(head, 0, BINARY_SNIFF_BYTES, 0);
    return head.subarray(0, bytesRead).includes(0);
  } finally {
    await fh.close();
  }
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

  const view = await gitView(absRoot);
  const fallbackIgnored = view ? undefined : await buildGitignoreMatcher(absRoot);
  const ignoredPath = (path: string): boolean =>
    view ? isGitIgnored(view.ignored, path) : fallbackIgnored!(path);
  const isTracked = (path: string): boolean => (view ? view.visible.has(path) : true);

  // Ignored files are not candidates, so they cannot exhaust the cap.
  const eligible = found
    .filter((path) => !ignoredPath(path))
    .map((path) => ({ path, rank: KIND_PRIORITY[classify(path)] }))
    .sort((a, b) => a.rank - b.rank || byPath(a.path, b.path))
    .map((c) => c.path);
  let candidates = eligible;
  if (eligible.length > maxFiles) {
    candidates = eligible.slice(0, maxFiles);
    diagnostics.push(scanIncomplete(eligible.length - maxFiles));
  }
  candidates.sort(byPath);

  async function load(path: string): Promise<Outcome> {
    const absPath = join(absRoot, ...path.split('/'));
    try {
      const st = await lstat(absPath);
      if (!st.isFile()) return undefined; // symlinks and specials are not followed
      // sniff before the size cap, so binaries are skipped silently at any size
      if (await looksBinary(absPath)) return undefined;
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
