import { createHash, createHmac } from 'node:crypto';
import picomatch from 'picomatch';
import type { Config } from '../core/config.js';
import { redact } from '../core/redact.js';
import type { FileKind, ScannedFile, SecretCandidate } from '../core/types.js';
import { isTestPath } from './paths.js';

// Regex sources below are detection patterns, not key material.
// The lookbehinds allow at most one match start per run of key characters, which
// keeps matching linear on long runs such as repeated `eyJ` (no quadratic backtracking).
const JWT = /(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*/g;
// Real keys have 31 characters after the prefix; a much shorter value is a placeholder.
const SECRET_KEY = /(?<![A-Za-z0-9_-])sb_secret_[A-Za-z0-9_-]{20,}/g;
// Equivalent to /\b[A-Z0-9_]*SERVICE_ROLE[A-Z0-9_]*\b/g, done as a scan over whole words
// because that regex backtracks quadratically on a long upper-case word with a lower-case tail.
const WORD = /\w+/g;
const UPPER_IDENT = /^[A-Z0-9_]+$/;
/** The text just before a name that is itself a property's string value: `label: '`. */
const STRING_VALUE_START = /:[ \t]*(['"])$/;

/** True for `label: 'NAME'`, which shows the name instead of reading the variable. */
function isLabel(text: string, offset: number, ident: string): boolean {
  const quote = STRING_VALUE_START.exec(text.slice(Math.max(0, offset - 20), offset))?.[1];
  return quote !== undefined && text.charAt(offset + ident.length) === quote;
}

function* serviceRoleIdentifiers(text: string): Generator<{ ident: string; offset: number }> {
  if (!text.includes('SERVICE_ROLE')) return;
  for (const m of text.matchAll(WORD)) {
    if (m[0].includes('SERVICE_ROLE') && UPPER_IDENT.test(m[0])) {
      yield { ident: m[0], offset: m.index };
    }
  }
}
// `[ \t]*` rather than `\s*` so `^` cannot span lines (keeps blank-line runs linear).
const SERVER_ONLY_IMPORT = /^[ \t]*import\s+(['"])server-only\1/m;
const ENV_LINE = /^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_.]*)=(.*)$/;
const ENV_TEMPLATE_SUFFIXES = ['.example', '.sample', '.template'];
const PUBLIC_PREFIXES = [
  'NEXT_PUBLIC_',
  'VITE_',
  'EXPO_PUBLIC_',
  'REACT_APP_',
  'NUXT_PUBLIC_',
  'PUBLIC_',
  'GATSBY_',
];
const LITERAL_KINDS: ReadonlySet<FileKind> = new Set([
  'source',
  'text',
  'toml',
  'manifest',
  'sql',
  'npmrc',
]);

type Matcher = (path: string) => boolean;

function matcher(globs: string[]): Matcher {
  return globs.length === 0 ? () => false : picomatch(globs, { dot: true });
}

/** True when the JWT's base64url payload decodes to JSON with `role === 'service_role'`. */
function isServiceRoleJwt(jwt: string): boolean {
  const payload = jwt.split('.')[1] ?? ''; // always present: the JWT regex requires it
  try {
    const decoded: unknown = JSON.parse(Buffer.from(payload, 'base64url').toString('utf8'));
    return (
      typeof decoded === 'object' &&
      decoded !== null &&
      (decoded as Record<string, unknown>).role === 'service_role'
    );
  } catch {
    return false;
  }
}

// The Supabase CLI gives every local stack the same keys. The JWTs are signed with this
// published default secret; the newer opaque key is recognised by its SHA-256.
const LOCAL_JWT_SECRET = 'super-secret-jwt-token-with-at-least-32-characters-long';
const LOCAL_SECRET_KEY_SHA256 = 'c85debb55f2f204d868cc1552c42faa143b4c675f61363ab040dd50b5b5304cd';

/** True for a key that only opens a local stack, so finding it is not a leak. */
function isLocalDemoKey(key: string): boolean {
  if (!key.startsWith('eyJ')) {
    return createHash('sha256').update(key).digest('hex') === LOCAL_SECRET_KEY_SHA256;
  }
  const dot = key.lastIndexOf('.');
  const expected = createHmac('sha256', LOCAL_JWT_SECRET).update(key.slice(0, dot));
  return key.slice(dot + 1) === expected.digest('base64url');
}

interface Credential {
  offset: number;
  redacted: string;
  localDemo?: true;
}

/** Redacted service-role credentials in `text`, with their offsets. Raw values stay local. */
function findCredentials(text: string): Credential[] {
  const hits: Credential[] = [];
  const add = (m: RegExpExecArray): void => {
    hits.push({
      offset: m.index,
      redacted: redact(m[0]),
      ...(isLocalDemoKey(m[0]) && { localDemo: true as const }),
    });
  };
  for (const m of text.matchAll(JWT)) if (isServiceRoleJwt(m[0])) add(m);
  for (const m of text.matchAll(SECRET_KEY)) add(m);
  return hits.sort((a, b) => a.offset - b.offset);
}

/** Maps non-decreasing offsets to 1-based lines in a single forward pass. */
function lineCursor(text: string): (offset: number) => number {
  let pos = 0;
  let line = 1;
  return (offset) => {
    for (; pos < offset; pos++) if (text.charCodeAt(pos) === 10) line++;
    return line;
  };
}

/** Index just past leading whitespace, line comments and block comments; -1 if a block comment never closes. */
function skipTrivia(text: string, from: number): number {
  let i = from;
  for (;;) {
    while (i < text.length && /\s/.test(text.charAt(i))) i++;
    if (text.startsWith('//', i)) {
      const end = text.indexOf('\n', i);
      i = end === -1 ? text.length : end + 1;
    } else if (text.startsWith('/*', i)) {
      const end = text.indexOf('*/', i + 2);
      if (end === -1) return -1;
      i = end + 2;
    } else return i;
  }
}

const DIRECTIVE_STRING = /(['"])([^'"\\\n]*)\1/y;

/**
 * The `"use client"` / `"use server"` directive in the file's directive prologue: after an
 * optional `#!` line, whitespace and comments, and any other prologue strings such as
 * `'use strict';`. Each directive may be followed by `;` and a trailing comment.
 */
function leadingDirective(text: string): 'client' | 'server' | undefined {
  let i = 0;
  if (text.startsWith('#!')) {
    const end = text.indexOf('\n');
    i = end === -1 ? text.length : end + 1;
  }
  for (;;) {
    i = skipTrivia(text, i);
    if (i === -1) return undefined;
    DIRECTIVE_STRING.lastIndex = i;
    const m = DIRECTIVE_STRING.exec(text);
    if (!m) return undefined;
    i = DIRECTIVE_STRING.lastIndex;
    // The string must end its statement: `;`, a newline, a comment, `}` or end of file.
    while (text.charAt(i) === ' ' || text.charAt(i) === '\t') i++;
    const next = text.charAt(i);
    const ends =
      next === '' ||
      next === ';' ||
      next === '\n' ||
      next === '\r' ||
      text.startsWith('//', i) ||
      text.startsWith('/*', i);
    if (!ends) return undefined;
    if (m[2] === 'use client') return 'client';
    if (m[2] === 'use server') return 'server';
    if (next === ';') i++;
  }
}

function hasPublicPrefix(identifier: string): boolean {
  return PUBLIC_PREFIXES.some((p) => identifier.startsWith(p));
}

function isTemplateEnv(path: string): boolean {
  return ENV_TEMPLATE_SUFFIXES.some((s) => path.endsWith(s));
}

/** Unquoted, single- or double-quoted value; unquoted values drop a ` # comment`. */
function envValue(raw: string): string {
  const v = raw.trim();
  const quote = v.charAt(0);
  if (quote === '"' || quote === "'") {
    const end = v.indexOf(quote, 1);
    return end === -1 ? v.slice(1) : v.slice(1, end);
  }
  return v.replace(/\s#.*$/, '').trim();
}

function envLiterals(file: ScannedFile): SecretCandidate[] {
  const out: SecretCandidate[] = [];
  file.text.split(/\r?\n/).forEach((lineText, idx) => {
    const m = ENV_LINE.exec(lineText);
    if (!m) return;
    const value = envValue(m[2] ?? '');
    if (value === '') return;
    for (const hit of findCredentials(value)) {
      out.push({
        kind: 'env-literal',
        at: { file: file.path, line: idx + 1 },
        redacted: hit.redacted,
        variable: m[1],
        ...(hit.localDemo && { localDemo: true as const }),
      });
    }
  });
  return out;
}

export function extractSecrets(files: ScannedFile[], config: Config): SecretCandidate[] {
  const isClientPath = matcher(config.clientGlobs);
  const isServerPath = matcher(config.serverGlobs);
  const out: SecretCandidate[] = [];

  for (const file of files) {
    // Template env files (.env.example ...) are not env-literals, but a real key in one is
    // still reported as a code-literal.
    const templateEnv = file.kind === 'env' && isTemplateEnv(file.path);
    if (file.kind === 'env' && !templateEnv) {
      if (file.tracked) out.push(...envLiterals(file));
      continue;
    }
    if (!templateEnv && !LITERAL_KINDS.has(file.kind)) continue;

    const hits: { offset: number; candidate: Omit<SecretCandidate, 'at'> }[] = [];
    for (const { offset, ...credential } of findCredentials(file.text)) {
      hits.push({ offset, candidate: { kind: 'code-literal', ...credential } });
    }

    if (file.kind === 'source' && !isTestPath(file.path)) {
      let clientFile: boolean | undefined;
      const isClientFile = (): boolean => {
        if (clientFile === undefined) {
          const directive = leadingDirective(file.text);
          const server =
            directive === 'server' || SERVER_ONLY_IMPORT.test(file.text) || isServerPath(file.path);
          clientFile = !server && (directive === 'client' || isClientPath(file.path));
        }
        return clientFile;
      };
      const seen = new Set<string>();
      for (const { ident, offset } of serviceRoleIdentifiers(file.text)) {
        if (seen.has(ident) || isLabel(file.text, offset, ident)) continue;
        seen.add(ident);
        if (hasPublicPrefix(ident) || isClientFile()) {
          hits.push({
            offset,
            candidate: { kind: 'client-ref', redacted: ident, variable: ident },
          });
        }
      }
    }

    hits.sort((a, b) => a.offset - b.offset);
    const lineAt = lineCursor(file.text);
    for (const h of hits) {
      out.push({ ...h.candidate, at: { file: file.path, line: lineAt(h.offset) } });
    }
  }
  return out;
}
