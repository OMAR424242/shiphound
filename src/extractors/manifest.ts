import { posix } from 'node:path';
import { parse as parseToml } from 'smol-toml';
import { fingerprint } from '../core/fingerprint.js';
import { sanitize } from '../core/sanitize.js';
import type { Dependency, Finding, ScannedFile } from '../core/types.js';
import { isValidNpmName, isValidPypiName, normalizePypiName } from '../registry/names.js';

const isRecord = (v: unknown): v is Record<string, unknown> =>
  typeof v === 'object' && v !== null && !Array.isArray(v);

const escapeRe = (s: string): string => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');

/** 1-based line of the first whole-token occurrence of `name` in `text`, else 1. */
export function findLine(text: string, name: string): number {
  if (name === '') return 1;
  const re = new RegExp(`(?<![A-Za-z0-9._-])${escapeRe(name)}(?![A-Za-z0-9._-])`);
  const m = re.exec(text);
  return m ? text.slice(0, m.index).split('\n').length : 1;
}

/** package.json: first quoted `"name"` at or after the dependency section key. */
function findJsonLine(text: string, section: string, name: string): number {
  const quoted = `"${name}"`;
  const start = Math.max(0, text.indexOf(`"${section}"`));
  let idx = text.indexOf(quoted, start);
  if (idx < 0) idx = text.indexOf(quoted);
  return idx < 0 ? 1 : text.slice(0, idx).split('\n').length;
}

function parseError(file: string, kind: 'json' | 'toml'): Finding {
  return {
    ruleId: 'parse-error',
    severity: 'medium',
    diagnostic: true,
    file,
    line: 1,
    message: `could not parse ${kind === 'json' ? 'package.json' : 'pyproject.toml'}; file skipped`,
    fingerprint: fingerprint('parse-error', file, kind),
  };
}

function invalidName(file: string, name: string, line: number): Finding {
  return {
    ruleId: 'parse-error',
    severity: 'low',
    diagnostic: true,
    file,
    line,
    message: 'skipped dependency with an invalid package name',
    fingerprint: fingerprint('parse-error', file, `invalid-name:${sanitize(name)}`),
  };
}

class Collector {
  readonly deps = new Map<string, Dependency>();
  readonly diags = new Map<string, Finding>();

  add(dep: Dependency): void {
    this.deps.set(`${dep.ecosystem}\0${dep.name}\0${dep.at.file}\0${dep.at.line}`, dep);
  }
  diag(f: Finding): void {
    this.diags.set(`${f.file}\0${f.fingerprint}`, f);
  }
}

// ---------------------------------------------------------------- npm

const SKIP_SPEC = /^(?:workspace:|file:|link:|git\+|git:|github:|https?:\/\/)/i;
const NPMJS_HOST = 'registry.npmjs.org';

function dirOf(path: string): string {
  const d = posix.dirname(path);
  return d === '.' ? '' : d;
}

/** scope (lowercase, with `@`) -> true when mapped to a non-npmjs registry. */
function npmrcScopes(npmrc: ScannedFile): Map<string, boolean> {
  const out = new Map<string, boolean>();
  for (const raw of npmrc.text.split('\n')) {
    const m = /^\s*(@[^:=\s]+)\s*:\s*registry\s*=\s*(.*?)\s*$/.exec(raw);
    if (!m) continue;
    const url = (m[2] ?? '').replace(/^["']|["']$/g, '');
    let custom = true;
    try {
      custom = new URL(url).hostname.toLowerCase() !== NPMJS_HOST;
    } catch {
      custom = true; // unparsable registry: never assume npmjs
    }
    out.set((m[1] ?? '').toLowerCase(), custom);
  }
  return out;
}

function customScopesFor(pkgPath: string, npmrcs: ScannedFile[]): Set<string> {
  const dir = dirOf(pkgPath);
  const applicable = npmrcs
    .filter((n) => {
      const nd = dirOf(n.path);
      return nd === '' || nd === dir || dir.startsWith(`${nd}/`);
    })
    .sort((a, b) => dirOf(a.path).length - dirOf(b.path).length);
  const state = new Map<string, boolean>();
  for (const n of applicable) for (const [s, c] of npmrcScopes(n)) state.set(s, c);
  return new Set([...state].filter(([, c]) => c).map(([s]) => s));
}

const NPM_SECTIONS = [
  'dependencies',
  'devDependencies',
  'optionalDependencies',
  'peerDependencies',
] as const;

function extractPackageJson(file: ScannedFile, npmrcs: ScannedFile[], out: Collector): void {
  let doc: unknown;
  try {
    doc = JSON.parse(file.text.replace(/^\uFEFF/, ''));
  } catch {
    out.diag(parseError(file.path, 'json'));
    return;
  }
  if (!isRecord(doc)) return;
  const custom = customScopesFor(file.path, npmrcs);
  for (const section of NPM_SECTIONS) {
    const table = doc[section];
    if (!isRecord(table)) continue;
    for (const [key, value] of Object.entries(table)) {
      if (typeof value !== 'string') continue;
      const spec = value.trim();
      if (SKIP_SPEC.test(spec)) continue;
      let name = key;
      let version = spec;
      if (spec.startsWith('npm:')) {
        const rest = spec.slice(4);
        const at = rest.lastIndexOf('@');
        name = at > 0 ? rest.slice(0, at) : rest;
        version = at > 0 ? rest.slice(at + 1) : '*';
      }
      const line = findJsonLine(file.text, section, key);
      if (!isValidNpmName(name)) {
        out.diag(invalidName(file.path, name, line));
        continue;
      }
      if (name.startsWith('@') && custom.has(name.slice(0, name.indexOf('/')).toLowerCase())) {
        continue;
      }
      out.add({ ecosystem: 'npm', name, spec: version, at: { file: file.path, line } });
    }
  }
}

// ---------------------------------------------------------------- PyPI

/** Parse one PEP 508 requirement string. null = not a registry requirement (URL, option, path). */
function parseRequirement(raw: string): { name: string; spec: string } | null {
  let s = raw.trim();
  s = s.replace(/(?:^|\s)#.*$/, '').trim();
  if (s === '' || s === '.' || s.startsWith('-')) return null;
  if (/:\/\//.test(s) || /^[A-Za-z0-9._-]+\s*@/.test(s) || /^git\+/i.test(s)) return null;
  s = s.split(/\s+--?[A-Za-z]/)[0] ?? '';
  s = (s.split(';')[0] ?? '').trim();
  const m = /^([^\s[<>=!~;@(,]+)\s*(?:\[[^\]]*\])?\s*(.*)$/.exec(s);
  if (!m) return null;
  const spec = (m[2] ?? '').replace(/^\(|\)$/g, '').trim();
  return { name: m[1] ?? '', spec: spec === '' ? '*' : spec };
}

function addPypi(file: ScannedFile, rawName: string, spec: string, out: Collector): void {
  const line = findLine(file.text, rawName);
  if (!isValidPypiName(rawName)) {
    out.diag(invalidName(file.path, rawName, line));
    return;
  }
  out.add({
    ecosystem: 'pypi',
    name: normalizePypiName(rawName),
    spec,
    at: { file: file.path, line },
  });
}

const INDEX_OPT = /^(?:--(?:extra-)?index-url(?![A-Za-z-])|-i)/;
const INCLUDE_OPT = /^(?:--requirement(?:=|\s+)|-r\s*)(\S+)/;

function logicalLines(text: string): string[] {
  const out: string[] = [];
  let acc = '';
  for (const physical of text.split('\n')) {
    const line = physical.replace(/\r$/, '');
    if (line.endsWith('\\')) {
      acc += `${line.slice(0, -1)} `;
      continue;
    }
    out.push((acc + line).trim());
    acc = '';
  }
  if (acc !== '') out.push(acc.trim());
  return out;
}

function extractRequirements(
  file: ScannedFile,
  byPath: Map<string, ScannedFile>,
  visited: Set<string>,
  out: Collector,
): void {
  if (visited.has(file.path)) return;
  visited.add(file.path);
  const lines = logicalLines(file.text);
  if (lines.some((l) => INDEX_OPT.test(l))) return; // private index: judged per file
  for (const l of lines) {
    const inc = INCLUDE_OPT.exec(l);
    if (inc) {
      const target = posix.normalize(posix.join(posix.dirname(file.path), inc[1] ?? ''));
      const other = byPath.get(target);
      if (other) extractRequirements(other, byPath, visited, out);
      continue;
    }
    const req = parseRequirement(l);
    if (req) addPypi(file, req.name, req.spec, out);
  }
}

function strList(v: unknown): string[] {
  return Array.isArray(v) ? v.filter((x): x is string => typeof x === 'string') : [];
}

function poetryTable(file: ScannedFile, table: unknown, out: Collector): void {
  if (!isRecord(table)) return;
  for (const [name, value] of Object.entries(table)) {
    if (name.toLowerCase() === 'python') continue;
    const forms = Array.isArray(value) ? value : [value];
    if (forms.some((v) => isRecord(v) && ('path' in v || 'git' in v || 'url' in v))) continue;
    const first = forms[0];
    const spec =
      typeof first === 'string'
        ? first
        : isRecord(first) && typeof first.version === 'string'
          ? first.version
          : '*';
    addPypi(file, name, spec, out);
  }
}

function extractPyproject(file: ScannedFile, out: Collector): void {
  let doc: Record<string, unknown>;
  try {
    doc = parseToml(file.text);
  } catch {
    out.diag(parseError(file.path, 'toml'));
    return;
  }
  const project = doc.project;
  if (isRecord(project)) {
    const strings = [...strList(project.dependencies)];
    if (isRecord(project['optional-dependencies'])) {
      for (const v of Object.values(project['optional-dependencies'])) strings.push(...strList(v));
    }
    for (const s of strings) {
      const req = parseRequirement(s);
      if (req) addPypi(file, req.name, req.spec, out);
    }
  }
  const tool = isRecord(doc.tool) ? doc.tool : undefined;
  const poetry = tool && isRecord(tool.poetry) ? tool.poetry : undefined;
  if (poetry) {
    poetryTable(file, poetry.dependencies, out);
    if (isRecord(poetry.group)) {
      for (const g of Object.values(poetry.group)) {
        if (isRecord(g)) poetryTable(file, g.dependencies, out);
      }
    }
  }
}

// ---------------------------------------------------------------- entry

export function extractDependencies(files: ScannedFile[]): {
  dependencies: Dependency[];
  diagnostics: Finding[];
} {
  const out = new Collector();
  const npmrcs = files.filter((f) => f.kind === 'npmrc');
  const byPath = new Map(files.map((f) => [f.path, f]));
  for (const file of files) {
    if (file.kind !== 'manifest') continue;
    const base = posix.basename(file.path);
    if (base === 'package.json') extractPackageJson(file, npmrcs, out);
    else if (base === 'pyproject.toml') extractPyproject(file, out);
    else if (/^requirements.*\.txt$/.test(base)) {
      extractRequirements(file, byPath, new Set(), out);
    }
  }
  const cmp = (a: string, b: string): number => (a < b ? -1 : a > b ? 1 : 0);
  const dependencies = [...out.deps.values()].sort(
    (a, b) => cmp(a.at.file, b.at.file) || a.at.line - b.at.line,
  );
  const diagnostics = [...out.diags.values()].sort(
    (a, b) => cmp(a.file, b.file) || a.line - b.line,
  );
  return { dependencies, diagnostics };
}
