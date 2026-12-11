# shiphound Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build and publish `shiphound`, a TypeScript CLI and GitHub Action that statically scans a repo for Supabase misconfigurations and hallucinated/suspicious npm and PyPI dependencies, with terminal and SARIF output and a severity-gated exit code, plus a Claude skill wrapper.

**Architecture:** Extractors parse each file once into a `ProjectModel` (replayed Supabase schema state, secret candidates, dependency list). Rules are pure functions `check(model, ctx) -> Finding[]` listed explicitly in `src/rules/index.ts`. The npm/PyPI registry is an injected `RegistryClient`, so tests run offline. CLI and Action are thin entry points over one shared `runScan`.

**Tech Stack:** TypeScript (ESM), Node 24 LTS (Node 22 also tested), Vitest, ESLint (flat) + typescript-eslint, Prettier, esbuild, zod, fast-glob, ignore, smol-toml, ajv (test only), a WASM Postgres parser chosen in Task 2.

**Spec:** `docs/superpowers/specs/2026-11-07-shiphound-design.md` (read it first; section numbers below, written `§n`, refer to it).

## Global Constraints

- Node: Node 24 LTS; CI matrix Node 22 and 24 on Ubuntu and Windows. `engines.node >=22`.
- License MIT. Package name `shiphound`. No telemetry. Never commit secrets: fixture secrets are assembled at test time; `.env`, `*.sarif`, coverage and cache dirs are gitignored.
- Defaults: `failOn` `high`; `minPackageAgeDays` 14; `exposedSchemas` `["public"]`; `clientGlobs` `[]`; `serverGlobs` per spec §4; per-file size cap 1 MiB; file-count cap 20000; `node_modules` and `.git` never scanned; symlinks not followed.
- Exit codes: `0` no finding at/above `failOn`; `1` at least one, or any `rule-error`; `2` usage/config error.
- Registry: 8 concurrent requests; 10 s timeout; max 3 attempts, exponential backoff with jitter; `Retry-After` honored, capped at 30 s; circuit breaker after 5 consecutive network failures; cache TTL `found` 24 h, `not-found` 1 h, `unverified` never cached; decompressed body cap 64 MiB. **Only a definitive HTTP 404 is `not-found`.** Names are validated before any request.
- Every repo-derived string (paths, identifiers, policy/bucket names, package names) passes through `sanitize()` before any reporter renders it.
- Severities: `critical|high|medium|low`. SARIF level: critical/high → `error`, medium → `warning`, low/notes → `note`. Rule ids exactly as in §4.
- No output (terminal, SARIF, logs, errors) may contain a full secret value; extractors store only `redacted` (≤6-char prefix + `…[redacted]`).
- GitHub Actions in workflows are pinned by commit SHA; least-privilege `permissions`.
- Every commit message ends with the attribution trailer the session provides at commit time (do not hardcode a model name here).
- Environment: cloud Linux session, Node 22 / npm 10 present; the `gh` CLI cannot create or change repositories here. Repository creation, renames, visibility changes and npm login are done by the user.
- Development branch: the branch named by the session (currently `feat/vibeguard-v1-5ifdr9`; the old name is kept because the session pins it).
- Bug log: if a test written for already-implemented logic fails unexpectedly (a true defect, not a normal red phase), append symptom, cause and test path to `docs/bugs/_log.md` before fixing. Task 24 turns the best real entry into the bug record; never invent one.
- Outward-facing actions (creating/pushing GitHub repos, `npm publish`, tags/releases) require the user's explicit go-ahead at that moment.

## Review Focus

1. CRLF line endings and a UTF-8 BOM in SQL, env and manifest files must give correct line numbers and not break parsing → Tasks 5, 7, 13.
2. `node_modules`, `.git` and symlink loops must never be scanned or followed → Task 5.
3. `.env` syntax variants (`export KEY=`, quoted values, trailing comments, empty values) → Task 11.
4. Malformed `package.json`, `pyproject.toml` or `requirements.txt` must yield a `parse-error` diagnostic, not a crash → Task 13.
5. Empty repo exits 0; nonexistent path or a path that is a file exits 2 → Tasks 19, 20.

## File Structure

| Path | Responsibility |
|---|---|
| `src/core/types.ts` | All shared types (Task 3) |
| `src/core/{fingerprint,redact,exit,meta}.ts` | Hashing, redaction, exit code, `REPO_URL`/version |
| `src/core/config.ts`, `shiphound.schema.json` | Config load/validate, JSON Schema |
| `src/core/scanner.ts` | Walk, ignore, classify, size caps, tracked-ness |
| `src/core/model.ts` | `buildModel`: runs extractors |
| `src/core/engine.ts` | `runRules` |
| `src/extractors/{pg,schema,toml,secrets,manifest}.ts` | Parser wrapper; schema replay; config.toml buckets; secrets; dependencies |
| `src/rules/index.ts`, `src/rules/supabase/*.ts`, `src/rules/deps/*.ts` | One file per rule |
| `src/registry/{client,npm,pypi,cache}.ts` | Lookups, resilience, cache |
| `src/reporters/{terminal,sarif}.ts` | Output |
| `src/{scan,cli,action}.ts` | Orchestrator and entry points |
| `tests/{unit,e2e,fixtures,helpers}`, `scripts/` | Tests; build, schema, docs and secret-guard scripts |
| `action.yml`, `dist/`, `skills/shiphound/SKILL.md`, `docs/{decisions,bugs}` | Action, committed bundle, skill, records |

---

### Task 0: Environment

**Files:** none.

- [ ] **Step 1:** Verify `node --version` prints `v22.x` or later and `npm --version` prints a version. Node 24 is exercised in CI and the release job, not required locally.
- [ ] **Step 2 (user):** Rename the GitHub repository `vibeguard` to `shiphound` in GitHub Settings (GitHub redirects the old URL); fix the description typos. Confirm an npm account with 2FA exists (`npm login` happens in Task 26).
- [ ] **Step 3:** After the rename, update the `origin` remote URL to the new name and `git fetch` to confirm it works.

### Task 1: Bootstrap and repo

**Files:** Create `package.json`, `tsconfig.json`, `eslint.config.js`, `.prettierrc`, `vitest.config.ts`, `.gitignore`, `LICENSE`, `README.md` (stub), `src/core/meta.ts`, `.github/workflows/ci.yml`, `tests/unit/meta.test.ts`.

**Interfaces — Produces:** `meta.ts` exports `VERSION: string` (read from `package.json` at build via esbuild `define`, fallback `'0.0.0-dev'`) and `REPO_URL: string` (`https://github.com/<owner>/shiphound`). npm scripts: `lint`, `format:check`, `typecheck`, `test`, `build`, `ci` (= lint + format:check + typecheck + test + build).

- [ ] **Step 1:** Name re-check: `curl` `https://registry.npmjs.org/shiphound` and `/ship-hound` → both 404; `https://pypi.org/pypi/shiphound/json` → 404; GitHub repository search for `shiphound in:name` shows only this repo. Stop and tell the user if any is taken.
- [ ] **Step 2: Failing test** `meta.test.ts`: `VERSION` matches `/^\d+\.\d+\.\d+/` and `REPO_URL` starts with `https://github.com/`. Run `npx vitest run tests/unit/meta.test.ts` → FAIL (module missing).
- [ ] **Step 3:** Create config files: `package.json` (`name` `shiphound`, `version` `0.1.0`, `type` `module`, `bin` `{ "shiphound": "dist/cli.js" }`, `files` `["dist","skills","shiphound.schema.json"]`, `license` MIT, `repository`), strict `tsconfig`, flat ESLint with typescript-eslint, Vitest with v8 coverage. LICENSE copyright holder: `git config user.name`. Implement `meta.ts`. Install dev deps (`typescript vitest @vitest/coverage-v8 eslint typescript-eslint prettier esbuild @types/node`) and runtime deps (`zod fast-glob ignore smol-toml`).
- [ ] **Step 4:** `npm run ci` → PASS (build may be a placeholder `tsc --noEmit` until Task 19/21).
- [ ] **Step 5:** `ci.yml` skeleton (lint+test, ubuntu, Node 24) with actions pinned by SHA, looked up with the GitHub MCP `list_tags`/`get_tag` tools for the latest `actions/checkout` and `actions/setup-node` releases that declare `node24`.
- [ ] **Step 6:** Commit and push to the development branch (the repository already exists; it stays private until release, per ruling R8). Confirm the first CI run is green through the GitHub MCP tools.

### Task 2: Parser spike and wrapper

**Files:** Create `src/extractors/pg.ts`, `tests/unit/pg.test.ts`, `scripts/bundle-smoke.mjs`, `docs/decisions/0001-real-postgres-parser.md`.

**Interfaces — Produces:**
```ts
export interface PgStatement { node: Record<string, any>; line: number }  // node e.g. { CreateStmt: {...} }
export class SqlParseError extends Error {}
export function parseSql(sql: string): Promise<PgStatement[]>   // line = 1-based line of statement start
```

- [ ] **Step 1: Failing tests** `pg.test.ts`: `parseSql("create table public.t(id int);")` → one statement whose `node` has key `CreateStmt` and `line === 1`; two statements separated by blank lines give lines `1` and `3`; a statement after a comment containing non-ASCII text (`-- café ☕`) still reports the correct line (parser offsets are UTF-8 bytes, convert to characters); invalid SQL (`create tabel x`) rejects with `SqlParseError`; CRLF input gives the same lines as LF.
- [ ] **Step 2:** Run → FAIL.
- [ ] **Step 3: Spike.** Evaluate `@libpg-query/parser`, `libpg-query`, `@supabase/pg-parser` in that order against: installs on Windows with no node-gyp; `scripts/bundle-smoke.mjs` esbuild-bundles a file importing `pg.ts` to `dist-smoke/` and runs it under `node` successfully (WASM must load from the bundle or a copied file); returns statement locations. Pick the first that passes; record versions, bundle size and rejected options in the ADR (trade-off: accuracy and install weight vs zero-dependency regex; unparseable files become `parse-error`).
- [ ] **Step 4:** Implement `parseSql` over the chosen library (all library-specific code stays in this file); run tests → PASS; run `node scripts/bundle-smoke.mjs` → prints OK.
- [ ] **Step 5:** Commit.

### Task 3: Core types and utilities

**Files:** Create `src/core/{types,fingerprint,redact,exit,sanitize}.ts`; tests `tests/unit/{fingerprint,redact,exit,sanitize}.test.ts`.

**Interfaces — Produces** (types.ts, used by every later task):
```ts
export type Severity = 'critical' | 'high' | 'medium' | 'low';
export interface Location { file: string; line: number }                 // file: repo-relative, forward slashes
export interface Finding { ruleId: string; severity: Severity; message: string; file: string; line: number;
  fingerprint: string; hint?: string; diagnostic?: boolean }             // diagnostic: parse-error / lookup-unverified
export type FileKind = 'sql' | 'env' | 'source' | 'manifest' | 'toml' | 'npmrc' | 'text';
export interface ScannedFile { path: string; absPath: string; kind: FileKind; text: string; tracked: boolean }
export type ApiRole = 'anon' | 'authenticated' | 'public';
export interface TableInfo { schema: string; name: string; rlsEnabled: boolean; at: Location;
  grantedTo: Set<ApiRole>;              // surviving explicit grants after replay
  defaultsRevoked: boolean }            // ALTER DEFAULT PRIVILEGES ... REVOKE seen for its schema before CREATE
export interface PolicyInfo { schema: string; table: string; name: string; command: 'all'|'select'|'insert'|'update'|'delete';
  roles: string[]; usingTrue: boolean; checkTrue: boolean; at: Location }  // roles: [] means PUBLIC
export interface BucketInfo { id: string; public: boolean; at: Location }
export interface SchemaState { tables: Map<string, TableInfo>; policies: PolicyInfo[]; buckets: BucketInfo[] } // key `${schema}.${name}`
export interface SecretCandidate { kind: 'code-literal' | 'client-ref' | 'env-literal'; at: Location; redacted: string; variable?: string }
export interface Dependency { ecosystem: 'npm' | 'pypi'; name: string; spec: string; at: Location }
export interface ProjectModel { root: string; schema: SchemaState; secrets: SecretCandidate[]; dependencies: Dependency[] }
```
(`Rule` and `RuleContext` are added in Task 6, once `Config` and the registry types exist.)
`fingerprint(ruleId: string, file: string, key: string): string` (sha256 hex, first 32 chars; independent of line); `redact(value: string): string`; `sanitize(value: string, max = 200): string` (removes C0/C1 control characters including ESC, CR and LF, truncates with `…`); `severityRank(s: Severity): number` (low 0 … critical 3); `exitCode(findings: Finding[], opts: { failOn: Severity; strictNetwork: boolean }): 0 | 1`.

- [ ] **Step 1: Failing tests:** `fingerprint('a/b','x.sql','t')` equals the same call twice and differs when `key` differs; `redact('eyJhbGciOiJIUzI1NiJ9.x.y')` equals `'eyJhbG…[redacted]'` and contains no further characters of the input; `redact('abc')` equals `'abc…[redacted]'`; `exitCode`: a `high` finding with `failOn: 'high'` → 1, a `medium` → 0, an empty list → 0, a `diagnostic` `parse-error` finding never → 1, a `lookup-unverified` diagnostic → 1 only when `strictNetwork` is true, a `rule-error` diagnostic → 1 (ruling R2); `sanitize('a\u001b[31mb\nc')` equals `'a[31mbc'` with no ESC or LF, `sanitize('::error::x')` keeps text but the reporter tests (Tasks 17, 21) prove it cannot start a line, 300-char input → 200 chars ending `…`.
- [ ] **Step 2:** Run → FAIL. **Step 3:** Implement the files per the signatures. **Step 4:** Run → PASS. **Step 5:** Commit.

### Task 4: Config

**Files:** Create `src/core/config.ts`, `scripts/gen-schema.mjs`, `shiphound.schema.json`; test `tests/unit/config.test.ts`.

**Interfaces — Produces:**
```ts
export interface Config { failOn: Severity; minPackageAgeDays: number; exposedSchemas: string[]; ignore: string[];
  clientGlobs: string[]; serverGlobs: string[]; allowPackages: string[];   // allowPackages entries may be globs (`@acme/*`)
  rules: Record<string, { enabled?: boolean; severity?: Severity }> }
export class ConfigError extends Error {}
export function loadConfig(opts: { root: string; configPath?: string; failOn?: Severity }): Promise<Config>
```
Defaults per Global Constraints; `clientGlobs` default `[]`; `serverGlobs` default `["**/app/**/route.{ts,js}","**/pages/api/**","supabase/functions/**","**/*.server.{ts,js}","server/**","**/middleware.{ts,js}"]`. Reads `<root>/shiphound.config.json` if present; `opts.failOn` overrides the file.

- [ ] **Step 1: Failing tests:** no file → defaults (`failOn 'high'`, `minPackageAgeDays 14`, `exposedSchemas ['public']`); file overrides merge; `opts.failOn: 'low'` beats file `medium`; unknown key → `ConfigError` mentioning the key; `failOn: 'urgent'` → `ConfigError`; invalid JSON → `ConfigError`; explicit missing `configPath` → `ConfigError`; committed `shiphound.schema.json` equals the generated one (`gen-schema.mjs --check`).
- [ ] **Step 2:** FAIL. **Step 3:** zod strict schema → `Config`; JSON Schema generated with zod's JSON Schema export by `scripts/gen-schema.mjs` (add `schema` npm script). **Step 4:** PASS. **Step 5:** Commit.

### Task 5: Scanner

**Files:** Create `src/core/scanner.ts`; test `tests/unit/scanner.test.ts` (temp-dir fixtures).

**Interfaces — Consumes:** `Config`, `ScannedFile`, `Finding`. **Produces:**
```ts
export interface ScanResult { files: ScannedFile[]; diagnostics: Finding[] }
export function scanRepo(root: string, config: Config): Promise<ScanResult>
```
Classification: `*.sql`→sql; `.env` and `.env.*`→env; `*.{ts,tsx,js,jsx,mjs,cjs,vue,svelte,astro}`→source; `package.json`, `requirements*.txt`, `pyproject.toml`→manifest; `supabase/config.toml`→toml; `.npmrc`→npmrc; any other non-binary file→text (used only for secret literals). Lockfiles (`package-lock.json`, `pnpm-lock.yaml`, `yarn.lock`, `poetry.lock`) are excluded by default for speed. `text` has BOM stripped and CRLF normalized to LF. `tracked`: `git ls-files` when `root` is inside a git work tree, else the `ignore` package applied to `.gitignore`. Over-size files (>1 MiB) and NUL-containing files are skipped; an over-size file yields a `parse-error` diagnostic (severity `medium`, `diagnostic: true`).

- [ ] **Step 1: Failing tests:** each kind classified (including `.vue` → source, `config.yaml` → text, a PNG → skipped); `node_modules/x.js` and `.git/x` never returned; a symlink loop (skip test on Windows if symlink creation is denied) terminates; `config.ignore: ['tests/**']` excludes; file with BOM+CRLF returns text without `﻿` or `\r`; 1.1 MiB file → absent from `files`, one diagnostic `ruleId 'parse-error'`; a `.gitignore`d `.env` has `tracked: false`, a non-ignored `.env` `tracked: true`; paths are forward-slash on Windows.
- [ ] **Step 2:** FAIL. **Step 3:** Implement with fast-glob (`followSymbolicLinks: false`, `dot: true`), cap 20000 files. **Step 4:** PASS. **Step 5:** Commit.

### Task 6: Engine and rule registry

**Files:** Create `src/core/engine.ts`, `src/rules/index.ts`, `src/registry/types.ts`; modify `src/core/types.ts`; test `tests/unit/engine.test.ts`.

**Interfaces — Produces:**
```ts
// src/registry/types.ts (implemented in Tasks 14-15)
export type Ecosystem = 'npm' | 'pypi';
export type UnverifiedReason = 'rate-limited' | 'timeout' | 'network' | 'server-error' | 'offline';
export type LookupResult = { status: 'found'; createdAt: Date | null } | { status: 'not-found' } | { status: 'unverified'; reason: UnverifiedReason };
export interface RegistryClient { lookup(eco: Ecosystem, name: string): Promise<LookupResult>;
  unverified(): Array<{ ecosystem: Ecosystem; name: string; reason: UnverifiedReason }> }
export interface LookupCache { get(key: string): LookupResult | undefined; set(key: string, r: LookupResult): void }
// src/core/types.ts additions
export interface Rule { id: string; title: string; defaultSeverity: Severity; docs: string;   // docs = README anchor slug
  check(model: ProjectModel, ctx: RuleContext): Finding[] | Promise<Finding[]> }
export interface RuleContext { config: Config; registry: RegistryClient }
// engine.ts / rules/index.ts
export function runRules(rules: Rule[], model: ProjectModel, ctx: RuleContext): Promise<Finding[]>
export const allRules: Rule[]   // src/rules/index.ts; starts empty
```
`runRules` skips rules with `config.rules[id].enabled === false`, applies `config.rules[id].severity` over each finding's severity (default: the rule's `defaultSeverity` when a rule leaves it unset), de-duplicates by fingerprint, sorts by file, line, ruleId.

- [ ] **Step 1: Failing tests** (with a rule object defined inside the test file, proving rules need no engine change): findings collected and sorted; disabled rule not invoked; severity override applied; duplicate fingerprints collapsed; an async rule is awaited; a rule that throws yields one `diagnostic` finding `ruleId 'rule-error'` and the other rules still run.
- [ ] **Step 2:** FAIL. **Step 3:** Implement. **Step 4:** PASS. **Step 5:** Commit.

### Task 7: Schema extractor — tables and RLS

**Files:** Create `src/extractors/schema.ts`, `src/core/model.ts`; test `tests/unit/schema-tables.test.ts`.

**Interfaces — Consumes:** `parseSql`, `ScannedFile`. **Produces:**
```ts
export function extractSchema(files: ScannedFile[]): Promise<{ schema: SchemaState; diagnostics: Finding[] }>
// model.ts
export function buildModel(files: ScannedFile[], config: Config): Promise<{ model: ProjectModel; diagnostics: Finding[] }>
```
Replay all `sql` files sorted by repo-relative path; statements in order. `CREATE TABLE` (default schema `public`; `IF NOT EXISTS`; schema-qualified; quoted names; temp tables excluded) adds a table with `rlsEnabled:false` and `at` its statement line; `ALTER TABLE … ENABLE ROW LEVEL SECURITY` (including `ONLY`) sets `rlsEnabled:true`; `DISABLE ROW LEVEL SECURITY` sets it back to false; `DROP TABLE [IF EXISTS]` removes the table; `ALTER TABLE … RENAME TO` and `SET SCHEMA` re-key it, keeping `at`. A file that fails to parse yields a `parse-error` diagnostic and is otherwise skipped. `buildModel` initially wires only the schema extractor (later tasks extend it).

- [ ] **Step 1: Failing tests:** create then enable in a later file → `rlsEnabled true`; never enabled → false at the correct line; `create table if not exists "public"."Notes"` keyed `public.Notes`; table without schema keyed `public.x`; `create table other.x` keyed `other.x`; temp table absent; a comment containing `enable row level security` does not enable; CRLF file gives the same line numbers as LF; enable then `disable row level security` in a later file → false; `drop table` removes it; `alter table a rename to b` then enable on `b` → `public.b` with RLS true and no `public.a`; `alter table x set schema private` → keyed `private.x`; dollar-quoted `DO $$ … $$` block does not crash and creates nothing; syntactically broken second file → one `parse-error` diagnostic and the first file's tables still present; migrations `002_*.sql` before `010_*.sql` replay in that order.
- [ ] **Step 2:** FAIL. **Step 3:** Implement over the AST (`CreateStmt.relation`, `AlterTableStmt` cmds with subtype `AT_EnableRowSecurity`). **Step 4:** PASS. **Step 5:** Commit.

### Task 8: Schema extractor — policies, buckets, config.toml

**Files:** Modify `src/extractors/schema.ts`, `src/core/model.ts`; Create `src/extractors/toml.ts`; test `tests/unit/schema-policies.test.ts`.

**Interfaces — Produces:** `extractSchema` also fills `policies`, `buckets` and each table's `grantedTo`/`defaultsRevoked`; `DROP POLICY [IF EXISTS] p ON t` removes the policy; policies on a dropped table are removed. Grants: `GRANT <privs> ON [TABLE] t[, …] TO <roles>` adds `anon`/`authenticated`/`public` to `grantedTo`; `GRANT … ON ALL TABLES IN SCHEMA s` applies to tables that exist at that point; `REVOKE … FROM` removes the role; `ALTER DEFAULT PRIVILEGES [FOR ROLE r] IN SCHEMA s REVOKE … ON TABLES FROM anon|authenticated` marks tables created later in `s` with `defaultsRevoked: true`; `extractTomlBuckets(file: ScannedFile): { buckets: BucketInfo[]; diagnostics: Finding[] }`; `buildModel` merges toml buckets into `schema.buckets`.
`CREATE POLICY` → `PolicyInfo` (`command` from `FOR`, default `all`; `roles` from `TO`, empty = PUBLIC; `usingTrue`/`checkTrue` true only when the expression is the literal constant `true`, including `(true)`). Buckets: `INSERT INTO storage.buckets (… public …) VALUES (…)` (multi-row; `public` column position taken from the column list) and `UPDATE storage.buckets SET public = true [WHERE id = '…']` (id `'(unknown)'` if not a simple equality); `[storage.buckets.<id>] public = true` in `supabase/config.toml`.

- [ ] **Step 1: Failing tests:** `create policy p on notes for select to anon using (true)` → `{command:'select', roles:['anon'], usingTrue:true}`; no `TO` → `roles: []`; `using (user_id = auth.uid())` → `usingTrue:false`; `with check (true)` → `checkTrue:true`; `using (1=1)` → false (spec: constant `true` only); comment containing `using (true)` ignored; two-row bucket insert yields two buckets with correct `public`; `update storage.buckets set public = true where id = 'a'` → id `a`; toml `[storage.buckets.images]\npublic = true` → bucket `images` public; malformed toml → `parse-error` diagnostic; `drop policy p on notes` removes `p`; `grant select on public.notes to anon` → `grantedTo` has `anon`; a later `revoke all on public.notes from anon` removes it; `grant select on all tables in schema public to authenticated` affects existing tables only; `alter default privileges in schema public revoke select on tables from anon, authenticated` before `create table t` → `t.defaultsRevoked true`, after it → false.
- [ ] **Step 2:** FAIL. **Step 3:** Implement. **Step 4:** PASS. **Step 5:** Commit.

### Task 9: Rule `supabase/rls-disabled`

**Files:** Create `src/rules/supabase/rls-disabled.ts`; modify `src/rules/index.ts`; test `tests/unit/rules/rls-disabled.test.ts`.

**Interfaces — Produces:** `export const rlsDisabled: Rule` (`id 'supabase/rls-disabled'`, `defaultSeverity 'high'`, `docs 'supabaserls-disabled'`). Flags tables whose `schema` is in `ctx.config.exposedSchemas` and `rlsEnabled` is false; location = table `at`; fingerprint key `schema.name`; message names the table and the grant case; `hint` shows `alter table <schema>.<name> enable row level security;`. Severity per spec §4: `grantedTo` non-empty → `critical`; empty and `defaultsRevoked` → `low`; else `high`. A config severity override replaces all three. Write `docs/decisions/0003-grant-aware-rls-severity.md`.

- [ ] **Step 1: Failing tests** (build models directly): table without RLS in `public` → 1 finding, severity `high`, correct file/line; same with `grantedTo {anon}` → `critical`; with `defaultsRevoked` and no grants → `low`; RLS enabled → 0; table in `private` schema → 0 by default, 1 when `exposedSchemas: ['private']`; two tables → two findings with different fingerprints; finding line is unchanged in fingerprint when line differs.
- [ ] **Step 2:** FAIL. **Step 3:** Implement, register in `allRules`. **Step 4:** PASS (including the engine test that all rule ids are unique and match `^(supabase|deps)/[a-z-]+$`). **Step 5:** Commit.

### Task 10: Rules `supabase/permissive-policy` and `supabase/public-bucket`

**Files:** Create `src/rules/supabase/{permissive-policy,public-bucket}.ts`; modify `src/rules/index.ts`; tests `tests/unit/rules/{permissive-policy,public-bucket}.test.ts`.

**Interfaces — Produces:** `permissivePolicy: Rule` (`defaultSeverity 'high'`; findings for `command === 'select'` are `medium`), `publicBucket: Rule` (`'medium'`). Permissive: `usingTrue || checkTrue` and roles empty or including `anon`, `authenticated`, `public`; ignored when roles are only `service_role`. Fingerprint keys `schema.table.policyName` and bucket `id`.

- [ ] **Step 1: Failing tests:** `for all to anon using (true)` → high; `for select to anon using (true)` → medium; `for insert … with check (true)` with no roles → high; `to service_role using (true)` → none; `using (user_id = auth.uid())` → none; public bucket → 1 medium; private bucket → none; severity override via config applies (through `runRules`).
- [ ] **Step 2:** FAIL. **Step 3:** Implement and register. **Step 4:** PASS. **Step 5:** Commit.

### Task 11: Secret extractor

**Files:** Create `src/extractors/secrets.ts`; modify `src/core/model.ts`; test `tests/unit/secrets.test.ts`; helper `tests/helpers/fake-keys.ts` (`fakeServiceRoleJwt(): string`, `fakeAnonJwt(): string`, `fakeSecretKey(): string` — assembled from parts at call time, never literals).

**Interfaces — Produces:** `extractSecrets(files: ScannedFile[], config: Config): SecretCandidate[]`.
- `code-literal`: in `source`, `text`, `toml` and `manifest` files, a JWT (`eyJ…\.eyJ…\.…`) whose base64url-decoded payload has `role === 'service_role'`, or `sb_secret_[A-Za-z0-9_-]+`.
- `client-ref`: a reference to an identifier containing `SERVICE_ROLE` (e.g. `SUPABASE_SERVICE_ROLE_KEY`) in a `source` file where: the identifier has a public prefix (`NEXT_PUBLIC_`, `VITE_`, `EXPO_PUBLIC_`, `REACT_APP_`, `NUXT_PUBLIC_`, `PUBLIC_`, `GATSBY_`), in any file; or the file starts with a `"use client"`/`'use client'` directive or matches `config.clientGlobs`, **and** has no server marker (`"use server"` directive, `import 'server-only'`, or path matching `config.serverGlobs`). `variable` holds the identifier.
- `env-literal`: in `env` files with `tracked === true` and a name not ending `.example`/`.sample`/`.template`, a `KEY=VALUE` whose value is a service-role credential as above. Env parsing handles `export`, single/double quotes, trailing `# comments`, empty values, and `KEY =VALUE` is ignored.
- `redacted` always `redact(value)`; the raw value is never stored.

- [ ] **Step 1: Failing tests:** service-role JWT in a `.ts` file → `code-literal`; anon-role JWT → none; `sb_secret_abc123…` → `code-literal`; `process.env.SUPABASE_SERVICE_ROLE_KEY` in a file starting `"use client"` → `client-ref`; same in `src/app.ts` with default config → none; same in `src/app.ts` with `clientGlobs: ['src/**']` → `client-ref`; same in `app/api/admin/route.ts` → none; a `"use client"` file under `clientGlobs` that also imports `'server-only'` → none; `NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY` anywhere, including `app/api/x/route.ts` → `client-ref`; `REACT_APP_SERVICE_ROLE_KEY` → `client-ref`; service-role JWT inside `config.yaml` and `index.html` → `code-literal`; `sb_publishable_…` → none; `.env` tracked with `SUPABASE_SERVICE_ROLE_KEY="<service jwt>"`, `export …=…`, and a trailing-comment variant → `env-literal` each; `.env.example` → none; untracked `.env` → none; empty value → none; no candidate's `redacted` equals or contains the full fake key.
- [ ] **Step 2:** FAIL. **Step 3:** Implement. **Step 4:** PASS. **Step 5:** Commit.

### Task 12: Secret rules

**Files:** Create `src/rules/supabase/{service-role-in-code,service-role-in-client,service-role-in-env}.ts`; modify `src/rules/index.ts`; tests `tests/unit/rules/service-role.test.ts`.

**Interfaces — Produces:** `serviceRoleInCode`, `serviceRoleInClient`, `serviceRoleInEnv`: all `critical`, mapping `code-literal` / `client-ref` / `env-literal` respectively. Message includes `redacted`; `hint`: rotate the key in the Supabase dashboard and load it server-side only. Fingerprint key = `redacted + ':' + variable` (never the raw value).

- [ ] **Step 1: Failing tests:** each candidate kind produces exactly one finding from exactly one rule, `critical`; serialized findings (`JSON.stringify`) never contain the full fake key from `tests/helpers/fake-keys.ts`; no candidates → none.
- [ ] **Step 2:** FAIL. **Step 3:** Implement and register. **Step 4:** PASS. **Step 5:** Commit.

### Task 13: Manifest extractor

**Files:** Create `src/extractors/manifest.ts`; modify `src/core/model.ts`; test `tests/unit/manifest.test.ts`.

**Interfaces — Produces:** `extractDependencies(files: ScannedFile[]): { dependencies: Dependency[]; diagnostics: Finding[] }`.
- `package.json`: `dependencies`, `devDependencies`, `optionalDependencies`, `peerDependencies`. Skipped (not returned): specs starting `workspace:`, `file:`, `link:`, `git+`, `git:`, `github:`, `http(s)://`; names whose scope maps to a registry in an `.npmrc` (`@scope:registry=…`, in the same or a parent scanned directory) other than npmjs. `npm:real@^1` resolves to name `real`.
- Every name is checked by `src/registry/names.ts` (`isValidNpmName`, `isValidPypiName`; npm: ≤214 chars, lowercase URL-safe, optional `@scope/`; PyPI: PEP 508 name grammar). Invalid → not returned, one `parse-error` diagnostic.
- `requirements*.txt`: a file containing `--index-url`/`-i`/`--extra-index-url` returns no dependencies (private index). Otherwise skip comments, blanks, `-e`, URLs, VCS lines, option lines; strip extras (`pkg[x]`), version specifiers, `; markers`, `--hash` continuations; follow `-r other.txt` among scanned files (cycle-safe).
- `pyproject.toml`: `[project].dependencies`, `[project.optional-dependencies]`, `[tool.poetry.dependencies]` (skip `python`, and table values with `path`/`git`/`url`), `[tool.poetry.group.*.dependencies]`.
- PyPI names normalized per PEP 503 (lowercase; runs of `-_.` → `-`). Line = first line of the file containing the declared name (helper `findLine`).
- Invalid JSON/TOML → one `parse-error` diagnostic for the file; other files unaffected.

- [ ] **Step 1: Failing tests:** each skip rule; alias; `"@acme/x"` with `.npmrc` `@acme:registry=https://npm.acme.dev/` skipped; `Flask_SQLAlchemy[async]>=3 ; python_version>"3.8"` → `flask-sqlalchemy`; `-r base.txt` pulled in; `-r` cycle terminates; poetry `python = "^3.11"` skipped; BOM-prefixed `package.json` parses; invalid JSON → diagnostic and no throw; CRLF `requirements.txt` correct lines; dependency named `../../evil` or containing `\u001b` → not returned, one diagnostic; requirements with `--extra-index-url https://x` → no dependencies.
- [ ] **Step 2:** FAIL. **Step 3:** Implement. **Step 4:** PASS. **Step 5:** Commit.

### Task 14: Registry client — lookups and resilience

**Files:** Create `src/registry/{client,npm,pypi}.ts`, `docs/decisions/0002-fail-open-registry.md`; test `tests/unit/registry-client.test.ts` (local `node:http` server with scripted responses; injected `sleep`).

**Interfaces — Consumes:** `RegistryClient`, `LookupResult`, `LookupCache`, `Ecosystem`, `UnverifiedReason` from `src/registry/types.ts` (Task 6). **Produces:**
```ts
export interface RegistryOptions { offline: boolean; needCreatedAt: boolean; maxBodyBytes?: number; baseUrls?: { npm: string; pypi: string }; sleep?: (ms: number) => Promise<void>;
  cache?: LookupCache; concurrency?: number; timeoutMs?: number; maxAttempts?: number; retryAfterCapMs?: number; breakerThreshold?: number }
export function createRegistryClient(opts: RegistryOptions): RegistryClient
```
Defaults: `https://registry.npmjs.org`, `https://pypi.org`, concurrency 8, timeout 10000, attempts 3, cap 30000, breaker 5, `maxBodyBytes` 64 MiB (decompressed; exceeded → `unverified too-large`). `UnverifiedReason` gains `'too-large'`. User-Agent `shiphound/<VERSION>`. npm (scope slash encoded `%2F`): when `needCreatedAt` (the age rule is enabled), `GET <base>/<name>` full document, `createdAt = time.created`; otherwise `HEAD <base>/<name>`, `createdAt: null`. `scan.ts` sets `needCreatedAt` from config. PyPI: `GET <base>/pypi/<normalized>/json`, `createdAt` = earliest `upload_time_iso_8601` across all release files (null if none). Results are memoized per run and concurrent identical lookups share one request. `LookupCache` is implemented in Task 15.

- [ ] **Step 0:** Resolved 2026-11-11: the abbreviated packument has keys `name`, `dist-tags`, `versions`, `modified` only (no `time`). Measured gzip transfer for the full document: `next` 2.4 MB, `zod` 0.46 MB. Record these in the ADR.
- [ ] **Step 1: Failing tests:** 200 → found with correct `createdAt` (npm and PyPI shapes); `needCreatedAt: false` sends `HEAD` (server sees method HEAD) and returns found with `createdAt: null`; HEAD 404 → not-found; body over `maxBodyBytes` → `unverified too-large`; request carries `User-Agent: shiphound/…`; 404 → `not-found` and no retry (server hit once); 429 with `Retry-After: 2` then 200 → found, `sleep` called with 2000; `Retry-After: 999` → sleep capped at 30000; 429 three times → `unverified rate-limited`; 500 then 200 → found; 500 ×3 → `server-error`; hung response → `timeout`; connection refused → `network`; after 5 consecutive network failures the next lookups return `unverified offline` with zero further server hits; 300 distinct names never exceed 8 concurrent connections (server tracks max); duplicate concurrent lookups hit the server once; `unverified()` lists each failed name once; a failed lookup is never `not-found`.
- [ ] **Step 2:** FAIL. **Step 3:** Implement (global `fetch` + `AbortSignal.timeout`, own small semaphore). **Step 4:** PASS. **Step 5:** Write the ADR (fail open vs closed, why only 404 counts); commit.

### Task 15: Registry cache and offline mode

**Files:** Create `src/registry/cache.ts`; modify `src/registry/client.ts`; test `tests/unit/registry-cache.test.ts`.

**Interfaces — Produces:** `createFileCache(dir: string, now?: () => number): LookupCache`; `defaultCacheDir(env?: NodeJS.ProcessEnv, platform?: NodeJS.Platform): string` (Windows `%LOCALAPPDATA%\shiphound`, macOS `~/Library/Caches/shiphound`, else `$XDG_CACHE_HOME` or `~/.cache` + `/shiphound`). Keys `<ecosystem>:<name>`; `found` TTL 24 h, `not-found` 1 h; `unverified` never stored; a corrupt cache file is ignored and rewritten. Client behavior: cache hit skips the network; `offline: true` never touches the network and answers from cache, else `unverified offline`.

- [ ] **Step 1: Failing tests:** set/get round-trips (dates revived); `found` expires after 24 h + 1 ms, `not-found` after 1 h + 1 ms (injected clock); `unverified` not persisted; corrupt file → miss, no throw; client with warm cache makes zero requests; `offline: true` with cold cache → `unverified offline` and zero requests; `defaultCacheDir` per platform.
- [ ] **Step 2:** FAIL. **Step 3:** Implement. **Step 4:** PASS. **Step 5:** Commit.

### Task 16: Dependency rules and unverified diagnostics

**Files:** Create `src/rules/deps/{not-found,recently-published}.ts`; modify `src/rules/index.ts`, `src/core/engine.ts`; tests `tests/unit/rules/deps.test.ts`.

**Interfaces — Consumes:** `RegistryClient`, `Dependency`. **Produces:** `depsNotFound` (`'deps/not-found'`, high), `depsRecentlyPublished` (`'deps/recently-published'`, medium). Both skip names matching any `config.allowPackages` entry (exact or glob, matched with `picomatch`, the same matcher used for `clientGlobs`/`serverGlobs`; add it as an explicit runtime dependency in Task 4) and look up each unique `(ecosystem, name)` once via `ctx.registry.lookup`. Recent = `createdAt` newer than `minPackageAgeDays` before now (`now` injectable via `ctx` is not needed: tests pass fixed dates relative to `Date.now()`); `createdAt: null` → no finding. After all rules, `runRules` appends one `diagnostic` finding per `ctx.registry.unverified()` entry for each matching dependency: `ruleId 'lookup-unverified'`, severity `low`, message includes the reason.

A `deps/not-found` finding for a scoped npm name has the hint "private package? add its scope to `allowPackages` or map it in `.npmrc`".

- [ ] **Step 1: Failing tests** (fake `RegistryClient`): `not-found` → 1 high finding at the dependency's file/line; scoped `@acme/x` not-found → hint mentions `allowPackages`; `allowPackages: ['@acme/*']` → no lookup for `@acme/x`; found → none; published 3 days ago with default 14 → medium; 30 days ago → none; `minPackageAgeDays: 60` flips the 30-day case; allowlisted name → no lookup call at all; unverified result → no `deps/*` finding but one `lookup-unverified` diagnostic naming the reason; same package in two manifests → one lookup, two findings.
- [ ] **Step 2:** FAIL. **Step 3:** Implement and register. **Step 4:** PASS. **Step 5:** Commit.

### Task 17: Terminal reporter

**Files:** Create `src/reporters/terminal.ts`; test `tests/unit/terminal.test.ts` (plus snapshot).

**Interfaces — Produces:**
```ts
export interface ScanReport { findings: Finding[]; unverified: Array<{ ecosystem: Ecosystem; name: string; reason: UnverifiedReason }>; filesScanned: number }
export function renderTerminal(report: ScanReport, opts: { color: boolean }): string
```
Findings grouped by file; each line `file:line  SEVERITY  rule-id  message` then the `hint` indented; a summary line (`N findings: X critical, …`); a separate "Unverified packages (could not be checked)" block listing name, ecosystem, reason when non-empty; "No findings" line when clean; a "Config changes" line listing disabled rules and severity overrides when any exist (`ScanReport` gains `configNotes: string[]`). All repo-derived strings go through `sanitize()`.

- [ ] **Step 1: Failing tests:** snapshot with `color:false` for a mixed report; a finding whose file path contains `\u001b[2J` and `\n::error::pwned` renders with no ESC character and no line starting with `::`; config notes shown when a rule is disabled; with `color:true` output contains `\u001b[`; with `color:false` it does not; clean report prints `No findings`; unverified block present only when entries exist.
- [ ] **Step 2:** FAIL. **Step 3:** Implement (tiny ANSI helper, no dependency). **Step 4:** PASS. **Step 5:** Commit.

### Task 18: SARIF reporter

**Files:** Create `src/reporters/sarif.ts`, `tests/fixtures/sarif-schema-2.1.0.json` (download from `https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json`); test `tests/unit/sarif.test.ts`; add dev dep `ajv`.

**Interfaces — Produces:** `renderSarif(report: ScanReport, rules: Rule[], opts: { repoUrl: string; version: string }): object` (SARIF 2.1.0 log). One run; `tool.driver.name 'shiphound'`, `version`; `driver.rules` for every registered rule plus `parse-error`, `lookup-unverified` and `rule-error` (ruling R1), each with `shortDescription`, `helpUri` `${repoUrl}#${rule.docs}`, `defaultConfiguration.level`, and `properties['security-severity']` (critical `"9.5"`, high `"8.0"`, medium `"5.5"`, low `"3.0"`). Results: `ruleId`, `level` per Global Constraints (diagnostics: parse-error → `warning`, lookup-unverified → `note`), `message.text`, `locations[0].physicalLocation` with `artifactLocation {uri, uriBaseId: '%SRCROOT%'}` and `region.startLine`, `partialFingerprints {'shiphound/v1': fingerprint}`.

- [ ] **Step 1: Failing tests:** output validates against the committed schema with `ajv`; level mapping for each severity; `security-severity` values; fingerprints equal `Finding.fingerprint`; every `ruleId` in results exists in `driver.rules`; uri is repo-relative with forward slashes; empty report is valid with `results: []`.
- [ ] **Step 2:** FAIL. **Step 3:** Implement. **Step 4:** PASS. **Step 5:** Commit.

### Task 19: Scan orchestrator and CLI

**Files:** Create `src/scan.ts`, `src/cli.ts`, `scripts/build.mjs` (esbuild: bundles `src/cli.ts` → `dist/cli.js` with shebang, defines `VERSION`, copies parser WASM if Task 2 required it); modify `package.json` (`build` runs the script); tests `tests/unit/scan.test.ts`, `tests/unit/cli.test.ts`.

**Interfaces — Produces:**
```ts
export interface ScanOptions { root: string; configPath?: string; failOn?: Severity; sarifFile?: string;
  offline: boolean; strictNetwork: boolean }
export interface ScanOutcome { exitCode: 0 | 1; report: ScanReport; sarif?: object }
export class UsageError extends Error {}
export function runScan(opts: ScanOptions, deps?: { registry?: RegistryClient }): Promise<ScanOutcome>
export function parseCliArgs(argv: string[], env?: NodeJS.ProcessEnv): { command: 'scan' | 'help' | 'version'; options: ScanOptions & { color: boolean } }
```
`runScan`: validates `root` is an existing directory (else `UsageError`), `loadConfig`, `scanRepo`, `buildModel`, `runRules(allRules, …)`, builds the report, computes `exitCode`; writes the SARIF file when `sarifFile` is set **before returning**, regardless of exit code. Registry base URLs may be overridden by env `SHIPHOUND_NPM_URL` / `SHIPHOUND_PYPI_URL` (test hook and mirror support); cache dir from env `SHIPHOUND_CACHE_DIR` if set, else `defaultCacheDir()`. `cli.ts` uses `node:util` `parseArgs`: `shiphound scan [path] [--config f] [--fail-on sev] [--sarif-file f] [--offline] [--strict-network] [--no-color]`, `--help`, `--version`; `NO_COLOR` env honored; `UsageError`/`ConfigError` → message on stderr, exit 2; unexpected error → exit 2 with generic message.

- [ ] **Step 1: Failing tests:** with a fake registry and a temp repo: clean → exit 0; a table without RLS → exit 1 and report contains `supabase/rls-disabled`; `failOn: 'critical'` makes the same repo exit 0; empty directory → exit 0; nonexistent path and a path that is a file → `UsageError`; SARIF file exists after an exit-1 run; `parseCliArgs` handles every flag and `NO_COLOR`; unknown flag → `UsageError`.
- [ ] **Step 2:** FAIL. **Step 3:** Implement; `npm run build` then `node dist/cli.js --version` prints the version. **Step 4:** PASS. **Step 5:** Commit.

### Task 20: Fixtures and end-to-end tests

**Files:** Create `scripts/materialize-fixture.mjs`, `tests/fixtures/vulnerable-app/**` (SQL migrations, `package.json` with a fake nonexistent and a brand-new dependency, `requirements.txt`, `supabase/config.toml` with a public bucket, a `"use client"` component referencing the service-role variable, a table without RLS plus `grant select … to anon`), `tests/fixtures/clean-app/**` (must include `app/api/admin/route.ts` using `process.env.SUPABASE_SERVICE_ROLE_KEY`, a table with RLS enabled then later re-enabled after a rename, and a scoped package listed in `allowPackages` by glob), `tests/fixtures/vulnerable-app.expected.json`, `tests/e2e/cli.test.ts`, `tests/e2e/redaction.test.ts`, `tests/helpers/fake-registry.ts`.

**Interfaces — Produces:** `materializeFixture(name: string, destDir: string): Promise<{ secrets: string[] }>` copies the fixture to `destDir` and writes the secret-bearing files (`.env`, `src/server-key.ts`) using values assembled at call time; returns the raw secret strings so tests can assert absence. `fake-registry.ts` starts an HTTP server answering npm/PyPI shapes (one package missing → 404, one created yesterday, the rest created in 2020).

- [ ] **Step 1: Failing tests:** spawn `node dist/cli.js scan <tmp>` against the fake registry (env `SHIPHOUND_NPM_URL`, `SHIPHOUND_PYPI_URL`, and a temp `SHIPHOUND_CACHE_DIR`): `vulnerable-app` → exit 1 and findings equal `vulnerable-app.expected.json` (ruleId, file, line) covering **every rule**; `clean-app` → exit 0, zero findings; invalid `shiphound.config.json` → exit 2; nonexistent path → exit 2; `--fail-on critical` on a repo with only high findings → exit 0; `clean-app` (which has at least one dependency) with `--offline` and a cold cache → exit 0 and stdout contains the unverified block; the same with `--strict-network` → exit 1; SARIF written and valid even when exit is 1; **redaction:** for every string in `secrets`, it appears in none of stdout, stderr, SARIF text or cache files.
- [ ] **Step 2:** Run → FAIL. **Step 3:** Build fixtures so each rule fires at least once; commit no secret-shaped literals. **Step 4:** PASS; run `git grep -nE "eyJ[A-Za-z0-9_-]{20,}\.eyJ|sb_secret_"` → no matches in the repo. **Step 5:** Commit.

### Task 21: GitHub Action

**Files:** Create `src/action.ts`, `src/reporters/summary.ts`, `action.yml`, `tests/unit/action.test.ts`, `tests/unit/summary.test.ts`; modify `scripts/build.mjs` (also bundle `dist/action.js`), commit `dist/`.

**Interfaces — Produces:** `readInputs(env: NodeJS.ProcessEnv): { failOn?: Severity; config?: string; sarifFile: string; offline: boolean; strictNetwork: boolean }` (reads `INPUT_FAIL-ON`, `INPUT_CONFIG`, `INPUT_SARIF-FILE` default `shiphound.sarif`, `INPUT_OFFLINE`, `INPUT_STRICT-NETWORK`); `writeOutputs(file: string | undefined, o: { sarifFile: string; findingsCount: number }): void` (appends `key=value` to `GITHUB_OUTPUT`). `renderSummary(report: ScanReport): string` (Markdown table: severity, rule, `file:line`, message; Markdown and HTML special characters in repo-derived strings escaped; capped at 200 rows with a "… N more" line). `action.yml`: `runs.using: node24`, `main: dist/action.js`; inputs/outputs per §8. Scans `GITHUB_WORKSPACE`; inputs override config-file values; appends `renderSummary` to `GITHUB_STEP_SUMMARY` when set; emits `::error::` when the threshold is exceeded and sets `process.exitCode = 1`, after the SARIF file and summary are written.

- [ ] **Step 1: Failing tests:** defaults; each input parsed incl. booleans `"true"`/`"false"`; `writeOutputs` appends both keys; invalid `fail-on` → clear error; input `fail-on: critical` beats a config file `failOn: low`; summary escapes `|`, `<script>` and backticks in a hostile file name; summary written before the failing exit.
- [ ] **Step 2:** FAIL. **Step 3:** Implement; `npm run build`; confirm `dist/action.js` runs: `GITHUB_WORKSPACE=<clean fixture copy> node dist/action.js` exits 0. **Step 4:** PASS. **Step 5:** Commit including `dist/`.

### Task 22: CI, release and secret guard

**Files:** Modify `.github/workflows/ci.yml`; create `.github/workflows/release.yml`, `.github/dependabot.yml`, `scripts/check-no-secrets.mjs`, `scripts/check-dist.mjs`; modify `vitest.config.ts`, `package.json`.

- [ ] **Step 1:** `check-no-secrets.mjs`: fail if any tracked file matches `eyJ[A-Za-z0-9_-]{20,}\.eyJ` or `sb_secret_` (excluding its own regex source); `check-dist.mjs`: rebuild and fail if `git diff --exit-code dist/` is non-empty. Add both to `npm run ci`.
- [ ] **Step 2:** Coverage thresholds in `vitest.config.ts` for `src/rules/**` and `src/extractors/**`: 90% lines, 85% branches (adjust only upward, never to hide gaps).
- [ ] **Step 3:** `ci.yml` on `pull_request` and `push` to `main`: matrix Node `[22, 24]` × `[ubuntu-latest, windows-latest]`; steps lint, format:check, typecheck, test (coverage), build, check-dist, check-no-secrets, `npm audit --omit=dev --audit-level=high`; `permissions: contents: read`; SHAs pinned.
- [ ] **Step 4:** `release.yml` on tags `v*`: Node 24, `npm install -g npm@^11.5.1` if the bundled npm is older, build, test, `npm publish --provenance --access public` with `permissions: contents: read, id-token: write` via npm trusted publishing (no token secret). All pinned actions must be releases that run on `node24`. `dependabot.yml` for `npm` and `github-actions`.
- [ ] **Step 5:** Verify: introduce a throwaway commit with a stale `dist/` on a branch → CI check-dist fails; revert. Push; all matrix jobs green. Commit.

### Task 23: Demo repo

**Files:** New public repo `shiphound-demo` (outside this repo): `supabase/migrations/*.sql`, `package.json`, `requirements.txt`, `src/**`, `.github/workflows/shiphound.yml`, `README.md`.

- [ ] **Step 1:** Early risk test on a scratch private repo: push one commit containing a fake Supabase-shaped key; if GitHub push protection blocks it, use the fallback order: a JWT with payload role `service_role` and a dummy signature; else a clearly fake `sb_secret_` value allowed via the push-protection bypass; else drop the secret flaw from the demo and keep the other seven rules. Delete the scratch repo.
- [ ] **Step 2:** Ask the user to create the public repo `shiphound-demo` and add it to this session (repositories cannot be created from here). `main` is clean (green). Workflow: `permissions: contents: read, security-events: write`; runs `<owner>/shiphound@main` (re-pinned to the release tag in Task 26), then `github/codeql-action/upload-sarif` with `if: always()` (pinned by SHA).
- [ ] **Step 3:** Branch `introduce-flaws` plants one flaw per rule; open a PR and **do not merge it**. Verify: the check is red, annotations appear on the PR lines, alerts appear in the Security tab. Capture screenshots into the demo README and this repo's README.
- [ ] **Step 4:** A `fixed` branch shows the green check. Commit and push.

### Task 24: Adversarial pass, bug record, ADRs

**Files:** Create `docs/bugs/0001-<slug>.md`; modify `docs/decisions/0001-real-postgres-parser.md`; tests in the owning unit-test files.

- [ ] **Step 1:** Read `docs/bugs/_log.md`. Then probe these areas with new failing-first tests: rename followed by drop of the old name; grant before the table exists; `grant … to anon` inside a dollar-quoted `DO` block (expected: not seen, documented); migration replay order for equal-prefix filenames; identifier case folding (`Notes` vs `notes`) across `create` and `alter`; fingerprint stability when blank lines shift a finding; `create policy` before its `create table` in file order; mixed CRLF/LF within one file; very large single-statement files near the 1 MiB cap.
- [ ] **Step 2:** For each genuine failure: write/keep the failing regression test, fix, re-run the full suite.
- [ ] **Step 3:** Write `docs/bugs/0001-<slug>.md` from the best real entry: symptom, how it was found, root cause, fix, regression test path. If no real defect surfaced, tell the user and document the closest genuine one with that stated plainly; do not fabricate.
- [ ] **Step 4:** Finalize ADR 0001 with measured numbers. Commit.

### Task 25: README, rule docs and fresh-clone check

**Files:** Create `README.md`, `scripts/gen-rule-docs.mjs`, `scripts/demo.mjs`, `tests/unit/docs-drift.test.ts`; modify `package.json` (`demo` script).

- [ ] **Step 1: Failing test** `docs-drift.test.ts`: the table between `<!-- rules:start -->` and `<!-- rules:end -->` in `README.md` equals the one generated from `allRules`; each rule has a README heading whose GitHub slug equals `rule.docs`.
- [ ] **Step 2:** FAIL. **Step 3:** README sections: what/why, quick start (`npx shiphound scan .`), `npm run demo` (materializes `vulnerable-app` and scans it offline), usage and flags, exit codes, config reference with the JSON Schema line, generated rule list plus a heading per rule, GitHub Action workflow (permissions, `upload-sarif`, public-repo/GHAS note), network/privacy behavior (including skipped private registries and indexes), the Supabase 2026 Data API grant change and how it affects `rls-disabled` severity, "How shiphound compares" (Supabase Security Advisor: live database, real grants; shiphound: code in CI before deploy; use both), CODEOWNERS advice for `shiphound.config.json`, demo screenshots, limitations (§13), trade-offs (link ADRs), "add a rule in 3 steps", the Claude skill (Task 27), MIT. **Step 4:** PASS.
- [ ] **Step 5:** Fresh-clone check: clone the GitHub repo to a new temp directory and run the README commands verbatim (`npm ci`, `npm run ci`, `npm run demo`); fix any gap. Commit.

### Task 26: Publish

**Files:** none new; version tag.

- [ ] **Step 1:** Ask the user for the explicit go-ahead to publish; re-run the Task 1 name checks (npm `shiphound` and `ship-hound`, PyPI, GitHub). Ask the user to make the main repo public (ruling R8).
- [ ] **Step 2:** `npm pack --dry-run`: tarball contains `dist/`, `skills/`, `shiphound.schema.json`, `README.md`, `LICENSE` and no `tests/` or secrets. Check current npm docs on whether trusted publishing works for a package's first version. If yes, the user configures the trusted publisher (repo, `release.yml`) on npmjs.com. If not, the user publishes `0.1.0` manually from their machine with 2FA, then configures trusted publishing for later versions. No long-lived npm token is stored anywhere.
- [ ] **Step 3:** Tag `v0.1.0` and push; release workflow publishes with provenance. Create a floating `v0` tag; GitHub release notes. A GitHub Marketplace listing is optional: only if the user wants it, check the action name is unique first.
- [ ] **Step 4:** Verify in an empty temp dir: `npx shiphound@0.1.0 --version` prints `0.1.0`. Re-pin the demo repo workflow to `@v0.1.0` and confirm its checks still behave.

### Task 27: Claude skill

**Files:** Create `skills/shiphound/SKILL.md`, `docs/skill-walkthrough.md`; modify `README.md`.

- [ ] **Step 1:** Check the current skill format and install flow (frontmatter fields, location, plugin packaging) from current documentation before writing.
- [ ] **Step 2:** Write `SKILL.md`: when to use (Supabase/security audits, dependency checks, before adding a package); run `npx shiphound scan . --sarif-file shiphound.sarif`; read findings; per-rule fix guidance (enable RLS via a new migration, replace `using (true)` with an ownership check, move service-role usage server-side, make buckets private, remove/verify unknown packages); never print full secrets; advise rotating any leaked key; treat unverified packages as unchecked, not safe.
- [ ] **Step 3:** Manual walkthrough: materialize `vulnerable-app`, ask Claude to use the skill, record the transcript summary and outcome in `docs/skill-walkthrough.md`. README install section. Commit.
