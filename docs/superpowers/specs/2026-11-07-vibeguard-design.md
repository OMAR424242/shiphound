# vibeguard — Design Spec

Date: 2026-11-07
Status: Draft for user review (no product code written yet)

## 1. Purpose and success criteria

vibeguard is an open-source, MIT-licensed TypeScript developer tool, shipped as an npm CLI and as a GitHub Action. It statically scans a repository's code (no live database connection) for:

1. **Supabase security misconfigurations** in SQL migrations, env files, `supabase/config.toml` and client code.
2. **Hallucinated or suspicious dependencies** ("slopsquatting") in npm (`package.json`) and PyPI (`requirements.txt`, `pyproject.toml`) manifests.

It produces a readable terminal report, SARIF 2.1.0 (for the GitHub Security tab and PR line annotations), and a non-zero exit code when any finding meets or exceeds a configurable severity, so CI can block a merge.

**Audience and goal.** This is a flagship portfolio project for internship applications. Recruiters must be able to see engineering evidence: tests, CI, a README that works from a fresh clone, and documented trade-offs.

**Definition of done**
- Unit tests for every rule, plus fixture repos with planted flaws.
- GitHub Actions CI running lint and tests on every PR.
- README that works from a fresh clone: install, usage, rule list, limitations.
- A public demo repo with planted flaws showing the Action blocking a PR.
- One documented trade-off and one documented real bug with its fix and regression test.
- Published to npm as `vibeguard` (name availability verified; see §12).
- A Claude skill (`skills/vibeguard/SKILL.md`) that wraps the published CLI so Claude can run scans and fix findings (see §11).

**Fixed constraints:** TypeScript on Node LTS; code scan only in v1; Supabase only in v1; never commit secrets; registry lookups handle rate limits and offline mode gracefully; rules are modular and addable without touching the engine; MIT license.

**Non-goals for v1:** live database scanning, Firebase, lockfile scanning, inline suppression comments, YAML config, Supabase edge-function analysis, JS-defined policies, JSON reporter.

## 2. Decisions made during brainstorming

| # | Decision | Chosen | Rejected |
|---|---|---|---|
| 1 | Package name | `vibeguard` (unclaimed on npm at 2026-11-06) | repo-sentinel, supa* names |
| 2 | RLS across migrations | Replay all migrations in filename order; judge the final schema state | Per-file judging (false positives) |
| 3 | SQL parsing | Real Postgres parser (WASM, MIT); unparseable file becomes a `parse-error` warning | Regex/tokenizer; generic `node-sql-parser` |
| 4 | Registry failures | Fail open, loudly: packages become "unverified", listed in report and SARIF; `--strict-network` makes them fail | Fail closed; fail open silently |
| 5 | Action packaging | JavaScript action with esbuild-bundled, committed `dist/`; CI fails on stale `dist/` | Composite action running `npx` |
| 6 | Configuration | One `vibeguard.config.json`, zod-validated, with JSON Schema; no inline suppressions | Inline ignore comments; flags only |
| 7 | Architecture | Extractors build a `ProjectModel`; rules are pure functions over it; registry is an injected port | Per-file visitor pipeline |

## 3. Architecture

Single package. Layout:

```
src/
  core/        scanner.ts  engine.ts  config.ts  types.ts  exit.ts
  extractors/  sql.ts  env.ts  source.ts  manifest.ts  toml.ts
  rules/       index.ts  supabase/*.ts  deps/*.ts      (one file per rule)
  registry/    client.ts  npm.ts  pypi.ts  cache.ts
  reporters/   terminal.ts  sarif.ts
  cli.ts       action.ts                               (thin entry points)
tests/         unit/  e2e/  fixtures/
skills/        vibeguard/SKILL.md                      (Claude skill; built last)
docs/          decisions/  bugs/  superpowers/specs/
action.yml  dist/  vibeguard.schema.json  LICENSE  README.md
```

### Data flow
1. Load config (zod-validated). CLI flags override file values.
2. `scanner` walks the repo, applies ignore globs and size caps, and classifies files by kind: `sql`, `env`, `source` (ts/tsx/js/jsx), `manifest`, `toml`.
3. `extractors` parse each file once and produce a `ProjectModel`:
   - `SchemaState`: tables, RLS flags, policies and buckets, from replaying migrations in order.
   - secret candidates and env-variable references, each with a location.
   - dependency list per ecosystem, each with a location.
4. `engine` runs each enabled rule as `rule.check(model, ctx) -> Finding[]` (sync or async). `ctx` carries config and the injected `RegistryClient`.
5. `reporters` render findings (terminal, SARIF).
6. `exitCode(findings, failOn, strictNetwork)` decides the exit status.

### Boundaries
- Rules are pure: no filesystem, no network, no global state.
- Extractors only extract; they never judge.
- `cli.ts` and `action.ts` only wire components together; all logic is shared.
- Adding a rule means adding one file in `rules/` and one line in `rules/index.ts`. The engine is not modified. The list is explicit (not directory-scanned) because the Action's esbuild bundle cannot discover files at runtime.

### Core types
```ts
type Severity = 'critical' | 'high' | 'medium' | 'low';

interface Finding {
  ruleId: string;          // e.g. 'supabase/rls-disabled'
  severity: Severity;
  message: string;
  file: string;            // repo-relative, forward slashes
  line: number;
  fingerprint: string;     // stable hash, independent of line number
  hint?: string;           // one-line fix
}

interface Rule {
  id: string;
  defaultSeverity: Severity;
  title: string;
  docs: string;            // README anchor / helpUri
  check(model: ProjectModel, ctx: RuleContext): Finding[] | Promise<Finding[]>;
}
```
Engine-level pseudo-findings (not rules; they appear in output but are not user-toggleable rules):
- `parse-error` (warning): a file could not be parsed or exceeded a cap.
- `lookup-unverified` (note): a registry lookup was inconclusive. Counts as a failure only under `--strict-network`.

## 4. Rule catalog

Default severities are overridable per rule in config. `failOn` default is `high`.

| Rule id | Default | Detects |
|---|---|---|
| `supabase/rls-disabled` | high | A table in an exposed schema (default `public`, configurable via `exposedSchemas`) for which RLS is never enabled in the final replayed state. Reported at its `CREATE TABLE`. |
| `supabase/permissive-policy` | high; medium when the command is `SELECT` only | A policy whose `USING` or `WITH CHECK` is a constant `true`, granted to `anon`, `authenticated`, or `PUBLIC`. Policies `TO service_role` are ignored. `SELECT ... using (true)` is a common legitimate public-read pattern, hence the lower severity. |
| `supabase/service-role-in-code` | critical | A real service-role credential literal in any source file: a JWT whose decoded payload has `role == "service_role"`, or an `sb_secret_...` key. Decoding avoids matching the ordinary anon key. |
| `supabase/service-role-in-client` | critical | `SUPABASE_SERVICE_ROLE_KEY` (or a public-prefixed variant) referenced in client code. Client code means: a file with a `"use client"` directive, a `NEXT_PUBLIC_` / `VITE_` / `EXPO_PUBLIC_` prefixed variable, or a path matching configured `clientGlobs`. |
| `supabase/service-role-in-env` | critical | A service-role value in a committed `.env*` file. `.env.example`, `.env.sample` and `.env.template` are excluded. Tracked-ness is decided with `git ls-files` when available, otherwise by parsing `.gitignore`, so gitignored local `.env` files are not flagged. |
| `supabase/public-bucket` | medium | `storage.buckets` rows inserted or updated with `public = true`, in migrations or in `supabase/config.toml`. |
| `deps/not-found` | high | A package for which npm or PyPI returns a definitive HTTP 404. |
| `deps/recently-published` | medium | A package whose first publish is younger than `minPackageAgeDays` (default 14). Uses the package creation date, not the latest version date. |

### Dependency inputs
- `package.json`: `dependencies`, `devDependencies`, `optionalDependencies`, `peerDependencies`.
- `requirements.txt`, including `-r` includes; `-e`, URL and VCS lines are skipped.
- `pyproject.toml`: PEP 621 `[project]` and Poetry dependency tables.
- PyPI names are normalized per PEP 503.
- Never looked up: `workspace:`, `file:`, `git+`, URL tarballs, and scopes mapped to a custom registry in `.npmrc`. `npm:` aliases resolve to their target. `allowPackages` exempts named packages from both dependency rules.

## 5. Registry client

`lookup(ecosystem, name)` returns one of:
- `{ status: 'found', createdAt }`
- `{ status: 'not-found' }` — **only** for a definitive HTTP 404. A failed lookup never yields not-found.
- `{ status: 'unverified', reason: 'rate-limited' | 'timeout' | 'network' | 'server-error' | 'offline' }`

Endpoints:
- npm: `GET https://registry.npmjs.org/<name>`, reading `time.created`. The full document is needed for `time`; popular packages are large. Mitigation: one fetch per package, a concurrency cap, and the cache. (To verify in the smoke test: whether the abbreviated format omits `time`; if so, use it only when the age check is disabled.)
- PyPI: `GET https://pypi.org/pypi/<name>/json`, taking the earliest `upload_time` across all release files.

Resilience:
- 8 concurrent requests; 10 s timeout; at most 3 attempts with exponential backoff and jitter.
- `Retry-After` honored, capped at 30 s so a run cannot hang.
- Circuit breaker: after several consecutive network failures the remaining lookups return `unverified: offline` immediately.
- `--offline`: no network; cache only; everything else reported as unverified.
- On-disk cache in the OS cache directory. `found` TTL 24 h, `not-found` TTL 1 h, `unverified` never cached.
- No telemetry. Only package names are sent, in the URL path, to the public registries.

## 6. Output and exit codes

**Terminal report:** findings grouped by file with colored severity, `file:line`, rule id and a one-line fix hint; a summary line; a distinct block listing unverified packages. Honors `NO_COLOR` and `--no-color`.

**SARIF 2.1.0** (`--sarif-file <path>`):
- One run; `tool.driver.rules` generated from the rule catalog with `helpUri` pointing at the README anchor.
- Level mapping: critical and high → `error`; medium → `warning`; low and notes → `note`.
- Each rule carries a numeric `security-severity` so GitHub buckets alerts correctly.
- `partialFingerprints` use the stable fingerprint (hash of rule id, file and identifying content, not line number) so alerts do not reopen when code shifts.
- Locations use repo-relative URIs with `uriBaseId: %SRCROOT%`.

**Exit codes:** `0` no finding at or above `failOn`; `1` at least one such finding; `2` usage or config error.

**Secret redaction (hard requirement).** No output format (terminal, SARIF, logs, error messages) may contain a full secret value. Findings show at most a short prefix plus location. A test plants a secret in a fixture and asserts it appears in none of the outputs.

**Input limits.** Per-file size cap (default 1 MiB), an overall file-count cap, and skipped binary files. A capped or unparseable file becomes a `parse-error` warning and never crashes the run.

## 7. Configuration

`vibeguard.config.json` at the repo root, validated with zod, with a published JSON Schema (`vibeguard.schema.json`) for editor autocomplete. CLI flags override the file.

```jsonc
{
  "failOn": "high",                 // critical | high | medium | low
  "minPackageAgeDays": 14,
  "exposedSchemas": ["public"],
  "ignore": ["tests/**", "**/fixtures/**"],
  "clientGlobs": ["src/**", "app/**", "pages/**", "components/**"],
  "allowPackages": ["@mycompany/internal-lib"],
  "rules": {
    "supabase/public-bucket": { "enabled": true, "severity": "low" }
  }
}
```

CLI: `vibeguard scan [path] [--config <file>] [--fail-on <sev>] [--sarif-file <path>] [--offline] [--strict-network] [--no-color]`.

## 8. GitHub Action

- `action.yml` (JavaScript action) runs `dist/action.js`, an esbuild bundle of the same core the CLI uses. The Node runtime version (node20 vs node24) is confirmed at plan time.
- Inputs: `fail-on`, `config`, `sarif-file` (default `vibeguard.sarif`), `offline`, `strict-network`.
- Outputs: `sarif-file`, `findings-count`.
- It always writes the SARIF file before failing, so a following `github/codeql-action/upload-sarif` step with `if: always()` still uploads when the check blocks the merge.
- Documented workflow permissions: `contents: read`, `security-events: write`.
- Code-scanning results on PRs require a public repo, or GitHub Advanced Security on a private one. The demo repo is public.

## 9. Testing strategy (Vitest)

- **Per-rule unit tests**, table-driven: positive, negative and edge cases. SQL edge cases include quoted identifiers, `if not exists`, schema-qualified names, comments containing `using (true)`, RLS enabled in a later migration, and dollar-quoted `DO` blocks.
- **Extractor tests** for migration replay ordering and later `ALTER`s.
- **Registry client tests** against a local fake HTTP server: 404, 429 with `Retry-After`, timeout, 5xx, circuit-breaker trip, cache TTL, `--offline`. The suite never touches the real internet.
- **Reporter tests:** SARIF validated against the official SARIF JSON schema; terminal output snapshot-tested with `NO_COLOR`.
- **Redaction test** (see §6).
- **Fixture repos:** `vulnerable-app` triggers every rule and is compared to a golden expected-findings file; `clean-app` must yield zero findings. Fixture secrets are assembled at test time from parts so no secret-shaped literal is committed.
- **End-to-end:** spawn the real CLI on fixtures and assert exit codes `0`, `1` and `2` and SARIF output.
- **Docs-drift test:** fails if the README rule table differs from the rule catalog (the table is generated from rule metadata).
- Coverage gate enforced in CI for `rules/` and `extractors/`.

## 10. CI and release

`ci.yml` on every PR and push to main:
- Matrix: Node 22 and 24 on Ubuntu and Windows.
- Steps: eslint, prettier check, `tsc --noEmit`, tests with coverage gate, build, stale-`dist/` check, `npm audit --omit=dev`.
- Actions pinned by commit SHA; least-privilege `permissions`; Dependabot for npm and Actions.

`release.yml` on a version tag: build, test, `npm publish --provenance`. The actual publish runs only after the user's explicit go-ahead.

## 11. Portfolio deliverables

- **Demo repo `vibeguard-demo` (public):** a small Supabase-style app with planted flaws. One open, never-merged PR introduces the flaws and shows the failing check, PR line annotations and Security tab alerts, with screenshots in the README. A fixed branch shows the green check. Risk: GitHub push protection may reject even a fake Supabase-shaped key; test early and have a fallback.
- **Trade-off record:** `docs/decisions/0001-real-postgres-parser.md` — accuracy and install weight vs zero dependencies, with the parse-failure behavior. A short second record covers fail-open registry behavior.
- **Bug record:** `docs/bugs/0001-<slug>.md` describing a **real** bug found while building, with the fix and a regression test written before the fix. The plan reserves an adversarial-testing pass over SQL replay and fingerprint logic. If no real bug surfaces, the closest genuine one is documented; no bug is fabricated.
- **Claude skill (`skills/vibeguard/SKILL.md`):** a thin wrapper around the published CLI, not a second implementation. It instructs Claude when to run it (security audits of Supabase code, dependency checks, before adding a package), how to run `npx vibeguard scan . --sarif-file <path>`, how to read the output, and how to fix each rule (for example, writing the migration that enables RLS, or moving a key out of client code). It must never print a full secret and must advise rotating any leaked key. It is built last, after the CLI is published, because it calls the published package. Validation is a manual walkthrough against `vulnerable-app` recorded in the README; no extra test infrastructure. The README documents how to install the skill. An MCP server version is out of scope (v2 idea).
- **README:** one-command quick start, usage, config reference, generated rule list, Action workflow example, network and privacy behavior, limitations, "add a rule in 3 steps", MIT license.

## 12. Security and operational risks

| Risk | Mitigation |
|---|---|
| Package names sent to public registries (private names may leak) | Skip private-looking specs; `allowPackages`; `.npmrc` custom registries skipped; `--offline`; documented in README |
| Report leaks the secret it found | Redaction rule and test (§6) |
| Rate limits, outages | Retries, backoff, circuit breaker, cache, fail-open (§5) |
| Hostile input files | Size and count caps; `parse-error` instead of crash |
| Own supply chain | Few dependencies; lockfile; pinned versions; `npm audit` in CI; publish with provenance |
| Publishing credentials | Never committed; npm trusted publishing (OIDC) if available, else a scoped token held as a GitHub secret |
| Action over-permission | Minimum token permissions, documented |
| False confidence | Limitations section states it is a static check with false negatives and positives |

## 13. Known limitations (go in the README)

Code scan only (no live DB state); migrations assumed to apply in filename order; `DROP`/`DISABLE ROW LEVEL SECURITY` and policy drops in later migrations are not tracked; no inline suppressions; no lockfile scanning; no edge-function or JS-defined policy analysis; `.env` tracked-ness is approximate without git; Supabase only.

## 14. Prerequisites and delivery order

Prerequisites (not yet present on this machine): Node 24 LTS (Node 22 also tested), GitHub CLI, a GitHub account and repo, an npm account with 2FA. Git is installed.

Milestones (detailed in the implementation plan):
1. Repo setup, tooling, CI skeleton, license, `npm publish --dry-run` name check.
2. Core types, scanner, config.
3. SQL extractor and the RLS, policy and bucket rules.
4. Secret extractors and service-role rules.
5. Registry client and dependency rules.
6. Reporters and CLI.
7. Action and `dist/`.
8. Demo repo.
9. Adversarial-testing pass, docs, README, release.
10. Claude skill (after the npm publish), with README install section and the recorded walkthrough.

## 15. Items to verify at plan time

- Parser smoke test: pick between `libpg-query`, `@libpg-query/parser` and `@supabase/pg-parser`; confirm WASM, bundle size, esbuild compatibility, and Windows install.
- npm abbreviated packument contents (does it include `time`?).
- Current Action runtime (node20 vs node24).
- npm trusted-publishing availability and setup.
- GitHub push protection behavior on fake Supabase-shaped keys.
- GitHub repo and Marketplace name availability for `vibeguard`.
- Current Node LTS lines.
- Current Claude skill file format and install flow (frontmatter fields, folder location, plugin packaging) before writing `SKILL.md`.
