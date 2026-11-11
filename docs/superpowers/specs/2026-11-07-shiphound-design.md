# shiphound — Design Spec

Date: 2026-11-07 (revision 2: 2026-11-11, see §16)
Status: Draft for user review (no product code written yet)

## 1. Purpose and success criteria

shiphound is an open-source, MIT-licensed TypeScript developer tool, shipped as an npm CLI and as a GitHub Action. It statically scans a repository's code (no live database connection) for:

1. **Supabase security misconfigurations** in SQL migrations, env files, `supabase/config.toml` and client code.
2. **Hallucinated or suspicious dependencies** ("slopsquatting") in npm (`package.json`) and PyPI (`requirements.txt`, `pyproject.toml`) manifests.

It produces a readable terminal report, SARIF 2.1.0 (for the GitHub Security tab and PR line annotations), and a non-zero exit code when any finding meets or exceeds a configurable severity, so CI can block a merge.

**Audience and goal.** This is a flagship portfolio project for internship applications. Recruiters must be able to see engineering evidence: tests, CI, a README that works from a fresh clone, and documented trade-offs.

**Definition of done**
- Unit tests for every rule, plus fixture repos with planted flaws.
- GitHub Actions CI running lint and tests on every PR.
- README that works from a fresh clone: install, usage, rule list, limitations, comparison with related tools.
- A public demo repo with planted flaws showing the Action blocking a PR.
- One documented trade-off and one documented real bug with its fix and regression test.
- Published to npm as `shiphound` (name availability verified; see §12).
- A Claude skill (`skills/shiphound/SKILL.md`) that wraps the published CLI so Claude can run scans and fix findings (see §11).

**Fixed constraints:** TypeScript on Node LTS; code scan only in v1; Supabase only in v1; never commit secrets; registry lookups handle rate limits and offline mode gracefully; rules are modular and addable without touching the engine; MIT license.

**Non-goals for v1:** live database scanning, Firebase, lockfile scanning, inline suppression comments, baseline files, YAML config, Supabase edge-function analysis, JS-defined policies, JSON reporter, view `security_invoker` and `user_metadata` policy rules (v1.1 candidates).

## 2. Decisions made during brainstorming

| # | Decision | Chosen | Rejected |
|---|---|---|---|
| 1 | Package name | `shiphound` (see §12 for the checks) | `vibeguard` (`vibe-guard` exists on npm, so npm's similarity check would likely block it; the name is also crowded on npm, PyPI and GitHub) |
| 2 | RLS across migrations | Replay all migrations in filename order; judge the final schema state | Per-file judging (false positives) |
| 3 | SQL parsing | Real Postgres parser (WASM, MIT); unparseable file becomes a `parse-error` warning | Regex/tokenizer; generic `node-sql-parser` |
| 4 | Registry failures | Fail open, loudly: packages become "unverified", listed in report and SARIF; `--strict-network` makes them fail | Fail closed; fail open silently |
| 5 | Action packaging | JavaScript action (`node24`) with esbuild-bundled, committed `dist/`; CI fails on stale `dist/` | Composite action running `npx` |
| 6 | Configuration | One `shiphound.config.json`, zod-validated, with JSON Schema; no inline suppressions | Inline ignore comments; flags only |
| 7 | Architecture | Extractors build a `ProjectModel`; rules are pure functions over it; registry is an injected port | Per-file visitor pipeline |
| 8 | Client-code detection | Explicit signals only (`"use client"`, public env prefixes, user `clientGlobs`); server markers always win | Broad default path globs (flag Next.js API routes) |

## 3. Architecture

Single package. Layout:

```
src/
  core/        scanner.ts  engine.ts  config.ts  types.ts  exit.ts  sanitize.ts
  extractors/  sql.ts  env.ts  source.ts  manifest.ts  toml.ts
  rules/       index.ts  supabase/*.ts  deps/*.ts      (one file per rule)
  registry/    client.ts  npm.ts  pypi.ts  cache.ts  names.ts
  reporters/   terminal.ts  sarif.ts  summary.ts
  cli.ts       action.ts                               (thin entry points)
tests/         unit/  e2e/  fixtures/
skills/        shiphound/SKILL.md                      (Claude skill; built last)
docs/          decisions/  bugs/  superpowers/specs/
action.yml  dist/  shiphound.schema.json  LICENSE  README.md
```

### Data flow
1. Load config (zod-validated). CLI flags and Action inputs override file values.
2. `scanner` walks the repo, applies ignore globs and size caps, and classifies files by kind: `sql`, `env`, `source` (ts/tsx/js/jsx/mjs/cjs/vue/svelte/astro), `manifest`, `toml`, `npmrc`, and `text` (any other non-binary file, used only for secret literals).
3. `extractors` parse each file once and produce a `ProjectModel`:
   - `SchemaState`: tables, RLS flags, grants, policies and buckets, from replaying migrations in order.
   - secret candidates and env-variable references, each with a location.
   - dependency list per ecosystem, each with a location.
4. `engine` runs each enabled rule as `rule.check(model, ctx) -> Finding[]` (sync or async). `ctx` carries config and the injected `RegistryClient`.
5. `reporters` render findings (terminal, SARIF, Action job summary). Every string that came from the scanned repo passes through `sanitize()` first (§6).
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
- `rule-error` (error): a rule crashed. Always fails the run, so a broken scanner never reports green.

## 4. Rule catalog

Default severities are overridable per rule in config. `failOn` default is `high`.

| Rule id | Default | Detects |
|---|---|---|
| `supabase/rls-disabled` | high; critical / low by grants (below) | A table in an exposed schema (default `public`, configurable via `exposedSchemas`) for which RLS is off in the final replayed state. Reported at its `CREATE TABLE`. |
| `supabase/permissive-policy` | high; medium when the command is `SELECT` only | A policy whose `USING` or `WITH CHECK` is a constant `true`, granted to `anon`, `authenticated`, or `PUBLIC`. Policies `TO service_role` are ignored. `SELECT ... using (true)` is a common legitimate public-read pattern, hence the lower severity. |
| `supabase/service-role-in-code` | critical | A real service-role credential literal in any scanned text file (source, config, JSON, YAML, HTML, Python, etc.): a JWT whose decoded payload has `role == "service_role"`, or an `sb_secret_...` key. Decoding avoids matching the anon key; `sb_publishable_` keys are never flagged. |
| `supabase/service-role-in-client` | critical | An identifier containing `SERVICE_ROLE` referenced in client code (definition below). |
| `supabase/service-role-in-env` | critical | A service-role value in a committed `.env*` file. `.env.example`, `.env.sample` and `.env.template` are excluded. Tracked-ness is decided with `git ls-files` when available, otherwise by parsing `.gitignore`, so gitignored local `.env` files are not flagged. |
| `supabase/public-bucket` | medium | `storage.buckets` rows inserted or updated with `public = true`, in migrations or in `supabase/config.toml`. |
| `deps/not-found` | high | A package for which npm or PyPI returns a definitive HTTP 404. |
| `deps/recently-published` | medium | A package whose first publish is younger than `minPackageAgeDays` (default 14). Uses the package creation date, not the latest version date. |

### RLS severity and Data API grants
Supabase changed its defaults in 2026. On older projects, new `public` tables are automatically granted to `anon` and `authenticated`, so a table without RLS is readable by anyone with the public key. On newer projects, a table is reachable only after an explicit `GRANT`. A code scan cannot see which default a project has, so severity follows what the migrations show:
- **critical:** RLS off and an explicit `GRANT` of any table privilege to `anon`, `authenticated` or `PUBLIC` survives replay.
- **low:** RLS off, no surviving grant to those roles, and the migrations contain `ALTER DEFAULT PRIVILEGES ... IN SCHEMA <schema> REVOKE ... FROM anon/authenticated` (the opt-in to the new default) before the table is created, or a `REVOKE ALL` on the table from those roles after any grant.
- **high:** otherwise (the project default is unknown, so the older auto-grant default is assumed).

The message states which case applied. The README explains the Supabase change.

### Client-code definition (`service-role-in-client`)
A file is client code when any of these hold, unless a server marker applies:
- it starts with a `"use client"` / `'use client'` directive;
- the referenced identifier carries a public prefix: `NEXT_PUBLIC_`, `VITE_`, `EXPO_PUBLIC_`, `REACT_APP_`, `NUXT_PUBLIC_`, `PUBLIC_`, `GATSBY_` (a public prefix is flagged in any file, because the build inlines it into browser code);
- its path matches a user-configured `clientGlobs` entry (default: empty).

Server markers (override the directive and glob signals, not the public-prefix signal): a `"use server"` directive, an `import 'server-only'`, or a path matching `serverGlobs` (default `["**/app/**/route.{ts,js}", "**/pages/api/**", "supabase/functions/**", "**/*.server.{ts,js}", "server/**", "**/middleware.{ts,js}"]`).

### Dependency inputs
- `package.json`: `dependencies`, `devDependencies`, `optionalDependencies`, `peerDependencies`.
- `requirements.txt`, including `-r` includes; `-e`, URL and VCS lines are skipped. A requirements file that sets `--index-url` or `--extra-index-url` is skipped (its packages may be private), the same way `.npmrc` custom registries are; the README documents this.
- `pyproject.toml`: PEP 621 `[project]` and Poetry dependency tables.
- PyPI names are normalized per PEP 503.
- Names are validated against npm and PyPI name grammar before any lookup. An invalid name is never sent to a registry; it becomes a `parse-error` diagnostic.
- Never looked up: `workspace:`, `file:`, `git+`, URL tarballs, and scopes mapped to a custom registry in `.npmrc`. `npm:` aliases resolve to their target. `allowPackages` exempts packages from both dependency rules and supports globs (`@acme/*`).
- A 404 on a scoped npm package adds a hint: "private package? add its scope to `allowPackages` or map it in `.npmrc`".

## 5. Registry client

`lookup(ecosystem, name)` returns one of:
- `{ status: 'found', createdAt }`
- `{ status: 'not-found' }` — **only** for a definitive HTTP 404. A failed lookup never yields not-found.
- `{ status: 'unverified', reason: 'rate-limited' | 'timeout' | 'network' | 'server-error' | 'offline' | 'too-large' }`

Endpoints (measured 2026-11-11):
- npm: the abbreviated packument has no `time` field, so it cannot give the creation date. When `deps/recently-published` is enabled: `GET https://registry.npmjs.org/<name>` (full document, gzip-compressed; Node `fetch` requests gzip by default), reading `time.created`. Transfer sizes are moderate (`next` 2.4 MB compressed, 31.5 MB decompressed). When the age rule is disabled: `HEAD https://registry.npmjs.org/<name>` (existence only, no body). Decompressed body cap 64 MiB; larger becomes `unverified: too-large`.
- PyPI: `GET https://pypi.org/pypi/<name>/json`, taking the earliest `upload_time_iso_8601` across all release files.

Resilience:
- 8 concurrent requests; 10 s timeout; at most 3 attempts with exponential backoff and jitter.
- `Retry-After` honored, capped at 30 s so a run cannot hang.
- Circuit breaker: after 5 consecutive network failures the remaining lookups return `unverified: offline` immediately.
- `--offline`: no network; cache only; everything else reported as unverified.
- On-disk cache in the OS cache directory. `found` TTL 24 h, `not-found` 1 h, `unverified` never cached.
- No telemetry. Only validated package names are sent, in the URL path, to the public registries. A generic `User-Agent` (`shiphound/<version>`) with no user data.

## 6. Output and exit codes

**Terminal report:** findings grouped by file with colored severity, `file:line`, rule id and a one-line fix hint; a summary line; a distinct block listing unverified packages. Honors `NO_COLOR` and `--no-color`.

**SARIF 2.1.0** (`--sarif-file <path>`):
- One run; `tool.driver.rules` generated from the rule catalog with `helpUri` pointing at the README anchor.
- Level mapping: critical and high → `error`; medium → `warning`; low and notes → `note`.
- Each rule carries a numeric `security-severity` so GitHub buckets alerts correctly.
- `partialFingerprints` use the stable fingerprint (hash of rule id, file and identifying content, not line number) so alerts do not reopen when code shifts.
- Locations use repo-relative URIs with `uriBaseId: %SRCROOT%`.

**Action job summary:** the Action appends a Markdown table of findings to `GITHUB_STEP_SUMMARY`. This makes results visible on private repos where code scanning is unavailable. Markdown special characters in repo-derived strings are escaped.

**Exit codes:** `0` no finding at or above `failOn`; `1` at least one such finding, or any `rule-error`; `2` usage or config error.

**Secret redaction (hard requirement).** No output format (terminal, SARIF, job summary, logs, error messages, cache files) may contain a full secret value. Findings show at most a 6-character prefix plus location. A test plants a secret in a fixture and asserts it appears in none of the outputs.

**Output sanitization (hard requirement).** File paths, SQL identifiers, policy names, bucket ids and package names come from untrusted repositories, including PR authors. Before rendering, `sanitize()` removes C0/C1 control characters (including ANSI escapes and newlines) and truncates to 200 characters. In the Action, this also prevents injected `::workflow-command::` lines. A test feeds hostile names through every reporter.

**Input limits.** Per-file size cap (default 1 MiB), an overall file-count cap (20 000), and skipped binary files. A capped or unparseable file becomes a `parse-error` warning and never crashes the run.

## 7. Configuration

`shiphound.config.json` at the repo root, validated with zod, with a published JSON Schema (`shiphound.schema.json`) for editor autocomplete. CLI flags and Action inputs override the file.

```jsonc
{
  "failOn": "high",                 // critical | high | medium | low
  "minPackageAgeDays": 14,
  "exposedSchemas": ["public"],
  "ignore": ["tests/**", "**/fixtures/**"],
  "clientGlobs": [],
  "serverGlobs": ["**/app/**/route.{ts,js}", "**/pages/api/**", "supabase/functions/**"],
  "allowPackages": ["@mycompany/*"],
  "rules": {
    "supabase/public-bucket": { "enabled": true, "severity": "low" }
  }
}
```

CLI: `shiphound scan [path] [--config <file>] [--fail-on <sev>] [--sarif-file <path>] [--offline] [--strict-network] [--no-color]`.

**Trust limit (documented).** The config file lives in the scanned repo, so a PR can edit it to disable rules. Mitigation: the Action's `fail-on` input overrides the file, and the README recommends protecting `shiphound.config.json` with CODEOWNERS. The terminal report and job summary list disabled rules and severity overrides, so a weakened config is visible in review.

## 8. GitHub Action

- `action.yml` (JavaScript action, `runs.using: node24`; GitHub removed Node 20 from runners on 2026-09-23) runs `dist/action.js`, an esbuild bundle of the same core the CLI uses.
- Inputs: `fail-on`, `config`, `sarif-file` (default `shiphound.sarif`), `offline`, `strict-network`.
- Outputs: `sarif-file`, `findings-count`.
- It always writes the SARIF file and job summary before failing, so a following `github/codeql-action/upload-sarif` step with `if: always()` still uploads when the check blocks the merge.
- Documented workflow permissions: `contents: read`, `security-events: write`.
- Code-scanning results on PRs require a public repo, or GitHub Advanced Security on a private one. The demo repo is public. The job summary works everywhere.

## 9. Testing strategy (Vitest)

- **Per-rule unit tests**, table-driven: positive, negative and edge cases. SQL edge cases include quoted identifiers, `if not exists`, schema-qualified names, comments containing `using (true)`, RLS enabled in a later migration, RLS disabled again later, dropped and renamed tables, grants and revokes, and dollar-quoted `DO` blocks.
- **Extractor tests** for migration replay ordering and later `ALTER`s.
- **Client detection tests:** a Next.js fixture with `app/api/admin/route.ts` using the service-role key must yield zero findings; the same reference in a `"use client"` component must yield one.
- **Registry client tests** against a local fake HTTP server: 404, 429 with `Retry-After`, timeout, 5xx, oversize body, HEAD mode, circuit-breaker trip, cache TTL, `--offline`, invalid names never requested. The suite never touches the real internet.
- **Reporter tests:** SARIF validated against the official SARIF JSON schema; terminal output snapshot-tested with `NO_COLOR`.
- **Redaction test** and **sanitization test** (see §6).
- **Fixture repos:** `vulnerable-app` triggers every rule and is compared to a golden expected-findings file; `clean-app` must yield zero findings. Fixture secrets are assembled at test time from parts so no secret-shaped literal is committed.
- **End-to-end:** spawn the real CLI on fixtures and assert exit codes `0`, `1` and `2` and SARIF output.
- **Docs-drift test:** fails if the README rule table differs from the rule catalog (the table is generated from rule metadata).
- Coverage gate enforced in CI for `rules/` and `extractors/`.

## 10. CI and release

`ci.yml` on every PR and push to main:
- Matrix: Node 22 and 24 on Ubuntu and Windows.
- Steps: eslint, prettier check, `tsc --noEmit`, tests with coverage gate, build, stale-`dist/` check, secret guard, `npm audit --omit=dev`.
- Actions pinned by commit SHA, at versions that run on `node24`; least-privilege `permissions`; Dependabot for npm and Actions.

`release.yml` on a version tag: runs on Node 24 with npm ≥ 11.5.1 (required for npm trusted publishing), build, test, `npm publish --provenance`. Classic npm tokens no longer exist and granular write tokens expire within 90 days, so trusted publishing (OIDC) is the target. Whether the first version of a new package can use trusted publishing is unconfirmed; if not, the first publish is done manually by the user with 2FA, and trusted publishing is configured for later versions. The publish runs only after the user's explicit go-ahead.

## 11. Portfolio deliverables

- **Demo repo `shiphound-demo` (public):** a small Supabase-style app with planted flaws. One open, never-merged PR introduces the flaws and shows the failing check, PR line annotations, Security tab alerts and the job summary, with screenshots in the README. A fixed branch shows the green check. Risk: GitHub push protection may reject even a fake Supabase-shaped key; test early and have a fallback.
- **Trade-off record:** `docs/decisions/0001-real-postgres-parser.md` — accuracy and install weight vs zero dependencies, with the parse-failure behavior. A short second record covers fail-open registry behavior. A third covers the grant-aware RLS severity.
- **Bug record:** `docs/bugs/0001-<slug>.md` describing a **real** bug found while building, with the fix and a regression test written before the fix. The plan reserves an adversarial-testing pass over SQL replay and fingerprint logic. If no real bug surfaces, the closest genuine one is documented; no bug is fabricated.
- **Claude skill (`skills/shiphound/SKILL.md`):** a thin wrapper around the published CLI, not a second implementation. It instructs Claude when to run it (security audits of Supabase code, dependency checks, before adding a package), how to run `npx shiphound scan . --sarif-file <path>`, how to read the output, and how to fix each rule (for example, writing the migration that enables RLS, or moving a key out of client code). It must never print a full secret and must advise rotating any leaked key. It is built last, after the CLI is published, because it calls the published package. Validation is a manual walkthrough against `vulnerable-app` recorded in the README; no extra test infrastructure. The README documents how to install the skill. An MCP server version is out of scope (v2 idea).
- **README:** one-command quick start, usage, config reference, generated rule list, Action workflow example, network and privacy behavior, limitations, "how shiphound compares" (Supabase Security Advisor needs a live database and sees real grants; shiphound runs on code in CI before deploy; both are recommended together), "add a rule in 3 steps", MIT license.

## 12. Security and operational risks

| Risk | Mitigation |
|---|---|
| Package names sent to public registries (private names may leak) | Skip private-looking specs; `allowPackages` with globs; `.npmrc` custom registries skipped; pip custom index skipped; `--offline`; documented in README |
| Malformed names used to build registry URLs | Name grammar validation before any request (§4) |
| Report leaks the secret it found | Redaction rule and test (§6) |
| Hostile names inject terminal escapes or Action workflow commands | `sanitize()` on all repo-derived strings, with a test (§6) |
| PR weakens its own check via config | Action input overrides; CODEOWNERS advice; disabled rules shown in output (§7) |
| False positives erode trust (e.g. Next.js API routes) | Explicit client signals only; server markers win; tested fixture (§4) |
| Rate limits, outages | Retries, backoff, circuit breaker, cache, fail-open (§5) |
| Hostile input files | Size and count caps; `parse-error` instead of crash |
| Own supply chain | Few dependencies; lockfile; pinned versions; `npm audit` in CI; publish with provenance |
| Publishing credentials | Never committed; npm trusted publishing (OIDC); no long-lived tokens in the repo |
| Action over-permission | Minimum token permissions, documented |
| False confidence | Limitations section states it is a static check with false negatives and positives |
| Name collision | Checked 2026-11-11: `shiphound` and `ship-hound` unclaimed on npm, `shiphound` unclaimed on PyPI, no GitHub repository of that name, no product found by web search. No formal trademark search was done. Re-checked immediately before publish. |

## 13. Known limitations (go in the README)

Code scan only (no live DB state, so grants made in the dashboard are invisible); migrations assumed to apply in filename order; no inline suppressions or baseline; no lockfile scanning; no edge-function or JS-defined policy analysis; `.env` tracked-ness is approximate without git; Supabase only; client detection relies on explicit signals, so a service-role reference in an unmarked client file is missed unless `clientGlobs` is set.

## 14. Prerequisites and delivery order

Work happens in a cloud Linux session (Node 22.23 and npm 10.9 present). The `gh` CLI is not available there for repository operations. Creating repositories, renaming the GitHub repo and npm login are done by the user. The release job runs on Node 24 in GitHub Actions.

Milestones (detailed in the implementation plan):
1. Repo setup, tooling, CI skeleton, license, name re-check.
2. Core types, scanner, config, sanitize.
3. SQL extractor (tables, RLS, grants, drops, renames) and the RLS, policy and bucket rules.
4. Secret extractors and service-role rules.
5. Registry client and dependency rules.
6. Reporters and CLI.
7. Action, job summary and `dist/`.
8. Demo repo.
9. Adversarial-testing pass, docs, README, release.
10. Claude skill (after the npm publish), with README install section and the recorded walkthrough.

## 15. Items to verify at plan time

- Parser smoke test: pick between `libpg-query`, `@libpg-query/parser` and `@supabase/pg-parser`; confirm WASM, bundle size, esbuild compatibility, and Windows install.
- npm trusted publishing for a package's first version.
- GitHub push protection behavior on fake Supabase-shaped keys.
- GitHub Marketplace name availability for `shiphound` (only if a listing is wanted).
- Current Claude skill file format and install flow (frontmatter fields, folder location, plugin packaging) before writing `SKILL.md`.

Resolved on 2026-11-11: abbreviated npm packument lacks `time` (§5); Action runtime is `node24` (§8); Node fetch sends `Accept-Encoding: gzip, deflate`.

## 16. Revision 2 changes (2026-11-11)

Pre-build review found and fixed:
- Renamed `vibeguard` → `shiphound` (npm similarity risk with `vibe-guard`; crowded name).
- `service-role-in-client`: default `clientGlobs` emptied and server markers added; the old defaults flagged Next.js API routes as client code.
- Schema replay now tracks `DISABLE ROW LEVEL SECURITY`, `DROP TABLE`, `ALTER TABLE ... RENAME`/`SET SCHEMA`, `DROP POLICY`, `GRANT`/`REVOKE` and `ALTER DEFAULT PRIVILEGES`. Previously enable-then-disable read as safe.
- Grant-aware RLS severity for Supabase's 2026 Data API default change.
- Secret literals scanned in all text files; more public env prefixes.
- Output sanitization requirement; registry name validation; scoped-404 hint; pip custom index skip; `allowPackages` globs.
- npm lookup design: HEAD when the age rule is off; 64 MiB cap.
- Action: `node24`, job summary, input overrides config.
- Release: trusted publishing on Node 24; first-publish fallback.
- README comparison with Supabase Security Advisor.
- Deferred to v1.1: view `security_invoker` rule, `user_metadata` policy rule, baseline file.
