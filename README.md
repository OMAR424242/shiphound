# shiphound

Static scanner for Supabase misconfigurations and fake npm/PyPI dependencies. It runs as a CLI and as a GitHub Action.

shiphound reads your repository (SQL migrations, env files, `supabase/config.toml`, client code, `package.json`, `requirements.txt`, `pyproject.toml`). It never connects to your database. It prints a terminal report, can write SARIF for the GitHub Security tab, and exits non-zero when something serious is found, so CI can block the merge.

## Why

AI coding tools ship working apps fast. Two common failure modes in what they generate:

- **Open Supabase tables.** A table created without row-level security, a policy written as `using (true)`, or a service-role key pasted into client code gives anyone with your public key access to your data.
- **Hallucinated packages.** An assistant suggests a package that does not exist. An attacker can register that name and wait for someone to install it ("slopsquatting").

shiphound checks for both before you deploy.

## Quick start

```sh
npx shiphound scan .
```

This needs Node 22 or newer. To run it from source instead:

```sh
git clone https://github.com/OMAR424242/shiphound
cd shiphound
npm ci
npm run build
node dist/cli.js scan <path>
```

To see a report without writing any code, scan the planted-flaw sample app:

```sh
npm run demo
```

## Demo

`npm run demo` generates the `tests/fixtures/vulnerable-app` fixture in a temporary directory (the fake keys are built at run time, so the repository holds no key-shaped strings) and scans it with `--offline`. Offline means the Supabase rules run in full, while the dependency rules cannot reach npm or PyPI, so every package shows up as unverified. `npm run demo` needs `git` on your PATH. The demo itself exits 0 even though the scan exits 1.

The live demo is [OMAR424242/shiphound-demo](https://github.com/OMAR424242/shiphound-demo). Its `main` branch is a small Supabase/Next.js-style app with a green check. [Pull request #1](https://github.com/OMAR424242/shiphound-demo/pull/1) plants one flaw for each rule, and shiphound blocks it. That pull request is intentionally never merged. The `fixed` branch applies the fixes from the rule docs below, and its check is green again.

![The demo pull request with the shiphound check failing](docs/screenshots/pr-failing-check.png)

![A shiphound code-scanning alert on the changed .env line, with the key redacted](docs/screenshots/pr-files-annotations.png)

## What it checks

<!-- rules:start -->

| Rule                                                                       | Default severity | What it detects                                      |
| -------------------------------------------------------------------------- | ---------------- | ---------------------------------------------------- |
| [`supabase/rls-disabled`](#supabaserls-disabled)                           | high             | Row-level security disabled on an exposed table      |
| [`supabase/permissive-policy`](#supabasepermissive-policy)                 | high             | RLS policy allows everything                         |
| [`supabase/user-metadata-policy`](#supabaseuser-metadata-policy)           | high             | RLS policy trusts metadata that users can edit       |
| [`supabase/view-bypasses-rls`](#supabaseview-bypasses-rls)                 | high             | View shows rows that row-level security protects     |
| [`supabase/security-definer-function`](#supabasesecurity-definer-function) | high             | Function anyone can call bypasses row-level security |
| [`supabase/public-bucket`](#supabasepublic-bucket)                         | medium           | Storage bucket is public                             |
| [`supabase/service-role-in-code`](#supabaseservice-role-in-code)           | critical         | Service-role key hard-coded in source                |
| [`supabase/service-role-in-client`](#supabaseservice-role-in-client)       | critical         | Service-role key referenced in client code           |
| [`supabase/service-role-in-env`](#supabaseservice-role-in-env)             | critical         | Service-role key in an env file git would commit     |
| [`deps/not-found`](#depsnot-found)                                         | high             | Dependency does not exist in the registry            |
| [`deps/recently-published`](#depsrecently-published)                       | medium           | Dependency was published very recently               |

<!-- rules:end -->

Each rule has its own section below. Severities and on/off state can be changed per rule in the [config file](#configuration).

### supabase/rls-disabled

A table in an exposed schema (default `public`, set with `exposedSchemas`) that has row-level security off after all migrations are replayed. Reported at its `CREATE TABLE`.

Supabase changed its Data API defaults in 2026. On older projects, new `public` tables are granted to `anon` and `authenticated` automatically, so a table without RLS is readable by anyone with the public key. On newer projects, a table is reachable only after an explicit `GRANT`. A code scan cannot see which default your project uses, so severity follows what the migrations show:

- **critical:** RLS is off and a table privilege is granted to `anon`, `authenticated` or `PUBLIC`.
- **low:** RLS is off, no such grant survives, and the migrations opt into the new default (`ALTER DEFAULT PRIVILEGES ... IN SCHEMA ... REVOKE ... FROM anon/authenticated` before the table is created, or a `REVOKE ALL` on the table after a grant).
- **high:** anything else. The project default is unknown, so the older auto-grant behavior is assumed.

The message says which case applied. Fix: `alter table <name> enable row level security;` plus policies. See [ADR 0003](docs/decisions/0003-grant-aware-rls-severity.md).

### supabase/permissive-policy

A policy whose `USING` or `WITH CHECK` is the constant `true`, or only checks that someone is signed in (`auth.uid() is not null`, `auth.role() = 'authenticated'`), for `anon`, `authenticated` or `PUBLIC` (a policy with no `TO` clause applies to everyone). Policies `TO service_role` are ignored. Severity is high, or medium when the policy is for `SELECT` only, because `select using (true)` is a common, legitimate public-read pattern. Storage policies on `storage.objects` are included.

### supabase/user-metadata-policy

A policy that reads `user_metadata` from the JWT, or `raw_user_meta_data` from `auth.users`. Signed-in users can change that data on their own account, so a policy such as `(auth.jwt() -> 'user_metadata' ->> 'role') = 'admin'` lets anyone become an admin. Use `app_metadata`, which only the server can change, or a roles table that users cannot write to.

### supabase/view-bypasses-rls

A view in an exposed schema that reads a table protected by row-level security. Postgres runs a view with its owner's rights unless it has `security_invoker = true`, so the view shows every row. Critical when the view reads `auth.users`, otherwise high. Views built on other views are followed.

Not reported: views that anon and authenticated cannot query, views whose query checks the caller (`auth.uid()` and similar), and views over tables whose own policies already let the same people read every row. `CREATE OR REPLACE VIEW` without the option turns `security_invoker` off again, and shiphound tracks that. Materialized views have no such option, so the fix for them is to revoke access.

### supabase/security-definer-function

A `SECURITY DEFINER` function in an exposed schema that touches tables and never checks who is calling. It skips row-level security, and Postgres lets everyone execute new functions, so anyone can call it at `/rest/v1/rpc/<name>`.

- **high:** it changes data, and anyone with the public key can call it.
- **medium:** it changes data, and only signed-in users can call it.
- **low:** it only reads data (most of these are public on purpose), or the migrations revoke it from `PUBLIC` but not from `anon` and `authenticated`, which older Supabase projects also grant directly.

Not reported: functions that use `auth.uid()`, `auth.jwt()`, `auth.role()` or `current_setting()` themselves or through a function they call, functions that take a parameter named like a token, secret, password or API key, trigger functions, and read-only functions that return a boolean (policies need to call those).

### supabase/public-bucket

A storage bucket inserted or updated with `public = true`, in a migration or in `supabase/config.toml`. Public buckets serve files to anyone with the URL. Severity is medium.

### supabase/service-role-in-code

A real service-role credential hard-coded in any scanned text file: a JWT whose decoded payload has `role` set to `service_role`, or an `sb_secret_...` key. Anon keys and `sb_publishable_...` keys are never flagged. Rotate the key if you see this.

### supabase/service-role-in-env

A service-role value in a `.env*` file that is tracked by git, or present and not gitignored. `.env.example`, `.env.sample` and `.env.template` are skipped. Whether a file counts is decided with `git ls-files` when available, otherwise from `.gitignore`, so a gitignored local `.env` is not flagged.

### supabase/service-role-in-client

An upper-case identifier containing `SERVICE_ROLE` (camelCase such as `serviceRoleKey` is not matched) referenced in client code. A file counts as client code when it starts with a `"use client"` directive, when the identifier has a public prefix (`NEXT_PUBLIC_`, `VITE_`, `EXPO_PUBLIC_`, `REACT_APP_`, `NUXT_PUBLIC_`, `PUBLIC_`, `GATSBY_`), or when its path matches your `clientGlobs`. A `"use server"` directive, `import 'server-only'` or a `serverGlobs` match marks a file as server code and overrides the directive and glob signals, but not a public prefix. Test files, and names that are only a property's text (`label: 'SUPABASE_SERVICE_ROLE_KEY'`), are not reported.

### deps/not-found

A package for which npm or PyPI answers with a definitive HTTP 404. It may be hallucinated or misspelled. A failed lookup is never reported as not found (see [Network and privacy](#network-and-privacy)). For a private package, add it to `allowPackages` or map its scope in `.npmrc`.

### deps/recently-published

A package whose first publish date is younger than `minPackageAgeDays` (default 14). It uses the date the package was first published, not the latest release. This is a heuristic and will flag legitimate new packages, which is why the default severity is medium.

## Diagnostics

Diagnostics are notes about the scan itself, not security findings. They never count toward `--fail-on`, except `rule-error` and `scan-incomplete`, which always fail the run.

- **`parse-error`**: a file could not be parsed or exceeded the 1 MiB per-file size limit, or a dependency name is not valid npm/PyPI syntax. The file is skipped and the scan continues. Binary files (a NUL byte in the first 8 KiB) are skipped silently at any size.
- **`lookup-unverified`**: a registry lookup was inconclusive (offline, timeout, rate limit, server error). The package is listed in its own block in the report. It fails the run only with `--strict-network`.
- **`rule-error`**: a rule crashed. The scan continues with the other rules and exits 1, so a broken rule cannot pass silently. Set `SHIPHOUND_DEBUG=1` to print the stack.
- **`scan-incomplete`**: the repository has more than 20,000 scannable files, so some were not scanned (`file limit reached: N files not scanned`). Gitignored files are not counted. When the limit bites, SQL, env, `supabase/config.toml`, manifest and `.npmrc` files are scanned first, then source, then other text files. The run always exits 1, so a partial scan cannot pass silently; use the `ignore` config option to exclude what you do not need scanned.

## Usage

```text
shiphound scan [path] [options]

  --config <file>       Config file, resolved relative to the scanned path
                        (default: shiphound.config.json in the scanned path)
  --fail-on <severity>  Exit 1 at or above critical | high | medium | low (default: high)
  --sarif-file <file>   Also write a SARIF 2.1.0 report to this file
  --offline             Skip registry lookups (no network)
  --strict-network      Exit 1 when a package could not be verified
  --no-color            Disable colored output (NO_COLOR is also honored)
  --help                Show this help
  --version             Print the version
```

`path` defaults to the current directory.

### Exit codes

| Code | Meaning                                                                                                                  |
| ---- | ------------------------------------------------------------------------------------------------------------------------ |
| 0    | No finding at or above `--fail-on`.                                                                                      |
| 1    | A finding at or above `--fail-on`, a `rule-error` or `scan-incomplete`, or unverified packages under `--strict-network`. |
| 2    | Usage or config error, or the SARIF file could not be written.                                                           |

### Environment variables

| Variable                                  | Effect                                                                        |
| ----------------------------------------- | ----------------------------------------------------------------------------- |
| `NO_COLOR`                                | Disable colored output.                                                       |
| `SHIPHOUND_CACHE_DIR`                     | Where the registry cache is stored (default: the OS cache directory).         |
| `SHIPHOUND_DEBUG=1`                       | Print stack traces for internal errors.                                       |
| `SHIPHOUND_NPM_URL`, `SHIPHOUND_PYPI_URL` | Point lookups at a mirror or a test server. Intended for mirrors and testing. |

## Configuration

Put a `shiphound.config.json` in the scanned repository. CLI flags override it. For editor autocomplete, add `"$schema": "./node_modules/shiphound/shiphound.schema.json"`, or point it at [`shiphound.schema.json`](shiphound.schema.json) in this repository. Unknown keys are an error (exit 2).

```json
{
  "failOn": "high",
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

| Key                 | Default                                                                                | Meaning                                                                                                                                        |
| ------------------- | -------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------- |
| `failOn`            | `high`                                                                                 | Lowest severity that fails the scan.                                                                                                           |
| `minPackageAgeDays` | `14`                                                                                   | Packages first published more recently than this are flagged.                                                                                  |
| `exposedSchemas`    | `["public"]`                                                                           | Postgres schemas exposed through the API.                                                                                                      |
| `ignore`            | `[]`                                                                                   | Glob patterns of paths to skip.                                                                                                                |
| `clientGlobs`       | `[]`                                                                                   | Extra globs treated as client code.                                                                                                            |
| `serverGlobs`       | route handlers, `pages/api`, `supabase/functions`, `*.server.*`, `server/`, middleware | Globs treated as server code.                                                                                                                  |
| `allowPackages`     | `[]`                                                                                   | Package names or globs exempt from both dependency rules. Supports `@acme/*`. PyPI names match after normalization (`My_Pkg` allows `my-pkg`). |
| `rules`             | `{}`                                                                                   | Per-rule `enabled` and `severity` overrides, keyed by rule id.                                                                                 |

Disabled rules and severity overrides are printed in the report ("Config changes"), so a weakened config shows up in review.

**Trust limit.** The config file lives in the scanned repository, so a pull request can edit it to switch rules off. The Action's `fail-on` input overrides the file, and you should protect `shiphound.config.json` with [CODEOWNERS](https://docs.github.com/en/repositories/managing-your-repositorys-settings-and-features/customizing-your-repository/about-code-owners).

## GitHub Action

```yaml
name: shiphound
on: [pull_request]

permissions:
  contents: read
  security-events: write

jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
      - uses: OMAR424242/shiphound@v0.2.0
        with:
          fail-on: high
      - uses: github/codeql-action/upload-sarif@v4
        if: always()
        with:
          sarif_file: shiphound.sarif
```

The tags keep the example readable. Pinning actions by full commit SHA is safer, because a tag can be moved.

Inputs: `fail-on`, `config`, `sarif-file` (default `shiphound.sarif`, resolved against the workspace), `offline`, `strict-network`. Outputs: `sarif-file` and `findings-count`.

The Action writes the SARIF file and the job summary before it fails, so the `upload-sarif` step with `if: always()` still uploads when the check blocks the merge. The job summary is a Markdown table of findings and works on every repository.

On pull requests from forks the token is read-only, so `upload-sarif` cannot upload; the job summary still shows results.

Code scanning results (PR annotations and the Security tab) need a public repository, or GitHub Advanced Security on a private one.

## Output

**Terminal.** Findings are grouped by file with severity, line, rule id and a one-line fix. Unverified packages get their own block. Secret values are always redacted to a short prefix.

**SARIF 2.1.0** (`--sarif-file`). One run; `tool.driver.rules` is generated from the rule list, and each rule's `helpUri` points at its section in this README. Levels: critical and high map to `error`, medium to `warning`, low to `note`. Diagnostics: `parse-error` maps to `warning`, `lookup-unverified` to `note`, `rule-error` and `scan-incomplete` to `error`. Each rule (not the diagnostics) carries a numeric `security-severity` so GitHub sorts alerts correctly, and fingerprints do not depend on line numbers, so alerts do not reopen when code moves. GitHub shows one `security-severity` per rule, so per-finding severity differences (`rls-disabled` critical or low, permissive `SELECT` policies at medium, and severity overrides from config) appear at the rule's default in the Security tab; the terminal report and the job summary show each finding's own severity.

File paths, SQL identifiers, policy names and package names come from the scanned repository, which may be hostile. They are stripped of control characters and truncated before they are printed, written or sent to the job summary.

## Network and privacy

- shiphound has no telemetry. The only network traffic is package lookups, and only validated package names are sent, in the URL path, to `registry.npmjs.org` and `pypi.org`, with the generic user agent `shiphound/<version>`.
- Lookups use 8 concurrent requests, a 10 second timeout, up to 3 attempts with backoff, and honor `Retry-After` (capped at 30 seconds). After 5 consecutive network failures the remaining lookups are marked unverified.
- Only a definitive HTTP 404 is "not found". Everything else is "unverified" and is listed separately. This fail-open choice is explained in [ADR 0002](docs/decisions/0002-fail-open-registry.md).
- Results are cached on disk: found for 24 hours, not found for 1 hour, unverified never. Set `SHIPHOUND_CACHE_DIR` to change the location. `--offline` uses the cache only.
- Private packages are not looked up: scopes mapped to a custom registry in the repo's `.npmrc`, requirements files that set `--index-url` or `--extra-index-url`, and non-registry specs (`git+`, `file:`, URLs, tarballs, `workspace:`).

## Accuracy

In December 2026, shiphound was run on public Supabase projects, and every critical and high finding was checked by hand against the project's code. Those are the findings that fail a build by default.

| Projects                                   | Version                      | Critical and high findings | False alarms |
| ------------------------------------------ | ---------------------------- | -------------------------- | ------------ |
| **33 it had never seen** (16,317 files)    | 0.2.0 before the fixes below | 68                         | **16 (24%)** |
| 29 used to improve the rules (9,062 files) | 0.1.1                        | 116                        | 39 (34%)     |
| 29 used to improve the rules (9,062 files) | 0.2.0                        | 90                         | 4 (4%)       |

**The first row is the one to trust.** The rules were frozen before that scan. The 4% comes from the projects whose false alarms 0.2.0 was written to fix, so it is flattering.

The 16 false alarms were tables in a SQLite database (5), old migrations in a subfolder that the Supabase CLI never applies (5), tables whose name was also used by a view (2), service-role names in a label and in a test (2), a placeholder key in a test (1), and a view locked down in the migrations but not in a separate `schema.sql` (1). All but the last were then fixed, which leaves 1 in 53 on the same projects. That is no longer an unseen result, so it is not in the table.

How to read these numbers:

- "False alarm" means the finding is wrong about the code. Another 27 of the 68 are right about the code but look intentional or harmless, such as a contact form anyone may submit, a cleanup job that only deletes expired rows, or an internal tool where every signed-in user is trusted. The other 25 looked worth fixing.
- Findings cluster: three projects account for 31 of the 68, and 11 of the 33 had none.
- They say nothing about what shiphound misses, and medium and low findings were not all checked.
- The checking was done as part of this project, not by an outside reviewer.
- Only the code was read. No live project was tested, so a finding means the migrations describe a hole, not that a running site has one.

The projects came from a GitHub search for the `supabase` topic with at least 50 stars, not archived and under 60 MB, keeping those with SQL in `supabase/migrations` and skipping client libraries. They are not named here, because some of the findings may be real.

## How shiphound compares

Supabase's Security Advisor inspects a live database, so it sees the real grants and any change made in the dashboard. shiphound inspects code in CI, before you deploy, and catches things the Advisor never sees, such as a key committed to the repository or a package that does not exist. Use both.

## Limitations

shiphound is a static scan, so it has blind spots. Please read these before relying on it.

- Migration files are replayed in code-unit (byte-wise) path order. This matches Supabase's own fixed-width timestamp names (`20240101120000_x.sql`). Unpadded numeric prefixes such as `2_a.sql` and `10_a.sql` replay as `10_a.sql` first, so a schema built from them can be misread.
- Grants and RLS changes inside `DO` blocks and functions (dollar-quoted bodies, including `execute '...'`) are not seen, so a table granted only that way is reported as not granted. The exception is an event trigger that enables RLS on every new table, which is recognized.
- SQL files under `test`, `tests`, `__tests__`, `fixtures` and `__fixtures__` folders are not replayed, and neither is SQL inside a transaction that ends in `ROLLBACK`. Subfolders of `supabase/migrations` are skipped because the Supabase CLI does not apply them, and so is any folder outside `supabase/` where a file name or file mentions SQLite. One-off scripts elsewhere in the repository are treated as migrations; use `ignore` for them.
- When a repository has both migrations and a separate `schema.sql`, both are replayed in path order. If only one of them locks something down, the result can be wrong; `ignore` the one you do not deploy.
- There is no live database. Grants or RLS made in the Supabase dashboard, and the project's Data API default (auto-grant or not), are invisible. The severity of `rls-disabled` reflects only what migrations show (see [ADR 0003](docs/decisions/0003-grant-aware-rls-severity.md)).
- Tables created with `SELECT INTO` are not tracked.
- Storage bucket upserts: `ON CONFLICT` clauses are not interpreted.
- Permissive-policy detection covers the literal `true` and the signed-in checks listed above. Other always-true expressions, such as `1 = 1` or `true OR ...`, are not detected.
- `supabase/security-definer-function` cannot judge whether a caller check is correct, only that one exists. A function that mentions `auth.uid()` without comparing it to anything is not reported. Function bodies are matched as text, so table access built with dynamic SQL can be missed.
- Column-level `REVOKE` is ignored, so a column grant followed by a revoke still counts as granted. This errs toward higher severity.
- Client-side detection uses explicit signals only: the `"use client"` directive, the public env prefixes listed above, or your `clientGlobs`. A service-role reference in an unmarked client file is missed unless `clientGlobs` covers it. A `SERVICE_ROLE` mention inside a comment in a `"use client"` file is reported.
- Secret literal detection requires a token boundary before the key. A key glued to a preceding letter, digit, `_` or `-` (for example right after a JSON-escaped `\n`, or URL-encoded `%3D`) is missed. This is a deliberate trade-off that keeps scanning linear-time (see [the bug record](docs/bugs/0001-redos-in-jwt-detection-regex.md)).
- Private packages: scopes mapped in a repo `.npmrc`, requirements files with `--index-url` or `--extra-index-url`, and non-registry specs (git, file, URL, tarball, workspace, `user/repo` shorthand) are skipped. Not honored: `pip.conf`, `PIP_INDEX_URL`, `--find-links`, poetry `source=`, `[tool.uv.index]`, a global `registry=` line and `~/.npmrc`. Add such packages to `allowPackages` (globs like `@acme/*`; plain `*` does not match scoped names, use `@*/*`).
- Legacy npm package names with uppercase letters are rejected as invalid and skipped. Poetry `[tool.poetry.dev-dependencies]` and PEP 735 `[dependency-groups]` are not read. Lockfiles are not scanned.
- Network lookups fail open: anything that is not a definitive 404 is "unverified", listed separately, and fails the run only with `--strict-network`. Sustained rate limiting has no overall deadline (worst case tens of minutes for hundreds of packages). A captive portal or proxy that answers 200 with an HTML page makes a package read as "found", and that answer is cached for 24 hours. Redirects are never followed.
- `deps/recently-published` uses the package's first-publish date. It is a heuristic and will flag legitimate new packages (medium severity by default; tune `minPackageAgeDays`).
- `shiphound.config.json` lives in the scanned repo, so a PR can edit it. The Action's `fail-on` input overrides the file; protect the file with CODEOWNERS.
- Code scanning results on PRs need a public repo or GitHub Advanced Security. The job summary works everywhere.

## Engineering notes

Trade-offs and one real bug, written down:

- [ADR 0001: use a real Postgres parser](docs/decisions/0001-real-postgres-parser.md)
- [ADR 0002: fail open when the registry cannot answer](docs/decisions/0002-fail-open-registry.md)
- [ADR 0003: grant-aware severity for `rls-disabled`](docs/decisions/0003-grant-aware-rls-severity.md)
- [Bug 0001: ReDoS in the JWT detection regex](docs/bugs/0001-redos-in-jwt-detection-regex.md), and the [bug log](docs/bugs/_log.md)

## Claude skill

[`skills/shiphound/SKILL.md`](skills/shiphound/SKILL.md) teaches Claude Code to run shiphound, read the report and fix the findings. To install it for all your projects:

```sh
mkdir -p ~/.claude/skills/shiphound
curl -fsSL https://raw.githubusercontent.com/OMAR424242/shiphound/main/skills/shiphound/SKILL.md \
  -o ~/.claude/skills/shiphound/SKILL.md
```

For one project, use `.claude/skills/shiphound/` in that repository instead. Then ask Claude to "check this project with shiphound". A recorded run is in [docs/skill-walkthrough.md](docs/skill-walkthrough.md).

## Contributing

Add a rule in 3 steps:

1. Create `src/rules/<group>/<name>.ts` exporting a `Rule` with an `id`, `title`, `defaultSeverity`, a `docs` anchor (the id with `/` removed, for example `supabasepublic-bucket`) and a `check(model, ctx)` function that returns findings.
2. Add it to `allRules` in `src/rules/index.ts`.
3. Add a `### <rule id>` section to this README, run `npm run docs` to regenerate the rule table, and add tests under `tests/unit/rules/`.

`npm run ci` runs lint, formatting, type checks, tests, the build, and checks that the schema and the README rule table are up to date. A test fails if a rule has no README section.

Node >= 22 is needed to run `npm run ci`, the CLI and the Action.

## License

MIT. See [LICENSE](LICENSE).
