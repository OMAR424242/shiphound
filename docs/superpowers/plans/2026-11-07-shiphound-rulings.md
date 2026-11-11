# shiphound (formerly vibeguard) execution rulings and state (copied from the local SDD ledger so other sessions can see it)

Spec: docs/superpowers/specs/2026-11-07-shiphound-design.md (reachable, binding)
Branch: feat/vibeguard-v1 (base main @ 4b91f71)

Ruling: use a plain feature branch `feat/vibeguard-v1`, not a git worktree — repo holds only docs, no parallel work exists, and the path contains a space which complicates tooling — costs nothing if wrong (can be moved to a worktree later).

## Pre-flight scan (shared files / interfaces)

| Pair | Produces vs consumes | Finding |
|---|---|---|
| T3 -> T4,T6 | Rule/RuleContext moved to T6 | consistent after plan self-fix |
| T5 -> T7,T11,T13 | ScannedFile text LF-normalized, BOM stripped | consistent |
| T6 -> T16 | engine appends lookup-unverified via ctx.registry.unverified() | consistent; T6 tests must pass a stub registry with unverified() |
| T6 rule-error -> T18 | T6 emits diagnostic `rule-error`; T18 driver.rules lists only rules + parse-error + lookup-unverified; T18 asserts every result ruleId is in driver.rules | CONFLICT -> Ruling R1 |
| T6 rule-error -> T3 exitCode | diagnostics never fail the run, so a crashing rule yields exit 0 (fail-open on our own bug) | CONFLICT -> Ruling R2 |
| T11 fake-keys.ts <-> T20 materialize-fixture.mjs | two places assembling fake secrets | DUPLICATION -> Ruling R3 |
| T12 fingerprint key | key = redacted + ':' + variable; all JWTs share the 6-char prefix so two distinct secrets in one file collide and engine dedup drops one | CONFLICT -> Ruling R4 |
| T19 build -> T20 e2e | e2e spawns dist/cli.js; nothing guarantees it is built before tests | CONFLICT -> Ruling R5 |
| T19/T21 dist -> T22 check-dist | dist/ must be committed and rebuild must be byte-identical across OSes (CRLF) | CONFLICT -> Ruling R6 |
| T2 bundle-smoke -> .gitignore | writes dist-smoke/ | Ruling R7 |
| T14 ADR 0002, T2 ADR 0001, T24 edits 0001 | consistent |
| T9 id regex, T12 ids | `^(supabase|deps)/[a-z-]+$` matches all 8 ids | consistent |
| T16 depsRecentlyPublished, T14 createdAt null | null -> no finding | consistent |
| T17 ScanReport, T19, T18 | same type | consistent |
| T1 Step 6, T23, T26 | outward-facing (public repos, publish) | require user go-ahead (stop class 3) |
| T0 | installs software on the user's machine, interactive gh login | requires user (stop class 3) |

Per-task self-consistency: T1-T27 each checked — tests specified match signatures; T20 `--offline` wording fixed in plan self-review; no other self-contradiction found.

Ruling R1: T18 driver.rules also includes a `rule-error` entry (level error, message "a rule crashed") — spec lists parse-error/lookup-unverified as the engine pseudo-findings; rule-error is an addition needed for SARIF validity — costs nothing if wrong.
Ruling R2: `exitCode` returns 1 when any finding has ruleId `rule-error` (add test in T3: rule-error diagnostic -> 1) — a scanner that could not run a rule must not report green; spec silent; costs: a buggy rule blocks CI instead of silently passing.
Ruling R3: single source `scripts/fake-keys.mjs` (JSDoc-typed) created in T11; `tests/helpers/fake-keys.ts` re-exports it; T20 imports the same — avoids two secret builders.
Ruling R4: T12 fingerprint key = `${kind}:${variable ?? ''}:${n}` where n is the index among model.secrets entries of the same kind+variable+file; never any secret material — fixes dedup collision.
Ruling R5: e2e tests use a Vitest `globalSetup` that runs `node scripts/build.mjs` once before e2e files — costs a few seconds per test run.
Ruling R6: add `.gitattributes` (`* text=auto eol=lf`) in T1; commit `dist/` from T19 onward (not gitignored); builds must be deterministic — spec §10 stale-dist check depends on it.
Ruling R7: `.gitignore` in T1 includes `dist-smoke/`, `coverage/`, `node_modules/`, `.env`, `*.sarif`, `.superpowers/`, `.shiphound-cache/`.

User request (mid-turn): put the project on GitHub if safe, and make the session reachable from their other devices. Remote Control turned ON for this session (state "on").
Ruling R8: create the main `vibeguard` repo as PRIVATE first (only docs tracked, noreply commit email, no secrets); flip to public at release time — reversible, and public is only needed for the demo repo's PR code-scanning. Blocked until `gh` is installed and authenticated (Task 0); creation still needs the user's go-ahead at that moment? No — user already asked for it explicitly; proceed once gh auth works.

## State at handoff
- GitHub repo: github.com/OMAR424242/vibeguard (private); branches main and feat/vibeguard-v1 pushed.
- No product code yet. Next: Task 0 (check whether node/npm/gh exist in the working environment; if yes skip installs), then Task 1. Task 1's `gh repo create` step is already done: the repo exists, only push.
- Execution method: superpowers:subagent-driven-development. Stop and ask the user before making the repo public, `npm publish`/tagging, creating the public demo repo, or using any credential.
- Cosmetic: GitHub repo description has two typos ("slopsqatted", "otput").

## Revision 2 (2026-11-11): pre-build review

The pre-build review led to spec revision 2 (spec §16) and matching plan edits. The user approved the review's fixes, including the README comparison and the Action job summary. They chose the name `shiphound` from candidates checked across npm, PyPI and GitHub.

Ruling R9: rename the project from vibeguard to shiphound. The cost if wrong is low, because no code exists yet. The user renames the GitHub repo in Settings, since this session cannot change repositories. The development branch keeps its session-pinned name `feat/vibeguard-v1-5ifdr9`.
Ruling R10: Task 0 now targets the cloud Linux session. It needs no winget installs and does not use `gh` to create repositories. The user does every outward-facing GitHub step: renaming, creating the demo repo, and changing visibility.
Ruling R11: commit trailers come from the session at commit time, not from a hardcoded model name in the plan.
Ruling R12: severity of `rls-disabled` now depends on the grants found during migration replay, for the reasons in spec §4. It is recorded in ADR 0003 (Task 9).
Ruling R13: deferred to v1.1: a view `security_invoker` rule, a `user_metadata` policy rule, and a baseline file.
Superseded by R9 and R10: the "State at handoff" lines above that mention `gh` and the old branch name `feat/vibeguard-v1`.
