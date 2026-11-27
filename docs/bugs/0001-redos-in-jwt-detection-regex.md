# Bug 0001: quadratic backtracking (ReDoS) in the secret-detection regexes

- **Found:** 2026-11-14, in the task review of the secret extractor (introduced in commit `48f8ac3`).
- **Fixed:** 2026-11-14, commit `7a6c195`.
- **Component:** `src/extractors/secrets.ts`
- **Severity:** high for a scanner. One crafted file in a scanned repo could stall the whole run, including CI.

## Symptom

A single line made of repeated `eyJ` (the base64url prefix of a JWT header) made the service-role scan take minutes. The review reported about 219 s for a 1 MiB line. The cost is quadratic in line length. The review measured 0.9 s at 64 KiB and 13.4 s at 256 KiB.

Re-measured here on the pre-fix code (`48f8ac3`, checked out in a scratch worktree), on a slower machine than the review's:

| Input (repeated `eyJ`) | Pre-fix `JWT` regex alone | Pre-fix `extractSecrets` | Post-fix `extractSecrets` |
|---|---|---|---|
| 16 KiB | 105 ms | not run | not run |
| 64 KiB | 1.76 s | 1.64 s | 3.7 ms |
| 256 KiB | 26.5 s | 26.2 s | 2.0 ms |
| 1 MiB | not run (minutes) | not run | regex alone: 4.5 ms |

Each 4x step in size costs about 15x in time, which is the quadratic signature. The 219 s pre-fix figure is the review's, not mine, and the review's 8 ms post-fix figure for 1 MiB is of the same order as my 4.5 ms. The same flaw existed in the `sb_secret_` and `SERVICE_ROLE` identifier patterns.

## How it was found

The task review of the secret extractor named ReDoS as a risk and probed it with long runs of key-like prefixes at several sizes. The first version of the extractor had correctness tests but no adversarial-input tests, so nothing in the original task would have caught it.

## Root cause

The patterns had no left anchor:

```ts
const JWT = /eyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*/g;
const SERVICE_ROLE_IDENT = /\b[A-Z0-9_]*SERVICE_ROLE[A-Z0-9_]*\b/g;
```

On `eyJeyJeyJ...` with no `.`, every `eyJ` is a valid match start. From each start, `[A-Za-z0-9_-]+` consumes the rest of the run, fails to find `.`, and gives it back one character at a time. That is O(n) work per start across O(n) starts, so O(n^2) overall. `sb_secret_[A-Za-z0-9_-]{10,}` has the same shape, and `\b[A-Z0-9_]*SERVICE_ROLE...` backtracks the same way on a long upper-case word with a lower-case tail.

## Fix

- `JWT` and `SECRET_KEY` get a leading lookbehind `(?<![A-Za-z0-9_-])`. A match can then start only at the beginning of a run of key characters, so a long run is attempted once and the scan is linear.
- The `SERVICE_ROLE` identifier regex is replaced by a linear scan over `\w+` words that keeps those containing `SERVICE_ROLE` and matching `^[A-Z0-9_]+$`. It finds the same identifiers without backtracking.
- Hardening in the same commit: `SERVER_ONLY_IMPORT` uses `[ \t]*` instead of `\s*`, so `^` cannot span a run of blank lines.

## Regression test

`tests/unit/secrets.test.ts`, "runs in linear time on long runs that look like key prefixes". It feeds 256 KiB each of repeated `eyJ`, repeated `sb_secret_` and repeated `SERVICE_ROLE`, plus a long space run in a `.env` value and a long blank-line run, and asserts each finishes in under 1 s. The pre-fix code needs about 26 s for the first input, so a regression fails by a wide margin.

## Lesson

Detection regexes that run over untrusted file content need a linear-time argument or an adversarial timing test. A leading anchor is often enough.
