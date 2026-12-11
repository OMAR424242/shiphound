# Bug log

Defects found while building shiphound. Each has a fix and a regression test. All four were caught in task reviews and fixed in review fix rounds.

| # | Symptom | Cause | Fix commit | Regression test |
|---|---|---|---|---|
| [0001](0001-redos-in-jwt-detection-regex.md) | A 1 MiB line of repeated `eyJ` took about 219 s to scan (256 KiB: 13.4 s). `SERVICE_ROLE` runs followed by a lowercase character were also slow (361 ms at 64 KiB). | The unanchored JWT regex backtracked quadratically on long `eyJ` runs; the `SERVICE_ROLE` identifier regex did so when an upper-case run had a lower-case tail. `sb_secret_` was not affected. | `7a6c195` | `tests/unit/secrets.test.ts`, "runs in linear time on long runs that look like key prefixes" |
| 0002 | npm ranges like `"lodash": "~4.17.0"` were silently dropped from registry lookup. | The skip pattern for home-directory paths was a bare `~`, which also matched tilde ranges. | `3787b3d` | `tests/unit/manifest.test.ts`, "keeps tilde ranges and skips ~/ paths" |
| 0003 | A 200 KB `requirements.txt` took 13.8 s to parse. | The line lookup for each dependency rescanned the file from the start (per-name regex, then slice and split), which is quadratic. | `550064d` | `tests/unit/manifest.test.ts`, "scales linearly on 1 MiB requirements.txt" and "... package.json" |
| 0004 | A registry cache entry dated in the future never expired. | The TTL check was `now - storedAt > ttl`; a future `storedAt` makes the age negative, so it never exceeded the TTL. | `3796f0c` | `tests/unit/registry-cache.test.ts`, "a future-stamped entry is a miss, in memory and when loaded" |

## Task 24 adversarial pass

No new defect surfaced. Probes for equal-prefix migration order, identifier case folding, fingerprint stability under blank-line shifts, `create policy` before `create table`, mixed CRLF/LF, and a near-1-MiB single statement all passed on the first run and are kept as regression guards. Unpadded numeric migration prefixes replay in code-unit order, which is a documented README limitation rather than a bug for Supabase's fixed-width timestamp names.
