# 0002: Registry lookups fail open; only a 404 means "not found"

## Context

shiphound checks whether each npm and PyPI dependency exists, and how new it is, to catch hallucinated or "slopsquatted" packages. The registry client is the only code in the project that touches the network. Registries rate-limit, have outages, and the user's network can be down or behind a proxy.

A false "this package does not exist" finding blocks a merge and sends a developer chasing a real package. A missed finding only means a dependency stayed unchecked. The two errors are not symmetric, and the scanner must never hang a CI run.

Measured on 2026-11-11 (Step 0 of Task 14):

- The abbreviated npm packument contains only `name`, `dist-tags`, `versions` and `modified`. It has no `time` field, so it cannot give the creation date.
- The full npm document does carry `time.created`. Its gzip transfer is about 2.4 MB for `next` and about 0.46 MB for `zod`. `next` decompresses to about 31.5 MB.
- Node's `fetch` sends `Accept-Encoding: gzip, deflate` and decompresses transparently, so any size cap has to apply to the decompressed stream.

## Decision

Fail open. The client returns `not-found` only for a definitive HTTP 404. Every other failure (429, 5xx, other 4xx, network error, timeout, oversized body, open circuit breaker, offline mode, name rejected by validation) returns `unverified` with a reason. Reports list unverified dependencies, but they are never presented as missing.

- **Only 404 counts.** Any other signal could come from a proxy, captive portal, WAF or outage, and says nothing about the package.
- **Retries:** 429, 5xx, network errors and timeouts, up to 3 attempts. Backoff is `500 ms * 2^attempt` plus up to 250 ms jitter. `Retry-After` (seconds or HTTP date) replaces the backoff and is capped at 30 s. A 404 and other 4xx are never retried.
- **Timeout:** 10 s per attempt, covering the body read as well as the headers, so a server that stalls mid-body cannot hang the run.
- **Size cap:** 64 MiB of decompressed body, enforced while streaming. `Content-Length` is never trusted. Over the cap gives `unverified too-large`.
- **npm request:** `GET` of the full document only when the age rule needs `time.created`. Otherwise `HEAD`, which is enough to prove existence.
- **Circuit breaker:** after 5 consecutive lookups fail with `network` or `timeout`, lookups that have not yet started return `unverified offline` immediately. Any HTTP response, whatever its status (200, 404, 429, 5xx, other 4xx, redirects), resets the count, because it shows the network works. Rate-limit and server-error responses never count toward it.
- **Redirects** are never followed. Any 3xx gives `unverified server-error` with no retry, so a redirect can never turn into a false `not-found`.
- **Memoization:** one request per `(ecosystem, name)` per run. Concurrent identical lookups share one promise.
- **Escape hatch:** `--strict-network` turns any unverified dependency into a failing result, for users who prefer fail closed in CI. It is opt-in and does not change what the client reports.

## Options considered

1. **Fail open, only 404 is not-found (chosen).** No false "package does not exist" findings from flaky networks. Cost: an outage can hide a real hallucinated package for that run.
2. **Fail closed.** Any failed lookup is reported as missing or fails the run. Safe against evasion by blocking the network, but it makes CI flaky and trains users to ignore or disable the rule.
3. **Treat any 4xx as not-found.** Simpler, but 401, 403 and 429 are routinely returned by proxies and rate limiters.
4. **Use the abbreviated packument for everything.** About 10 times smaller, but it has no `time`, so the age rule would be impossible.
5. **No breaker.** Each lookup would burn its full retry budget on a dead network, so a large repository could take minutes to fail.

## Consequences

- An attacker, or a bad day on the network, can make a check come back unverified. This is a false negative and is stated in the README limitations. `--strict-network` lets teams that care trade stability for strictness.
- Unverified results are never cached, so the next run tries again.
- Because a breaker trip is per run, one bad stretch of network does not make later runs offline.
- The largest case, `next`, costs about 2.4 MB per run when the age rule is on. The HEAD path avoids this when the rule is off.
- Invalid names are never sent over the network. If one reaches the client anyway, it is reported as `unverified network` rather than adding a new reason.

## Status

Accepted (2026-11-15). Implemented in `src/registry/client.ts`. The on-disk cache and `--offline` cache reads are added in Task 15.
