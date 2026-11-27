# 0001: Use a real PostgreSQL parser (libpg-query WASM)

## Context

shiphound's schema extractors (RLS enabled, policies, grants, `create table`) must read Supabase migration SQL accurately. Regexes mis-handle dollar-quoted bodies, nested comments, quoted identifiers and multi-statement files. The parser has to:

- install on Windows without node-gyp or a compiler toolchain;
- survive `esbuild` bundling into the shipped CLI and run under plain `node`;
- return per-statement locations so findings can cite a line.

## Decision

Use `@libpg-query/parser@17.6.10`, the first candidate that met every criterion. It is PostgreSQL's own parser (libpg-query) compiled to WASM. All library-specific code lives in `src/extractors/pg.ts`, which exposes `parseSql(sql): Promise<PgStatement[]>`, `PgStatement` and `SqlParseError`. The interface stays async even though the library also has a sync API.

Implementation notes:

- The package's `module` entry (`wasm/index.js`) fails under Node ESM (`Named export 'pg_query' not found` from the CommonJS `proto.js`). Node resolves the `main` CommonJS entry (`wasm/index.cjs`), which works with a normal `import { parse } from '@libpg-query/parser'`.
- `stmt_location` is a UTF-8 byte offset and includes any leading whitespace and comments. `parseSql` converts it to a string index, skips whitespace and `--` / nested `/* */` comments, then counts `\n`. CRLF input therefore gives the same lines as LF.

### WASM in the bundle

The library loads `libpg-query.wasm` from disk at runtime via `__dirname`. We chose to copy the file next to the bundle, not embed it. `scripts/bundle-smoke.mjs` does this:

1. Bundles `src/extractors/pg.ts` with esbuild as ESM (the CLI is ESM) with a banner that restores `require`, `__filename` and `__dirname`.
2. Copies `node_modules/@libpg-query/parser/wasm/libpg-query.wasm` to `dist-smoke/`.
3. Runs `dist-smoke/bundle.mjs` under `node` from an unrelated cwd, parsing two statements and checking kinds and lines. Prints `OK`.

Removing the copied `.wasm` makes the bundle fail, which confirms the file is really loaded from beside the bundle. **Task 19's build script must copy `libpg-query.wasm` next to `dist/cli.js` and keep the same banner.** The published package's `files` list must include it.

### Windows install evidence

This was checked on Linux (Node 22), not on Windows. The evidence for "no node-gyp on Windows":

- `npm view @libpg-query/parser scripts` lists only build/test/wasm tooling scripts (these run in the maintainers' repo, not on install). There is no `install`, `preinstall`, `postinstall` or `gyp` script.
- The published tarball ships `wasm/libpg-query.wasm` prebuilt and contains no `binding.gyp`.
- Its runtime dependencies are `@pgsql/types` and `@launchql/protobufjs`, both pure JS.

Real Windows installation is verified in the Task 22 CI matrix.

## Options considered

1. `@libpg-query/parser@17.6.10` (chosen). Prebuilt WASM, no native build, returns `stmt_location`/`stmt_len`, typed via `@pgsql/types`. Accepted.
2. `libpg-query@18.2.2` (not evaluated further). The brief says to pick the first candidate that passes, and option 1 passed. It is a viable fallback: it also ships WASM, has a single dependency (`@pgsql/types`) and tracks PostgreSQL 18.
3. `@supabase/pg-parser@0.1.7` (not evaluated further, for the same reason). It is pre-1.0 and ships three PostgreSQL versions' WASM (5.2 MB unpacked), so it carries more weight for no gain.
4. Zero-dependency regex scanning (rejected). It is lighter, but it cannot reliably handle dollar quoting, nested comments, quoted identifiers or statement boundaries. A false "RLS missing" or a missed policy is worse than 2 MB of WASM for a security scanner.

## Consequences

- **Install weight (measured with `du` on `node_modules`):** 7.3 MB for `@libpg-query` (of which `libpg-query.wasm` is 2.0 MB), 2.8 MB for `@launchql/protobufjs` and 0.1 MB for `@pgsql/types`. About 10 MB in total (`du -sk`: 7464 + 2956 + 132 KB, counting disk blocks).
- **Shipped CLI (`npm run build`):** `dist/cli.js` is 4,599,340 bytes (4.4 MiB, mostly protobufjs and the emscripten glue), `dist/action.js` is 4,598,609 bytes, and `dist/libpg-query.wasm` is 2,085,453 bytes (2.0 MiB), copied beside them.
- **Parse time (Node 22.23, Linux, bundled with the shipped banner, wasm beside the bundle):** the first call pays about 15 ms for WASM initialization. A typical migration (7 statements, 544 bytes with a table, RLS, two policies, a grant and an index) parses in about 0.2 ms (median of 20 warm runs). A single 1 MiB statement parses in about 15 ms warm (40 ms first). About 650 KB of 9,000 small statements, with line mapping, takes 65 to 90 ms. Parsing is not a bottleneck against the 1 MiB per-file cap.
- **Parse-error behavior:** invalid SQL makes `parseSql` reject with `SqlParseError` (the library's message, original error as `cause`). Callers must catch it and report the file as a `parse-error` finding rather than crashing the scan, so one unparseable file never aborts a run.
- **Version coupling:** the grammar is PostgreSQL 17's. Syntax newer than 17 would surface as `parse-error`.
- **Packaging:** the CLI is no longer a single file; the `.wasm` must be published alongside it.
- The package's broken `module` entry means we rely on Node's CommonJS resolution; revisit when upgrading.

## Status

Accepted. Numbers measured in Task 24.
