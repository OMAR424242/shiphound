# 0003: Grant-aware severity for `supabase/rls-disabled`

## Context

A table without row-level security (RLS) is only dangerous if the Supabase Data API can reach it. Supabase changed its defaults in 2026:

- Older projects automatically grant new `public` tables to `anon` and `authenticated`. A table without RLS is then readable by anyone holding the public key.
- Newer projects no longer auto-grant new tables. A table is reachable only after an explicit `GRANT`.

The project-level default lives in the Supabase project, not in the repository, so a code scan cannot observe it. Flagging every RLS-less table as critical would be wrong on new projects. Flagging all as low would hide real exposure on old ones.

## Decision

Severity follows what the migrations show, in this precedence:

1. **critical:** a table privilege granted to `anon`, `authenticated` or `PUBLIC` survives migration replay (`grantedTo` is non-empty). An explicit grant wins even when defaults were also revoked.
2. **low:** no surviving grant, and `ALTER DEFAULT PRIVILEGES ... IN SCHEMA <schema> REVOKE ... FROM anon/authenticated` appears before the table is created (`defaultsRevoked`), or a `REVOKE ALL` removed the grants.
3. **high:** otherwise. The default is unknown, so the older auto-grant behavior is assumed.

The message states which case applied. Only tables in `exposedSchemas` are reported. A config severity override replaces all three tiers. Identifiers needing quotes are double-quoted in the message and in the fix hint, so the hint runs as written.

## Options considered

1. Grant-aware tiers (chosen). Uses the only evidence a code scan has.
2. Always high. Simple, but overstates tables that are explicitly locked down and understates tables that are explicitly granted.
3. Ask the user to configure the project default. Adds a config key that is easy to get wrong and drifts from the real project; rejected for v1.
4. Query the live database. Out of scope: shiphound is a code scan that runs in CI before deploy.

## Consequences

Conservative choices, each of which can only raise severity or keep it at high:

- Revoking from one role (for example only `anon`) leaves the table at high, because the other role may still be reachable.
- A column-level revoke is ignored. A table with a column-level revoke and a table-level grant stays critical.

Known edges:

- False negative: grants or default changes made in the dashboard or outside the repository are invisible. A table that looks low or high may be critical in production.
- False negative: migrations are assumed to apply in filename order; out-of-order application can change the replayed result.
- False positive: a project that opted into the new default through dashboard settings, with no `ALTER DEFAULT PRIVILEGES` in code, is reported as high.
- False positive: a grant later revoked by a mechanism the replay does not model is reported as critical.

## Status

Accepted.
