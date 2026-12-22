# Skill walkthrough

A recorded run of the [Claude skill](../skills/shiphound/SKILL.md), done on 2026-12-22 with shiphound 0.1.0 from npm.

## Setup

- The app was `tests/fixtures/vulnerable-app`, written to a temporary git repository with fake keys.
- Claude had not seen this project. It got the skill, the app and this request: "Check this project with shiphound and fix what you find. You can go ahead with the fixes without asking me first." It was also told that the data is private and that existing migrations count as applied.

## Result

| | Before | After |
|---|---|---|
| Critical | 5 | 0 |
| High | 5 | 0 |
| Medium | 1 | 0 |
| Files not checked | 1 | 1 |
| Exit code | 1 | 0 |

The final scan was repeated separately and gave the same result.

What Claude did:

- Added a new migration that turns on row-level security, drops the always-true policy and revokes the `anon` grants. The existing migration was not touched.
- Untracked `.env`, added it to `.gitignore`, and replaced the hard-coded key with an environment variable.
- Took the service-role reference out of the client component and made the bucket private.
- Removed four packages that do not exist on npm or PyPI.
- Reported what it could not do: rotate the two leaked keys, apply the migration, and fix `002_broken.sql`, which shiphound could not parse and so never checked.

No full key appeared in its answer.

## What the run changed

Claude was also asked to criticise the skill. These gaps were then fixed:

- Exit code 0 can hide a file that was skipped, so the skill now says to read the report anyway.
- There was no advice for a table that no code uses, or one without an owner column.
- Changing a bucket in `config.toml` does not change a hosted project by itself.
- "Rotate the key" had no steps. It now follows Supabase's guide.

The edited skill has not been run again from start to finish.
