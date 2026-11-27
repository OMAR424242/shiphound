# shiphound

Static scanner for Supabase misconfigurations and fake npm/PyPI dependencies. CLI and GitHub Action.

Work in progress.

## Limitations

- Migration files are replayed in code-unit (byte-wise) path order. This matches Supabase's own fixed-width timestamp names (`20240101120000_x.sql`). Unpadded numeric prefixes such as `2_a.sql` and `10_a.sql` replay as `10_a.sql` first, so a schema built from them can be misread.
- Grants and RLS changes inside `DO` blocks and functions (dollar-quoted bodies, including `execute '...'`) are not seen, so a table granted only that way is reported as not granted.
