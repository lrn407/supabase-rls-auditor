# supabase-rls-auditor

Catch the most common Supabase security mistake before it ships: a table
created in a migration **without Row Level Security**, readable by anyone
holding your public anon key.

`supabase-rls-auditor` statically analyses your SQL migrations. No database
connection, no credentials, nothing leaves your machine.

## What it checks

| Severity | Code | Meaning |
| --- | --- | --- |
| ✖ error | `rls_disabled` | A table ends up without `enable row level security`. |
| ⚠ warning | `no_policies` | RLS is enabled but no policy exists, so the API can access no row at all — usually a forgotten policy. |
| ⚠ warning | `permissive_policy` | A policy uses `using (true)` or `with check (true)`, allowing every row. |

It follows your migrations in filename order, so a later migration that
enables RLS correctly fixes an earlier `create table`. Dropped tables,
renames, dropped policies, comments and quoted SQL are handled, and
Supabase-managed schemas (`auth`, `storage`, …) are ignored.

## Usage

```bash
# From a clone of this repository
npm install
npm run build

# Audit supabase/migrations in the current project (default path)
node dist/cli.js

# Audit a specific directory or file
node dist/cli.js path/to/migrations
node dist/cli.js ./schema.sql

# Fail on warnings too, and/or get JSON for CI
node dist/cli.js supabase/migrations --strict
node dist/cli.js supabase/migrations --json
```

Exit codes: `0` clean, `1` findings that should block a deployment,
`2` usage error or no `.sql` files found. That makes it a one-line CI gate:

```yaml
- run: node dist/cli.js supabase/migrations --strict
```

## Example

Given this migration:

```sql
create table public.profiles (
  id uuid primary key,
  email text not null
);
```

the auditor reports:

```text
Scanned 1 SQL file(s), found 1 table(s).

✖ [error] Table public.profiles does not have Row Level Security enabled.
  at supabase/migrations/20260101000000_create_profiles.sql:1
  fix: alter table public.profiles enable row level security;

1 error(s), 0 warning(s).
```

Runnable examples live in [`examples/unsafe`](examples/unsafe) and
[`examples/safe`](examples/safe):

```bash
node dist/cli.js examples/unsafe/supabase/migrations   # exits 1
node dist/cli.js examples/safe/supabase/migrations     # exits 0
```

## Use as a library

```ts
import { auditPath, auditSqlSources } from "supabase-rls-auditor";

const report = await auditPath("supabase/migrations");
if (!report.summary.ok) {
  for (const finding of report.findings) console.error(finding.message);
}
```

## Development

```bash
npm install
npm test        # builds the TypeScript sources, then runs the test suite
```

Requires Node.js 18 or newer. Zero runtime dependencies.

## Limitations

This is a static analysis of your migration files, not an audit of a live
database. It cannot see tables created outside migrations, dynamic SQL built
at runtime, or policies changed directly in the Supabase dashboard. Treat a
clean report as a safety net, not a guarantee — and keep reviewing your
policies by hand.

## Author

**Larone Ankri**

## License

[MIT](LICENSE) © 2026 Larone Ankri
