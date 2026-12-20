import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { promisify } from "node:util";
import test from "node:test";
import { auditSqlSources } from "../dist/audit.js";

const run = promisify(execFile);
const src = (sql, file = "migration.sql") => [{ file, sql }];

test("flags a table without RLS as an error", () => {
  const report = auditSqlSources(src("create table public.profiles (id uuid);"));
  assert.equal(report.summary.errors, 1);
  assert.equal(report.findings[0].code, "rls_disabled");
  assert.equal(report.findings[0].table, "public.profiles");
  assert.match(report.findings[0].fix, /enable row level security/);
});

test("accepts a table with RLS and a scoped policy", () => {
  const report = auditSqlSources(
    src(`
      create table public.profiles (id uuid);
      alter table public.profiles enable row level security;
      create policy "own profile" on public.profiles
        for select using (auth.uid() = id);
    `),
  );
  assert.equal(report.summary.ok, true);
  assert.equal(report.findings.length, 0);
});

test("warns when RLS is enabled but no policy exists", () => {
  const report = auditSqlSources(
    src(`
      create table orders (id uuid);
      alter table orders enable row level security;
    `),
  );
  assert.equal(report.summary.errors, 0);
  assert.equal(report.summary.warnings, 1);
  assert.equal(report.findings[0].code, "no_policies");
});

test("warns on a permissive using (true) policy", () => {
  const report = auditSqlSources(
    src(`
      create table public.posts (id uuid);
      alter table public.posts enable row level security;
      create policy "anyone" on public.posts for select using (true);
    `),
  );
  assert.equal(report.findings.length, 1);
  assert.equal(report.findings[0].code, "permissive_policy");
});

test("a later migration can fix an earlier table", () => {
  const report = auditSqlSources([
    { file: "001.sql", sql: "create table public.notes (id uuid);" },
    {
      file: "002.sql",
      sql: `
        alter table public.notes enable row level security;
        create policy "own notes" on public.notes
          for all using (auth.uid() = id);
      `,
    },
  ]);
  assert.equal(report.findings.length, 0);
});

test("disabling RLS after enabling it is an error again", () => {
  const report = auditSqlSources(
    src(`
      create table public.notes (id uuid);
      alter table public.notes enable row level security;
      create policy "own" on public.notes for select using (auth.uid() = id);
      alter table public.notes disable row level security;
    `),
  );
  assert.equal(report.summary.errors, 1);
  assert.equal(report.findings[0].code, "rls_disabled");
});

test("dropped tables are not reported", () => {
  const report = auditSqlSources(
    src(`
      create table public.temp_data (id uuid);
      drop table if exists public.temp_data;
    `),
  );
  assert.equal(report.summary.tablesFound, 0);
  assert.equal(report.findings.length, 0);
});

test("commented-out and quoted SQL does not create false findings", () => {
  const report = auditSqlSources(
    src(`
      -- create table public.fake (id uuid);
      /* create table public.also_fake (id uuid); */
      insert into public.logs (message) values ('create table public.nope (id uuid)');
      create table public.real_table (id uuid);
      alter table public.real_table enable row level security;
      create policy "own" on public.real_table for select using (auth.uid() = id);
    `),
  );
  assert.equal(report.summary.tablesFound, 1);
  assert.equal(report.findings.length, 0);
});

test("quoted identifiers and renames are tracked", () => {
  const report = auditSqlSources(
    src(`
      create table public."UserProfiles" (id uuid);
      alter table public."UserProfiles" rename to profiles;
    `),
  );
  assert.equal(report.summary.tablesFound, 1);
  assert.equal(report.tables[0].qualifiedName, "public.profiles");
  assert.equal(report.summary.errors, 1);
});

test("Supabase-managed schemas are ignored", () => {
  const report = auditSqlSources(
    src("create table auth.sessions (id uuid); create table storage.objects (id uuid);"),
  );
  assert.equal(report.summary.tablesFound, 0);
});

test("dropping the only policy brings back the no_policies warning", () => {
  const report = auditSqlSources(
    src(`
      create table public.notes (id uuid);
      alter table public.notes enable row level security;
      create policy "own" on public.notes for select using (auth.uid() = id);
      drop policy "own" on public.notes;
    `),
  );
  assert.equal(report.findings[0].code, "no_policies");
});

test("CLI exits 1 on the unsafe example and 0 on the safe one", async () => {
  await assert.rejects(
    run("node", ["dist/cli.js", "examples/unsafe/supabase/migrations"]),
    (error) => {
      assert.equal(error.code, 1);
      assert.match(error.stdout, /public\.profiles/);
      assert.match(error.stdout, /1 error\(s\), 1 warning\(s\)/);
      return true;
    },
  );
  const { stdout } = await run("node", [
    "dist/cli.js",
    "examples/safe/supabase/migrations",
  ]);
  assert.match(stdout, /Every table has Row Level Security/);
});

test("CLI --json prints a machine-readable report", async () => {
  await assert.rejects(
    run("node", ["dist/cli.js", "examples/unsafe/supabase/migrations", "--json"]),
    (error) => {
      const report = JSON.parse(error.stdout);
      assert.equal(report.summary.errors, 1);
      assert.equal(report.summary.warnings, 1);
      return true;
    },
  );
});
