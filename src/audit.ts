import { readdir, readFile, stat } from "node:fs/promises";
import path from "node:path";

export type Severity = "error" | "warning";

export interface SqlSource {
  /** Display name of the file, used in findings. */
  file: string;
  sql: string;
}

export interface TableState {
  schema: string;
  name: string;
  /** `schema.name` */
  qualifiedName: string;
  rlsEnabled: boolean;
  policies: string[];
  createdIn: string;
  createdAtLine: number;
}

export interface Finding {
  severity: Severity;
  code: "rls_disabled" | "no_policies" | "permissive_policy";
  table: string;
  message: string;
  file: string;
  line: number;
  fix: string;
}

export interface AuditReport {
  summary: {
    filesScanned: number;
    tablesFound: number;
    errors: number;
    warnings: number;
    ok: boolean;
  };
  tables: TableState[];
  findings: Finding[];
}

/** Schemas managed by Postgres/Supabase themselves: never audited. */
const IGNORED_SCHEMAS = new Set([
  "pg_catalog",
  "information_schema",
  "auth",
  "storage",
  "realtime",
  "extensions",
  "vault",
  "supabase_migrations",
  "graphql",
  "graphql_public",
  "pgbouncer",
]);

const IDENT = String.raw`(?:"(?:[^"]|"")+"|[a-zA-Z_][a-zA-Z0-9_$]*)`;
const QUALIFIED = String.raw`(${IDENT}(?:\s*\.\s*${IDENT})?)`;

function normalizeIdent(raw: string): string {
  const trimmed = raw.trim();
  if (trimmed.startsWith('"') && trimmed.endsWith('"')) {
    return trimmed.slice(1, -1).replace(/""/g, '"');
  }
  return trimmed.toLowerCase();
}

function parseQualified(raw: string): { schema: string; name: string } {
  const parts = raw.split(".").map(normalizeIdent);
  if (parts.length === 2) return { schema: parts[0], name: parts[1] };
  return { schema: "public", name: parts[0] };
}

/**
 * Remove `--` line comments, `/* ... *\/` block comments and the contents of
 * single-quoted strings, while preserving line numbers and string positions.
 * This prevents commented-out or quoted SQL from producing false findings.
 */
export function stripCommentsAndStrings(sql: string): string {
  let out = "";
  let i = 0;
  while (i < sql.length) {
    const ch = sql[i];
    const next = sql[i + 1] ?? "";
    if (ch === "-" && next === "-") {
      while (i < sql.length && sql[i] !== "\n") {
        out += " ";
        i++;
      }
    } else if (ch === "/" && next === "*") {
      out += "  ";
      i += 2;
      while (i < sql.length && !(sql[i] === "*" && sql[i + 1] === "/")) {
        out += sql[i] === "\n" ? "\n" : " ";
        i++;
      }
      if (i < sql.length) {
        out += "  ";
        i += 2;
      }
    } else if (ch === "'") {
      out += "'";
      i++;
      while (i < sql.length) {
        if (sql[i] === "'" && sql[i + 1] === "'") {
          out += "  ";
          i += 2;
        } else if (sql[i] === "'") {
          out += "'";
          i++;
          break;
        } else {
          out += sql[i] === "\n" ? "\n" : " ";
          i++;
        }
      }
    } else {
      out += ch;
      i++;
    }
  }
  return out;
}

function lineAt(sql: string, index: number): number {
  let line = 1;
  for (let i = 0; i < index && i < sql.length; i++) {
    if (sql[i] === "\n") line++;
  }
  return line;
}

interface Event {
  index: number;
  apply: () => void;
}

/**
 * Audit a list of SQL sources (migrations) in order and report the final
 * Row Level Security state of every table they create.
 */
export function auditSqlSources(sources: SqlSource[]): AuditReport {
  const tables = new Map<string, TableState>();
  const findings: Finding[] = [];

  const keyOf = (schema: string, name: string) => `${schema}.${name}`;

  const ensureTable = (
    schema: string,
    name: string,
    file: string,
    line: number,
  ): TableState | null => {
    if (IGNORED_SCHEMAS.has(schema)) return null;
    const key = keyOf(schema, name);
    let table = tables.get(key);
    if (!table) {
      table = {
        schema,
        name,
        qualifiedName: key,
        rlsEnabled: false,
        policies: [],
        createdIn: file,
        createdAtLine: line,
      };
      tables.set(key, table);
    }
    return table;
  };

  for (const source of sources) {
    const sql = stripCommentsAndStrings(source.sql);
    const events: Event[] = [];
    const collect = (
      regex: RegExp,
      handler: (match: RegExpExecArray) => void,
    ) => {
      for (const match of sql.matchAll(regex)) {
        events.push({ index: match.index, apply: () => handler(match) });
      }
    };

    // CREATE TABLE [IF NOT EXISTS] [schema.]name
    collect(
      new RegExp(
        String.raw`\bcreate\s+(?:temporary\s+|temp\s+|unlogged\s+)?table\s+(?:if\s+not\s+exists\s+)?${QUALIFIED}`,
        "gi",
      ),
      (m) => {
        const { schema, name } = parseQualified(m[1]);
        ensureTable(schema, name, source.file, lineAt(sql, m.index));
      },
    );

    // ALTER TABLE [IF EXISTS] [ONLY] [schema.]name ENABLE|DISABLE ROW LEVEL SECURITY
    collect(
      new RegExp(
        String.raw`\balter\s+table\s+(?:if\s+exists\s+)?(?:only\s+)?${QUALIFIED}\s+(enable|disable)\s+row\s+level\s+security`,
        "gi",
      ),
      (m) => {
        const { schema, name } = parseQualified(m[1]);
        const table = ensureTable(schema, name, source.file, lineAt(sql, m.index));
        if (table) table.rlsEnabled = m[2].toLowerCase() === "enable";
      },
    );

    // ALTER TABLE [schema.]old RENAME TO new
    collect(
      new RegExp(
        String.raw`\balter\s+table\s+(?:if\s+exists\s+)?(?:only\s+)?${QUALIFIED}\s+rename\s+to\s+(${IDENT})`,
        "gi",
      ),
      (m) => {
        const { schema, name } = parseQualified(m[1]);
        const newName = normalizeIdent(m[2]);
        const table = tables.get(keyOf(schema, name));
        if (table && !IGNORED_SCHEMAS.has(schema)) {
          tables.delete(keyOf(schema, name));
          table.name = newName;
          table.qualifiedName = keyOf(schema, newName);
          tables.set(table.qualifiedName, table);
        }
      },
    );

    // CREATE POLICY name ON [schema.]table ... ;
    collect(
      new RegExp(
        String.raw`\bcreate\s+policy\s+(${IDENT})\s+on\s+${QUALIFIED}([^;]*)`,
        "gi",
      ),
      (m) => {
        const policyName = normalizeIdent(m[1]);
        const { schema, name } = parseQualified(m[2]);
        const table = ensureTable(schema, name, source.file, lineAt(sql, m.index));
        if (!table) return;
        if (!table.policies.includes(policyName)) table.policies.push(policyName);
        const body = m[3] ?? "";
        if (/\b(?:using|with\s+check)\s*\(\s*true\s*\)/i.test(body)) {
          findings.push({
            severity: "warning",
            code: "permissive_policy",
            table: table.qualifiedName,
            message: `Policy "${policyName}" on ${table.qualifiedName} allows every row (true).`,
            file: source.file,
            line: lineAt(sql, m.index),
            fix: `Restrict the policy, for example: using (auth.uid() = user_id).`,
          });
        }
      },
    );

    // DROP POLICY [IF EXISTS] name ON [schema.]table
    collect(
      new RegExp(
        String.raw`\bdrop\s+policy\s+(?:if\s+exists\s+)?(${IDENT})\s+on\s+${QUALIFIED}`,
        "gi",
      ),
      (m) => {
        const policyName = normalizeIdent(m[1]);
        const { schema, name } = parseQualified(m[2]);
        const table = tables.get(keyOf(schema, name));
        if (table) {
          table.policies = table.policies.filter((p) => p !== policyName);
        }
      },
    );

    // DROP TABLE [IF EXISTS] a, b, ... ;
    collect(/\bdrop\s+table\s+(?:if\s+exists\s+)?([^;]+)/gi, (m) => {
      for (const part of m[1].split(",")) {
        const cleaned = part.trim().replace(/\s+(cascade|restrict)\s*$/i, "");
        const match = cleaned.match(new RegExp(`^${QUALIFIED}$`, "i"));
        if (!match) continue;
        const { schema, name } = parseQualified(match[1]);
        tables.delete(keyOf(schema, name));
      }
    });

    events.sort((a, b) => a.index - b.index);
    for (const event of events) event.apply();
  }

  const tableList = [...tables.values()].sort((a, b) =>
    a.qualifiedName.localeCompare(b.qualifiedName),
  );

  for (const table of tableList) {
    if (!table.rlsEnabled) {
      findings.push({
        severity: "error",
        code: "rls_disabled",
        table: table.qualifiedName,
        message: `Table ${table.qualifiedName} does not have Row Level Security enabled.`,
        file: table.createdIn,
        line: table.createdAtLine,
        fix: `alter table ${table.qualifiedName} enable row level security;`,
      });
    } else if (table.policies.length === 0) {
      findings.push({
        severity: "warning",
        code: "no_policies",
        table: table.qualifiedName,
        message: `Table ${table.qualifiedName} has RLS enabled but no policy, so the API cannot access any row.`,
        file: table.createdIn,
        line: table.createdAtLine,
        fix: `create policy "read own rows" on ${table.qualifiedName} for select using (auth.uid() = user_id);`,
      });
    }
  }

  findings.sort(
    (a, b) =>
      a.severity.localeCompare(b.severity) ||
      a.table.localeCompare(b.table) ||
      a.code.localeCompare(b.code),
  );

  const errors = findings.filter((f) => f.severity === "error").length;
  const warnings = findings.length - errors;

  return {
    summary: {
      filesScanned: sources.length,
      tablesFound: tableList.length,
      errors,
      warnings,
      ok: errors === 0,
    },
    tables: tableList,
    findings,
  };
}

async function collectSqlFiles(target: string): Promise<string[]> {
  const info = await stat(target);
  if (info.isFile()) return [target];
  const entries = await readdir(target, { withFileTypes: true });
  const files: string[] = [];
  for (const entry of entries.sort((a, b) => a.name.localeCompare(b.name))) {
    const full = path.join(target, entry.name);
    if (entry.isDirectory()) files.push(...(await collectSqlFiles(full)));
    else if (entry.isFile() && entry.name.toLowerCase().endsWith(".sql")) {
      files.push(full);
    }
  }
  return files;
}

/**
 * Audit every `.sql` file under a directory (recursively, in filename order,
 * which matches how Supabase applies timestamped migrations), or a single file.
 */
export async function auditPath(target: string): Promise<AuditReport> {
  const files = await collectSqlFiles(target);
  const sources: SqlSource[] = [];
  for (const file of files) {
    sources.push({ file, sql: await readFile(file, "utf8") });
  }
  return auditSqlSources(sources);
}
