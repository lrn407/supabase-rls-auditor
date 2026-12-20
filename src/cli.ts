#!/usr/bin/env node
import { existsSync } from "node:fs";
import { auditPath, type AuditReport } from "./audit.js";

const VERSION = "1.0.0";

const HELP = `supabase-rls-auditor ${VERSION}

Flag Supabase tables that are missing Row Level Security or policies,
by statically analysing your SQL migrations. No database connection,
no credentials, nothing leaves your machine.

Usage:
  supabase-rls-auditor [path] [options]

Arguments:
  path            Directory of .sql migrations, or a single .sql file.
                  Default: supabase/migrations if it exists, otherwise .

Options:
  --json          Print the report as JSON (for CI and other tools).
  --strict        Also fail (exit 1) on warnings, not only errors.
  -h, --help      Show this help.
  -v, --version   Show the version.

Exit codes:
  0  No errors (and no warnings with --strict).
  1  Findings that should block a deployment.
  2  Usage error, unreadable path, or no .sql files found.

Examples:
  supabase-rls-auditor
  supabase-rls-auditor supabase/migrations --strict
  supabase-rls-auditor ./schema.sql --json

Author: Larone Ankri. MIT license.`;

function printHuman(report: AuditReport): void {
  const { summary, findings } = report;
  console.log(
    `Scanned ${summary.filesScanned} SQL file(s), found ${summary.tablesFound} table(s).`,
  );
  if (findings.length === 0) {
    console.log("✓ Every table has Row Level Security enabled with at least one policy.");
    return;
  }
  for (const finding of findings) {
    const icon = finding.severity === "error" ? "✖" : "⚠";
    console.log(`\n${icon} [${finding.severity}] ${finding.message}`);
    console.log(`  at ${finding.file}:${finding.line}`);
    console.log(`  fix: ${finding.fix}`);
  }
  console.log(
    `\n${summary.errors} error(s), ${summary.warnings} warning(s).`,
  );
}

async function main(argv: string[]): Promise<number> {
  let json = false;
  let strict = false;
  let target: string | undefined;

  for (const arg of argv) {
    if (arg === "--json") json = true;
    else if (arg === "--strict") strict = true;
    else if (arg === "-h" || arg === "--help") {
      console.log(HELP);
      return 0;
    } else if (arg === "-v" || arg === "--version") {
      console.log(VERSION);
      return 0;
    } else if (arg.startsWith("-")) {
      console.error(`Unknown option: ${arg}\n\n${HELP}`);
      return 2;
    } else if (target === undefined) {
      target = arg;
    } else {
      console.error(`Unexpected extra argument: ${arg}\n\n${HELP}`);
      return 2;
    }
  }

  const path = target ?? (existsSync("supabase/migrations") ? "supabase/migrations" : ".");

  let report: AuditReport;
  try {
    report = await auditPath(path);
  } catch (error) {
    console.error(`Cannot read "${path}": ${(error as Error).message}`);
    return 2;
  }

  if (report.summary.filesScanned === 0) {
    console.error(`No .sql files found under "${path}".`);
    return 2;
  }

  if (json) console.log(JSON.stringify(report, null, 2));
  else printHuman(report);

  if (report.summary.errors > 0) return 1;
  if (strict && report.summary.warnings > 0) return 1;
  return 0;
}

main(process.argv.slice(2)).then(
  (code) => {
    process.exitCode = code;
  },
  (error) => {
    console.error(error);
    process.exitCode = 2;
  },
);
