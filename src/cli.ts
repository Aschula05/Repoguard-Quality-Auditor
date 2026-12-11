#!/usr/bin/env node
import { writeFile } from "node:fs/promises";
import path from "node:path";
import { auditRepository } from "./audit";
import { toSarif } from "./sarif";
import type { AuditOptions, AuditReport } from "./types";
import { VERSION } from "./version";

type OutputFormat = "json" | "sarif";

interface CliOptions {
  root: string;
  format: OutputFormat;
  output?: string;
  audit: AuditOptions;
  ignore: string[];
}

export interface CliIo {
  stdout(text: string): void;
  stderr(text: string): void;
  env: Readonly<Record<string, string | undefined>>;
}

const HELP = `RepoGuard ${VERSION} — deterministic repository hygiene auditor

Usage:
  repoguard [options] [--] [repository-path]

Options:
  --format <json|sarif>        Output format (default: json)
  --output <file>              Write the report to <file> instead of standard output
  --max-file-bytes <n>         RG001 threshold: report files larger than this (default: 1000000)
  --max-line-length <n>        RG005 threshold in characters (default: 120)
  --max-scan-bytes <n>         Hard read ceiling per file; larger files are skipped and
                               reported, never read (default: 4000000)
  --ignore <pattern>           Extra ignore pattern; repeatable (same syntax as .repoguardignore)
  --no-ignore-file             Do not read .repoguardignore from the scanned repository
                               (recommended when scanning untrusted repositories)
  -V, --version                Print the version
  -h, --help                   Show this help

Environment:
  SOURCE_DATE_EPOCH            If set (seconds since the Unix epoch), used for "generatedAt"
                               so repeated runs produce identical output.

Exit codes:
  0  Scan completed; no error-severity findings
  1  Scan completed; one or more error-severity findings
  2  Invalid arguments, scan failure, or an incomplete scan (some path could not be read)
     with no error-severity findings

RepoGuard is a heuristic hygiene aid, not a security scanner or substitute for review.
`;

class UsageError extends Error {}

function positiveInteger(value: string | undefined, flag: string): number {
  if (value === undefined || !/^[0-9]+$/.test(value)) throw new UsageError(`${flag} expects a positive integer`);
  const parsed = Number(value);
  if (!Number.isSafeInteger(parsed) || parsed < 1) throw new UsageError(`${flag} expects a positive integer`);
  return parsed;
}

function parseArgs(args: readonly string[]): CliOptions | "help" | "version" {
  const options: CliOptions = { root: ".", format: "json", audit: {}, ignore: [] };
  let positionalSeen = false;
  let onlyPositionals = false;

  for (let index = 0; index < args.length; index += 1) {
    let arg = args[index] ?? "";
    let inlineValue: string | undefined;
    if (!onlyPositionals && arg.startsWith("--") && arg.includes("=")) {
      inlineValue = arg.slice(arg.indexOf("=") + 1);
      arg = arg.slice(0, arg.indexOf("="));
    }
    const value = (): string => {
      if (inlineValue !== undefined) return inlineValue;
      index += 1;
      const next = args[index];
      if (next === undefined) throw new UsageError(`${arg} requires a value`);
      return next;
    };

    if (onlyPositionals || !arg.startsWith("-") || arg === "-") {
      if (positionalSeen) throw new UsageError(`Unexpected argument: ${arg}`);
      options.root = arg;
      positionalSeen = true;
    } else if (arg === "--") {
      onlyPositionals = true;
    } else if (arg === "--help" || arg === "-h") {
      return "help";
    } else if (arg === "--version" || arg === "-V") {
      return "version";
    } else if (arg === "--format") {
      const format = value();
      if (format !== "json" && format !== "sarif") throw new UsageError("--format must be json or sarif");
      options.format = format;
    } else if (arg === "--output") {
      options.output = value();
    } else if (arg === "--max-file-bytes") {
      options.audit.maxFileBytes = positiveInteger(value(), arg);
    } else if (arg === "--max-line-length") {
      options.audit.maxLineLength = positiveInteger(value(), arg);
    } else if (arg === "--max-scan-bytes") {
      options.audit.maxScanBytes = positiveInteger(value(), arg);
    } else if (arg === "--ignore") {
      options.ignore.push(value());
    } else if (arg === "--no-ignore-file") {
      options.audit.useIgnoreFile = false;
    } else {
      throw new UsageError(`Unknown option: ${arg}`);
    }
  }
  options.root = path.resolve(options.root);
  return options;
}

function clockFrom(env: CliIo["env"]): (() => Date) | undefined {
  const epoch = env.SOURCE_DATE_EPOCH;
  if (epoch === undefined || epoch === "") return undefined;
  if (!/^[0-9]{1,15}$/.test(epoch)) throw new UsageError("SOURCE_DATE_EPOCH must be a non-negative integer number of seconds");
  const fixed = new Date(Number(epoch) * 1000);
  if (Number.isNaN(fixed.getTime())) throw new UsageError("SOURCE_DATE_EPOCH is out of range");
  return () => fixed;
}

function exitCodeFor(report: AuditReport): number {
  if (!report.summary.passed) return 1;
  return report.summary.incomplete ? 2 : 0;
}

/** Runs the CLI and returns the process exit code. Never throws. */
export async function runCli(argv: readonly string[], io: CliIo): Promise<number> {
  try {
    const parsed = parseArgs(argv);
    if (parsed === "help") {
      io.stdout(HELP);
      return 0;
    }
    if (parsed === "version") {
      io.stdout(`${VERSION}\n`);
      return 0;
    }
    const now = clockFrom(io.env);
    const report = await auditRepository(parsed.root, {
      ...parsed.audit,
      additionalIgnorePatterns: parsed.ignore,
      ...(now ? { now } : {}),
    });
    const text = `${JSON.stringify(parsed.format === "sarif" ? toSarif(report) : report, null, 2)}\n`;
    if (parsed.output === undefined) {
      io.stdout(text);
    } else {
      await writeFile(parsed.output, text, "utf8");
      const { summary } = report;
      io.stderr(
        `RepoGuard: scanned ${summary.filesScanned} files (${summary.filesSkipped} skipped): ` +
          `${summary.errors} errors, ${summary.warnings} warnings, ${summary.notes} notes. Report: ${parsed.output}\n`,
      );
    }
    for (const item of report.diagnostics) {
      if (item.kind !== "suppressed") io.stderr(`RepoGuard: warning: ${item.file ? `${item.file}: ` : ""}${item.message}\n`);
    }
    return exitCodeFor(report);
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error);
    io.stderr(`RepoGuard: ${message}\n`);
    if (error instanceof UsageError) io.stderr("Run with --help for usage.\n");
    return 2;
  }
}

if (require.main === module) {
  void runCli(process.argv.slice(2), {
    stdout: (text) => void process.stdout.write(text),
    stderr: (text) => void process.stderr.write(text),
    env: process.env,
  }).then((code) => {
    process.exitCode = code;
  });
}
