import { constants } from "node:fs";
import { lstat, open, readdir } from "node:fs/promises";
import path from "node:path";
import { compileIgnore, type IgnoreMatcher } from "./ignore";
import { inspectContent } from "./rules";
import { SKIP_REASONS } from "./types";
import type { AuditOptions, AuditReport, Diagnostic, Finding, RuleId, SkipReason } from "./types";

export type { AuditOptions, AuditReport, AuditSummary, Diagnostic, Finding, RuleId, Severity, SkipReason } from "./types";
export { toSarif } from "./sarif";

export const DEFAULTS = {
  maxFileBytes: 1_000_000,
  maxLineLength: 120,
  maxScanBytes: 4_000_000,
  maxNoisyFindingsPerRule: 200,
  includeExtensions: [
    ".c", ".cc", ".cpp", ".cs", ".css", ".go", ".h", ".hpp", ".html",
    ".java", ".js", ".json", ".jsx", ".md", ".mjs", ".py", ".rs", ".sh",
    ".sql", ".toml", ".ts", ".tsx", ".txt", ".yaml", ".yml",
  ],
  excludeDirectories: [".git", "node_modules", "dist", "build", "coverage", ".venv"],
} as const;

const IGNORE_FILE_NAME = ".repoguardignore";
const MAX_IGNORE_FILE_BYTES = 256 * 1024;

/** Code-unit string order: independent of locale/ICU, so output is identical on every machine. */
export function compareStrings(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}

function compareFindings(a: Finding, b: Finding): number {
  return (
    compareStrings(a.file, b.file) ||
    (a.line ?? 0) - (b.line ?? 0) ||
    (a.column ?? 0) - (b.column ?? 0) ||
    compareStrings(a.ruleId, b.ruleId) ||
    compareStrings(a.message, b.message)
  );
}

function normalizeRelative(root: string, target: string): string {
  return path.relative(root, target).split(path.sep).join("/") || ".";
}

function errorCode(error: unknown): string | undefined {
  return typeof error === "object" && error !== null && "code" in error && typeof error.code === "string"
    ? error.code
    : undefined;
}

function describeError(error: unknown): string {
  const code = errorCode(error);
  const message = error instanceof Error ? error.message : String(error);
  return code ? `${code}: ${message}` : message;
}

type ReadOutcome =
  | { kind: "ok"; buffer: Buffer }
  | { kind: "missing" }
  | { kind: "symlink" }
  | { kind: "special" }
  | { kind: "too-large"; size: number }
  | { kind: "unreadable"; error: unknown };

/**
 * Reads a regular file, never following a symlink at the final path component
 * (O_NOFOLLOW) and never blocking on a FIFO (O_NONBLOCK) even if the path was
 * swapped after the directory listing, and never holding more than
 * `maxBytes + 1` bytes. On platforms without these flags (Windows) the
 * directory-entry type check in the walker is the only guard.
 */
export async function readRegularFile(file: string, maxBytes: number): Promise<ReadOutcome> {
  let handle;
  try {
    handle = await open(file, constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0) | (constants.O_NONBLOCK ?? 0));
  } catch (error) {
    const code = errorCode(error);
    if (code === "ENOENT") return { kind: "missing" };
    if (code === "ELOOP" || code === "EMLINK") return { kind: "symlink" };
    return { kind: "unreadable", error };
  }
  try {
    const info = await handle.stat();
    if (!info.isFile()) return { kind: "special" };
    if (info.size > maxBytes) return { kind: "too-large", size: info.size };
    const buffer = Buffer.allocUnsafe(Math.min(info.size, maxBytes) + 1);
    let filled = 0;
    while (filled < buffer.length) {
      const { bytesRead } = await handle.read(buffer, filled, buffer.length - filled, filled);
      if (bytesRead === 0) break;
      filled += bytesRead;
    }
    // The file grew past the ceiling between stat() and read().
    if (filled > maxBytes) return { kind: "too-large", size: filled };
    return { kind: "ok", buffer: buffer.subarray(0, filled) };
  } catch (error) {
    return { kind: "unreadable", error };
  } finally {
    await handle.close().catch(() => undefined);
  }
}

interface WalkResult {
  files: string[];
  skipped: Record<SkipReason, number>;
  diagnostics: Diagnostic[];
}

async function collectFiles(
  root: string,
  matcher: IgnoreMatcher,
  allowedExtensions: ReadonlySet<string>,
): Promise<WalkResult> {
  const files: string[] = [];
  const diagnostics: Diagnostic[] = [];
  const skipped = Object.fromEntries(SKIP_REASONS.map((reason) => [reason, 0])) as Record<SkipReason, number>;

  async function walk(directory: string, isRoot: boolean): Promise<void> {
    let entries;
    try {
      entries = await readdir(directory, { withFileTypes: true });
    } catch (error) {
      if (isRoot) throw error;
      skipped.unreadable += 1;
      diagnostics.push({
        kind: "unreadable",
        file: normalizeRelative(root, directory),
        message: `Directory could not be read and was not scanned (${describeError(error)}).`,
      });
      return;
    }
    entries.sort((a, b) => compareStrings(a.name, b.name));
    for (const entry of entries) {
      const absolute = path.join(directory, entry.name);
      const relative = normalizeRelative(root, absolute);
      if (matcher.matches(relative, entry.isDirectory())) {
        skipped.ignored += 1;
      } else if (entry.isSymbolicLink()) {
        skipped.symlink += 1;
      } else if (entry.isDirectory()) {
        await walk(absolute, false);
      } else if (!entry.isFile()) {
        skipped["special-file"] += 1;
      } else if (!allowedExtensions.has(path.extname(entry.name).toLowerCase())) {
        skipped["unsupported-extension"] += 1;
      } else {
        files.push(absolute);
      }
    }
  }

  await walk(root, true);
  return { files, skipped, diagnostics };
}

function positiveInteger(value: number, name: string): number {
  if (!Number.isSafeInteger(value) || value < 1) throw new Error(`${name} must be a positive integer`);
  return value;
}

export async function auditRepository(rootPath: string, options: AuditOptions = {}): Promise<AuditReport> {
  const root = path.resolve(rootPath);
  const rootInfo = await lstat(root);
  if (!rootInfo.isDirectory() || rootInfo.isSymbolicLink()) {
    throw new Error(`Repository path must be a real directory: ${root}`);
  }

  const maxFileBytes = positiveInteger(options.maxFileBytes ?? DEFAULTS.maxFileBytes, "maxFileBytes");
  const maxLineLength = positiveInteger(options.maxLineLength ?? DEFAULTS.maxLineLength, "maxLineLength");
  const maxScanBytes = positiveInteger(options.maxScanBytes ?? DEFAULTS.maxScanBytes, "maxScanBytes");
  const maxNoisyFindingsPerRule = positiveInteger(
    options.maxNoisyFindingsPerRule ?? DEFAULTS.maxNoisyFindingsPerRule,
    "maxNoisyFindingsPerRule",
  );
  const now = options.now ?? (() => new Date());

  const diagnostics: Diagnostic[] = [];
  let ignoreFilePatterns: string[] = [];
  if (options.useIgnoreFile ?? true) {
    const ignoreFile = await readRegularFile(path.join(root, IGNORE_FILE_NAME), MAX_IGNORE_FILE_BYTES);
    if (ignoreFile.kind === "ok") {
      ignoreFilePatterns = ignoreFile.buffer.toString("utf8").split(/\r?\n/);
    } else if (ignoreFile.kind !== "missing") {
      diagnostics.push({
        kind: "unreadable",
        file: IGNORE_FILE_NAME,
        message:
          ignoreFile.kind === "unreadable"
            ? `${IGNORE_FILE_NAME} could not be read, so its patterns were not applied (${describeError(ignoreFile.error)}).`
            : `${IGNORE_FILE_NAME} is a ${ignoreFile.kind === "too-large" ? "file over 256 KiB" : ignoreFile.kind === "symlink" ? "symbolic link" : "non-regular file"}, so its patterns were not applied.`,
      });
    }
  }

  const excluded = (options.excludeDirectories ?? DEFAULTS.excludeDirectories).map((name) => `${name}/`);
  const compiled = compileIgnore([...excluded, ...ignoreFilePatterns, ...(options.additionalIgnorePatterns ?? [])]);
  diagnostics.push(...compiled.diagnostics);

  const allowed = new Set((options.includeExtensions ?? DEFAULTS.includeExtensions).map((extension) => extension.toLowerCase()));
  const walked = await collectFiles(root, compiled.matcher, allowed);
  diagnostics.push(...walked.diagnostics);
  const skipped = walked.skipped;

  const findings: Finding[] = [];
  let filesScanned = 0;
  for (const file of walked.files) {
    const relativeFile = normalizeRelative(root, file);
    const outcome = await readRegularFile(file, maxScanBytes);
    switch (outcome.kind) {
      case "too-large":
        skipped["too-large"] += 1;
        findings.push({
          ruleId: "RG001", severity: "warning", file: relativeFile,
          message: `File is ${outcome.size} bytes and was skipped, unscanned, to bound memory use (scan limit: ${maxScanBytes} bytes).`,
          recommendation: "Review large files separately or raise the scan limit (--max-scan-bytes) for this scan.",
        });
        continue;
      case "symlink":
        skipped.symlink += 1;
        continue;
      case "special":
      case "missing":
        skipped["special-file"] += 1;
        continue;
      case "unreadable":
        skipped.unreadable += 1;
        diagnostics.push({ kind: "unreadable", file: relativeFile, message: `File could not be read and was not scanned (${describeError(outcome.error)}).` });
        continue;
      case "ok":
        break;
    }
    if (outcome.buffer.includes(0)) {
      skipped.binary += 1;
      continue;
    }
    const result = inspectContent(relativeFile, outcome.buffer.toString("utf8"), outcome.buffer.byteLength, {
      maxFileBytes, maxLineLength, maxNoisyFindingsPerRule,
    });
    findings.push(...result.findings);
    for (const [ruleId, count] of Object.entries(result.suppressed) as Array<[RuleId, number]>) {
      diagnostics.push({
        kind: "suppressed",
        file: relativeFile,
        message: `${count} additional ${ruleId} finding(s) in this file were counted but not listed (limit: ${maxNoisyFindingsPerRule} per rule per file).`,
      });
    }
    filesScanned += 1;
  }

  findings.sort(compareFindings);
  diagnostics.sort((a, b) => compareStrings(a.file ?? "", b.file ?? "") || compareStrings(a.kind, b.kind) || compareStrings(a.message, b.message));
  const errors = findings.filter((item) => item.severity === "error").length;
  const warnings = findings.filter((item) => item.severity === "warning").length;
  const notes = findings.filter((item) => item.severity === "note").length;
  const filesSkipped = SKIP_REASONS.reduce((total, reason) => total + skipped[reason], 0);
  return {
    schemaVersion: "1.1",
    root,
    generatedAt: now().toISOString(),
    summary: {
      filesScanned, filesSkipped, skippedByReason: skipped, errors, warnings, notes,
      passed: errors === 0,
      incomplete: diagnostics.some((item) => item.kind === "unreadable"),
    },
    findings,
    diagnostics,
  };
}
