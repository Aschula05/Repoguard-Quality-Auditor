export type Severity = "error" | "warning" | "note";
export type RuleId = "RG001" | "RG002" | "RG003" | "RG004" | "RG005" | "RG006";

export interface Finding {
  ruleId: RuleId;
  severity: Severity;
  /** Repository-relative path using "/" separators. */
  file: string;
  /** One-based line number. */
  line?: number;
  /** One-based column (UTF-16 code units, as most editors and SARIF consumers count). */
  column?: number;
  message: string;
  recommendation: string;
}

/** Why a path was not scanned. Every skipped path is counted under exactly one reason. */
export type SkipReason =
  | "ignored"
  | "symlink"
  | "unsupported-extension"
  | "special-file"
  | "binary"
  | "too-large"
  | "unreadable";

export const SKIP_REASONS: readonly SkipReason[] = [
  "ignored", "symlink", "unsupported-extension", "special-file", "binary", "too-large", "unreadable",
];

/**
 * Non-finding information about how the scan went.
 * - `unreadable`: a directory or file could not be read, so the scan is incomplete.
 * - `ignore-pattern`: an ignore pattern was malformed or unsupported and was not applied.
 * - `suppressed`: noisy findings beyond the per-file cap were counted but not listed.
 */
export interface Diagnostic {
  kind: "unreadable" | "ignore-pattern" | "suppressed";
  file?: string;
  message: string;
}

export interface AuditOptions {
  /** RG001 threshold: files larger than this are reported (default 1,000,000). */
  maxFileBytes?: number;
  /** RG005 threshold in characters (default 120). */
  maxLineLength?: number;
  /**
   * Hard ceiling on bytes read per file (default 4,000,000), independent of
   * `maxFileBytes`. Larger files are skipped and reported so memory use stays bounded.
   */
  maxScanBytes?: number;
  /** Cap on listed RG002/RG004/RG005 findings per file and rule (default 200). Errors are never capped. */
  maxNoisyFindingsPerRule?: number;
  includeExtensions?: string[];
  excludeDirectories?: string[];
  additionalIgnorePatterns?: string[];
  /** Read `.repoguardignore` from the scanned root (default true). Disable for untrusted repositories. */
  useIgnoreFile?: boolean;
  /** Clock for `generatedAt`; injectable for reproducible output. */
  now?: () => Date;
}

export interface AuditSummary {
  filesScanned: number;
  /** Total paths skipped; equals the sum of `skippedByReason`. */
  filesSkipped: number;
  skippedByReason: Record<SkipReason, number>;
  errors: number;
  warnings: number;
  notes: number;
  /** True when no error-severity finding was reported. */
  passed: boolean;
  /** True when some path could not be read, so a clean result is not trustworthy. */
  incomplete: boolean;
}

export interface AuditReport {
  schemaVersion: "1.1";
  root: string;
  generatedAt: string;
  summary: AuditSummary;
  findings: Finding[];
  diagnostics: Diagnostic[];
}
