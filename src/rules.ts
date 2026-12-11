import type { Finding, RuleId, Severity } from "./types";

export interface RuleInfo {
  id: RuleId;
  name: string;
  severity: Severity;
  description: string;
}

/** Single source of truth for rule metadata (used by findings and SARIF). */
export const RULES: readonly RuleInfo[] = [
  { id: "RG001", name: "File size threshold", severity: "warning", description: "File exceeds the configured size threshold." },
  { id: "RG002", name: "Unresolved-work marker", severity: "note", description: "TODO, FIXME or HACK marker." },
  { id: "RG003", name: "Merge-conflict marker", severity: "error", description: "Unresolved merge-conflict marker." },
  { id: "RG004", name: "Trailing whitespace", severity: "warning", description: "Line ends with spaces or tabs." },
  { id: "RG005", name: "Line length threshold", severity: "note", description: "Line exceeds the configured length." },
  { id: "RG006", name: "Possible exposed secret", severity: "error", description: "Text resembling a private key or access token (heuristic)." },
];

const RULE_SEVERITY = new Map(RULES.map((rule) => [rule.id, rule.severity] as const));

/**
 * Credential-shaped patterns. All are anchored on a distinctive literal prefix
 * and use only linear-time constructs. They are heuristics: a match is not
 * proof of a live credential, and a miss proves nothing.
 */
const SECRET_PATTERNS: ReadonlyArray<{ pattern: RegExp; label: string }> = [
  { pattern: /-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----/, label: "private-key header" },
  { pattern: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/, label: "AWS access-key identifier" },
  { pattern: /\bgh[pousr]_[A-Za-z0-9]{30,}\b/, label: "GitHub token-shaped value" },
  { pattern: /\bgithub_pat_[A-Za-z0-9_]{22,}\b/, label: "GitHub fine-grained token-shaped value" },
  { pattern: /\bxox[abprs]-[A-Za-z0-9-]{10,}/, label: "Slack token-shaped value" },
  { pattern: /\bsk_live_[A-Za-z0-9]{24,}\b/, label: "Stripe live secret-key-shaped value" },
  { pattern: /\bAIza[0-9A-Za-z_-]{35}\b/, label: "Google API-key-shaped value" },
];

const MARKER = /\b(TODO|FIXME|HACK)\b/;
const NOISY_RULES: ReadonlySet<RuleId> = new Set<RuleId>(["RG002", "RG004", "RG005"]);

export interface InspectOptions {
  maxFileBytes: number;
  maxLineLength: number;
  maxNoisyFindingsPerRule: number;
}

export interface InspectResult {
  findings: Finding[];
  /** Noisy findings that were counted but not listed, by rule. */
  suppressed: Partial<Record<RuleId, number>>;
}

/** Index of the first character of the trailing run of spaces/tabs (== length when none). Linear time. */
function trailingWhitespaceStart(line: string): number {
  let end = line.length;
  while (end > 0) {
    const code = line.charCodeAt(end - 1);
    if (code !== 0x20 && code !== 0x09) break;
    end -= 1;
  }
  return end;
}

/** Length in Unicode code points (a surrogate pair counts once). */
function codePointLength(line: string): number {
  let length = line.length;
  for (let index = 0; index < line.length - 1; index += 1) {
    const high = line.charCodeAt(index);
    if (high >= 0xd800 && high <= 0xdbff) {
      const low = line.charCodeAt(index + 1);
      if (low >= 0xdc00 && low <= 0xdfff) {
        length -= 1;
        index += 1;
      }
    }
  }
  return length;
}

/** Calls `visit` for each line (LF or CRLF terminated; the final segment is included). */
function forEachLine(content: string, visit: (line: string, lineNumber: number) => void): void {
  let start = 0;
  let lineNumber = 1;
  for (;;) {
    const newline = content.indexOf("\n", start);
    const end = newline === -1 ? content.length : newline;
    const lineEnd = end > start && content.charCodeAt(end - 1) === 0x0d ? end - 1 : end;
    visit(content.slice(start, lineEnd), lineNumber);
    if (newline === -1) return;
    start = newline + 1;
    lineNumber += 1;
  }
}

export function inspectContent(relativeFile: string, content: string, byteLength: number, options: InspectOptions): InspectResult {
  const findings: Finding[] = [];
  const suppressed: Partial<Record<RuleId, number>> = {};
  const listed: Partial<Record<RuleId, number>> = {};

  const add = (ruleId: RuleId, fields: Omit<Finding, "ruleId" | "severity" | "file">): void => {
    if (NOISY_RULES.has(ruleId)) {
      const count = (listed[ruleId] ?? 0) + 1;
      listed[ruleId] = count;
      if (count > options.maxNoisyFindingsPerRule) {
        suppressed[ruleId] = (suppressed[ruleId] ?? 0) + 1;
        return;
      }
    }
    findings.push({ ruleId, severity: RULE_SEVERITY.get(ruleId) ?? "note", file: relativeFile, ...fields });
  };

  if (byteLength > options.maxFileBytes) {
    add("RG001", {
      message: `File is ${byteLength} bytes; configured limit is ${options.maxFileBytes}.`,
      recommendation: "Split large modules where it improves cohesion, or adjust the repository limit with documented rationale.",
    });
  }

  // A leading UTF-8 BOM would otherwise defeat start-of-line checks on line 1.
  const text = content.charCodeAt(0) === 0xfeff ? content.slice(1) : content;
  let inConflict = false;

  forEachLine(text, (line, lineNumber) => {
    if (MARKER.test(line)) {
      add("RG002", {
        line: lineNumber,
        message: "Unresolved-work marker found.",
        recommendation: "Confirm the item has an owner and tracking issue, or remove the marker when resolved.",
      });
    }

    // `=======` alone is also a Markdown/RST heading underline, so it only
    // counts inside a `<<<<<<<` ... `>>>>>>>` block.
    const opensConflict = line.startsWith("<<<<<<<") && (line.length === 7 || line[7] === " ");
    const closesConflict = line.startsWith(">>>>>>>") && (line.length === 7 || line[7] === " ");
    const separator = inConflict && line.trimEnd() === "=======";
    if (opensConflict) inConflict = true;
    if (closesConflict) inConflict = false;
    if (opensConflict || closesConflict || separator) {
      add("RG003", {
        line: lineNumber,
        message: "Possible unresolved merge-conflict marker found.",
        recommendation: "Resolve the conflict and remove all conflict markers before merging.",
      });
    }

    const trailing = trailingWhitespaceStart(line);
    if (trailing < line.length) {
      add("RG004", {
        line: lineNumber,
        column: trailing + 1,
        message: "Trailing whitespace found.",
        recommendation: "Remove trailing spaces and tabs to keep diffs clean.",
      });
    }

    if (line.length > options.maxLineLength) {
      const characters = codePointLength(line);
      if (characters > options.maxLineLength) {
        add("RG005", {
          line: lineNumber,
          message: `Line is ${characters} characters; configured limit is ${options.maxLineLength}.`,
          recommendation: "Consider wrapping the line when doing so improves readability.",
        });
      }
    }

    for (const secret of SECRET_PATTERNS) {
      if (secret.pattern.test(line)) {
        add("RG006", {
          line: lineNumber,
          message: `Possible ${secret.label} detected; this is a heuristic match, not proof of an active credential.`,
          recommendation:
            "Treat a real exposed credential as compromised: revoke or rotate it, remove it from the working tree, and follow your repository's history-remediation process.",
        });
        break;
      }
    }
  });

  return { findings, suppressed };
}
