import type * as Sarif from "sarif";
import { RULES } from "./rules";
import type { AuditReport } from "./types";
import { VERSION } from "./version";

const LEVELS = { error: "error", warning: "warning", note: "note" } as const;

/** Percent-encodes each path segment so names containing spaces, '#', '%' or '?' form valid URI references. */
function toUri(file: string): string {
  return file.split("/").map(encodeURIComponent).join("/");
}

/** Converts a report to SARIF 2.1.0. The return type is checked against the official SARIF type definitions. */
export function toSarif(report: AuditReport): Sarif.Log {
  const ruleIndex = new Map(RULES.map((rule, index) => [rule.id, index] as const));
  return {
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    version: "2.1.0",
    runs: [{
      tool: {
        driver: {
          name: "RepoGuard",
          version: VERSION,
          semanticVersion: VERSION,
          rules: RULES.map((rule) => ({
            id: rule.id,
            name: rule.name,
            shortDescription: { text: rule.name },
            fullDescription: { text: rule.description },
            defaultConfiguration: { level: LEVELS[rule.severity] },
          })),
        },
      },
      invocations: [{
        executionSuccessful: !report.summary.incomplete,
        toolExecutionNotifications: report.diagnostics.map((item) => ({
          level: item.kind === "unreadable" ? "error" : "warning",
          message: { text: item.message },
          ...(item.file ? { locations: [{ physicalLocation: { artifactLocation: { uri: toUri(item.file) } } }] } : {}),
        })),
      }],
      results: report.findings.map((finding) => ({
        ruleId: finding.ruleId,
        ruleIndex: ruleIndex.get(finding.ruleId) ?? -1,
        level: LEVELS[finding.severity],
        message: { text: `${finding.message} ${finding.recommendation}` },
        locations: [{
          physicalLocation: {
            artifactLocation: { uri: toUri(finding.file) },
            ...(finding.line
              ? { region: { startLine: finding.line, ...(finding.column ? { startColumn: finding.column } : {}) } }
              : {}),
          },
        }],
      })),
    }],
  };
}
