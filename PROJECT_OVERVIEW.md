# Project Overview — TypeScript RepoGuard Quality Auditor

A local-first CLI tool written in TypeScript 5 for Node.js 20+ that performs deterministic repository hygiene audits and outputs structured JSON or SARIF 2.1.0 reports with zero runtime dependencies.

## Design & Architecture
- **`src/cli.ts` & `src/version.ts`:** CLI argument parsing (`--format json|sarif`, `--output`, `--max-file-bytes`, `--max-line-length`, `--max-scan-bytes`, `--ignore`, `--no-ignore-file`, `SOURCE_DATE_EPOCH`), report output handling, exit codes (`0`/`1`/`2`), and exported `runCli(argv, io)` for in-process testing.
- **`src/audit.ts`:** Recursive directory traversal, bounded regular-file reads (`O_NOFOLLOW`/`O_NONBLOCK` on POSIX), binary NUL-byte detection, locale-independent code-unit sorting, and schema `1.1` report assembly.
- **`src/ignore.ts`:** Linear-time, regex-free `.repoguardignore` and `--ignore` glob matcher supporting `*`, `?`, `**`, root-anchored patterns, directory-only rules, and explicit diagnostics for unsupported syntax.
- **`src/rules.ts`:** Rule definitions and linear-time line checks for file-size thresholds (`RG001`), unresolved-work markers (`RG002`), merge-conflict blocks (`RG003`), trailing whitespace (`RG004`), line length (`RG005`), and heuristic credential patterns (`RG006`).
- **`src/sarif.ts` & `src/types.ts`:** SARIF 2.1.0 exporter (type-checked against `@types/sarif` with percent-encoded artifact URIs) and shared TypeScript interfaces.
- **`tests/` & `scripts/run-tests.cjs`:** Unit and CLI test suites (`audit.test.ts`, `ignore.test.ts`, `sarif.test.ts`, `cli.test.ts`, `helpers.ts`) and a portable Node test runner.
