# RepoGuard Quality Auditor

A local-first TypeScript command-line tool for deterministic repository hygiene checks. RepoGuard reports findings as JSON or SARIF 2.1.0 and is a review aid, not a replacement for code review, a full security scanner, or a policy gate by itself.

## Rules

| Rule | Severity | Check |
|---|---|---|
| RG001 | Warning | File larger than `--max-file-bytes` (scanned and reported), or larger than the hard `--max-scan-bytes` ceiling (skipped unread and reported) |
| RG002 | Note | `TODO`, `FIXME`, `HACK` markers |
| RG003 | Error | Merge-conflict markers (`<<<<<<<`, `>>>>>>>`, and `=======` only *inside* a conflict block) |
| RG004 | Warning | Trailing whitespace (column points at the start of the whitespace) |
| RG005 | Note | Line longer than `--max-line-length` characters (Unicode code points) |
| RG006 | Error | Heuristic credential patterns: private-key headers (RSA/EC/DSA/OPENSSH/ENCRYPTED/PGP), AWS `AKIA`/`ASIA` key IDs, GitHub tokens (`ghp_` family, `github_pat_`), Slack `xox*-`, Stripe `sk_live_`, Google `AIza` API keys |

Behavior: recursive scan of a configurable extension allowlist; skips symlinks, special files, binary files (any NUL byte), ignored paths, and unsupported extensions, and **counts each skip under a named reason**. Findings are sorted by file, line, column, rule, message using code-unit comparison, so output does not depend on locale. No runtime dependencies.

## Requirements and setup

Node.js 20+ and npm. Verified on Node v20.20.2 and v22.23.5.

```bash
npm ci          # uses the committed package-lock.json
npm test        # clean + strict TypeScript build + test suite
```

## Usage

```bash
node dist/src/cli.js [options] [--] [path]     # after `npm run build`
npm run --silent audit -- [options] [path]      # builds first; --silent keeps npm's banner out of stdout
```

> `npm run audit` without `--silent` prints npm's own header lines to **stdout**, which corrupts a redirected report. Prefer `--output <file>`.

| Option | Meaning |
|---|---|
| `--format json\|sarif` | Output format (default `json`) |
| `--output <file>` | Write the report to a file; a one-line summary goes to stderr |
| `--max-file-bytes <n>` | RG001 threshold (default 1,000,000) |
| `--max-line-length <n>` | RG005 threshold (default 120) |
| `--max-scan-bytes <n>` | Hard per-file read ceiling (default 4,000,000), independent of `--max-file-bytes` |
| `--ignore <pattern>` | Extra ignore pattern, repeatable |
| `--no-ignore-file` | Do not read `.repoguardignore` from the scanned repo |
| `-V`, `--version`, `-h`, `--help` | |

Numbers must be plain positive decimal integers (`1e3`, `0x10`, ` 5` are rejected). `--opt=value` and `--` are supported.

**Exit codes:** `0` clean · `1` at least one error-severity finding · `2` usage error, scan failure, **or an incomplete scan** (some directory/file was unreadable) with no error findings. Errors take precedence over incompleteness.

**Reproducible output:** if `SOURCE_DATE_EPOCH` is set, `generatedAt` uses it; with it set, repeated runs on the same tree are byte-identical (tested). The JSON report contains the absolute scan root (`root`); SARIF does not.

## Report schema (`schemaVersion` "1.1")

`summary` has `filesScanned`, `filesSkipped` (= sum of `skippedByReason`), `skippedByReason`, `errors`, `warnings`, `notes`, `passed`, `incomplete`. `diagnostics` lists unreadable paths (`unreadable`), rejected ignore patterns (`ignore-pattern`), and noisy findings counted but not listed (`suppressed`). RG002/RG004/RG005 are capped at 200 listed findings per rule per file; **errors are never capped**.

## Ignore patterns

`.repoguardignore` (and `--ignore`) support a documented subset of `.gitignore`: `name` (any depth, file or dir), `name/` (dirs only), `/name` and any pattern containing `/` (anchored to the root), `*`, `?`, `**` as a whole segment, `#` comments. Negation (`!`), `[classes]` and escapes are **not supported and are reported as diagnostics** rather than silently misapplied. Matching is case-sensitive and implemented without regular expressions.

**Untrusted repositories:** `.repoguardignore` is read from the scanned tree, so a hostile repo can use it to hide its own files. Use `--no-ignore-file` when scanning code you don't trust.

## Limitations

- Secret detection is heuristic and prefix-based; it will miss other formats and entropy-only secrets, and matches are not proof of a live credential. Never rely on it as a secrets control. Patterns were tested only against synthetic strings.
- Files over `--max-scan-bytes` are not inspected (they are reported as RG001).
- Markers such as TODO are matched anywhere in a line, including strings and docs.
- Symlink-race hardening (`O_NOFOLLOW`/`O_NONBLOCK`) applies on POSIX only; on Windows only the directory-entry type check protects against symlinks.
- No language parsing, no Git history inspection, no execution of scanned code.

## Layout

```text
src/  audit.ts (walk, bounded reads, orchestration) · rules.ts (rule metadata, line checks)
      ignore.ts (regex-free matcher) · sarif.ts · cli.ts · types.ts · version.ts
tests/ audit · ignore · sarif · cli suites, helpers.ts
scripts/run-tests.cjs   portable test runner      .github/workflows/ci.yml
```
