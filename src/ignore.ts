import type { Diagnostic } from "./types";

/**
 * A deliberately small subset of .gitignore syntax, implemented WITHOUT regular
 * expressions. `.repoguardignore` is read from the repository being scanned,
 * i.e. it can be attacker-controlled, and compiling user patterns to regexes
 * invites catastrophic backtracking. The matcher below is an iterative
 * two-pointer glob (worst case O(pattern x text)).
 *
 * Supported
 *   name         any file or directory called `name`, at any depth
 *   name/        directories only
 *   /name        anchored to the repository root
 *   a/b/c        any pattern containing a slash is anchored to the root
 *   *  ?         within one path segment (`*` = any run, `?` = one character)
 *   **           as a whole path segment: zero or more directories
 *                (`a/**` matches `a` and everything below it; `**` / `x` anywhere)
 *   # comment, blank lines
 * Not supported (reported as diagnostics, never silently half-applied)
 *   !negation, [character classes], backslash escapes
 * Matching is case-sensitive.
 */

const MAX_PATTERN_LENGTH = 1024;

interface CompiledPattern {
  directoriesOnly: boolean;
  anchored: boolean;
  segments: string[];
}

export interface IgnoreMatcher {
  matches(relativePath: string, isDirectory: boolean): boolean;
}

export interface CompiledIgnore {
  matcher: IgnoreMatcher;
  diagnostics: Diagnostic[];
}

/** Matches one path segment against a pattern segment using `*` and `?`. */
export function matchSegment(pattern: string, text: string): boolean {
  let p = 0;
  let t = 0;
  let star = -1;
  let mark = 0;
  while (t < text.length) {
    const code = pattern[p];
    if (p < pattern.length && code === "*") {
      star = p;
      mark = t;
      p += 1;
    } else if (p < pattern.length && (code === "?" || code === text[t])) {
      p += 1;
      t += 1;
    } else if (star !== -1) {
      p = star + 1;
      mark += 1;
      t = mark;
    } else {
      return false;
    }
  }
  while (p < pattern.length && pattern[p] === "*") p += 1;
  return p === pattern.length;
}

/** Matches path segments against pattern segments where a `**` segment spans zero or more segments. */
export function matchSegments(pattern: readonly string[], path: readonly string[]): boolean {
  let p = 0;
  let t = 0;
  let star = -1;
  let mark = 0;
  while (t < path.length) {
    const segment = pattern[p];
    if (p < pattern.length && segment === "**") {
      star = p;
      mark = t;
      p += 1;
    } else if (p < pattern.length && segment !== undefined && matchSegment(segment, path[t] ?? "")) {
      p += 1;
      t += 1;
    } else if (star !== -1) {
      p = star + 1;
      mark += 1;
      t = mark;
    } else {
      return false;
    }
  }
  while (p < pattern.length && pattern[p] === "**") p += 1;
  return p === pattern.length;
}

export function compileIgnore(rawPatterns: readonly string[]): CompiledIgnore {
  const compiled: CompiledPattern[] = [];
  const diagnostics: Diagnostic[] = [];
  const reject = (raw: string, why: string): void => {
    diagnostics.push({ kind: "ignore-pattern", message: `Ignore pattern ${JSON.stringify(raw.slice(0, 80))} was not applied: ${why}.` });
  };

  for (const raw of rawPatterns) {
    let pattern = raw.trim();
    if (pattern === "" || pattern.startsWith("#")) continue;
    if (pattern.length > MAX_PATTERN_LENGTH) {
      reject(raw, `longer than ${MAX_PATTERN_LENGTH} characters`);
      continue;
    }
    if (pattern.startsWith("!")) {
      reject(raw, "negation is not supported");
      continue;
    }
    if (pattern.includes("[") || pattern.includes("\\")) {
      reject(raw, "character classes and escapes are not supported");
      continue;
    }
    const directoriesOnly = pattern.endsWith("/");
    if (directoriesOnly) pattern = pattern.replace(/\/+$/, "");
    const leadingSlash = pattern.startsWith("/");
    if (leadingSlash) pattern = pattern.replace(/^\/+/, "");
    if (pattern === "") continue;
    const segments = pattern.split("/").filter((segment) => segment !== "");
    compiled.push({ directoriesOnly, anchored: leadingSlash || segments.length > 1, segments });
  }

  const matcher: IgnoreMatcher = {
    matches(relativePath, isDirectory) {
      const path = relativePath.split("/");
      for (const rule of compiled) {
        if (rule.directoriesOnly && !isDirectory) continue;
        if (rule.anchored) {
          if (matchSegments(rule.segments, path)) return true;
        } else {
          const only = rule.segments[0];
          const name = path[path.length - 1];
          if (only !== undefined && name !== undefined && (only === "**" || matchSegment(only, name))) return true;
        }
      }
      return false;
    },
  };
  return { matcher, diagnostics };
}
