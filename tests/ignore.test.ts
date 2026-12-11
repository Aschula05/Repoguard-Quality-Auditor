import test from "node:test";
import assert from "node:assert/strict";
import { compileIgnore, matchSegment } from "../src/ignore";

const matches = (patterns: string[], relative: string, isDirectory = false): boolean =>
  compileIgnore(patterns).matcher.matches(relative, isDirectory);

test("matchSegment supports * and ? only within a segment", () => {
  assert.equal(matchSegment("*.ts", "a.ts"), true);
  assert.equal(matchSegment("*.ts", "a.tsx"), false);
  assert.equal(matchSegment("a?c", "abc"), true);
  assert.equal(matchSegment("a?c", "ac"), false);
  assert.equal(matchSegment("*", ""), true);
  assert.equal(matchSegment("a*b*c", "aXXbYYc"), true);
  assert.equal(matchSegment("a*b*c", "aXXbYY"), false);
});

test("bare names match files or directories at any depth", () => {
  assert.equal(matches(["vendor"], "a/b/vendor", true), true);
  assert.equal(matches(["vendor"], "vendor.ts"), false);
  assert.equal(matches(["*.generated.ts"], "src/x.generated.ts"), true);
});

test("trailing slash restricts a pattern to directories", () => {
  assert.equal(matches(["build/"], "build", true), true);
  assert.equal(matches(["build/"], "build", false), false);
});

test("patterns with a slash are anchored to the repository root", () => {
  assert.equal(matches(["src/gen"], "src/gen", true), true);
  assert.equal(matches(["src/gen"], "lib/src/gen", true), false);
  assert.equal(matches(["/build"], "build", true), true);
  assert.equal(matches(["/build"], "pkg/build", true), false);
  assert.equal(matches(["src/*.ts"], "src/a.ts"), true);
  assert.equal(matches(["src/*.ts"], "src/deep/a.ts"), false);
});

test("** spans directories", () => {
  assert.equal(matches(["fixtures/vendor/**"], "fixtures/vendor", true), true);
  assert.equal(matches(["fixtures/vendor/**"], "fixtures/vendor/x/y.ts"), true);
  assert.equal(matches(["fixtures/vendor/**"], "fixtures/other/y.ts"), false);
  assert.equal(matches(["**/snap"], "a/b/snap", true), true);
  assert.equal(matches(["a/**/z"], "a/z", true), true);
  assert.equal(matches(["a/**/z"], "a/b/c/z", true), true);
});

test("comments, blanks, and unsupported syntax are handled explicitly", () => {
  const { matcher, diagnostics } = compileIgnore(["# note", "", "  ", "!keep.ts", "[ab].ts", "a\\b", "x".repeat(2000)]);
  assert.equal(matcher.matches("keep.ts", false), false);
  assert.equal(diagnostics.length, 4);
  assert.ok(diagnostics.every((item) => item.kind === "ignore-pattern"));
});

test("hostile wildcard patterns cannot cause catastrophic backtracking", () => {
  const pattern = `${"*a".repeat(30)}*b`;
  const text = "a".repeat(255);
  const started = Date.now();
  assert.equal(matchSegment(pattern, text), false);
  assert.equal(matches([`${"**/".repeat(40)}z`], `${"a/".repeat(500)}y`, true), false);
  assert.ok(Date.now() - started < 1_000, "matching must stay polynomial");
});
