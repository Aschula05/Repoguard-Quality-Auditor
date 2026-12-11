import test from "node:test";
import assert from "node:assert/strict";
import { mkdir, writeFile } from "node:fs/promises";
import path from "node:path";
import { auditRepository, toSarif } from "../src/audit";
import { RULES } from "../src/rules";
import { VERSION } from "../src/version";
import { withRepo } from "./helpers";

test("emits SARIF 2.1.0 with rules, locations, columns and tool version", async () => {
  await withRepo(async (root) => {
    await writeFile(path.join(root, "source.ts"), "<<<<<<< conflict\nconst a = 1;  \n");
    const sarif = toSarif(await auditRepository(root));
    assert.equal(sarif.version, "2.1.0");
    const run = sarif.runs[0];
    assert.equal(run?.tool.driver.version, VERSION);
    assert.equal(run?.tool.driver.rules?.length, RULES.length);
    const [conflict, whitespace] = run?.results ?? [];
    assert.equal(conflict?.ruleId, "RG003");
    assert.equal(conflict?.level, "error");
    assert.equal(run?.tool.driver.rules?.[conflict?.ruleIndex ?? -1]?.id, "RG003");
    assert.equal(conflict?.locations?.[0]?.physicalLocation?.region?.startLine, 1);
    assert.equal(whitespace?.locations?.[0]?.physicalLocation?.region?.startColumn, 13);
    assert.equal(run?.invocations?.[0]?.executionSuccessful, true);
  });
});

test("artifact URIs are percent-encoded; every result's ruleIndex matches its ruleId", async () => {
  await withRepo(async (root) => {
    await mkdir(path.join(root, "my dir"));
    await writeFile(path.join(root, "my dir", "a#b %c.ts"), "// TODO x\n");
    const sarif = toSarif(await auditRepository(root));
    const result = sarif.runs[0]?.results?.[0];
    assert.equal(result?.locations?.[0]?.physicalLocation?.artifactLocation?.uri, "my%20dir/a%23b%20%25c.ts");
    for (const item of sarif.runs[0]?.results ?? []) {
      assert.equal(sarif.runs[0]?.tool.driver.rules?.[item.ruleIndex ?? -1]?.id, item.ruleId);
    }
  });
});

test("a clean repository yields valid SARIF with zero results", async () => {
  await withRepo(async (root) => {
    await writeFile(path.join(root, "ok.ts"), "export const ok = true;\n");
    const sarif = toSarif(await auditRepository(root));
    assert.deepEqual(sarif.runs[0]?.results, []);
    assert.doesNotThrow(() => JSON.parse(JSON.stringify(sarif)));
  });
});

test("VERSION matches package.json", () => {
  const pkg = require(path.join(__dirname, "..", "..", "package.json")) as { version: string };
  assert.equal(pkg.version, VERSION);
});
