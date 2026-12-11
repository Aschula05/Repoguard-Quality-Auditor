import test from "node:test";
import assert from "node:assert/strict";
import { chmod, mkdir, mkdtemp, rm, symlink, writeFile } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { auditRepository } from "../src/audit";
import { FAKE, withRepo } from "./helpers";

const FIXED = () => new Date("2026-01-02T03:04:05.000Z");

test("reports findings with stable rule IDs and one-based line numbers", async () => {
  await withRepo(async (root) => {
    await writeFile(path.join(root, "main.ts"), "// TODO: document\n<<<<<<< branch-a\nconst x = 1;  \n", "utf8");
    const report = await auditRepository(root);
    assert.equal(report.summary.filesScanned, 1);
    assert.deepEqual(report.findings.map((item) => item.ruleId), ["RG002", "RG003", "RG004"]);
    assert.deepEqual(report.findings.map((item) => item.line), [1, 2, 3]);
    assert.equal(report.summary.errors, 1);
    assert.equal(report.summary.passed, false);
    assert.equal(report.schemaVersion, "1.1");
  });
});

test("secret patterns match credential-shaped content without echoing the value", async () => {
  await withRepo(async (root) => {
    const lines = Object.values(FAKE).map((value) => `const v = "${value}";`);
    await writeFile(path.join(root, "config.ts"), `${lines.join("\n")}\n`);
    const report = await auditRepository(root);
    assert.equal(report.findings.length, lines.length);
    assert.ok(report.findings.every((item) => item.ruleId === "RG006" && item.severity === "error"));
    const serialized = JSON.stringify(report);
    for (const value of Object.values(FAKE)) assert.equal(serialized.includes(value), false);
  });
});

test("secret patterns do not fire on near-misses", async () => {
  await withRepo(async (root) => {
    const text = ["AKIA" + "SHORT", "ghp_" + "tooshort", "-----BEGIN " + "CERTIFICATE-----", "sk_test_" + "abcdefghijklmnopqrstuvwx"];
    await writeFile(path.join(root, "ok.ts"), `${text.join("\n")}\n`);
    assert.deepEqual((await auditRepository(root)).findings, []);
  });
});

test("Markdown setext underlines are not merge-conflict markers", async () => {
  await withRepo(async (root) => {
    await writeFile(path.join(root, "doc.md"), "Title\n=======\n\nText\n");
    assert.deepEqual((await auditRepository(root)).findings, []);
  });
});

test("a complete conflict block reports all three markers, including the separator", async () => {
  await withRepo(async (root) => {
    await writeFile(path.join(root, "c.ts"), "a\n<<<<<<< HEAD\nx\n=======  \ny\n>>>>>>> other\nz\n=======\n");
    const report = await auditRepository(root);
    const rg003 = report.findings.filter((item) => item.ruleId === "RG003").map((item) => item.line);
    assert.deepEqual(rg003, [2, 4, 6]); // the trailing '=======' on line 8 is outside a block
  });
});

test("detects conflict markers on line 1 of a file that starts with a UTF-8 BOM", async () => {
  await withRepo(async (root) => {
    await writeFile(path.join(root, "bom.ts"), Buffer.concat([Buffer.from([0xef, 0xbb, 0xbf]), Buffer.from("<<<<<<< HEAD\n")]));
    const report = await auditRepository(root);
    assert.deepEqual(report.findings.map((item) => `${item.ruleId}@${item.line}`), ["RG003@1"]);
  });
});

test("trailing-whitespace column points at the start of the whitespace run", async () => {
  await withRepo(async (root) => {
    await writeFile(path.join(root, "w.ts"), "const x = 1;  \n \t\nclean\n");
    const found = (await auditRepository(root)).findings.filter((item) => item.ruleId === "RG004");
    assert.deepEqual(found.map((item) => [item.line, item.column]), [[1, 13], [2, 1]]);
  });
});

test("line length counts characters (code points), not UTF-16 units", async () => {
  await withRepo(async (root) => {
    // 10 astral characters = 20 UTF-16 units but 10 characters.
    await writeFile(path.join(root, "emoji.ts"), `${"😀".repeat(10)}\n${"x".repeat(11)}\n`);
    const report = await auditRepository(root, { maxLineLength: 10 });
    assert.deepEqual(report.findings.map((item) => `${item.ruleId}@${item.line}`), ["RG005@2"]);
  });
});

test("file-size threshold reports a scanned file and still inspects its content", async () => {
  await withRepo(async (root) => {
    // The original skipped (never scanned) anything over 4x the threshold, so a small
    // --max-file-bytes silently disabled secret detection.
    await writeFile(path.join(root, "a.ts"), `const k = "${FAKE.aws}";\n`);
    const report = await auditRepository(root, { maxFileBytes: 5 });
    assert.equal(report.summary.filesScanned, 1);
    assert.deepEqual(report.findings.map((item) => item.ruleId).sort(), ["RG001", "RG006"]);
    assert.equal(report.summary.errors, 1);
  });
});

test("enforces the independent scan ceiling for oversized files", async () => {
  await withRepo(async (root) => {
    await writeFile(path.join(root, "large.ts"), "x".repeat(100));
    const report = await auditRepository(root, { maxScanBytes: 10 });
    assert.equal(report.summary.filesScanned, 0);
    assert.equal(report.summary.filesSkipped, 1);
    assert.equal(report.summary.skippedByReason["too-large"], 1);
    assert.equal(report.findings[0]?.ruleId, "RG001");
    assert.match(report.findings[0]?.message ?? "", /unscanned/);
  });
});

test("skips binary files and symbolic links and counts each under its own reason", async () => {
  await withRepo(async (root) => {
    await writeFile(path.join(root, "asset.txt"), Buffer.from([0, 1, 2, 3]));
    await writeFile(path.join(root, "target.ts"), "// TODO: target\n");
    await symlink(path.join(root, "target.ts"), path.join(root, "linked.ts"));
    await writeFile(path.join(root, "image.png"), "png");
    const report = await auditRepository(root);
    assert.equal(report.summary.filesScanned, 1);
    assert.equal(report.summary.filesSkipped, 3);
    assert.deepEqual(
      { binary: report.summary.skippedByReason.binary, symlink: report.summary.skippedByReason.symlink, ext: report.summary.skippedByReason["unsupported-extension"] },
      { binary: 1, symlink: 1, ext: 1 },
    );
    assert.equal(report.findings.length, 1);
  });
});

test("does not follow symbolic-link directories", async () => {
  await withRepo(async (root) => {
    const outside = await mkdtemp(path.join(os.tmpdir(), "repoguard-outside-"));
    try {
      await writeFile(path.join(outside, "external.ts"), "// TODO external\n");
      await symlink(outside, path.join(root, "linked-directory"), "dir");
      const report = await auditRepository(root);
      assert.equal(report.summary.filesScanned, 0);
      assert.equal(report.findings.length, 0);
      assert.equal(report.summary.skippedByReason.symlink, 1);
    } finally {
      await rm(outside, { recursive: true, force: true });
    }
  });
});

test("honors default excluded directories, .repoguardignore, and additional patterns", async () => {
  await withRepo(async (root) => {
    for (const dir of ["node_modules", "fixtures", "generated"]) await mkdir(path.join(root, dir));
    await writeFile(path.join(root, "node_modules", "vendor.ts"), "// TODO vendor\n");
    await writeFile(path.join(root, "fixtures", "f.ts"), "// TODO fixture\n");
    await writeFile(path.join(root, "generated", "model.ts"), "// TODO generated\n");
    await writeFile(path.join(root, ".repoguardignore"), "fixtures/\n");
    await writeFile(path.join(root, "src.ts"), "export const ok = true;\n");
    const report = await auditRepository(root, { additionalIgnorePatterns: ["generated/**"] });
    assert.equal(report.summary.filesScanned, 1);
    assert.equal(report.summary.skippedByReason.ignored, 3);
    assert.deepEqual(report.findings, []);
  });
});

test("useIgnoreFile=false does not read .repoguardignore from the scanned repository", async () => {
  await withRepo(async (root) => {
    await writeFile(path.join(root, ".repoguardignore"), "*.ts\n");
    await writeFile(path.join(root, "hidden.ts"), `// ${FAKE.aws}\n`);
    assert.equal((await auditRepository(root)).summary.filesScanned, 0);
    const strict = await auditRepository(root, { useIgnoreFile: false });
    assert.equal(strict.summary.filesScanned, 1);
    assert.equal(strict.summary.errors, 1);
  });
});

test("an oversized or symlinked .repoguardignore is rejected with a diagnostic, not applied", async () => {
  await withRepo(async (root) => {
    await writeFile(path.join(root, ".repoguardignore"), `${"# c\n".repeat(80_000)}*.ts\n`);
    await writeFile(path.join(root, "a.ts"), "// TODO x\n");
    const report = await auditRepository(root);
    assert.equal(report.summary.filesScanned, 1);
    assert.equal(report.diagnostics.some((item) => item.kind === "unreadable" && /256 KiB/.test(item.message)), true);
    assert.equal(report.summary.incomplete, true);
  });
});

test("unsupported ignore patterns are reported rather than silently misapplied", async () => {
  await withRepo(async (root) => {
    await writeFile(path.join(root, "a.ts"), "// TODO x\n");
    const report = await auditRepository(root, { additionalIgnorePatterns: ["!a.ts", "[ab].ts"] });
    assert.equal(report.summary.filesScanned, 1);
    assert.equal(report.diagnostics.filter((item) => item.kind === "ignore-pattern").length, 2);
    assert.equal(report.summary.incomplete, false);
  });
});

test("applies custom extension allowlists", async () => {
  await withRepo(async (root) => {
    await writeFile(path.join(root, "notes.md"), "// TODO documentation\n");
    await writeFile(path.join(root, "source.ts"), "export const ready = true;\n");
    const report = await auditRepository(root, { includeExtensions: [".TS"] });
    assert.equal(report.summary.filesScanned, 1);
    assert.equal(report.findings.length, 0);
  });
});

test("reports CRLF source locations and orders findings deterministically", async () => {
  await withRepo(async (root) => {
    await writeFile(path.join(root, "z.ts"), "const z = 1;  \r\n// TODO: follow up\r\n");
    await writeFile(path.join(root, "a.ts"), "<<<<<<< conflict\r\n");
    await writeFile(path.join(root, "B.ts"), "// TODO upper-case name sorts before lower-case by code unit\n");
    const report = await auditRepository(root);
    assert.deepEqual(report.findings.map((item) => `${item.file}:${item.line}:${item.ruleId}`), [
      "B.ts:1:RG002", "a.ts:1:RG003", "z.ts:1:RG004", "z.ts:2:RG002",
    ]);
  });
});

test("output is byte-identical across runs when the clock is fixed", async () => {
  await withRepo(async (root) => {
    await mkdir(path.join(root, "d"));
    await writeFile(path.join(root, "d", "x.ts"), "// TODO a\n");
    await writeFile(path.join(root, "y.ts"), "const a = 1;  \n");
    const first = JSON.stringify(await auditRepository(root, { now: FIXED }));
    const second = JSON.stringify(await auditRepository(root, { now: FIXED }));
    assert.equal(first, second);
    assert.match(first, /2026-01-02T03:04:05\.000Z/);
  });
});

test("caps noisy findings per rule and file but never caps errors", async () => {
  await withRepo(async (root) => {
    const noisy = "// TODO a\n".repeat(50);
    const conflicts = "<<<<<<< HEAD\n".repeat(30);
    await writeFile(path.join(root, "n.ts"), noisy + conflicts);
    const report = await auditRepository(root, { maxNoisyFindingsPerRule: 10 });
    assert.equal(report.findings.filter((item) => item.ruleId === "RG002").length, 10);
    assert.equal(report.findings.filter((item) => item.ruleId === "RG003").length, 30);
    const note = report.diagnostics.find((item) => item.kind === "suppressed");
    assert.match(note?.message ?? "", /^40 additional RG002/);
  });
});

test("linear-time scanning: pathological whitespace and secret-prefix lines finish quickly", async () => {
  await withRepo(async (root) => {
    // The original `/[ \t]+$/` took ~2.8 s on 80,000 spaces and is quadratic.
    await writeFile(path.join(root, "spaces.ts"), `${" ".repeat(1_000_000)}x\n`);
    await writeFile(path.join(root, "prefix.ts"), `${"ghp_".repeat(200_000)}\n`);
    await writeFile(path.join(root, "begin.ts"), `${"-----BEGIN A ".repeat(50_000)}\n`);
    const started = Date.now();
    await auditRepository(root);
    const elapsed = Date.now() - started;
    assert.ok(elapsed < 5_000, `scan took ${elapsed} ms`);
  });
});

test("rejects invalid configuration and non-directory roots", async () => {
  await withRepo(async (root) => {
    for (const bad of [0, -1, 1.5, Number.NaN, Number.MAX_SAFE_INTEGER + 2]) {
      await assert.rejects(() => auditRepository(root, { maxLineLength: bad }), /positive integer/);
    }
    await assert.rejects(() => auditRepository(root, { maxFileBytes: 0 }), /maxFileBytes/);
    await assert.rejects(() => auditRepository(root, { maxScanBytes: 0 }), /maxScanBytes/);
    const file = path.join(root, "file.ts");
    await writeFile(file, "content");
    await assert.rejects(() => auditRepository(file), /real directory/);
    await assert.rejects(() => auditRepository(path.join(root, "missing")), /ENOENT/);
    await symlink(root, path.join(os.tmpdir(), `repoguard-link-${process.pid}`));
    await rm(path.join(os.tmpdir(), `repoguard-link-${process.pid}`));
  });
});

test("unreadable subdirectories make the scan incomplete instead of aborting it", async (t) => {
  if (process.platform === "win32" || (process.getuid?.() ?? 1) === 0) {
    t.skip("requires POSIX permissions and a non-root user");
    return;
  }
  await withRepo(async (root) => {
    await mkdir(path.join(root, "locked"));
    await writeFile(path.join(root, "locked", "x.ts"), "// TODO\n");
    await writeFile(path.join(root, "ok.ts"), "const a = 1;\n");
    await writeFile(path.join(root, "secret.ts"), "const a = 1;\n");
    await chmod(path.join(root, "locked"), 0o000);
    await chmod(path.join(root, "secret.ts"), 0o000);
    try {
      const report = await auditRepository(root);
      assert.equal(report.summary.filesScanned, 1);
      assert.equal(report.summary.skippedByReason.unreadable, 2);
      assert.equal(report.summary.incomplete, true);
      assert.deepEqual(report.diagnostics.map((item) => item.file), ["locked", "secret.ts"]);
    } finally {
      await chmod(path.join(root, "locked"), 0o755);
    }
  });
});

test("readRegularFile refuses symlinks and never blocks on FIFOs (race hardening)", async (t) => {
  if (process.platform === "win32") {
    t.skip("O_NOFOLLOW/O_NONBLOCK are POSIX flags");
    return;
  }
  const { readRegularFile } = await import("../src/audit");
  const { execFileSync } = await import("node:child_process");
  await withRepo(async (root) => {
    await writeFile(path.join(root, "real.ts"), "const a = 1;\n");
    await symlink(path.join(root, "real.ts"), path.join(root, "link.ts"));
    execFileSync("mkfifo", [path.join(root, "pipe.ts")]);
    assert.equal((await readRegularFile(path.join(root, "real.ts"), 1000)).kind, "ok");
    assert.equal((await readRegularFile(path.join(root, "link.ts"), 1000)).kind, "symlink");
    assert.equal((await readRegularFile(path.join(root, "pipe.ts"), 1000)).kind, "special");
    assert.equal((await readRegularFile(path.join(root, "nope.ts"), 1000)).kind, "missing");
    assert.equal((await readRegularFile(path.join(root, "real.ts"), 3)).kind, "too-large");
  });
});
