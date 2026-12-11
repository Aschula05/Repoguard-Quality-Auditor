import test from "node:test";
import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { readFile, writeFile } from "node:fs/promises";
import path from "node:path";
import { promisify } from "node:util";
import { runCli, type CliIo } from "../src/cli";
import { VERSION } from "../src/version";
import { FAKE, withRepo } from "./helpers";

const execFileAsync = promisify(execFile);

async function run(args: string[], env: Record<string, string | undefined> = {}): Promise<{ code: number; out: string; err: string }> {
  let out = "";
  let err = "";
  const io: CliIo = { stdout: (t) => { out += t; }, stderr: (t) => { err += t; }, env };
  return { code: await runCli(args, io), out, err };
}

test("clean repository exits 0 and prints a JSON report", async () => {
  await withRepo(async (root) => {
    await writeFile(path.join(root, "ok.ts"), "export const ok = true;\n");
    const result = await run([root]);
    assert.equal(result.code, 0);
    assert.equal(result.err, "");
    assert.equal(JSON.parse(result.out).summary.passed, true);
  });
});

test("error findings exit 1; sarif format is selectable (also via --format=sarif)", async () => {
  await withRepo(async (root) => {
    await writeFile(path.join(root, "a.ts"), "<<<<<<< x\n");
    for (const args of [["--format", "sarif", root], ["--format=sarif", root]]) {
      const result = await run(args);
      assert.equal(result.code, 1);
      assert.equal(JSON.parse(result.out).version, "2.1.0");
    }
  });
});

test("--output writes the report to a file, keeps stdout empty, and summarises on stderr", async () => {
  await withRepo(async (root) => {
    await writeFile(path.join(root, "a.ts"), "// TODO\n");
    const target = path.join(root, "report.sarif");
    const result = await run(["--format", "sarif", "--output", target, root]);
    assert.equal(result.code, 0);
    assert.equal(result.out, "");
    assert.match(result.err, /scanned 1 files .* 0 errors, 0 warnings, 1 notes/);
    assert.equal(JSON.parse(await readFile(target, "utf8")).runs[0].results.length, 1);
  });
});

test("--ignore, --no-ignore-file and threshold flags are applied", async () => {
  await withRepo(async (root) => {
    await writeFile(path.join(root, ".repoguardignore"), "*.ts\n");
    await writeFile(path.join(root, "a.ts"), `// ${FAKE.aws}\n`);
    await writeFile(path.join(root, "b.md"), "x".repeat(30));
    assert.equal(JSON.parse((await run([root])).out).summary.filesScanned, 1);
    assert.equal((await run(["--no-ignore-file", root])).code, 1);
    const ignored = JSON.parse((await run(["--no-ignore-file", "--ignore", "a.ts", root])).out);
    assert.equal(ignored.summary.errors, 0);
    const thresholds = JSON.parse((await run(["--max-line-length=10", "--max-file-bytes", "5", "--max-scan-bytes", "1000", root])).out);
    assert.deepEqual(thresholds.findings.map((f: { ruleId: string }) => f.ruleId), ["RG001", "RG005"]);
  });
});

test("SOURCE_DATE_EPOCH makes output reproducible; invalid values are rejected", async () => {
  await withRepo(async (root) => {
    await writeFile(path.join(root, "a.ts"), "const a = 1;\n");
    const env = { SOURCE_DATE_EPOCH: "1767323045" };
    const first = await run([root], env);
    assert.equal(first.out, (await run([root], env)).out);
    assert.equal(JSON.parse(first.out).generatedAt, "2026-01-02T03:04:05.000Z"); // verified with `date -u -d @1767323045`
    assert.equal((await run([root], { SOURCE_DATE_EPOCH: "yesterday" })).code, 2);
  });
});

test("argument validation: strict integers, unknown options, missing values, extra paths", async () => {
  await withRepo(async (root) => {
    const bad: string[][] = [
      ["--max-line-length", "1e2", root], ["--max-line-length", "0x10", root], ["--max-line-length", " 5", root],
      ["--max-line-length", "0", root], ["--max-line-length", "-3", root], ["--max-line-length", "", root],
      ["--max-file-bytes", "99999999999999999999", root], ["--max-line-length"], ["--format"], ["--format", "xml", root],
      ["--bogus", root], [root, root], ["--output"],
    ];
    for (const args of bad) {
      const result = await run(args);
      assert.equal(result.code, 2, JSON.stringify(args));
      assert.equal(result.out, "");
      assert.match(result.err, /^RepoGuard: /);
    }
  });
});

test("-- ends option parsing; --help and --version work", async () => {
  await withRepo(async (root) => {
    assert.equal((await run(["--", root])).code, 0);
    const help = await run(["--help"]);
    assert.equal(help.code, 0);
    assert.match(help.out, /Exit codes:/);
    assert.equal((await run(["-V"])).out, `${VERSION}\n`);
  });
});

test("runtime failures exit 2 with a message and never throw", async () => {
  const result = await run(["/definitely/not/a/real/path"]);
  assert.equal(result.code, 2);
  assert.match(result.err, /ENOENT/);
});

test("the real entry point: stdout is pure JSON, exit codes propagate", async () => {
  await withRepo(async (root) => {
    await writeFile(path.join(root, "a.ts"), "<<<<<<< x\n");
    const cli = path.join(__dirname, "..", "src", "cli.js");
    await assert.rejects(execFileAsync(process.execPath, [cli, root]), (error: { code: number; stdout: string }) => {
      assert.equal(error.code, 1);
      assert.equal(JSON.parse(error.stdout).summary.errors, 1);
      return true;
    });
    const ok = await execFileAsync(process.execPath, [cli, "--version"]);
    assert.equal(ok.stdout.trim(), VERSION);
  });
});
