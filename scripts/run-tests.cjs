const { execFileSync } = require("node:child_process");
const { readdirSync } = require("node:fs");
const path = require("node:path");

const testsDir = path.join(__dirname, "..", "dist", "tests");
const files = readdirSync(testsDir)
  .filter((name) => name.endsWith(".test.js"))
  .sort()
  .map((name) => path.join(testsDir, name));

execFileSync(process.execPath, ["--test", ...files], { stdio: "inherit" });
