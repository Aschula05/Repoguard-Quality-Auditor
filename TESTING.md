# Testing and Verification Guide

```sh
npm ci
npm test                                   # clean, tsc (strict), run all suites
npm run --silent audit -- --format sarif . # self-audit; expect exit 0
```

## Notes
- `npm test` runs `scripts/run-tests.cjs`, which passes explicit compiled test files to `node --test` (compatible with Node 20 and 22, with or without shell globbing).
- The permission test (`unreadable subdirectories…`) is skipped when running as `root` or on Windows. To exercise it as root, run `setpriv --reuid=65534 --regid=65534 --clear-groups node --test dist/tests/audit.test.js` with the repository world-readable.
- Credential-shaped test fixtures are assembled at runtime in `tests/helpers.ts` so the repository passes its own self-audit cleanly.
- GitHub Actions CI (`.github/workflows/ci.yml`) has been linted with `actionlint` (not yet triggered on GitHub).
