import { mkdtemp, rm } from "node:fs/promises";
import os from "node:os";
import path from "node:path";

export async function withRepo(run: (root: string) => Promise<void>): Promise<void> {
  const root = await mkdtemp(path.join(os.tmpdir(), "repoguard-test-"));
  try {
    await run(root);
  } finally {
    await rm(root, { recursive: true, force: true });
  }
}

/**
 * Credential-shaped fixtures are assembled at runtime so this repository's own
 * source never contains a literal match (it must pass its own audit).
 */
export const FAKE = {
  aws: "AKIA" + "ABCDEFGHIJKLMNOP",
  github: "ghp_" + "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8",
  slack: "xoxb-" + "1234567890-abcdefghij",
  stripe: "sk_live_" + "abcdefghijklmnopqrstuvwx",
  google: "AIza" + "SyA1234567890abcdefghijklmnopqrstuv",
  privateKey: "-----BEGIN " + "RSA PRIVATE KEY-----",
  pgpKey: "-----BEGIN " + "PGP PRIVATE KEY BLOCK-----",
};
