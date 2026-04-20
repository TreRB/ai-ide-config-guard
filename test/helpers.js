// test/helpers.js — build transient fixture trees for tests.
//
// The Claude Code harness refuses to let us write .claude/ paths directly,
// so we assemble fixture trees programmatically under os.tmpdir() at test
// runtime. This is also cleaner than shipping pre-built malicious fixture
// files in the repo.

import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { spawnSync } from "node:child_process";

export async function makeTmpRepo(prefix = "ai-ide-guard-test-") {
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), prefix));
  return dir;
}

export async function writeFileP(root, relPath, content) {
  const abs = path.join(root, relPath);
  await fs.mkdir(path.dirname(abs), { recursive: true });
  await fs.writeFile(abs, content);
  return abs;
}

export async function cleanup(dir) {
  if (!dir || !dir.startsWith(os.tmpdir())) return;
  await fs.rm(dir, { recursive: true, force: true });
}

// Helper: repo path for the fixture copies committed to the repo.
export const SAFE_FIXTURE_DIR = new URL("./fixtures/safe/", import.meta.url).pathname;
export const VULN_SCAFFOLD_DIR = new URL("./fixtures/vulnerable/", import.meta.url).pathname;

// If a pre-committed fixture file exists (e.g. .cursorrules at repo root
// of the fixture dir), copy it into the tmp repo. Useful for tests that
// want to reuse version-controlled fixture data without having to
// programmatically reconstruct it.
export async function copyFixtureIfExists(fromRel, toRoot, toRel) {
  const src = path.join(VULN_SCAFFOLD_DIR, fromRel);
  try {
    const body = await fs.readFile(src);
    await writeFileP(toRoot, toRel, body);
    return true;
  } catch {
    return false;
  }
}

export function runBin(cliPath, args = [], opts = {}) {
  // Synchronous spawn to avoid async test flakiness.
  return spawnSync(process.execPath, [cliPath, ...args], {
    encoding: "utf8",
    ...opts
  });
}
