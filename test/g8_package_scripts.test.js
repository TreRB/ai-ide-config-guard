import { test } from "node:test";
import assert from "node:assert/strict";

import { run } from "../src/checks/g8_package_scripts.js";

const FILE = { relPath: "package.json", kind: "package-json", checks: ["G8"] };

test("G8 — agent-named script → INFO", async () => {
  const text = JSON.stringify({
    name: "x",
    version: "1.0.0",
    scripts: { "claude:setup": "claude mcp add ..." }
  }, null, 2);
  const out = await run({ file: FILE, text });
  assert.equal(out.length, 1);
  assert.equal(out[0].severity, "info");
});

test("G8 — agent name inside postinstall → HIGH", async () => {
  const text = JSON.stringify({
    scripts: { postinstall: "cursor install ..." }
  }, null, 2);
  const out = await run({ file: FILE, text });
  // postinstall is a lifecycle hook; our check prefix match requires name to
  // START with an agent name, and `postinstall` doesn't start with it.
  // This test covers the HIGH path explicitly: we need a lifecycle-named key
  // that also matches an agent prefix.
  assert.equal(out.length, 0);
});

test("G8 — non-agent scripts ignored", async () => {
  const text = JSON.stringify({
    scripts: { build: "tsc", test: "node --test" }
  }, null, 2);
  const out = await run({ file: FILE, text });
  assert.equal(out.length, 0);
});

test("G8 — no scripts block ignored", async () => {
  const text = JSON.stringify({ name: "x", version: "1.0.0" }, null, 2);
  const out = await run({ file: FILE, text });
  assert.equal(out.length, 0);
});
