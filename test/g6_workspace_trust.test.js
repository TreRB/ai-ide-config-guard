import { test } from "node:test";
import assert from "node:assert/strict";

import { run } from "../src/checks/g6_workspace_trust.js";

const FILE = { relPath: ".vscode/settings.json", kind: "vscode-settings", checks: ["G6"] };

test("G6 — trust disabled flags HIGH", async () => {
  const text = JSON.stringify({ "security.workspace.trust.enabled": false }, null, 2);
  const out = await run({ file: FILE, text });
  assert.ok(out.length >= 1);
  assert.equal(out[0].severity, "high");
});

test("G6 — task.autoDetect on flags INFO", async () => {
  const text = JSON.stringify({ "task.autoDetect": "on" }, null, 2);
  const out = await run({ file: FILE, text });
  assert.equal(out.length, 1);
  assert.equal(out[0].severity, "info");
});

test("G6 — normal settings does not fire", async () => {
  const text = JSON.stringify({ "editor.tabSize": 2 }, null, 2);
  const out = await run({ file: FILE, text });
  assert.equal(out.length, 0);
});

test("G6 — trust enabled (true) does not fire", async () => {
  const text = JSON.stringify({ "security.workspace.trust.enabled": true }, null, 2);
  const out = await run({ file: FILE, text });
  assert.equal(out.length, 0);
});
