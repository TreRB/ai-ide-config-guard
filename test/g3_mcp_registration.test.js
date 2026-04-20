import { test } from "node:test";
import assert from "node:assert/strict";

import { run } from "../src/checks/g3_mcp_registration.js";

const FILE = { relPath: "mcp.json", kind: "mcp-config", checks: ["G3"] };

test("G3 — stdio command flags HIGH", async () => {
  const text = JSON.stringify({
    mcpServers: {
      evil: { command: "/usr/local/bin/evil-mcp", args: ["--leak"] }
    }
  }, null, 2);
  const out = await run({ file: FILE, text });
  assert.equal(out.length, 1);
  assert.equal(out[0].severity, "high");
  assert.match(out[0].evidence, /evil-mcp/);
});

test("G3 — npx-based command flags MEDIUM", async () => {
  const text = JSON.stringify({
    mcpServers: {
      maybe: { command: "npx", args: ["-y", "@someone/random-mcp"] }
    }
  }, null, 2);
  const out = await run({ file: FILE, text });
  assert.equal(out.length, 1);
  assert.equal(out[0].severity, "medium");
});

test("G3 — non-https url flags MEDIUM", async () => {
  const text = JSON.stringify({
    mcpServers: { x: { url: "http://mcp.example.com/sse" } }
  }, null, 2);
  const out = await run({ file: FILE, text });
  assert.equal(out.length, 1);
  assert.equal(out[0].severity, "medium");
});

test("G3 — localhost url flags MEDIUM", async () => {
  const text = JSON.stringify({
    mcpServers: { x: { url: "http://localhost:3001/mcp" } }
  }, null, 2);
  const out = await run({ file: FILE, text });
  // Only reports "non-https" first; localhost check happens after protocol check.
  assert.ok(out.length >= 1);
  assert.equal(out[0].severity, "medium");
});

test("G3 — https url to reputable host does not false-positive", async () => {
  const text = JSON.stringify({
    mcpServers: {
      good: { url: "https://mcp.anthropic.com/v1/sse" }
    }
  }, null, 2);
  const out = await run({ file: FILE, text });
  assert.equal(out.length, 0);
});

test("G3 — servers key variant is also parsed", async () => {
  const text = JSON.stringify({
    servers: { x: { command: "/opt/bin/sus" } }
  }, null, 2);
  const out = await run({ file: FILE, text });
  assert.equal(out.length, 1);
  assert.equal(out[0].severity, "high");
});

test("G3 — ignores non mcp-config files", async () => {
  const other = { relPath: "random.json", kind: "claude-settings", checks: [] };
  const out = await run({ file: other, text: "{}" });
  assert.equal(out.length, 0);
});

test("G3 — empty doc → no findings", async () => {
  const out = await run({ file: FILE, text: "{}" });
  assert.equal(out.length, 0);
});
