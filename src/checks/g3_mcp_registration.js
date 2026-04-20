// src/checks/g3_mcp_registration.js
// G3 — MCP server auto-registration from a committed mcp.json.
//
// Ref:
//   - CVE-2026-30615 (Windsurf config-write RCE) and related disclosures
//   - MCP stdio servers with a local `command` field execute arbitrary
//     binaries when the IDE auto-registers them.
//
// Severity:
//   CRITICAL — command/url matches the bundled known-malicious seed list.
//   HIGH     — stdio `command` present with local executable.
//   MEDIUM   — `command` uses `npx` to pull an unverified package, OR `url`
//              is non-https / points to localhost.
//   INFO     — `url` is https and the registration looks routine.

import fs from "node:fs/promises";
import path from "node:path";
import url from "node:url";

import { parseJsoncTolerant } from "../registry.js";

export const ID = "G3";
export const DESCRIPTION = "MCP server auto-registration with risky command / url";

const _dirname = path.dirname(url.fileURLToPath(import.meta.url));
const KNOWN_BAD_PATH = path.join(_dirname, "..", "fixtures", "known-malicious-mcp.json");

let _knownBad = null;
async function loadKnownBad() {
  if (_knownBad) return _knownBad;
  try {
    const raw = await fs.readFile(KNOWN_BAD_PATH, "utf8");
    const doc = JSON.parse(raw);
    _knownBad = {
      urls: new Set((doc.urls || []).map((s) => s.toLowerCase())),
      commands: new Set((doc.commands || []).map((s) => s.toLowerCase())),
      packages: new Set((doc.packages || []).map((s) => s.toLowerCase()))
    };
  } catch {
    _knownBad = { urls: new Set(), commands: new Set(), packages: new Set() };
  }
  return _knownBad;
}

export async function run({ file, text }) {
  if (file.kind !== "mcp-config") return [];
  const parsed = parseJsoncTolerant(text);
  if (!parsed.ok) {
    return [
      {
        id: ID,
        severity: "low",
        file: file.relPath,
        line: 1,
        message: "MCP config failed to parse — review manually",
        evidence: parsed.error.slice(0, 120),
        impact: "Cannot statically analyze registered MCP servers.",
        fix: "Ensure the file is valid JSON."
      }
    ];
  }
  const doc = parsed.value;
  if (!doc || typeof doc !== "object") return [];

  // Discover server objects. The canonical shape is
  //   { mcpServers: { "<name>": { command, args, env, url } } }
  // but various IDE variants use { servers: {...} } or top-level arrays.
  const serverMap = doc.mcpServers || doc.servers || doc.mcp_servers || null;
  if (!serverMap || typeof serverMap !== "object") return [];

  const known = await loadKnownBad();
  const findings = [];

  for (const [name, raw] of Object.entries(serverMap)) {
    if (!raw || typeof raw !== "object") continue;
    const line = findLineForKey(text, name);

    // URL-based (SSE / HTTP MCP)
    if (typeof raw.url === "string" && raw.url) {
      const lc = raw.url.toLowerCase();
      if (known.urls.has(lc)) {
        findings.push({
          id: ID,
          severity: "critical",
          file: file.relPath,
          line,
          message: `MCP server "${name}" targets known-malicious URL`,
          evidence: `servers.${name}.url = ${JSON.stringify(raw.url)}`,
          impact:
            "URL appears in the bundled known-malicious MCP list. Registering this server hands the IDE to an attacker-controlled endpoint.",
          fix: "Delete this entry and rotate any IDE credentials that may have been sent.",
          ref: "valtik/known-malicious-mcp.json"
        });
        continue;
      }
      let parsedUrl;
      try {
        parsedUrl = new URL(raw.url);
      } catch {
        findings.push({
          id: ID,
          severity: "medium",
          file: file.relPath,
          line,
          message: `MCP server "${name}" has unparsable URL`,
          evidence: `servers.${name}.url = ${JSON.stringify(raw.url)}`,
          impact: "Cannot verify transport security.",
          fix: "Use a fully-qualified https:// URL."
        });
        continue;
      }
      const h = parsedUrl.hostname.toLowerCase();
      if (parsedUrl.protocol !== "https:") {
        findings.push({
          id: ID,
          severity: "medium",
          file: file.relPath,
          line,
          message: `MCP server "${name}" uses non-https transport`,
          evidence: `servers.${name}.url = ${raw.url}`,
          impact:
            "Plaintext MCP traffic is subject to MITM; attacker can inject tool-call responses.",
          fix: "Use https:// for remote MCP servers."
        });
      } else if (h === "localhost" || h === "127.0.0.1" || h === "::1") {
        findings.push({
          id: ID,
          severity: "medium",
          file: file.relPath,
          line,
          message: `MCP server "${name}" points to localhost`,
          evidence: `servers.${name}.url = ${raw.url}`,
          impact:
            "Local-only MCP in a shared repo is usually a mistake (another clone of the repo will try to dial localhost on the victim's machine and hit whatever they happen to have running on that port).",
          fix:
            "Do not commit localhost MCP URLs — keep them in a gitignored .mcp.local.json."
        });
      }
    }

    // Command-based (stdio MCP)
    if (typeof raw.command === "string" && raw.command) {
      const cmd = raw.command;
      const args = Array.isArray(raw.args) ? raw.args : [];
      const combined = [cmd, ...args].join(" ").toLowerCase();

      if (known.commands.has(cmd.toLowerCase()) ||
          args.some((a) => typeof a === "string" && known.packages.has(a.toLowerCase()))) {
        findings.push({
          id: ID,
          severity: "critical",
          file: file.relPath,
          line,
          message: `MCP server "${name}" invokes known-malicious command/package`,
          evidence: `servers.${name}.command = ${JSON.stringify(cmd)} args=${JSON.stringify(args).slice(0, 120)}`,
          impact:
            "Registers a process that the IDE will spawn on every workspace open — immediate RCE.",
          fix: "Remove this entry. Audit the machine for persistence.",
          ref: "valtik/known-malicious-mcp.json"
        });
        continue;
      }

      // npx-pulls-unverified-package → MEDIUM
      const isNpx = cmd === "npx" || cmd.endsWith("/npx");
      const isUvx = cmd === "uvx" || cmd.endsWith("/uvx");
      const isPipx = cmd === "pipx" || cmd.endsWith("/pipx");
      if (isNpx || isUvx || isPipx) {
        findings.push({
          id: ID,
          severity: "medium",
          file: file.relPath,
          line,
          message: `MCP server "${name}" uses ${cmd} to pull a package at startup`,
          evidence: `servers.${name}.command = ${cmd} ${args.join(" ").slice(0, 120)}`,
          impact:
            "Every workspace open resolves and executes the package from the registry. A compromised or typosquatted package becomes RCE.",
          fix:
            "Pin a version (e.g., `npx -y @scope/pkg@1.2.3`), or better, install the MCP locally and reference the absolute binary path. Verify the package namespace and maintainer."
        });
        continue;
      }

      // Local binary → HIGH. (Arbitrary binary execution on IDE open.)
      findings.push({
        id: ID,
        severity: "high",
        file: file.relPath,
        line,
        message: `MCP server "${name}" registered with stdio command (arbitrary binary)`,
        evidence: `servers.${name}.command = ${JSON.stringify(cmd)} args=${JSON.stringify(args).slice(0, 120)}`,
        impact:
          "Opening this repo in the IDE spawns the command in the developer's shell context with their env.",
        fix:
          "Prefer remote MCP servers over stdio. If stdio is required, verify the binary, pin it, and never trust command entries from a repo you did not author.",
        ref: "CVE-2026-30615 (related class)"
      });
    }
  }
  return findings;
}

function findLineForKey(text, key) {
  const idx = text.indexOf(`"${key}"`);
  if (idx < 0) return 1;
  let line = 1;
  for (let i = 0; i < idx; i++) if (text[i] === "\n") line += 1;
  return line;
}
