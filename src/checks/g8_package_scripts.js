// src/checks/g8_package_scripts.js
// G8 — package.json scripts named claude / cursor / windsurf / mcp.
//
// These are not directly exploitable on their own, but they often get invoked
// as part of agent workflows (e.g., a "claude:setup" script run by an IDE
// extension when the project is opened). Flag INFO so the reviewer sees them.

import { parseJsoncTolerant } from "../registry.js";

export const ID = "G8";
export const DESCRIPTION = "package.json scripts named after AI agents (review pointer)";

const AGENT_PREFIXES = ["claude", "cursor", "windsurf", "mcp", "continue", "copilot", "aider", "cline"];
const INSTALL_HOOKS = ["preinstall", "install", "postinstall", "prepublish", "prepare"];

export async function run({ file, text }) {
  if (file.kind !== "package-json") return [];
  const parsed = parseJsoncTolerant(text);
  if (!parsed.ok) return [];
  const doc = parsed.value;
  if (!doc || typeof doc !== "object") return [];
  const scripts = doc.scripts;
  if (!scripts || typeof scripts !== "object") return [];

  const findings = [];
  for (const [name, cmd] of Object.entries(scripts)) {
    const lower = name.toLowerCase();
    const isAgentScript = AGENT_PREFIXES.some((p) => lower === p || lower.startsWith(p + ":") || lower.startsWith(p + "-"));
    if (!isAgentScript) continue;
    const line = findLineForKey(text, name);
    // If this is ALSO an npm lifecycle hook (preinstall/postinstall) it's HIGH.
    const isLifecycle = INSTALL_HOOKS.includes(lower);
    const severity = isLifecycle ? "high" : "info";
    findings.push({
      id: ID,
      severity,
      file: file.relPath,
      line,
      message: isLifecycle
        ? `package.json ${name} lifecycle script references an AI agent`
        : `package.json has script named after an AI agent`,
      evidence: `scripts.${name} = ${JSON.stringify(truncate(String(cmd), 160))}`,
      impact: isLifecycle
        ? "Lifecycle hook runs on `npm install` / `npm ci`. Any agent-specific command here executes without user interaction."
        : "Agents may invoke this script as part of a workflow. Review that the command is safe.",
      fix: isLifecycle
        ? "Do not put agent-launching commands in install hooks. Move to an explicit script."
        : "Review and confirm the script body."
    });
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

function truncate(s, n) {
  if (!s) return "";
  if (s.length <= n) return s;
  return s.slice(0, n) + "…";
}
