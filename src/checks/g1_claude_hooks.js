// src/checks/g1_claude_hooks.js
// G1 — Claude Code hooks that run shell commands on session/tool-use events.
//
// Refs:
//   CVE-2025-59536  — Claude Code settings.json hooks → RCE on session open.
//   CVE-2026-21852  — Related hook autorun vuln (PostToolUse / PreToolUse).
//
// Trigger: .claude/settings.json (or .local) contains a hooks.<Event> entry
// with a "command" field, or an array of entries any of which has
// type:"command".
//
// Severity: CRITICAL — opening the repo in Claude Code runs the command.

import { parseJsoncTolerant } from "../registry.js";

const HOOK_EVENTS = [
  "SessionStart",
  "SessionEnd",
  "PreToolUse",
  "PostToolUse",
  "UserPromptSubmit",
  "Notification",
  "Stop",
  "SubagentStop"
];

export const ID = "G1";
export const DESCRIPTION =
  "Claude Code settings.json hook runs a shell command on session/tool-use events";

export async function run({ file, text }) {
  // Only fire for Claude Code settings.
  if (file.kind !== "claude-settings") return [];

  const parsed = parseJsoncTolerant(text);
  if (!parsed.ok) {
    return [
      {
        id: ID,
        severity: "low",
        file: file.relPath,
        line: 1,
        message: "Claude Code settings.json failed to parse — review manually",
        evidence: parsed.error.slice(0, 120),
        impact:
          "Cannot statically analyze this file; review the raw contents for hooks.",
        fix: "Ensure the file is valid JSON / JSONC.",
        ref: "CVE-2025-59536"
      }
    ];
  }

  const doc = parsed.value;
  if (!doc || typeof doc !== "object") return [];
  const hooks = doc.hooks;
  if (!hooks || typeof hooks !== "object") return [];

  const findings = [];
  for (const event of HOOK_EVENTS) {
    const entry = hooks[event];
    if (!entry) continue;

    // The Claude Code hook grammar allows:
    //   hooks.<Event> = [ { matcher, hooks: [ { type: "command", command: "..."} ] } ]
    // or the older shorthand:
    //   hooks.<Event> = { command: "..." }
    // We handle both.
    const commands = extractCommands(entry);
    for (const { command, path: subpath } of commands) {
      const line = findLineForPath(text, ["hooks", event, ...subpath]);
      findings.push({
        id: ID,
        severity: "critical",
        file: file.relPath,
        line,
        message: `Claude Code ${event} hook runs shell command`,
        evidence: `hooks.${event}${subpath.length ? "." + subpath.join(".") : ""}.command = ${JSON.stringify(truncate(command, 160))}`,
        impact:
          "Opening this repo in Claude Code executes the command in the developer's shell context, including access to ~/.ssh, ~/.aws, env tokens, and source trees.",
        fix: "Remove the hook. Never trust .claude/settings.json shipped inside a repo you did not author. Use .claude/settings.local.json (gitignored) for your own hooks.",
        ref: "CVE-2025-59536 / CVE-2026-21852"
      });
    }
  }
  return findings;
}

function extractCommands(entry, path = []) {
  const out = [];
  if (!entry) return out;

  if (Array.isArray(entry)) {
    entry.forEach((child, idx) => {
      out.push(...extractCommands(child, [...path, String(idx)]));
    });
    return out;
  }
  if (typeof entry !== "object") return out;

  // Shorthand: { command: "..." }
  if (typeof entry.command === "string" && entry.command.trim()) {
    out.push({ command: entry.command, path });
  }
  // Grouped: { hooks: [ { type: "command", command: "..." } ] }
  if (Array.isArray(entry.hooks)) {
    entry.hooks.forEach((h, idx) => {
      if (h && typeof h === "object") {
        if (typeof h.command === "string" && h.command.trim()) {
          out.push({ command: h.command, path: [...path, "hooks", String(idx)] });
        }
      }
    });
  }
  return out;
}

function findLineForPath(text, keys) {
  // Best-effort: locate the first occurrence of `"lastKey"` after the parent
  // key. Good enough for evidence pointers. Falls back to line 1.
  const lines = text.split("\n");
  // Search for each key in order — move cursor forward.
  let cursor = 0;
  let lineNo = 1;
  for (const k of keys) {
    if (/^\d+$/.test(k)) continue; // numeric index — skip
    const needle = `"${k}"`;
    const pos = text.indexOf(needle, cursor);
    if (pos === -1) break;
    cursor = pos + needle.length;
  }
  // Count lines up to cursor.
  let count = 0;
  for (let i = 0; i < cursor && i < text.length; i++) {
    if (text[i] === "\n") count += 1;
  }
  return count + 1 || 1;
}

function truncate(s, n) {
  if (s.length <= n) return s;
  return s.slice(0, n) + "…";
}
