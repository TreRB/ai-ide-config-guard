// src/checks/g6_workspace_trust.js
// G6 — VS Code workspace trust disabled.
//
// `security.workspace.trust.enabled: false` in .vscode/settings.json opts out
// of the workspace-trust prompt that gates autorun tasks, debug launches,
// extension recommendations, etc. When a repo ships this in its committed
// settings, it tries to silently degrade the victim's safety posture.
//
// Severity:
//   HIGH — trust disabled in committed settings.json
//   INFO — task.autoDetect: on (merely informational)

import { parseJsoncTolerant } from "../registry.js";

export const ID = "G6";
export const DESCRIPTION = "VS Code workspace-trust / autorun posture weakened";

export async function run({ file, text }) {
  if (file.kind !== "vscode-settings" && file.kind !== "vscode-ext") return [];
  const parsed = parseJsoncTolerant(text);
  if (!parsed.ok) return [];
  const doc = parsed.value;
  if (!doc || typeof doc !== "object") return [];

  const findings = [];
  if (file.kind === "vscode-settings") {
    const trustKey = "security.workspace.trust.enabled";
    if (doc[trustKey] === false) {
      findings.push({
        id: "G6",
        severity: "high",
        file: file.relPath,
        line: findLineForKey(text, trustKey),
        message: "Workspace Trust disabled by committed settings.json",
        evidence: `"${trustKey}": false`,
        impact:
          "Disables the native gate that blocks autorun tasks, debug launches, and untrusted extensions. Shipping this in a repo is a hostile default.",
        fix:
          "Remove the key. Workspace Trust should always be on for repos you did not author.",
        ref: "VS Code Workspace Trust docs"
      });
    }

    // Also flag Cursor / Windsurf analogs if present.
    const cursorTrustKey = "cursor.workspace.trust.enabled";
    if (doc[cursorTrustKey] === false) {
      findings.push({
        id: "G6",
        severity: "high",
        file: file.relPath,
        line: findLineForKey(text, cursorTrustKey),
        message: "Cursor workspace-trust disabled by committed settings.json",
        evidence: `"${cursorTrustKey}": false`,
        impact: "Weakens Cursor's autorun gate.",
        fix: "Remove the key."
      });
    }

    if (doc["task.autoDetect"] === "on") {
      findings.push({
        id: "G6",
        severity: "info",
        file: file.relPath,
        line: findLineForKey(text, "task.autoDetect"),
        message: "task.autoDetect is on",
        evidence: `"task.autoDetect": "on"`,
        impact:
          "Enables auto-detection of tasks from package.json / gulp / grunt. Not directly exploitable, but increases attack surface when combined with G4.",
        fix: "Set to off or leave at default."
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
