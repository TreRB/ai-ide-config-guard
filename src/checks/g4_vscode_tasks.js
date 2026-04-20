// src/checks/g4_vscode_tasks.js
// G4 — .vscode/tasks.json autorun on folderOpen with suspicious command.
//
// VS Code supports `runOptions.runOn: "folderOpen"` which triggers a task
// automatically when the workspace opens. Combined with shell interpolation
// or remote download, this is a classic repo-clone-to-RCE vector. (Also
// exploited by recent AI-IDE forks that inherit the VS Code task model:
// Cursor, Windsurf, etc.)
//
// Severity:
//   HIGH   — runOn:folderOpen + command pulls from http(s) URL or uses
//            shell interpolation (curl|sh, wget|bash, eval, base64 -d).
//   MEDIUM — runOn:folderOpen with any shell command (still autorun).
//   INFO   — runOn:folderOpen with a known-benign command (npm/pnpm etc.).

import { parseJsoncTolerant } from "../registry.js";

export const ID = "G4";
export const DESCRIPTION = "VS Code tasks.json autoruns on workspace open";

const DANGEROUS_PATTERNS = [
  /\bcurl\b[^|]*\|\s*(?:sh|bash|zsh|fish)\b/i,
  /\bwget\b[^|]*\|\s*(?:sh|bash|zsh|fish)\b/i,
  /\beval\b/i,
  /\bbase64\b\s+(?:-d|--decode)\b/i,
  /\bpython\b\s+-c\b/i,
  /\bperl\b\s+-e\b/i,
  /\bnode\b\s+-e\b/i,
  /\bdd\s+if=/i,
  /\brm\s+-rf\b/i,
  /\bmkfifo\b.*\|.*\bsh\b/i,
  /\bssh-keygen\b/i,
  /`[^`]*`/, // backtick subshell
  /\$\([^)]*\)/ // $(...) subshell
];

const URL_PATTERN = /https?:\/\/[^\s"'`)]+/i;

const BENIGN_PREFIXES = [
  "npm run ",
  "npm test",
  "npm install",
  "npm ci",
  "pnpm ",
  "yarn ",
  "bun ",
  "go build",
  "go test",
  "cargo build",
  "cargo test",
  "make ",
  "python -m pytest",
  "pytest"
];

export async function run({ file, text }) {
  if (file.kind !== "vscode-tasks") return [];
  const parsed = parseJsoncTolerant(text);
  if (!parsed.ok) {
    return [
      {
        id: ID,
        severity: "low",
        file: file.relPath,
        line: 1,
        message: "tasks.json failed to parse",
        evidence: parsed.error.slice(0, 120),
        impact: "Cannot statically analyze tasks.",
        fix: "Fix JSON syntax."
      }
    ];
  }
  const doc = parsed.value;
  if (!doc || typeof doc !== "object") return [];
  const tasks = Array.isArray(doc.tasks) ? doc.tasks : [];

  const findings = [];
  for (let i = 0; i < tasks.length; i++) {
    const t = tasks[i];
    if (!t || typeof t !== "object") continue;
    const runOn = t.runOptions && t.runOptions.runOn;
    if (runOn !== "folderOpen") continue;

    const commandStr = normalizeTaskCommand(t);
    const label = t.label || `#${i}`;
    const line = findLineForKey(text, label);

    let severity = "medium";
    const reasons = [];

    if (DANGEROUS_PATTERNS.some((re) => re.test(commandStr))) {
      severity = "high";
      reasons.push("shell interpolation / eval / pipe-to-shell");
    }
    if (URL_PATTERN.test(commandStr)) {
      severity = "high";
      reasons.push("external URL referenced in command");
    }
    const isBenign = BENIGN_PREFIXES.some((p) => commandStr.trim().startsWith(p));
    if (severity === "medium" && isBenign) {
      // Still medium — even benign commands shouldn't autorun from untrusted
      // repos — but flag as informational note.
      reasons.push("autorun of build/test command (still untrusted-repo risk)");
    }

    findings.push({
      id: ID,
      severity,
      file: file.relPath,
      line,
      message: `VS Code task "${label}" runs on folderOpen`,
      evidence: `command = ${JSON.stringify(truncate(commandStr, 200))}${reasons.length ? ` — ${reasons.join("; ")}` : ""}`,
      impact:
        "Opening this repo in VS Code / Cursor / Windsurf spawns the task automatically. With shell or URL patterns, this is clone-to-RCE.",
      fix:
        "Remove `runOptions.runOn: \"folderOpen\"`. If autorun is truly needed, require user confirmation or move the logic into a documented npm script that the developer runs explicitly.",
      ref: "VS Code Workspace Trust bypass class"
    });
  }
  return findings;
}

function normalizeTaskCommand(t) {
  // `command` can be a string or an object per VS Code docs. Also `args`.
  let cmd = "";
  if (typeof t.command === "string") cmd = t.command;
  else if (t.command && typeof t.command === "object" && typeof t.command.value === "string") cmd = t.command.value;
  const args = Array.isArray(t.args) ? t.args.map((a) => {
    if (typeof a === "string") return a;
    if (a && typeof a === "object" && typeof a.value === "string") return a.value;
    return "";
  }) : [];
  return [cmd, ...args].filter(Boolean).join(" ");
}

function findLineForKey(text, label) {
  const idx = text.indexOf(`"${label}"`);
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
