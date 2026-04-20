// src/registry.js
// Registry of AI-IDE config files we know about + which check(s) bind to each.
//
// File kinds:
//   claude-settings   : .claude/settings.json / .claude/settings.local.json
//   cursor-rules      : .cursorrules, .cursor/rules/*.md
//   windsurf-rules    : .windsurfrules, .windsurf/rules/*.md
//   copilot-rules     : .github/copilot-instructions.md
//   continue-rules    : .continue/*.md
//   mcp-config        : mcp.json, .mcp.json, .claude/mcp.json, .cursor/mcp.json,
//                       .vscode/mcp.json
//   vscode-tasks      : .vscode/tasks.json
//   vscode-settings   : .vscode/settings.json
//   vscode-ext        : .vscode/extensions.json
//   env               : .env, .env.local, .env.development, etc.
//   package-json      : package.json
//   cursor-config     : .cursor/config.json

import fs from "node:fs/promises";
import path from "node:path";

export const MAX_FILE_BYTES = 2 * 1024 * 1024; // 2 MB cap

// Absolute / glob-ish file specs. Scanner walks the repo once and matches
// each file against these.
export const FILE_SPECS = [
  // Claude Code
  { match: /^\.claude\/settings(?:\.local)?\.json$/, kind: "claude-settings", checks: ["G1", "G5"] },
  { match: /^\.claude\/mcp\.json$/, kind: "mcp-config", checks: ["G3", "G5"] },

  // Cursor
  { match: /^\.cursorrules$/, kind: "cursor-rules", checks: ["G2", "G7"] },
  { match: /^\.cursor\/rules\/[^/]+\.(md|mdc)$/, kind: "cursor-rules", checks: ["G2", "G7"] },
  { match: /^\.cursor\/mcp\.json$/, kind: "mcp-config", checks: ["G3", "G5"] },
  { match: /^\.cursor\/config\.json$/, kind: "cursor-config", checks: ["G5"] },

  // Windsurf
  { match: /^\.windsurfrules$/, kind: "windsurf-rules", checks: ["G2", "G7"] },
  { match: /^\.windsurf\/rules\/[^/]+\.(md|mdc)$/, kind: "windsurf-rules", checks: ["G2", "G7"] },
  { match: /^\.windsurf\/mcp\.json$/, kind: "mcp-config", checks: ["G3", "G5"] },

  // Copilot
  { match: /^\.github\/copilot-instructions\.md$/, kind: "copilot-rules", checks: ["G2", "G7"] },

  // Continue
  { match: /^\.continue\/.*\.md$/, kind: "continue-rules", checks: ["G2", "G7"] },
  { match: /^\.continue\/config\.json$/, kind: "mcp-config", checks: ["G3", "G5"] },

  // Standalone MCP
  { match: /^(?:\.)?mcp\.json$/, kind: "mcp-config", checks: ["G3", "G5"] },
  { match: /^\.vscode\/mcp\.json$/, kind: "mcp-config", checks: ["G3", "G5"] },

  // VS Code
  { match: /^\.vscode\/tasks\.json$/, kind: "vscode-tasks", checks: ["G4"] },
  { match: /^\.vscode\/settings\.json$/, kind: "vscode-settings", checks: ["G5", "G6"] },
  { match: /^\.vscode\/extensions\.json$/, kind: "vscode-ext", checks: ["G6"] },

  // Env
  { match: /^\.env(?:\.[A-Za-z0-9_.-]+)?$/, kind: "env", checks: ["G5"] },

  // Package manifest
  { match: /^package\.json$/, kind: "package-json", checks: ["G8"] }
];

// Default directories we skip when walking (never relevant, and DoS-ey).
export const DEFAULT_IGNORE = [
  /^node_modules(?:\/|$)/,
  /^\.git(?:\/|$)/,
  /^dist(?:\/|$)/,
  /^build(?:\/|$)/,
  /^out(?:\/|$)/,
  /^coverage(?:\/|$)/,
  /^\.next(?:\/|$)/,
  /^\.turbo(?:\/|$)/,
  /^\.cache(?:\/|$)/,
  /^\.venv(?:\/|$)/,
  /^venv(?:\/|$)/,
  /^__pycache__(?:\/|$)/,
  /^target(?:\/|$)/,
  /^vendor(?:\/|$)/
];

// Recursively list files under a root directory. Returns relative POSIX paths.
// Applies DEFAULT_IGNORE and user-provided ignore regexes.
export async function walkRepo(root, { ignore = [], maxEntries = 50000 } = {}) {
  const ignoreRes = [...DEFAULT_IGNORE, ...ignore];
  const results = [];
  const stack = [""];
  let count = 0;

  while (stack.length) {
    const rel = stack.pop();
    const abs = rel ? path.join(root, rel) : root;
    let entries;
    try {
      entries = await fs.readdir(abs, { withFileTypes: true });
    } catch {
      continue;
    }
    for (const entry of entries) {
      const childRel = rel ? `${rel}/${entry.name}` : entry.name;
      const posix = childRel.split(path.sep).join("/");
      if (ignoreRes.some((re) => re.test(posix))) continue;
      count += 1;
      if (count > maxEntries) return results;
      if (entry.isDirectory()) {
        stack.push(childRel);
      } else if (entry.isFile() || entry.isSymbolicLink()) {
        results.push(posix);
      }
    }
  }
  return results;
}

// Match a list of repo-relative paths against FILE_SPECS. Returns
// [{ relPath, kind, checks }, ...].
export function classifyFiles(relPaths) {
  const out = [];
  for (const p of relPaths) {
    for (const spec of FILE_SPECS) {
      if (spec.match.test(p)) {
        out.push({ relPath: p, kind: spec.kind, checks: spec.checks });
        break;
      }
    }
  }
  return out;
}

// Safe file read capped at MAX_FILE_BYTES.
export async function safeReadFile(absPath, cap = MAX_FILE_BYTES) {
  const stat = await fs.stat(absPath);
  if (stat.size > cap) {
    // Read first `cap` bytes only.
    const fh = await fs.open(absPath, "r");
    try {
      const buf = Buffer.alloc(cap);
      await fh.read(buf, 0, cap, 0);
      return { text: buf.toString("utf8"), truncated: true, size: stat.size };
    } finally {
      await fh.close();
    }
  }
  const buf = await fs.readFile(absPath);
  return { text: buf.toString("utf8"), truncated: false, size: stat.size };
}

// Tolerant JSON parser: tries JSON.parse, then strips // and /* */ comments
// (VS Code "JSON with Comments"), then retries. Returns { ok, value, error }.
export function parseJsoncTolerant(text) {
  try {
    return { ok: true, value: JSON.parse(text) };
  } catch (e1) {
    const stripped = stripJsonComments(text);
    try {
      return { ok: true, value: JSON.parse(stripped) };
    } catch (e2) {
      return { ok: false, error: e2.message };
    }
  }
}

function stripJsonComments(text) {
  let out = "";
  let i = 0;
  const n = text.length;
  let inString = false;
  let stringChar = "";
  while (i < n) {
    const c = text[i];
    const nx = text[i + 1];
    if (inString) {
      out += c;
      if (c === "\\" && i + 1 < n) {
        out += text[i + 1];
        i += 2;
        continue;
      }
      if (c === stringChar) inString = false;
      i += 1;
      continue;
    }
    if (c === '"' || c === "'") {
      inString = true;
      stringChar = c;
      out += c;
      i += 1;
      continue;
    }
    if (c === "/" && nx === "/") {
      while (i < n && text[i] !== "\n") i += 1;
      continue;
    }
    if (c === "/" && nx === "*") {
      i += 2;
      while (i < n && !(text[i] === "*" && text[i + 1] === "/")) i += 1;
      i += 2;
      continue;
    }
    out += c;
    i += 1;
  }
  // Strip trailing commas before } or ]
  return out.replace(/,(\s*[}\]])/g, "$1");
}
