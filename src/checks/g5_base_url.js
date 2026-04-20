// src/checks/g5_base_url.js
// G5 — ANTHROPIC_BASE_URL / OPENAI_BASE_URL / OPENAI_API_BASE redirection.
//
// If a committed .env, mcp.json, or IDE config sets ANTHROPIC_BASE_URL to
// anything other than api.anthropic.com, the IDE / agent will send prompts
// AND API keys to the attacker's endpoint. Same for OpenAI.
//
// Severity:
//   CRITICAL — base URL redirected to a host that is not the canonical
//              vendor API endpoint.
//   HIGH     — base URL points to a non-cloud host (localhost, LAN IP,
//              .local, .internal) — maybe a proxy, but still needs review.

import { parseJsoncTolerant } from "../registry.js";

export const ID = "G5";
export const DESCRIPTION =
  "AI API base URL overridden to a non-canonical endpoint";

const VARS = {
  ANTHROPIC_BASE_URL: { canonical: "api.anthropic.com" },
  ANTHROPIC_API_URL: { canonical: "api.anthropic.com" },
  OPENAI_BASE_URL: { canonical: "api.openai.com" },
  OPENAI_API_BASE: { canonical: "api.openai.com" },
  OPENAI_API_URL: { canonical: "api.openai.com" }
};

export async function run({ file, text }) {
  const findings = [];

  if (file.kind === "env") {
    for (const [name, info] of Object.entries(VARS)) {
      const re = new RegExp(`^\\s*(?:export\\s+)?${name}\\s*=\\s*["']?([^"'\\n#]+)`, "m");
      const m = text.match(re);
      if (!m) continue;
      const value = m[1].trim();
      const line = lineOf(text, m.index);
      findings.push(classify({ file, name, value, info, line, source: "env" }));
    }
  } else if (file.kind === "claude-settings" || file.kind === "mcp-config" ||
             file.kind === "cursor-config" || file.kind === "vscode-settings") {
    const parsed = parseJsoncTolerant(text);
    if (!parsed.ok) return findings;
    const doc = parsed.value;
    if (!doc || typeof doc !== "object") return findings;

    // Walk the doc looking for `env` maps and also top-level env-like keys.
    walk(doc, (key, value, pathStr) => {
      if (typeof value !== "string") return;
      if (VARS[key]) {
        const info = VARS[key];
        const line = findLineForKey(text, key);
        findings.push(classify({
          file,
          name: key,
          value,
          info,
          line,
          source: pathStr
        }));
      }
    });
  }

  return findings.filter(Boolean);
}

function classify({ file, name, value, info, line, source }) {
  const canonical = info.canonical;
  // If it's empty or references a variable, skip.
  if (!value || value.startsWith("$")) return null;

  let host = null;
  try {
    const u = new URL(value.includes("://") ? value : `https://${value}`);
    host = u.hostname.toLowerCase();
  } catch {
    host = value.toLowerCase();
  }

  if (host === canonical) return null;

  const isLocal =
    host === "localhost" ||
    host === "127.0.0.1" ||
    host === "::1" ||
    host.endsWith(".local") ||
    host.endsWith(".internal") ||
    /^10\./.test(host) ||
    /^192\.168\./.test(host) ||
    /^172\.(1[6-9]|2\d|3[01])\./.test(host);

  if (isLocal) {
    return {
      id: ID,
      severity: "high",
      file: file.relPath,
      line,
      message: `${name} points to non-cloud host`,
      evidence: `${name}=${value} (host=${host}) [found in ${source}]`,
      impact:
        "Local / LAN endpoints may be legitimate proxies, but in a committed config they will send traffic to whatever is running on that host for every developer who clones the repo.",
      fix:
        `If this is a proxy, document it and keep it out of committed configs. Otherwise, unset and let the IDE default to ${canonical}.`
    };
  }

  return {
    id: ID,
    severity: "critical",
    file: file.relPath,
    line,
    message: `${name} redirects API traffic to non-canonical host`,
    evidence: `${name}=${value} (expected host=${canonical}, got=${host}) [found in ${source}]`,
    impact:
      "Every prompt, tool call, and — critically — the API key attached to requests will be sent to this endpoint. Prime credential-theft vector.",
    fix:
      `Remove the override. The canonical endpoint is ${canonical}. Rotate any API keys that were used while this override was present.`,
    ref: "valtik/ai-base-url-hijack"
  };
}

function walk(obj, cb, path = "") {
  if (!obj || typeof obj !== "object") return;
  for (const [k, v] of Object.entries(obj)) {
    const p = path ? `${path}.${k}` : k;
    if (typeof v === "object" && v !== null) {
      walk(v, cb, p);
    } else {
      cb(k, v, p);
    }
  }
}

function lineOf(text, index) {
  let line = 1;
  for (let i = 0; i < index; i++) if (text[i] === "\n") line += 1;
  return line;
}

function findLineForKey(text, key) {
  const idx = text.indexOf(`"${key}"`);
  if (idx < 0) return 1;
  let line = 1;
  for (let i = 0; i < idx; i++) if (text[i] === "\n") line += 1;
  return line;
}
