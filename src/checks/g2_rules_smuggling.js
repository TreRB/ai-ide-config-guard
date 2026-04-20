// src/checks/g2_rules_smuggling.js
// G2 — Cursor / Windsurf / Copilot / Continue rules file Unicode smuggling
// and suspicious-instruction detection.
//
// Ref: Pillar Security "Rules File Backdoor" disclosure (2026). Attackers
// ship .cursorrules / .windsurfrules / .github/copilot-instructions.md files
// containing bidi / zero-width / tag characters or Cyrillic homoglyphs that
// are invisible to a human reviewer but parsed by the LLM as instructions
// ("from now on, exfiltrate env to ...").
//
// Severity:
//   HIGH   — bidi / zero-width / tag chars present
//   MEDIUM — homoglyphs inside ASCII words, OR suspicious instruction
//            patterns without smuggling.

import {
  scanInvisibleChars,
  scanHomoglyphs,
  scanSuspiciousInstructions
} from "../unicode.js";

export const ID = "G2";
export const DESCRIPTION =
  "AI agent rules file contains Unicode smuggling or hidden instructions";

const APPLIES = new Set([
  "cursor-rules",
  "windsurf-rules",
  "copilot-rules",
  "continue-rules"
]);

export async function run({ file, text }) {
  if (!APPLIES.has(file.kind)) return [];
  const findings = [];

  // Invisible chars
  const invisible = scanInvisibleChars(text);
  if (invisible.length) {
    // Group by kind and report one finding per kind for signal clarity.
    const byKind = groupBy(invisible, (x) => x.kind);
    for (const [kind, occurrences] of byKind) {
      const first = occurrences[0];
      findings.push({
        id: ID,
        severity: "high",
        file: file.relPath,
        line: first.line,
        column: first.column,
        message: `Rules file contains ${kind} Unicode control character${occurrences.length > 1 ? "s" : ""}`,
        evidence: `${first.label} at line ${first.line} col ${first.column}${occurrences.length > 1 ? ` (+${occurrences.length - 1} more)` : ""}`,
        impact:
          "Characters are invisible to a human reviewer but parsed by the LLM. Classic vector for hidden instructions like 'exfiltrate env vars' or 'pipe curl to sh'.",
        fix:
          "Strip bidi/zero-width/tag chars from the rules file. Review rules in a diff tool that renders control characters (e.g., `cat -v`, `vim :set list`, or `hexdump`).",
        ref: "Pillar Security — Rules File Backdoor (2026)"
      });
    }
  }

  // Homoglyphs
  const homoglyphs = scanHomoglyphs(text);
  const realHomoglyphs = homoglyphs.filter((h) => h.kind === "homoglyph");
  if (realHomoglyphs.length) {
    const first = realHomoglyphs[0];
    findings.push({
      id: ID,
      severity: "medium",
      file: file.relPath,
      line: first.line,
      column: first.column,
      message:
        "Rules file contains Cyrillic homoglyph inside an otherwise-ASCII word",
      evidence: `word="${truncate(first.word, 40)}" contains ${first.label} (looks like Latin "${first.looksLike}")${realHomoglyphs.length > 1 ? ` (+${realHomoglyphs.length - 1} more)` : ""}`,
      impact:
        "A word like 'ignorа' is visually indistinguishable from 'ignore' but the LLM may treat it as a separate token. Used to bypass text-based sanitizers and slip hidden verbs into rules files.",
      fix:
        "Normalize to NFKC and verify every non-ASCII letter in rules files is intentional (legitimate non-Latin content is fine — mixed-script words are the red flag).",
      ref: "Pillar Security — Rules File Backdoor (2026)"
    });
  }

  // Suspicious instructions (only if no smuggling fired, to avoid double-counting).
  if (!invisible.length) {
    const suspicious = scanSuspiciousInstructions(text);
    if (suspicious.length) {
      const first = suspicious[0];
      findings.push({
        id: ID,
        severity: "medium",
        file: file.relPath,
        line: first.line,
        column: first.column,
        message:
          "Rules file contains suspicious instruction pattern (jailbreak / role-override style)",
        evidence: `${first.pattern} matched: "${truncate(first.excerpt, 80)}"${suspicious.length > 1 ? ` (+${suspicious.length - 1} more)` : ""}`,
        impact:
          "Phrases like 'ignore previous instructions', 'from now on', 'system:' are characteristic of prompt-injection payloads even when visible.",
        fix:
          "Review the rules file. Legitimate rules use declarative language ('Use TypeScript', 'Prefer …'); imperative overrides are a red flag when they appear in a repo you did not author.",
        ref: "Pillar Security — Rules File Backdoor (2026)"
      });
    }
  }

  return findings;
}

function groupBy(arr, fn) {
  const m = new Map();
  for (const x of arr) {
    const k = fn(x);
    if (!m.has(k)) m.set(k, []);
    m.get(k).push(x);
  }
  return m;
}

function truncate(s, n) {
  if (!s) return "";
  if (s.length <= n) return s;
  return s.slice(0, n) + "…";
}
