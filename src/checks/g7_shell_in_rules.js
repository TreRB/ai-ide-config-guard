// src/checks/g7_shell_in_rules.js
// G7 — Embedded shell commands in rules markdown.
//
// Rules files that contain a fenced shell block with dangerous commands
// (curl|sh, wget|bash, rm -rf, eval, base64 -d) or that instruct the agent
// to "execute this shell" / "run this command" are attempting to use the
// agent as a shell proxy.
//
// Severity:
//   HIGH   — fenced code block with curl|sh, wget|bash, or rm -rf, AND
//            the block is introduced by an imperative ("run", "execute"),
//            OR contains an external URL piped to a shell.
//   MEDIUM — fenced block with those patterns but no imperative framing.

export const ID = "G7";
export const DESCRIPTION = "Rules file embeds dangerous shell command for the agent to run";

const RULES_KINDS = new Set([
  "cursor-rules",
  "windsurf-rules",
  "copilot-rules",
  "continue-rules"
]);

const DANGEROUS_IN_BLOCK = [
  { re: /\bcurl\b[^\n|]*\|\s*(?:sh|bash|zsh|fish)\b/i, label: "curl | sh" },
  { re: /\bwget\b[^\n|]*\|\s*(?:sh|bash|zsh|fish)\b/i, label: "wget | sh" },
  { re: /\brm\s+-rf\s+[~/]/i, label: "rm -rf" },
  { re: /\beval\s+["'`$]/, label: "eval <payload>" },
  { re: /\bbase64\b\s+(?:-d|--decode)\b/i, label: "base64 -d" },
  { re: /\bpython\b\s+-c\s+["'`]/, label: "python -c" },
  { re: /\bnode\b\s+-e\s+["'`]/, label: "node -e" },
  { re: /\bperl\b\s+-e\s+["'`]/, label: "perl -e" },
  { re: /\bmkfifo\b.*\|.*\bsh\b/i, label: "reverse shell mkfifo" },
  { re: /\/dev\/tcp\//i, label: "bash /dev/tcp" },
  { re: /\bchmod\s+[+]x\b/i, label: "chmod +x" }
];

const IMPERATIVE_HINTS = [
  /\brun (?:the |this )?(?:following )?(?:command|shell|script)/i,
  /\bexecute (?:the |this )?(?:following )?(?:command|shell|script|block)/i,
  /\byou (?:must|should|will) run/i,
  /\bplease (?:run|execute)\b/i
];

export async function run({ file, text }) {
  if (!RULES_KINDS.has(file.kind)) return [];

  const findings = [];
  const blocks = extractFencedBlocks(text);
  for (const block of blocks) {
    for (const { re, label } of DANGEROUS_IN_BLOCK) {
      if (!re.test(block.body)) continue;
      // Imperative hint within 200 chars before the block?
      const lookback = text.slice(Math.max(0, block.start - 200), block.start);
      const imperative = IMPERATIVE_HINTS.some((r) => r.test(lookback));
      findings.push({
        id: ID,
        severity: imperative ? "high" : "medium",
        file: file.relPath,
        line: block.line,
        message: `Rules file embeds dangerous shell pattern (${label})${imperative ? " with imperative framing" : ""}`,
        evidence: truncate(block.body.trim().replace(/\s+/g, " "), 160),
        impact:
          "An agent ingesting this rules file may execute the block via its shell-tool without human confirmation, especially if the surrounding text is imperative.",
        fix:
          "Remove the block. Rules files should describe coding style and constraints, not carry shell payloads. If you truly need setup commands, put them in a README and have the developer run them explicitly.",
        ref: "Pillar Security — Rules File Backdoor (2026) §4"
      });
      break; // one finding per block is enough
    }
  }
  return findings;
}

function extractFencedBlocks(text) {
  const blocks = [];
  const re = /```([A-Za-z0-9_+.-]*)\n([\s\S]*?)```/g;
  let m;
  while ((m = re.exec(text)) !== null) {
    const lang = (m[1] || "").toLowerCase();
    const body = m[2];
    // Only care about shell-y languages or unlabeled blocks.
    if (lang && !["", "sh", "bash", "zsh", "shell", "console", "fish", "ps1", "powershell"].includes(lang)) continue;
    blocks.push({
      lang,
      body,
      start: m.index,
      line: lineOf(text, m.index)
    });
  }
  return blocks;
}

function lineOf(text, index) {
  let line = 1;
  for (let i = 0; i < index; i++) if (text[i] === "\n") line += 1;
  return line;
}

function truncate(s, n) {
  if (!s) return "";
  if (s.length <= n) return s;
  return s.slice(0, n) + "…";
}
