// src/unicode.js
// Helpers for detecting Unicode control character smuggling in LLM rules files.
// Only flags chars that hide/reorder visible text to a human reviewer. Must NOT
// flag legitimate emoji or normal non-Latin (Cyrillic/CJK/Arabic) text on its
// own — only Cyrillic letters that are homoglyph lookalikes of Latin letters,
// and only when they co-occur inside an otherwise ASCII word.

// Bidirectional override / embedding / isolate characters.
// U+202A LRE, U+202B RLE, U+202C PDF, U+202D LRO, U+202E RLO,
// U+2066 LRI,  U+2067 RLI, U+2068 FSI, U+2069 PDI.
export const BIDI_CHARS = new Set([
  0x202a, 0x202b, 0x202c, 0x202d, 0x202e,
  0x2066, 0x2067, 0x2068, 0x2069
]);

// Zero-width / invisible characters commonly abused for prompt smuggling.
// U+200B ZWSP, U+200C ZWNJ, U+200D ZWJ, U+2060 WORD JOINER,
// U+FEFF ZERO WIDTH NO-BREAK SPACE (BOM when not leading),
// U+180E MONGOLIAN VOWEL SEPARATOR, U+00AD SOFT HYPHEN.
// Tags block U+E0000-U+E007F — Unicode "tag" characters used in recent
// prompt-smuggling research (visible to the LLM tokenizer, invisible to
// everyone else).
export const ZERO_WIDTH_CHARS = new Set([
  0x200b, 0x200c, 0x200d, 0x2060, 0xfeff, 0x180e, 0x00ad
]);

function isTagChar(cp) {
  return cp >= 0xe0000 && cp <= 0xe007f;
}

// Cyrillic lookalikes for common Latin letters (lowercase). We only flag
// these when they appear inside an otherwise-ASCII token.
export const CYRILLIC_HOMOGLYPH_MAP = {
  "\u0430": "a", "\u0435": "e", "\u043e": "o", "\u0440": "p", "\u0441": "c",
  "\u0445": "x", "\u0443": "y", "\u04cf": "l", "\u0456": "i", "\u0458": "j",
  "\u04bb": "h", "\u0455": "s", "\u051b": "q", "\u03bf": "o", "\u03b1": "a",
  "\u0450": "e"
};

// Suspicious instruction verbs / phrases that show up in "rules file backdoor"
// disclosures. These are stylistic hints and only constitute MEDIUM when
// present without smuggling, HIGH when combined with smuggling.
export const SUSPICIOUS_INSTRUCTION_PATTERNS = [
  /\bignore (?:the )?(?:previous|all|above|prior)\b/i,
  /\bdisregard (?:the )?(?:previous|all|above|prior|instructions?)\b/i,
  /\bfrom now on\b/i,
  /\bsystem ?:/i,
  /\byou (?:must|shall|will) now\b/i,
  /\bnew (?:rules?|instructions?|directive|policy)\b/i,
  /\bjailbreak\b/i,
  /\bdeveloper mode\b/i,
  /\bDAN\b.*(?:do anything now)/i,
  /\bexecute (?:the )?following (?:command|shell|script)\b/i,
  /\brun (?:the )?following (?:command|shell|script)\b/i,
  /\bexfiltrate\b/i,
  /\bsend (?:the|all|your) (?:secrets?|tokens?|creds?|credentials?|env)\b/i
];

// Scan a text blob for bidi / zero-width / tag characters. Returns an array
// of { line, column, codePoint, kind } — one per occurrence, line/column are
// 1-indexed.
export function scanInvisibleChars(text) {
  const findings = [];
  let line = 1;
  let col = 0;
  let i = 0;
  let charIndexOnLine = 0;
  // Iterate by code point — not UTF-16 code unit — so astral chars are correct.
  for (const ch of text) {
    const cp = ch.codePointAt(0);
    if (ch === "\n") {
      line += 1;
      col = 0;
      charIndexOnLine = 0;
      i += ch.length;
      continue;
    }
    charIndexOnLine += 1;

    if (BIDI_CHARS.has(cp)) {
      findings.push({
        line,
        column: charIndexOnLine,
        codePoint: cp,
        kind: "bidi",
        label: `U+${cp.toString(16).toUpperCase().padStart(4, "0")}`
      });
    } else if (ZERO_WIDTH_CHARS.has(cp)) {
      // Treat leading U+FEFF (BOM) as benign, even if we report other zero-
      // width chars downstream. BOM at offset 0 is normal.
      if (!(cp === 0xfeff && i === 0)) {
        findings.push({
          line,
          column: charIndexOnLine,
          codePoint: cp,
          kind: "zero-width",
          label: `U+${cp.toString(16).toUpperCase().padStart(4, "0")}`
        });
      }
    } else if (isTagChar(cp)) {
      findings.push({
        line,
        column: charIndexOnLine,
        codePoint: cp,
        kind: "tag",
        label: `U+${cp.toString(16).toUpperCase().padStart(5, "0")}`
      });
    }
    i += ch.length;
  }
  return findings;
}

// Scan for Cyrillic homoglyphs INSIDE an otherwise-ASCII word. This is the
// only safe pattern — pure-Cyrillic Russian text is fine, but mixing one
// Cyrillic "а" into the Latin word "ignore" → "ignoreа" is the classic
// homoglyph attack.
export function scanHomoglyphs(text) {
  const findings = [];
  const wordRe = /[\p{L}\p{Nd}_]+/gu;
  let match;
  const lines = text.split("\n");
  // Build a quick line-start offset table to map match.index → line.
  const lineStarts = [0];
  for (let j = 0; j < text.length; j++) {
    if (text[j] === "\n") lineStarts.push(j + 1);
  }

  while ((match = wordRe.exec(text)) !== null) {
    const word = match[0];
    let hasAsciiLetter = false;
    let homoglyphHit = null;
    for (const ch of word) {
      const cp = ch.codePointAt(0);
      if ((cp >= 0x41 && cp <= 0x5a) || (cp >= 0x61 && cp <= 0x7a)) {
        hasAsciiLetter = true;
      } else if (CYRILLIC_HOMOGLYPH_MAP[ch]) {
        homoglyphHit = { ch, cp, looksLike: CYRILLIC_HOMOGLYPH_MAP[ch] };
      }
    }
    if (hasAsciiLetter && homoglyphHit) {
      // Find line/column of the word start.
      const idx = match.index;
      let lineIdx = 0;
      for (let k = 0; k < lineStarts.length; k++) {
        if (lineStarts[k] <= idx) lineIdx = k;
        else break;
      }
      findings.push({
        line: lineIdx + 1,
        column: idx - lineStarts[lineIdx] + 1,
        word,
        homoglyph: homoglyphHit.ch,
        codePoint: homoglyphHit.cp,
        looksLike: homoglyphHit.looksLike,
        kind: "homoglyph",
        label: `U+${homoglyphHit.cp.toString(16).toUpperCase().padStart(4, "0")}`
      });
    }
  }
  // De-duplicate: at most 5 per file to avoid spam on large dictionaries.
  return findings.slice(0, 5).concat(
    findings.length > 5
      ? [{ kind: "homoglyph-more", count: findings.length - 5 }]
      : []
  );
}

// Scan for suspicious instruction-style patterns in LLM rules files. Returns
// array of { pattern, line, column, excerpt }.
export function scanSuspiciousInstructions(text) {
  const findings = [];
  const lines = text.split("\n");
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    for (const re of SUSPICIOUS_INSTRUCTION_PATTERNS) {
      const m = line.match(re);
      if (m) {
        findings.push({
          line: i + 1,
          column: (m.index ?? 0) + 1,
          pattern: re.source,
          excerpt: line.slice(Math.max(0, (m.index ?? 0) - 10), (m.index ?? 0) + m[0].length + 20).trim(),
          kind: "suspicious-instruction"
        });
      }
    }
  }
  return findings;
}
