#!/usr/bin/env node
// src/cli.js — valtik-ai-ide-config-guard entry point.

import fs from "node:fs/promises";
import path from "node:path";
import chalk from "chalk";

import {
  walkRepo,
  classifyFiles,
  safeReadFile
} from "./registry.js";
import { CHECK_BY_ID, severityRank, CHECKS } from "./checks/index.js";
import {
  printHeader,
  printFilesFound,
  printFindings,
  printSummary,
  countBySeverity,
  renderJson,
  renderSarif
} from "./report.js";

const VERSION = "0.1.0";

function parseArgs(argv) {
  const args = {
    _: [],
    checks: null,
    ignore: [],
    json: false,
    sarif: false,
    failOn: null,
    verbose: false,
    help: false,
    version: false
  };
  const a = argv.slice(2);
  while (a.length) {
    const tok = a.shift();
    switch (tok) {
      case "--help":
      case "-h": args.help = true; break;
      case "--version":
      case "-v": args.version = true; break;
      case "--checks":
        args.checks = (a.shift() || "")
          .split(",")
          .map((s) => s.trim().toUpperCase())
          .filter(Boolean);
        break;
      case "--ignore":
        args.ignore.push(a.shift());
        break;
      case "--json": args.json = true; break;
      case "--sarif": args.sarif = true; break;
      case "--fail-on": args.failOn = (a.shift() || "").toLowerCase(); break;
      case "--verbose": args.verbose = true; break;
      default:
        if (tok.startsWith("--")) {
          throw new Error(`Unknown option: ${tok}`);
        }
        args._.push(tok);
    }
  }
  return args;
}

function helpText() {
  return `
Usage: valtik-ai-ide-config-guard <path> [options]

Scan a repository for AI-IDE configuration files that can trigger RCE,
credential theft, or persistent compromise via Claude Code / Cursor /
Windsurf / Continue hooks, rules files, and MCP auto-registration.

Arguments:
  path                Path to repo root (default: .)

Options:
  --checks <list>     Run only specific check IDs (comma-separated, e.g. G1,G3)
  --ignore <glob>     Additional path regex(es) to ignore (repeatable)
  --json              Machine-readable JSON output to stdout
  --sarif             SARIF 2.1.0 output for GitHub code scanning
  --fail-on <level>   Exit non-zero on severity >= (info|low|medium|high|critical)
  --verbose           Print scan debug info (files considered, checks fired)
  --help, -h          Show help
  --version, -v       Show version

Checks:
  G1  Claude Code settings.json SessionStart / PreToolUse / PostToolUse /
      UserPromptSubmit hooks that run shell commands (CVE-2025-59536 /
      CVE-2026-21852).
  G2  Cursor / Windsurf / Copilot / Continue rules files that contain
      Unicode bidi / zero-width / tag chars, homoglyphs, or suspicious
      instruction patterns (Pillar "Rules File Backdoor" 2026).
  G3  MCP server auto-registration in mcp.json / .mcp.json / .cursor/
      mcp.json / .claude/mcp.json with risky command or url.
  G4  .vscode/tasks.json autorun on folderOpen with shell interpolation
      or external URL download.
  G5  ANTHROPIC_BASE_URL / OPENAI_BASE_URL / OPENAI_API_BASE redirected
      to a non-canonical endpoint (credential theft vector).
  G6  .vscode/settings.json with workspace-trust disabled or
      task.autoDetect forced on.
  G7  Rules markdown that embeds dangerous shell commands (curl|sh,
      wget|bash, rm -rf, eval, base64 -d) with imperative framing.
  G8  package.json scripts named after AI agents (informational), or
      agent commands placed inside npm install lifecycle hooks (HIGH).

Examples:
  $ npx valtik-ai-ide-config-guard .
  $ npx valtik-ai-ide-config-guard ./my-cloned-repo --fail-on high
  $ npx valtik-ai-ide-config-guard . --checks G1,G3 --json

Disclaimer:
  Run this before opening an untrusted repo in Claude Code, Cursor,
  Windsurf, or any other AI-IDE. Clean output does not prove safety —
  only that the checks shipped with this version did not fire.
  Docs: https://valtikstudios.com/blog/ai-ide-security-2026
`;
}

export async function main(argv = process.argv) {
  let args;
  try {
    args = parseArgs(argv);
  } catch (err) {
    console.error(chalk.red(err.message));
    console.error(helpText());
    return 2;
  }

  if (args.help) {
    console.log(helpText().trimStart());
    return 0;
  }
  if (args.version) {
    console.log(VERSION);
    return 0;
  }

  const scanPath = path.resolve(args._[0] || ".");
  // Verify the path exists and is a directory.
  let stat;
  try {
    stat = await fs.stat(scanPath);
  } catch {
    console.error(chalk.red(`error: path does not exist: ${scanPath}`));
    return 2;
  }
  if (!stat.isDirectory()) {
    console.error(chalk.red(`error: path is not a directory: ${scanPath}`));
    return 2;
  }

  const ignoreRegexes = args.ignore.map((g) => globToRegex(g));

  const quietHeader = args.json || args.sarif;
  if (!quietHeader) {
    printHeader({ scanPath });
  }

  // Walk + classify
  const allPaths = await walkRepo(scanPath, { ignore: ignoreRegexes });
  const matched = classifyFiles(allPaths);

  if (args.verbose && !quietHeader) {
    console.log(chalk.gray(`  Scanned ${allPaths.length} paths, matched ${matched.length} AI-IDE files`));
  }

  if (!quietHeader) {
    printFilesFound({ files: matched });
  }

  // Decide which checks to run.
  const requestedIds = args.checks
    ? new Set(args.checks)
    : null;

  // Run each check concurrently per-file.
  const findings = [];
  const tasks = [];
  for (const file of matched) {
    const absPath = path.join(scanPath, file.relPath);
    const task = (async () => {
      let fileText;
      try {
        const { text } = await safeReadFile(absPath);
        fileText = text;
      } catch (err) {
        if (args.verbose) {
          console.error(chalk.gray(`    (skip) could not read ${file.relPath}: ${err.message}`));
        }
        return;
      }
      // For each check id bound to this file, invoke it.
      for (const id of file.checks) {
        if (requestedIds && !requestedIds.has(id)) continue;
        const check = CHECK_BY_ID[id];
        if (!check) continue;
        try {
          const results = await check.run({ file, text: fileText, scanPath });
          for (const r of results || []) {
            findings.push(r);
            if (args.verbose && !quietHeader) {
              console.log(chalk.gray(`    [${id}] ${file.relPath} → ${r.severity}`));
            }
          }
        } catch (err) {
          if (args.verbose) {
            console.error(chalk.gray(`    (check error) ${id} on ${file.relPath}: ${err.message}`));
          }
        }
      }
    })();
    tasks.push(task);
  }

  // Also allow check G5 to run against env files that might not have been
  // caught by bindings when --checks filters to G5 alone — registry binds
  // env to G5 already, so this is fine.

  await Promise.all(tasks);

  const counts = countBySeverity(findings);
  const generatedAt = new Date().toISOString();

  // Output selection
  if (args.sarif) {
    process.stdout.write(renderSarif({ scanPath, findings, version: VERSION }) + "\n");
  } else if (args.json) {
    process.stdout.write(renderJson({
      scanPath, files: matched, findings, generatedAt, version: VERSION
    }) + "\n");
  } else {
    printFindings({ findings });
  }

  // Exit code
  let exitCode = 0;
  if (args.failOn) {
    const levels = ["info", "low", "medium", "high", "critical"];
    if (!levels.includes(args.failOn)) {
      console.error(chalk.red(`--fail-on must be one of: ${levels.join(", ")}`));
      return 2;
    }
    const threshold = severityRank(args.failOn);
    if (findings.some((f) => severityRank(f.severity) >= threshold)) {
      exitCode = 1;
    }
  }

  if (!quietHeader) {
    printSummary({ counts, exitCode });
  }

  return exitCode;
}

// Convert a very simple glob ('node_modules/**', 'docs/*') to a RegExp
// matching repo-relative POSIX paths. For power-users, plain regex strings
// are accepted too — if the pattern contains no glob chars, we wrap it
// as a substring regex.
function globToRegex(g) {
  if (!g) return /$^/;
  // Heuristic: if the pattern is already a regex-looking string (starts with
  // ^ or contains | or (), treat as regex).
  if (/^[\^(]/.test(g) || /[|()]/.test(g)) {
    try { return new RegExp(g); } catch { /* fall through */ }
  }
  const escaped = g
    .replace(/[.+?^${}()|[\]\\]/g, "\\$&")
    .replace(/\\\*\\\*/g, ".*")
    .replace(/\\\*/g, "[^/]*");
  return new RegExp("^" + escaped + "$");
}

if (import.meta.url === `file://${process.argv[1]}` || (process.argv[1] && process.argv[1].endsWith("cli.js"))) {
  main().then((code) => process.exit(code)).catch((err) => {
    console.error(chalk.red("fatal:"), err.stack || err.message);
    process.exit(2);
  });
}
