// src/report.js — terminal + JSON + SARIF 2.1.0 rendering.

import chalk from "chalk";
import Table from "cli-table3";

import { severityRank } from "./checks/index.js";

export function printHeader({ scanPath }) {
  console.log("");
  console.log(chalk.bold("AI-IDE CONFIG GUARD") + chalk.gray("  scan: ") + chalk.cyan(scanPath));
  console.log("");
}

export function printFilesFound({ files }) {
  if (!files.length) {
    console.log(chalk.gray("  No AI-IDE config files found in this repo."));
    console.log("");
    return;
  }
  console.log(chalk.gray(`  Files found: ${files.length} AI-IDE config file${files.length === 1 ? "" : "s"}`));
  for (const f of files) {
    console.log(chalk.gray("    ") + f.relPath + chalk.gray(` [${f.kind}]`));
  }
  console.log("");
}

export function printFindings({ findings }) {
  if (!findings.length) {
    console.log(chalk.green("  No findings."));
    console.log("");
    return;
  }
  console.log(chalk.bold(`  Findings (${findings.length}):`));
  console.log("");
  // Sort by severity desc, then by file/line.
  const sorted = [...findings].sort((a, b) => {
    const d = severityRank(b.severity) - severityRank(a.severity);
    if (d) return d;
    if (a.file !== b.file) return a.file.localeCompare(b.file);
    return (a.line || 0) - (b.line || 0);
  });

  for (const f of sorted) {
    const tag = sevBadge(f.severity);
    console.log(`    ${tag}  ${chalk.bold(f.id)}  ${f.message}`);
    const loc = `${f.file}${f.line ? ":" + f.line : ""}${f.column ? ":" + f.column : ""}`;
    console.log(chalk.gray("                ") + loc);
    if (f.evidence) console.log(chalk.gray("                Evidence: ") + chalk.white(f.evidence));
    if (f.impact) console.log(chalk.gray("                Impact:   ") + f.impact);
    if (f.fix) console.log(chalk.gray("                Fix:      ") + f.fix);
    if (f.ref) console.log(chalk.gray("                Ref:      ") + f.ref);
    console.log("");
  }
}

export function printSummary({ counts, exitCode }) {
  console.log(chalk.bold("  Summary"));
  const parts = [];
  for (const sev of ["critical", "high", "medium", "low", "info"]) {
    if (counts[sev]) parts.push(`${counts[sev]} ${sev}`);
  }
  console.log("    " + (parts.length ? parts.join(", ") : chalk.green("clean")));
  console.log("    " + chalk.gray("Exit: ") + (exitCode === 0 ? chalk.green(exitCode) : chalk.yellow(exitCode)));
  console.log(chalk.gray("  Docs: https://valtikstudios.com/blog/ai-ide-security-2026"));
  console.log("");
}

function sevBadge(sev) {
  const tag = `[${String(sev).toUpperCase().padEnd(8)}]`;
  switch (String(sev).toLowerCase()) {
    case "critical": return chalk.bgRed.white.bold(tag);
    case "high": return chalk.red.bold(tag);
    case "medium": return chalk.yellow.bold(tag);
    case "low": return chalk.cyan(tag);
    case "info":
    default:
      return chalk.gray(tag);
  }
}

export function countBySeverity(findings) {
  const c = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  for (const f of findings) {
    const k = String(f.severity).toLowerCase();
    if (c[k] !== undefined) c[k] += 1;
  }
  return c;
}

export function renderJson({ scanPath, files, findings, generatedAt, version }) {
  return JSON.stringify({
    tool: "valtik-ai-ide-config-guard",
    version,
    generatedAt,
    scanPath,
    files: files.map((f) => ({ path: f.relPath, kind: f.kind })),
    counts: countBySeverity(findings),
    findings
  }, null, 2);
}

export function renderSarif({ scanPath, findings, version }) {
  const ruleIds = new Map();
  for (const f of findings) {
    if (!ruleIds.has(f.id)) {
      ruleIds.set(f.id, {
        id: f.id,
        name: f.id,
        shortDescription: { text: f.message },
        fullDescription: { text: f.impact || f.message },
        defaultConfiguration: { level: sarifLevel(f.severity) },
        helpUri: "https://valtikstudios.com/blog/ai-ide-security-2026"
      });
    }
  }
  const sarif = {
    version: "2.1.0",
    $schema: "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/main/sarif-2.1/schema/sarif-schema-2.1.0.json",
    runs: [
      {
        tool: {
          driver: {
            name: "valtik-ai-ide-config-guard",
            version,
            informationUri: "https://github.com/TreRB/ai-ide-config-guard",
            rules: [...ruleIds.values()]
          }
        },
        originalUriBaseIds: { SRCROOT: { uri: "file://" + scanPath + "/" } },
        results: findings.map((f) => ({
          ruleId: f.id,
          level: sarifLevel(f.severity),
          message: { text: `${f.message}. ${f.impact || ""}`.trim() },
          locations: [
            {
              physicalLocation: {
                artifactLocation: { uri: f.file, uriBaseId: "SRCROOT" },
                region: { startLine: f.line || 1, startColumn: f.column || 1 }
              }
            }
          ],
          properties: {
            severity: f.severity,
            evidence: f.evidence || "",
            fix: f.fix || "",
            ref: f.ref || ""
          }
        }))
      }
    ]
  };
  return JSON.stringify(sarif, null, 2);
}

function sarifLevel(sev) {
  switch (String(sev).toLowerCase()) {
    case "critical":
    case "high": return "error";
    case "medium": return "warning";
    case "low":
    case "info":
    default: return "note";
  }
}
