// src/checks/index.js — aggregate export of all checks.

import * as g1 from "./g1_claude_hooks.js";
import * as g2 from "./g2_rules_smuggling.js";
import * as g3 from "./g3_mcp_registration.js";
import * as g4 from "./g4_vscode_tasks.js";
import * as g5 from "./g5_base_url.js";
import * as g6 from "./g6_workspace_trust.js";
import * as g7 from "./g7_shell_in_rules.js";
import * as g8 from "./g8_package_scripts.js";

export const CHECKS = [g1, g2, g3, g4, g5, g6, g7, g8];

export const CHECK_BY_ID = Object.fromEntries(CHECKS.map((c) => [c.ID, c]));

// severity ordering helper
export const SEVERITY_RANK = {
  info: 0,
  low: 1,
  medium: 2,
  high: 3,
  critical: 4
};

export function severityRank(s) {
  return SEVERITY_RANK[String(s).toLowerCase()] ?? 0;
}

export function rankToName(r) {
  const entries = Object.entries(SEVERITY_RANK);
  const hit = entries.find(([, v]) => v === r);
  return hit ? hit[0] : "info";
}
