import type { WhereMatch } from "./types";

// Red only for action needed (decided 2026-12-16 after the M4 step 2
// drill): a CVE match needs action when it is affected and something can
// be done (a fix, a rebuild, mitigation in CISA KEV or on the watchlist),
// or when the fix is installed but a restart or reboot is missing. The
// states are the server's (internal/server/where, StateFix*).
const actionStates = new Set([
  "affected, fix installable",
  "affected, fix not installable",
  "affected, fixed in Debian: pull or rebuild the image",
  "affected, fixed in Ubuntu: pull or rebuild the image",
  "fixed, restart needed",
  "fixed, reboot needed",
]);

export function actionNeeded(m: WhereMatch): boolean {
  if (!m.state) return false;
  return actionStates.has(m.state) || (m.state === "affected, no fix yet" && !!m.mitigate);
}

// running: a running process uses the package. A missing restart or
// reboot means the old code still runs.
export function running(m: WhereMatch): boolean {
  return m.in_use === "yes" || m.state === "fixed, restart needed" || m.state === "fixed, reboot needed";
}

// Urgency sorts the matches of a CVE: "running" (action needed and running,
// or with use unknown: unknown is not absent) on top in red, "idle" (action
// needed, not in use by a running process) in orange below, null for the
// rest (fixed, not affected, no fix yet, unknown), grouped by host.
export type Urgency = "running" | "idle" | null;

export function urgency(m: WhereMatch): Urgency {
  if (!actionNeeded(m)) return null;
  return m.in_use === "no" && !running(m) ? "idle" : "running";
}
