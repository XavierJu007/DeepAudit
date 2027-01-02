import type { AgentFinding, AgentTask } from "@/shared/api/agentTasks";
import { findingGroup, severityLabels } from "../../../workbench";
import { isSandboxExecutedFinding } from "../../VerificationPacketCard";

export interface ReportSummary {
  critical: number;
  high: number;
  medium: number;
  low: number;
  total: number;
  confirmed: number;
  dynamicVerified: number;
  rejectedFp: number;
}

export interface SeveritySummaryItem {
  key: string;
  label: string;
  count: number;
  bar: string;
  text: string;
}

const TELEMETRY_ROLE_LABEL_KEYS = new Map<string, string>([
  ["architect", "agent:telemetryRoleArchitect"],
  ["hunter", "agent:telemetryRoleHunter"],
  ["critic", "agent:telemetryRoleCritic"],
  ["arbiter", "agent:telemetryRoleArbiter"],
  ["verifier", "agent:telemetryRoleVerifier"],
  ["orchestrator", "agent:telemetryRoleOrchestrator"],
]);

/** Computes executive severity and confirmation yield counts for the reporting stage. */
export function computeReportSummary(
  task: AgentTask,
  findings: AgentFinding[] | null,
  legacy: boolean,
): ReportSummary {
  const active =
    findings !== null
      ? findings.filter((f) => legacy || f.critic_verdict !== "rejected_fp")
      : null;
  const critical = active
    ? active.filter((f) => f.severity === "critical").length
    : Math.max(0, task.critical_count ?? 0);
  const high = active
    ? active.filter((f) => f.severity === "high").length
    : Math.max(0, task.high_count ?? 0);
  const medium = active
    ? active.filter((f) => f.severity === "medium").length
    : Math.max(0, task.medium_count ?? 0);
  const low = active
    ? active.filter((f) => f.severity === "low").length
    : Math.max(0, task.low_count ?? 0);
  const total = active ? active.length : Math.max(0, task.findings_count ?? 0);
  const confirmed = active
    ? active.filter((f) => findingGroup(f, legacy) === "confirmed").length
    : Math.max(0, task.verified_count ?? 0);
  const dynamicVerified = active
    ? active.filter((f) => isSandboxExecutedFinding(f)).length
    : 0;
  const rejectedFp =
    findings !== null && !legacy
      ? findings.filter((f) => f.critic_verdict === "rejected_fp").length
      : Math.max(0, task.findings_rejected_fp ?? 0);

  return {
    critical,
    high,
    medium,
    low,
    total,
    confirmed,
    dynamicVerified,
    rejectedFp,
  };
}

/** Builds ordered severity items with 4-theme color tokens for breakdown display. */
export function buildSeverityBreakdown(
  summary: ReportSummary,
): SeveritySummaryItem[] {
  return [
    {
      key: "critical",
      label: severityLabels.critical ?? "Critical",
      count: summary.critical,
      bar: "bg-severity-critical",
      text: "text-severity-critical",
    },
    {
      key: "high",
      label: severityLabels.high ?? "High",
      count: summary.high,
      bar: "bg-severity-high",
      text: "text-severity-high",
    },
    {
      key: "medium",
      label: severityLabels.medium ?? "Medium",
      count: summary.medium,
      bar: "bg-severity-medium",
      text: "text-severity-medium",
    },
    {
      key: "low",
      label: severityLabels.low ?? "Low",
      count: summary.low,
      bar: "bg-severity-low",
      text: "text-severity-low",
    },
  ];
}

/** Returns the 4-theme semantic tone class for the executive security score. */
export function resolveSecurityScoreTone(
  score: number | null | undefined,
): string {
  if (score == null) return "text-muted-foreground";
  if (score >= 80) return "text-success";
  if (score >= 60) return "text-warning";
  return "text-severity-critical";
}

/** Maps a telemetry agent role identifier to its i18n key when known. */
export function getTelemetryRoleLabelKey(role: string): string | undefined {
  return TELEMETRY_ROLE_LABEL_KEYS.get(role);
}
