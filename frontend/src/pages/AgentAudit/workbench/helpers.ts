import type { AgentFinding, AgentTask } from "@/shared/api/agentTasks";
import type { TaintStepLocation } from "../components/SourceCodeDrawer";
import type { StageKey } from "../components/StagePipelineHeader";
import type { AgentAuditStateHook } from "../hooks/useAgentAuditState";
import type { TraceState } from "../trace";
import { formatTitle } from "../utils";
import { orderedEvidence } from "../workbench";

export const LEGACY_PARTIAL_MSG = "审计尚未完整完成，可点击断点续跑继续审计。";

const ROLE_DISPLAY_LABELS: Record<string, string> = {
  architect: "Architect",
  hunter: "Hunter",
  critic: "Critic",
  arbiter: "Arbiter",
  verifier: "Verifier",
  orchestrator: "Orchestrator",
};

export function normalizeTaintStep(raw: unknown): TaintStepLocation | null {
  if (!raw || typeof raw !== "object") return null;
  const rec = raw as Record<string, unknown>;
  const file =
    typeof rec.file === "string" && rec.file.trim()
      ? rec.file.trim()
      : typeof rec.file_path === "string" && rec.file_path.trim()
        ? rec.file_path.trim()
        : "";
  const lineRaw = rec.line ?? rec.line_start;
  const line =
    typeof lineRaw === "number" && Number.isFinite(lineRaw) && lineRaw > 0
      ? Math.floor(lineRaw)
      : 0;
  if (!file || line <= 0) return null;
  const role =
    typeof rec.role === "string" && rec.role.trim() ? rec.role.trim() : "propagator";
  return {
    file,
    line,
    role,
    symbol:
      typeof rec.symbol === "string" && rec.symbol.trim()
        ? rec.symbol.trim()
        : undefined,
    access_path:
      typeof rec.access_path === "string" && rec.access_path.trim()
        ? rec.access_path.trim()
        : null,
    dispatch_kind:
      typeof rec.dispatch_kind === "string" && rec.dispatch_kind.trim()
        ? rec.dispatch_kind.trim()
        : null,
    snippet:
      typeof rec.snippet === "string"
        ? rec.snippet
        : typeof rec.code_snippet === "string"
          ? rec.code_snippet
          : null,
  };
}

export function extractTaintSteps(
  finding: AgentFinding | undefined,
): TaintStepLocation[] {
  if (!finding) return [];
  const artifact = finding.verification_artifact as unknown as
    | Record<string, unknown>
    | null
    | undefined;
  const metadata = finding.finding_metadata as unknown as
    | Record<string, unknown>
    | null
    | undefined;
  const candidates: unknown[] = [
    artifact?.step_locations,
    metadata?.step_locations,
    finding.dataflow_path,
  ];
  for (const candidate of candidates) {
    if (!Array.isArray(candidate) || candidate.length === 0) continue;
    const normalized = candidate
      .map(normalizeTaintStep)
      .filter((item): item is TaintStepLocation => item !== null);
    if (normalized.length > 0) return normalized;
  }
  if (Array.isArray(finding.evidence_chain) && finding.evidence_chain.length > 0) {
    return orderedEvidence(finding.evidence_chain)
      .map(normalizeTaintStep)
      .filter((item): item is TaintStepLocation => item !== null);
  }
  return [];
}

export function formatRoleLabel(role: string): string {
  return ROLE_DISPLAY_LABELS[role.toLowerCase()] ?? formatTitle(role);
}

export function resolveDefaultStage(task: AgentTask): StageKey {
  const phase = (task.current_phase ?? "").trim().toLowerCase();
  if (
    phase === "baseline" ||
    phase === "recon" ||
    phase === "indexing" ||
    phase === "initializing"
  ) {
    return "baseline";
  }
  if (phase === "architect" || phase === "planning") return "architect";
  if (
    phase === "hunting" ||
    phase === "analyzing" ||
    phase === "deep_hunt" ||
    phase === "variant_expansion"
  ) {
    return "hunting";
  }
  if (phase === "critic" || phase === "review" || phase === "arbitration") {
    return "critic";
  }
  if (phase === "verification" || phase === "verifying") return "verification";
  if (phase === "reporting" || phase === "report" || phase === "completed") {
    return "reporting";
  }
  if (task.status === "completed") return "reporting";
  return "baseline";
}

export function latestTraceTimestamp(state: TraceState): number | null {
  for (let i = state.rows.length - 1; i >= 0; i--) {
    const row = state.rows[i];
    if (row.kind === "tools") {
      for (let c = row.calls.length - 1; c >= 0; c--) {
        const started = row.calls[c].started;
        if (started) {
          const parsed = Date.parse(started);
          if (Number.isFinite(parsed)) return parsed;
        }
      }
    }
    if (row.timestamp) {
      const parsed = Date.parse(row.timestamp);
      if (Number.isFinite(parsed)) return parsed;
    }
  }
  return null;
}

export function canResumeAuditTask(
  task: AgentTask,
  slices: AgentAuditStateHook["slices"]["data"],
  options: { canScan: boolean; isV2: boolean; running: boolean },
): boolean {
  return (
    options.canScan &&
    options.isV2 &&
    !options.running &&
    (["partial", "failed", "cancelled", "paused"].includes(task.status) ||
      Boolean(task.error_message) ||
      (slices?.some((s) => s.status === "failed") ?? false) ||
      (task.slices_total > 0 && task.slices_completed === 0))
  );
}
