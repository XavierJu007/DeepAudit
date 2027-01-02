import { Loader2 } from "lucide-react";
import { useMemo } from "react";
import { useTranslation } from "react-i18next";
import type {
  AgentFinding,
  AgentTask,
  AgentTreeNode,
} from "@/shared/api/agentTasks";
import {
  AttackSurfaceDriftPanel,
  type DriftBaselineCandidate,
} from "../AttackSurfaceDriftPanel";
import { FindingsPanel } from "../FindingsPanel";
import { TelemetryHeatmapPanel } from "../TelemetryHeatmapPanel";
import { DomainHotspotsSection } from "./DomainHotspotsSection";
import {
  computeRoleEfficiency,
  extractPatchVerificationSummary,
} from "./helpers";
import { ComposedChainVerificationSection } from "./stage-reporting/ComposedChainVerificationSection";
import { PatchSummarySection } from "./stage-reporting/PatchSummarySection";
import { ReportOverviewSection } from "./stage-reporting/ReportOverviewSection";
import { RoleEfficiencySection } from "./stage-reporting/RoleEfficiencySection";
import { computeReportSummary } from "./stage-reporting/reportingSelectors";
import { useChainLiveVerification } from "./stage-reporting/useChainLiveVerification";

// ============ 4. StageReportingView ============

export interface StageReportingViewProps {
  task: AgentTask;
  findings: AgentFinding[] | null;
  treeNodes?: AgentTreeNode[] | null;
  legacy: boolean;
  canTriage: boolean;
  focusId: string | null;
  refreshFindings: () => void;
  projectId?: string;
  canVerify?: boolean;
  baselineCandidates?: DriftBaselineCandidate[];
  onSelectFinding: (id: string) => void;
}

export function StageReportingView({
  task,
  findings,
  treeNodes,
  legacy,
  canTriage,
  focusId,
  refreshFindings,
  projectId,
  canVerify,
  baselineCandidates,
  onSelectFinding,
}: StageReportingViewProps) {
  const { t: translate } = useTranslation();

  const patchSummary = useMemo(
    () => extractPatchVerificationSummary(task, findings),
    [task, findings],
  );
  const roleEfficiency = useMemo(
    () => computeRoleEfficiency(treeNodes),
    [treeNodes],
  );
  const summary = useMemo(
    () => computeReportSummary(task, findings, legacy),
    [task, findings, legacy],
  );
  const {
    mergedChains,
    verifyingChainId,
    chainVerifyError,
    handleVerifyChainLive,
  } = useChainLiveVerification(task);

  return (
    <div className="space-y-6">
      {/* Executive Security Posture & Severity Breakdown */}
      <ReportOverviewSection
        securityScore={task.security_score}
        summary={summary}
      />

      {/* v15 Patch Auto-Verification Summary Strip */}
      {patchSummary && <PatchSummarySection patchSummary={patchSummary} />}

      {/* v15 Per-Role Efficiency Telemetry Strip */}
      {roleEfficiency && <RoleEfficiencySection efficiency={roleEfficiency} />}

      {/* Composed Attack Chains */}
      {mergedChains.length > 0 && (
        <ComposedChainVerificationSection
          chains={mergedChains}
          legacy={legacy}
          verifyingChainId={verifyingChainId}
          chainVerifyError={chainVerifyError}
          onSelectFinding={onSelectFinding}
          onVerifyChainLive={handleVerifyChainLive}
        />
      )}

      {/* Multi-Run Attack Surface Drift Comparison */}
      {(Boolean(baselineCandidates?.length) || Boolean(projectId)) && (
        <AttackSurfaceDriftPanel
          key={task.id}
          projectId={projectId}
          task={task}
          baselineCandidates={baselineCandidates}
          defaultExpanded={Boolean(baselineCandidates?.length)}
        />
      )}

      {/* Lazy-Loaded Cost & Performance Telemetry Heatmap (collapsed by default) */}
      <TelemetryHeatmapPanel taskId={task.id} />

      <DomainHotspotsSection task={task} />

      {/* Embedded Full FindingsPanel */}
      <section className="space-y-3">
        <h3 className="text-sm font-semibold text-foreground">
          {translate("agent:stageReportFindingsSection", {
            defaultValue: "全部漏洞与证据链",
          })}
        </h3>
        {findings === null ? (
          <div
            role="status"
            className="flex items-center gap-2 py-6 text-sm text-muted-foreground"
          >
            <Loader2 className="size-4 motion-safe:animate-spin" />
            <span>
              {translate("agent:loadingResource", {
                label: translate("agent:vulnerabilityFindings", {
                  defaultValue: "漏洞发现",
                }),
                defaultValue: "正在加载漏洞发现…",
              })}
            </span>
          </div>
        ) : (
          <FindingsPanel
            key={focusId}
            findings={findings}
            legacy={legacy}
            canTriage={canTriage}
            focusId={focusId}
            refresh={refreshFindings}
            taskId={task.id}
            projectId={projectId ?? task.project_id}
            canVerify={canVerify}
            auditDomain={task.audit_domain}
            baselineCandidates={baselineCandidates?.map((candidate) => ({
              id: candidate.id,
              label:
                candidate.label ?? candidate.name ?? candidate.id.slice(0, 8),
              createdAt: candidate.createdAt ?? candidate.created_at ?? null,
            }))}
          />
        )}
      </section>
    </div>
  );
}
