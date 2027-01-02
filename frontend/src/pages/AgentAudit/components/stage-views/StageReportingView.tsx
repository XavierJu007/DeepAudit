import { useMemo, useState } from "react";
import { useTranslation } from "react-i18next";
import { isAxiosError } from "axios";
import { toast } from "sonner";
import { Loader2, ShieldCheck } from "lucide-react";
import {
  verifyChainLive,
  type AgentFinding,
  type AgentTask,
  type AgentTreeNode,
  type ComposedAttackChain,
} from "@/shared/api/agentTasks";
import { cn } from "@/shared/utils/utils";
import {
  findingGroup,
  severityLabels,
} from "../../workbench";
import {
  ComposedAttackChainsSection,
} from "../AttackPathGraph";
import {
  AttackSurfaceDriftPanel,
  type DriftBaselineCandidate,
} from "../AttackSurfaceDriftPanel";
import { FindingsPanel } from "../FindingsPanel";
import { TelemetryHeatmapPanel } from "../TelemetryHeatmapPanel";
import {
  isSandboxExecutedFinding,
} from "../VerificationPacketCard";
import { DomainHotspotsSection } from "./DomainHotspotsSection";
import {
  asComposedAttackChains,
  computeRoleEfficiency,
  extractPatchVerificationSummary,
  formatCompactTokens,
  formatDurationMs,
} from "./helpers";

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

  const roleLabel = (role: string): string => {
    switch (role) {
      case "architect":
        return translate("agent:telemetryRoleArchitect");
      case "hunter":
        return translate("agent:telemetryRoleHunter");
      case "critic":
        return translate("agent:telemetryRoleCritic");
      case "arbiter":
        return translate("agent:telemetryRoleArbiter");
      case "verifier":
        return translate("agent:telemetryRoleVerifier");
      case "orchestrator":
        return translate("agent:telemetryRoleOrchestrator");
      default:
        return role;
    }
  };

  const composedChains = useMemo(
    () => asComposedAttackChains(task.repo_stats?.composed_attack_chains),
    [task.repo_stats],
  );
  const [chainOverrides, setChainOverrides] = useState<
    Record<string, Partial<ComposedAttackChain>>
  >({});
  const [verifyingChainId, setVerifyingChainId] = useState<string | null>(null);
  const [chainVerifyError, setChainVerifyError] = useState<string | null>(null);

  const mergedChains = useMemo(
    () =>
      composedChains.map((chain) =>
        chain.chain_id && chainOverrides[chain.chain_id]
          ? { ...chain, ...chainOverrides[chain.chain_id] }
          : chain,
      ),
    [composedChains, chainOverrides],
  );

  async function handleVerifyChainLive(chainId: string) {
    if (!chainId || verifyingChainId) return;
    setVerifyingChainId(chainId);
    setChainVerifyError(null);
    try {
      const updated = await verifyChainLive(task.id, chainId);
      setChainOverrides((prev) => ({
        ...prev,
        [chainId]: {
          ...prev[chainId],
          verification_status: updated.verification_status ?? "static_hypothesis",
          live_verified: Boolean(updated.live_verified),
          confidence: updated.confidence ?? prev[chainId]?.confidence,
          live_chain_evidence: updated.live_chain_evidence ?? prev[chainId]?.live_chain_evidence,
        },
      }));
      const statusLabel =
        updated.live_verified || updated.verification_status === "live_verified"
          ? translate("agent:chainStatusLiveVerified")
          : translate("agent:chainStatusStaticHypothesis");
      toast.success(translate("agent:chainVerifyLiveSuccess", { status: statusLabel }));
    } catch (error) {
      const detail =
        isAxiosError(error) && typeof error.response?.data?.detail === "string"
          ? error.response.data.detail.trim()
          : error instanceof Error
            ? error.message.trim()
            : "";
      const message = detail || translate("agent:chainVerifyLiveFailed");
      setChainVerifyError(message);
      toast.error(message);
    } finally {
      setVerifyingChainId(null);
    }
  }

  const summary = useMemo(() => {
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

    return { critical, high, medium, low, total, confirmed, dynamicVerified, rejectedFp };
  }, [findings, legacy, task.critical_count, task.high_count, task.medium_count, task.low_count, task.findings_count, task.verified_count, task.findings_rejected_fp]);

  const severities = [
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
  const sevTotal = Math.max(1, summary.critical + summary.high + summary.medium + summary.low);

  const scoreTone =
    task.security_score == null
      ? "text-muted-foreground"
      : task.security_score >= 80
        ? "text-success"
        : task.security_score >= 60
          ? "text-warning"
          : "text-severity-critical";

  return (
    <div className="space-y-6">
      {/* Executive Security Posture & Severity Breakdown */}
      <section
        aria-label={translate("agent:stageReportOverviewTitle", { defaultValue: "安全定级总览" })}
        className="space-y-4 border-b border-border/60 pb-5"
      >
        <div className="grid grid-cols-1 gap-6 lg:grid-cols-12 lg:divide-x lg:divide-border/50">
          {/* Security Score */}
          <div className="flex items-baseline justify-between gap-4 lg:col-span-2 lg:flex-col lg:justify-start lg:pr-5">
            <span className="inline-flex items-center gap-1.5 text-xs font-medium text-muted-foreground">
              <ShieldCheck className="size-3.5 shrink-0 text-primary" />
              {translate("common:securityScore", { defaultValue: "安全评分" })}
            </span>
            <div className="flex items-baseline gap-1 font-mono tabular-nums">
              <strong className={cn("text-3xl font-semibold tracking-tight", scoreTone)}>
                {task.security_score != null ? task.security_score : "—"}
              </strong>
              {task.security_score != null && (
                <span className="text-xs text-muted-foreground">/ 100</span>
              )}
            </div>
          </div>

          {/* Severity Breakdown */}
          <div className="space-y-2.5 lg:col-span-5 lg:px-5">
            <div className="grid grid-cols-4 gap-2">
              {severities.map((sev) => (
                <div key={sev.key} className="min-w-0">
                  <div className="flex items-center gap-1.5 text-[11px] text-muted-foreground">
                    <span aria-hidden="true" className={cn("size-1.5 shrink-0 rounded-full", sev.bar)} />
                    <span className="truncate">{sev.label}</span>
                  </div>
                  <div className={cn("mt-1 font-mono text-lg font-semibold tabular-nums", sev.count > 0 ? sev.text : "text-muted-foreground")}>
                    {sev.count}
                  </div>
                </div>
              ))}
            </div>
            <div aria-hidden="true" className="flex h-1 w-full overflow-hidden bg-border/40">
              {severities
                .filter((s) => s.count > 0)
                .map((s) => (
                  <div
                    key={s.key}
                    className={s.bar}
                    style={{ width: `${(s.count / sevTotal) * 100}%` }}
                  />
                ))}
            </div>
          </div>

          {/* Yield Metrics */}
          <dl className="grid grid-cols-3 gap-3 lg:col-span-5 lg:pl-5">
            <div className="flex min-w-0 flex-col justify-between">
              <dt className="break-words text-[11px] leading-snug text-muted-foreground">
                {translate("agent:confirmed", { defaultValue: "已确证" })}
              </dt>
              <dd className="mt-1 font-mono text-lg font-semibold tabular-nums text-success">
                {summary.confirmed}
              </dd>
            </div>
            <div className="flex min-w-0 flex-col justify-between">
              <dt className="break-words text-[11px] leading-snug text-muted-foreground">
                {translate("agent:stageReportDynamicVerified", { defaultValue: "动态实测" })}
              </dt>
              <dd className="mt-1 font-mono text-lg font-semibold tabular-nums text-primary">
                {summary.dynamicVerified}
              </dd>
            </div>
            <div className="flex min-w-0 flex-col justify-between">
              <dt className="break-words text-[11px] leading-snug text-muted-foreground">
                {translate("agent:falsePositiveRejected", { defaultValue: "拦截误报" })}
              </dt>
              <dd className="mt-1 font-mono text-lg font-semibold tabular-nums text-muted-foreground">
                {summary.rejectedFp}
              </dd>
            </div>
          </dl>
        </div>
      </section>

      {/* v15 Patch Auto-Verification Summary Strip */}
      {patchSummary && (
        <section
          data-patch-verify-summary=""
          aria-label={translate("agent:v15PatchSummaryTitle")}
          className="space-y-3 border-b border-border/60 pb-5"
        >
          <h3 className="text-sm font-semibold text-foreground">
            {translate("agent:v15PatchSummaryTitle")}
          </h3>
          <dl className="grid grid-cols-2 border-y border-border/60 py-3 sm:grid-cols-4 sm:divide-x sm:divide-border/50">
            <div data-patch-metric="attempted" className="py-1 sm:py-0 sm:pr-4">
              <dt className="text-[11px] text-muted-foreground">
                {translate("agent:v15PatchAttempted")}
              </dt>
              <dd className="mt-1 font-mono text-lg font-semibold tabular-nums text-foreground">
                {patchSummary.attempted}
              </dd>
            </div>
            <div data-patch-metric="patch_verified" className="py-1 sm:px-4 sm:py-0">
              <dt className="text-[11px] text-muted-foreground">
                {translate("agent:v15PatchVerified")}
              </dt>
              <dd className="mt-1 font-mono text-lg font-semibold tabular-nums text-success">
                {patchSummary.verified}
              </dd>
            </div>
            <div data-patch-metric="failed" className="py-1 sm:px-4 sm:py-0">
              <dt className="text-[11px] text-muted-foreground">
                {translate("agent:v15PatchFailed")}
              </dt>
              <dd
                className={cn(
                  "mt-1 font-mono text-lg font-semibold tabular-nums",
                  patchSummary.failed > 0 ? "text-severity-critical" : "text-muted-foreground",
                )}
              >
                {patchSummary.failed}
              </dd>
            </div>
            <div data-patch-metric="skipped" className="py-1 sm:py-0 sm:pl-4">
              <dt className="text-[11px] text-muted-foreground">
                {translate("agent:v15PatchSkipped")}
              </dt>
              <dd className="mt-1 font-mono text-lg font-semibold tabular-nums text-muted-foreground">
                {patchSummary.skipped}
              </dd>
            </div>
          </dl>

          <div aria-hidden="true" className="flex h-1 w-full overflow-hidden bg-border/40">
            {patchSummary.verified > 0 && (
              <div
                className="bg-success"
                style={{ width: `${(patchSummary.verified / Math.max(1, patchSummary.attempted)) * 100}%` }}
              />
            )}
            {patchSummary.failed > 0 && (
              <div
                className="bg-severity-critical"
                style={{ width: `${(patchSummary.failed / Math.max(1, patchSummary.attempted)) * 100}%` }}
              />
            )}
            {patchSummary.skipped > 0 && (
              <div
                className="bg-muted-foreground/45"
                style={{ width: `${(patchSummary.skipped / Math.max(1, patchSummary.attempted)) * 100}%` }}
              />
            )}
          </div>

          {patchSummary.failed > 0 && (
            <p className="font-mono text-[11px] tabular-nums text-muted-foreground">
              {[
                patchSummary.stillVulnerable > 0 &&
                  `${translate("agent:patchStatusStillVulnerable")} ${patchSummary.stillVulnerable}`,
                patchSummary.applyError > 0 &&
                  `${translate("agent:patchStatusApplyError")} ${patchSummary.applyError}`,
                patchSummary.testsFailed > 0 &&
                  `${translate("agent:patchStatusTestsFailed")} ${patchSummary.testsFailed}`,
                patchSummary.patchFailed > 0 &&
                  `${translate("agent:patchStatusFailed")} ${patchSummary.patchFailed}`,
              ]
                .filter(Boolean)
                .join(" · ")}
            </p>
          )}
        </section>
      )}

      {/* v15 Per-Role Efficiency Telemetry Strip */}
      {roleEfficiency && (
        <section
          data-role-efficiency-strip=""
          aria-label={translate("agent:v15RoleEfficiencyTitle")}
          className="space-y-3 border-b border-border/60 pb-5"
        >
          <div className="flex flex-wrap items-baseline justify-between gap-2">
            <h3 className="text-sm font-semibold text-foreground">
              {translate("agent:v15RoleEfficiencyTitle")}
            </h3>
            <span className="font-mono text-[11px] tabular-nums text-muted-foreground">
              {translate("agent:v15RoleEfficiencyMeta", {
                agents: roleEfficiency.totalAgents,
                tokens: formatCompactTokens(roleEfficiency.totalTokens),
              })}
            </span>
          </div>

          {roleEfficiency.totalTokens > 0 && (
            <div aria-hidden="true" className="flex h-1.5 w-full overflow-hidden bg-border/40">
              {roleEfficiency.rows
                .filter((row) => row.tokens > 0)
                .map((row) => (
                  <div
                    key={row.role}
                    className={row.barClass}
                    style={{ width: `${row.sharePct}%` }}
                  />
                ))}
            </div>
          )}

          <div
            className={cn(
              "grid grid-cols-2 gap-x-4 gap-y-3 lg:gap-x-0 lg:gap-y-0 lg:divide-x lg:divide-border/50",
              roleEfficiency.rows.length >= 5 ? "sm:grid-cols-3 lg:grid-cols-5" : "sm:grid-cols-4",
            )}
          >
            {roleEfficiency.rows.map((row, idx) => (
              <div
                key={row.role}
                data-role-metric={row.role}
                className={cn(
                  "min-w-0 space-y-1.5",
                  idx === 0 ? "lg:pr-4" : idx === roleEfficiency.rows.length - 1 ? "lg:pl-4" : "lg:px-4",
                )}
              >
                <div className="flex items-baseline justify-between gap-2">
                  <span className="inline-flex min-w-0 items-center gap-1.5 text-xs font-medium text-foreground">
                    <span
                      aria-hidden="true"
                      className={cn("size-1.5 shrink-0 rounded-full", row.dotClass)}
                    />
                    <span className="truncate">{roleLabel(row.role)}</span>
                  </span>
                  <span className="shrink-0 font-mono text-xs font-semibold tabular-nums text-foreground">
                    {row.sharePct.toFixed(1)}%
                  </span>
                </div>
                <div className="flex items-baseline justify-between gap-2 font-mono text-[11px] tabular-nums text-muted-foreground">
                  <span className="truncate">
                    {translate("agent:v15RoleEfficiencyAgentCount", { value: row.count })}
                    {" · "}
                    {formatCompactTokens(row.tokens)}
                  </span>
                  <span className="shrink-0">{formatDurationMs(row.durationMs)}</span>
                </div>
                <div aria-hidden="true" className="h-0.5 w-full overflow-hidden bg-border/35">
                  <div
                    className={cn("h-full", row.barClass)}
                    style={{ width: `${Math.max(0, Math.min(100, row.sharePct))}%` }}
                  />
                </div>
              </div>
            ))}
          </div>
        </section>
      )}

      {/* Composed Attack Chains */}
      {mergedChains.length > 0 && (
        <div className="space-y-3">
          <ComposedAttackChainsSection
            chains={mergedChains}
            onSelectFinding={onSelectFinding}
          />
          <section
            data-chain-verification-panel=""
            aria-label={translate("agent:chainVerificationTitle")}
            className="space-y-2 border-b border-border/60 pb-4 text-xs"
          >
            <h4 className="font-semibold text-foreground">
              {translate("agent:chainVerificationTitle")}
            </h4>
            {chainVerifyError && (
              <p role="alert" className="text-[11px] text-severity-critical">
                {chainVerifyError}
              </p>
            )}
            <ul className="divide-y divide-border/40 border-y border-border/50">
              {mergedChains.map((chain, idx) => {
                const isLive =
                  chain.live_verified === true || chain.verification_status === "live_verified";
                const isVerifying = Boolean(chain.chain_id && verifyingChainId === chain.chain_id);
                const evidenceText =
                  typeof chain.live_chain_evidence === "string"
                    ? chain.live_chain_evidence.trim()
                    : chain.live_chain_evidence
                      ? JSON.stringify(chain.live_chain_evidence)
                      : "";

                return (
                  <li
                    key={chain.chain_id || `chain-verify-${idx}`}
                    data-chain-verification-status={isLive ? "live_verified" : "static_hypothesis"}
                    className="flex flex-wrap items-center justify-between gap-x-3 gap-y-2 py-2.5"
                  >
                    <div className="min-w-0 flex-1 space-y-0.5">
                      <div className="flex flex-wrap items-center gap-x-2.5 gap-y-1">
                        <span
                          className={cn(
                            "inline-flex shrink-0 items-center gap-1.5 font-medium",
                            isLive ? "text-success" : "text-warning",
                          )}
                        >
                          <span
                            aria-hidden="true"
                            className={cn(
                              "size-1.5 rounded-full",
                              isLive ? "bg-success" : "bg-warning",
                            )}
                          />
                          {isLive
                            ? translate("agent:chainStatusLiveVerified")
                            : translate("agent:chainStatusStaticHypothesis")}
                        </span>
                        <span className="truncate font-medium text-foreground">{chain.title}</span>
                        {chain.confidence != null && (
                          <span className="font-mono text-[11px] tabular-nums text-muted-foreground">
                            {translate("agent:chainConfidenceLabel")}: {String(chain.confidence)}
                          </span>
                        )}
                      </div>
                      {evidenceText && (
                        <p className="break-words font-mono text-[11px] text-muted-foreground">
                          {translate("agent:chainEvidenceLabel")}: {evidenceText}
                        </p>
                      )}
                    </div>

                    {!legacy && chain.chain_id && (
                      <button
                        type="button"
                        disabled={Boolean(verifyingChainId)}
                        onClick={() => void handleVerifyChainLive(chain.chain_id)}
                        className="inline-flex h-7 shrink-0 items-center gap-1.5 border border-border/70 bg-transparent px-2.5 text-xs font-medium text-foreground transition-colors hover:border-primary/60 hover:text-primary disabled:cursor-not-allowed disabled:opacity-50"
                      >
                        {isVerifying && <Loader2 className="size-3 motion-safe:animate-spin" />}
                        <span>
                          {isVerifying
                            ? translate("agent:chainVerifyingLive")
                            : translate("agent:chainVerifyLiveBtn")}
                        </span>
                      </button>
                    )}
                  </li>
                );
              })}
            </ul>
          </section>
        </div>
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
          {translate("agent:stageReportFindingsSection", { defaultValue: "全部漏洞与证据链" })}
        </h3>
        {findings === null ? (
          <div role="status" className="flex items-center gap-2 py-6 text-sm text-muted-foreground">
            <Loader2 className="size-4 motion-safe:animate-spin" />
            <span>
              {translate("agent:loadingResource", {
                label: translate("agent:vulnerabilityFindings", { defaultValue: "漏洞发现" }),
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
              label: candidate.label ?? candidate.name ?? candidate.id.slice(0, 8),
              createdAt: candidate.createdAt ?? candidate.created_at ?? null,
            }))}
          />
        )}
      </section>
    </div>
  );
}
