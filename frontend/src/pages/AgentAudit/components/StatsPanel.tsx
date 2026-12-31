import { useTranslation } from "react-i18next";
import { useEffect, useState, type ReactNode } from "react";
import { ArrowRight, Check, Clock3, Coins, Filter, GitCommitHorizontal, Layers3, ListChecks, Radio, ShieldCheck } from "lucide-react";
import type { AgentFinding, AgentTask } from "@/shared/api/agentTasks";
import { cn } from "@/shared/utils/utils";
import { auditTokens, elapsedTime, findingGroup, isV2Task, percent, phases } from "../workbench";
import { isTaskRunning } from "../utils";

interface SharedLiveAppStatus {
  status: string;
  framework?: string;
  entrypoint?: string;
  routes_hint?: string[];
  error?: string;
}

function parseSharedLiveApp(raw: unknown): SharedLiveAppStatus | null {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) return null;
  const rec = raw as Record<string, unknown>;
  if (typeof rec.status !== "string" || !rec.status.trim()) return null;
  return {
    status: rec.status.trim().toLowerCase(),
    framework: typeof rec.framework === "string" && rec.framework.trim() ? rec.framework.trim() : undefined,
    entrypoint: typeof rec.entrypoint === "string" && rec.entrypoint.trim() ? rec.entrypoint.trim() : undefined,
    routes_hint: Array.isArray(rec.routes_hint)
      ? rec.routes_hint.filter((r): r is string => typeof r === "string" && r.trim().length > 0)
      : undefined,
    error: typeof rec.error === "string" && rec.error.trim() ? rec.error.trim() : undefined,
  };
}

function Metric({ label, icon, children, foot, value }: {
  label: string; icon: ReactNode; children: ReactNode; foot?: ReactNode; value?: number | null;
}) {
  const { t: translate } = useTranslation();
  return <div className="min-w-0">
    <div className="flex items-center gap-1.5 text-[11px] text-muted-foreground">{icon}{label}</div>
    <div className="mt-0.5 flex items-baseline justify-between gap-1 font-mono tabular-nums">
      <strong className="text-sm">{children}</strong>{value !== undefined && <span className="text-[11px] text-muted-foreground">{value === null ? "—" : `${value}%`}</span>}
    </div>
    {foot && <p className="text-[11px] text-muted-foreground">{foot}</p>}
    {value !== undefined && <div role="meter" aria-label={label} aria-valuenow={value ?? undefined} aria-valuetext={value === null ? translate("agent:denominatorUnavailable") : `${value}%`} aria-valuemin={0} aria-valuemax={100} className="mt-1 h-1 overflow-hidden rounded-full bg-muted">
      <div className="h-full rounded-full bg-primary motion-safe:transition-[width]" style={{ width: `${value ?? 0}%` }} />
    </div>}
  </div>;
}

export function StatsPanel({ task, findings, onFindings }: { task: AgentTask; findings: AgentFinding[] | null; onFindings: () => void }) {
  const { t: translate } = useTranslation();
  const [now, setNow] = useState(Date.now);
  const v2 = isV2Task(task);
  const running = v2 && isTaskRunning(task.status);
  useEffect(() => {
    if (!running) return;
    setNow(Date.now());
    const timer = setInterval(() => setNow(Date.now()), 1000);
    return () => clearInterval(timer);
  }, [running]);
  const index = phases.findIndex(([key]) => key === task.current_phase);
  const cache = percent(task.tokens_cached, task.tokens_prompt);
  const progress = Math.min(100, Math.max(0, Math.round(task.progress_percentage || 0)));
  const confirmed = findings?.filter(item => findingGroup(item, !v2) === "confirmed").length;
  const severities = [
    { key: "critical", label: "CRIT", count: task.critical_count, color: "bg-severity-critical", text: "text-severity-critical" },
    { key: "high", label: "HIGH", count: task.high_count, color: "bg-severity-high", text: "text-severity-high" },
    { key: "medium", label: "MED", count: task.medium_count, color: "bg-severity-medium", text: "text-severity-medium" },
    { key: "low", label: "LOW", count: task.low_count, color: "bg-severity-low", text: "text-severity-low" },
  ];
  const provenanceItems: string[] = [];
  if (task.provenance) {
    if (typeof task.provenance.model === "string" && task.provenance.model) provenanceItems.push(task.provenance.model);
    if (typeof task.provenance.core_version === "string" && task.provenance.core_version) provenanceItems.push(`v${task.provenance.core_version}`);
    if (typeof task.provenance.policy_version === "string" && task.provenance.policy_version) provenanceItems.push(`policy:${task.provenance.policy_version}`);
    if (typeof task.provenance.masking_enabled === "boolean") provenanceItems.push(task.provenance.masking_enabled ? "masked" : "unmasked");
  }
  const hasProvenance = Boolean(task.commit_sha || task.diff_base || provenanceItems.length);
  const stageTelemetry = task.repo_stats?.stage_telemetry ?? null;
  const criticFunnel = stageTelemetry?.critic_funnel ?? null;
  const verifierBreakdown = stageTelemetry?.verification_breakdown ?? null;
  const sharedLiveApp = parseSharedLiveApp(task.repo_stats?.shared_live_app);
  const liveAppStyle =
    sharedLiveApp?.status === "ready"
      ? { dot: "bg-success", text: "text-success", labelKey: "agent:sharedLiveAppReady" }
      : sharedLiveApp?.status === "unavailable"
        ? { dot: "bg-severity-critical", text: "text-severity-critical", labelKey: "agent:sharedLiveAppUnavailable" }
        : { dot: "bg-muted-foreground/60", text: "text-muted-foreground", labelKey: "agent:sharedLiveAppNotDetected" };
  return <section aria-label={translate("common:auditProgress")} className="custom-scrollbar shrink-0 divide-y divide-border/50 bg-card px-3.5 py-1.5 leading-tight lg:max-h-[54%] lg:overflow-y-auto">
    <div className="flex items-center gap-2.5 pb-2">
      <div role="progressbar" aria-label={translate("agent:taskProgress")} aria-valuenow={progress} aria-valuemin={0} aria-valuemax={100} className="relative grid size-11 shrink-0 place-items-center">
        <svg aria-hidden="true" viewBox="0 0 44 44" className="absolute inset-0 size-full -rotate-90 fill-none stroke-[4]">
          <circle cx="22" cy="22" r="18" className="stroke-border" />
          <circle cx="22" cy="22" r="18" pathLength="100" strokeDasharray="100" strokeDashoffset={100 - progress} strokeLinecap="round" className="stroke-primary motion-safe:transition-[stroke-dashoffset]" />
        </svg>
        <strong className="font-mono text-[10px] tabular-nums">{progress}%</strong>
      </div>
      <div className="min-w-0 flex-1">
        <div className="flex items-baseline justify-between gap-1">
          <span className="truncate text-xs font-semibold">{phases[index]?.[1] || task.current_phase || translate("common:auditProgress")}</span>
          {task.security_score != null && <span className="inline-flex shrink-0 items-center gap-1 font-mono text-[10px] font-medium text-primary tabular-nums">
            <ShieldCheck className="size-3" />{translate("common:securityScore")} {task.security_score}
          </span>}
        </div>
        {v2 && <>
          <ol aria-label={translate("agent:auditPhase")} className="my-1 flex items-center gap-1">
            {phases.map(([key, label], position) => {
              const done = task.status === "completed" || position < index;
              const current = !done && position === index;
              return <li key={key} aria-current={current ? "step" : undefined} title={label} className={cn("flex h-3.5 flex-1 items-center justify-center rounded-sm bg-muted text-[9px] text-muted-foreground",
                done && "bg-emerald-500/15 text-emerald-700 dark:text-emerald-300", current && "bg-primary/20 text-primary")}>
                <span className="sr-only">{label}</span>{done ? <Check className="size-2.5" /> : position + 1}
              </li>;
            })}
          </ol>
          <span className="block text-[10px] text-muted-foreground">{translate("agent:promptCacheHitRate")} {cache === null ? "—" : `${cache}%`}</span>
        </>}
      </div>
    </div>
    <div className="grid grid-cols-2 gap-x-4 gap-y-2 py-2">
      {v2 && <>
        <Metric icon={<Layers3 size={12} />} label={translate("agent:sliceCoverage")} value={percent(task.slices_completed, task.slices_total)}>{task.slices_completed} / {task.slices_total}</Metric>
        <Metric icon={<ListChecks size={12} />} label={translate("agent:sastSignalTriageRate")} value={percent(task.signals_triaged, task.signals_total)}>{task.signals_triaged} / {task.signals_total}</Metric>
      </>}
      <Metric icon={<Coins size={12} />} label={translate("agent:tokenUsage")}>
        <span title={v2 ? `Prompt ${task.tokens_prompt} / Completion ${task.tokens_completion} / Cached ${task.tokens_cached}` : undefined}>{auditTokens(task).toLocaleString()}</span>
      </Metric>
      <Metric icon={<Clock3 size={12} />} label={translate("agent:elapsedTime")} foot={v2 && task.estimated_cost_usd != null ? translate("agent:estimatedCost", { value1: task.estimated_cost_usd.toFixed(3) }) : undefined}>{elapsedTime(task, now)}</Metric>
    </div>
    {hasProvenance && (
      <div className="flex flex-wrap items-center gap-x-2 gap-y-1 py-2 text-[10px] text-muted-foreground">
        <span className="font-semibold text-foreground">{translate("agent:provenance", { defaultValue: "Provenance" })}</span>
        {task.commit_sha && (
          <span title={task.commit_sha} className="inline-flex items-center gap-1 font-mono text-foreground">
            <GitCommitHorizontal className="size-2.5 text-primary" />
            {task.commit_sha.slice(0, 8)}
          </span>
        )}
        {task.diff_base && (
          <span className="font-mono text-primary">
            {task.commit_sha && <span aria-hidden="true" className="mr-2 text-muted-foreground">·</span>}
            {translate("agent:diffBase", { defaultValue: "Diff base" })}: {task.diff_base}
          </span>
        )}
        {provenanceItems.length > 0 && (
          <span className="break-words font-mono">
            {(task.commit_sha || task.diff_base) && <span aria-hidden="true" className="mr-2 text-muted-foreground">·</span>}
            {provenanceItems.join(" · ")}
          </span>
        )}
      </div>
    )}
    {(criticFunnel || verifierBreakdown) && (
      <div data-stage-telemetry-funnel="" className="space-y-1.5 py-2 text-[10px]">
        <div className="flex items-center gap-1.5 font-semibold text-foreground">
          <Filter className="size-2.5 text-primary" />
          <span>{translate("agent:stageTelemetryHeading")}</span>
        </div>
        {criticFunnel && (
          <div className="flex flex-wrap items-center gap-x-2 gap-y-0.5 font-mono tabular-nums text-muted-foreground">
            <span className="text-foreground">
              {translate("agent:stageTelemetryCandidates")} {criticFunnel.candidates}
            </span>
            <span aria-hidden="true">→</span>
            <span>
              {translate("agent:stageTelemetryHardGate")} {criticFunnel.hard_gate_passed}
            </span>
            <span aria-hidden="true">→</span>
            <span className="text-success">
              {translate("agent:stageTelemetryAccepted")} {criticFunnel.accepted}
            </span>
            <span className="text-warning">
              {translate("agent:stageTelemetryDowngraded")} {criticFunnel.downgraded}
            </span>
            <span className="text-brand-secondary">
              {translate("agent:stageTelemetryRejected")} {criticFunnel.rejected_fp}
            </span>
            {criticFunnel.arbitrated > 0 && (
              <span>
                {translate("agent:stageTelemetryArbitrated")} {criticFunnel.arbitrated}
              </span>
            )}
          </div>
        )}
        {verifierBreakdown && (
          <div className="flex flex-wrap items-center gap-x-2 gap-y-0.5 font-mono tabular-nums text-muted-foreground">
            <span className="font-sans text-[10px] text-muted-foreground/80">
              {translate("agent:stageTelemetryVerifierLabel")}:
            </span>
            {typeof verifierBreakdown.tier_a_live_verified === "number" && (
              <span className="text-success">
                {translate("agent:stageTelemetryTierLive")} {verifierBreakdown.tier_a_live_verified}
              </span>
            )}
            <span>
              {translate("agent:stageTelemetryTierPoc")} {verifierBreakdown.tier_a_poc}
            </span>
            <span>
              {translate("agent:stageTelemetryTierScript")} {verifierBreakdown.tier_b_script}
            </span>
            <span>
              {translate("agent:stageTelemetryTierStatic")} {verifierBreakdown.tier_c_static}
            </span>
            {typeof verifierBreakdown.unreproducible === "number" && verifierBreakdown.unreproducible > 0 && (
              <span className="text-severity-critical">
                {translate("agent:stageTelemetryTierUnrepro")} {verifierBreakdown.unreproducible}
              </span>
            )}
            <span>
              {translate("agent:stageTelemetryTierUnverified")} {verifierBreakdown.unverified}
            </span>
          </div>
        )}
      </div>
    )}
    {sharedLiveApp && (
      <div data-shared-live-app="" className="space-y-1 py-2 text-[10px]">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <span className="inline-flex items-center gap-1.5 font-semibold text-foreground">
            <Radio className="size-2.5 text-primary" />
            {translate("agent:sharedLiveAppHeading")}
          </span>
          <span
            data-shared-live-app-status={sharedLiveApp.status}
            className={cn("inline-flex items-center gap-1 font-mono font-medium", liveAppStyle.text)}
          >
            <span aria-hidden="true" className={cn("size-1.5 rounded-full", liveAppStyle.dot)} />
            {translate(liveAppStyle.labelKey)}
          </span>
        </div>
        {(sharedLiveApp.framework || sharedLiveApp.entrypoint || (sharedLiveApp.routes_hint?.length ?? 0) > 0) && (
          <div className="flex flex-wrap items-center gap-x-2 gap-y-0.5 font-mono text-muted-foreground">
            {sharedLiveApp.framework && <span className="text-foreground">{sharedLiveApp.framework}</span>}
            {sharedLiveApp.entrypoint && <span className="break-all">{sharedLiveApp.entrypoint}</span>}
            {sharedLiveApp.routes_hint && sharedLiveApp.routes_hint.length > 0 && (
              <span className="tabular-nums">
                {translate("agent:sharedLiveAppRoutes", { count: sharedLiveApp.routes_hint.length })}
              </span>
            )}
          </div>
        )}
        {sharedLiveApp.status === "unavailable" && sharedLiveApp.error && (
          <p className="break-words font-mono text-severity-critical/90">{sharedLiveApp.error}</p>
        )}
      </div>
    )}
    <button type="button" onClick={onFindings} aria-label={translate("agent:viewVulnerabilitiesAndEvidenceChainsBySeverity")} className="block w-[calc(100%+1rem)] -mx-2 space-y-1.5 rounded-md px-2 pb-1 pt-2 text-left font-mono transition-colors hover:bg-surface-hover/40 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring">
      <span className="flex items-center justify-between gap-1 text-[11px]">
        <strong>{translate("agent:findings")} {task.findings_count}</strong>
        <span className="text-muted-foreground">{v2 ? translate("agent:confirmed") : translate("agent:verifiedInLegacyAudit")} {confirmed ?? task.verified_count}</span>
        {v2 && <span className="text-brand-secondary">{translate("agent:criticRejectedFalsePositives")} {task.findings_rejected_fp}</span>}<ArrowRight className="size-3" />
      </span>
      <span aria-hidden="true" className="flex h-1 overflow-hidden rounded-full bg-muted">
        {severities.filter(s => s.count > 0).map(s => <span key={s.key} className={s.color} style={{ flex: s.count }} />)}
      </span>
      <span className="flex items-center justify-between text-[10px] font-semibold tabular-nums">{severities.map(s =>
        <span key={s.key} className={cn("inline-flex items-center gap-1", s.text)}>
          <span aria-hidden="true" className={cn("h-1.5 w-1.5 rounded-full", s.color)} />
          {s.label} {s.count}
        </span>)}</span>
    </button>
  </section>;
}
