import { useEffect, useMemo, useState } from "react";
import { useTranslation } from "react-i18next";
import { ArrowUpRight, Check, ChevronRight, Layers, Minus, Terminal } from "lucide-react";
import type { AgentFinding, AgentTask } from "@/shared/api/agentTasks";
import { cn } from "@/shared/utils/utils";
import { percent, statusLabels } from "../workbench";

export type StageKey =
  | "baseline"
  | "architect"
  | "hunting"
  | "critic"
  | "verification"
  | "reporting";

interface StageMeta {
  key: StageKey;
  index: number;
  labelKey: string;
  defaultLabel: string;
}

const STAGES: readonly StageMeta[] = [
  { key: "baseline", index: 0, labelKey: "agent:stageBaseline", defaultLabel: "基线侦察" },
  { key: "architect", index: 1, labelKey: "agent:stageArchitect", defaultLabel: "架构建模" },
  { key: "hunting", index: 2, labelKey: "agent:stageHunting", defaultLabel: "并行狩猎" },
  { key: "critic", index: 3, labelKey: "agent:stageCritic", defaultLabel: "对抗复核" },
  { key: "verification", index: 4, labelKey: "agent:stageVerification", defaultLabel: "独立验证" },
  { key: "reporting", index: 5, labelKey: "agent:stageReporting", defaultLabel: "汇总定级" },
] as const;

const QUICK_SKIPPED_STAGES = new Set<StageKey>(["architect", "critic", "verification"]);

const TERMINAL_STOPPED_STATUSES = new Set([
  "completed",
  "partial",
  "cancelled",
  "failed",
  "paused",
]);

interface StageTelemetryLike {
  eta_seconds?: number | null;
  last_progress_at?: string | null;
}

function asStageTelemetry(repoStats: Record<string, unknown> | null): StageTelemetryLike | null {
  const raw = repoStats?.stage_telemetry;
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) return null;
  return raw as StageTelemetryLike;
}

function resolvePhaseIndex(phase: string | null | undefined): number {
  const normalized = (phase ?? "").trim().toLowerCase();
  if (!normalized) return -1;
  if (normalized === "baseline" || normalized === "recon" || normalized === "indexing" || normalized === "initializing") {
    return 0;
  }
  if (normalized === "architect" || normalized === "planning") return 1;
  if (normalized === "hunting" || normalized === "analyzing" || normalized === "deep_hunt" || normalized === "variant_expansion") {
    return 2;
  }
  if (normalized === "critic" || normalized === "review" || normalized === "arbitration") return 3;
  if (normalized === "verification" || normalized === "verifying") return 4;
  if (normalized === "reporting" || normalized === "report" || normalized === "completed") return 5;
  return -1;
}

function computeActiveDurationMs(task: AgentTask, now: number, isRunning: boolean): number | null {
  const anchor = task.run_started_at ? Date.parse(task.run_started_at) : NaN;
  if (task.active_duration_ms != null && TERMINAL_STOPPED_STATUSES.has(task.status)) {
    return Math.max(0, task.active_duration_ms);
  }
  if (task.active_duration_ms != null && isRunning && Number.isFinite(anchor)) {
    return Math.max(0, task.active_duration_ms + Math.max(0, now - anchor));
  }
  if (task.active_duration_ms != null) {
    return Math.max(0, task.active_duration_ms);
  }
  if (!task.started_at) return null;
  const start = Date.parse(task.started_at);
  if (!Number.isFinite(start)) return null;
  if (!task.completed_at && !isRunning && ["completed", "partial", "cancelled", "failed"].includes(task.status)) {
    return null;
  }
  const end = task.completed_at ? Date.parse(task.completed_at) : now;
  if (!Number.isFinite(end)) return null;
  const diff = end - start;
  return diff >= 0 ? diff : null;
}

function formatClockDuration(durationMs: number | null): string {
  if (durationMs == null || !Number.isFinite(durationMs) || durationMs < 0) return "—";
  const totalSeconds = Math.floor(durationMs / 1000);
  const hours = Math.floor(totalSeconds / 3600);
  const minutes = Math.floor((totalSeconds % 3600) / 60);
  const seconds = totalSeconds % 60;
  const mm = String(minutes).padStart(2, "0");
  const ss = String(seconds).padStart(2, "0");
  return hours > 0 ? `${hours}:${mm}:${ss}` : `${mm}:${ss}`;
}

export interface StagePipelineHeaderProps {
  task: AgentTask;
  findings: AgentFinding[] | null;
  activeStage: StageKey;
  onSelectStage: (stage: StageKey) => void;
  isRunning: boolean;
  viewMode: "stages" | "debug";
  onToggleViewMode: () => void;
  lastActivityAt?: number | null;
}

export function StagePipelineHeader({
  task,
  findings,
  activeStage,
  onSelectStage,
  isRunning,
  viewMode,
  onToggleViewMode,
  lastActivityAt,
}: StagePipelineHeaderProps) {
  const { t: translate } = useTranslation();
  const [now, setNow] = useState(() => Date.now());

  useEffect(() => {
    if (!isRunning) return;
    setNow(Date.now());
    const timer = setInterval(() => setNow(Date.now()), 1000);
    return () => clearInterval(timer);
  }, [isRunning]);

  const isQuick = task.audit_profile === "quick";
  const currentPhaseIdx = useMemo(() => {
    const idx = resolvePhaseIndex(task.current_phase);
    if (idx >= 0) return idx;
    if (task.status === "completed") return 5;
    if ((findings?.length ?? 0) > 0 || task.findings_count > 0) return 5;
    if (task.slices_completed > 0) return 2;
    if (task.slices_total > 0) return 1;
    return 0;
  }, [task.current_phase, task.status, task.findings_count, task.slices_completed, task.slices_total, findings]);

  const telemetry = useMemo(() => asStageTelemetry(task.repo_stats), [task.repo_stats]);

  // 1. Deep-dive progress
  const slicesTotal = Math.max(0, task.slices_total ?? 0);
  const slicesCompleted = Math.max(0, task.slices_completed ?? 0);
  const progressPct = useMemo(() => {
    if (slicesTotal > 0) {
      return percent(slicesCompleted, slicesTotal) ?? 0;
    }
    if (task.status === "completed") return 100;
    return Math.min(100, Math.max(0, Math.round(task.progress_percentage || 0)));
  }, [slicesCompleted, slicesTotal, task.status, task.progress_percentage]);

  const progressSubText = slicesTotal > 0
    ? translate("agent:stageSlicesProgress", {
        completed: slicesCompleted,
        total: slicesTotal,
        defaultValue: "{{completed}} / {{total}} 切片",
      })
    : task.status === "completed"
      ? translate("common:completed", { defaultValue: "已完成" })
      : translate("agent:stageNotStarted", { defaultValue: "尚未开始" });

  // 2. Elapsed time & heartbeat freshness
  const activeMs = computeActiveDurationMs(task, now, isRunning);
  const elapsedDisplay = formatClockDuration(activeMs);

  const heartbeatInfo = useMemo(() => {
    if (!isRunning) {
      return {
        tone: task.status === "completed" ? "success" : "muted",
        text: statusLabels[task.status] ?? task.status,
      } as const;
    }
    let lastTs: number | null =
      typeof lastActivityAt === "number" && Number.isFinite(lastActivityAt) ? lastActivityAt : null;
    if (lastTs == null && typeof telemetry?.last_progress_at === "string" && telemetry.last_progress_at) {
      const parsed = Date.parse(telemetry.last_progress_at);
      if (Number.isFinite(parsed)) lastTs = parsed;
    }
    if (lastTs == null) {
      const fallbackStr = task.run_started_at ?? task.started_at;
      const parsed = fallbackStr ? Date.parse(fallbackStr) : NaN;
      if (Number.isFinite(parsed)) lastTs = parsed;
    }
    if (lastTs == null) {
      return {
        tone: "muted",
        text: translate("agent:stageHeartbeatWaiting", { defaultValue: "等待心跳…" }),
      } as const;
    }
    const ageSec = Math.max(0, Math.floor((now - lastTs) / 1000));
    if (ageSec < 60) {
      return {
        tone: "live",
        text: translate("agent:stageHeartbeatJustNow", { defaultValue: "刚刚有进展" }),
      } as const;
    }
    const mins = Math.floor(ageSec / 60);
    return {
      tone: mins >= 5 ? "warning" : "muted",
      text: translate("agent:stageHeartbeatMinutesAgo", {
        count: mins,
        defaultValue: "{{count}} 分钟前",
      }),
    } as const;
  }, [isRunning, lastActivityAt, telemetry?.last_progress_at, task.run_started_at, task.started_at, task.status, now, translate]);

  // 3. Estimated remaining (ETA)
  const etaDisplay = useMemo(() => {
    if (task.status === "completed") {
      return {
        primary: translate("agent:stageEtaDone", { defaultValue: "已完成" }),
        sub: statusLabels.completed ?? translate("common:completed", { defaultValue: "已完成" }),
        muted: false,
      };
    }
    if (!isRunning) {
      return {
        primary: "—",
        sub: statusLabels[task.status] ?? task.status,
        muted: true,
      };
    }
    let etaSeconds: number | null =
      typeof telemetry?.eta_seconds === "number" &&
      Number.isFinite(telemetry.eta_seconds) &&
      telemetry.eta_seconds >= 0
        ? telemetry.eta_seconds
        : null;

    // Historical fallback: derive linear ETA from completed slices if backend telemetry absent
    if (
      etaSeconds == null &&
      slicesTotal > 0 &&
      slicesCompleted > 0 &&
      slicesCompleted < slicesTotal &&
      activeMs != null &&
      activeMs >= 5000
    ) {
      const rateSecPerSlice = activeMs / 1000 / slicesCompleted;
      etaSeconds = Math.round(rateSecPerSlice * (slicesTotal - slicesCompleted));
    }

    if (etaSeconds == null) {
      return {
        primary: translate("agent:stageEtaCalculating", { defaultValue: "计算中…" }),
        sub: translate("agent:stageEtaWaitingSlices", { defaultValue: "等待首批切片完成" }),
        muted: true,
      };
    }
    if (etaSeconds < 60) {
      return {
        primary: translate("agent:stageEtaUnderOneMin", { defaultValue: "不足 1 分钟" }),
        sub: translate("agent:stageEtaBasis", { defaultValue: "基于已完成切片速率" }),
        muted: false,
      };
    }
    const totalMinutes = Math.max(1, Math.round(etaSeconds / 60));
    const hours = Math.floor(totalMinutes / 60);
    const minutes = totalMinutes % 60;
    const primary =
      hours > 0 && minutes > 0
        ? translate("agent:stageEtaHoursMinutes", {
            hours,
            minutes,
            defaultValue: "约 {{hours}} 小时 {{minutes}} 分",
          })
        : hours > 0
          ? translate("agent:stageEtaHours", {
              hours,
              defaultValue: "约 {{hours}} 小时",
            })
          : translate("agent:stageEtaMinutes", {
              minutes: totalMinutes,
              defaultValue: "约 {{minutes}} 分钟",
            });
    return {
      primary,
      sub: translate("agent:stageEtaBasis", { defaultValue: "基于已完成切片速率" }),
      muted: false,
    };
  }, [task.status, isRunning, telemetry?.eta_seconds, slicesTotal, slicesCompleted, activeMs, translate]);

  // 4. Reported active findings summary
  const reportedStats = useMemo(() => {
    if (findings !== null) {
      const active = findings.filter((item) => item.critic_verdict !== "rejected_fp");
      const highCrit = active.filter(
        (item) => item.severity === "critical" || item.severity === "high",
      ).length;
      return {
        total: active.length,
        highCrit,
        other: Math.max(0, active.length - highCrit),
      };
    }
    const total = Math.max(0, task.findings_count ?? 0);
    const highCrit = Math.max(0, (task.critical_count ?? 0) + (task.high_count ?? 0));
    return {
      total,
      highCrit,
      other: Math.max(0, total - highCrit),
    };
  }, [findings, task.findings_count, task.critical_count, task.high_count]);

  return (
    <section
      aria-label={translate("agent:stagePipelineLabel", { defaultValue: "审计阶段流" })}
      className="shrink-0 bg-card"
    >
      {/* Top horizontal 6-stage stepper + Debug View toggle */}
      <div className="flex flex-wrap items-center justify-between gap-x-4 gap-y-2 border-b border-border/50 px-4 lg:px-5">
        <nav
          aria-label={translate("agent:auditPhase", { defaultValue: "审计阶段" })}
          className="min-w-0 flex-1 overflow-x-auto"
        >
          <ol className="flex items-center gap-1 whitespace-nowrap">
            {STAGES.map((stage, idx) => {
              const skipped = isQuick && QUICK_SKIPPED_STAGES.has(stage.key);
              const isDone =
                !skipped &&
                (task.status === "completed" || idx < currentPhaseIdx);
              const isCurrentRunning =
                !skipped && isRunning && idx === currentPhaseIdx;
              const isSelected = viewMode === "stages" && activeStage === stage.key;
              const label = translate(stage.labelKey, { defaultValue: stage.defaultLabel });
              const stageStatus = skipped
                ? "skipped"
                : isDone
                  ? "completed"
                  : isCurrentRunning
                    ? "running"
                    : idx === currentPhaseIdx
                      ? "current"
                      : "pending";

              return (
                <li key={stage.key} className="inline-flex items-center">
                  {idx > 0 && (
                    <ChevronRight
                      aria-hidden="true"
                      className="mx-0.5 size-3 shrink-0 text-border-strong/70"
                    />
                  )}
                  <button
                    type="button"
                    data-stage={stage.key}
                    data-stage-status={stageStatus}
                    data-stage-skipped={skipped ? "true" : undefined}
                    aria-current={isSelected ? "step" : undefined}
                    title={
                      skipped
                        ? `${label} · ${translate("agent:stageSkippedInQuick", { defaultValue: "快审模式已跳过" })}`
                        : label
                    }
                    onClick={() => onSelectStage(stage.key)}
                    className={cn(
                      "relative inline-flex h-11 items-center gap-1.5 border-b-2 border-transparent px-2 text-xs transition-colors focus-visible:outline-none",
                      isSelected
                        ? "border-primary font-semibold text-foreground"
                        : "text-muted-foreground hover:text-foreground",
                      skipped && "opacity-50 hover:opacity-80",
                    )}
                  >
                    <span
                      aria-hidden="true"
                      className="inline-flex size-4 shrink-0 items-center justify-center font-mono text-[10px] tabular-nums"
                    >
                      {skipped ? (
                        <Minus className="size-3 text-muted-foreground/70" />
                      ) : isDone ? (
                        <Check className="size-3.5 text-success" />
                      ) : isCurrentRunning ? (
                        <span className="relative flex size-2">
                          <span className="absolute inline-flex size-full rounded-full bg-primary opacity-65 motion-safe:animate-ping" />
                          <span className="relative inline-flex size-2 rounded-full bg-primary" />
                        </span>
                      ) : (
                        <span className={cn(isSelected ? "text-primary" : "text-muted-foreground/70")}>
                          {idx + 1}
                        </span>
                      )}
                    </span>
                    <span className={cn(skipped && "line-through decoration-border-strong")}>
                      {label}
                    </span>
                  </button>
                </li>
              );
            })}
          </ol>
        </nav>

        <button
          type="button"
          onClick={onToggleViewMode}
          aria-pressed={viewMode === "debug"}
          className={cn(
            "inline-flex h-7 shrink-0 items-center gap-1.5 rounded border border-border/70 bg-transparent px-2.5 text-xs font-medium transition-colors hover:bg-surface-hover",
            viewMode === "debug"
              ? "border-primary/60 text-foreground"
              : "text-muted-foreground hover:text-foreground",
          )}
        >
          {viewMode === "stages" ? (
            <>
              <Terminal className="size-3.5 text-muted-foreground" />
              <span>{translate("agent:stageViewDebug", { defaultValue: "调试视图" })}</span>
            </>
          ) : (
            <>
              <Layers className="size-3.5 text-primary" />
              <span>{translate("agent:stageViewStages", { defaultValue: "阶段全景" })}</span>
            </>
          )}
        </button>
      </div>

      {/* Flat hairline 4-column telemetry strip */}
      <div
        aria-label={translate("agent:stageTelemetryLabel", { defaultValue: "实时审计指标" })}
        className="grid grid-cols-2 border-b border-border/50 bg-background/40 md:grid-cols-4 md:divide-x md:divide-border/50"
      >
        {/* Column 1: Deep-dive progress */}
        <div className="min-w-0 border-b border-r border-border/40 px-4 py-3 md:border-b-0 md:border-r-0 lg:px-5">
          <div className="flex items-baseline justify-between gap-2">
            <span className="text-[11px] font-medium text-muted-foreground">
              {translate("agent:stageProgressLabel", { defaultValue: "深挖进度" })}
            </span>
            <span className="truncate font-mono text-[11px] tabular-nums text-muted-foreground">
              {progressSubText}
            </span>
          </div>
          <div className="mt-1 flex items-baseline gap-2">
            <strong className="font-mono text-lg font-semibold leading-none tabular-nums text-foreground">
              {progressPct}%
            </strong>
          </div>
          <div
            role="progressbar"
            aria-label={translate("agent:stageProgressLabel", { defaultValue: "深挖进度" })}
            aria-valuenow={progressPct}
            aria-valuemin={0}
            aria-valuemax={100}
            className="mt-2 h-0.5 w-full overflow-hidden bg-border/60"
          >
            <div
              className="h-full bg-primary motion-safe:transition-[width] motion-safe:duration-300"
              style={{ width: `${progressPct}%` }}
            />
          </div>
        </div>

        {/* Column 2: Elapsed time + heartbeat freshness */}
        <div className="min-w-0 border-b border-border/40 px-4 py-3 md:border-b-0 lg:px-5">
          <div className="text-[11px] font-medium text-muted-foreground">
            {translate("agent:stageElapsedLabel", { defaultValue: "已用时间" })}
          </div>
          <div className="mt-1 font-mono text-lg font-semibold leading-none tabular-nums text-foreground">
            {elapsedDisplay}
          </div>
          <div className="mt-1.5 flex items-center gap-1.5 text-[11px] text-muted-foreground">
            <span
              aria-hidden="true"
              className={cn(
                "size-1.5 shrink-0 rounded-full",
                heartbeatInfo.tone === "live"
                  ? "bg-success motion-safe:animate-pulse"
                  : heartbeatInfo.tone === "success"
                    ? "bg-success"
                    : heartbeatInfo.tone === "warning"
                      ? "bg-warning"
                      : "bg-muted-foreground/50",
              )}
            />
            <span className="truncate">{heartbeatInfo.text}</span>
          </div>
        </div>

        {/* Column 3: Estimated remaining */}
        <div className="min-w-0 border-r border-border/40 px-4 py-3 md:border-r-0 lg:px-5">
          <div className="text-[11px] font-medium text-muted-foreground">
            {translate("agent:stageEtaLabel", { defaultValue: "预计剩余" })}
          </div>
          <div
            className={cn(
              "mt-1 truncate font-mono text-lg font-semibold leading-none tabular-nums",
              etaDisplay.muted ? "text-muted-foreground" : "text-foreground",
            )}
          >
            {etaDisplay.primary}
          </div>
          <div className="mt-1.5 truncate text-[11px] text-muted-foreground">
            {etaDisplay.sub}
          </div>
        </div>

        {/* Column 4: Reported findings (clickable jump to reporting) */}
        <button
          type="button"
          onClick={() => onSelectStage("reporting")}
          aria-label={translate("agent:stageJumpToReporting", { defaultValue: "查看汇总定级与漏洞列表" })}
          className="group min-w-0 px-4 py-3 text-left transition-colors hover:bg-surface-hover/50 focus-visible:outline-none lg:px-5"
        >
          <div className="flex items-center justify-between gap-2 text-[11px] font-medium text-muted-foreground">
            <span>{translate("agent:stageReportedLabel", { defaultValue: "已报出" })}</span>
            <ArrowUpRight className="size-3.5 text-muted-foreground transition-transform group-hover:translate-x-0.5 group-hover:-translate-y-0.5 group-hover:text-primary" />
          </div>
          <div className="mt-1 flex items-baseline gap-2">
            <strong
              className={cn(
                "font-mono text-lg font-semibold leading-none tabular-nums",
                reportedStats.highCrit > 0 ? "text-severity-critical" : "text-foreground",
              )}
            >
              {reportedStats.total}
            </strong>
          </div>
          <div className="mt-1.5 truncate font-mono text-[11px] tabular-nums text-muted-foreground">
            {translate("agent:stageReportedBreakdown", {
              highCrit: reportedStats.highCrit,
              other: reportedStats.other,
              defaultValue: "高危/严重 {{highCrit}} · 其余 {{other}}",
            })}
          </div>
        </button>
      </div>
    </section>
  );
}
