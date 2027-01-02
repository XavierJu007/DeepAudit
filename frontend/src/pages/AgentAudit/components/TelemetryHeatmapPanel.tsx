import axios from "axios";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { useTranslation } from "react-i18next";
import {
  Activity,
  AlertTriangle,
  ChevronDown,
  Loader2,
  RefreshCw,
} from "lucide-react";
import {
  getTaskTelemetryHeatmap,
  type TaskTelemetryHeatmap,
} from "@/shared/api/observabilityLab";
import { cn } from "@/shared/utils/utils";
import {
  KvCacheSavingsReadout,
  PhaseTimingWaterfall,
  parseKvCacheTelemetry,
  parsePhaseTimingsMs,
} from "./StatsPanel";

export interface TelemetryHeatmapPanelProps {
  taskId: string;
  phaseTimingsMs?: Record<string, number> | null;
  kvCacheTelemetry?: Record<string, unknown> | null;
  defaultExpanded?: boolean;
  className?: string;
}

function formatCompactTokens(value: number | null | undefined): string {
  if (typeof value !== "number" || !Number.isFinite(value) || value < 0) return "—";
  if (value >= 1_000_000) return `${(value / 1_000_000).toFixed(2)}M`;
  if (value >= 10_000) return `${(value / 1_000).toFixed(1)}k`;
  return Math.round(value).toLocaleString();
}

function formatDurationMs(ms: number | null | undefined): string {
  if (typeof ms !== "number" || !Number.isFinite(ms) || ms < 0) return "—";
  if (ms < 1000) return `${Math.round(ms)}ms`;
  const sec = ms / 1000;
  if (sec < 60) return `${sec.toFixed(1)}s`;
  const totalSec = Math.floor(sec);
  const min = Math.floor(totalSec / 60);
  return `${min}m ${totalSec % 60}s`;
}

function formatPercent(ratio: number | null | undefined): string {
  if (typeof ratio !== "number" || !Number.isFinite(ratio)) return "—";
  const normalized = ratio <= 1 && ratio >= 0 ? ratio * 100 : ratio;
  return `${Math.max(0, Math.min(100, normalized)).toFixed(1)}%`;
}

function priorityTone(priority: string): string {
  switch ((priority || "").toUpperCase()) {
    case "P0":
      return "text-severity-critical";
    case "P1":
      return "text-severity-high";
    case "P2":
      return "text-severity-medium";
    default:
      return "text-muted-foreground";
  }
}

export function TelemetryHeatmapPanel({
  taskId,
  phaseTimingsMs,
  kvCacheTelemetry,
  defaultExpanded = false,
  className,
}: TelemetryHeatmapPanelProps) {
  const { t: translate } = useTranslation();
  const [expanded, setExpanded] = useState(defaultExpanded);
  const [data, setData] = useState<TaskTelemetryHeatmap | null>(null);
  const loadedKeyRef = useRef<string | null>(null);
  const prevTaskIdRef = useRef(taskId);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [reloadNonce, setReloadNonce] = useState(0);
  const parsedPhaseTimings = useMemo(
    () => parsePhaseTimingsMs(phaseTimingsMs),
    [phaseTimingsMs],
  );
  const parsedKvCache = useMemo(
    () => parseKvCacheTelemetry(kvCacheTelemetry),
    [kvCacheTelemetry],
  );

  const stageLabel = useCallback(
    (stage: string): string => {
      const norm = (stage || "").trim().toLowerCase();
      switch (norm) {
        case "baseline":
        case "recon":
        case "indexing":
          return translate("agent:telemetryStageBaseline", { defaultValue: "基线侦察" });
        case "planning":
        case "architect":
        case "architecture":
          return translate("agent:telemetryStagePlanning", { defaultValue: "架构规划" });
        case "hunting":
        case "analysis":
        case "deep_audit":
          return translate("agent:telemetryStageHunting", { defaultValue: "深度狩猎" });
        case "critic":
        case "review":
        case "arbiter":
          return translate("agent:telemetryStageCritic", { defaultValue: "对抗复核" });
        case "verification":
        case "verify":
          return translate("agent:telemetryStageVerification", { defaultValue: "沙箱验证" });
        case "reporting":
        case "report":
          return translate("agent:telemetryStageReporting", { defaultValue: "汇总报告" });
        default:
          return stage || "—";
      }
    },
    [translate],
  );

  const roleLabel = useCallback(
    (role: string): string => {
      const norm = (role || "").trim().toLowerCase();
      switch (norm) {
        case "orchestrator":
          return translate("agent:telemetryRoleOrchestrator", { defaultValue: "编排器" });
        case "architect":
          return translate("agent:telemetryRoleArchitect", { defaultValue: "架构师" });
        case "hunter":
        case "sub_agent":
          return translate("agent:telemetryRoleHunter", { defaultValue: "狩猎员" });
        case "critic":
          return translate("agent:telemetryRoleCritic", { defaultValue: "复核员" });
        case "arbiter":
          return translate("agent:telemetryRoleArbiter", { defaultValue: "仲裁员" });
        case "verifier":
          return translate("agent:telemetryRoleVerifier", { defaultValue: "验证员" });
        default:
          return role || "—";
      }
    },
    [translate],
  );

  useEffect(() => {
    if (prevTaskIdRef.current !== taskId) {
      prevTaskIdRef.current = taskId;
      loadedKeyRef.current = null;
      setData(null);
      setError(null);
    }
    if (!expanded || !taskId) return;
    const requestKey = `${taskId}:${reloadNonce}`;
    if (loadedKeyRef.current === requestKey) return;

    const controller = new AbortController();
    setLoading(true);
    setError(null);

    getTaskTelemetryHeatmap(taskId, controller.signal)
      .then((res) => {
        if (controller.signal.aborted) return;
        loadedKeyRef.current = requestKey;
        setData(res);
      })
      .catch((err: unknown) => {
        if (controller.signal.aborted || axios.isCancel(err)) return;
        const msg =
          axios.isAxiosError(err) && typeof err.response?.data?.detail === "string"
            ? err.response.data.detail
            : err instanceof Error && err.message
              ? err.message
              : translate("agent:telemetryHeatmapLoadFailed", {
                  defaultValue: "遥测热力图加载失败",
                });
        setError(msg);
      })
      .finally(() => {
        if (!controller.signal.aborted) {
          setLoading(false);
        }
      });

    return () => {
      controller.abort();
    };
  }, [expanded, taskId, reloadNonce, translate]);

  const maxStageTokens = useMemo(
    () => Math.max(1, ...(data?.stage_breakdown ?? []).map((item) => item.tokens_total || 0)),
    [data?.stage_breakdown],
  );
  const maxStageDuration = useMemo(
    () => Math.max(1, ...(data?.stage_breakdown ?? []).map((item) => item.duration_ms || 0)),
    [data?.stage_breakdown],
  );
  const maxRoleTokens = useMemo(
    () => Math.max(1, ...(data?.role_breakdown ?? []).map((item) => item.tokens_total || 0)),
    [data?.role_breakdown],
  );
  const maxSliceTokens = useMemo(
    () => Math.max(1, ...(data?.slice_heatmap ?? []).map((item) => item.tokens_total || 0)),
    [data?.slice_heatmap],
  );

  const handleRefresh = () => {
    setReloadNonce((n) => n + 1);
  };

  return (
    <section
      aria-label={translate("agent:telemetryHeatmapTitle", {
        defaultValue: "成本与性能遥测热力图",
      })}
      className={cn("space-y-4 border-b border-border/60 pb-5", className)}
    >
      {/* Header row */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="min-w-0 space-y-0.5">
          <div className="flex flex-wrap items-center gap-2">
            <Activity className="size-4 shrink-0 text-primary" />
            <h3 className="text-sm font-semibold text-foreground">
              {translate("agent:telemetryHeatmapTitle", {
                defaultValue: "成本与性能遥测热力图",
              })}
            </h3>
            {expanded && data && (
              <span className="font-mono text-[11px] tabular-nums text-muted-foreground">
                {formatCompactTokens(data.tokens_used)}{" "}
                {translate("agent:telemetryTokensUnit", { defaultValue: "tokens" })} ·{" "}
                {formatDurationMs(data.duration_ms)}
              </span>
            )}
          </div>
          {!expanded && (
            <p className="text-xs text-muted-foreground">
              {translate("agent:telemetryHeatmapSubtitle", {
                defaultValue: "按需查看阶段/角色 Token 分布、高耗切片热力与慢工具超时诊断",
              })}
            </p>
          )}
        </div>

        <div className="flex flex-wrap items-center gap-2">
          {expanded && (
            <button
              type="button"
              disabled={loading}
              onClick={handleRefresh}
              className="inline-flex h-8 items-center gap-1.5 border border-border/70 bg-transparent px-2.5 text-xs font-medium text-muted-foreground transition-colors hover:border-primary/60 hover:text-foreground disabled:opacity-50"
            >
              <RefreshCw className={cn("size-3.5", loading && "motion-safe:animate-spin")} />
              <span>{translate("common:refresh", { defaultValue: "刷新" })}</span>
            </button>
          )}

          <button
            type="button"
            aria-expanded={expanded}
            onClick={() => setExpanded((prev) => !prev)}
            className="inline-flex h-8 items-center gap-1.5 border border-border/70 bg-transparent px-2.5 text-xs font-medium text-muted-foreground transition-colors hover:border-primary/60 hover:text-foreground"
          >
            <span>
              {expanded
                ? translate("agent:telemetryHeatmapCollapse", { defaultValue: "收起遥测" })
                : translate("agent:telemetryHeatmapExpand", { defaultValue: "展开遥测热力图" })}
            </span>
            <ChevronDown className={cn("size-3.5 transition-transform", expanded && "rotate-180")} />
          </button>
        </div>
      </div>

      {/* Expanded lazy-loaded body */}
      {expanded && (
        <div className="space-y-5">
          {(parsedPhaseTimings || parsedKvCache) && (
            <div className="grid grid-cols-1 gap-4 border-y border-border/60 py-3 lg:grid-cols-2">
              {parsedPhaseTimings && <PhaseTimingWaterfall timings={parsedPhaseTimings} className="text-xs" />}
              {parsedKvCache && <KvCacheSavingsReadout telemetry={parsedKvCache} className="text-xs" />}
            </div>
          )}
          {loading && !data ? (
            <div
              role="status"
              className="flex items-center gap-2 py-4 text-xs text-muted-foreground"
            >
              <Loader2 className="size-3.5 motion-safe:animate-spin" />
              <span>
                {translate("agent:telemetryHeatmapLoading", {
                  defaultValue: "正在加载遥测热力图数据…",
                })}
              </span>
            </div>
          ) : error && !data ? (
            <div
              role="alert"
              className="flex flex-wrap items-center justify-between gap-3 border-l-2 border-destructive bg-surface-sunken/70 px-3 py-2.5 text-xs text-destructive"
            >
              <span className="flex items-center gap-2">
                <AlertTriangle className="size-3.5 shrink-0" />
                <span>{error}</span>
              </span>
              <button
                type="button"
                onClick={handleRefresh}
                className="font-medium text-foreground underline-offset-2 hover:text-primary hover:underline"
              >
                {translate("agent:telemetryHeatmapRetry", { defaultValue: "重试" })}
              </button>
            </div>
          ) : data ? (
            <>
              {error && (
                <div
                  role="alert"
                  className="border-l-2 border-destructive bg-surface-sunken/60 px-3 py-2 text-xs text-destructive"
                >
                  {error}
                </div>
              )}

              {/* 1. Efficiency KPI Strip */}
              <dl className="grid grid-cols-2 divide-y divide-border/50 border-y border-border/60 sm:grid-cols-4 sm:divide-x sm:divide-y-0">
                <div className="py-3 sm:pr-4" data-telemetry-kpi="tokens_per_active_finding">
                  <dt className="text-[11px] text-muted-foreground">
                    {translate("agent:telemetryKpiTokensPerFinding", {
                      defaultValue: "单漏洞 Token 成本",
                    })}
                  </dt>
                  <dd className="mt-1 font-mono text-xl font-semibold tabular-nums text-foreground">
                    {formatCompactTokens(data.efficiency.tokens_per_active_finding)}
                  </dd>
                  <p className="mt-0.5 font-mono text-[11px] tabular-nums text-muted-foreground">
                    {translate("agent:telemetryKpiTotalTokensMeta", {
                      prompt: formatCompactTokens(data.tokens_prompt),
                      completion: formatCompactTokens(data.tokens_completion),
                      defaultValue: "入 {{prompt}} / 出 {{completion}}",
                    })}
                  </p>
                </div>

                <div className="py-3 sm:px-4" data-telemetry-kpi="cache_hit_ratio">
                  <dt className="text-[11px] text-muted-foreground">
                    {translate("agent:telemetryKpiCacheHitRatio", {
                      defaultValue: "Prompt 缓存命中率",
                    })}
                  </dt>
                  <dd
                    className={cn(
                      "mt-1 font-mono text-xl font-semibold tabular-nums",
                      data.efficiency.cache_hit_ratio > 0 ? "text-success" : "text-foreground",
                    )}
                  >
                    {formatPercent(data.efficiency.cache_hit_ratio)}
                  </dd>
                  <p className="mt-0.5 font-mono text-[11px] tabular-nums text-muted-foreground">
                    {translate("agent:telemetryKpiCachedTokensMeta", {
                      tokens: formatCompactTokens(data.tokens_cached),
                      defaultValue: "缓存 {{tokens}} tokens",
                    })}
                  </p>
                </div>

                <div className="py-3 sm:px-4" data-telemetry-kpi="slices_skipped_memory">
                  <dt className="text-[11px] text-muted-foreground">
                    {translate("agent:telemetryKpiSlicesSkippedMemory", {
                      defaultValue: "记忆复用跳过切片",
                    })}
                  </dt>
                  <dd
                    className={cn(
                      "mt-1 font-mono text-xl font-semibold tabular-nums",
                      data.efficiency.slices_skipped_memory > 0
                        ? "text-success"
                        : "text-foreground",
                    )}
                  >
                    {data.efficiency.slices_skipped_memory}
                  </dd>
                  <p className="mt-0.5 font-mono text-[11px] tabular-nums text-muted-foreground">
                    {translate("agent:telemetryKpiMemoryReuseMeta", {
                      hits: data.efficiency.memory_cache_hits,
                      files: data.efficiency.memory_reused_files,
                      defaultValue: "命中 {{hits}} · 复用 {{files}} 文件",
                    })}
                  </p>
                </div>

                <div className="py-3 sm:pl-4" data-telemetry-kpi="estimated_tokens_saved">
                  <dt className="text-[11px] text-muted-foreground">
                    {translate("agent:telemetryKpiEstimatedSaved", {
                      defaultValue: "预估节省 Token",
                    })}
                  </dt>
                  <dd
                    className={cn(
                      "mt-1 font-mono text-xl font-semibold tabular-nums",
                      data.efficiency.estimated_tokens_saved > 0
                        ? "text-primary"
                        : "text-foreground",
                    )}
                  >
                    {formatCompactTokens(data.efficiency.estimated_tokens_saved)}
                  </dd>
                  <p className="mt-0.5 font-mono text-[11px] tabular-nums text-muted-foreground">
                    {translate("agent:telemetryKpiDurationMeta", {
                      duration: formatDurationMs(data.duration_ms),
                      defaultValue: "总耗时 {{duration}}",
                    })}
                  </p>
                </div>
              </dl>

              {/* 2. Stage & Role Breakdowns */}
              <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
                {/* Stage Token & Latency Breakdown */}
                <div className="space-y-2.5">
                  <div className="flex items-baseline justify-between gap-2 border-b border-border/60 pb-1.5">
                    <h4 className="text-xs font-semibold uppercase tracking-wider text-foreground">
                      {translate("agent:telemetryStageBreakdownTitle", {
                        defaultValue: "阶段 Token 与耗时分布",
                      })}
                    </h4>
                    <span className="font-mono text-[11px] tabular-nums text-muted-foreground">
                      {data.stage_breakdown.length}
                    </span>
                  </div>

                  {data.stage_breakdown.length === 0 ? (
                    <p className="py-3 text-xs text-muted-foreground">
                      {translate("agent:telemetryNoBreakdown", {
                        defaultValue: "暂无阶段/角色细分遥测记录。",
                      })}
                    </p>
                  ) : (
                    <ul className="space-y-2.5">
                      {data.stage_breakdown.map((item) => {
                        const tokPct =
                          item.tokens_total > 0
                            ? Math.max(3, Math.round((item.tokens_total / maxStageTokens) * 100))
                            : 0;
                        const durPct =
                          item.duration_ms > 0
                            ? Math.max(3, Math.round((item.duration_ms / maxStageDuration) * 100))
                            : 0;
                        return (
                          <li key={item.stage} className="space-y-1">
                            <div className="flex flex-wrap items-baseline justify-between gap-2 text-xs">
                              <div className="flex min-w-0 items-baseline gap-2">
                                <span className="truncate font-medium text-foreground">
                                  {stageLabel(item.stage)}
                                </span>
                                <span className="font-mono text-[10px] text-muted-foreground">
                                  {item.node_count}x
                                </span>
                              </div>
                              <div className="flex shrink-0 items-baseline gap-3 font-mono text-[11px] tabular-nums">
                                <span className="text-foreground">
                                  {formatCompactTokens(item.tokens_total)} tok
                                </span>
                                <span className="text-muted-foreground">
                                  {formatDurationMs(item.duration_ms)}
                                </span>
                              </div>
                            </div>
                            <div className="space-y-0.5">
                              <div className="h-1 w-full overflow-hidden bg-border/40">
                                <div
                                  className="h-full bg-primary/80"
                                  style={{ width: `${tokPct}%` }}
                                />
                              </div>
                              <div className="h-0.5 w-full overflow-hidden bg-border/30">
                                <div
                                  className="h-full bg-chart-2/80"
                                  style={{ width: `${durPct}%` }}
                                />
                              </div>
                            </div>
                          </li>
                        );
                      })}
                    </ul>
                  )}
                </div>

                {/* Role Token & Latency Breakdown */}
                <div className="space-y-2.5">
                  <div className="flex items-baseline justify-between gap-2 border-b border-border/60 pb-1.5">
                    <h4 className="text-xs font-semibold uppercase tracking-wider text-foreground">
                      {translate("agent:telemetryRoleBreakdownTitle", {
                        defaultValue: "智能体角色消耗分布",
                      })}
                    </h4>
                    <span className="font-mono text-[11px] tabular-nums text-muted-foreground">
                      {data.role_breakdown.length}
                    </span>
                  </div>

                  {data.role_breakdown.length === 0 ? (
                    <p className="py-3 text-xs text-muted-foreground">
                      {translate("agent:telemetryNoBreakdown", {
                        defaultValue: "暂无阶段/角色细分遥测记录。",
                      })}
                    </p>
                  ) : (
                    <ul className="space-y-2.5">
                      {data.role_breakdown.map((item) => {
                        const tokPct =
                          item.tokens_total > 0
                            ? Math.max(3, Math.round((item.tokens_total / maxRoleTokens) * 100))
                            : 0;
                        return (
                          <li key={item.role} className="space-y-1">
                            <div className="flex flex-wrap items-baseline justify-between gap-2 text-xs">
                              <div className="flex min-w-0 items-baseline gap-2">
                                <span className="truncate font-medium text-foreground">
                                  {roleLabel(item.role)}
                                </span>
                                <span className="font-mono text-[10px] text-muted-foreground">
                                  {item.node_count}x
                                </span>
                              </div>
                              <div className="flex shrink-0 items-baseline gap-3 font-mono text-[11px] tabular-nums">
                                <span className="text-foreground">
                                  {formatCompactTokens(item.tokens_total)} tok
                                </span>
                                <span className="text-muted-foreground">
                                  {formatDurationMs(item.duration_ms)}
                                </span>
                              </div>
                            </div>
                            <div className="h-1 w-full overflow-hidden bg-border/40">
                              <div
                                className="h-full bg-chart-3/85"
                                style={{ width: `${tokPct}%` }}
                              />
                            </div>
                          </li>
                        );
                      })}
                    </ul>
                  )}
                </div>
              </div>

              {/* 3. Top Token-Burn Slice Heatmap Table */}
              <div className="space-y-2">
                <div className="flex items-baseline justify-between gap-2">
                  <h4 className="text-xs font-semibold uppercase tracking-wider text-foreground">
                    {translate("agent:telemetrySliceHeatmapTitle", {
                      defaultValue: "高耗切片热力榜",
                    })}
                  </h4>
                  <span className="font-mono text-[11px] tabular-nums text-muted-foreground">
                    {data.slice_heatmap.length}
                  </span>
                </div>

                {data.slice_heatmap.length === 0 ? (
                  <p className="border-y border-border/50 py-4 text-center text-xs text-muted-foreground">
                    {translate("agent:telemetryNoSlices", {
                      defaultValue: "当前任务无切片消耗明细。",
                    })}
                  </p>
                ) : (
                  <div className="overflow-x-auto border-y border-border/60">
                    <table className="w-full border-collapse text-left text-xs">
                      <thead>
                        <tr className="border-b border-border/60 text-[11px] font-medium text-muted-foreground">
                          <th scope="col" className="py-2 pr-3 font-medium">
                            {translate("agent:telemetryColSlice", { defaultValue: "切片" })}
                          </th>
                          <th scope="col" className="px-3 py-2 font-medium whitespace-nowrap">
                            {translate("agent:telemetryColStatus", { defaultValue: "状态" })}
                          </th>
                          <th
                            scope="col"
                            className="px-3 py-2 text-right font-medium whitespace-nowrap"
                          >
                            {translate("agent:telemetryColFindings", { defaultValue: "发现" })}
                          </th>
                          <th
                            scope="col"
                            className="px-3 py-2 text-right font-medium whitespace-nowrap"
                          >
                            {translate("agent:telemetryColDuration", { defaultValue: "耗时" })}
                          </th>
                          <th
                            scope="col"
                            className="py-2 pl-3 text-right font-medium whitespace-nowrap"
                          >
                            {translate("agent:telemetryColTokenBurn", {
                              defaultValue: "Token 消耗",
                            })}
                          </th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-border/40">
                        {data.slice_heatmap.map((slice) => {
                          const isMemorySkipped =
                            slice.reused_memory || slice.status === "skipped_memory";
                          const isScopeSkipped = !isMemorySkipped && slice.status === "skipped_scope";
                          const burnRatio =
                            slice.tokens_total > 0 ? slice.tokens_total / maxSliceTokens : 0;
                          const isHighBurn =
                            !isMemorySkipped &&
                            !isScopeSkipped &&
                            slice.tokens_total > 0 &&
                            burnRatio >= 0.7;

                          const highlightKind = isMemorySkipped
                            ? "skipped_memory"
                            : isScopeSkipped
                              ? "skipped_scope"
                              : isHighBurn
                                ? "high_burn"
                                : "normal";

                          return (
                            <tr
                              key={slice.slice_id || slice.slice_key}
                              data-slice-highlight={highlightKind}
                              className={cn(
                                "transition-colors hover:bg-surface-hover/40",
                                isMemorySkipped && "bg-success/[0.04]",
                                isScopeSkipped && "bg-primary/[0.04]",
                                isHighBurn && "bg-severity-high/[0.05]",
                              )}
                            >
                              <td
                                className={cn(
                                  "py-2.5 pr-3 align-top",
                                  isMemorySkipped && "border-l-2 border-success pl-2.5",
                                  isScopeSkipped && "border-l-2 border-primary/70 pl-2.5",
                                  isHighBurn && "border-l-2 border-severity-high pl-2.5",
                                )}
                              >
                                <div className="flex min-w-0 items-baseline gap-2">
                                  <span
                                    className={cn(
                                      "shrink-0 font-mono text-[11px] font-semibold",
                                      priorityTone(slice.priority),
                                    )}
                                  >
                                    {slice.priority || "—"}
                                  </span>
                                  <span className="truncate font-medium text-foreground">
                                    {slice.title || slice.slice_key}
                                  </span>
                                </div>
                              </td>
                              <td className="px-3 py-2.5 align-top whitespace-nowrap font-mono text-[11px]">
                                {isMemorySkipped ? (
                                  <span className="inline-flex items-center gap-1.5 font-medium text-success">
                                    <span
                                      aria-hidden="true"
                                      className="size-1.5 rounded-full bg-success"
                                    />
                                    {translate("agent:telemetrySliceSkippedMemory", {
                                      defaultValue: "记忆复用跳过",
                                    })}
                                  </span>
                                ) : isScopeSkipped ? (
                                  <span className="inline-flex items-center gap-1.5 font-medium text-primary">
                                    <span
                                      aria-hidden="true"
                                      className="size-1.5 rounded-full bg-primary"
                                    />
                                    {translate("agent:telemetrySliceSkippedScope", {
                                      defaultValue: "档位跳过",
                                    })}
                                  </span>
                                ) : isHighBurn ? (
                                  <span className="inline-flex items-center gap-1.5 font-medium text-severity-high">
                                    <span
                                      aria-hidden="true"
                                      className="size-1.5 rounded-full bg-severity-high"
                                    />
                                    {translate("agent:telemetrySliceHighBurn", {
                                      defaultValue: "高耗热点",
                                    })}
                                  </span>
                                ) : (
                                  <span className="text-muted-foreground">{slice.status}</span>
                                )}
                              </td>
                              <td className="px-3 py-2.5 text-right align-top font-mono tabular-nums">
                                <span
                                  className={cn(
                                    slice.findings_count > 0
                                      ? "font-semibold text-severity-critical"
                                      : "text-muted-foreground",
                                  )}
                                >
                                  {slice.findings_count}
                                </span>
                              </td>
                              <td className="px-3 py-2.5 text-right align-top font-mono tabular-nums text-muted-foreground whitespace-nowrap">
                                {formatDurationMs(slice.duration_ms)}
                              </td>
                              <td className="py-2.5 pl-3 text-right align-top font-mono tabular-nums whitespace-nowrap">
                                <div
                                  className={cn(
                                    "font-medium",
                                    isHighBurn ? "text-severity-high" : "text-foreground",
                                  )}
                                >
                                  {formatCompactTokens(slice.tokens_total)}
                                </div>
                                <div className="ml-auto mt-1 h-1 w-20 overflow-hidden bg-border/40">
                                  <div
                                    className={cn(
                                      "h-full",
                                      isHighBurn
                                        ? "bg-severity-high"
                                        : isMemorySkipped
                                          ? "bg-success"
                                          : "bg-primary/75",
                                    )}
                                    style={{
                                      width: `${slice.tokens_total > 0 ? Math.max(4, Math.round(burnRatio * 100)) : 0}%`,
                                    }}
                                  />
                                </div>
                              </td>
                            </tr>
                          );
                        })}
                      </tbody>
                    </table>
                  </div>
                )}
              </div>

              {/* 4. Slow-Tool Diagnostics Table */}
              <div className="space-y-2">
                <div className="flex items-baseline justify-between gap-2">
                  <h4 className="text-xs font-semibold uppercase tracking-wider text-foreground">
                    {translate("agent:telemetrySlowToolsTitle", {
                      defaultValue: "慢工具与超时诊断",
                    })}
                  </h4>
                  <span className="font-mono text-[11px] tabular-nums text-muted-foreground">
                    {data.slow_tools.length}
                  </span>
                </div>

                {data.slow_tools.length === 0 ? (
                  <p className="border-y border-border/50 py-4 text-center text-xs text-muted-foreground">
                    {translate("agent:telemetryNoTools", {
                      defaultValue: "当前任务无工具调用耗时记录。",
                    })}
                  </p>
                ) : (
                  <div className="overflow-x-auto border-y border-border/60">
                    <table className="w-full border-collapse text-left text-xs">
                      <thead>
                        <tr className="border-b border-border/60 text-[11px] font-medium text-muted-foreground">
                          <th scope="col" className="py-2 pr-3 font-medium">
                            {translate("agent:telemetryColToolName", { defaultValue: "工具" })}
                          </th>
                          <th
                            scope="col"
                            className="px-3 py-2 text-right font-medium whitespace-nowrap"
                          >
                            {translate("agent:telemetryColCalls", { defaultValue: "调用次数" })}
                          </th>
                          <th
                            scope="col"
                            className="px-3 py-2 text-right font-medium whitespace-nowrap"
                          >
                            {translate("agent:telemetryColAvgMs", { defaultValue: "均值" })}
                          </th>
                          <th
                            scope="col"
                            className="px-3 py-2 text-right font-medium whitespace-nowrap"
                          >
                            {translate("agent:telemetryColP95Ms", { defaultValue: "P95" })}
                          </th>
                          <th
                            scope="col"
                            className="px-3 py-2 text-right font-medium whitespace-nowrap"
                          >
                            {translate("agent:telemetryColMaxMs", { defaultValue: "峰值" })}
                          </th>
                          <th
                            scope="col"
                            className="px-3 py-2 text-right font-medium whitespace-nowrap"
                          >
                            {translate("agent:telemetryColTimeouts", { defaultValue: "超时" })}
                          </th>
                          <th
                            scope="col"
                            className="py-2 pl-3 text-right font-medium whitespace-nowrap"
                          >
                            {translate("agent:telemetryColErrors", { defaultValue: "错误" })}
                          </th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-border/40">
                        {data.slow_tools.map((tool) => {
                          const hasTimeout = tool.timeout_count > 0;
                          const hasError = tool.error_count > 0;
                          return (
                            <tr
                              key={tool.tool_name}
                              data-tool-timeout={hasTimeout ? "true" : "false"}
                              className={cn(
                                "transition-colors hover:bg-surface-hover/40",
                                hasTimeout && "bg-severity-critical/[0.05]",
                              )}
                            >
                              <td
                                className={cn(
                                  "py-2 pr-3 font-mono font-medium text-foreground",
                                  hasTimeout && "border-l-2 border-severity-critical pl-2.5",
                                )}
                              >
                                <span className="inline-flex items-center gap-1.5">
                                  {hasTimeout && (
                                    <AlertTriangle className="size-3 shrink-0 text-severity-critical" />
                                  )}
                                  <span>{tool.tool_name}</span>
                                </span>
                              </td>
                              <td className="px-3 py-2 text-right font-mono tabular-nums text-muted-foreground">
                                {tool.call_count}
                              </td>
                              <td className="px-3 py-2 text-right font-mono tabular-nums text-muted-foreground whitespace-nowrap">
                                {formatDurationMs(tool.avg_ms)}
                              </td>
                              <td className="px-3 py-2 text-right font-mono font-medium tabular-nums text-foreground whitespace-nowrap">
                                {formatDurationMs(tool.p95_ms)}
                              </td>
                              <td className="px-3 py-2 text-right font-mono tabular-nums text-muted-foreground whitespace-nowrap">
                                {formatDurationMs(tool.max_ms)}
                              </td>
                              <td
                                className={cn(
                                  "px-3 py-2 text-right font-mono tabular-nums whitespace-nowrap",
                                  hasTimeout
                                    ? "font-semibold text-severity-critical"
                                    : "text-muted-foreground",
                                )}
                              >
                                {tool.timeout_count}
                              </td>
                              <td
                                className={cn(
                                  "py-2 pl-3 text-right font-mono tabular-nums whitespace-nowrap",
                                  hasError ? "font-medium text-warning" : "text-muted-foreground",
                                )}
                              >
                                {tool.error_count}
                              </td>
                            </tr>
                          );
                        })}
                      </tbody>
                    </table>
                  </div>
                )}
              </div>
            </>
          ) : null}
        </div>
      )}
    </section>
  );
}
