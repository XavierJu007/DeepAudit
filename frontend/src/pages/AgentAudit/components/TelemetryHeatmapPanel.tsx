import { useMemo, useState } from "react";
import { useTranslation } from "react-i18next";
import { Activity, AlertTriangle, ChevronDown, Loader2, RefreshCw } from "lucide-react";
import { cn } from "@/shared/utils/utils";
import {
  KvCacheSavingsReadout,
  PhaseTimingWaterfall,
  parseKvCacheTelemetry,
  parsePhaseTimingsMs,
} from "./StatsPanel";
import { formatCompactTokens, formatDurationMs } from "./telemetry-heatmap/formatters";
import { SliceHeatmapTable } from "./telemetry-heatmap/SliceHeatmapTable";
import { SlowToolsTable } from "./telemetry-heatmap/SlowToolsTable";
import { TelemetryBreakdownSection } from "./telemetry-heatmap/TelemetryBreakdownSection";
import { TelemetryKpiStrip } from "./telemetry-heatmap/TelemetryKpiStrip";
import { useTelemetryHeatmap } from "./telemetry-heatmap/useTelemetryHeatmap";

export interface TelemetryHeatmapPanelProps {
  taskId: string;
  phaseTimingsMs?: Record<string, number> | null;
  kvCacheTelemetry?: Record<string, unknown> | null;
  defaultExpanded?: boolean;
  className?: string;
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
  const { data, loading, error, handleRefresh } = useTelemetryHeatmap(taskId, expanded);

  const parsedPhaseTimings = useMemo(
    () => parsePhaseTimingsMs(phaseTimingsMs),
    [phaseTimingsMs],
  );
  const parsedKvCache = useMemo(
    () => parseKvCacheTelemetry(kvCacheTelemetry),
    [kvCacheTelemetry],
  );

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
              {parsedPhaseTimings && (
                <PhaseTimingWaterfall timings={parsedPhaseTimings} className="text-xs" />
              )}
              {parsedKvCache && (
                <KvCacheSavingsReadout telemetry={parsedKvCache} className="text-xs" />
              )}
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

              <TelemetryKpiStrip data={data} />
              <TelemetryBreakdownSection
                stageBreakdown={data.stage_breakdown}
                roleBreakdown={data.role_breakdown}
              />
              <SliceHeatmapTable slices={data.slice_heatmap} />
              <SlowToolsTable slowTools={data.slow_tools} />
            </>
          ) : null}
        </div>
      )}
    </section>
  );
}
