import { useTranslation } from "react-i18next";
import type { TaskTelemetryHeatmap } from "@/shared/api/observabilityLab";
import { cn } from "@/shared/utils/utils";
import { formatCompactTokens, formatDurationMs, formatPercent } from "./formatters";

export interface TelemetryKpiStripProps {
  data: TaskTelemetryHeatmap;
}

export function TelemetryKpiStrip({ data }: TelemetryKpiStripProps) {
  const { t: translate } = useTranslation();

  return (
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
            data.efficiency.slices_skipped_memory > 0 ? "text-success" : "text-foreground",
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
            data.efficiency.estimated_tokens_saved > 0 ? "text-primary" : "text-foreground",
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
  );
}
