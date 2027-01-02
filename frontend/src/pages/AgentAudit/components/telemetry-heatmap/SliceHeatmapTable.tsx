import { useMemo } from "react";
import { useTranslation } from "react-i18next";
import type { TaskTelemetryHeatmap } from "@/shared/api/observabilityLab";
import { cn } from "@/shared/utils/utils";
import { formatCompactTokens, formatDurationMs, priorityTone } from "./formatters";

export interface SliceHeatmapTableProps {
  slices: TaskTelemetryHeatmap["slice_heatmap"];
}

export function SliceHeatmapTable({ slices }: SliceHeatmapTableProps) {
  const { t: translate } = useTranslation();

  const maxSliceTokens = useMemo(
    () => Math.max(1, ...slices.map((item) => item.tokens_total || 0)),
    [slices],
  );

  return (
    <div className="space-y-2">
      <div className="flex items-baseline justify-between gap-2">
        <h4 className="text-xs font-semibold uppercase tracking-wider text-foreground">
          {translate("agent:telemetrySliceHeatmapTitle", {
            defaultValue: "高耗切片热力榜",
          })}
        </h4>
        <span className="font-mono text-[11px] tabular-nums text-muted-foreground">
          {slices.length}
        </span>
      </div>

      {slices.length === 0 ? (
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
                <th scope="col" className="px-3 py-2 text-right font-medium whitespace-nowrap">
                  {translate("agent:telemetryColFindings", { defaultValue: "发现" })}
                </th>
                <th scope="col" className="px-3 py-2 text-right font-medium whitespace-nowrap">
                  {translate("agent:telemetryColDuration", { defaultValue: "耗时" })}
                </th>
                <th scope="col" className="py-2 pl-3 text-right font-medium whitespace-nowrap">
                  {translate("agent:telemetryColTokenBurn", {
                    defaultValue: "Token 消耗",
                  })}
                </th>
              </tr>
            </thead>
            <tbody className="divide-y divide-border/40">
              {slices.map((slice) => {
                const isMemorySkipped = slice.reused_memory || slice.status === "skipped_memory";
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
                          <span aria-hidden="true" className="size-1.5 rounded-full bg-success" />
                          {translate("agent:telemetrySliceSkippedMemory", {
                            defaultValue: "记忆复用跳过",
                          })}
                        </span>
                      ) : isScopeSkipped ? (
                        <span className="inline-flex items-center gap-1.5 font-medium text-primary">
                          <span aria-hidden="true" className="size-1.5 rounded-full bg-primary" />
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
  );
}
