import { AlertTriangle } from "lucide-react";
import { useTranslation } from "react-i18next";
import type { TaskTelemetryHeatmap } from "@/shared/api/observabilityLab";
import { cn } from "@/shared/utils/utils";
import { formatDurationMs } from "./formatters";

export interface SlowToolsTableProps {
  slowTools: TaskTelemetryHeatmap["slow_tools"];
}

export function SlowToolsTable({ slowTools }: SlowToolsTableProps) {
  const { t: translate } = useTranslation();

  return (
    <div className="space-y-2">
      <div className="flex items-baseline justify-between gap-2">
        <h4 className="text-xs font-semibold uppercase tracking-wider text-foreground">
          {translate("agent:telemetrySlowToolsTitle", {
            defaultValue: "慢工具与超时诊断",
          })}
        </h4>
        <span className="font-mono text-[11px] tabular-nums text-muted-foreground">
          {slowTools.length}
        </span>
      </div>

      {slowTools.length === 0 ? (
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
                <th scope="col" className="px-3 py-2 text-right font-medium whitespace-nowrap">
                  {translate("agent:telemetryColCalls", { defaultValue: "调用次数" })}
                </th>
                <th scope="col" className="px-3 py-2 text-right font-medium whitespace-nowrap">
                  {translate("agent:telemetryColAvgMs", { defaultValue: "均值" })}
                </th>
                <th scope="col" className="px-3 py-2 text-right font-medium whitespace-nowrap">
                  {translate("agent:telemetryColP95Ms", { defaultValue: "P95" })}
                </th>
                <th scope="col" className="px-3 py-2 text-right font-medium whitespace-nowrap">
                  {translate("agent:telemetryColMaxMs", { defaultValue: "峰值" })}
                </th>
                <th scope="col" className="px-3 py-2 text-right font-medium whitespace-nowrap">
                  {translate("agent:telemetryColTimeouts", { defaultValue: "超时" })}
                </th>
                <th scope="col" className="py-2 pl-3 text-right font-medium whitespace-nowrap">
                  {translate("agent:telemetryColErrors", { defaultValue: "错误" })}
                </th>
              </tr>
            </thead>
            <tbody className="divide-y divide-border/40">
              {slowTools.map((tool) => {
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
  );
}
