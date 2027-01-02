import { useTranslation } from "react-i18next";
import { AlertTriangle, Loader2, RefreshCw } from "lucide-react";
import { Button } from "@/components/ui/button";
import { ThemedSelect } from "@/components/ui/ThemedSelect";
import type { BenchmarkComparisonResponse } from "@/shared/api/observabilityLab";
import { cn } from "@/shared/utils/utils";
import { formatCompactTokens, formatDurationMs, formatPct } from "./formatters";

interface ProjectOption {
  value: string;
  label: string;
}

interface ModelComparisonTabProps {
  projectId: string;
  onProjectIdChange: (value: string) => void;
  projectOptions: ProjectOption[];
  comparison: BenchmarkComparisonResponse | null;
  loadingCompare: boolean;
  compareError: string | null;
  onRefresh: () => void;
}

export function ModelComparisonTab({
  projectId,
  onProjectIdChange,
  projectOptions,
  comparison,
  loadingCompare,
  compareError,
  onRefresh,
}: ModelComparisonTabProps) {
  const { t: translate } = useTranslation();

  return (
    <>
      {/* Filter bar */}
      <div className="flex flex-wrap items-center justify-between gap-3 border-b border-border/60 pb-4">
        <div className="space-y-0.5">
          <h2 className="text-sm font-semibold text-foreground">
            {translate("agent:benchmarkCompareHeading", {
              defaultValue: "历史审计任务横向对比",
            })}
          </h2>
          <p className="text-xs text-muted-foreground">
            {translate("agent:benchmarkCompareDesc", {
              defaultValue:
                "按模型、Prompt 模板、审计档位与引擎模式聚合统计产出、误报拦截率、动态实测率与 Token 成本。",
            })}
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2.5">
          <ThemedSelect
            ariaLabel={translate("agent:benchmarkFilterProject", {
              defaultValue: "按项目筛选",
            })}
            value={projectId}
            onValueChange={onProjectIdChange}
            triggerClassName="h-8 w-52 text-xs font-sans"
            options={projectOptions}
          />
          <Button
            type="button"
            variant="outline"
            size="sm"
            disabled={loadingCompare}
            onClick={onRefresh}
            className="cyber-btn-ghost h-8"
          >
            <RefreshCw
              className={cn("h-3.5 w-3.5 mr-1.5", loadingCompare && "motion-safe:animate-spin")}
            />
            {translate("common:refresh", { defaultValue: "刷新" })}
          </Button>
        </div>
      </div>

      {compareError && (
        <div
          role="alert"
          className="flex items-start gap-2.5 border-l-2 border-destructive bg-surface-sunken/70 px-3.5 py-2.5 text-xs text-destructive"
        >
          <AlertTriangle className="size-4 shrink-0 mt-0.5" />
          <span>{compareError}</span>
        </div>
      )}

      {loadingCompare && !comparison ? (
        <div
          role="status"
          className="flex items-center gap-2 py-10 text-xs text-muted-foreground"
        >
          <Loader2 className="size-4 motion-safe:animate-spin" />
          <span>{translate("common:loading", { defaultValue: "加载中…" })}</span>
        </div>
      ) : !comparison || comparison.groups.length === 0 ? (
        <div className="border-y border-border/60 py-10 text-center space-y-1.5">
          <p className="text-sm font-medium text-foreground">
            {translate("agent:benchmarkCompareEmpty", {
              defaultValue: "暂无可用于 A/B 对比的历史审计任务",
            })}
          </p>
          <p className="text-xs text-muted-foreground">
            {translate("agent:benchmarkCompareEmptyHint", {
              defaultValue: "完成至少一次 Agent 审计任务后，将在此自动汇总各模型与模板指标。",
            })}
          </p>
        </div>
      ) : (
        <div className="space-y-3">
          <div className="flex items-baseline justify-between gap-2 text-xs text-muted-foreground">
            <span className="font-mono tabular-nums">
              {translate("agent:benchmarkTotalTasksAnalyzed", {
                count: comparison.total_tasks_analyzed,
                defaultValue: "已统计 {{count}} 个历史任务",
              })}
            </span>
            <span className="font-mono tabular-nums">
              {translate("agent:benchmarkGroupsCount", {
                count: comparison.groups.length,
                defaultValue: "{{count}} 组配置",
              })}
            </span>
          </div>

          <div className="overflow-x-auto border-y border-border/60">
            <table className="w-full border-collapse text-left text-xs">
              <thead>
                <tr className="border-b border-border/60 text-[11px] font-medium text-muted-foreground">
                  <th scope="col" className="py-2.5 pr-3 font-medium whitespace-nowrap">
                    {translate("agent:benchmarkColModel", { defaultValue: "模型" })}
                  </th>
                  <th scope="col" className="px-3 py-2.5 font-medium whitespace-nowrap">
                    {translate("agent:benchmarkColPrompt", { defaultValue: "Prompt 模板" })}
                  </th>
                  <th scope="col" className="px-3 py-2.5 font-medium whitespace-nowrap">
                    {translate("agent:benchmarkColProfileEngine", {
                      defaultValue: "档位 / 引擎",
                    })}
                  </th>
                  <th scope="col" className="px-3 py-2.5 text-right font-medium whitespace-nowrap">
                    {translate("agent:benchmarkColRuns", { defaultValue: "任务数" })}
                  </th>
                  <th scope="col" className="px-3 py-2.5 text-right font-medium whitespace-nowrap">
                    {translate("agent:benchmarkColActiveFindings", {
                      defaultValue: "有效漏洞",
                    })}
                  </th>
                  <th scope="col" className="px-3 py-2.5 text-right font-medium whitespace-nowrap">
                    {translate("agent:benchmarkColFpRejectRate", {
                      defaultValue: "误报拦截率",
                    })}
                  </th>
                  <th scope="col" className="px-3 py-2.5 text-right font-medium whitespace-nowrap">
                    {translate("agent:benchmarkColDynamicProofRate", {
                      defaultValue: "动态实测率 (A/B)",
                    })}
                  </th>
                  <th scope="col" className="px-3 py-2.5 text-right font-medium whitespace-nowrap">
                    {translate("agent:benchmarkColTotalTokens", {
                      defaultValue: "总 Token",
                    })}
                  </th>
                  <th scope="col" className="px-3 py-2.5 text-right font-medium whitespace-nowrap">
                    {translate("agent:benchmarkColTokensPerFinding", {
                      defaultValue: "Token/漏洞",
                    })}
                  </th>
                  <th scope="col" className="px-3 py-2.5 text-right font-medium whitespace-nowrap">
                    {translate("agent:benchmarkColAvgDuration", {
                      defaultValue: "平均耗时",
                    })}
                  </th>
                  <th scope="col" className="py-2.5 pl-3 text-right font-medium whitespace-nowrap">
                    {translate("agent:benchmarkColMemorySkipped", {
                      defaultValue: "记忆跳过切片",
                    })}
                  </th>
                </tr>
              </thead>
              <tbody className="divide-y divide-border/40">
                {comparison.groups.map((group, idx) => (
                  <tr
                    key={`${group.model}-${group.prompt_template_name}-${group.audit_profile}-${group.engine_mode}-${idx}`}
                    className="transition-colors hover:bg-surface-hover/40"
                  >
                    <td className="py-2.5 pr-3 font-mono font-medium text-foreground whitespace-nowrap">
                      {group.model || "—"}
                    </td>
                    <td className="px-3 py-2.5 text-foreground whitespace-nowrap">
                      {group.prompt_template_name || "default"}
                    </td>
                    <td className="px-3 py-2.5 font-mono text-[11px] text-muted-foreground whitespace-nowrap">
                      {group.audit_profile || "—"} / {group.engine_mode || "—"}
                    </td>
                    <td className="px-3 py-2.5 text-right font-mono tabular-nums text-muted-foreground whitespace-nowrap">
                      {group.completed_count}/{group.runs_count}
                    </td>
                    <td className="px-3 py-2.5 text-right font-mono font-semibold tabular-nums text-foreground">
                      {group.active_findings}
                    </td>
                    <td className="px-3 py-2.5 text-right font-mono tabular-nums text-muted-foreground whitespace-nowrap">
                      {formatPct(group.fp_reject_rate)}
                    </td>
                    <td
                      className={cn(
                        "px-3 py-2.5 text-right font-mono tabular-nums whitespace-nowrap",
                        group.dynamic_proof_rate > 0
                          ? "font-medium text-success"
                          : "text-muted-foreground",
                      )}
                    >
                      {formatPct(group.dynamic_proof_rate)}
                    </td>
                    <td className="px-3 py-2.5 text-right font-mono tabular-nums text-foreground whitespace-nowrap">
                      {formatCompactTokens(group.total_tokens)}
                    </td>
                    <td className="px-3 py-2.5 text-right font-mono tabular-nums text-foreground whitespace-nowrap">
                      {formatCompactTokens(group.tokens_per_finding)}
                    </td>
                    <td className="px-3 py-2.5 text-right font-mono tabular-nums text-muted-foreground whitespace-nowrap">
                      {formatDurationMs(group.avg_duration_ms)}
                    </td>
                    <td
                      className={cn(
                        "py-2.5 pl-3 text-right font-mono tabular-nums whitespace-nowrap",
                        group.memory_skipped_slices > 0
                          ? "font-medium text-primary"
                          : "text-muted-foreground",
                      )}
                    >
                      {group.memory_skipped_slices}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </>
  );
}
