import { useTranslation } from "react-i18next";
import { ArrowUpRight } from "lucide-react";
import type { ProjectCodeStats, ProjectCodeStatsLanguage } from "@/shared/api/projects";
import { cn } from "@/shared/utils/utils";

export interface BaselineSummarySectionProps {
  isBaselineRunning: boolean;
  filesScanned: number;
  sandboxLabel: string;
  stackTags: string[];
  onJumpSignals?: () => void;
  entrypointsTotal: number;
  entrypointDirCount: number;
  dangerousOpsTotal: number;
  dangerousOpCategories: number;
  totalSignalHits: number;
  signalRulesCount: number;
  multiHopChainsCount: number;
  codeStats: ProjectCodeStats | null;
  topCodeLanguages: ProjectCodeStatsLanguage[];
}

export function BaselineSummarySection({
  isBaselineRunning,
  filesScanned,
  sandboxLabel,
  stackTags,
  onJumpSignals,
  entrypointsTotal,
  entrypointDirCount,
  dangerousOpsTotal,
  dangerousOpCategories,
  totalSignalHits,
  signalRulesCount,
  multiHopChainsCount,
  codeStats,
  topCodeLanguages,
}: BaselineSummarySectionProps) {
  const { t: translate } = useTranslation();

  return (
    <>
      {/* Clean single-line baseline status header */}
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-border/50 pb-3 text-xs text-muted-foreground">
        <div className="flex flex-wrap items-center gap-x-2.5 gap-y-1">
          <span className="inline-flex items-center gap-1.5 font-medium text-foreground">
            <span
              aria-hidden="true"
              className={cn(
                "size-1.5 rounded-full",
                isBaselineRunning ? "bg-primary motion-safe:animate-pulse" : "bg-success",
              )}
            />
            {isBaselineRunning
              ? translate("agent:stageBaselineStatusRunning", { defaultValue: "进行中" })
              : translate("agent:stageBaselineStatusDone", { defaultValue: "已完成" })}
          </span>
          <span aria-hidden="true" className="text-border-strong">·</span>
          <span className="font-mono tabular-nums text-foreground/90">
            {translate("agent:stageBaselineFilesScanned", {
              count: filesScanned,
              defaultValue: "扫了 {{count}} 个文件",
            })}
          </span>
          <span aria-hidden="true" className="text-border-strong">·</span>
          <span>{sandboxLabel}</span>
          {stackTags.length > 0 && (
            <>
              <span aria-hidden="true" className="text-border-strong">·</span>
              <span className="font-mono text-muted-foreground">{stackTags.join(" / ")}</span>
            </>
          )}
        </div>

        {onJumpSignals && (
          <button
            type="button"
            onClick={onJumpSignals}
            className="inline-flex items-center gap-1 text-xs font-medium text-primary transition-colors hover:underline"
          >
            <span>{translate("agent:stageBaselineViewAllSignals", { defaultValue: "查看全部线索" })}</span>
            <ArrowUpRight className="size-3.5" />
          </button>
        )}
      </div>

      {/* 3 Editorial KPI Numbers */}
      <dl className="grid grid-cols-1 divide-y divide-border/50 border-b border-border/50 sm:grid-cols-3 sm:divide-x sm:divide-y-0">
        <div className="py-4 sm:py-5 sm:pr-6">
          <dt className="text-xs font-medium text-muted-foreground">
            {translate("agent:stageBaselineKpiEntrypoints", { defaultValue: "入口" })}
          </dt>
          <dd className="mt-1.5 font-mono text-3xl font-semibold tracking-tight tabular-nums text-foreground">
            {entrypointsTotal.toLocaleString()}
          </dd>
          <p className="mt-1 font-mono text-xs tabular-nums text-muted-foreground">
            {translate("agent:stageBaselineKpiEntryDirs", {
              count: entrypointDirCount,
              defaultValue: "{{count}} 个目录",
            })}
          </p>
        </div>

        <div className="py-4 sm:px-6 sm:py-5">
          <dt className="text-xs font-medium text-muted-foreground">
            {translate("agent:stageBaselineKpiDangerousOps", { defaultValue: "危险操作" })}
          </dt>
          <dd className="mt-1.5 font-mono text-3xl font-semibold tracking-tight tabular-nums text-foreground">
            {dangerousOpsTotal.toLocaleString()}
          </dd>
          <p className="mt-1 font-mono text-xs tabular-nums text-muted-foreground">
            {translate("agent:stageBaselineKpiOpCategories", {
              count: dangerousOpCategories,
              defaultValue: "{{count}} 类风险原语",
            })}
          </p>
        </div>

        <div className="py-4 sm:py-5 sm:pl-6">
          <dt className="text-xs font-medium text-muted-foreground">
            {translate("agent:stageBaselineKpiSignals", { defaultValue: "扫描线索" })}
          </dt>
          <dd className="mt-1.5 font-mono text-3xl font-semibold tracking-tight tabular-nums text-foreground">
            {totalSignalHits.toLocaleString()}
          </dd>
          <p className="mt-1 font-mono text-xs tabular-nums text-muted-foreground">
            {translate("agent:stageBaselineKpiRules", {
              count: signalRulesCount,
              defaultValue: "{{count}} 条规则",
            })}
            {multiHopChainsCount > 0 && (
              <>
                {" · "}
                <span className="text-primary">
                  {translate("agent:stageBaselineKpiMultiHop", {
                    count: multiHopChainsCount,
                    defaultValue: "{{count}} 条多跳链",
                  })}
                </span>
              </>
            )}
          </p>
        </div>
      </dl>

      {/* Code Volume hairline strip (omitted when unavailable/absent) */}
      {codeStats && (
        <section
          data-code-stats-strip=""
          aria-label={translate("agent:stageBaselineCodeStatsTitle")}
          className="flex flex-wrap items-center justify-between gap-x-4 gap-y-2 border-b border-border/50 pb-3.5 text-xs"
        >
          <div className="flex min-w-0 flex-wrap items-center gap-x-2.5 gap-y-1 font-mono tabular-nums">
            <span className="font-sans font-medium text-muted-foreground">
              {translate("agent:stageBaselineCodeStatsTitle")}
            </span>
            <span className="font-semibold text-foreground">
              {translate("agent:stageBaselineCodeStatsTotal", {
                total: (codeStats.total_lines ?? 0).toLocaleString(),
              })}
            </span>
            <span aria-hidden="true" className="text-border-strong">·</span>
            <span className="inline-flex items-center gap-1.5 text-severity-low">
              <span aria-hidden="true" className="size-1.5 rounded-full bg-severity-low" />
              {translate("agent:stageBaselineCodeStatsFrontend", {
                value: (codeStats.frontend_lines ?? 0).toLocaleString(),
              })}
            </span>
            <span aria-hidden="true" className="text-border-strong">·</span>
            <span className="inline-flex items-center gap-1.5 text-primary">
              <span aria-hidden="true" className="size-1.5 rounded-full bg-primary" />
              {translate("agent:stageBaselineCodeStatsBackend", {
                value: (codeStats.backend_lines ?? 0).toLocaleString(),
              })}
            </span>
            {typeof codeStats.total_files === "number" && (
              <>
                <span aria-hidden="true" className="text-border-strong">·</span>
                <span className="text-muted-foreground">
                  {translate("agent:stageBaselineCodeStatsFiles", {
                    value: codeStats.total_files.toLocaleString(),
                  })}
                </span>
              </>
            )}
          </div>
          {topCodeLanguages.length > 0 && (
            <div className="flex min-w-0 flex-wrap items-center gap-x-2.5 gap-y-1 font-mono text-[11px] tabular-nums text-muted-foreground">
              {topCodeLanguages.map((item) => (
                <span key={item.language} className="whitespace-nowrap">
                  <span className="text-foreground/90">{item.language}</span>{" "}
                  {item.percentage.toFixed(1)}%
                </span>
              ))}
            </div>
          )}
        </section>
      )}
    </>
  );
}
