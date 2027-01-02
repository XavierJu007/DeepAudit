import { ArrowUpRight } from "lucide-react";
import { Fragment } from "react";
import { useTranslation } from "react-i18next";
import type { ProjectCodeStats, ProjectCodeStatsLanguage } from "@/shared/api/projects";
import { cn } from "@/shared/utils/utils";
import type { QualityPerfBaselineSummary } from "./baselineSelectors";

interface BaselineMetricChip {
  key: string;
  label: string;
  toneClass: string;
  dotClass?: string;
}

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
  qualityPerfMetrics?: QualityPerfBaselineSummary | null;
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
  qualityPerfMetrics = null,
}: BaselineSummarySectionProps) {
  const { t: translate } = useTranslation();

  const perfItems: BaselineMetricChip[] = [];
  if (qualityPerfMetrics?.hasPerformanceData) {
    if (qualityPerfMetrics.nPlusOneCount > 0) {
      perfItems.push({
        key: "n_plus_one",
        label: translate("agent:hotspotNPlusOne", {
          value: qualityPerfMetrics.nPlusOneCount,
          defaultValue: "N+1 {{value}}",
        }),
        toneClass: "text-severity-high",
        dotClass: "bg-severity-high",
      });
    }
    if (qualityPerfMetrics.blockingAsyncCount > 0) {
      perfItems.push({
        key: "blocking_async",
        label: translate("agent:hotspotBlockingAsync", {
          value: qualityPerfMetrics.blockingAsyncCount,
          defaultValue: "异步阻塞 {{value}}",
        }),
        toneClass: "text-severity-high",
        dotClass: "bg-severity-high",
      });
    }
    if (qualityPerfMetrics.sqlOrmCount > 0) {
      perfItems.push({
        key: "sql_orm",
        label: translate("agent:stageBaselineMetricSqlOrm", {
          value: qualityPerfMetrics.sqlOrmCount,
          defaultValue: "SQL/ORM {{value}}",
        }),
        toneClass: "text-severity-medium",
        dotClass: "bg-severity-medium",
      });
    }
    if (qualityPerfMetrics.redosCount > 0) {
      perfItems.push({
        key: "redos",
        label: translate("agent:hotspotRedos", {
          value: qualityPerfMetrics.redosCount,
          defaultValue: "ReDoS {{value}}",
        }),
        toneClass: "text-muted-foreground",
        dotClass: "bg-severity-medium",
      });
    }
    if (qualityPerfMetrics.quadraticCount > 0) {
      perfItems.push({
        key: "quadratic",
        label: translate("agent:hotspotQuadratic", {
          value: qualityPerfMetrics.quadraticCount,
          defaultValue: "O(N²) {{value}}",
        }),
        toneClass: "text-muted-foreground",
        dotClass: "bg-severity-low",
      });
    }
    if (perfItems.length === 0) {
      if (qualityPerfMetrics.performanceTotal > 0) {
        perfItems.push({
          key: "perf_total",
          label: translate("agent:hotspotTotalFindings", {
            value: qualityPerfMetrics.performanceTotal,
            defaultValue: "{{value}} 项热点",
          }),
          toneClass: "text-foreground",
        });
      } else if (qualityPerfMetrics.performanceHotspotFiles > 0) {
        perfItems.push({
          key: "perf_files",
          label: translate("agent:stageBaselineHotspotFiles", {
            value: qualityPerfMetrics.performanceHotspotFiles,
            defaultValue: "{{value}} 个热点文件",
          }),
          toneClass: "text-muted-foreground",
        });
      }
    }
  }

  const qualityItems: BaselineMetricChip[] = [];
  if (qualityPerfMetrics?.hasQualityData) {
    if (qualityPerfMetrics.cloneClusterCount > 0) {
      qualityItems.push({
        key: "clones",
        label: translate("agent:hotspotClones", {
          value: qualityPerfMetrics.cloneClusterCount,
          defaultValue: "克隆簇 {{value}}",
        }),
        toneClass: "text-primary",
        dotClass: "bg-primary",
      });
    }
    if (qualityPerfMetrics.circularDependencyCount > 0) {
      qualityItems.push({
        key: "cycles",
        label: translate("agent:hotspotCycles", {
          value: qualityPerfMetrics.circularDependencyCount,
          defaultValue: "循环依赖 {{value}}",
        }),
        toneClass: "text-severity-high",
        dotClass: "bg-severity-high",
      });
    }
    if (qualityPerfMetrics.architectureSmellCount > 0) {
      qualityItems.push({
        key: "architecture_smells",
        label: translate("agent:stageBaselineMetricArchSmells", {
          value: qualityPerfMetrics.architectureSmellCount,
          defaultValue: "架构异味 {{value}}",
        }),
        toneClass: "text-severity-medium",
        dotClass: "bg-severity-medium",
      });
    }
    if (qualityPerfMetrics.maxCyclomaticComplexity > 0) {
      qualityItems.push({
        key: "max_cc",
        label: translate("agent:hotspotMaxCc", {
          value: qualityPerfMetrics.maxCyclomaticComplexity,
          defaultValue: "最大 CC {{value}}",
        }),
        toneClass: "text-muted-foreground",
      });
    }
    if (qualityPerfMetrics.maxCognitiveComplexity > 0) {
      qualityItems.push({
        key: "max_cog",
        label: translate("agent:hotspotMaxCog", {
          value: qualityPerfMetrics.maxCognitiveComplexity,
          defaultValue: "最大认知 {{value}}",
        }),
        toneClass: "text-muted-foreground",
      });
    }
    if (qualityItems.length === 0) {
      if (qualityPerfMetrics.qualityTotal > 0) {
        qualityItems.push({
          key: "quality_total",
          label: translate("agent:hotspotTotalFindings", {
            value: qualityPerfMetrics.qualityTotal,
            defaultValue: "{{value}} 项热点",
          }),
          toneClass: "text-foreground",
        });
      } else if (qualityPerfMetrics.qualityHotspotFiles > 0) {
        qualityItems.push({
          key: "quality_files",
          label: translate("agent:stageBaselineHotspotFiles", {
            value: qualityPerfMetrics.qualityHotspotFiles,
            defaultValue: "{{value}} 个热点文件",
          }),
          toneClass: "text-muted-foreground",
        });
      }
    }
  }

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
      {/* Quality & Performance baseline hairline strip (hidden on security-only audits) */}
      {(perfItems.length > 0 || qualityItems.length > 0) && (
        <section
          data-quality-perf-strip=""
          aria-label={translate("agent:stageBaselineQualityPerfTitle", {
            defaultValue: "质量与性能基线",
          })}
          className="flex flex-wrap items-center justify-between gap-x-4 gap-y-2 border-b border-border/50 pb-3.5 text-xs"
        >
          {perfItems.length > 0 && (
            <div
              data-qp-group="performance"
              className="flex min-w-0 flex-wrap items-center gap-x-2.5 gap-y-1 font-mono tabular-nums"
            >
              <span className="font-sans font-medium text-muted-foreground">
                {translate("agent:stageBaselinePerfLabel", { defaultValue: "性能" })}
              </span>
              {perfItems.map((item, idx) => (
                <Fragment key={item.key}>
                  {idx > 0 && (
                    <span aria-hidden="true" className="text-border-strong">
                      ·
                    </span>
                  )}
                  <span
                    data-qp-metric={item.key}
                    className={cn(
                      "inline-flex items-center gap-1.5 whitespace-nowrap",
                      item.toneClass,
                    )}
                  >
                    {item.dotClass && (
                      <span
                        aria-hidden="true"
                        className={cn("size-1.5 shrink-0 rounded-full", item.dotClass)}
                      />
                    )}
                    {item.label}
                  </span>
                </Fragment>
              ))}
            </div>
          )}

          {qualityItems.length > 0 && (
            <div
              data-qp-group="quality"
              className="flex min-w-0 flex-wrap items-center gap-x-2.5 gap-y-1 font-mono tabular-nums"
            >
              <span className="font-sans font-medium text-muted-foreground">
                {translate("agent:stageBaselineQualityLabel", { defaultValue: "质量" })}
              </span>
              {qualityItems.map((item, idx) => (
                <Fragment key={item.key}>
                  {idx > 0 && (
                    <span aria-hidden="true" className="text-border-strong">
                      ·
                    </span>
                  )}
                  <span
                    data-qp-metric={item.key}
                    className={cn(
                      "inline-flex items-center gap-1.5 whitespace-nowrap",
                      item.toneClass,
                    )}
                  >
                    {item.dotClass && (
                      <span
                        aria-hidden="true"
                        className={cn("size-1.5 shrink-0 rounded-full", item.dotClass)}
                      />
                    )}
                    {item.label}
                  </span>
                </Fragment>
              ))}
            </div>
          )}
        </section>
      )}
    </>
  );
}
