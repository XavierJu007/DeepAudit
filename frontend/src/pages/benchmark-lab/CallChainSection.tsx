import { useCallback, useMemo } from "react";
import { useTranslation } from "react-i18next";
import type { OfflineBenchmarkRun } from "@/shared/api/observabilityLab";
import { cn } from "@/shared/utils/utils";
import {
  displayLanguageName,
  formatDurationMs,
  formatPct,
  formatTimestamp,
  ratioToWidth,
  sortLanguagesByPreference,
} from "./formatters";

interface CallChainSectionProps {
  activeRun: OfflineBenchmarkRun;
  runs: OfflineBenchmarkRun[];
  onSelectRun: (runId: string) => void;
}

export function CallChainSection({ activeRun, runs, onSelectRun }: CallChainSectionProps) {
  const { t: translate } = useTranslation();

  const sortedLanguages = useMemo(
    () => sortLanguagesByPreference(activeRun.call_chain?.per_language),
    [activeRun],
  );

  const smokeLabel = useCallback(
    (idOrName: string, fallbackName?: string): string => {
      const norm = idOrName.trim().toLowerCase();
      if (norm.includes("biz") || norm.includes("business") || norm.includes("idor")) {
        return translate("agent:benchmarkSmokeBizLogic", { defaultValue: "业务逻辑 / IDOR" });
      }
      if (norm.includes("sca") || norm.includes("reachable")) {
        return translate("agent:benchmarkSmokeReachableSca", { defaultValue: "可达依赖 SCA" });
      }
      if (norm.includes("cross") || norm.includes("rpc") || norm.includes("service")) {
        return translate("agent:benchmarkSmokeCrossService", { defaultValue: "跨服务调用桥" });
      }
      if (norm.includes("poison") || norm.includes("prompt")) {
        return translate("agent:benchmarkSmokeAntiPoisoning", { defaultValue: "防提示词投毒" });
      }
      return fallbackName || idOrName;
    },
    [translate],
  );

  return (
    <>
      <dl className="grid grid-cols-2 divide-y divide-border/50 border-y border-border/60 sm:grid-cols-4 sm:divide-x sm:divide-y-0">
        <div className="py-3.5 sm:pr-4">
          <dt className="text-[11px] text-muted-foreground">
            {translate("agent:benchmarkKpiRecall", { defaultValue: "召回率 (Recall)" })}
          </dt>
          <dd
            className={cn(
              "mt-1 font-mono text-2xl font-semibold tabular-nums",
              activeRun.call_chain.recall >= 0.9 ? "text-success" : "text-warning",
            )}
          >
            {formatPct(activeRun.call_chain.recall)}
          </dd>
          <p className="mt-0.5 font-mono text-[11px] tabular-nums text-muted-foreground">
            TP {activeRun.call_chain.tp} / FN {activeRun.call_chain.fn}
          </p>
        </div>

        <div className="py-3.5 sm:px-4">
          <dt className="text-[11px] text-muted-foreground">
            {translate("agent:benchmarkKpiPrecision", {
              defaultValue: "精确率 (Precision)",
            })}
          </dt>
          <dd
            className={cn(
              "mt-1 font-mono text-2xl font-semibold tabular-nums",
              activeRun.call_chain.precision >= 0.9 ? "text-success" : "text-warning",
            )}
          >
            {formatPct(activeRun.call_chain.precision)}
          </dd>
          <p className="mt-0.5 font-mono text-[11px] tabular-nums text-muted-foreground">
            FP {activeRun.call_chain.fp}
          </p>
        </div>

        <div className="py-3.5 sm:px-4">
          <dt className="text-[11px] text-muted-foreground">
            {translate("agent:benchmarkKpiGuard", {
              defaultValue: "守卫识别率 (Guard)",
            })}
          </dt>
          <dd
            className={cn(
              "mt-1 font-mono text-2xl font-semibold tabular-nums",
              activeRun.call_chain.guard_precision >= 0.9 ? "text-primary" : "text-warning",
            )}
          >
            {formatPct(activeRun.call_chain.guard_precision)}
          </dd>
          <p className="mt-0.5 font-mono text-[11px] tabular-nums text-muted-foreground">
            TN {activeRun.call_chain.tn} / FP {activeRun.call_chain.fp}
          </p>
        </div>

        <div className="py-3.5 sm:pl-4">
          <dt className="text-[11px] text-muted-foreground">
            {translate("agent:benchmarkKpiSuiteStatus", {
              defaultValue: "套件状态与耗时",
            })}
          </dt>
          <dd className="mt-1 flex items-center gap-2 font-mono text-lg font-semibold">
            <span
              aria-hidden="true"
              className={cn(
                "size-2 shrink-0 rounded-full",
                activeRun.summary.all_passed ? "bg-success" : "bg-severity-critical",
              )}
            />
            <span
              className={activeRun.summary.all_passed ? "text-success" : "text-severity-critical"}
            >
              {activeRun.summary.all_passed
                ? translate("agent:benchmarkStatusPass", { defaultValue: "PASS" })
                : translate("agent:benchmarkStatusFail", { defaultValue: "FAIL" })}
            </span>
          </dd>
          <p className="mt-0.5 font-mono text-[11px] tabular-nums text-muted-foreground">
            {activeRun.call_chain.total_cases}{" "}
            {translate("agent:benchmarkCasesUnit", { defaultValue: "用例" })} ·{" "}
            {formatDurationMs(activeRun.duration_ms)}
          </p>
        </div>
      </dl>

      {/* Per-Language Recall / Precision / Guard Horizontal Bars */}
      <section className="space-y-3">
        <div className="flex flex-wrap items-baseline justify-between gap-2">
          <h3 className="text-sm font-semibold text-foreground">
            {translate("agent:benchmarkPerLanguageTitle", {
              defaultValue: "分语言召回 / 精确 / 守卫准确率",
            })}
          </h3>
          <span className="font-mono text-[11px] text-muted-foreground">
            {formatTimestamp(activeRun.created_at)}
          </span>
        </div>

        <ul className="divide-y divide-border/50 border-y border-border/60">
          {sortedLanguages.map(([lang, stats]) => (
            <li
              key={lang}
              data-benchmark-lang={lang.toLowerCase()}
              className="py-3 space-y-2"
            >
              <div className="flex flex-wrap items-baseline justify-between gap-2">
                <span className="font-mono text-xs font-semibold text-foreground">
                  {displayLanguageName(lang)}
                </span>
                <span className="font-mono text-[11px] tabular-nums text-muted-foreground">
                  TP {stats.tp} · TN {stats.tn} · FP {stats.fp} · FN {stats.fn}
                </span>
              </div>

              <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
                <div className="space-y-1">
                  <div className="flex items-baseline justify-between text-[11px]">
                    <span className="text-muted-foreground">
                      {translate("agent:benchmarkMetricRecall", { defaultValue: "Recall" })}
                    </span>
                    <span className="font-mono tabular-nums text-foreground">
                      {formatPct(stats.recall)}
                    </span>
                  </div>
                  <div className="h-1.5 w-full overflow-hidden bg-border/40">
                    <div
                      className="h-full bg-primary/80"
                      style={{ width: `${ratioToWidth(stats.recall)}%` }}
                    />
                  </div>
                </div>

                <div className="space-y-1">
                  <div className="flex items-baseline justify-between text-[11px]">
                    <span className="text-muted-foreground">
                      {translate("agent:benchmarkMetricPrecision", {
                        defaultValue: "Precision",
                      })}
                    </span>
                    <span className="font-mono tabular-nums text-foreground">
                      {formatPct(stats.precision)}
                    </span>
                  </div>
                  <div className="h-1.5 w-full overflow-hidden bg-border/40">
                    <div
                      className="h-full bg-success/85"
                      style={{ width: `${ratioToWidth(stats.precision)}%` }}
                    />
                  </div>
                </div>

                <div className="space-y-1">
                  <div className="flex items-baseline justify-between text-[11px]">
                    <span className="text-muted-foreground">
                      {translate("agent:benchmarkMetricGuard", { defaultValue: "Guard" })}
                    </span>
                    <span className="font-mono tabular-nums text-foreground">
                      {formatPct(stats.guard_precision)}
                    </span>
                  </div>
                  <div className="h-1.5 w-full overflow-hidden bg-border/40">
                    <div
                      className="h-full bg-chart-2/85"
                      style={{ width: `${ratioToWidth(stats.guard_precision)}%` }}
                    />
                  </div>
                </div>
              </div>
            </li>
          ))}
        </ul>
      </section>

      {/* Smoke Assertions Strip */}
      {Array.isArray(activeRun.smoke_checks) && activeRun.smoke_checks.length > 0 && (
        <section className="space-y-2.5">
          <h3 className="text-sm font-semibold text-foreground">
            {translate("agent:benchmarkSmokeChecksTitle", {
              defaultValue: "专项防御与分析冒烟校验",
            })}
          </h3>
          <div className="grid grid-cols-1 divide-y divide-border/50 border-y border-border/60 sm:grid-cols-2 lg:grid-cols-4 sm:divide-x sm:divide-y-0">
            {activeRun.smoke_checks.map((check) => (
              <div
                key={check.id || check.name}
                data-smoke-check={check.id || check.name}
                data-smoke-passed={check.passed ? "true" : "false"}
                className="py-3 sm:px-4 sm:first:pl-0 sm:last:pr-0 space-y-1"
              >
                <div className="flex items-center justify-between gap-2">
                  <span className="text-xs font-medium text-foreground truncate">
                    {smokeLabel(check.id || check.name, check.name)}
                  </span>
                  <span
                    className={cn(
                      "inline-flex shrink-0 items-center gap-1.5 font-mono text-[11px] font-semibold",
                      check.passed ? "text-success" : "text-severity-critical",
                    )}
                  >
                    <span
                      aria-hidden="true"
                      className={cn(
                        "size-1.5 rounded-full",
                        check.passed ? "bg-success" : "bg-severity-critical",
                      )}
                    />
                    {check.passed
                      ? translate("agent:benchmarkStatusPass", { defaultValue: "PASS" })
                      : translate("agent:benchmarkStatusFail", { defaultValue: "FAIL" })}
                  </span>
                </div>
                {check.detail && (
                  <p className="text-[11px] text-muted-foreground line-clamp-2 break-words">
                    {check.detail}
                  </p>
                )}
                {typeof check.duration_ms === "number" && (
                  <p className="font-mono text-[10px] tabular-nums text-muted-foreground">
                    {formatDurationMs(check.duration_ms)}
                  </p>
                )}
              </div>
            ))}
          </div>
        </section>
      )}

      {/* Recent Run Trend Table */}
      <section className="space-y-2.5">
        <div className="flex items-baseline justify-between gap-2">
          <h3 className="text-sm font-semibold text-foreground">
            {translate("agent:benchmarkHistoryTitle", {
              defaultValue: "近期离线评测趋势",
            })}
          </h3>
          <span className="font-mono text-xs tabular-nums text-muted-foreground">
            {runs.length}
          </span>
        </div>

        <div className="overflow-x-auto border-y border-border/60">
          <table className="w-full border-collapse text-left text-xs">
            <thead>
              <tr className="border-b border-border/60 text-[11px] font-medium text-muted-foreground">
                <th scope="col" className="py-2 pr-3 font-medium whitespace-nowrap">
                  {translate("agent:benchmarkColRunTime", { defaultValue: "运行时间" })}
                </th>
                <th scope="col" className="px-3 py-2 font-medium whitespace-nowrap">
                  {translate("agent:benchmarkColStatus", { defaultValue: "状态" })}
                </th>
                <th scope="col" className="px-3 py-2 text-right font-medium whitespace-nowrap">
                  {translate("agent:benchmarkColCases", { defaultValue: "用例数" })}
                </th>
                <th scope="col" className="px-3 py-2 text-right font-medium whitespace-nowrap">
                  {translate("agent:benchmarkMetricRecall", { defaultValue: "Recall" })}
                </th>
                <th scope="col" className="px-3 py-2 text-right font-medium whitespace-nowrap">
                  {translate("agent:benchmarkMetricPrecision", {
                    defaultValue: "Precision",
                  })}
                </th>
                <th scope="col" className="px-3 py-2 text-right font-medium whitespace-nowrap">
                  {translate("agent:benchmarkMetricGuard", { defaultValue: "Guard" })}
                </th>
                <th scope="col" className="px-3 py-2 text-right font-medium whitespace-nowrap">
                  {translate("agent:benchmarkColSmoke", { defaultValue: "冒烟通过" })}
                </th>
                <th scope="col" className="py-2 pl-3 text-right font-medium whitespace-nowrap">
                  {translate("agent:benchmarkColRuntime", { defaultValue: "耗时" })}
                </th>
              </tr>
            </thead>
            <tbody className="divide-y divide-border/40">
              {runs.map((run) => {
                const smokeTotal = run.summary?.smoke_total ?? run.smoke_checks?.length ?? 0;
                const smokePassed =
                  run.summary?.smoke_passed ??
                  (run.smoke_checks ?? []).filter((s) => s.passed).length;
                const runPassed = run.summary?.all_passed ?? run.status === "passed";
                const isSelected = activeRun.run_id === run.run_id;
                return (
                  <tr
                    key={run.run_id}
                    onClick={() => onSelectRun(run.run_id)}
                    className={cn(
                      "cursor-pointer transition-colors hover:bg-surface-hover/40",
                      isSelected && "bg-surface-selected/50",
                    )}
                  >
                    <td
                      className={cn(
                        "py-2.5 pr-3 font-mono text-[11px] text-foreground whitespace-nowrap",
                        isSelected && "border-l-2 border-primary pl-2.5",
                      )}
                    >
                      {formatTimestamp(run.created_at)}
                    </td>
                    <td className="px-3 py-2.5 whitespace-nowrap font-mono text-[11px]">
                      <span
                        className={cn(
                          "inline-flex items-center gap-1.5 font-semibold",
                          runPassed ? "text-success" : "text-severity-critical",
                        )}
                      >
                        <span
                          aria-hidden="true"
                          className={cn(
                            "size-1.5 rounded-full",
                            runPassed ? "bg-success" : "bg-severity-critical",
                          )}
                        />
                        {runPassed
                          ? translate("agent:benchmarkStatusPass", {
                              defaultValue: "PASS",
                            })
                          : translate("agent:benchmarkStatusFail", {
                              defaultValue: "FAIL",
                            })}
                      </span>
                    </td>
                    <td className="px-3 py-2.5 text-right font-mono tabular-nums text-muted-foreground">
                      {run.call_chain.total_cases}
                    </td>
                    <td className="px-3 py-2.5 text-right font-mono tabular-nums text-foreground">
                      {formatPct(run.call_chain.recall)}
                    </td>
                    <td className="px-3 py-2.5 text-right font-mono tabular-nums text-foreground">
                      {formatPct(run.call_chain.precision)}
                    </td>
                    <td className="px-3 py-2.5 text-right font-mono tabular-nums text-foreground">
                      {formatPct(run.call_chain.guard_precision)}
                    </td>
                    <td className="px-3 py-2.5 text-right font-mono tabular-nums text-muted-foreground">
                      {smokePassed}/{smokeTotal}
                    </td>
                    <td className="py-2.5 pl-3 text-right font-mono tabular-nums text-muted-foreground whitespace-nowrap">
                      {formatDurationMs(run.duration_ms)}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </section>
    </>
  );
}
