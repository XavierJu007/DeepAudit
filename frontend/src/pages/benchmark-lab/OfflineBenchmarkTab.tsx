import { useTranslation } from "react-i18next";
import { AlertTriangle, Loader2, Play, RefreshCw } from "lucide-react";
import { Button } from "@/components/ui/button";
import type { BenchmarkSuite, OfflineBenchmarkRun } from "@/shared/api/observabilityLab";
import { cn } from "@/shared/utils/utils";
import { CallChainSection } from "./CallChainSection";
import type { BenchmarkRunWithV31 } from "./types";
import { V14CorpusSection } from "./V14CorpusSection";
import { V26AdversarialSection } from "./V26AdversarialSection";
import { V31FrontierSection } from "./V31FrontierSection";

interface OfflineBenchmarkTabProps {
  selectedSuite: BenchmarkSuite;
  onSelectSuite: (suite: BenchmarkSuite) => void;
  runs: OfflineBenchmarkRun[];
  activeRun: OfflineBenchmarkRun | null;
  onSelectRun: (runId: string) => void;
  loadingRuns: boolean;
  runsError: string | null;
  runningBenchmark: boolean;
  onRefresh: () => void;
  onRunBenchmark: () => void;
  v26FailedExpanded: boolean;
  onToggleV26FailedExpanded: () => void;
}

export function OfflineBenchmarkTab({
  selectedSuite,
  onSelectSuite,
  runs,
  activeRun,
  onSelectRun,
  loadingRuns,
  runsError,
  runningBenchmark,
  onRefresh,
  onRunBenchmark,
  v26FailedExpanded,
  onToggleV26FailedExpanded,
}: OfflineBenchmarkTabProps) {
  const { t: translate } = useTranslation();
  const v31Frontier = (activeRun as BenchmarkRunWithV31 | null)?.v31_frontier ?? null;

  return (
    <>
      {/* Action strip */}
      <div className="flex flex-wrap items-center justify-between gap-3 border-b border-border/60 pb-4">
        <div className="space-y-0.5">
          <h2 className="text-sm font-semibold text-foreground">
            {translate("agent:benchmarkOfflineHeading", {
              defaultValue: "多语言调用链与核心防御回归套件",
            })}
          </h2>
          <p className="text-xs text-muted-foreground">
            {translate("agent:benchmarkOfflineDesc", {
              defaultValue:
                "一键执行 25 例 Go/Java/PHP/Python/TypeScript 确定性污点链路基准与业务逻辑、SCA、跨服务、防投毒冒烟校验。",
            })}
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <Button
            type="button"
            variant="outline"
            size="sm"
            disabled={loadingRuns || runningBenchmark}
            onClick={onRefresh}
            className="cyber-btn-ghost h-8"
          >
            <RefreshCw
              className={cn("h-3.5 w-3.5 mr-1.5", loadingRuns && "motion-safe:animate-spin")}
            />
            {translate("common:refresh", { defaultValue: "刷新" })}
          </Button>
          <Button
            type="button"
            size="sm"
            disabled={runningBenchmark}
            onClick={onRunBenchmark}
            className="h-8 border border-primary/60 bg-primary/15 text-primary hover:bg-primary/25 font-mono text-xs"
          >
            {runningBenchmark ? (
              <Loader2 className="h-3.5 w-3.5 mr-1.5 motion-safe:animate-spin" />
            ) : (
              <Play className="h-3.5 w-3.5 mr-1.5" />
            )}
            {runningBenchmark
              ? translate("agent:benchmarkRunningOffline", { defaultValue: "评测运行中…" })
              : selectedSuite === "v14_cve_corpus"
                ? translate("agent:benchmarkRunV14Btn")
                : selectedSuite === "all"
                  ? translate("agent:benchmarkRunAllBtn")
                  : translate("agent:benchmarkRunOfflineBtn", { defaultValue: "运行基准评测" })}
          </Button>
        </div>
      </div>

      {/* Suite switcher (offline / v14_cve_corpus / all) */}
      <div
        role="group"
        aria-label={translate("agent:benchmarkV14Title")}
        className="flex flex-wrap items-center gap-x-5 gap-y-2 border-b border-border/50 text-xs"
      >
        {(
          [
            { key: "offline" as const, label: translate("agent:benchmarkSuiteOffline") },
            { key: "v14_cve_corpus" as const, label: translate("agent:benchmarkSuiteV14") },
            { key: "all" as const, label: translate("agent:benchmarkSuiteAll") },
          ]
        ).map((item) => {
          const active = selectedSuite === item.key;
          return (
            <button
              key={item.key}
              type="button"
              aria-pressed={active}
              onClick={() => onSelectSuite(item.key)}
              className={cn(
                "-mb-px border-b-2 pb-2 font-medium transition-colors",
                active
                  ? "border-primary text-foreground"
                  : "border-transparent text-muted-foreground hover:text-foreground",
              )}
            >
              {item.label}
            </button>
          );
        })}
      </div>

      {runsError && (
        <div
          role="alert"
          className="flex items-start gap-2.5 border-l-2 border-destructive bg-surface-sunken/70 px-3.5 py-2.5 text-xs text-destructive"
        >
          <AlertTriangle className="size-4 shrink-0 mt-0.5" />
          <span>{runsError}</span>
        </div>
      )}

      {loadingRuns && runs.length === 0 ? (
        <div
          role="status"
          className="flex items-center gap-2 py-10 text-xs text-muted-foreground"
        >
          <Loader2 className="size-4 motion-safe:animate-spin" />
          <span>{translate("common:loading", { defaultValue: "加载中…" })}</span>
        </div>
      ) : !activeRun ? (
        <div className="border-y border-border/60 py-10 text-center space-y-2">
          <p className="text-sm font-medium text-foreground">
            {translate("agent:benchmarkNoRunsYet", {
              defaultValue: "尚未运行离线基准评测",
            })}
          </p>
          <p className="text-xs text-muted-foreground">
            {translate("agent:benchmarkNoRunsHint", {
              defaultValue: "点击右上角「运行基准评测」按钮以生成首份多语言精度与冒烟报告。",
            })}
          </p>
        </div>
      ) : (
        <div className="space-y-6">
          <V31FrontierSection v31Frontier={v31Frontier} />

          {activeRun.v26_adversarial && (
            <V26AdversarialSection
              adversarial={activeRun.v26_adversarial}
              runDurationMs={activeRun.duration_ms}
              failedExpanded={v26FailedExpanded}
              onToggleFailedExpanded={onToggleV26FailedExpanded}
            />
          )}

          {activeRun.v14_corpus && (
            <V14CorpusSection
              corpus={activeRun.v14_corpus}
              runDurationMs={activeRun.duration_ms}
            />
          )}

          {(!activeRun.v14_corpus || activeRun.call_chain.total_cases > 0) && (
            <CallChainSection activeRun={activeRun} runs={runs} onSelectRun={onSelectRun} />
          )}
        </div>
      )}
    </>
  );
}
