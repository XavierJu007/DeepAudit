import axios from "axios";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { useTranslation } from "react-i18next";
import { FlaskConical, Gauge, GitCompare } from "lucide-react";
import { toast } from "sonner";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { api as databaseApi } from "@/shared/api/database";
import {
  getBenchmarkComparison,
  getBenchmarkLabRuns,
  runOfflineBenchmark,
  type BenchmarkComparisonResponse,
  type BenchmarkSuite,
  type OfflineBenchmarkRun,
} from "@/shared/api/observabilityLab";
import type { Project } from "@/shared/types";
import { extractApiError, formatPct } from "./benchmark-lab/formatters";
import { ModelComparisonTab } from "./benchmark-lab/ModelComparisonTab";
import { OfflineBenchmarkTab } from "./benchmark-lab/OfflineBenchmarkTab";

export type {
  V31FrontierChecks,
  V31FrontierMetric,
  V31FrontierSuite,
} from "./benchmark-lab/types";

export default function BenchmarkLabPage() {
  const { t: translate } = useTranslation();

  // Mode A state (Offline Deterministic Benchmark + v14 4-Stack CVE Corpus)
  const [selectedSuite, setSelectedSuite] = useState<BenchmarkSuite>("offline");
  const [runs, setRuns] = useState<OfflineBenchmarkRun[]>([]);
  const [selectedRunId, setSelectedRunId] = useState<string | null>(null);
  const [loadingRuns, setLoadingRuns] = useState(true);
  const [runsError, setRunsError] = useState<string | null>(null);
  const [runningBenchmark, setRunningBenchmark] = useState(false);
  const [v26FailedExpanded, setV26FailedExpanded] = useState(false);

  // Mode B state (Model / Prompt A/B Comparison)
  const [projects, setProjects] = useState<Project[]>([]);
  const [projectId, setProjectId] = useState<string>("");
  const [comparison, setComparison] = useState<BenchmarkComparisonResponse | null>(null);
  const [loadingCompare, setLoadingCompare] = useState(true);
  const [compareError, setCompareError] = useState<string | null>(null);
  const runsReqIdRef = useRef(0);
  const compareReqIdRef = useRef(0);
  const activeSuiteRef = useRef<BenchmarkSuite>(selectedSuite);
  activeSuiteRef.current = selectedSuite;

  const loadRuns = useCallback(
    async (suite: BenchmarkSuite = selectedSuite) => {
      const reqId = ++runsReqIdRef.current;
      setLoadingRuns(true);
      setRunsError(null);
      try {
        const data =
          suite === "offline"
            ? await getBenchmarkLabRuns()
            : await getBenchmarkLabRuns(undefined, suite);
        if (reqId !== runsReqIdRef.current) return;
        const list = Array.isArray(data?.runs) ? data.runs : [];
        setRuns(list);
        setSelectedRunId((prev) => {
          if (prev && list.some((r) => r.run_id === prev)) return prev;
          return list[0]?.run_id ?? null;
        });
      } catch (err) {
        if (reqId !== runsReqIdRef.current) return;
        setRunsError(
          extractApiError(
            err,
            translate("agent:benchmarkLoadRunsFailed", {
              defaultValue: "无法加载离线基准历史记录",
            }),
          ),
        );
      } finally {
        if (reqId === runsReqIdRef.current) {
          setLoadingRuns(false);
        }
      }
    },
    [selectedSuite, translate],
  );

  const loadComparison = useCallback(
    async (targetProjectId: string) => {
      const reqId = ++compareReqIdRef.current;
      setLoadingCompare(true);
      setCompareError(null);
      try {
        const res = await getBenchmarkComparison(
          targetProjectId ? { project_id: targetProjectId } : undefined,
        );
        if (reqId !== compareReqIdRef.current) return;
        setComparison(res);
      } catch (err) {
        if (reqId !== compareReqIdRef.current) return;
        setCompareError(
          extractApiError(
            err,
            translate("agent:benchmarkLoadCompareFailed", {
              defaultValue: "无法加载模型 / Prompt 对比数据",
            }),
          ),
        );
      } finally {
        if (reqId === compareReqIdRef.current) {
          setLoadingCompare(false);
        }
      }
    },
    [translate],
  );

  useEffect(() => {
    void loadRuns();
  }, [loadRuns]);

  useEffect(() => {
    void loadComparison(projectId);
  }, [loadComparison, projectId]);

  useEffect(() => {
    let active = true;
    databaseApi
      .getProjects({ limit: 100 })
      .then((list) => {
        if (active && Array.isArray(list)) {
          setProjects(list);
        }
      })
      .catch(() => {
        // Non-critical filter list; allow global comparison without failing page
      });
    return () => {
      active = false;
    };
  }, []);

  const handleRunOfflineBenchmark = async (suite: BenchmarkSuite = selectedSuite) => {
    if (runningBenchmark) return;
    setRunningBenchmark(true);
    setRunsError(null);
    try {
      const run =
        suite === "offline"
          ? await runOfflineBenchmark()
          : await runOfflineBenchmark(suite);
      if (activeSuiteRef.current === suite) {
        setRuns((prev) => [run, ...prev.filter((item) => item.run_id !== run.run_id)]);
        setSelectedRunId(run.run_id);
      }
      if (run.v14_corpus && (suite === "v14_cve_corpus" || !run.call_chain?.total_cases)) {
        toast.success(
          translate("agent:benchmarkV14RunSuccess", {
            precision: formatPct(run.v14_corpus.precision),
            recall: formatPct(run.v14_corpus.recall),
            fpRate: formatPct(run.v14_corpus.negative_control_fp_rate),
          }),
        );
      } else {
        toast.success(
          translate("agent:benchmarkRunSuccess", {
            recall: formatPct(run.call_chain.recall),
            precision: formatPct(run.call_chain.precision),
            defaultValue: "离线基准评测完成（召回 {{recall}} · 精确 {{precision}}）",
          }),
        );
      }
    } catch (err) {
      if (axios.isAxiosError(err) && err.response?.status === 409) {
        const busyMsg = translate("agent:benchmarkAlreadyRunning", {
          defaultValue: "已有离线基准评测任务正在运行，请稍后刷新。",
        });
        if (activeSuiteRef.current === suite) {
          setRunsError(busyMsg);
        }
        toast.warning(busyMsg);
      } else {
        const msg = extractApiError(
          err,
          translate("agent:benchmarkRunFailed", { defaultValue: "离线基准评测执行失败" }),
        );
        if (activeSuiteRef.current === suite) {
          setRunsError(msg);
        }
        toast.error(msg);
      }
    } finally {
      setRunningBenchmark(false);
    }
  };

  const activeRun = useMemo(() => {
    if (runs.length === 0) return null;
    if (selectedRunId) {
      return runs.find((r) => r.run_id === selectedRunId) ?? runs[0];
    }
    return runs[0];
  }, [runs, selectedRunId]);

  const projectOptions = useMemo(
    () => [
      {
        value: "",
        label: translate("agent:benchmarkAllProjects", { defaultValue: "全部有权访问项目" }),
      },
      ...projects.map((proj) => ({
        value: proj.id,
        label: proj.name,
      })),
    ],
    [projects, translate],
  );

  return (
    <div className="space-y-6 p-6 cyber-bg-elevated min-h-screen relative">
      <div className="absolute inset-0 cyber-grid-subtle pointer-events-none" />

      <div className="relative z-10 max-w-6xl space-y-6">
        {/* Header */}
        <header className="space-y-1.5 max-md:pl-14">
          <div className="flex items-center gap-2.5">
            <FlaskConical className="w-5 h-5 text-primary shrink-0" />
            <h1 className="text-xl font-semibold tracking-tight text-foreground">
              {translate("common:benchmarkLab", { defaultValue: "基准评测实验室" })}
            </h1>
          </div>
          <p className="text-xs text-muted-foreground">
            {translate("agent:benchmarkLabSubtitle", {
              defaultValue:
                "离线确定性多语言基准回归评测，以及历史审计任务的模型与 Prompt A/B 效果对比。",
            })}
          </p>
        </header>

        {/* Dual-Mode Hairline Tabs */}
        <Tabs defaultValue="offline" className="w-full">
          <TabsList className="flex w-full items-center justify-start gap-6 border-0 border-b border-border bg-transparent p-0 h-auto rounded-none mb-6">
            <TabsTrigger
              value="offline"
              className="flex-none h-auto rounded-none border-0 border-b-2 border-transparent -mb-px pb-2.5 pt-1 px-1 text-xs font-medium text-muted-foreground hover:text-foreground data-[state=active]:border-primary data-[state=active]:bg-transparent data-[state=active]:text-foreground data-[state=active]:shadow-none motion-reduce:transition-none whitespace-normal flex items-center gap-2"
            >
              <Gauge className="w-3.5 h-3.5" />
              {translate("agent:benchmarkTabOffline", { defaultValue: "离线确定性基准" })}
            </TabsTrigger>
            <TabsTrigger
              value="compare"
              className="flex-none h-auto rounded-none border-0 border-b-2 border-transparent -mb-px pb-2.5 pt-1 px-1 text-xs font-medium text-muted-foreground hover:text-foreground data-[state=active]:border-primary data-[state=active]:bg-transparent data-[state=active]:text-foreground data-[state=active]:shadow-none motion-reduce:transition-none whitespace-normal flex items-center gap-2"
            >
              <GitCompare className="w-3.5 h-3.5" />
              {translate("agent:benchmarkTabCompare", { defaultValue: "模型 / Prompt A/B 对比" })}
            </TabsTrigger>
          </TabsList>

          {/* ================= TAB 1: Mode A Offline Deterministic Benchmark ================= */}
          <TabsContent value="offline" className="space-y-6">
            <OfflineBenchmarkTab
              selectedSuite={selectedSuite}
              onSelectSuite={setSelectedSuite}
              runs={runs}
              activeRun={activeRun}
              onSelectRun={setSelectedRunId}
              loadingRuns={loadingRuns}
              runsError={runsError}
              runningBenchmark={runningBenchmark}
              onRefresh={() => void loadRuns()}
              onRunBenchmark={() => void handleRunOfflineBenchmark(selectedSuite)}
              v26FailedExpanded={v26FailedExpanded}
              onToggleV26FailedExpanded={() => setV26FailedExpanded((prev) => !prev)}
            />
          </TabsContent>

          {/* ================= TAB 2: Mode B Model / Prompt A/B Comparison ================= */}
          <TabsContent value="compare" className="space-y-5">
            <ModelComparisonTab
              projectId={projectId}
              onProjectIdChange={setProjectId}
              projectOptions={projectOptions}
              comparison={comparison}
              loadingCompare={loadingCompare}
              compareError={compareError}
              onRefresh={() => void loadComparison(projectId)}
            />
          </TabsContent>
        </Tabs>
      </div>
    </div>
  );
}
