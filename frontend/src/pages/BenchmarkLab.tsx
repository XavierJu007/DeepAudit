import axios from "axios";
import { useCallback, useEffect, useMemo, useState } from "react";
import { useTranslation } from "react-i18next";
import {
  AlertTriangle,
  ChevronDown,
  ChevronUp,
  FlaskConical,
  Gauge,
  GitCompare,
  Loader2,
  Play,
  RefreshCw,
} from "lucide-react";
import { toast } from "sonner";
import { Button } from "@/components/ui/button";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { ThemedSelect } from "@/components/ui/ThemedSelect";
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
import { cn } from "@/shared/utils/utils";

const PREFERRED_LANG_ORDER = ["go", "java", "php", "python", "typescript"];

export interface V31FrontierMetric {
  passed?: boolean;
  status?: string;
  recall?: number;
  precision?: number;
  fp_rate?: number;
  neg_control_fp_rate?: number;
  speedup?: number;
  speedup_ratio?: number;
  hit_ratio?: number;
  elapsed_ms?: number;
  cases_passed?: number;
  cases_total?: number;
  sat_proven?: number;
  unsat_proven?: number;
  detail?: string;
}

export interface V31FrontierChecks {
  field_sensitive_taint?: {
    passed?: boolean;
    positive_hit?: boolean;
    sibling_negative_control_clean?: boolean;
  };
  virtual_dispatch_di?: {
    passed?: boolean;
    hits?: number;
    total?: number;
    recall?: number;
  };
  closure_async_taint?: {
    passed?: boolean;
    hits?: number;
    total?: number;
    recall?: number;
  };
  symbolic_prover?: {
    passed?: boolean;
    compound_bypass_status?: string;
    compound_bypass_solver?: string;
    compound_bypass_witness_found?: boolean;
    anchored_allowlist_status?: string;
    anchored_allowlist_solver?: string;
    unsat_core_size?: number;
    accuracy?: number;
  };
  redos_prover?: {
    passed?: boolean;
    verified?: boolean;
    catastrophic?: boolean;
    growth_ratio?: number;
    timed_out_at?: number | null;
    lengths?: number[];
    timings_ms?: number[];
  };
  incremental_index?: {
    passed?: boolean;
    total_files?: number;
    reused_files?: number;
    reparsed_files?: number;
    cold_elapsed_ms?: number;
    warm_elapsed_ms?: number;
    hit_ratio?: number;
    speedup?: number;
  };
}

export interface V31FrontierSuite {
  version?: string;
  passed?: boolean;
  checks?: V31FrontierChecks;
  metrics?: Record<string, unknown>;
  field_sensitive_taint?: V31FrontierMetric;
  virtual_dispatch_di?: V31FrontierMetric;
  closure_taint?: V31FrontierMetric;
  z3_compound_proof?: V31FrontierMetric;
  redos_timing_prover?: V31FrontierMetric;
  incremental_index_speedup?: V31FrontierMetric;
}

function normalizeV31FrontierMetrics(
  suite: V31FrontierSuite,
): Partial<Record<keyof Pick<V31FrontierSuite, "field_sensitive_taint" | "virtual_dispatch_di" | "closure_taint" | "z3_compound_proof" | "redos_timing_prover" | "incremental_index_speedup">, V31FrontierMetric>> {
  const checks = suite.checks;
  if (!checks) return suite;

  const out: Partial<Record<keyof Pick<V31FrontierSuite, "field_sensitive_taint" | "virtual_dispatch_di" | "closure_taint" | "z3_compound_proof" | "redos_timing_prover" | "incremental_index_speedup">, V31FrontierMetric>> = {};

  if (checks.field_sensitive_taint) {
    const c = checks.field_sensitive_taint;
    out.field_sensitive_taint = {
      passed: c.passed,
      ...(typeof c.positive_hit === "boolean" ? { recall: c.positive_hit ? 1 : 0 } : {}),
      ...(typeof c.sibling_negative_control_clean === "boolean"
        ? { neg_control_fp_rate: c.sibling_negative_control_clean ? 0 : 1 }
        : {}),
    };
  }
  if (checks.virtual_dispatch_di) {
    const c = checks.virtual_dispatch_di;
    out.virtual_dispatch_di = {
      passed: c.passed,
      recall: c.recall,
      cases_passed: c.hits,
      cases_total: c.total,
    };
  }
  if (checks.closure_async_taint) {
    const c = checks.closure_async_taint;
    out.closure_taint = {
      passed: c.passed,
      recall: c.recall,
      cases_passed: c.hits,
      cases_total: c.total,
    };
  }
  if (checks.symbolic_prover) {
    const c = checks.symbolic_prover;
    const detailParts = [
      typeof c.compound_bypass_status === "string"
        ? `bypass=${c.compound_bypass_status}`
        : "",
      typeof c.anchored_allowlist_status === "string"
        ? `allowlist=${c.anchored_allowlist_status}`
        : "",
      typeof c.unsat_core_size === "number" ? `unsat_core=${c.unsat_core_size}` : "",
    ].filter(Boolean);
    out.z3_compound_proof = {
      passed: c.passed,
      ...(typeof c.accuracy === "number" ? { precision: c.accuracy } : {}),
      ...(typeof c.compound_bypass_witness_found === "boolean"
        ? { sat_proven: c.compound_bypass_witness_found ? 1 : 0 }
        : {}),
      ...(typeof c.anchored_allowlist_status === "string"
        ? { unsat_proven: c.anchored_allowlist_status.toLowerCase().includes("unsat") ? 1 : 0 }
        : {}),
      ...(detailParts.length > 0 ? { detail: detailParts.join(" · ") } : {}),
    };
  }
  if (checks.redos_prover) {
    const c = checks.redos_prover;
    const maxTiming = Array.isArray(c.timings_ms) && c.timings_ms.length > 0
      ? Math.max(...c.timings_ms.filter((v): v is number => typeof v === "number" && Number.isFinite(v)))
      : undefined;
    const detailParts = [
      typeof c.catastrophic === "boolean" ? `catastrophic=${c.catastrophic}` : "",
      typeof c.growth_ratio === "number" ? `growth=${c.growth_ratio.toFixed(1)}×` : "",
      typeof c.timed_out_at === "number" ? `timeout@${c.timed_out_at}` : "",
    ].filter(Boolean);
    out.redos_timing_prover = {
      passed: c.passed,
      ...(typeof maxTiming === "number" && Number.isFinite(maxTiming) ? { elapsed_ms: maxTiming } : {}),
      ...(detailParts.length > 0 ? { detail: detailParts.join(" · ") } : {}),
    };
  }
  if (checks.incremental_index) {
    const c = checks.incremental_index;
    const detailParts = [
      typeof c.cold_elapsed_ms === "number" ? `cold=${formatDurationMs(c.cold_elapsed_ms)}` : "",
      typeof c.warm_elapsed_ms === "number" ? `warm=${formatDurationMs(c.warm_elapsed_ms)}` : "",
    ].filter(Boolean);
    out.incremental_index_speedup = {
      passed: c.passed,
      speedup: c.speedup,
      hit_ratio: c.hit_ratio,
      cases_passed: c.reused_files,
      cases_total: c.total_files,
      ...(detailParts.length > 0 ? { detail: detailParts.join(" · ") } : {}),
    };
  }
  return out;
}

interface BenchmarkRunWithV31 extends OfflineBenchmarkRun {
  v31_frontier?: V31FrontierSuite | null;
}

function formatPct(value: number | null | undefined): string {
  if (typeof value !== "number" || !Number.isFinite(value)) return "—";
  const pct = value <= 1 && value >= 0 ? value * 100 : value;
  return `${Math.max(0, Math.min(100, pct)).toFixed(1)}%`;
}

function formatDeltaPct(delta: number | null | undefined): string {
  if (typeof delta !== "number" || !Number.isFinite(delta)) return "—";
  const pct = delta * 100;
  return `${pct > 0 ? "+" : ""}${pct.toFixed(1)}%`;
}

function deltaToneClass(delta: number | null | undefined): string {
  if (typeof delta !== "number" || !Number.isFinite(delta) || delta === 0) {
    return "text-muted-foreground";
  }
  return delta > 0 ? "text-success" : "text-severity-critical";
}

function ratioToWidth(value: number | null | undefined): number {
  if (typeof value !== "number" || !Number.isFinite(value)) return 0;
  const pct = value <= 1 && value >= 0 ? value * 100 : value;
  return Math.max(0, Math.min(100, Math.round(pct)));
}

function formatCompactTokens(value: number | null | undefined): string {
  if (typeof value !== "number" || !Number.isFinite(value) || value < 0) return "—";
  if (value >= 1_000_000) return `${(value / 1_000_000).toFixed(2)}M`;
  if (value >= 10_000) return `${(value / 1_000).toFixed(1)}k`;
  return Math.round(value).toLocaleString();
}

function formatDurationMs(ms: number | null | undefined): string {
  if (typeof ms !== "number" || !Number.isFinite(ms) || ms < 0) return "—";
  if (ms < 1000) return `${Math.round(ms)}ms`;
  const sec = ms / 1000;
  if (sec < 60) return `${sec.toFixed(1)}s`;
  const totalSec = Math.floor(sec);
  const min = Math.floor(totalSec / 60);
  return `${min}m ${totalSec % 60}s`;
}

function formatTimestamp(iso: string | null | undefined): string {
  if (!iso) return "—";
  const parsed = new Date(iso);
  if (Number.isNaN(parsed.getTime())) return iso;
  return parsed.toLocaleString();
}

function displayLanguageName(lang: string): string {
  const norm = lang.trim().toLowerCase();
  switch (norm) {
    case "go":
      return "Go";
    case "java":
      return "Java";
    case "php":
      return "PHP";
    case "python":
      return "Python";
    case "typescript":
    case "ts":
    case "node":
      return "TypeScript";
    default:
      return lang;
  }
}

function extractApiError(error: unknown, fallback: string): string {
  if (axios.isAxiosError(error)) {
    const detail = error.response?.data?.detail;
    if (typeof detail === "string" && detail.trim()) return detail.trim();
  }
  if (error instanceof Error && error.message.trim()) return error.message.trim();
  return fallback;
}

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

  const loadRuns = useCallback(
    async (suite: BenchmarkSuite = selectedSuite) => {
      setLoadingRuns(true);
      setRunsError(null);
      try {
        const data =
          suite === "offline"
            ? await getBenchmarkLabRuns()
            : await getBenchmarkLabRuns(undefined, suite);
        const list = Array.isArray(data?.runs) ? data.runs : [];
        setRuns(list);
        setSelectedRunId((prev) => {
          if (prev && list.some((r) => r.run_id === prev)) return prev;
          return list[0]?.run_id ?? null;
        });
      } catch (err) {
        setRunsError(
          extractApiError(
            err,
            translate("agent:benchmarkLoadRunsFailed", {
              defaultValue: "无法加载离线基准历史记录",
            }),
          ),
        );
      } finally {
        setLoadingRuns(false);
      }
    },
    [selectedSuite, translate],
  );

  const loadComparison = useCallback(
    async (targetProjectId: string) => {
      setLoadingCompare(true);
      setCompareError(null);
      try {
        const res = await getBenchmarkComparison(
          targetProjectId ? { project_id: targetProjectId } : undefined,
        );
        setComparison(res);
      } catch (err) {
        setCompareError(
          extractApiError(
            err,
            translate("agent:benchmarkLoadCompareFailed", {
              defaultValue: "无法加载模型 / Prompt 对比数据",
            }),
          ),
        );
      } finally {
        setLoadingCompare(false);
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
      setRuns((prev) => [run, ...prev.filter((item) => item.run_id !== run.run_id)]);
      setSelectedRunId(run.run_id);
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
        setRunsError(busyMsg);
        toast.warning(busyMsg);
      } else {
        const msg = extractApiError(
          err,
          translate("agent:benchmarkRunFailed", { defaultValue: "离线基准评测执行失败" }),
        );
        setRunsError(msg);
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

  const v31Frontier = (activeRun as BenchmarkRunWithV31 | null)?.v31_frontier ?? null;
  const v31FrontierCards = useMemo(() => {
    if (!v31Frontier) return [];
    const normalized = normalizeV31FrontierMetrics(v31Frontier);
    const defs: Array<{
      key: keyof Pick<
        V31FrontierSuite,
        | "field_sensitive_taint"
        | "virtual_dispatch_di"
        | "closure_taint"
        | "z3_compound_proof"
        | "redos_timing_prover"
        | "incremental_index_speedup"
      >;
      title: string;
    }> = [
      {
        key: "field_sensitive_taint",
        title: translate("agent:benchmarkV31FieldSensitive", {
          defaultValue: "Field-Sensitive Taint + Sibling Neg Control",
        }),
      },
      {
        key: "virtual_dispatch_di",
        title: translate("agent:benchmarkV31VirtualDispatch", {
          defaultValue: "Virtual Dispatch / DI",
        }),
      },
      {
        key: "closure_taint",
        title: translate("agent:benchmarkV31ClosureTaint", {
          defaultValue: "Closure Taint",
        }),
      },
      {
        key: "z3_compound_proof",
        title: translate("agent:benchmarkV31Z3Compound", {
          defaultValue: "Z3 Compound Bypass & Unsat Proof",
        }),
      },
      {
        key: "redos_timing_prover",
        title: translate("agent:benchmarkV31RedosProver", {
          defaultValue: "ReDoS Timing Prover",
        }),
      },
      {
        key: "incremental_index_speedup",
        title: translate("agent:benchmarkV31IncrementalSpeedup", {
          defaultValue: "Incremental CodeIndex Speedup",
        }),
      },
    ];
    return defs.flatMap((def) => {
      const metric = normalized[def.key];
      if (!metric || typeof metric !== "object") return [];
      return [{ ...def, metric }];
    });
  }, [v31Frontier, translate]);

  const sortedLanguages = useMemo(() => {
    const perLanguage = activeRun?.call_chain?.per_language;
    if (!perLanguage) return [];
    const entries = Object.entries(perLanguage);
    return entries.sort(([a], [b]) => {
      const ia = PREFERRED_LANG_ORDER.indexOf(a.toLowerCase());
      const ib = PREFERRED_LANG_ORDER.indexOf(b.toLowerCase());
      if (ia !== -1 && ib !== -1) return ia - ib;
      if (ia !== -1) return -1;
      if (ib !== -1) return 1;
      return a.localeCompare(b);
    });
  }, [activeRun]);

  const v26Languages = useMemo(() => {
    const perLanguage = activeRun?.v26_adversarial?.per_language;
    if (!perLanguage) return [];
    return Object.entries(perLanguage).sort(([a], [b]) => {
      const ia = PREFERRED_LANG_ORDER.indexOf(a.toLowerCase());
      const ib = PREFERRED_LANG_ORDER.indexOf(b.toLowerCase());
      if (ia !== -1 && ib !== -1) return ia - ib;
      if (ia !== -1) return -1;
      if (ib !== -1) return 1;
      return a.localeCompare(b);
    });
  }, [activeRun]);

  const v26DomainLabel = useCallback(
    (domain: string) => {
      switch (domain.trim().toLowerCase()) {
        case "security":
          return translate("agent:benchmarkV26DomainSecurity");
        case "quality":
          return translate("agent:benchmarkV26DomainQuality");
        case "performance":
          return translate("agent:benchmarkV26DomainPerformance");
        default:
          return domain;
      }
    },
    [translate],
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
                  onClick={() => void loadRuns()}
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
                  onClick={() => void handleRunOfflineBenchmark(selectedSuite)}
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
                    onClick={() => setSelectedSuite(item.key)}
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
                {/* v31 Frontier Suite Card Grid (gracefully omitted when absent) */}
                {v31FrontierCards.length > 0 && (
                  <section
                    data-v31-frontier=""
                    aria-label={translate("agent:benchmarkV31FrontierTitle", {
                      defaultValue: "v31 Frontier Suite",
                    })}
                    className="space-y-3"
                  >
                    <div className="flex flex-wrap items-baseline justify-between gap-2">
                      <div className="space-y-0.5">
                        <div className="flex items-center gap-2">
                          <span
                            aria-hidden="true"
                            className={cn(
                              "size-2 shrink-0 rounded-full",
                              v31Frontier?.passed === false ? "bg-severity-critical" : "bg-success",
                            )}
                          />
                          <h3 className="text-sm font-semibold text-foreground">
                            {translate("agent:benchmarkV31FrontierTitle", {
                              defaultValue: "v31 Frontier Suite",
                            })}
                          </h3>
                        </div>
                        <p className="text-xs text-muted-foreground">
                          {translate("agent:benchmarkV31FrontierSubtitle", {
                            defaultValue:
                              "Precision taint, dispatch/closure propagation, Z3 symbolic proofs, ReDoS timing, and incremental index cache metrics.",
                          })}
                        </p>
                      </div>
                      {typeof v31Frontier?.passed === "boolean" && (
                        <span
                          className={cn(
                            "font-mono text-[11px] font-semibold",
                            v31Frontier.passed ? "text-success" : "text-severity-critical",
                          )}
                        >
                          {v31Frontier.passed
                            ? translate("agent:benchmarkStatusPass", { defaultValue: "PASS" })
                            : translate("agent:benchmarkStatusFail", { defaultValue: "FAIL" })}
                        </span>
                      )}
                    </div>

                    <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-3">
                      {v31FrontierCards.map(({ key, title, metric }) => {
                        const isPassed =
                          typeof metric.passed === "boolean"
                            ? metric.passed
                            : metric.status
                              ? metric.status.toLowerCase() === "passed" ||
                                metric.status.toLowerCase() === "pass"
                              : null;
                        const negFp = metric.neg_control_fp_rate ?? metric.fp_rate;
                        const speedup = metric.speedup ?? metric.speedup_ratio;
                        return (
                          <article
                            key={key}
                            data-v31-frontier-card={key}
                            className="space-y-2 rounded-md border border-border/70 bg-card/70 p-3 text-xs"
                          >
                            <div className="flex items-start justify-between gap-2">
                              <h4 className="font-medium leading-snug text-foreground">{title}</h4>
                              {isPassed !== null && (
                                <span
                                  className={cn(
                                    "inline-flex shrink-0 items-center gap-1 font-mono text-[10px] font-semibold",
                                    isPassed ? "text-success" : "text-severity-critical",
                                  )}
                                >
                                  <span
                                    aria-hidden="true"
                                    className={cn(
                                      "size-1.5 rounded-full",
                                      isPassed ? "bg-success" : "bg-severity-critical",
                                    )}
                                  />
                                  {isPassed
                                    ? translate("agent:benchmarkStatusPass", { defaultValue: "PASS" })
                                    : translate("agent:benchmarkStatusFail", { defaultValue: "FAIL" })}
                                </span>
                              )}
                            </div>

                            <dl className="flex flex-wrap gap-x-4 gap-y-1 font-mono text-[11px] tabular-nums text-muted-foreground">
                              {typeof metric.recall === "number" && (
                                <div>
                                  <dt className="font-sans text-[10px]">
                                    {translate("agent:benchmarkMetricRecall", { defaultValue: "Recall" })}
                                  </dt>
                                  <dd className="text-foreground">{formatPct(metric.recall)}</dd>
                                </div>
                              )}
                              {typeof metric.precision === "number" && (
                                <div>
                                  <dt className="font-sans text-[10px]">
                                    {translate("agent:benchmarkMetricPrecision", { defaultValue: "Precision" })}
                                  </dt>
                                  <dd className="text-foreground">{formatPct(metric.precision)}</dd>
                                </div>
                              )}
                              {typeof negFp === "number" && (
                                <div>
                                  <dt className="font-sans text-[10px]">
                                    {translate("agent:benchmarkV31NegCtrlFp", { defaultValue: "Neg Ctrl FP" })}
                                  </dt>
                                  <dd
                                    className={cn(
                                      negFp === 0 ? "text-success" : "text-severity-critical",
                                    )}
                                  >
                                    {formatPct(negFp)}
                                  </dd>
                                </div>
                              )}
                              {typeof speedup === "number" && (
                                <div>
                                  <dt className="font-sans text-[10px]">
                                    {translate("agent:benchmarkV31Speedup", { defaultValue: "Speedup" })}
                                  </dt>
                                  <dd className="text-primary">{speedup.toFixed(1)}×</dd>
                                </div>
                              )}
                              {typeof metric.hit_ratio === "number" && (
                                <div>
                                  <dt className="font-sans text-[10px]">
                                    {translate("agent:benchmarkV31HitRatio", { defaultValue: "Hit Ratio" })}
                                  </dt>
                                  <dd className="text-foreground">{formatPct(metric.hit_ratio)}</dd>
                                </div>
                              )}
                              {typeof metric.elapsed_ms === "number" && (
                                <div>
                                  <dt className="font-sans text-[10px]">
                                    {translate("agent:benchmarkColRuntime", { defaultValue: "耗时" })}
                                  </dt>
                                  <dd className="text-foreground">{formatDurationMs(metric.elapsed_ms)}</dd>
                                </div>
                              )}
                            </dl>

                            {(typeof metric.sat_proven === "number" ||
                              typeof metric.unsat_proven === "number") && (
                              <p className="font-mono text-[11px] tabular-nums text-foreground">
                                {translate("agent:benchmarkV31SatUnsat", {
                                  sat: metric.sat_proven ?? 0,
                                  unsat: metric.unsat_proven ?? 0,
                                  defaultValue: "SAT {{sat}} / UNSAT {{unsat}}",
                                })}
                              </p>
                            )}

                            {typeof metric.cases_passed === "number" &&
                              typeof metric.cases_total === "number" && (
                                <p className="font-mono text-[11px] tabular-nums text-muted-foreground">
                                  {translate("agent:benchmarkV31Cases", {
                                    passed: metric.cases_passed,
                                    total: metric.cases_total,
                                    defaultValue: "{{passed}}/{{total}} cases",
                                  })}
                                </p>
                              )}

                            {metric.detail && (
                              <p className="text-[11px] text-muted-foreground">{metric.detail}</p>
                            )}
                          </article>
                        );
                      })}
                    </div>
                  </section>
                )}

                {/* v26 Adversarial Multi-Domain Scorecard (Focal Comparison Section) */}
                {activeRun.v26_adversarial && (
                  <section
                    data-v26-adversarial=""
                    aria-label={translate("agent:benchmarkV26Title")}
                    className="space-y-4"
                  >
                    <div className="flex flex-wrap items-baseline justify-between gap-2">
                      <div className="space-y-0.5">
                        <div className="flex items-center gap-2">
                          <span
                            aria-hidden="true"
                            className={cn(
                              "size-2 shrink-0 rounded-full",
                              activeRun.v26_adversarial.passed
                                ? "bg-success"
                                : "bg-severity-critical",
                            )}
                          />
                          <h3 className="text-sm font-semibold text-foreground">
                            {translate("agent:benchmarkV26Title")}
                          </h3>
                        </div>
                        <p className="text-xs text-muted-foreground">
                          {translate("agent:benchmarkV26Subtitle")}
                        </p>
                      </div>
                      <span className="font-mono text-[11px] tabular-nums text-muted-foreground">
                        TP {activeRun.v26_adversarial.overall.tp} · FN{" "}
                        {activeRun.v26_adversarial.overall.fn} · TN{" "}
                        {activeRun.v26_adversarial.overall.tn} · FP{" "}
                        {activeRun.v26_adversarial.overall.fp} ·{" "}
                        {translate("agent:benchmarkV26DecoysRatio", {
                          rejected: activeRun.v26_adversarial.overall.decoy_rejected,
                          total: activeRun.v26_adversarial.overall.decoy_count,
                        })}
                        {" · "}
                        {formatDurationMs(
                          activeRun.v26_adversarial.overall.duration_ms ?? activeRun.duration_ms,
                        )}
                      </span>
                    </div>

                    <dl className="grid grid-cols-2 divide-y divide-border/50 border-y border-border/60 sm:grid-cols-4 sm:divide-x sm:divide-y-0">
                      <div className="py-3.5 sm:pr-4">
                        <dt className="text-[11px] text-muted-foreground">
                          {translate("agent:benchmarkKpiRecall")}
                        </dt>
                        <dd
                          className={cn(
                            "mt-1 font-mono text-2xl font-semibold tabular-nums",
                            activeRun.v26_adversarial.overall.recall >= 0.9
                              ? "text-success"
                              : "text-warning",
                          )}
                        >
                          {formatPct(activeRun.v26_adversarial.overall.recall)}
                        </dd>
                        {activeRun.v26_adversarial.delta_vs_prior && (
                          <p
                            data-v26-delta="recall"
                            className={cn(
                              "mt-0.5 font-mono text-[11px] tabular-nums",
                              deltaToneClass(activeRun.v26_adversarial.delta_vs_prior.recall_delta),
                            )}
                          >
                            {formatDeltaPct(activeRun.v26_adversarial.delta_vs_prior.recall_delta)}
                          </p>
                        )}
                      </div>

                      <div className="py-3.5 sm:px-4">
                        <dt className="text-[11px] text-muted-foreground">
                          {translate("agent:benchmarkKpiPrecision")}
                        </dt>
                        <dd
                          className={cn(
                            "mt-1 font-mono text-2xl font-semibold tabular-nums",
                            activeRun.v26_adversarial.overall.precision >= 0.9
                              ? "text-success"
                              : "text-warning",
                          )}
                        >
                          {formatPct(activeRun.v26_adversarial.overall.precision)}
                        </dd>
                        {activeRun.v26_adversarial.delta_vs_prior && (
                          <p
                            data-v26-delta="precision"
                            className={cn(
                              "mt-0.5 font-mono text-[11px] tabular-nums",
                              deltaToneClass(
                                activeRun.v26_adversarial.delta_vs_prior.precision_delta,
                              ),
                            )}
                          >
                            {formatDeltaPct(
                              activeRun.v26_adversarial.delta_vs_prior.precision_delta,
                            )}
                          </p>
                        )}
                      </div>

                      <div className="py-3.5 sm:px-4">
                        <dt className="text-[11px] text-muted-foreground">
                          {translate("agent:benchmarkV14F1")}
                        </dt>
                        <dd className="mt-1 font-mono text-2xl font-semibold tabular-nums text-foreground">
                          {formatPct(activeRun.v26_adversarial.overall.f1)}
                        </dd>
                        {activeRun.v26_adversarial.delta_vs_prior && (
                          <p
                            data-v26-delta="f1"
                            className={cn(
                              "mt-0.5 font-mono text-[11px] tabular-nums",
                              deltaToneClass(activeRun.v26_adversarial.delta_vs_prior.f1_delta),
                            )}
                          >
                            {formatDeltaPct(activeRun.v26_adversarial.delta_vs_prior.f1_delta)}
                          </p>
                        )}
                      </div>

                      <div className="py-3.5 sm:pl-4">
                        <dt className="text-[11px] text-muted-foreground">
                          {translate("agent:benchmarkV26FpDecoyRejection")}
                        </dt>
                        <dd
                          className={cn(
                            "mt-1 font-mono text-2xl font-semibold tabular-nums",
                            activeRun.v26_adversarial.overall.fp_decoy_rejection_rate >= 0.9
                              ? "text-success"
                              : "text-severity-critical",
                          )}
                        >
                          {formatPct(activeRun.v26_adversarial.overall.fp_decoy_rejection_rate)}
                        </dd>
                        {activeRun.v26_adversarial.delta_vs_prior && (
                          <p
                            data-v26-delta="fp_rejection"
                            className={cn(
                              "mt-0.5 font-mono text-[11px] tabular-nums",
                              deltaToneClass(
                                activeRun.v26_adversarial.delta_vs_prior.fp_rejection_delta,
                              ),
                            )}
                          >
                            {formatDeltaPct(
                              activeRun.v26_adversarial.delta_vs_prior.fp_rejection_delta,
                            )}
                          </p>
                        )}
                      </div>
                    </dl>

                    {activeRun.v26_adversarial.delta_vs_prior?.prior_run_id && (
                      <p className="font-mono text-[11px] text-muted-foreground">
                        {translate("agent:benchmarkV26DeltaPrior", {
                          runId: activeRun.v26_adversarial.delta_vs_prior.prior_run_id,
                        })}
                      </p>
                    )}

                    {/* Per-Domain Breakdown */}
                    {Object.keys(activeRun.v26_adversarial.per_domain ?? {}).length > 0 && (
                      <div className="space-y-2">
                        <h4 className="text-xs font-semibold text-foreground">
                          {translate("agent:benchmarkV26PerDomainTitle")}
                        </h4>
                        <div className="overflow-x-auto border-y border-border/60">
                          <table className="w-full border-collapse text-left text-xs">
                            <thead>
                              <tr className="border-b border-border/60 text-[11px] font-medium text-muted-foreground">
                                <th scope="col" className="py-2 pr-3 font-medium">
                                  {translate("agent:benchmarkV26ColDomain")}
                                </th>
                                <th scope="col" className="px-3 py-2 text-right font-medium">
                                  TP/FN/TN/FP
                                </th>
                                <th scope="col" className="px-3 py-2 text-right font-medium">
                                  {translate("agent:benchmarkV26ColDecoys")}
                                </th>
                                <th scope="col" className="px-3 py-2 text-right font-medium">
                                  {translate("agent:benchmarkMetricRecall")}
                                </th>
                                <th scope="col" className="px-3 py-2 text-right font-medium">
                                  {translate("agent:benchmarkMetricPrecision")}
                                </th>
                                <th scope="col" className="px-3 py-2 text-right font-medium">
                                  F1
                                </th>
                                <th scope="col" className="py-2 pl-3 text-right font-medium whitespace-nowrap">
                                  {translate("agent:benchmarkV26ColFpRejection")}
                                </th>
                              </tr>
                            </thead>
                            <tbody className="divide-y divide-border/40">
                              {Object.entries(activeRun.v26_adversarial.per_domain).map(
                                ([domain, bucket]) => (
                                  <tr key={domain} data-v26-domain={domain}>
                                    <td className="py-2 pr-3 font-medium text-foreground">
                                      {v26DomainLabel(domain)}
                                    </td>
                                    <td className="px-3 py-2 text-right font-mono tabular-nums text-muted-foreground">
                                      {bucket.tp}/{bucket.fn}/{bucket.tn}/{bucket.fp}
                                    </td>
                                    <td className="px-3 py-2 text-right font-mono tabular-nums text-muted-foreground">
                                      {bucket.decoy_rejected}/{bucket.decoy_count}
                                    </td>
                                    <td className="px-3 py-2 text-right font-mono tabular-nums text-foreground">
                                      {formatPct(bucket.recall)}
                                    </td>
                                    <td className="px-3 py-2 text-right font-mono tabular-nums text-foreground">
                                      {formatPct(bucket.precision)}
                                    </td>
                                    <td className="px-3 py-2 text-right font-mono tabular-nums text-foreground">
                                      {formatPct(bucket.f1)}
                                    </td>
                                    <td className="py-2 pl-3 text-right font-mono tabular-nums text-foreground">
                                      {formatPct(bucket.fp_decoy_rejection_rate)}
                                    </td>
                                  </tr>
                                ),
                              )}
                            </tbody>
                          </table>
                        </div>
                      </div>
                    )}

                    {/* Per-Language Breakdown */}
                    {v26Languages.length > 0 && (
                      <div className="space-y-2">
                        <h4 className="text-xs font-semibold text-foreground">
                          {translate("agent:benchmarkV26PerLanguageTitle")}
                        </h4>
                        <div className="overflow-x-auto border-y border-border/60">
                          <table className="w-full border-collapse text-left text-xs">
                            <thead>
                              <tr className="border-b border-border/60 text-[11px] font-medium text-muted-foreground">
                                <th scope="col" className="py-2 pr-3 font-medium">
                                  {translate("agent:benchmarkV26ColLanguage")}
                                </th>
                                <th scope="col" className="px-3 py-2 text-right font-medium">
                                  TP/FN/TN/FP
                                </th>
                                <th scope="col" className="px-3 py-2 text-right font-medium">
                                  {translate("agent:benchmarkV26ColDecoys")}
                                </th>
                                <th scope="col" className="px-3 py-2 text-right font-medium">
                                  {translate("agent:benchmarkMetricRecall")}
                                </th>
                                <th scope="col" className="px-3 py-2 text-right font-medium">
                                  {translate("agent:benchmarkMetricPrecision")}
                                </th>
                                <th scope="col" className="px-3 py-2 text-right font-medium">
                                  F1
                                </th>
                                <th scope="col" className="py-2 pl-3 text-right font-medium whitespace-nowrap">
                                  {translate("agent:benchmarkV26ColFpRejection")}
                                </th>
                              </tr>
                            </thead>
                            <tbody className="divide-y divide-border/40">
                              {v26Languages.map(([lang, bucket]) => (
                                <tr key={lang} data-v26-lang={lang.toLowerCase()}>
                                  <td className="py-2 pr-3 font-mono font-medium text-foreground">
                                    {displayLanguageName(lang)}
                                  </td>
                                  <td className="px-3 py-2 text-right font-mono tabular-nums text-muted-foreground">
                                    {bucket.tp}/{bucket.fn}/{bucket.tn}/{bucket.fp}
                                  </td>
                                  <td className="px-3 py-2 text-right font-mono tabular-nums text-muted-foreground">
                                    {bucket.decoy_rejected}/{bucket.decoy_count}
                                  </td>
                                  <td className="px-3 py-2 text-right font-mono tabular-nums text-foreground">
                                    {formatPct(bucket.recall)}
                                  </td>
                                  <td className="px-3 py-2 text-right font-mono tabular-nums text-foreground">
                                    {formatPct(bucket.precision)}
                                  </td>
                                  <td className="px-3 py-2 text-right font-mono tabular-nums text-foreground">
                                    {formatPct(bucket.f1)}
                                  </td>
                                  <td className="py-2 pl-3 text-right font-mono tabular-nums text-foreground">
                                    {formatPct(bucket.fp_decoy_rejection_rate)}
                                  </td>
                                </tr>
                              ))}
                            </tbody>
                          </table>
                        </div>
                      </div>
                    )}

                    {/* Expandable Failed Cases */}
                    {(activeRun.v26_adversarial.failed_cases?.length ?? 0) > 0 && (
                      <div className="border-b border-border/60 pb-2">
                        <button
                          type="button"
                          aria-expanded={v26FailedExpanded}
                          onClick={() => setV26FailedExpanded((prev) => !prev)}
                          className="inline-flex items-center gap-1.5 py-1 text-xs font-medium text-severity-critical hover:underline underline-offset-4"
                        >
                          {v26FailedExpanded ? (
                            <ChevronUp className="w-3.5 h-3.5" />
                          ) : (
                            <ChevronDown className="w-3.5 h-3.5" />
                          )}
                          <span>
                            {v26FailedExpanded
                              ? translate("agent:benchmarkV26CollapseFailed")
                              : translate("agent:benchmarkV26ExpandFailed", {
                                  count: activeRun.v26_adversarial.failed_cases!.length,
                                })}
                          </span>
                        </button>

                        {v26FailedExpanded && (
                          <ul className="mt-2 divide-y divide-border/40 border-t border-border/40">
                            {activeRun.v26_adversarial.failed_cases!.map((fc, idx) => (
                              <li
                                key={`${fc.case_id}-${idx}`}
                                className="py-2 space-y-0.5 text-xs"
                              >
                                <div className="flex flex-wrap items-center gap-x-2.5 font-mono">
                                  <span className="font-semibold text-foreground">{fc.case_id}</span>
                                  <span className="text-muted-foreground">{v26DomainLabel(fc.domain)}</span>
                                  <span className="text-muted-foreground">{displayLanguageName(fc.language)}</span>
                                  {fc.analyzer && (
                                    <span className="text-muted-foreground">{fc.analyzer}</span>
                                  )}
                                  {fc.kind && (
                                    <span className="text-severity-critical">{fc.kind}</span>
                                  )}
                                </div>
                                {fc.detail && (
                                  <p className="text-[11px] text-muted-foreground">{fc.detail}</p>
                                )}
                              </li>
                            ))}
                          </ul>
                        )}
                      </div>
                    )}
                  </section>
                )}

                {/* v14 4-Stack CVE & Negative-Control Scorecard */}
                {activeRun.v14_corpus && (
                  <section
                    data-v14-scorecard=""
                    aria-label={translate("agent:benchmarkV14Title")}
                    className="space-y-4"
                  >
                    <div className="flex flex-wrap items-baseline justify-between gap-2">
                      <h3 className="text-sm font-semibold text-foreground">
                        {translate("agent:benchmarkV14Title")}
                      </h3>
                      <span className="font-mono text-[11px] tabular-nums text-muted-foreground">
                        TP {activeRun.v14_corpus.tp} · FN {activeRun.v14_corpus.fn} · TN {activeRun.v14_corpus.tn} · FP {activeRun.v14_corpus.fp} · {formatDurationMs(activeRun.v14_corpus.duration_ms ?? activeRun.duration_ms)}
                      </span>
                    </div>

                    <dl className="grid grid-cols-2 divide-y divide-border/50 border-y border-border/60 sm:grid-cols-4 sm:divide-x sm:divide-y-0">
                      <div className="py-3 sm:pr-4">
                        <dt className="text-[11px] text-muted-foreground">
                          {translate("agent:benchmarkKpiPrecision")}
                        </dt>
                        <dd className={cn("mt-1 font-mono text-2xl font-semibold tabular-nums", activeRun.v14_corpus.precision >= 0.9 ? "text-success" : "text-warning")}>
                          {formatPct(activeRun.v14_corpus.precision)}
                        </dd>
                      </div>
                      <div className="py-3 sm:px-4">
                        <dt className="text-[11px] text-muted-foreground">
                          {translate("agent:benchmarkKpiRecall")}
                        </dt>
                        <dd className={cn("mt-1 font-mono text-2xl font-semibold tabular-nums", activeRun.v14_corpus.recall >= 0.9 ? "text-success" : "text-warning")}>
                          {formatPct(activeRun.v14_corpus.recall)}
                        </dd>
                      </div>
                      <div className="py-3 sm:px-4">
                        <dt className="text-[11px] text-muted-foreground">
                          {translate("agent:benchmarkV14F1")}
                        </dt>
                        <dd className="mt-1 font-mono text-2xl font-semibold tabular-nums text-foreground">
                          {formatPct(activeRun.v14_corpus.f1)}
                        </dd>
                      </div>
                      <div className="py-3 sm:pl-4">
                        <dt className="text-[11px] text-muted-foreground">
                          {translate("agent:benchmarkV14HighCritRecall")}
                        </dt>
                        <dd className={cn("mt-1 font-mono text-2xl font-semibold tabular-nums", activeRun.v14_corpus.high_crit_recall >= 0.9 ? "text-success" : "text-warning")}>
                          {formatPct(activeRun.v14_corpus.high_crit_recall)}
                        </dd>
                      </div>
                    </dl>

                    <dl className="grid grid-cols-2 gap-x-4 gap-y-3 border-b border-border/60 pb-4 sm:grid-cols-3 lg:grid-cols-6">
                      <div>
                        <dt className="text-[11px] text-muted-foreground">{translate("agent:benchmarkV14NegCtrlFpRate")}</dt>
                        <dd className={cn("mt-0.5 font-mono text-sm font-semibold tabular-nums", activeRun.v14_corpus.negative_control_fp_rate === 0 ? "text-success" : "text-severity-critical")}>
                          {formatPct(activeRun.v14_corpus.negative_control_fp_rate)}
                        </dd>
                      </div>
                      <div>
                        <dt className="text-[11px] text-muted-foreground">{translate("agent:benchmarkV14TruthCatchRate")}</dt>
                        <dd className="mt-0.5 font-mono text-sm font-semibold tabular-nums text-foreground">
                          {formatPct(activeRun.v14_corpus.truth_conflict_catch_rate)}
                        </dd>
                      </div>
                      <div>
                        <dt className="text-[11px] text-muted-foreground">{translate("agent:benchmarkV14SecondOrderRecall")}</dt>
                        <dd className="mt-0.5 font-mono text-sm font-semibold tabular-nums text-foreground">
                          {formatPct(activeRun.v14_corpus.second_order_recall)}
                        </dd>
                      </div>
                      <div>
                        <dt className="text-[11px] text-muted-foreground">{translate("agent:benchmarkV14BizLogicRecall")}</dt>
                        <dd className="mt-0.5 font-mono text-sm font-semibold tabular-nums text-foreground">
                          {formatPct(activeRun.v14_corpus.business_logic_recall)}
                        </dd>
                      </div>
                      <div>
                        <dt className="text-[11px] text-muted-foreground">{translate("agent:benchmarkV14GadgetRecall")}</dt>
                        <dd className="mt-0.5 font-mono text-sm font-semibold tabular-nums text-foreground">
                          {formatPct(activeRun.v14_corpus.gadget_recall)}
                        </dd>
                      </div>
                      <div>
                        <dt className="text-[11px] text-muted-foreground">{translate("agent:benchmarkV14FullstackRecall")}</dt>
                        <dd className="mt-0.5 font-mono text-sm font-semibold tabular-nums text-foreground">
                          {formatPct(activeRun.v14_corpus.fullstack_gap_recall)}
                        </dd>
                      </div>
                    </dl>

                    {Object.keys(activeRun.v14_corpus.per_stack ?? {}).length > 0 && (
                      <div className="space-y-2">
                        <h4 className="text-xs font-semibold text-foreground">
                          {translate("agent:benchmarkV14PerStackTitle")}
                        </h4>
                        <div className="overflow-x-auto border-y border-border/60">
                          <table className="w-full border-collapse text-left text-xs">
                            <thead>
                              <tr className="border-b border-border/60 text-[11px] font-medium text-muted-foreground">
                                <th scope="col" className="py-2 pr-3 font-medium whitespace-nowrap">
                                  {translate("agent:benchmarkV14ColStack")}
                                </th>
                                <th scope="col" className="px-3 py-2 text-right font-medium">TP</th>
                                <th scope="col" className="px-3 py-2 text-right font-medium">FN</th>
                                <th scope="col" className="px-3 py-2 text-right font-medium">TN</th>
                                <th scope="col" className="px-3 py-2 text-right font-medium">FP</th>
                                <th scope="col" className="px-3 py-2 text-right font-medium">{translate("agent:benchmarkMetricPrecision")}</th>
                                <th scope="col" className="px-3 py-2 text-right font-medium">{translate("agent:benchmarkMetricRecall")}</th>
                                <th scope="col" className="py-2 pl-3 text-right font-medium">F1</th>
                              </tr>
                            </thead>
                            <tbody className="divide-y divide-border/40">
                              {Object.entries(activeRun.v14_corpus.per_stack).map(([stack, stats]) => (
                                <tr key={stack} data-v14-stack={stack}>
                                  <td className="py-2 pr-3 font-mono font-medium text-foreground whitespace-nowrap">
                                    {stack}
                                  </td>
                                  <td className="px-3 py-2 text-right font-mono tabular-nums text-foreground">{stats.tp}</td>
                                  <td className="px-3 py-2 text-right font-mono tabular-nums text-muted-foreground">{stats.fn}</td>
                                  <td className="px-3 py-2 text-right font-mono tabular-nums text-foreground">{stats.tn}</td>
                                  <td className={cn("px-3 py-2 text-right font-mono tabular-nums", stats.fp > 0 ? "font-semibold text-severity-critical" : "text-muted-foreground")}>
                                    {stats.fp}
                                  </td>
                                  <td className="px-3 py-2 text-right font-mono tabular-nums text-foreground">{formatPct(stats.precision)}</td>
                                  <td className="px-3 py-2 text-right font-mono tabular-nums text-foreground">{formatPct(stats.recall)}</td>
                                  <td className="py-2 pl-3 text-right font-mono tabular-nums text-foreground">{formatPct(stats.f1)}</td>
                                </tr>
                              ))}
                            </tbody>
                          </table>
                        </div>
                      </div>
                    )}

                    {(activeRun.v14_corpus.missed_tps?.length ?? 0) > 0 && (
                      <div className="space-y-1 text-xs">
                        <h4 className="font-medium text-warning">
                          {translate("agent:benchmarkV14MissedTitle", { count: activeRun.v14_corpus.missed_tps!.length })}
                        </h4>
                        <ul className="list-disc pl-4 font-mono text-[11px] text-muted-foreground">
                          {activeRun.v14_corpus.missed_tps!.map((m) => (
                            <li key={m.id}>{m.id} · {m.stack} · {m.file_path}</li>
                          ))}
                        </ul>
                      </div>
                    )}

                    {(activeRun.v14_corpus.false_positives?.length ?? 0) > 0 && (
                      <div className="space-y-1 text-xs">
                        <h4 className="font-medium text-severity-critical">
                          {translate("agent:benchmarkV14FalsePosTitle", { count: activeRun.v14_corpus.false_positives!.length })}
                        </h4>
                        <ul className="list-disc pl-4 font-mono text-[11px] text-muted-foreground">
                          {activeRun.v14_corpus.false_positives!.map((fp) => (
                            <li key={fp.id}>{fp.id} · {fp.stack} · {fp.reason}</li>
                          ))}
                        </ul>
                      </div>
                    )}
                  </section>
                )}

                {/* Active Run KPI Strip (offline / all call-chain suite) */}
                {(!activeRun.v14_corpus || activeRun.call_chain.total_cases > 0) && (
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
                        className={
                          activeRun.summary.all_passed ? "text-success" : "text-severity-critical"
                        }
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
                          <th
                            scope="col"
                            className="px-3 py-2 text-right font-medium whitespace-nowrap"
                          >
                            {translate("agent:benchmarkColCases", { defaultValue: "用例数" })}
                          </th>
                          <th
                            scope="col"
                            className="px-3 py-2 text-right font-medium whitespace-nowrap"
                          >
                            {translate("agent:benchmarkMetricRecall", { defaultValue: "Recall" })}
                          </th>
                          <th
                            scope="col"
                            className="px-3 py-2 text-right font-medium whitespace-nowrap"
                          >
                            {translate("agent:benchmarkMetricPrecision", {
                              defaultValue: "Precision",
                            })}
                          </th>
                          <th
                            scope="col"
                            className="px-3 py-2 text-right font-medium whitespace-nowrap"
                          >
                            {translate("agent:benchmarkMetricGuard", { defaultValue: "Guard" })}
                          </th>
                          <th
                            scope="col"
                            className="px-3 py-2 text-right font-medium whitespace-nowrap"
                          >
                            {translate("agent:benchmarkColSmoke", { defaultValue: "冒烟通过" })}
                          </th>
                          <th
                            scope="col"
                            className="py-2 pl-3 text-right font-medium whitespace-nowrap"
                          >
                            {translate("agent:benchmarkColRuntime", { defaultValue: "耗时" })}
                          </th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-border/40">
                        {runs.map((run) => {
                          const smokeTotal =
                            run.summary?.smoke_total ?? run.smoke_checks?.length ?? 0;
                          const smokePassed =
                            run.summary?.smoke_passed ??
                            (run.smoke_checks ?? []).filter((s) => s.passed).length;
                          const runPassed =
                            run.summary?.all_passed ?? run.status === "passed";
                          const isSelected = activeRun.run_id === run.run_id;
                          return (
                            <tr
                              key={run.run_id}
                              onClick={() => setSelectedRunId(run.run_id)}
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
                )}
              </div>
            )}
          </TabsContent>

          {/* ================= TAB 2: Mode B Model / Prompt A/B Comparison ================= */}
          <TabsContent value="compare" className="space-y-5">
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
                  onValueChange={setProjectId}
                  triggerClassName="h-8 w-52 text-xs font-sans"
                  options={projectOptions}
                />
                <Button
                  type="button"
                  variant="outline"
                  size="sm"
                  disabled={loadingCompare}
                  onClick={() => void loadComparison(projectId)}
                  className="cyber-btn-ghost h-8"
                >
                  <RefreshCw
                    className={cn(
                      "h-3.5 w-3.5 mr-1.5",
                      loadingCompare && "motion-safe:animate-spin",
                    )}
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
                        <th
                          scope="col"
                          className="px-3 py-2.5 text-right font-medium whitespace-nowrap"
                        >
                          {translate("agent:benchmarkColRuns", { defaultValue: "任务数" })}
                        </th>
                        <th
                          scope="col"
                          className="px-3 py-2.5 text-right font-medium whitespace-nowrap"
                        >
                          {translate("agent:benchmarkColActiveFindings", {
                            defaultValue: "有效漏洞",
                          })}
                        </th>
                        <th
                          scope="col"
                          className="px-3 py-2.5 text-right font-medium whitespace-nowrap"
                        >
                          {translate("agent:benchmarkColFpRejectRate", {
                            defaultValue: "误报拦截率",
                          })}
                        </th>
                        <th
                          scope="col"
                          className="px-3 py-2.5 text-right font-medium whitespace-nowrap"
                        >
                          {translate("agent:benchmarkColDynamicProofRate", {
                            defaultValue: "动态实测率 (A/B)",
                          })}
                        </th>
                        <th
                          scope="col"
                          className="px-3 py-2.5 text-right font-medium whitespace-nowrap"
                        >
                          {translate("agent:benchmarkColTotalTokens", {
                            defaultValue: "总 Token",
                          })}
                        </th>
                        <th
                          scope="col"
                          className="px-3 py-2.5 text-right font-medium whitespace-nowrap"
                        >
                          {translate("agent:benchmarkColTokensPerFinding", {
                            defaultValue: "Token/漏洞",
                          })}
                        </th>
                        <th
                          scope="col"
                          className="px-3 py-2.5 text-right font-medium whitespace-nowrap"
                        >
                          {translate("agent:benchmarkColAvgDuration", {
                            defaultValue: "平均耗时",
                          })}
                        </th>
                        <th
                          scope="col"
                          className="py-2.5 pl-3 text-right font-medium whitespace-nowrap"
                        >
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
          </TabsContent>
        </Tabs>
      </div>
    </div>
  );
}
