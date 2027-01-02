import { useMemo, useState } from "react";
import { useTranslation } from "react-i18next";
import type { AgentTask, AuditSastSignal, AuditSlice } from "@/shared/api/agentTasks";
import { isTaskRunning } from "../utils";
import { AuthzAndSecondOrderSection } from "./stage-baseline/AuthzAndSecondOrderSection";
import { BusinessLogicAndFrameworkSection } from "./stage-baseline/BusinessLogicAndFrameworkSection";
import {
  countTruthSqlInterpolated,
  deriveBusinessLogicAnomalies,
  deriveBusinessLogicTotal,
  deriveCodeStats,
  deriveDangerousOps,
  deriveDependencyCves,
  deriveEntrypointDirs,
  deriveFilesScanned,
  deriveFirstSignalIdByRule,
  deriveFrameworkTruth,
  deriveFullstackGaps,
  deriveGadgetReachability,
  deriveLiveAuthzProbe,
  deriveLiveConfirmationGate,
  derivePoisoningAlerts,
  deriveQualityPerfBaseline,
  deriveScaSummary,
  deriveSecondOrderBridges,
  deriveSignalRules,
  deriveTopCodeLanguages,
  getAuthzVerdictLabel,
} from "./stage-baseline/baselineSelectors";
import { BaselineSummarySection } from "./stage-baseline/BaselineSummarySection";
import { DistributionsSection } from "./stage-baseline/DistributionsSection";
import { GadgetAndFullstackSection } from "./stage-baseline/GadgetAndFullstackSection";
import {
  asReconModel,
  asScanBreakdown,
  DEFAULT_BIZLOGIC_ROWS,
  DEFAULT_SCA_ROWS,
} from "./stage-baseline/helpers";
import { IncrementalIndexStrip } from "./stage-baseline/IncrementalIndexStrip";
import { PoisoningAlertsStrip } from "./stage-baseline/PoisoningAlertsStrip";
import { ReachableScaSection } from "./stage-baseline/ReachableScaSection";
import { SignalTriageTableSection } from "./stage-baseline/SignalTriageTableSection";

export interface StageBaselineViewProps {
  task: AgentTask;
  signals: AuditSastSignal[] | null;
  slices: AuditSlice[] | null;
  onOpenSignal?: (signalId: string) => void;
  onJumpSignals?: () => void;
}

export function StageBaselineView({
  task,
  signals,
  slices,
  onOpenSignal,
  onJumpSignals,
}: StageBaselineViewProps) {
  const { t: translate, i18n } = useTranslation();
  const isZh = (i18n.resolvedLanguage || i18n.language || "").toLowerCase().startsWith("zh");

  const [expandScaList, setExpandScaList] = useState(true);
  const [showAllSca, setShowAllSca] = useState(false);
  const [expandBizLogic, setExpandBizLogic] = useState(false);
  const [expandTruth, setExpandTruth] = useState(false);
  const [expandAuthz, setExpandAuthz] = useState(false);
  const [expandSecondOrder, setExpandSecondOrder] = useState(false);
  const [expandGadgets, setExpandGadgets] = useState(false);
  const [expandFullstack, setExpandFullstack] = useState(false);

  const scanBreakdown = useMemo(
    () => asScanBreakdown(task.repo_stats?.scan_breakdown),
    [task.repo_stats],
  );
  const reconModel = useMemo(
    () =>
      asReconModel(task.repo_stats?.recon_model) ??
      asReconModel(task.attack_surface_summary?.recon_model),
    [task.repo_stats, task.attack_surface_summary],
  );
  const codeStats = useMemo(
    () => deriveCodeStats(task.attack_surface_summary),
    [task.attack_surface_summary],
  );
  const topCodeLanguages = useMemo(() => deriveTopCodeLanguages(codeStats), [codeStats]);
  const qualityPerfMetrics = useMemo(
    () =>
      deriveQualityPerfBaseline(
        task.attack_surface_summary,
        task.repo_stats,
        (task as { audit_domain?: string | null }).audit_domain,
      ),
    [task.attack_surface_summary, task.repo_stats, task],
  );
  const firstSignalIdByRule = useMemo(() => deriveFirstSignalIdByRule(signals), [signals]);

  const filesScanned = useMemo(
    () =>
      deriveFilesScanned(
        scanBreakdown?.files_scanned,
        reconModel?.summary?.files_indexed,
        task.indexed_files,
        task.total_files,
      ),
    [
      scanBreakdown?.files_scanned,
      reconModel?.summary?.files_indexed,
      task.indexed_files,
      task.total_files,
    ],
  );

  const entrypointDirs = useMemo(
    () =>
      deriveEntrypointDirs(
        scanBreakdown?.entrypoint_dirs,
        task.attack_surface_summary,
        slices,
        reconModel?.route_anomalies,
      ),
    [
      scanBreakdown?.entrypoint_dirs,
      task.attack_surface_summary,
      slices,
      reconModel?.route_anomalies,
    ],
  );

  const entrypointsTotal = useMemo(() => {
    if (typeof scanBreakdown?.entrypoints_total === "number") return scanBreakdown.entrypoints_total;
    if (typeof reconModel?.summary?.entrypoints_count === "number") {
      return reconModel.summary.entrypoints_count;
    }
    return entrypointDirs.reduce((sum, item) => sum + item.count, 0);
  }, [scanBreakdown?.entrypoints_total, reconModel?.summary?.entrypoints_count, entrypointDirs]);

  const entrypointDirCount = useMemo(() => {
    if (typeof scanBreakdown?.entrypoint_dir_count === "number") {
      return scanBreakdown.entrypoint_dir_count;
    }
    return entrypointDirs.length;
  }, [scanBreakdown?.entrypoint_dir_count, entrypointDirs.length]);

  const dangerousOps = useMemo(
    () => deriveDangerousOps(scanBreakdown?.dangerous_ops, reconModel?.offline_hits, signals, isZh),
    [scanBreakdown?.dangerous_ops, reconModel?.offline_hits, signals, isZh],
  );

  const dangerousOpsTotal = useMemo(() => {
    if (typeof scanBreakdown?.dangerous_ops_total === "number") {
      return scanBreakdown.dangerous_ops_total;
    }
    if (typeof reconModel?.summary?.offline_hits_count === "number") {
      return reconModel.summary.offline_hits_count;
    }
    return dangerousOps.reduce((sum, item) => sum + item.count, 0);
  }, [scanBreakdown?.dangerous_ops_total, reconModel?.summary?.offline_hits_count, dangerousOps]);

  const dangerousOpCategories = useMemo(() => {
    if (typeof scanBreakdown?.dangerous_op_categories === "number") {
      return scanBreakdown.dangerous_op_categories;
    }
    return new Set(dangerousOps.map((item) => item.category).filter(Boolean)).size;
  }, [scanBreakdown?.dangerous_op_categories, dangerousOps]);

  const signalRules = useMemo(
    () => deriveSignalRules(scanBreakdown?.signal_rules, signals, reconModel?.offline_hits, isZh),
    [scanBreakdown?.signal_rules, signals, reconModel?.offline_hits, isZh],
  );

  const totalSignalHits = useMemo(() => {
    if (signals && signals.length > 0) return signals.length;
    if (task.signals_total > 0) return task.signals_total;
    return signalRules.reduce((sum, r) => sum + r.hits, 0);
  }, [signals, task.signals_total, signalRules]);

  const totalSignalTriaged = useMemo(() => {
    if (signals && signals.length > 0) {
      return signals.filter((s) => s.triage_status && s.triage_status !== "pending").length;
    }
    if (task.signals_triaged > 0) return task.signals_triaged;
    return signalRules.reduce((sum, r) => sum + r.triaged, 0);
  }, [signals, task.signals_triaged, signalRules]);

  const multiHopChainsCount = useMemo(() => {
    const rawChains = task.repo_stats?.call_chains;
    if (Array.isArray(rawChains) && rawChains.length > 0) return rawChains.length;
    return reconModel?.summary?.candidate_paths_count ?? 0;
  }, [task.repo_stats, reconModel?.summary?.candidate_paths_count]);

  const isBaselineRunning =
    isTaskRunning(task.status) &&
    ["baseline", "recon", "indexing", "initializing", ""].includes(
      (task.current_phase ?? "").toLowerCase(),
    );

  const sandboxLabel = useMemo(() => {
    if (task.verification_level === "sandbox") {
      return translate("agent:stageBaselineSandboxEnabled", { defaultValue: "沙箱已启用" });
    }
    if (task.verification_level === "analysis_only") {
      return translate("agent:stageBaselineAnalysisOnly", { defaultValue: "仅代码分析" });
    }
    return translate("agent:stageBaselineOfflineStatic", { defaultValue: "离线静态分析" });
  }, [task.verification_level, translate]);

  const stackTags = useMemo(() => {
    const langs = Array.isArray(reconModel?.languages) ? reconModel.languages : [];
    const fws = Array.isArray(reconModel?.frameworks) ? reconModel.frameworks : [];
    return [...langs, ...fws].filter((v): v is string => typeof v === "string" && v.trim().length > 0);
  }, [reconModel?.languages, reconModel?.frameworks]);

  const dependencyCves = useMemo(
    () => deriveDependencyCves(task.repo_stats, reconModel?.dependency_cves),
    [task.repo_stats, reconModel?.dependency_cves],
  );
  const scaSummary = useMemo(
    () => deriveScaSummary(dependencyCves, reconModel?.summary, task.repo_stats),
    [dependencyCves, reconModel?.summary, task.repo_stats],
  );

  const businessLogicAnomalies = useMemo(
    () =>
      deriveBusinessLogicAnomalies(
        task.repo_stats,
        task.attack_surface_summary,
        reconModel?.business_logic_anomalies,
      ),
    [task.repo_stats, task.attack_surface_summary, reconModel?.business_logic_anomalies],
  );
  const businessLogicTotal = useMemo(
    () =>
      deriveBusinessLogicTotal(businessLogicAnomalies.length, reconModel?.summary, task.repo_stats),
    [businessLogicAnomalies.length, reconModel?.summary, task.repo_stats],
  );

  const poisoningAlerts = useMemo(
    () => derivePoisoningAlerts(reconModel?.poisoning_alerts, task.repo_stats),
    [reconModel?.poisoning_alerts, task.repo_stats],
  );

  const liveGate = useMemo(
    () => deriveLiveConfirmationGate(task.attack_surface_summary, task.repo_stats),
    [task.attack_surface_summary, task.repo_stats],
  );
  const frameworkTruth = useMemo(
    () => deriveFrameworkTruth(task.attack_surface_summary, task.repo_stats),
    [task.attack_surface_summary, task.repo_stats],
  );
  const liveAuthzProbe = useMemo(
    () => deriveLiveAuthzProbe(task.attack_surface_summary, task.repo_stats),
    [task.attack_surface_summary, task.repo_stats],
  );
  const secondOrderBridges = useMemo(
    () => deriveSecondOrderBridges(task.attack_surface_summary, task.repo_stats),
    [task.attack_surface_summary, task.repo_stats],
  );
  const gadgetReachability = useMemo(
    () => deriveGadgetReachability(task.attack_surface_summary, task.repo_stats),
    [task.attack_surface_summary, task.repo_stats],
  );
  const fullstackGaps = useMemo(
    () => deriveFullstackGaps(task.attack_surface_summary, task.repo_stats),
    [task.attack_surface_summary, task.repo_stats],
  );
  const truthSqlInterpolatedCount = useMemo(
    () => countTruthSqlInterpolated(frameworkTruth),
    [frameworkTruth],
  );

  const visibleCves = showAllSca ? dependencyCves : dependencyCves.slice(0, DEFAULT_SCA_ROWS);
  const hiddenCvesCount = Math.max(0, dependencyCves.length - visibleCves.length);
  const visibleAnomalies = expandBizLogic
    ? businessLogicAnomalies
    : businessLogicAnomalies.slice(0, DEFAULT_BIZLOGIC_ROWS);
  const hiddenAnomaliesCount = Math.max(0, businessLogicAnomalies.length - visibleAnomalies.length);

  return (
    <div className="space-y-6">
      <BaselineSummarySection
        isBaselineRunning={isBaselineRunning}
        filesScanned={filesScanned}
        sandboxLabel={sandboxLabel}
        stackTags={stackTags}
        onJumpSignals={onJumpSignals}
        entrypointsTotal={entrypointsTotal}
        entrypointDirCount={entrypointDirCount}
        dangerousOpsTotal={dangerousOpsTotal}
        dangerousOpCategories={dangerousOpCategories}
        totalSignalHits={totalSignalHits}
        signalRulesCount={signalRules.length}
        multiHopChainsCount={multiHopChainsCount}
        codeStats={codeStats}
        topCodeLanguages={topCodeLanguages}
        qualityPerfMetrics={qualityPerfMetrics}
      />

      <IncrementalIndexStrip repoStats={task.repo_stats} />

      <PoisoningAlertsStrip poisoningAlerts={poisoningAlerts} />

      <SignalTriageTableSection
        signalRules={signalRules}
        totalSignalTriaged={totalSignalTriaged}
        totalSignalHits={totalSignalHits}
        firstSignalIdByRule={firstSignalIdByRule}
        onOpenSignal={onOpenSignal}
        onJumpSignals={onJumpSignals}
      />

      <DistributionsSection
        dangerousOps={dangerousOps}
        dangerousOpsTotal={dangerousOpsTotal}
        entrypointDirs={entrypointDirs}
        entrypointsTotal={entrypointsTotal}
      />

      <ReachableScaSection
        scaSummary={scaSummary}
        dependencyCves={dependencyCves}
        visibleCves={visibleCves}
        hiddenCvesCount={hiddenCvesCount}
        expandScaList={expandScaList}
        setExpandScaList={setExpandScaList}
        showAllSca={showAllSca}
        setShowAllSca={setShowAllSca}
      />

      <BusinessLogicAndFrameworkSection
        businessLogicAnomalies={businessLogicAnomalies}
        businessLogicTotal={businessLogicTotal}
        visibleAnomalies={visibleAnomalies}
        hiddenAnomaliesCount={hiddenAnomaliesCount}
        expandBizLogic={expandBizLogic}
        setExpandBizLogic={setExpandBizLogic}
        liveGate={liveGate}
        frameworkTruth={frameworkTruth}
        truthSqlInterpolatedCount={truthSqlInterpolatedCount}
        expandTruth={expandTruth}
        setExpandTruth={setExpandTruth}
      />

      <AuthzAndSecondOrderSection
        liveAuthzProbe={liveAuthzProbe}
        expandAuthz={expandAuthz}
        setExpandAuthz={setExpandAuthz}
        authzVerdictLabel={(verdict) => getAuthzVerdictLabel(translate, verdict)}
        secondOrderBridges={secondOrderBridges}
        expandSecondOrder={expandSecondOrder}
        setExpandSecondOrder={setExpandSecondOrder}
      />

      <GadgetAndFullstackSection
        gadgetReachability={gadgetReachability}
        expandGadgets={expandGadgets}
        setExpandGadgets={setExpandGadgets}
        fullstackGaps={fullstackGaps}
        expandFullstack={expandFullstack}
        setExpandFullstack={setExpandFullstack}
      />
    </div>
  );
}
