import { useTranslation } from "react-i18next";
import { lazy, Suspense, useCallback, useEffect, useMemo, useRef, useState, useSyncExternalStore } from "react";
import { useParams, useSearchParams } from "react-router-dom";
import { isAxiosError } from "axios";
import { AlertTriangle, ChevronDown, Fingerprint, GitCompare, Layers, ListFilter, ShieldCheck, Sparkles, Terminal, X } from "lucide-react";
import { toast } from "sonner";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { cancelAgentTask, resumeAgentTask, type AgentFinding, type AgentTask } from "@/shared/api/agentTasks";
import type { SourceLocationTarget } from "@/shared/api/interactiveWorkbench";
import { cn } from "@/shared/utils/utils";
import CreateAgentTaskDialog from "@/components/agent/CreateAgentTaskDialog";
import { AgentErrorBoundary } from "./components/AgentErrorBoundary";
import { SplashScreen } from "./components/SplashScreen";
import { Header } from "./components/Header";
import { StatsPanel } from "./components/StatsPanel";
import { FindingsPanel } from "./components/FindingsPanel";
import { AuditSidebar } from "./components/AuditSidebar";
import { TraceSection } from "./components/LiveTrace";
import { SurfacePanel } from "./components/SurfacePanel";
import { SignalsPanel } from "./components/SignalsPanel";
import { SteeringBar } from "./components/SteeringBar";
import { ResourceView } from "./components/WorkbenchUI";
import ReportExportDialog from "./components/LazyReportExportDialog";
import { StagePipelineHeader, type StageKey } from "./components/StagePipelineHeader";
import { StageBaselineView } from "./components/StageBaselineView";
import { StageArchitectView } from "./components/StageArchitectView";
import { KeyboardShortcutsPopover } from "./components/KeyboardShortcutsPopover";
import { AttackPathHopSourceProvider } from "./components/AttackPathGraph";
import type { SourceCodeCopilotContext, TaintStepLocation } from "./components/SourceCodeDrawer";
import type { CopilotContextTarget } from "./components/AuditCopilotDrawer";
import {
  StageCriticView,
  StageHuntingView,
  StageReportingView,
  StageVerificationView,
} from "./components/StageExecutionViews";
import { LiveActivityRail } from "./components/LiveActivityRail";
import { useAuth } from "@/shared/context/AuthContext";
import { useTaskPermissions } from "@/shared/utils/permissions";
import { useAgentAuditState, type AgentAuditStateHook } from "./hooks/useAgentAuditState";
import { useWorkbenchShortcuts } from "./hooks/useWorkbenchShortcuts";
import type { TraceState } from "./trace";
import { extractInterruptionReasons, orderedEvidence, statusLabels } from "./workbench";
import { formatTitle } from "./utils";
import "./workbench.css";

const LazySourceCodeDrawer = lazy(() =>
  import("./components/SourceCodeDrawer").then((mod) => ({ default: mod.SourceCodeDrawer })),
);
const LazyAuditCopilotDrawer = lazy(() =>
  import("./components/AuditCopilotDrawer").then((mod) => ({ default: mod.AuditCopilotDrawer })),
);
const LazyRegressionComparePanel = lazy(() => import("./components/RegressionComparePanel"));

function normalizeTaintStep(raw: unknown): TaintStepLocation | null {
  if (!raw || typeof raw !== "object") return null;
  const rec = raw as Record<string, unknown>;
  const file =
    typeof rec.file === "string" && rec.file.trim()
      ? rec.file.trim()
      : typeof rec.file_path === "string" && rec.file_path.trim()
        ? rec.file_path.trim()
        : "";
  const lineRaw = rec.line ?? rec.line_start;
  const line = typeof lineRaw === "number" && Number.isFinite(lineRaw) && lineRaw > 0 ? Math.floor(lineRaw) : 0;
  if (!file || line <= 0) return null;
  const role = typeof rec.role === "string" && rec.role.trim() ? rec.role.trim() : "propagator";
  return {
    file,
    line,
    role,
    symbol: typeof rec.symbol === "string" && rec.symbol.trim() ? rec.symbol.trim() : undefined,
    access_path: typeof rec.access_path === "string" && rec.access_path.trim() ? rec.access_path.trim() : null,
    dispatch_kind: typeof rec.dispatch_kind === "string" && rec.dispatch_kind.trim() ? rec.dispatch_kind.trim() : null,
    snippet:
      typeof rec.snippet === "string"
        ? rec.snippet
        : typeof rec.code_snippet === "string"
          ? rec.code_snippet
          : null,
  };
}

function extractTaintSteps(finding: AgentFinding | undefined): TaintStepLocation[] {
  if (!finding) return [];
  const artifact = finding.verification_artifact as unknown as Record<string, unknown> | null | undefined;
  const metadata = finding.finding_metadata as unknown as Record<string, unknown> | null | undefined;
  const candidates: unknown[] = [
    artifact?.step_locations,
    metadata?.step_locations,
    finding.dataflow_path,
  ];
  for (const candidate of candidates) {
    if (!Array.isArray(candidate) || candidate.length === 0) continue;
    const normalized = candidate
      .map(normalizeTaintStep)
      .filter((item): item is TaintStepLocation => item !== null);
    if (normalized.length > 0) return normalized;
  }
  if (Array.isArray(finding.evidence_chain) && finding.evidence_chain.length > 0) {
    return orderedEvidence(finding.evidence_chain)
      .map(normalizeTaintStep)
      .filter((item): item is TaintStepLocation => item !== null);
  }
  return [];
}

const LEGACY_PARTIAL_MSG = "审计尚未完整完成，可点击断点续跑继续审计。";

const ROLE_DISPLAY_LABELS: Record<string, string> = {
  architect: "Architect",
  hunter: "Hunter",
  critic: "Critic",
  arbiter: "Arbiter",
  verifier: "Verifier",
  orchestrator: "Orchestrator",
};

function formatRoleLabel(role: string): string {
  return ROLE_DISPLAY_LABELS[role.toLowerCase()] ?? formatTitle(role);
}

function resolveDefaultStage(task: AgentTask): StageKey {
  const phase = (task.current_phase ?? "").trim().toLowerCase();
  if (phase === "baseline" || phase === "recon" || phase === "indexing" || phase === "initializing") {
    return "baseline";
  }
  if (phase === "architect" || phase === "planning") return "architect";
  if (phase === "hunting" || phase === "analyzing" || phase === "deep_hunt" || phase === "variant_expansion") {
    return "hunting";
  }
  if (phase === "critic" || phase === "review" || phase === "arbitration") return "critic";
  if (phase === "verification" || phase === "verifying") return "verification";
  if (phase === "reporting" || phase === "report" || phase === "completed") return "reporting";
  if (task.status === "completed") return "reporting";
  return "baseline";
}

function latestTraceTimestamp(state: TraceState): number | null {
  for (let i = state.rows.length - 1; i >= 0; i--) {
    const row = state.rows[i];
    if (row.kind === "tools") {
      for (let c = row.calls.length - 1; c >= 0; c--) {
        const started = row.calls[c].started;
        if (started) {
          const parsed = Date.parse(started);
          if (Number.isFinite(parsed)) return parsed;
        }
      }
    }
    if (row.timestamp) {
      const parsed = Date.parse(row.timestamp);
      if (Number.isFinite(parsed)) return parsed;
    }
  }
  return null;
}

function StageHeaderBridge({
  trace,
  task,
  findings,
  activeStage,
  onSelectStage,
  isRunning,
  viewMode,
  onToggleViewMode,
}: {
  trace: AgentAuditStateHook["trace"];
  task: AgentTask;
  findings: AgentFinding[] | null;
  activeStage: StageKey;
  onSelectStage: (stage: StageKey) => void;
  isRunning: boolean;
  viewMode: "stages" | "debug";
  onToggleViewMode: () => void;
}) {
  const lastActivityAt = useSyncExternalStore(
    trace.journal.subscribe,
    () => latestTraceTimestamp(trace.journal.getSnapshot()),
  );
  return (
    <StagePipelineHeader
      task={task}
      findings={findings}
      activeStage={activeStage}
      onSelectStage={onSelectStage}
      isRunning={isRunning}
      viewMode={viewMode}
      onToggleViewMode={onToggleViewMode}
      lastActivityAt={lastActivityAt}
    />
  );
}

function Workbench({ taskId, onNew }: { taskId: string; onNew: () => void }) {
  const { t: translate } = useTranslation();
  const audit = useAgentAuditState(taskId);
  const { user } = useAuth();
  const { canCancel, canScan, canTriage } = useTaskPermissions(audit.task.data, user);
  const [searchParams, setSearchParams] = useSearchParams();
  const [viewMode, setViewModeState] = useState<"stages" | "debug">(() =>
    searchParams.get("view") === "debug" ? "debug" : "stages",
  );
  const [manualStage, setManualStage] = useState<StageKey | null>(null);
  const [tab, setTab] = useState("trace");
  const [sideTab, setSideTab] = useState("tree");
  const [signalId, setSignalId] = useState<string | null>(null);
  const [agent, setAgent] = useState("");
  const [focusId, setFocusId] = useState<string | null>(null);
  const [exportOpen, setExportOpen] = useState(false);
  const [cancelling, setCancelling] = useState(false);
  const [resuming, setResuming] = useState(false);
  const [showInterruptDetails, setShowInterruptDetails] = useState(false);
  const [sourcePreview, setSourcePreview] = useState<SourceLocationTarget | null>(null);
  const [overrideTaintSteps, setOverrideTaintSteps] = useState<TaintStepLocation[] | null>(null);
  const [activeStepIndex, setActiveStepIndex] = useState(0);
  const [copilotOpen, setCopilotOpen] = useState(false);
  const [copilotContext, setCopilotContext] = useState<CopilotContextTarget | null>(null);
  const [compareOpen, setCompareOpen] = useState(false);
  const [shortcutsOpen, setShortcutsOpen] = useState(false);

  const setViewMode = useCallback((next: "stages" | "debug") => {
    setViewModeState(next);
    setSearchParams(
      prev => {
        const updated = new URLSearchParams(prev);
        if (next === "debug") updated.set("view", "debug");
        else updated.delete("view");
        return updated;
      },
      { replace: true },
    );
  }, [setSearchParams]);

  const toggleViewMode = useCallback(() => {
    setViewMode(viewMode === "stages" ? "debug" : "stages");
  }, [viewMode, setViewMode]);

  const selectAgent = useCallback((id: string) => {
    setAgent(id);
    setSideTab("tree");
    if (id) {
      setTab("trace");
      if (audit.v2) setViewMode("debug");
    }
  }, [audit.v2, setViewMode]);

  const selectSideTab = (key: string) => { setAgent(""); setSideTab(key); };
  const selectSignal = useCallback((id: string) => {
    setSignalId(id);
    setTab("signals");
    if (audit.v2) setViewMode("debug");
  }, [audit.v2, setViewMode]);

  const jumpSignals = useCallback(() => {
    setSignalId(null);
    setTab("signals");
    setViewMode("debug");
  }, [setViewMode]);

  const openDebugTrace = useCallback(() => {
    setAgent("");
    setTab("trace");
    setViewMode("debug");
  }, [setViewMode]);

  const selectSlice = useCallback((_sliceId: string) => {
    setManualStage("hunting");
  }, []);

  const { data: findings, refresh: refreshFindings } = audit.findings;
  const findingsById = useMemo(() => {
    const byId = new Map(findings?.map(finding => [finding.id, finding]));
    for (const finding of findings ?? []) {
      if (finding.candidate_id) byId.set(finding.candidate_id, finding);
    }
    return byId;
  }, [findings]);

  const selectFinding = useCallback((id: string) => {
    const finding = findingsById.get(id);
    if (!finding) refreshFindings();
    setFocusId(finding?.id ?? id);
    if (audit.v2 && viewMode === "stages") {
      setManualStage("reporting");
    } else {
      setTab("findings");
    }
  }, [audit.v2, findingsById, refreshFindings, viewMode]);

  const navigableFindings = useMemo(
    () => (findings ?? []).filter((f) => !audit.v2 || f.critic_verdict !== "rejected_fp"),
    [findings, audit.v2],
  );

  const focusedFinding = focusId ? findingsById.get(focusId) : undefined;
  const focusedTaintSteps = useMemo(() => extractTaintSteps(focusedFinding), [focusedFinding]);

  const drawerTaintSteps = useMemo(() => {
    if (!sourcePreview) return undefined;
    if (overrideTaintSteps && overrideTaintSteps.length > 0) return overrideTaintSteps;
    if (focusedTaintSteps.length === 0) return undefined;
    const matchesStep = focusedTaintSteps.some((step) => step.file === sourcePreview.filePath);
    const matchesFindingFile = Boolean(focusedFinding?.file_path && focusedFinding.file_path === sourcePreview.filePath);
    return matchesStep || matchesFindingFile ? focusedTaintSteps : undefined;
  }, [sourcePreview, overrideTaintSteps, focusedTaintSteps, focusedFinding]);

  const openSourcePreview = useCallback((loc: SourceLocationTarget) => {
    setOverrideTaintSteps(null);
    setSourcePreview(loc);
    const matchIndex = focusedTaintSteps.findIndex(
      (step) => step.file === loc.filePath && (!loc.lineStart || step.line === loc.lineStart),
    );
    setActiveStepIndex(matchIndex >= 0 ? matchIndex : 0);
  }, [focusedTaintSteps]);

  const handleOpenHopSource = useCallback(
    (step: TaintStepLocation, allSteps: TaintStepLocation[], stepIndex: number) => {
      const resolvedSteps = allSteps.length > 0 ? allSteps : [step];
      const clamped = stepIndex >= 0 && stepIndex < resolvedSteps.length ? stepIndex : 0;
      setOverrideTaintSteps(resolvedSteps);
      setActiveStepIndex(clamped);
      setSourcePreview({ filePath: step.file, lineStart: step.line, lineEnd: step.line });
    },
    [],
  );

  const closeSourcePreview = useCallback(() => {
    setSourcePreview(null);
    setOverrideTaintSteps(null);
  }, []);

  const handleAskCopilotFromSource = useCallback((ctx: SourceCodeCopilotContext) => {
    setCopilotContext(ctx);
    closeSourcePreview();
    setCopilotOpen(true);
  }, [closeSourcePreview]);

  const handleSelectFindingFromDrawer = useCallback((id: string) => {
    closeSourcePreview();
    setCopilotOpen(false);
    setCompareOpen(false);
    selectFinding(id);
  }, [closeSourcePreview, selectFinding]);

  const stepFindingBy = useCallback(
    (delta: 1 | -1) => {
      if (navigableFindings.length === 0) return;
      const currentIdx = focusId ? navigableFindings.findIndex((f) => f.id === focusId) : -1;
      const nextIdx =
        currentIdx === -1
          ? delta === 1
            ? 0
            : navigableFindings.length - 1
          : (currentIdx + delta + navigableFindings.length) % navigableFindings.length;
      selectFinding(navigableFindings[nextIdx].id);
    },
    [navigableFindings, focusId, selectFinding],
  );

  const stepHopBy = useCallback(
    (delta: 1 | -1) => {
      if (!drawerTaintSteps || drawerTaintSteps.length === 0) return;
      setActiveStepIndex((prev) =>
        Math.min(Math.max(prev + delta, 0), drawerTaintSteps.length - 1),
      );
    },
    [drawerTaintSteps],
  );

  const focusFindingsSearch = useCallback(() => {
    const existing = document.querySelector<HTMLInputElement>('input[type="search"]');
    if (existing) {
      existing.focus();
      return;
    }
    if (audit.v2 && viewMode === "stages") {
      setManualStage("reporting");
    } else {
      setTab("findings");
    }
    window.setTimeout(() => {
      document.querySelector<HTMLInputElement>('input[type="search"]')?.focus();
    }, 0);
  }, [audit.v2, viewMode]);

  const handleShortcutClose = useCallback(() => {
    if (shortcutsOpen) {
      setShortcutsOpen(false);
      return;
    }
    if (compareOpen && !sourcePreview && !copilotOpen) {
      setCompareOpen(false);
    }
  }, [shortcutsOpen, compareOpen, sourcePreview, copilotOpen]);

  useWorkbenchShortcuts({
    onNextFinding: navigableFindings.length > 0 ? () => stepFindingBy(1) : undefined,
    onPrevFinding: navigableFindings.length > 0 ? () => stepFindingBy(-1) : undefined,
    onNextHop: drawerTaintSteps && drawerTaintSteps.length > 0 ? () => stepHopBy(1) : undefined,
    onPrevHop: drawerTaintSteps && drawerTaintSteps.length > 0 ? () => stepHopBy(-1) : undefined,
    onFocusSearch: focusFindingsSearch,
    onToggleHelp: () => setShortcutsOpen((prev) => !prev),
    onClose:
      shortcutsOpen || (compareOpen && !sourcePreview && !copilotOpen)
        ? handleShortcutClose
        : undefined,
  });

  async function cancel() {
    if (!canCancel || !audit.v2 || cancelling) return;
    setCancelling(true);
    try {
      await cancelAgentTask(taskId);
      toast.success(translate("agent:stopRequested"));
      audit.task.refresh();
    } catch { toast.error(translate("agent:couldNotStopTask")); }
    finally { setCancelling(false); }
  }
  async function resume() {
    if (!canScan || !audit.v2 || audit.running || resuming) return;
    setResuming(true);
    try {
      await resumeAgentTask(taskId);
      toast.success(translate("agent:auditResumedFromTheLatestCheckpoint"));
      audit.task.refresh();
    } catch (error) {
      audit.task.refresh();
      audit.tree.refresh();
      audit.slices.refresh();
      if (isAxiosError(error) && error.response?.status === 409) {
        toast.info(translate("agent:taskAlreadyRunningSynced"));
      } else {
        const detail =
          isAxiosError(error) && typeof error.response?.data?.detail === "string"
            ? error.response.data.detail.trim()
            : "";
        toast.error(
          detail
            ? `${translate("agent:couldNotResumeFromCheckpoint")}: ${detail}`
            : translate("agent:couldNotResumeFromCheckpoint"),
        );
      }
    }
    finally { setResuming(false); }
  }
  const content = "custom-scrollbar min-h-0 min-w-0 overflow-y-auto p-4 lg:p-5";
  return <div className="audit-workbench flex min-h-screen min-w-0 flex-col bg-background text-foreground lg:h-dvh lg:min-h-0 lg:overflow-hidden">
    <ResourceView resource={audit.task} label={translate("common:auditTasks")}>{task => {
      const canResume = canScan && audit.v2 && !audit.running && (
        ["partial", "failed", "cancelled", "paused"].includes(task.status) || Boolean(task.error_message) ||
        (audit.slices.data?.some(s => s.status === "failed") ?? false) ||
        (task.slices_total > 0 && task.slices_completed === 0)
      );
      const effectiveViewMode: "stages" | "debug" = audit.v2 ? viewMode : "debug";
      const activeStage: StageKey = manualStage ?? resolveDefaultStage(task);
      const panels = [
        { key: "trace", label: translate("agent:liveTrace"), icon: Terminal },
        { key: "findings", label: translate("agent:findingsAndEvidenceChains"), icon: ShieldCheck, count: audit.findings.data?.filter(f => !audit.v2 || f.critic_verdict !== "rejected_fp").length ?? task.findings_count },
        ...(audit.v2 ? [{ key: "surface", label: translate("agent:attackSurfaceAndSharedBlackboard"), icon: Fingerprint },
          { key: "signals", label: translate("agent:sastSignalPool"), icon: ListFilter, count: audit.signals.data?.length ?? task.signals_total }] : []),
      ];
      const interruptionReasons = extractInterruptionReasons(task, audit.treeNodes);
      const isLegacyPartial = task.error_message === LEGACY_PARTIAL_MSG;
      const primaryReason = interruptionReasons[0];
      const displayErrorMessage =
        isLegacyPartial && primaryReason
          ? `${task.error_message} ${translate("agent:interruptionReasonInline", {
              reason: primaryReason.agent_name
                ? `[${formatTitle(primaryReason.agent_name)}] ${primaryReason.reason}`
                : primaryReason.reason,
            })}`
          : task.error_message;
      return <>
        <Header task={task} isRunning={audit.running} canCancel={canCancel} isCancelling={cancelling} onCancel={cancel}
          canResume={canResume} isResuming={resuming} onResume={resume} onExport={() => setExportOpen(true)} onNewAudit={onNew} />
        {audit.v2 && (
          <div className="flex shrink-0 items-center justify-end gap-2 border-b border-border/50 bg-card/60 px-4 py-1.5 lg:px-5">
            <button
              type="button"
              onClick={() => setCompareOpen(prev => !prev)}
              aria-expanded={compareOpen}
              aria-controls="regression-compare-drawer"
              className={cn(
                "inline-flex h-7 shrink-0 items-center gap-1.5 rounded border px-2.5 text-xs font-medium transition-colors",
                compareOpen
                  ? "border-primary bg-primary/10 text-primary"
                  : "border-border/70 bg-transparent text-muted-foreground hover:border-primary/60 hover:bg-surface-hover hover:text-foreground",
              )}
            >
              <GitCompare className="size-3.5 text-primary" />
              <span>{translate("agent:compareButtonLabel", { defaultValue: "Compare" })}</span>
            </button>
            <KeyboardShortcutsPopover open={shortcutsOpen} onOpenChange={setShortcutsOpen} />
            <button
              type="button"
              onClick={() => setCopilotOpen(prev => !prev)}
              aria-expanded={copilotOpen}
              aria-controls="audit-copilot-drawer"
              className={cn(
                "inline-flex h-7 shrink-0 items-center gap-1.5 rounded border px-2.5 text-xs font-medium transition-colors",
                copilotOpen
                  ? "border-primary bg-primary/10 text-primary"
                  : "border-border/70 bg-transparent text-muted-foreground hover:border-primary/60 hover:bg-surface-hover hover:text-foreground",
              )}
            >
              <Sparkles className="size-3.5 text-primary" />
              <span>{translate("agent:copilotToggleButton", { defaultValue: "Copilot" })}</span>
            </button>
          </div>
        )}
        {displayErrorMessage && <div role="alert" className="shrink-0 border-b border-destructive/30 bg-destructive/5 px-4 py-1.5 text-xs text-destructive">
          <div className="flex flex-wrap items-center gap-2">
            <AlertTriangle className="size-3.5 shrink-0" />
            <span className="max-h-20 min-w-0 flex-1 overflow-auto break-words">{displayErrorMessage}</span>
            {interruptionReasons.length > 0 && (
              <button
                type="button"
                aria-expanded={showInterruptDetails}
                onClick={() => setShowInterruptDetails(prev => !prev)}
                className="inline-flex shrink-0 items-center gap-1 rounded border border-destructive/35 px-2 py-0.5 text-[11px] font-medium text-destructive transition-colors hover:bg-destructive/10"
              >
                <span>
                  {showInterruptDetails
                    ? translate("agent:hideInterruptionDetails")
                    : translate("agent:interruptionDetails", { count: interruptionReasons.length })}
                </span>
                <ChevronDown className={`size-3 transition-transform ${showInterruptDetails ? "rotate-180" : ""}`} />
              </button>
            )}
          </div>
          {showInterruptDetails && interruptionReasons.length > 0 && (
            <ul className="mt-2 space-y-1.5 border-t border-destructive/20 pt-2">
              {interruptionReasons.map((item, idx) => (
                <li key={`${item.agent_id ?? "warn"}-${idx}`} className="flex flex-wrap items-start gap-x-2 gap-y-1 text-[11px]">
                  <span className="font-mono font-semibold text-destructive">
                    {item.role ? `[${formatRoleLabel(item.role)}${item.agent_name ? ` · ${formatTitle(item.agent_name)}` : ""}]` : item.agent_name ? `[${formatTitle(item.agent_name)}]` : "•"}
                  </span>
                  {item.status && (
                    <span className="font-mono text-destructive/80">
                      {statusLabels[item.status] ?? item.status}
                    </span>
                  )}
                  <span className="min-w-0 flex-1 break-words text-foreground/90">{item.reason}</span>
                  {item.agent_id && (
                    <button
                      type="button"
                      onClick={() => selectAgent(item.agent_id!)}
                      className="shrink-0 rounded border border-destructive/30 px-1.5 py-0.5 font-mono text-[10px] text-destructive hover:bg-destructive/10"
                    >
                      {translate("agent:inspectFailedAgent")}
                    </button>
                  )}
                </li>
              ))}
            </ul>
          )}
        </div>}
        {audit.v2 && (
          <SteeringBar
            taskId={taskId}
            status={task.status}
            engineMode={task.engine_mode}
            running={audit.running}
            canControl={canScan || canCancel}
            onRefresh={audit.task.refresh}
          />
        )}
        <AttackPathHopSourceProvider value={handleOpenHopSource}>
          {effectiveViewMode === "stages" ? (
          <>
            <StageHeaderBridge
              trace={audit.trace}
              task={task}
              findings={audit.findings.data}
              activeStage={activeStage}
              onSelectStage={setManualStage}
              isRunning={audit.running}
              viewMode="stages"
              onToggleViewMode={toggleViewMode}
            />
            <div className="flex min-h-0 min-w-0 flex-1 flex-col lg:flex-row lg:overflow-hidden">
              <main
                aria-label={translate("agent:auditWorkbench")}
                className="audit-main custom-scrollbar min-h-0 min-w-0 flex-1 overflow-y-auto bg-background p-4 lg:p-6"
              >
                {activeStage === "baseline" && (
                  <StageBaselineView
                    task={task}
                    signals={audit.signals.data}
                    slices={audit.slices.data}
                    onOpenSignal={selectSignal}
                    onJumpSignals={jumpSignals}
                  />
                )}
                {activeStage === "architect" && (
                  <StageArchitectView
                    task={task}
                    slices={audit.slices.data}
                    notes={audit.blackboard.data}
                    onSelectSlice={selectSlice}
                    onOpenSource={openSourcePreview}
                  />
                )}
                {activeStage === "hunting" && (
                  <StageHuntingView
                    task={task}
                    slices={audit.slices.data}
                    treeNodes={audit.treeNodes}
                    notes={audit.blackboard.data}
                    onSelectAgent={selectAgent}
                    onSelectFinding={selectFinding}
                  />
                )}
                {activeStage === "critic" && (
                  <StageCriticView
                    task={task}
                    findings={audit.findings.data}
                    onSelectFinding={selectFinding}
                  />
                )}
                {activeStage === "verification" && (
                  <StageVerificationView
                    task={task}
                    findings={audit.findings.data}
                    onSelectFinding={selectFinding}
                  />
                )}
                {activeStage === "reporting" && (
                  <StageReportingView
                    task={task}
                    findings={audit.findings.data}
                    treeNodes={audit.treeNodes}
                    legacy={!audit.v2}
                    canTriage={canTriage}
                    focusId={focusId}
                    refreshFindings={audit.findings.refresh}
                    projectId={task.project_id}
                    canVerify={canTriage || canScan}
                    onSelectFinding={selectFinding}
                  />
                )}
              </main>
              <LiveActivityRail
                task={task}
                findings={audit.findings.data}
                trace={audit.trace}
                treeNodes={audit.treeNodes}
                isRunning={audit.running}
                onSelectFinding={selectFinding}
                onOpenDebugTrace={openDebugTrace}
              />
            </div>
          </>
        ) : (
          <div className="flex min-h-0 min-w-0 flex-1 flex-col lg:flex-row lg:overflow-hidden">
            <Tabs value={tab} onValueChange={key => { setTab(key); setFocusId(null); setSignalId(null); }}
              className="audit-main min-h-0 min-w-0 flex-1 gap-0 border-border lg:overflow-hidden lg:border-r">
              <TraceSection active={tab === "trace"} trace={audit.trace} tree={audit.treeNodes} findingsById={findingsById}
                task={task} running={audit.running} agent={agent} onAgent={selectAgent} onFinding={selectFinding}>
                <div className="audit-tab-strip flex min-w-0 items-center justify-between gap-3">
                  <TabsList aria-label={translate("agent:auditWorkbench")} className="h-auto flex-1 flex-wrap items-center justify-start gap-x-4 gap-y-0 rounded-none border-0 bg-transparent p-0">
                    {panels.map(({ key, label, icon: Icon, count }) => <TabsTrigger key={key} value={key} aria-label={label}
                      className="h-10 flex-none gap-1.5 rounded-none border-0 border-b-2 border-transparent bg-transparent px-1 py-0 text-xs font-medium tracking-normal text-muted-foreground shadow-none transition-colors hover:text-foreground data-[state=active]:border-primary data-[state=active]:bg-transparent data-[state=active]:text-foreground data-[state=active]:shadow-none [&_svg]:size-3.5">
                      <Icon className="size-3.5 shrink-0" /><span>{label}</span>
                      {count != null && <span className={key === "findings" ? "font-mono text-[11px] tabular-nums text-severity-critical" : "font-mono text-[11px] tabular-nums text-muted-foreground"}>{count}</span>}
                    </TabsTrigger>)}
                  </TabsList>
                  {audit.v2 && (
                    <button
                      type="button"
                      onClick={() => setViewMode("stages")}
                      aria-pressed={false}
                      className="inline-flex h-7 shrink-0 items-center gap-1.5 rounded border border-border/70 bg-transparent px-2.5 text-xs font-medium text-muted-foreground transition-colors hover:border-primary/60 hover:bg-surface-hover hover:text-foreground"
                    >
                      <Layers className="size-3.5 text-primary" />
                      <span>{translate("agent:stageViewStages", { defaultValue: "阶段全景" })}</span>
                    </button>
                  )}
                </div>
              </TraceSection>
              <TabsContent value="findings" className={content}>
                <ResourceView resource={audit.findings} label={translate("agent:vulnerabilityFindings")}>{findings => <FindingsPanel key={focusId} findings={findings} legacy={!audit.v2} canTriage={canTriage} projectId={task.project_id} canVerify={canTriage || canScan} focusId={focusId} refresh={audit.findings.refresh} onOpenSource={openSourcePreview} />}</ResourceView>
              </TabsContent>
              {audit.v2 && <>
                <TabsContent value="surface" className={content}>
                  <ResourceView resource={audit.blackboard} label={translate("agent:sharedBlackboard")}>{notes => <SurfacePanel task={task} notes={notes} signals={audit.signals.data} onSignal={selectSignal} onSelectFinding={selectFinding} />}</ResourceView>
                </TabsContent>
                <TabsContent value="signals" className={content}>
                  <ResourceView resource={audit.signals} label={translate("agent:sastSignals")}>{signals => <SignalsPanel key={signalId} signals={signals} focusId={signalId} onFinding={selectFinding} />}</ResourceView>
                </TabsContent>
              </>}
            </Tabs>
            <aside aria-label={translate("agent:auditNavigation")} className="flex min-h-0 w-full shrink-0 flex-col border-t border-border bg-background lg:w-[320px] lg:border-t-0 xl:w-[360px]">
              <AuditSidebar audit={audit} agent={agent} onAgent={selectAgent} tab={sideTab} onTab={selectSideTab} />
              <StatsPanel task={task} findings={audit.findings.data} onFindings={() => { setFocusId(null); setTab("findings"); }} />
            </aside>
          </div>
        )}
        </AttackPathHopSourceProvider>
        {exportOpen && <ReportExportDialog open={exportOpen} onOpenChange={setExportOpen} task={task} findings={audit.findings.data ?? []} />}
        {audit.v2 && (
          <>
            {compareOpen && (
              <div className="fixed inset-0 z-40 flex justify-end">
                <div
                  aria-hidden="true"
                  onClick={() => setCompareOpen(false)}
                  className="fixed inset-0 bg-background/50 backdrop-blur-[1px]"
                />
                <aside
                  id="regression-compare-drawer"
                  role="dialog"
                  aria-modal="true"
                  aria-label={translate("agent:compareDrawerTitle", {
                    defaultValue: "Regression Compare Workbench",
                  })}
                  className="relative z-10 flex h-full w-full max-w-3xl flex-col border-l border-border bg-card text-foreground shadow-xl"
                >
                  <div className="flex shrink-0 items-center justify-between gap-2 border-b border-border/60 px-4 py-3">
                    <div className="flex items-center gap-2">
                      <GitCompare className="size-4 text-primary" />
                      <h2 className="text-sm font-semibold">
                        {translate("agent:compareDrawerTitle", {
                          defaultValue: "Regression Compare Workbench",
                        })}
                      </h2>
                    </div>
                    <button
                      type="button"
                      aria-label={translate("agent:compareDrawerClose", {
                        defaultValue: "Close regression compare",
                      })}
                      onClick={() => setCompareOpen(false)}
                      className="inline-flex size-7 items-center justify-center rounded text-muted-foreground hover:bg-surface-hover hover:text-foreground"
                    >
                      <X className="size-4" />
                    </button>
                  </div>
                  <div className="custom-scrollbar min-h-0 flex-1 overflow-y-auto p-4">
                    <Suspense
                      fallback={
                        <div role="status" className="py-8 text-center text-xs text-muted-foreground">
                          {translate("common:uiLoading")}
                        </div>
                      }
                    >
                      <LazyRegressionComparePanel
                        taskId={taskId}
                        projectId={task.project_id}
                        onSelectFinding={handleSelectFindingFromDrawer}
                        onOpenSource={openSourcePreview}
                      />
                    </Suspense>
                  </div>
                </aside>
              </div>
            )}
            {copilotOpen && (
              <Suspense fallback={null}>
                <LazyAuditCopilotDrawer
                  taskId={taskId}
                  open={copilotOpen}
                  onClose={() => setCopilotOpen(false)}
                  context={copilotContext}
                  onClearContext={() => setCopilotContext(null)}
                  onOpenSource={openSourcePreview}
                  onSelectFinding={handleSelectFindingFromDrawer}
                  onFindingsPromoted={() => audit.findings.refresh()}
                  disableEscape={Boolean(sourcePreview || shortcutsOpen)}
                />
              </Suspense>
            )}
            {sourcePreview && (
              <Suspense fallback={null}>
                <LazySourceCodeDrawer
                  taskId={taskId}
                  target={sourcePreview}
                  onClose={closeSourcePreview}
                  onAskCopilot={handleAskCopilotFromSource}
                  onSelectFinding={handleSelectFindingFromDrawer}
                  taintSteps={drawerTaintSteps}
                  activeStepIndex={drawerTaintSteps ? activeStepIndex : undefined}
                  onActiveStepChange={drawerTaintSteps ? setActiveStepIndex : undefined}
                />
              </Suspense>
            )}
          </>
        )}
      </>;
    }}</ResourceView>
  </div>;
}

export default function AgentAuditPage() {
  const { taskId } = useParams<{ taskId: string }>();
  const [searchParams] = useSearchParams();
  const prefillProjectId = searchParams.get("projectId") || undefined;
  const prefillTargetFile = searchParams.get("targetFile") || undefined;
  const hasPrefill = !taskId && Boolean(prefillProjectId || prefillTargetFile);
  const prefillKey = hasPrefill ? `${prefillProjectId ?? ""}\0${prefillTargetFile ?? ""}` : "";
  const [creating, setCreating] = useState(hasPrefill);
  const autoOpenedKeyRef = useRef(hasPrefill ? prefillKey : "");

  useEffect(() => {
    if (prefillKey && autoOpenedKeyRef.current !== prefillKey) {
      autoOpenedKeyRef.current = prefillKey;
      setCreating(true);
    }
  }, [prefillKey]);

  const openCreate = () => setCreating(true);
  return <AgentErrorBoundary key={taskId} taskId={taskId} onRetry={() => window.location.reload()}>
    {taskId ? <Workbench taskId={taskId} onNew={openCreate} /> : <SplashScreen onComplete={openCreate} />}
    {creating && (
      <CreateAgentTaskDialog
        open={creating}
        onOpenChange={setCreating}
        initialProjectId={prefillProjectId}
        initialTargetFile={prefillTargetFile}
      />
    )}
  </AgentErrorBoundary>;
}
