import { isAxiosError } from "axios";
import { useCallback, useMemo, useState } from "react";
import { useTranslation } from "react-i18next";
import { useSearchParams } from "react-router-dom";
import { toast } from "sonner";
import { cancelAgentTask, resumeAgentTask } from "@/shared/api/agentTasks";
import type { SourceLocationTarget } from "@/shared/api/interactiveWorkbench";
import { useAuth } from "@/shared/context/AuthContext";
import { useTaskPermissions } from "@/shared/utils/permissions";
import type { CopilotContextTarget } from "../components/AuditCopilotDrawer";
import type {
  SourceCodeCopilotContext,
  TaintStepLocation,
} from "../components/SourceCodeDrawer";
import type { StageKey } from "../components/StagePipelineHeader";
import { useAgentAuditState } from "../hooks/useAgentAuditState";
import { useWorkbenchShortcuts } from "../hooks/useWorkbenchShortcuts";
import { extractTaintSteps } from "./helpers";

export type WorkbenchViewMode = "stages" | "debug";

export function useWorkbenchController(taskId: string) {
  const { t: translate } = useTranslation();
  const audit = useAgentAuditState(taskId);
  const { user } = useAuth();
  const { canCancel, canScan, canTriage } = useTaskPermissions(
    audit.task.data,
    user,
  );
  const [searchParams, setSearchParams] = useSearchParams();
  const [viewMode, setViewModeState] = useState<WorkbenchViewMode>(() =>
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
  const [sourcePreview, setSourcePreview] =
    useState<SourceLocationTarget | null>(null);
  const [overrideTaintSteps, setOverrideTaintSteps] = useState<
    TaintStepLocation[] | null
  >(null);
  const [activeStepIndex, setActiveStepIndex] = useState(0);
  const [copilotOpen, setCopilotOpen] = useState(false);
  const [copilotContext, setCopilotContext] =
    useState<CopilotContextTarget | null>(null);
  const [compareOpen, setCompareOpen] = useState(false);
  const [shortcutsOpen, setShortcutsOpen] = useState(false);

  const setViewMode = useCallback(
    (next: WorkbenchViewMode) => {
      setViewModeState(next);
      setSearchParams(
        (prev) => {
          const updated = new URLSearchParams(prev);
          if (next === "debug") updated.set("view", "debug");
          else updated.delete("view");
          return updated;
        },
        { replace: true },
      );
    },
    [setSearchParams],
  );

  const toggleViewMode = useCallback(() => {
    setViewMode(viewMode === "stages" ? "debug" : "stages");
  }, [viewMode, setViewMode]);

  const selectAgent = useCallback(
    (id: string) => {
      setAgent(id);
      setSideTab("tree");
      if (id) {
        setTab("trace");
        if (audit.v2) setViewMode("debug");
      }
    },
    [audit.v2, setViewMode],
  );

  const selectSideTab = useCallback((key: string) => {
    setAgent("");
    setSideTab(key);
  }, []);

  const selectSignal = useCallback(
    (id: string) => {
      setSignalId(id);
      setTab("signals");
      if (audit.v2) setViewMode("debug");
    },
    [audit.v2, setViewMode],
  );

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

  const handleDebugTabChange = useCallback((key: string) => {
    setTab(key);
    setFocusId(null);
    setSignalId(null);
  }, []);

  const handleStatsFindings = useCallback(() => {
    setFocusId(null);
    setTab("findings");
  }, []);

  const { data: findings, refresh: refreshFindings } = audit.findings;
  const findingsById = useMemo(() => {
    const byId = new Map(findings?.map((finding) => [finding.id, finding]));
    for (const finding of findings ?? []) {
      if (finding.candidate_id) byId.set(finding.candidate_id, finding);
    }
    return byId;
  }, [findings]);

  const selectFinding = useCallback(
    (id: string) => {
      const finding = findingsById.get(id);
      if (!finding) refreshFindings();
      setFocusId(finding?.id ?? id);
      if (audit.v2 && viewMode === "stages") {
        setManualStage("reporting");
      } else {
        setTab("findings");
      }
    },
    [audit.v2, findingsById, refreshFindings, viewMode],
  );

  const navigableFindings = useMemo(
    () =>
      (findings ?? []).filter(
        (f) => !audit.v2 || f.critic_verdict !== "rejected_fp",
      ),
    [findings, audit.v2],
  );

  const focusedFinding = focusId ? findingsById.get(focusId) : undefined;
  const focusedTaintSteps = useMemo(
    () => extractTaintSteps(focusedFinding),
    [focusedFinding],
  );

  const drawerTaintSteps = useMemo(() => {
    if (!sourcePreview) return undefined;
    if (overrideTaintSteps && overrideTaintSteps.length > 0) {
      return overrideTaintSteps;
    }
    if (focusedTaintSteps.length === 0) return undefined;
    const matchesStep = focusedTaintSteps.some(
      (step) => step.file === sourcePreview.filePath,
    );
    const matchesFindingFile = Boolean(
      focusedFinding?.file_path &&
        focusedFinding.file_path === sourcePreview.filePath,
    );
    return matchesStep || matchesFindingFile ? focusedTaintSteps : undefined;
  }, [sourcePreview, overrideTaintSteps, focusedTaintSteps, focusedFinding]);

  const openSourcePreview = useCallback(
    (loc: SourceLocationTarget) => {
      setOverrideTaintSteps(null);
      setSourcePreview(loc);
      const matchIndex = focusedTaintSteps.findIndex(
        (step) =>
          step.file === loc.filePath &&
          (!loc.lineStart || step.line === loc.lineStart),
      );
      setActiveStepIndex(matchIndex >= 0 ? matchIndex : 0);
    },
    [focusedTaintSteps],
  );

  const handleOpenHopSource = useCallback(
    (
      step: TaintStepLocation,
      allSteps: TaintStepLocation[],
      stepIndex: number,
    ) => {
      const resolvedSteps = allSteps.length > 0 ? allSteps : [step];
      const clamped =
        stepIndex >= 0 && stepIndex < resolvedSteps.length ? stepIndex : 0;
      setOverrideTaintSteps(resolvedSteps);
      setActiveStepIndex(clamped);
      setSourcePreview({
        filePath: step.file,
        lineStart: step.line,
        lineEnd: step.line,
      });
    },
    [],
  );

  const closeSourcePreview = useCallback(() => {
    setSourcePreview(null);
    setOverrideTaintSteps(null);
  }, []);

  const handleAskCopilotFromSource = useCallback(
    (ctx: SourceCodeCopilotContext) => {
      setCopilotContext(ctx);
      closeSourcePreview();
      setCopilotOpen(true);
    },
    [closeSourcePreview],
  );

  const handleSelectFindingFromDrawer = useCallback(
    (id: string) => {
      closeSourcePreview();
      setCopilotOpen(false);
      setCompareOpen(false);
      selectFinding(id);
    },
    [closeSourcePreview, selectFinding],
  );

  const stepFindingBy = useCallback(
    (delta: 1 | -1) => {
      if (navigableFindings.length === 0) return;
      const currentIdx = focusId
        ? navigableFindings.findIndex((f) => f.id === focusId)
        : -1;
      const nextIdx =
        currentIdx === -1
          ? delta === 1
            ? 0
            : navigableFindings.length - 1
          : (currentIdx + delta + navigableFindings.length) %
            navigableFindings.length;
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
    const existing = document.querySelector<HTMLInputElement>(
      'input[type="search"]',
    );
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
    onNextFinding:
      navigableFindings.length > 0 ? () => stepFindingBy(1) : undefined,
    onPrevFinding:
      navigableFindings.length > 0 ? () => stepFindingBy(-1) : undefined,
    onNextHop:
      drawerTaintSteps && drawerTaintSteps.length > 0
        ? () => stepHopBy(1)
        : undefined,
    onPrevHop:
      drawerTaintSteps && drawerTaintSteps.length > 0
        ? () => stepHopBy(-1)
        : undefined,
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
    } catch {
      toast.error(translate("agent:couldNotStopTask"));
    } finally {
      setCancelling(false);
    }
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
    } finally {
      setResuming(false);
    }
  }

  return {
    audit,
    canCancel,
    canScan,
    canTriage,
    viewMode,
    setViewMode,
    toggleViewMode,
    manualStage,
    setManualStage,
    tab,
    sideTab,
    signalId,
    agent,
    focusId,
    exportOpen,
    setExportOpen,
    cancelling,
    resuming,
    sourcePreview,
    activeStepIndex,
    setActiveStepIndex,
    copilotOpen,
    setCopilotOpen,
    copilotContext,
    setCopilotContext,
    compareOpen,
    setCompareOpen,
    shortcutsOpen,
    setShortcutsOpen,
    findingsById,
    drawerTaintSteps,
    selectAgent,
    selectSideTab,
    selectSignal,
    jumpSignals,
    openDebugTrace,
    selectSlice,
    selectFinding,
    handleDebugTabChange,
    handleStatsFindings,
    openSourcePreview,
    handleOpenHopSource,
    closeSourcePreview,
    handleAskCopilotFromSource,
    handleSelectFindingFromDrawer,
    cancel,
    resume,
  };
}
