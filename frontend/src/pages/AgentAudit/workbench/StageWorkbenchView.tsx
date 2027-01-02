import { useSyncExternalStore } from "react";
import { useTranslation } from "react-i18next";
import type { AgentFinding, AgentTask } from "@/shared/api/agentTasks";
import type { SourceLocationTarget } from "@/shared/api/interactiveWorkbench";
import { LiveActivityRail } from "../components/LiveActivityRail";
import { StageArchitectView } from "../components/StageArchitectView";
import { StageBaselineView } from "../components/StageBaselineView";
import {
  StageCriticView,
  StageHuntingView,
  StageReportingView,
  StageVerificationView,
} from "../components/StageExecutionViews";
import {
  type StageKey,
  StagePipelineHeader,
} from "../components/StagePipelineHeader";
import type { AgentAuditStateHook } from "../hooks/useAgentAuditState";
import { latestTraceTimestamp } from "./helpers";
import type { WorkbenchViewMode } from "./useWorkbenchController";

interface StageHeaderBridgeProps {
  trace: AgentAuditStateHook["trace"];
  task: AgentTask;
  findings: AgentFinding[] | null;
  activeStage: StageKey;
  onSelectStage: (stage: StageKey) => void;
  isRunning: boolean;
  viewMode: WorkbenchViewMode;
  onToggleViewMode: () => void;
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
}: StageHeaderBridgeProps) {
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

interface StageWorkbenchViewProps {
  task: AgentTask;
  audit: AgentAuditStateHook;
  activeStage: StageKey;
  canTriage: boolean;
  canScan: boolean;
  focusId: string | null;
  onSelectStage: (stage: StageKey) => void;
  onToggleViewMode: () => void;
  onSelectSignal: (signalId: string) => void;
  onJumpSignals: () => void;
  onSelectSlice: (sliceId: string) => void;
  onOpenSource: (loc: SourceLocationTarget) => void;
  onSelectAgent: (agentId: string) => void;
  onSelectFinding: (findingId: string) => void;
  onOpenDebugTrace: () => void;
}

export function StageWorkbenchView({
  task,
  audit,
  activeStage,
  canTriage,
  canScan,
  focusId,
  onSelectStage,
  onToggleViewMode,
  onSelectSignal,
  onJumpSignals,
  onSelectSlice,
  onOpenSource,
  onSelectAgent,
  onSelectFinding,
  onOpenDebugTrace,
}: StageWorkbenchViewProps) {
  const { t: translate } = useTranslation();

  return (
    <>
      <StageHeaderBridge
        trace={audit.trace}
        task={task}
        findings={audit.findings.data}
        activeStage={activeStage}
        onSelectStage={onSelectStage}
        isRunning={audit.running}
        viewMode="stages"
        onToggleViewMode={onToggleViewMode}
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
              onOpenSignal={onSelectSignal}
              onJumpSignals={onJumpSignals}
            />
          )}
          {activeStage === "architect" && (
            <StageArchitectView
              task={task}
              slices={audit.slices.data}
              notes={audit.blackboard.data}
              onSelectSlice={onSelectSlice}
              onOpenSource={onOpenSource}
            />
          )}
          {activeStage === "hunting" && (
            <StageHuntingView
              task={task}
              slices={audit.slices.data}
              treeNodes={audit.treeNodes}
              notes={audit.blackboard.data}
              onSelectAgent={onSelectAgent}
              onSelectFinding={onSelectFinding}
            />
          )}
          {activeStage === "critic" && (
            <StageCriticView
              task={task}
              findings={audit.findings.data}
              onSelectFinding={onSelectFinding}
            />
          )}
          {activeStage === "verification" && (
            <StageVerificationView
              task={task}
              findings={audit.findings.data}
              onSelectFinding={onSelectFinding}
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
              onSelectFinding={onSelectFinding}
            />
          )}
        </main>
        <LiveActivityRail
          task={task}
          findings={audit.findings.data}
          trace={audit.trace}
          treeNodes={audit.treeNodes}
          isRunning={audit.running}
          onSelectFinding={onSelectFinding}
          onOpenDebugTrace={onOpenDebugTrace}
        />
      </div>
    </>
  );
}
