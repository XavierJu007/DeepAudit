import { GitCompare, Sparkles } from "lucide-react";
import { useEffect, useRef, useState } from "react";
import { useTranslation } from "react-i18next";
import { useParams, useSearchParams } from "react-router-dom";
import CreateAgentTaskDialog from "@/components/agent/CreateAgentTaskDialog";
import { cn } from "@/shared/utils/utils";
import { AgentErrorBoundary } from "./components/AgentErrorBoundary";
import { AttackPathHopSourceProvider } from "./components/AttackPathGraph";
import { Header } from "./components/Header";
import { KeyboardShortcutsPopover } from "./components/KeyboardShortcutsPopover";
import { SplashScreen } from "./components/SplashScreen";
import type { StageKey } from "./components/StagePipelineHeader";
import { SteeringBar } from "./components/SteeringBar";
import { ResourceView } from "./components/WorkbenchUI";
import { DebugWorkbenchView } from "./workbench/DebugWorkbenchView";
import { canResumeAuditTask, resolveDefaultStage } from "./workbench/helpers";
import { InterruptionAlertBanner } from "./workbench/InterruptionAlertBanner";
import { StageWorkbenchView } from "./workbench/StageWorkbenchView";
import {
  useWorkbenchController,
  type WorkbenchViewMode,
} from "./workbench/useWorkbenchController";
import { WorkbenchOverlays } from "./workbench/WorkbenchOverlays";
import "./workbench.css";

function Workbench({ taskId, onNew }: { taskId: string; onNew: () => void }) {
  const { t: translate } = useTranslation();
  const ctrl = useWorkbenchController(taskId);
  const { audit } = ctrl;

  return (
    <div className="audit-workbench flex min-h-screen min-w-0 flex-col bg-background text-foreground lg:h-dvh lg:min-h-0 lg:overflow-hidden">
      <ResourceView resource={audit.task} label={translate("common:auditTasks")}>
        {(task) => {
          const canResume = canResumeAuditTask(task, audit.slices.data, {
            canScan: ctrl.canScan,
            isV2: audit.v2,
            running: audit.running,
          });
          const effectiveViewMode: WorkbenchViewMode = audit.v2
            ? ctrl.viewMode
            : "debug";
          const activeStage: StageKey =
            ctrl.manualStage ?? resolveDefaultStage(task);

          return (
            <>
              <Header
                task={task}
                isRunning={audit.running}
                canCancel={ctrl.canCancel}
                isCancelling={ctrl.cancelling}
                onCancel={ctrl.cancel}
                canResume={canResume}
                isResuming={ctrl.resuming}
                onResume={ctrl.resume}
                onExport={() => ctrl.setExportOpen(true)}
                onNewAudit={onNew}
              />
              {audit.v2 && (
                <div className="flex shrink-0 items-center justify-end gap-2 border-b border-border/50 bg-card/60 px-4 py-1.5 lg:px-5">
                  <button
                    type="button"
                    onClick={() => ctrl.setCompareOpen((prev) => !prev)}
                    aria-expanded={ctrl.compareOpen}
                    aria-controls="regression-compare-drawer"
                    className={cn(
                      "inline-flex h-7 shrink-0 items-center gap-1.5 rounded border px-2.5 text-xs font-medium transition-colors",
                      ctrl.compareOpen
                        ? "border-primary bg-primary/10 text-primary"
                        : "border-border/70 bg-transparent text-muted-foreground hover:border-primary/60 hover:bg-surface-hover hover:text-foreground",
                    )}
                  >
                    <GitCompare className="size-3.5 text-primary" />
                    <span>
                      {translate("agent:compareButtonLabel", {
                        defaultValue: "Compare",
                      })}
                    </span>
                  </button>
                  <KeyboardShortcutsPopover
                    open={ctrl.shortcutsOpen}
                    onOpenChange={ctrl.setShortcutsOpen}
                  />
                  <button
                    type="button"
                    onClick={() => ctrl.setCopilotOpen((prev) => !prev)}
                    aria-expanded={ctrl.copilotOpen}
                    aria-controls="audit-copilot-drawer"
                    className={cn(
                      "inline-flex h-7 shrink-0 items-center gap-1.5 rounded border px-2.5 text-xs font-medium transition-colors",
                      ctrl.copilotOpen
                        ? "border-primary bg-primary/10 text-primary"
                        : "border-border/70 bg-transparent text-muted-foreground hover:border-primary/60 hover:bg-surface-hover hover:text-foreground",
                    )}
                  >
                    <Sparkles className="size-3.5 text-primary" />
                    <span>
                      {translate("agent:copilotToggleButton", {
                        defaultValue: "Copilot",
                      })}
                    </span>
                  </button>
                </div>
              )}
              <InterruptionAlertBanner
                task={task}
                treeNodes={audit.treeNodes}
                onSelectAgent={ctrl.selectAgent}
              />
              {audit.v2 && (
                <SteeringBar
                  taskId={taskId}
                  status={task.status}
                  engineMode={task.engine_mode}
                  running={audit.running}
                  canControl={ctrl.canScan || ctrl.canCancel}
                  onRefresh={audit.task.refresh}
                />
              )}
              <AttackPathHopSourceProvider value={ctrl.handleOpenHopSource}>
                {effectiveViewMode === "stages" ? (
                  <StageWorkbenchView
                    task={task}
                    audit={audit}
                    activeStage={activeStage}
                    canTriage={ctrl.canTriage}
                    canScan={ctrl.canScan}
                    focusId={ctrl.focusId}
                    onSelectStage={ctrl.setManualStage}
                    onToggleViewMode={ctrl.toggleViewMode}
                    onSelectSignal={ctrl.selectSignal}
                    onJumpSignals={ctrl.jumpSignals}
                    onSelectSlice={ctrl.selectSlice}
                    onOpenSource={ctrl.openSourcePreview}
                    onSelectAgent={ctrl.selectAgent}
                    onSelectFinding={ctrl.selectFinding}
                    onOpenDebugTrace={ctrl.openDebugTrace}
                  />
                ) : (
                  <DebugWorkbenchView
                    task={task}
                    audit={audit}
                    tab={ctrl.tab}
                    sideTab={ctrl.sideTab}
                    agent={ctrl.agent}
                    focusId={ctrl.focusId}
                    signalId={ctrl.signalId}
                    canTriage={ctrl.canTriage}
                    canScan={ctrl.canScan}
                    findingsById={ctrl.findingsById}
                    onTabChange={ctrl.handleDebugTabChange}
                    onSelectAgent={ctrl.selectAgent}
                    onSelectSideTab={ctrl.selectSideTab}
                    onSelectSignal={ctrl.selectSignal}
                    onSelectFinding={ctrl.selectFinding}
                    onOpenSource={ctrl.openSourcePreview}
                    onEnterStagesView={() => ctrl.setViewMode("stages")}
                    onStatsFindings={ctrl.handleStatsFindings}
                  />
                )}
              </AttackPathHopSourceProvider>
              <WorkbenchOverlays
                taskId={taskId}
                task={task}
                isV2={audit.v2}
                findings={audit.findings.data}
                exportOpen={ctrl.exportOpen}
                onExportOpenChange={ctrl.setExportOpen}
                compareOpen={ctrl.compareOpen}
                onCloseCompare={() => ctrl.setCompareOpen(false)}
                copilotOpen={ctrl.copilotOpen}
                onCloseCopilot={() => ctrl.setCopilotOpen(false)}
                copilotContext={ctrl.copilotContext}
                onClearCopilotContext={() => ctrl.setCopilotContext(null)}
                sourcePreview={ctrl.sourcePreview}
                onCloseSourcePreview={ctrl.closeSourcePreview}
                drawerTaintSteps={ctrl.drawerTaintSteps}
                activeStepIndex={ctrl.activeStepIndex}
                onActiveStepChange={ctrl.setActiveStepIndex}
                shortcutsOpen={ctrl.shortcutsOpen}
                onOpenSource={ctrl.openSourcePreview}
                onAskCopilot={ctrl.handleAskCopilotFromSource}
                onSelectFinding={ctrl.handleSelectFindingFromDrawer}
                onFindingsPromoted={() => audit.findings.refresh()}
              />
            </>
          );
        }}
      </ResourceView>
    </div>
  );
}

export default function AgentAuditPage() {
  const { taskId } = useParams<{ taskId: string }>();
  const [searchParams] = useSearchParams();
  const prefillProjectId = searchParams.get("projectId") || undefined;
  const prefillTargetFile = searchParams.get("targetFile") || undefined;
  const hasPrefill = !taskId && Boolean(prefillProjectId || prefillTargetFile);
  const prefillKey = hasPrefill
    ? `${prefillProjectId ?? ""}\0${prefillTargetFile ?? ""}`
    : "";
  const [creating, setCreating] = useState(hasPrefill);
  const autoOpenedKeyRef = useRef(hasPrefill ? prefillKey : "");

  useEffect(() => {
    if (prefillKey && autoOpenedKeyRef.current !== prefillKey) {
      autoOpenedKeyRef.current = prefillKey;
      setCreating(true);
    }
  }, [prefillKey]);

  const openCreate = () => setCreating(true);
  return (
    <AgentErrorBoundary
      key={taskId}
      taskId={taskId}
      onRetry={() => window.location.reload()}
    >
      {taskId ? (
        <Workbench taskId={taskId} onNew={openCreate} />
      ) : (
        <SplashScreen onComplete={openCreate} />
      )}
      {creating && (
        <CreateAgentTaskDialog
          open={creating}
          onOpenChange={setCreating}
          initialProjectId={prefillProjectId}
          initialTargetFile={prefillTargetFile}
        />
      )}
    </AgentErrorBoundary>
  );
}
