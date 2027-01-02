import { GitCompare, X } from "lucide-react";
import { lazy, Suspense } from "react";
import { useTranslation } from "react-i18next";
import type { AgentFinding, AgentTask } from "@/shared/api/agentTasks";
import type { SourceLocationTarget } from "@/shared/api/interactiveWorkbench";
import type { CopilotContextTarget } from "../components/AuditCopilotDrawer";
import ReportExportDialog from "../components/LazyReportExportDialog";
import type {
  SourceCodeCopilotContext,
  TaintStepLocation,
} from "../components/SourceCodeDrawer";

const LazySourceCodeDrawer = lazy(() =>
  import("../components/SourceCodeDrawer").then((mod) => ({
    default: mod.SourceCodeDrawer,
  })),
);
const LazyAuditCopilotDrawer = lazy(() =>
  import("../components/AuditCopilotDrawer").then((mod) => ({
    default: mod.AuditCopilotDrawer,
  })),
);
const LazyRegressionComparePanel = lazy(
  () => import("../components/RegressionComparePanel"),
);

interface WorkbenchOverlaysProps {
  taskId: string;
  task: AgentTask;
  isV2: boolean;
  findings: AgentFinding[] | null;
  exportOpen: boolean;
  onExportOpenChange: (open: boolean) => void;
  compareOpen: boolean;
  onCloseCompare: () => void;
  copilotOpen: boolean;
  onCloseCopilot: () => void;
  copilotContext: CopilotContextTarget | null;
  onClearCopilotContext: () => void;
  sourcePreview: SourceLocationTarget | null;
  onCloseSourcePreview: () => void;
  drawerTaintSteps: TaintStepLocation[] | undefined;
  activeStepIndex: number;
  onActiveStepChange: (index: number) => void;
  shortcutsOpen: boolean;
  onOpenSource: (loc: SourceLocationTarget) => void;
  onAskCopilot: (ctx: SourceCodeCopilotContext) => void;
  onSelectFinding: (id: string) => void;
  onFindingsPromoted: () => void;
}

export function WorkbenchOverlays({
  taskId,
  task,
  isV2,
  findings,
  exportOpen,
  onExportOpenChange,
  compareOpen,
  onCloseCompare,
  copilotOpen,
  onCloseCopilot,
  copilotContext,
  onClearCopilotContext,
  sourcePreview,
  onCloseSourcePreview,
  drawerTaintSteps,
  activeStepIndex,
  onActiveStepChange,
  shortcutsOpen,
  onOpenSource,
  onAskCopilot,
  onSelectFinding,
  onFindingsPromoted,
}: WorkbenchOverlaysProps) {
  const { t: translate } = useTranslation();

  return (
    <>
      {exportOpen && (
        <ReportExportDialog
          open={exportOpen}
          onOpenChange={onExportOpenChange}
          task={task}
          findings={findings ?? []}
        />
      )}
      {isV2 && (
        <>
          {compareOpen && (
            <div className="fixed inset-0 z-40 flex justify-end">
              <div
                aria-hidden="true"
                onClick={onCloseCompare}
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
                    onClick={onCloseCompare}
                    className="inline-flex size-7 items-center justify-center rounded text-muted-foreground hover:bg-surface-hover hover:text-foreground"
                  >
                    <X className="size-4" />
                  </button>
                </div>
                <div className="custom-scrollbar min-h-0 flex-1 overflow-y-auto p-4">
                  <Suspense
                    fallback={
                      <div
                        role="status"
                        className="py-8 text-center text-xs text-muted-foreground"
                      >
                        {translate("common:uiLoading")}
                      </div>
                    }
                  >
                    <LazyRegressionComparePanel
                      taskId={taskId}
                      projectId={task.project_id}
                      onSelectFinding={onSelectFinding}
                      onOpenSource={onOpenSource}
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
                onClose={onCloseCopilot}
                context={copilotContext}
                onClearContext={onClearCopilotContext}
                onOpenSource={onOpenSource}
                onSelectFinding={onSelectFinding}
                onFindingsPromoted={onFindingsPromoted}
                disableEscape={Boolean(sourcePreview || shortcutsOpen)}
              />
            </Suspense>
          )}
          {sourcePreview && (
            <Suspense fallback={null}>
              <LazySourceCodeDrawer
                taskId={taskId}
                target={sourcePreview}
                onClose={onCloseSourcePreview}
                onAskCopilot={onAskCopilot}
                onSelectFinding={onSelectFinding}
                taintSteps={drawerTaintSteps}
                activeStepIndex={drawerTaintSteps ? activeStepIndex : undefined}
                onActiveStepChange={
                  drawerTaintSteps ? onActiveStepChange : undefined
                }
              />
            </Suspense>
          )}
        </>
      )}
    </>
  );
}
