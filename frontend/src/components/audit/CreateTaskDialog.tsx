/**
 * Create Task Dialog
 * Cyberpunk Terminal Aesthetic
 */

import { Bot, FileCode2, Loader2, Shield } from "lucide-react";
import AgentModeSelector from "@/components/agent/AgentModeSelector";
import { Button } from "@/components/ui/button";
import { Dialog, DialogContent, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import FileSelectionDialog from "./FileSelectionDialog";
import { AdvancedOptionsSection } from "./create-task-dialog/AdvancedOptionsSection";
import { AuditModeConfigSection } from "./create-task-dialog/AuditModeConfigSection";
import { ProjectSelectorSection } from "./create-task-dialog/ProjectSelectorSection";
import { SourceConfigSection } from "./create-task-dialog/SourceConfigSection";
import type { CreateTaskDialogProps } from "./create-task-dialog/types";
import { useCreateTaskDialogState } from "./create-task-dialog/useCreateTaskDialogState";

export type { CreateTaskDialogProps };

export default function CreateTaskDialog(props: CreateTaskDialogProps) {
  const { open, onOpenChange } = props;
  const state = useCreateTaskDialogState(props);
  const { translate } = state;

  return (
    <>
      <Dialog open={open} onOpenChange={onOpenChange}>
        <DialogContent className="!w-[min(94vw,38rem)] !max-w-none max-h-[88dvh] flex flex-col p-0 gap-0 cyber-dialog border border-border rounded-lg">
          <DialogHeader className="px-5 py-4 border-b border-border flex-shrink-0 bg-muted">
            <DialogTitle className="flex items-center gap-3 font-mono text-foreground">
              <div className="p-2 bg-primary/20 rounded border border-primary/30">
                <Shield className="w-5 h-5 text-primary" />
              </div>
              <div>
                <span className="text-base font-bold uppercase tracking-wider">
                  {translate("audit:startCodeAudit")}
                </span>
                <p className="text-xs text-muted-foreground font-normal mt-0.5">
                  {translate("common:uiCodeSecurityAnalysis")}
                </p>
              </div>
            </DialogTitle>
          </DialogHeader>

          <div className="flex-1 overflow-y-auto p-5 space-y-5">
            <ProjectSelectorSection
              projects={state.filteredProjects}
              hasAnyProjects={state.hasAnyProjects}
              loading={state.loading}
              searchTerm={state.searchTerm}
              onSearchTermChange={state.setSearchTerm}
              selectedProjectId={state.selectedProjectId}
              onSelectProject={state.setSelectedProjectId}
            />

            {state.selectedProject && (
              <AgentModeSelector
                value={state.auditMode}
                onChange={state.setAuditMode}
                disabled={state.creating}
              />
            )}

            {state.selectedProject && (
              <div className="space-y-4">
                <span className="text-sm font-mono font-bold uppercase text-muted-foreground">
                  {translate("audit:configuration")}
                </span>

                <SourceConfigSection
                  project={state.selectedProject}
                  branch={state.branch}
                  onBranchChange={state.setBranch}
                  branches={state.branches}
                  loadingBranches={state.loadingBranches}
                  diffBase={state.diffBase}
                  onDiffBaseChange={state.setDiffBase}
                  creating={state.creating}
                  zipState={state.zipState}
                  canManageSource={state.canManageSource}
                  onZipUpload={state.handleZipUpload}
                  uploading={state.uploading}
                />

                <AuditModeConfigSection
                  auditMode={state.auditMode}
                  auditProfile={state.auditProfile}
                  onAuditProfileChange={state.setAuditProfile}
                  engineMode={state.engineMode}
                  onEngineModeChange={state.setEngineMode}
                  maxConcurrency={state.maxConcurrency}
                  onMaxConcurrencyChange={state.setMaxConcurrency}
                  tokenBudget={state.tokenBudget}
                  onTokenBudgetChange={state.setTokenBudget}
                  timeoutSeconds={state.timeoutSeconds}
                  onTimeoutSecondsChange={state.setTimeoutSeconds}
                  ruleSets={state.ruleSets}
                  selectedRuleSetId={state.selectedRuleSetId}
                  onSelectedRuleSetIdChange={state.setSelectedRuleSetId}
                  promptTemplates={state.promptTemplates}
                  selectedPromptTemplateId={state.selectedPromptTemplateId}
                  onSelectedPromptTemplateIdChange={state.setSelectedPromptTemplateId}
                  disabled={state.creating}
                />

                <AdvancedOptionsSection
                  open={state.showAdvanced}
                  onOpenChange={state.setShowAdvanced}
                  auditMode={state.auditMode}
                  selectedProjectName={state.selectedProject.name}
                  taskName={state.taskName}
                  onTaskNameChange={state.setTaskName}
                  taskDescription={state.taskDescription}
                  onTaskDescriptionChange={state.setTaskDescription}
                  targetVulnerabilities={state.targetVulnerabilities}
                  onTargetVulnerabilitiesChange={state.setTargetVulnerabilities}
                  maxCostUsd={state.maxCostUsd}
                  onMaxCostUsdChange={state.setMaxCostUsd}
                  excludePatterns={state.excludePatterns}
                  onExcludePatternsChange={state.setExcludePatterns}
                  selectedFiles={state.selectedFiles}
                  onResetFiles={() => state.setSelectedFiles(undefined)}
                  onOpenFileSelection={() => state.setShowFileSelection(true)}
                  canSelectFiles={state.canSelectFiles}
                  disabled={state.creating}
                />
              </div>
            )}
          </div>

          <div className="flex-shrink-0 flex justify-end gap-3 px-5 py-4 bg-muted border-t border-border">
            <Button
              variant="ghost"
              onClick={() => onOpenChange(false)}
              disabled={state.creating}
              className="px-4 h-10 font-mono text-muted-foreground hover:text-foreground hover:bg-muted"
            >
              {translate("common:cancel")}
            </Button>
            <Button
              onClick={state.handleStartScan}
              disabled={!state.canStart || state.creating || state.uploading}
              className="px-5 h-10 cyber-btn-primary font-mono font-bold uppercase"
            >
              {state.creating ? (
                <>
                  <Loader2 className="w-4 h-4 animate-spin mr-2" />
                  {translate("audit:starting")}
                </>
              ) : state.auditMode === "agent" ? (
                <>
                  <Bot className="w-4 h-4 mr-2" />
                  {translate("audit:startAgentAudit")}
                </>
              ) : (
                <>
                  <FileCode2 className="w-4 h-4 mr-2" />
                  {translate("audit:startQuickScan")}
                </>
              )}
            </Button>
          </div>
        </DialogContent>
      </Dialog>

      <FileSelectionDialog
        key={JSON.stringify([state.selectedProjectId, state.branch])}
        open={state.showFileSelection}
        onOpenChange={state.setShowFileSelection}
        projectId={state.selectedProjectId}
        branch={state.branch}
        excludePatterns={state.excludePatterns}
        onConfirm={state.setSelectedFiles}
      />
    </>
  );
}
