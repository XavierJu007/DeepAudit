import type { useTranslation } from "react-i18next";
import type { NavigateFunction } from "react-router-dom";
import { toast } from "sonner";
import type { AuditMode } from "@/components/agent/AgentModeSelector";
import { BUILTIN_PROMPT_TEMPLATE_VALUE } from "@/components/agent/PromptTemplateSelector";
import { runRepositoryAudit } from "@/features/projects/services/repoScan";
import { scanStoredZipFile, scanZipFile } from "@/features/projects/services/repoZipScan";
import { uiLocale } from "@/i18n";
import { createAgentTask, type AuditProfile, type EngineMode } from "@/shared/api/agentTasks";
import type { Project } from "@/shared/types";
import { isRepositoryProject, isZipProject } from "@/shared/utils/projectUtils";
import type { useZipFile } from "../hooks/useZipFile";

type TranslateFn = ReturnType<typeof useTranslation>["t"];

export interface ExecuteTaskScanParams {
  selectedProject: Project | undefined;
  canStart: boolean;
  creating: boolean;
  uploading: boolean;
  auditMode: AuditMode;
  auditProfile: AuditProfile;
  engineMode: EngineMode;
  maxConcurrency: string;
  tokenBudget: string;
  timeoutSeconds: string;
  diffBase: string;
  maxCostUsd: string;
  taskName: string;
  taskDescription: string;
  targetVulnerabilities: string;
  branch: string;
  excludePatterns: string[];
  selectedFiles: string[] | undefined;
  selectedRuleSetId: string;
  selectedPromptTemplateId: string;
  zipState: ReturnType<typeof useZipFile>;
  canManageSource: boolean;
  userId: string | undefined;
  translate: TranslateFn;
  navigate: NavigateFunction;
  setCreating: (creating: boolean) => void;
  onOpenChange: (open: boolean) => void;
  onTaskCreated: () => void;
  onFastScanStarted?: (taskId: string) => void;
  onSuccessReset: () => void;
}

function resolvePromptTemplateId(selectedPromptTemplateId: string): string | undefined {
  return selectedPromptTemplateId && selectedPromptTemplateId !== BUILTIN_PROMPT_TEMPLATE_VALUE
    ? selectedPromptTemplateId
    : undefined;
}

async function submitAgentAuditScan(
  params: ExecuteTaskScanParams & { selectedProject: Project; trimmedDiffBase?: string },
): Promise<void> {
  const {
    selectedProject,
    trimmedDiffBase,
    maxCostUsd,
    canManageSource,
    zipState,
    targetVulnerabilities,
    maxConcurrency,
    tokenBudget,
    timeoutSeconds,
    taskName,
    taskDescription,
    engineMode,
    auditProfile,
    branch,
    excludePatterns,
    selectedFiles,
    selectedPromptTemplateId,
    translate,
    navigate,
    onOpenChange,
    onTaskCreated,
    onSuccessReset,
  } = params;

  const trimmedCost = maxCostUsd.trim();
  const parsedMaxCostUsd = trimmedCost ? Number(trimmedCost) : undefined;
  if (
    parsedMaxCostUsd !== undefined &&
    (!Number.isFinite(parsedMaxCostUsd) || parsedMaxCostUsd < 0)
  ) {
    toast.error(translate("audit:invalidMaxCostUsd"));
    return;
  }

  if (canManageSource && isZipProject(selectedProject) && !zipState.useStoredZip && zipState.zipFile) {
    await zipState.uploadSelectedFile();
  }

  const vulnerabilities = [
    ...new Set(
      targetVulnerabilities
        .split(/\r?\n/)
        .map((item) => item.trim())
        .filter(Boolean),
    ),
  ];
  const parsedConcurrency = Math.min(16, Math.max(1, Number(maxConcurrency) || 6));
  const parsedBudget = Math.max(0, Number(tokenBudget) || 0);
  const parsedTimeout = Math.min(86400, Math.max(0, Number(timeoutSeconds) || 0));
  const promptTemplateId = resolvePromptTemplateId(selectedPromptTemplateId);

  const agentTask = await createAgentTask({
    project_id: selectedProject.id,
    name: taskName.trim() || translate("agent:whiteBoxAudit", { name: selectedProject.name }),
    description: taskDescription.trim() || undefined,
    engine_mode: engineMode,
    audit_profile: auditProfile,
    max_concurrency: parsedConcurrency,
    token_budget: parsedBudget,
    timeout_seconds: parsedTimeout,
    branch_name: isRepositoryProject(selectedProject) ? branch : undefined,
    diff_base: trimmedDiffBase,
    max_cost_usd: parsedMaxCostUsd,
    exclude_patterns: excludePatterns,
    target_files: selectedFiles,
    target_vulnerabilities: vulnerabilities.length ? vulnerabilities : undefined,
    output_language: uiLocale(),
    ...(promptTemplateId ? { prompt_template_id: promptTemplateId } : {}),
  });

  onOpenChange(false);
  onTaskCreated();
  toast.success(translate("audit:agentAuditTaskCreated"));
  navigate(`/agent-audit/${agentTask.id}`);
  onSuccessReset();
}

async function submitQuickAuditScan(
  params: ExecuteTaskScanParams & { selectedProject: Project; trimmedDiffBase?: string },
): Promise<void> {
  const {
    selectedProject,
    trimmedDiffBase,
    zipState,
    canManageSource,
    excludePatterns,
    selectedFiles,
    selectedRuleSetId,
    selectedPromptTemplateId,
    branch,
    userId,
    translate,
    onOpenChange,
    onTaskCreated,
    onFastScanStarted,
    onSuccessReset,
  } = params;

  const fastScanPromptId = resolvePromptTemplateId(selectedPromptTemplateId);
  let taskId: string;

  if (isZipProject(selectedProject)) {
    if (zipState.useStoredZip && zipState.storedZipInfo?.has_file) {
      taskId = await scanStoredZipFile({
        projectId: selectedProject.id,
        excludePatterns,
        createdBy: userId,
        filePaths: selectedFiles,
        ruleSetId: selectedRuleSetId || undefined,
        promptTemplateId: fastScanPromptId,
      });
    } else if (canManageSource && zipState.zipFile) {
      taskId = await scanZipFile({
        projectId: selectedProject.id,
        zipFile: zipState.zipFile,
        excludePatterns,
        createdBy: userId,
        ruleSetId: selectedRuleSetId || undefined,
        promptTemplateId: fastScanPromptId,
      });
    } else {
      toast.error(translate("audit:uploadAZipFile"));
      return;
    }
  } else {
    if (!selectedProject.repository_url) {
      toast.error(translate("audit:repositoryUrlIsEmpty"));
      return;
    }
    taskId = await runRepositoryAudit({
      projectId: selectedProject.id,
      repoUrl: selectedProject.repository_url,
      branch,
      diff_base: trimmedDiffBase,
      exclude: excludePatterns,
      createdBy: userId,
      filePaths: selectedFiles,
      ruleSetId: selectedRuleSetId || undefined,
      promptTemplateId: fastScanPromptId,
    });
  }

  onOpenChange(false);
  onTaskCreated();
  if (onFastScanStarted) {
    onFastScanStarted(taskId);
  }
  toast.success(translate("audit:scanStarted"));
  onSuccessReset();
}

/**
 * Validate inputs and dispatch either an Agent Audit or Quick Scan task.
 */
export async function executeTaskScan(params: ExecuteTaskScanParams): Promise<void> {
  const { selectedProject, canStart, creating, uploading, auditMode, diffBase, translate, setCreating } =
    params;

  if (!selectedProject) {
    toast.error(translate("audit:selectAProject"));
    return;
  }
  if (!canStart || creating || uploading) return;

  try {
    setCreating(true);
    const trimmedDiffBase = isRepositoryProject(selectedProject)
      ? diffBase.trim() || undefined
      : undefined;

    if (auditMode === "agent") {
      await submitAgentAuditScan({ ...params, selectedProject, trimmedDiffBase });
      return;
    }

    await submitQuickAuditScan({ ...params, selectedProject, trimmedDiffBase });
  } catch (error) {
    const msg = error instanceof Error ? error.message : translate("common:unknownError");
    toast.error(translate("audit:couldNotStart", { msg }));
  } finally {
    setCreating(false);
  }
}
