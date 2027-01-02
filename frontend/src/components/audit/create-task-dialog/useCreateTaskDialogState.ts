import { useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState } from "react";
import { useTranslation } from "react-i18next";
import { useNavigate } from "react-router-dom";
import { toast } from "sonner";
import type { AuditMode } from "@/components/agent/AgentModeSelector";
import { getPromptTemplates, type PromptTemplate } from "@/shared/api/prompts";
import { getRuleSets, type AuditRuleSet } from "@/shared/api/rules";
import type { AuditProfile, EngineMode } from "@/shared/api/agentTasks";
import { api } from "@/shared/config/database";
import { useAuth } from "@/shared/context/AuthContext";
import { getProjectCapabilities } from "@/shared/utils/permissions";
import { isRepositoryProject, isZipProject } from "@/shared/utils/projectUtils";
import { useProjects } from "../hooks/useTaskForm";
import { useZipFile } from "../hooks/useZipFile";
import { DEFAULT_EXCLUDES } from "./constants";
import { executeTaskScan } from "./submitTaskScan";
import type { CreateTaskDialogProps } from "./types";

/**
 * Manage form state, branch/ZIP loading, defaults, and submission for CreateTaskDialog.
 */
export function useCreateTaskDialogState({
  open,
  onOpenChange,
  onTaskCreated,
  onFastScanStarted,
  preselectedProjectId,
}: CreateTaskDialogProps) {
  const { t: translate } = useTranslation();
  const navigate = useNavigate();

  const [selectedProjectId, setSelectedProjectId] = useState<string>("");
  const [searchTerm, setSearchTerm] = useState("");
  const [branch, setBranch] = useState("main");
  const [branches, setBranches] = useState<string[]>([]);
  const [loadingBranches, setLoadingBranches] = useState(false);
  const [excludePatterns, setExcludePatterns] = useState(DEFAULT_EXCLUDES);
  const [selectedFiles, setSelectedFiles] = useState<string[] | undefined>();
  const [showAdvanced, setShowAdvanced] = useState(false);
  const [showFileSelection, setShowFileSelection] = useState(false);
  const [creating, setCreating] = useState(false);
  const [uploading, setUploading] = useState(false);

  const [auditMode, setAuditMode] = useState<AuditMode>("agent");
  const [auditProfile, setAuditProfile] = useState<AuditProfile>("standard");
  const [engineMode, setEngineMode] = useState<EngineMode>("standard");
  const [maxConcurrency, setMaxConcurrency] = useState("2");
  const [tokenBudget, setTokenBudget] = useState("0");
  const [timeoutSeconds, setTimeoutSeconds] = useState("0");
  const [diffBase, setDiffBase] = useState("");
  const [maxCostUsd, setMaxCostUsd] = useState("");
  const [taskName, setTaskName] = useState("");
  const [taskDescription, setTaskDescription] = useState("");
  const [targetVulnerabilities, setTargetVulnerabilities] = useState("");

  const [ruleSets, setRuleSets] = useState<AuditRuleSet[]>([]);
  const [promptTemplates, setPromptTemplates] = useState<PromptTemplate[]>([]);
  const [selectedRuleSetId, setSelectedRuleSetId] = useState<string>("");
  const [selectedPromptTemplateId, setSelectedPromptTemplateId] = useState<string>("");

  const { user } = useAuth();
  const { projects: available, loading, loadProjects } = useProjects();
  const projects = useMemo(
    () => available.filter((p) => getProjectCapabilities(p, user).can_scan),
    [available, user],
  );
  const selectedProject = !loading ? projects.find((p) => p.id === selectedProjectId) : undefined;
  const canManageSource = getProjectCapabilities(selectedProject, user).can_manage_source;
  const zipState = useZipFile(open ? selectedProject : undefined, branch);
  const repoId =
    open && selectedProject && isRepositoryProject(selectedProject) ? selectedProject.id : undefined;
  const defaultBranch = selectedProject?.default_branch || "main";
  const branchRequest = useRef(0);

  useLayoutEffect(() => {
    setSelectedFiles(undefined);
    setShowFileSelection(false);
  }, [selectedProjectId, branch, open]);

  useLayoutEffect(() => {
    const request = ++branchRequest.current;
    setBranches([]);
    setBranch(defaultBranch);
    setLoadingBranches(!!repoId);

    const loadBranches = async () => {
      if (!repoId) return;
      try {
        const result = await api.getProjectBranches(repoId);
        if (request !== branchRequest.current) return;
        if (result.error) {
          toast.error(translate("audit:couldNotLoadBranches", { error: result.error }));
        }
        setBranches(result.branches.length ? result.branches : [defaultBranch]);
        setBranch(result.default_branch || result.branches[0] || defaultBranch);
      } catch (error) {
        if (request !== branchRequest.current) return;
        const msg = error instanceof Error ? error.message : translate("common:unknownError");
        toast.error(translate("audit:branchLoadError", { msg }));
        setBranches([defaultBranch]);
      } finally {
        if (request === branchRequest.current) setLoadingBranches(false);
      }
    };

    void loadBranches();
    return () => {
      branchRequest.current++;
    };
  }, [repoId, defaultBranch]);

  const filteredProjects = useMemo(() => {
    if (!searchTerm) return projects;
    const term = searchTerm.toLowerCase();
    return projects.filter(
      (p) =>
        p.name.toLowerCase().includes(term) || p.description?.toLowerCase().includes(term),
    );
  }, [projects, searchTerm]);

  useEffect(() => {
    const loadRulesAndPrompts = async () => {
      try {
        const [rulesRes, promptsRes] = await Promise.all([
          getRuleSets({ is_active: true }),
          getPromptTemplates({ is_active: true }),
        ]);
        setRuleSets(rulesRes.items);
        setPromptTemplates(promptsRes.items);
      } catch (error) {
        console.error("Could not load rule sets and prompts:", error);
      }
    };
    loadRulesAndPrompts();
  }, []);

  useEffect(() => {
    if (open) {
      loadProjects();
      if (preselectedProjectId) {
        setSelectedProjectId(preselectedProjectId);
      }
      setSearchTerm("");
      setShowAdvanced(false);
      setAuditProfile("standard");
      setEngineMode("standard");
      setMaxConcurrency("6");
      setTokenBudget("0");
      setTimeoutSeconds("0");
      setDiffBase("");
      setMaxCostUsd("");
      setTaskName("");
      setTaskDescription("");
      setTargetVulnerabilities("");
    }
  }, [open, preselectedProjectId, loadProjects]);

  useEffect(() => {
    if (open) {
      const defaultRuleSet = ruleSets.find((r) => r.is_default);
      setSelectedRuleSetId(defaultRuleSet?.id || ruleSets[0]?.id || "");
      const defaultPrompt = promptTemplates.find((p) => p.is_default);
      setSelectedPromptTemplateId(defaultPrompt?.id || promptTemplates[0]?.id || "");
    }
  }, [open, ruleSets, promptTemplates]);

  const excludePatternsRef = useRef(excludePatterns);
  useEffect(() => {
    if (excludePatternsRef.current !== excludePatterns && selectedFiles) {
      setSelectedFiles(undefined);
      toast.info(translate("audit:exclusionPatternsChangedSelectTheFilesAgain"));
    }
    excludePatternsRef.current = excludePatterns;
  }, [excludePatterns]);

  const canStart = useMemo(() => {
    if (!selectedProject || loadingBranches || zipState.loading) return false;
    if (isZipProject(selectedProject)) {
      return (
        (zipState.useStoredZip && zipState.storedZipInfo?.has_file) ||
        (canManageSource && !!zipState.zipFile)
      );
    }
    return !!selectedProject.repository_url && !!branch.trim();
  }, [selectedProject, zipState, branch, loadingBranches, canManageSource]);

  const canSelectFiles = useMemo(() => {
    if (!selectedProject) return false;
    const isRepo = isRepositoryProject(selectedProject);
    const isZip = isZipProject(selectedProject);
    const hasStoredZip = zipState.storedZipInfo?.has_file;
    const useStored = zipState.useStoredZip;
    return Boolean((isRepo && !loadingBranches) || (isZip && useStored && hasStoredZip));
  }, [selectedProject, loadingBranches, zipState.storedZipInfo?.has_file, zipState.useStoredZip]);

  const resetAfterSubmit = useCallback(() => {
    setSelectedProjectId("");
    setSelectedFiles(undefined);
    setDiffBase("");
    setMaxCostUsd("");
    setExcludePatterns(DEFAULT_EXCLUDES);
  }, []);

  const handleZipUpload = async () => {
    if (!canManageSource || !zipState.zipFile || !selectedProject) return;
    setUploading(true);
    try {
      await zipState.uploadSelectedFile();
      toast.success(translate("audit:fileUploaded"));
    } catch (error) {
      const msg = error instanceof Error ? error.message : translate("common:uploadFailed");
      toast.error(msg);
    } finally {
      setUploading(false);
    }
  };

  const handleStartScan = async () => {
    await executeTaskScan({
      selectedProject,
      canStart,
      creating,
      uploading,
      auditMode,
      auditProfile,
      engineMode,
      maxConcurrency,
      tokenBudget,
      timeoutSeconds,
      diffBase,
      maxCostUsd,
      taskName,
      taskDescription,
      targetVulnerabilities,
      branch,
      excludePatterns,
      selectedFiles,
      selectedRuleSetId,
      selectedPromptTemplateId,
      zipState,
      canManageSource,
      userId: user?.id,
      translate,
      navigate,
      setCreating,
      onOpenChange,
      onTaskCreated,
      onFastScanStarted,
      onSuccessReset: resetAfterSubmit,
    });
  };

  return {
    translate,
    hasAnyProjects: available.length > 0,
    loading,
    filteredProjects,
    selectedProjectId,
    setSelectedProjectId,
    selectedProject,
    searchTerm,
    setSearchTerm,
    branch,
    setBranch,
    branches,
    loadingBranches,
    excludePatterns,
    setExcludePatterns,
    selectedFiles,
    setSelectedFiles,
    showAdvanced,
    setShowAdvanced,
    showFileSelection,
    setShowFileSelection,
    creating,
    uploading,
    auditMode,
    setAuditMode,
    auditProfile,
    setAuditProfile,
    engineMode,
    setEngineMode,
    maxConcurrency,
    setMaxConcurrency,
    tokenBudget,
    setTokenBudget,
    timeoutSeconds,
    setTimeoutSeconds,
    diffBase,
    setDiffBase,
    maxCostUsd,
    setMaxCostUsd,
    taskName,
    setTaskName,
    taskDescription,
    setTaskDescription,
    targetVulnerabilities,
    setTargetVulnerabilities,
    ruleSets,
    promptTemplates,
    selectedRuleSetId,
    setSelectedRuleSetId,
    selectedPromptTemplateId,
    setSelectedPromptTemplateId,
    canManageSource,
    zipState,
    canStart,
    canSelectFiles,
    handleZipUpload,
    handleStartScan,
  };
}
