import { useTranslation } from "react-i18next";
import { useEffect, useMemo, useState, type FormEvent } from "react";
import { useNavigate } from "react-router-dom";
import { Bot } from "lucide-react";
import { toast } from "sonner";
import { Button } from "@/components/ui/button";
import { Dialog, DialogContent, DialogFooter, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import FileSelectionDialog from "@/components/audit/FileSelectionDialog";
import { useProjects } from "@/components/audit/hooks/useTaskForm";
import { AgentEngineOptions } from "@/components/agent/AgentEngineOptions";
import AuditDepthSelector from "@/components/agent/AuditDepthSelector";
import AuditDomainSelector from "@/components/agent/AuditDomainSelector";
import PromptTemplateSelector, { BUILTIN_PROMPT_TEMPLATE_VALUE } from "@/components/agent/PromptTemplateSelector";
import { api } from "@/shared/config/database";
import { uiLocale } from "@/i18n";
import {
  createAgentTask,
  type AuditProfile,
  type CreateAgentTaskRequest,
  type EngineMode,
  type LiveVerificationMode,
} from "@/shared/api/agentTasks";
import { useAuth } from "@/shared/context/AuthContext";
import { getProjectCapabilities } from "@/shared/utils/permissions";
import type { Project } from "@/shared/types";
import {
  buildEnsembleModelsPayload,
  createEmptyEnsembleSlots,
  DEFAULT_EXCLUDES,
  emptyRoleCredentialInputs,
  parseLines,
  resolveLiveVerificationConfig,
  type CredentialRow,
  type EnsembleSlot,
  type RoleCredentialInputs,
} from "./create-agent-task-dialog/formHelpers";
import { ProjectSourceSection } from "./create-agent-task-dialog/ProjectSourceSection";
import { EnsembleConfigSection } from "./create-agent-task-dialog/EnsembleConfigSection";
import { TaskScopeDetailsSection } from "./create-agent-task-dialog/TaskScopeDetailsSection";
import { LiveVerificationSection } from "./create-agent-task-dialog/LiveVerificationSection";
import { useProjectSource } from "./create-agent-task-dialog/useProjectSource";
import { usePromptTemplateDomain } from "./create-agent-task-dialog/usePromptTemplateDomain";

interface DialogProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  createStaticTask?: (request: CreateAgentTaskRequest) => Promise<{ id: string }>;
  initialProjectId?: string;
  initialTargetFile?: string;
}

function Configuration({
  projects: available,
  loading,
  close,
  createStaticTask,
  initialProjectId,
  initialTargetFile,
}: {
  projects: Project[];
  loading: boolean;
  close: () => void;
  createStaticTask: DialogProps["createStaticTask"];
  initialProjectId?: string;
  initialTargetFile?: string;
}) {
  const { t: translate } = useTranslation();
  const navigate = useNavigate();
  const { user } = useAuth();
  const projects = available.filter(p => getProjectCapabilities(p, user).can_scan);
  const [projectId, setProjectId] = useState(initialProjectId || "");
  const [name, setName] = useState("");
  const [description, setDescription] = useState("");
  const [engine, setEngine] = useState<EngineMode>("standard");
  const [auditProfile, setAuditProfile] = useState<AuditProfile>("standard");
  const [ensemblePassCount, setEnsemblePassCount] = useState<number>(3);
  const [ensembleExecutionMode, setEnsembleExecutionMode] = useState<"sequential" | "parallel">("sequential");
  const [ensembleSlots, setEnsembleSlots] = useState<EnsembleSlot[]>(createEmptyEnsembleSlots);
  const [concurrency, setConcurrency] = useState("2");
  const [budget, setBudget] = useState("0");
  const [timeout, setTimeoutSeconds] = useState("0");
  const [autoResume, setAutoResume] = useState(true);
  const [dualCriticHighSeverity, setDualCriticHighSeverity] = useState(true);
  const [dualCriticTouched, setDualCriticTouched] = useState(false);
  const [forceFullReaudit, setForceFullReaudit] = useState(false);
  const [targets, setTargets] = useState("");
  const [patterns, setPatterns] = useState(DEFAULT_EXCLUDES.join("\n"));
  const [files, setFiles] = useState(initialTargetFile || "");
  const [autoDualProof, setAutoDualProof] = useState(false);
  const [liveMode, setLiveMode] = useState<LiveVerificationMode>("disabled");
  const [stagingUrl, setStagingUrl] = useState("");
  const [stagingUrlError, setStagingUrlError] = useState("");
  const [allowPrivateStaging, setAllowPrivateStaging] = useState(false);
  const [liveTriggerScope, setLiveTriggerScope] = useState<"critical_high" | "all_active">("critical_high");
  const [allowDependencyCache, setAllowDependencyCache] = useState(false);
  const [credentialRows, setCredentialRows] = useState<CredentialRow[]>([]);
  const [roleCreds, setRoleCreds] = useState<RoleCredentialInputs>(emptyRoleCredentialInputs);
  const [roleCredsError, setRoleCredsError] = useState("");
  const [filePicker, setFilePicker] = useState(false);
  const [saving, setSaving] = useState(false);

  const excludePatterns = useMemo(() => parseLines(patterns), [patterns]);
  const {
    promptTemplates,
    promptTemplateId,
    auditDomain,
    domainManuallyOverridden,
    isStaticOnlyDomain,
    handleAuditDomainChange,
    handlePromptTemplateChange,
  } = usePromptTemplateDomain(() => {
    setLiveMode("disabled");
    setStagingUrl("");
    setStagingUrlError("");
    setAllowPrivateStaging(false);
    setCredentialRows([]);
    setRoleCreds(emptyRoleCredentialInputs());
    setRoleCredsError("");
  });

  const {
    project,
    canManageSource,
    repo,
    branch,
    setBranch,
    branches,
    loadingBranches,
    archive,
    setArchive,
    replacement,
    setReplacement,
    sourceReady,
  } = useProjectSource({
    projects,
    projectId,
    loading,
    user,
    initialProjectId,
    onProjectSwitch: () => {
      setFiles("");
      setLiveMode(prev => (prev === "external_staging" ? "disabled" : prev));
      setStagingUrl("");
      setStagingUrlError("");
      setAllowPrivateStaging(false);
      setCredentialRows([]);
      setRoleCreds(emptyRoleCredentialInputs());
      setRoleCredsError("");
    },
  });

  async function submit(event: FormEvent) {
    event.preventDefault();
    if (!createStaticTask || !project || !sourceReady || saving) return;
    const liveResolution = resolveLiveVerificationConfig({
      isStaticOnlyDomain,
      liveMode,
      liveTriggerScope,
      roleCreds,
      stagingUrl,
      allowPrivateStaging,
      allowDependencyCache,
      credentialRows,
    });
    if (liveResolution.error) {
      const msg = liveResolution.error.field === "roleCreds"
        ? translate("agent:liveVerifyRoleCredsIncomplete", { role: liveResolution.error.role })
        : translate("agent:liveVerifyStagingUrlRequired");
      if (liveResolution.error.field === "roleCreds") setRoleCredsError(msg);
      else setStagingUrlError(msg);
      toast.error(msg);
      return;
    }
    const liveVerificationPayload = liveResolution.payload;
    setStagingUrlError("");
    setRoleCredsError("");
    setRoleCreds(emptyRoleCredentialInputs());
    setSaving(true);
    try {
      if (!repo && canManageSource && replacement) {
        const uploaded = await api.uploadProjectZip(project.id, replacement);
        setArchive({ has_file: true, ...uploaded });
        setReplacement(null);
      }
      const targetFiles = parseLines(files);
      const vulnerabilities = parseLines(targets);
      const ensemblePayload = auditProfile === "ensemble"
        ? {
            pass_count: ensemblePassCount,
            execution_mode: ensembleExecutionMode,
            models: buildEnsembleModelsPayload(ensembleSlots, ensemblePassCount),
          }
        : undefined;
      const task = await createStaticTask({
        project_id: project.id,
        name: name.trim() || translate("agent:whiteBoxAudit", { name: project.name }),
        description: description.trim() || undefined,
        engine_mode: engine,
        audit_profile: auditProfile,
        ...(auditDomain !== "security" || domainManuallyOverridden || promptTemplateId
          ? { audit_domain: auditDomain }
          : {}),
        ...(ensemblePayload ? { ensemble_config: ensemblePayload } : {}),
        max_concurrency: Number(concurrency),
        token_budget: Number(budget),
        timeout_seconds: Number(timeout),
        auto_resume: autoResume,
        branch_name: repo ? branch : undefined,
        exclude_patterns: parseLines(patterns),
        target_files: targetFiles.length ? targetFiles : undefined,
        target_vulnerabilities: vulnerabilities.length ? vulnerabilities : undefined,
        output_language: uiLocale(),
        ...(promptTemplateId && promptTemplateId !== BUILTIN_PROMPT_TEMPLATE_VALUE
          ? { prompt_template_id: promptTemplateId }
          : {}),
        ...(autoDualProof && !isStaticOnlyDomain ? { auto_dual_proof: true } : {}),
        ...(dualCriticTouched ? { dual_critic_high_severity: dualCriticHighSeverity } : {}),
        ...(forceFullReaudit ? { force_full_reaudit: true } : {}),
        ...(liveVerificationPayload ? { live_verification: liveVerificationPayload } : {}),
      });
      setCredentialRows([]);
      setEnsembleSlots(createEmptyEnsembleSlots());
      close();
      navigate(`/agent-audit/${task.id}`);
    } catch (error) {
      toast.error(error instanceof Error ? error.message : translate("agent:couldNotCreateTask"));
    } finally {
      setSaving(false);
    }
  }

  return (
    <form onSubmit={submit} className="flex min-h-0 flex-1 flex-col">
      <div className="min-h-0 flex-1 space-y-5 overflow-y-auto px-5 py-4">
        <ProjectSourceSection
          projects={projects}
          project={project}
          projectId={projectId}
          onProjectIdChange={setProjectId}
          loading={loading}
          saving={saving}
          repo={repo}
          branch={branch}
          branches={branches}
          loadingBranches={loadingBranches}
          onBranchChange={setBranch}
          archive={archive}
          canManageSource={canManageSource}
          replacement={replacement}
          onReplacementChange={setReplacement}
          onResetFiles={() => setFiles("")}
        />

        <AuditDepthSelector value={auditProfile} onChange={setAuditProfile} disabled={saving} />

        {auditProfile === "ensemble" && (
          <EnsembleConfigSection
            saving={saving}
            ensemblePassCount={ensemblePassCount}
            onPassCountChange={setEnsemblePassCount}
            ensembleExecutionMode={ensembleExecutionMode}
            onExecutionModeChange={setEnsembleExecutionMode}
            ensembleSlots={ensembleSlots}
            onSlotsChange={setEnsembleSlots}
          />
        )}

        <AuditDomainSelector value={auditDomain} onChange={handleAuditDomainChange} disabled={saving} />

        {promptTemplates.length > 0 && (
          <PromptTemplateSelector
            templates={promptTemplates}
            value={promptTemplateId}
            onChange={handlePromptTemplateChange}
            disabled={saving}
            allowBuiltinDefault
          />
        )}

        <AgentEngineOptions
          engine={engine}
          onEngineChange={setEngine}
          concurrency={concurrency}
          onConcurrencyChange={setConcurrency}
          budget={budget}
          onBudgetChange={setBudget}
          timeout={timeout}
          onTimeoutChange={setTimeoutSeconds}
          autoResume={autoResume}
          onAutoResumeChange={setAutoResume}
          dualCriticHighSeverity={dualCriticHighSeverity}
          onDualCriticHighSeverityChange={value => {
            setDualCriticHighSeverity(value);
            setDualCriticTouched(true);
          }}
          forceFullReaudit={forceFullReaudit}
          onForceFullReauditChange={setForceFullReaudit}
          disabled={saving}
        />

        <TaskScopeDetailsSection
          initialTargetFile={initialTargetFile}
          project={project}
          name={name}
          onNameChange={setName}
          description={description}
          onDescriptionChange={setDescription}
          targets={targets}
          onTargetsChange={setTargets}
          patterns={patterns}
          onPatternsChange={setPatterns}
          files={files}
          onFilesChange={setFiles}
          sourceReady={sourceReady}
          hasReplacement={!!replacement}
          onOpenFilePicker={() => setFilePicker(true)}
          autoDualProof={autoDualProof}
          onAutoDualProofChange={setAutoDualProof}
          saving={saving}
        />

        <LiveVerificationSection
          isStaticOnlyDomain={isStaticOnlyDomain}
          saving={saving}
          liveMode={liveMode}
          onLiveModeChange={setLiveMode}
          stagingUrl={stagingUrl}
          onStagingUrlChange={setStagingUrl}
          stagingUrlError={stagingUrlError}
          onStagingUrlErrorChange={setStagingUrlError}
          allowPrivateStaging={allowPrivateStaging}
          onAllowPrivateStagingChange={setAllowPrivateStaging}
          liveTriggerScope={liveTriggerScope}
          onLiveTriggerScopeChange={setLiveTriggerScope}
          allowDependencyCache={allowDependencyCache}
          onAllowDependencyCacheChange={setAllowDependencyCache}
          credentialRows={credentialRows}
          onCredentialRowsChange={setCredentialRows}
          roleCreds={roleCreds}
          onRoleCredsChange={setRoleCreds}
          roleCredsError={roleCredsError}
          onRoleCredsErrorChange={setRoleCredsError}
        />
      </div>

      <DialogFooter className="cyber-dialog-footer items-center bg-muted px-5 py-3">
        <Button
          type="button"
          size="sm"
          variant="ghost"
          className="font-mono text-muted-foreground hover:text-foreground"
          onClick={() => {
            setRoleCreds(emptyRoleCredentialInputs());
            setRoleCredsError("");
            close();
          }}
        >
          {translate("common:close")}
        </Button>
        <Button type="submit" size="sm" className="cyber-btn-primary font-mono font-bold" disabled={saving || !project || !sourceReady}>
          <Bot className="mr-1.5 h-4 w-4" />
          {saving ? translate("agent:creating") : translate("agent:createAndStartAudit")}
        </Button>
      </DialogFooter>

      {filePicker && (
        <FileSelectionDialog
          open={filePicker}
          onOpenChange={setFilePicker}
          projectId={projectId}
          branch={repo ? branch : undefined}
          excludePatterns={excludePatterns}
          onConfirm={paths => setFiles(paths.join("\n"))}
        />
      )}
    </form>
  );
}

export default function CreateAgentTaskDialog({
  open,
  onOpenChange,
  createStaticTask = createAgentTask,
  initialProjectId,
  initialTargetFile,
}: DialogProps) {
  const { t: translate } = useTranslation();
  const { projects, loading, loadProjects } = useProjects();
  useEffect(() => { if (open) void loadProjects(); }, [open, loadProjects]);
  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent aria-describedby={undefined} className="audit-config cyber-dialog flex max-h-[88dvh] w-[min(94vw,38rem)] max-w-none flex-col gap-0 overflow-hidden p-0">
        <DialogHeader className="cyber-dialog-header flex-shrink-0 px-5 py-4">
          <div className="flex items-center gap-3">
            <div className="flex h-9 w-9 items-center justify-center rounded-lg border border-primary/40 bg-primary/15">
              <Bot className="h-5 w-5 text-primary" />
            </div>
            <div>
              <DialogTitle className="font-mono text-base font-bold tracking-normal text-foreground">
                {translate("agent:newWhiteBoxAudit")}
              </DialogTitle>
              <p className="font-mono text-xs text-muted-foreground">
                {translate("agent:crossFileReviewAndEvidenceChains")}
              </p>
            </div>
          </div>
        </DialogHeader>
        {open && (
          <Configuration
            key={`${initialProjectId ?? ""}\0${initialTargetFile ?? ""}`}
            projects={projects}
            loading={loading}
            close={() => onOpenChange(false)}
            createStaticTask={createStaticTask}
            initialProjectId={initialProjectId}
            initialTargetFile={initialTargetFile}
          />
        )}
      </DialogContent>
    </Dialog>
  );
}
