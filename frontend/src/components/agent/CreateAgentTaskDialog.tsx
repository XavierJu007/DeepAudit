import { useTranslation } from "react-i18next";
import { useEffect, useMemo, useRef, useState, type FormEvent } from "react";
import { useNavigate } from "react-router-dom";
import { Bot, FolderOpen, GitBranch, Loader2, Plus, Trash2 } from "lucide-react";
import { toast } from "sonner";
import { Button } from "@/components/ui/button";
import { ChoiceIndicator } from "@/components/ui/ChoiceIndicator";
import { FileUploadField } from "@/components/ui/FileUploadField";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Textarea } from "@/components/ui/textarea";
import { Dialog, DialogContent, DialogFooter, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { BranchSelector } from "@/components/ui/branch-selector";
import FileSelectionDialog from "@/components/audit/FileSelectionDialog";
import { useProjects } from "@/components/audit/hooks/useTaskForm";
import { AgentEngineOptions, AgentMetadataFields } from "@/components/agent/AgentEngineOptions";
import AuditDepthSelector from "@/components/agent/AuditDepthSelector";
import AuditDomainSelector, { inferAuditDomainFromTemplate } from "@/components/agent/AuditDomainSelector";
import PromptTemplateSelector, { BUILTIN_PROMPT_TEMPLATE_VALUE } from "@/components/agent/PromptTemplateSelector";
import { getPromptTemplates, type PromptTemplate } from "@/shared/api/prompts";
import { api } from "@/shared/config/database";
import { uiLocale } from "@/i18n";
import { validateZipFile } from "@/features/projects/services/repoZipScan";
import { getZipFileInfo, type ZipFileMeta } from "@/shared/utils/zipStorage";
import {
  createAgentTask,
  type AuditDomain,
  type AuditProfile,
  type CreateAgentTaskRequest,
  type EngineMode,
  type LiveVerificationConfig,
  type LiveVerificationMode,
  type RoleCredentialsMap,
  type RoleCredentialSlot,
} from "@/shared/api/agentTasks";
import { isRepositoryProject } from "@/shared/utils/projectUtils";
import { useAuth } from "@/shared/context/AuthContext";
import { getProjectCapabilities } from "@/shared/utils/permissions";
import type { Project } from "@/shared/types";

const excludes = ["node_modules/**", ".git/**", "dist/**", "build/**", "*.log"];
const lines = (text: string) => [...new Set(text.split(/\r?\n/).map(value => value.trim()).filter(Boolean))];

interface CredentialRow {
  id: string;
  key: string;
  value: string;
}

const ROLE_SLOTS: readonly RoleCredentialSlot[] = ["admin", "user_a", "user_b"];

type RoleCredentialInputs = Record<RoleCredentialSlot, { username: string; password: string }>;

function emptyRoleCredentialInputs(): RoleCredentialInputs {
  return {
    admin: { username: "", password: "" },
    user_a: { username: "", password: "" },
    user_b: { username: "", password: "" },
  };
}

function buildRoleCredentialsPayload(
  inputs: RoleCredentialInputs,
): { payload?: RoleCredentialsMap; incompleteRole?: RoleCredentialSlot } {
  const result: RoleCredentialsMap = {};
  for (const role of ROLE_SLOTS) {
    const username = inputs[role].username.trim();
    const password = inputs[role].password;
    if (!username && !password) continue;
    if (!username || !password) return { incompleteRole: role };
    result[role] = { username, password };
  }
  return Object.keys(result).length > 0 ? { payload: result } : {};
}

function isValidHttpBaseUrl(raw: string): boolean {
  const trimmed = raw.trim();
  if (!trimmed || /\s/.test(trimmed)) return false;
  try {
    const parsed = new URL(trimmed);
    return (parsed.protocol === "http:" || parsed.protocol === "https:") && Boolean(parsed.hostname);
  } catch {
    return false;
  }
}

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
  const [branch, setBranch] = useState("");
  const [branches, setBranches] = useState<string[]>([]);
  const [loadingBranches, setLoadingBranches] = useState(false);
  const [archive, setArchive] = useState<ZipFileMeta | null>(null);
  const [replacement, setReplacement] = useState<File | null>(null);
  const [engine, setEngine] = useState<EngineMode>("standard");
  const [auditProfile, setAuditProfile] = useState<AuditProfile>("standard");
  const [ensemblePassCount, setEnsemblePassCount] = useState<number>(3);
  const [ensembleExecutionMode, setEnsembleExecutionMode] = useState<"sequential" | "parallel">("sequential");
  const [ensembleSlots, setEnsembleSlots] = useState<Array<{ provider: string; model: string; baseUrl: string; apiKey: string }>>(
    () => Array.from({ length: 5 }, () => ({ provider: "", model: "", baseUrl: "", apiKey: "" }))
  );
  const [concurrency, setConcurrency] = useState("2");
  const [budget, setBudget] = useState("0");
  const [timeout, setTimeoutSeconds] = useState("0");
  const [autoResume, setAutoResume] = useState(true);
  const [dualCriticHighSeverity, setDualCriticHighSeverity] = useState(true);
  const [dualCriticTouched, setDualCriticTouched] = useState(false);
  const [forceFullReaudit, setForceFullReaudit] = useState(false);
  const [targets, setTargets] = useState("");
  const [patterns, setPatterns] = useState(excludes.join("\n"));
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
  const credSeqRef = useRef(0);
  const [promptTemplates, setPromptTemplates] = useState<PromptTemplate[]>([]);
  const [promptTemplateId, setPromptTemplateId] = useState("");
  const [auditDomain, setAuditDomain] = useState<AuditDomain>("security");
  const [domainManuallyOverridden, setDomainManuallyOverridden] = useState(false);
  const domainOverriddenRef = useRef(false);
  const [filePicker, setFilePicker] = useState(false);
  const [saving, setSaving] = useState(false);
  const prevProjectIdRef = useRef<string | undefined>(initialProjectId);

  const isStaticOnlyDomain = auditDomain === "quality" || auditDomain === "performance";
  const excludePatterns = useMemo(() => lines(patterns), [patterns]);

  function applyAuditDomain(next: AuditDomain) {
    setAuditDomain(next);
    if (next === "quality" || next === "performance") {
      setLiveMode("disabled");
      setStagingUrl("");
      setStagingUrlError("");
      setAllowPrivateStaging(false);
      setCredentialRows([]);
      setRoleCreds(emptyRoleCredentialInputs());
      setRoleCredsError("");
    }
  }

  function handleAuditDomainChange(next: AuditDomain) {
    domainOverriddenRef.current = true;
    setDomainManuallyOverridden(true);
    applyAuditDomain(next);
  }

  function handlePromptTemplateChange(nextId: string) {
    setPromptTemplateId(nextId);
    if (domainOverriddenRef.current) return;
    if (nextId === BUILTIN_PROMPT_TEMPLATE_VALUE) {
      applyAuditDomain("security");
      return;
    }
    const matched = promptTemplates.find(pt => pt.id === nextId);
    const inferred = inferAuditDomainFromTemplate(matched?.name, matched?.description);
    if (inferred) {
      applyAuditDomain(inferred);
    }
  }

  useEffect(() => {
    let active = true;
    getPromptTemplates({ is_active: true })
      .then(res => {
        if (!active) return;
        const items = Array.isArray(res?.items) ? res.items : [];
        setPromptTemplates(items);
        if (items.length > 0) {
          const preferred = items.find(pt => pt.is_default) ?? items[0];
          setPromptTemplateId(prev => prev || preferred.id);
          if (!domainOverriddenRef.current) {
            const inferred = inferAuditDomainFromTemplate(preferred.name, preferred.description);
            if (inferred) applyAuditDomain(inferred);
          }
        }
      })
      .catch(() => {
        if (active) setPromptTemplates([]);
      });
    return () => { active = false; };
  }, []);
  const project = !loading ? projects.find(item => item.id === projectId) : undefined;
  const canManageSource = getProjectCapabilities(project, user).can_manage_source;
  const repo = !!project && isRepositoryProject(project);

  useEffect(() => {
    let active = true;
    if (project && prevProjectIdRef.current !== undefined && project.id !== prevProjectIdRef.current) {
      setFiles("");
      setLiveMode(prev => (prev === "external_staging" ? "disabled" : prev));
      setStagingUrl("");
      setStagingUrlError("");
      setAllowPrivateStaging(false);
      setCredentialRows([]);
      setRoleCreds(emptyRoleCredentialInputs());
      setRoleCredsError("");
    }
    if (project) prevProjectIdRef.current = project.id;
    setArchive(null);
    setReplacement(null);
    setBranches([]);
    setBranch(project?.default_branch || "");
    setLoadingBranches(repo);
    if (project && !repo) {
      getZipFileInfo(project.id).then(info => { if (active) setArchive(info); });
    } else if (project) {
      const fallback = project.default_branch || "main";
      api.getProjectBranches(project.id).then(result => {
        if (!active) return;
        setBranches(result.branches.length ? result.branches : [fallback]);
        setBranch(result.default_branch || result.branches[0] || fallback);
        if (result.error) toast.error(result.error);
      }).catch(() => {
        if (!active) return;
        setBranches([fallback]); setBranch(fallback); toast.error(translate("agent:couldNotLoadBranchesUsingTheProjectDefault"));
      }).finally(() => { if (active) setLoadingBranches(false); });
    }
    return () => { active = false; };
  }, [project, repo]);

  const sourceReady = repo ? !!project?.repository_url && !!branch.trim() && !loadingBranches : !!archive?.has_file || (canManageSource && !!replacement);
  async function submit(event: FormEvent) {
    event.preventDefault();
    if (!createStaticTask || !project || !sourceReady || saving) return;
    let liveVerificationPayload: LiveVerificationConfig | undefined;
    if (!isStaticOnlyDomain && liveMode !== "disabled") {
      const triggerSeverities: LiveVerificationConfig["trigger_severities"] =
        liveTriggerScope === "all_active"
          ? ["critical", "high", "medium", "low"]
          : ["critical", "high"];
      const builtRoles = buildRoleCredentialsPayload(roleCreds);
      if (builtRoles.incompleteRole) {
        const msg = translate("agent:liveVerifyRoleCredsIncomplete", {
          role: builtRoles.incompleteRole,
        });
        setRoleCredsError(msg);
        toast.error(msg);
        return;
      }
      if (liveMode === "external_staging") {
        const trimmedUrl = stagingUrl.trim();
        if (!isValidHttpBaseUrl(trimmedUrl)) {
          const msg = translate("agent:liveVerifyStagingUrlRequired");
          setStagingUrlError(msg);
          toast.error(msg);
          return;
        }
        const cleanedCreds: Record<string, string> = {};
        for (const row of credentialRows) {
          const k = row.key.trim();
          if (k) cleanedCreds[k] = row.value;
        }
        liveVerificationPayload = {
          mode: "external_staging",
          staging_url: trimmedUrl,
          allow_private_staging: allowPrivateStaging,
          trigger_severities: triggerSeverities,
          ...(Object.keys(cleanedCreds).length > 0 ? { staging_credentials: cleanedCreds } : {}),
          ...(builtRoles.payload ? { role_credentials: builtRoles.payload } : {}),
        };
      } else {
        liveVerificationPayload = {
          mode: "managed_stack",
          trigger_severities: triggerSeverities,
          allow_dependency_cache: allowDependencyCache,
          ...(builtRoles.payload ? { role_credentials: builtRoles.payload } : {}),
        };
      }
    }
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
      const targetFiles = lines(files);
      const vulnerabilities = lines(targets);
      const ensemblePayload = auditProfile === "ensemble"
        ? {
            pass_count: ensemblePassCount,
            execution_mode: ensembleExecutionMode,
            models: ensembleSlots.slice(0, ensemblePassCount)
              .map(slot => {
                const entry: Record<string, string> = {};
                if (slot.provider.trim()) entry.provider = slot.provider.trim();
                if (slot.model.trim()) entry.model = slot.model.trim();
                if (slot.baseUrl.trim()) entry.baseUrl = slot.baseUrl.trim();
                if (slot.apiKey.trim()) entry.apiKey = slot.apiKey.trim();
                return entry;
              })
              .filter(entry => Object.keys(entry).length > 0),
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
        exclude_patterns: lines(patterns),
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
      setEnsembleSlots(Array.from({ length: 5 }, () => ({ provider: "", model: "", baseUrl: "", apiKey: "" })));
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
        <div className="space-y-1.5">
          <Label htmlFor="agent-project-select" className="block font-mono text-xs font-bold uppercase text-muted-foreground">
            {translate("common:project")}
          </Label>
          <Select value={projectId} onValueChange={setProjectId} disabled={loading || saving || !projects.length}>
            <SelectTrigger id="agent-project-select" aria-label={translate("common:project")} className="h-10 cyber-input font-mono text-sm">
              <SelectValue placeholder={translate(loading ? "agent:loadingProjects" : projects.length ? "common:selectProject" : "projects:noScannableProjects")} />
            </SelectTrigger>
            <SelectContent className="cyber-dialog border-border max-h-72">
              {projects.map(item => (
                <SelectItem key={item.id} value={item.id} className="font-mono text-sm py-1.5">
                  {item.name}
                </SelectItem>
              ))}
            </SelectContent>
          </Select>
        </div>

        {repo && (
          <div className="flex items-center gap-3 rounded-lg border border-border bg-blue-50 p-3 text-sm dark:bg-blue-950/20">
            <GitBranch className="h-4 w-4 shrink-0 text-blue-600 dark:text-blue-400" />
            <span className="font-mono text-sm text-muted-foreground">{translate("common:branch")}</span>
            {loadingBranches ? (
              <Loader2 className="h-4 w-4 motion-safe:animate-spin text-blue-600 dark:text-blue-400" />
            ) : (
              <BranchSelector className="flex-1" value={branch} branches={branches} onChange={value => { setBranch(value); setFiles(""); }} />
            )}
          </div>
        )}

        {project && !repo && (
          <div className="space-y-2 rounded-lg border border-border bg-muted/40 p-3">
            {archive?.has_file && (
              <p className="font-mono text-sm text-foreground">
                {translate("agent:currentProjectZip")} <span className="text-emerald-600 dark:text-emerald-400">{archive.original_filename}</span>
              </p>
            )}
            {canManageSource ? <div className="space-y-1.5 font-mono text-xs text-muted-foreground">
              <Label htmlFor="agent-project-zip" className="block font-mono text-xs font-normal text-muted-foreground">
                {archive?.has_file ? translate("agent:replaceProjectZipOptional") : translate("agent:projectZip")}
              </Label>
              <FileUploadField
                id="agent-project-zip"
                accept=".zip"
                file={replacement}
                placeholder={translate("common:dropFileOrClick")}
                disabled={saving}
                onFileChange={(file, input) => {
                  if (!file) { setReplacement(null); return; }
                  const validation = validateZipFile(file);
                  if (!validation.valid) { toast.error(validation.error); input.value = ""; setReplacement(null); return; }
                  setFiles(""); setReplacement(file);
                }}
              />
            </div> : <p className="text-sm text-muted-foreground">
              {translate(!archive ? "projects:checkingZipFile" : archive.has_file ? "projects:zipReadOnly" : "projects:zipUnavailable")}
            </p>}
          </div>
        )}

        <AuditDepthSelector
          value={auditProfile}
          onChange={setAuditProfile}
          disabled={saving}
        />

        {auditProfile === "ensemble" && (
          <div className="space-y-3 border-y border-border/70 py-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <span className="font-mono text-xs font-bold uppercase text-foreground">
                {translate("agent:ensembleConfigTitle")}
              </span>
              <div className="flex items-center gap-3 text-xs">
                <div className="flex items-center gap-1" role="group" aria-label={translate("agent:ensemblePassCount")}>
                  {[3, 4, 5].map(count => (
                    <button
                      key={count}
                      type="button"
                      disabled={saving}
                      onClick={() => setEnsemblePassCount(count)}
                      className={`px-2 py-0.5 font-mono transition-colors border-b-2 ${
                        ensemblePassCount === count
                          ? "border-primary text-primary font-semibold"
                          : "border-transparent text-muted-foreground hover:text-foreground"
                      }`}
                    >
                      {translate("agent:ensemblePassUnit", { count })}
                    </button>
                  ))}
                </div>
                <div className="flex items-center gap-2 border-l border-border/60 pl-3" role="group" aria-label={translate("agent:ensembleExecutionMode")}>
                  {(["sequential", "parallel"] as const).map(mode => (
                    <button
                      key={mode}
                      type="button"
                      disabled={saving}
                      onClick={() => setEnsembleExecutionMode(mode)}
                      className={`text-xs transition-colors border-b-2 ${
                        ensembleExecutionMode === mode
                          ? "border-primary text-primary font-medium"
                          : "border-transparent text-muted-foreground hover:text-foreground"
                      }`}
                    >
                      {translate(mode === "sequential" ? "agent:ensembleModeSequential" : "agent:ensembleModeParallel")}
                    </button>
                  ))}
                </div>
              </div>
            </div>
            <p className="text-[11px] leading-relaxed text-muted-foreground">
              {translate("agent:ensembleModelSlotsHint")}
            </p>
            <div className="divide-y divide-border/50">
              {ensembleSlots.slice(0, ensemblePassCount).map((slot, idx) => (
                <div key={idx} className="grid grid-cols-1 gap-2 py-2 sm:grid-cols-12 sm:items-center">
                  <span className="font-mono text-[11px] font-semibold text-muted-foreground sm:col-span-2">
                    {translate("agent:ensemblePassSlot", { index: idx + 1 })}
                  </span>
                  <input
                    type="text"
                    disabled={saving}
                    value={slot.provider}
                    placeholder={translate("agent:ensembleProviderPlaceholder")}
                    onChange={e => setEnsembleSlots(prev => prev.map((s, i) => (i === idx ? { ...s, provider: e.target.value } : s)))}
                    className="cyber-input h-8 rounded px-2 font-mono text-xs sm:col-span-3"
                  />
                  <input
                    type="text"
                    disabled={saving}
                    value={slot.model}
                    placeholder={translate("agent:ensembleModelPlaceholder")}
                    onChange={e => setEnsembleSlots(prev => prev.map((s, i) => (i === idx ? { ...s, model: e.target.value } : s)))}
                    className="cyber-input h-8 rounded px-2 font-mono text-xs sm:col-span-3"
                  />
                  <input
                    type="text"
                    disabled={saving}
                    value={slot.baseUrl}
                    placeholder={translate("agent:ensembleBaseUrlPlaceholder")}
                    onChange={e => setEnsembleSlots(prev => prev.map((s, i) => (i === idx ? { ...s, baseUrl: e.target.value } : s)))}
                    className="cyber-input h-8 rounded px-2 font-mono text-xs sm:col-span-2"
                  />
                  <input
                    type="password"
                    autoComplete="off"
                    disabled={saving}
                    value={slot.apiKey}
                    placeholder={translate("agent:ensembleApiKeyPlaceholder")}
                    onChange={e => setEnsembleSlots(prev => prev.map((s, i) => (i === idx ? { ...s, apiKey: e.target.value } : s)))}
                    className="cyber-input h-8 rounded px-2 font-mono text-xs sm:col-span-2"
                  />
                </div>
              ))}
            </div>
          </div>
        )}

        <AuditDomainSelector
          value={auditDomain}
          onChange={handleAuditDomainChange}
          disabled={saving}
        />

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

        <details open={Boolean(initialTargetFile)} className="rounded-lg border border-border bg-muted/30 p-3">
          <summary className="cursor-pointer rounded font-mono text-xs font-bold uppercase text-muted-foreground hover:text-foreground">
            {translate("agent:taskDetailsAndAuditScope")}
          </summary>
          <div className="mt-3 space-y-3">
            <AgentMetadataFields
              name={name}
              onNameChange={setName}
              defaultNamePlaceholder={project ? translate("agent:whiteBoxAudit", { name: project.name }) : ""}
              description={description}
              onDescriptionChange={setDescription}
              targets={targets}
              onTargetsChange={setTargets}
              disabled={saving}
            />
            <label className="block space-y-1 font-mono text-xs text-muted-foreground">
              <span>{translate("agent:exclusionPatternsOnePerLine")}</span>
              <Textarea className="cyber-input font-mono text-xs" value={patterns} onChange={e => setPatterns(e.target.value)} rows={3} />
            </label>
            <label className="block space-y-1 font-mono text-xs text-muted-foreground">
              <span>{translate("agent:targetFilesOnePathPerLine")}</span>
              <Textarea className="cyber-input font-mono text-xs" value={files} onChange={e => setFiles(e.target.value)} placeholder={translate("agent:leaveBlankToAuditTheEntireProject")} rows={3} />
            </label>
            <Button type="button" size="sm" variant="outline" className="cyber-btn-outline font-mono text-xs" disabled={!sourceReady || !!replacement} onClick={() => setFilePicker(true)}>
              <FolderOpen className="mr-1.5 h-3.5 w-3.5" />
              {translate("agent:selectProjectFiles")}
            </Button>
            <label className="flex cursor-pointer items-start gap-2.5 border-t border-border/60 pt-3 text-xs text-muted-foreground">
              <ChoiceIndicator
                type="checkbox"
                checked={autoDualProof}
                disabled={saving}
                onChange={e => setAutoDualProof(e.target.checked)}
                className="mt-0.5"
              />
              <span className="space-y-0.5">
                <span className="block font-medium text-foreground">
                  {translate("agent:autoDualProofLabel", { defaultValue: "Auto dual-proof verification" })}
                </span>
                <span className="block leading-relaxed">
                  {translate("agent:autoDualProofDescription", {
                    defaultValue: "Run each PoC before and after patch inside the isolated sandbox (opt-in, up to 5 confirmed findings with PoC and patch).",
                  })}
                </span>
              </span>
            </label>
          </div>
        </details>

        {isStaticOnlyDomain ? (
          <p
            data-static-only-domain-note=""
            className="border-l-2 border-border-strong pl-2.5 text-xs leading-relaxed text-muted-foreground"
          >
            {translate("agent:auditDomainStaticOnlyNote")}
          </p>
        ) : (
        <details
          data-live-verification-section=""
          className="rounded-lg border border-border bg-muted/30 p-3"
        >
          <summary className="flex cursor-pointer items-center justify-between gap-2 rounded font-mono text-xs font-bold uppercase text-muted-foreground hover:text-foreground">
            <span>{translate("agent:liveVerifySectionTitle")}</span>
            <span className="font-normal normal-case text-muted-foreground">
              {liveMode === "disabled"
                ? translate("agent:liveVerifyModeDisabled")
                : liveMode === "managed_stack"
                  ? translate("agent:liveVerifyModeManagedStack")
                  : translate("agent:liveVerifyModeExternalStaging")}
            </span>
          </summary>

          <div className="mt-3 space-y-3 border-t border-border/50 pt-3 text-xs">
            <p className="leading-relaxed text-muted-foreground">
              {translate("agent:liveVerifySectionHint")}
            </p>

            <div className="space-y-1.5">
              <Label
                htmlFor="agent-live-verify-mode"
                className="block font-mono text-xs text-muted-foreground"
              >
                {translate("agent:liveVerifyModeLabel")}
              </Label>
              <Select
                value={liveMode}
                onValueChange={val => {
                  const nextMode = val as LiveVerificationMode;
                  if (nextMode !== liveMode) {
                    setLiveMode(nextMode);
                    if (nextMode !== "external_staging") {
                      setStagingUrl("");
                      setAllowPrivateStaging(false);
                      setCredentialRows([]);
                    }
                    setRoleCreds(emptyRoleCredentialInputs());
                    setRoleCredsError("");
                  }
                  setStagingUrlError("");
                }}
                disabled={saving}
              >
                <SelectTrigger
                  id="agent-live-verify-mode"
                  aria-label={translate("agent:liveVerifyModeLabel")}
                  className="h-9 cyber-input font-mono text-xs"
                >
                  <SelectValue />
                </SelectTrigger>
                <SelectContent className="cyber-dialog border-border">
                  <SelectItem value="disabled" className="font-mono text-xs">
                    {translate("agent:liveVerifyModeDisabled")}
                  </SelectItem>
                  <SelectItem value="managed_stack" className="font-mono text-xs">
                    {translate("agent:liveVerifyModeManagedStack")}
                  </SelectItem>
                  <SelectItem value="external_staging" className="font-mono text-xs">
                    {translate("agent:liveVerifyModeExternalStaging")}
                  </SelectItem>
                </SelectContent>
              </Select>
            </div>

            {liveMode === "managed_stack" && (
              <div className="space-y-2.5 border-l-2 border-primary/50 pl-3">
                <p className="leading-relaxed text-muted-foreground">
                  {translate("agent:liveVerifyManagedStackNote")}
                </p>
                <label className="flex cursor-pointer items-start gap-2.5 text-xs text-muted-foreground">
                  <ChoiceIndicator
                    type="checkbox"
                    checked={allowDependencyCache}
                    disabled={saving}
                    onChange={e => setAllowDependencyCache(e.target.checked)}
                    className="mt-0.5"
                  />
                  <span className="space-y-0.5">
                    <span className="block font-medium text-foreground">
                      {translate("agent:liveVerifyAllowDepCacheLabel")}
                    </span>
                    <span className="block leading-relaxed">
                      {translate("agent:liveVerifyAllowDepCacheHint")}
                    </span>
                  </span>
                </label>
              </div>
            )}

            {liveMode === "external_staging" && (
              <div className="space-y-3 border-l-2 border-primary/50 pl-3">
                <div className="space-y-1">
                  <Label
                    htmlFor="agent-live-staging-url"
                    className="block font-mono text-xs text-muted-foreground"
                  >
                    {translate("agent:liveVerifyStagingUrlLabel")}
                  </Label>
                  <Input
                    id="agent-live-staging-url"
                    type="url"
                    value={stagingUrl}
                    disabled={saving}
                    placeholder={translate("agent:liveVerifyStagingUrlPlaceholder")}
                    onChange={e => {
                      setStagingUrl(e.target.value);
                      if (stagingUrlError) setStagingUrlError("");
                    }}
                    className="h-9 cyber-input font-mono text-xs"
                  />
                  {stagingUrlError && (
                    <p role="alert" className="text-xs text-severity-critical">
                      {stagingUrlError}
                    </p>
                  )}
                </div>

                <label className="flex cursor-pointer items-start gap-2.5 text-xs text-muted-foreground">
                  <ChoiceIndicator
                    type="checkbox"
                    checked={allowPrivateStaging}
                    disabled={saving}
                    onChange={e => setAllowPrivateStaging(e.target.checked)}
                    className="mt-0.5"
                  />
                  <span className="space-y-0.5">
                    <span className="block font-medium text-foreground">
                      {translate("agent:liveVerifyAllowPrivateLabel")}
                    </span>
                    <span className="block leading-relaxed">
                      {translate("agent:liveVerifyAllowPrivateHint")}
                    </span>
                  </span>
                </label>

                <div className="space-y-2 border-t border-border/50 pt-2.5">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <span className="font-mono text-xs text-muted-foreground">
                      {translate("agent:liveVerifyCredentialsLabel")}
                    </span>
                    <Button
                      type="button"
                      size="sm"
                      variant="outline"
                      disabled={saving}
                      onClick={() => {
                        const nextId = `cred-${++credSeqRef.current}`;
                        setCredentialRows(prev => [...prev, { id: nextId, key: "", value: "" }]);
                      }}
                      className="h-7 gap-1 border-border/70 bg-transparent px-2 text-xs"
                    >
                      <Plus className="size-3" />
                      {translate("agent:liveVerifyAddCredential")}
                    </Button>
                  </div>
                  <p className="text-[11px] leading-relaxed text-muted-foreground">
                    {translate("agent:liveVerifyCredentialsNotice")}
                  </p>
                  {credentialRows.length > 0 && (
                    <div className="space-y-1.5">
                      {credentialRows.map((row, idx) => (
                        <div key={row.id} className="flex items-center gap-1.5">
                          <Input
                            type="text"
                            value={row.key}
                            disabled={saving}
                            autoComplete="off"
                            aria-label={`${translate("agent:liveVerifyCredentialKeyPlaceholder")} ${idx + 1}`}
                            placeholder={translate("agent:liveVerifyCredentialKeyPlaceholder")}
                            onChange={e =>
                              setCredentialRows(prev =>
                                prev.map(item => (item.id === row.id ? { ...item, key: e.target.value } : item))
                              )
                            }
                            className="h-8 flex-1 cyber-input font-mono text-xs"
                          />
                          <Input
                            type="password"
                            value={row.value}
                            disabled={saving}
                            autoComplete="new-password"
                            aria-label={`${translate("agent:liveVerifyCredentialValuePlaceholder")} ${idx + 1}`}
                            placeholder={translate("agent:liveVerifyCredentialValuePlaceholder")}
                            onChange={e =>
                              setCredentialRows(prev =>
                                prev.map(item => (item.id === row.id ? { ...item, value: e.target.value } : item))
                              )
                            }
                            className="h-8 flex-1 cyber-input font-mono text-xs"
                          />
                          <Button
                            type="button"
                            size="sm"
                            variant="ghost"
                            disabled={saving}
                            aria-label={translate("agent:liveVerifyRemoveCredential")}
                            onClick={() => setCredentialRows(prev => prev.filter(item => item.id !== row.id))}
                            className="h-8 w-8 shrink-0 p-0 text-muted-foreground hover:text-severity-critical"
                          >
                            <Trash2 className="size-3.5" />
                          </Button>
                        </div>
                      ))}
                    </div>
                  )}
                </div>
              </div>
            )}

            {liveMode !== "disabled" && (
              <>
                <details
                  data-role-credentials-section=""
                  className="border-t border-border/50 pt-2.5"
                >
                  <summary className="flex cursor-pointer items-center justify-between gap-2 font-mono text-xs text-muted-foreground hover:text-foreground">
                    <span>{translate("agent:liveVerifyRoleCredsTitle")}</span>
                    {(() => {
                      const filledCount = ROLE_SLOTS.filter(
                        role => roleCreds[role].username.trim() || roleCreds[role].password,
                      ).length;
                      return filledCount > 0 ? (
                        <span className="font-normal tabular-nums text-muted-foreground">
                          {translate("agent:liveVerifyRoleCredsCount", { count: filledCount })}
                        </span>
                      ) : null;
                    })()}
                  </summary>
                  <div className="mt-2.5 space-y-2">
                    <p className="text-[11px] leading-relaxed text-muted-foreground">
                      {translate("agent:liveVerifyRoleCredsHint")}
                    </p>
                    <div className="divide-y divide-border/50 border-y border-border/50">
                      {ROLE_SLOTS.map(role => (
                        <div
                          key={role}
                          className="grid grid-cols-1 items-center gap-2 py-2 sm:grid-cols-[4.5rem_1fr_1fr]"
                        >
                          <span className="font-mono text-xs text-foreground">{role}</span>
                          <Input
                            type="text"
                            value={roleCreds[role].username}
                            disabled={saving}
                            autoComplete="off"
                            aria-label={translate("agent:liveVerifyRoleCredsUsernameAria", { role })}
                            placeholder={translate("agent:liveVerifyRoleCredsUsernamePlaceholder")}
                            onChange={e => {
                              const value = e.target.value;
                              setRoleCreds(prev => ({
                                ...prev,
                                [role]: { ...prev[role], username: value },
                              }));
                              if (roleCredsError) setRoleCredsError("");
                            }}
                            className="h-8 cyber-input font-mono text-xs"
                          />
                          <Input
                            type="password"
                            value={roleCreds[role].password}
                            disabled={saving}
                            autoComplete="off"
                            aria-label={translate("agent:liveVerifyRoleCredsPasswordAria", { role })}
                            placeholder={translate("agent:liveVerifyRoleCredsPasswordPlaceholder")}
                            onChange={e => {
                              const value = e.target.value;
                              setRoleCreds(prev => ({
                                ...prev,
                                [role]: { ...prev[role], password: value },
                              }));
                              if (roleCredsError) setRoleCredsError("");
                            }}
                            className="h-8 cyber-input font-mono text-xs"
                          />
                        </div>
                      ))}
                    </div>
                    {roleCredsError && (
                      <p role="alert" className="text-xs text-severity-critical">
                        {roleCredsError}
                      </p>
                    )}
                  </div>
                </details>

                <div className="space-y-1.5 border-t border-border/50 pt-2.5">
                  <span className="block font-mono text-xs text-muted-foreground">
                    {translate("agent:liveVerifyTriggerSeveritiesLabel")}
                  </span>
                  <div role="radiogroup" aria-label={translate("agent:liveVerifyTriggerSeveritiesLabel")} className="flex flex-wrap gap-4">
                    <label className="flex cursor-pointer items-center gap-2 text-xs text-foreground">
                      <ChoiceIndicator
                        type="radio"
                        name="live-verify-trigger-scope"
                        checked={liveTriggerScope === "critical_high"}
                        disabled={saving}
                        onChange={() => setLiveTriggerScope("critical_high")}
                      />
                      <span>{translate("agent:liveVerifyTriggerCriticalHigh")}</span>
                    </label>
                    <label className="flex cursor-pointer items-center gap-2 text-xs text-foreground">
                      <ChoiceIndicator
                        type="radio"
                        name="live-verify-trigger-scope"
                        checked={liveTriggerScope === "all_active"}
                        disabled={saving}
                        onChange={() => setLiveTriggerScope("all_active")}
                      />
                      <span>{translate("agent:liveVerifyTriggerAllActive")}</span>
                    </label>
                  </div>
                </div>
              </>
            )}
          </div>
        </details>
        )}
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
