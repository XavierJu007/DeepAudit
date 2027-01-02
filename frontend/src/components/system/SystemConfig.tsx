/**
 * System Config Component
 * Cyberpunk Terminal Aesthetic
 */

import { useTranslation } from "react-i18next";
import { useState, useEffect, useRef } from "react";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue, SelectGroup, SelectLabel } from "@/components/ui/select";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { Textarea } from "@/components/ui/textarea";
import { AlertDialog, AlertDialogAction, AlertDialogCancel, AlertDialogContent, AlertDialogDescription, AlertDialogFooter, AlertDialogHeader, AlertDialogTitle } from "@/components/ui/alert-dialog";
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import {
  Settings, Save, RotateCcw, Eye, EyeOff, CheckCircle2, AlertCircle,
  Info, Zap, Globe, PlayCircle, Key, Copy, Trash2, Terminal, ServerCrash, Shield,
  RefreshCw, ShieldPlus, Plus
} from "lucide-react";
import { toast } from "sonner";
import { useAuth } from "@/shared/context/AuthContext";
import { api } from "@/shared/api/database";
import { generateSSHKey, getSSHKey, deleteSSHKey, testSSHKey, clearKnownHosts } from "@/shared/api/sshKeys";

import { LLMMaskingPanel } from "./LLMMaskingPanel";
import { fallbackProviders } from "./providerCatalog";
import {
  DEFAULT_MASKING_CONFIG,
  DEFAULT_ROLE_ROUTING,
  ROLE_KEYS,
  normalizeMaskingConfig,
  normalizeRoleRouting,
  type LLMSettings,
  type ModelMetadata,
  type OtherSettings,
  type RoleKey,
  type RoleModelOverride,
  type UserConfigResponse,
} from "@/shared/api/llmConfig";

const defaultLlm: LLMSettings = {
  llmProvider: "openai", llmApiKey: "", llmModel: "", llmBaseUrl: "", ollamaBaseUrl: "",
  llmReasoningEffort: "", llmCustomHeaders: "", llmTimeout: 150000, llmTemperature: 0.1,
  llmTopP: null, llmMaxTokens: 4096, llmContextWindow: null, llmFirstTokenTimeout: 30, llmStreamTimeout: 60,
  subAgentTimeout: 0, toolTimeout: 60, agentTimeout: 0,
  roleRouting: DEFAULT_ROLE_ROUTING, maxCostUsd: null, maxRetries: 1,
};

const MAX_TOKEN_PRESETS = [
  { label: "16k", value: 16384 },
  { label: "32k", value: 32768 },
  { label: "64k", value: 65536 },
  { label: "128k", value: 131072 },
  { label: "256k", value: 262144 },
] as const;

function computeEffectiveOutputLimit(
  provider: string,
  rawMaxTokens: number,
  effort: LLMSettings["llmReasoningEffort"],
): number {
  const base = Number.isFinite(rawMaxTokens) && rawMaxTokens > 0 ? Math.trunc(rawMaxTokens) : 0;
  if (effort && effort !== "none") return Math.max(base, 65536);
  if (provider === "ollama") return Math.max(base, 8192);
  if (provider === "deepseek") return Math.max(base, 16384);
  if (provider === "openai_compatible") return Math.max(base, 65536);
  return Math.max(base, 32768);
}
const defaultOther: OtherSettings = {
  githubToken: "", gitlabToken: "", giteaToken: "", bitbucketToken: "", gitblitToken: "", maxAnalyzeFiles: 0,
  llmConcurrency: 3, llmGapMs: 2000, outputLanguage: "zh-CN", maskingConfig: DEFAULT_MASKING_CONFIG,
};

function readSection<T extends object>(defaults: T, data?: Partial<T>): T {
  const section = { ...defaults };
  for (const key of Object.keys(defaults) as (keyof T)[]) {
    section[key] = data?.[key] ?? defaults[key];
  }
  return section;
}

function headersValid(value: string) {
  if (!value.trim()) return true;
  try {
    const headers = JSON.parse(value);
    return headers !== null && typeof headers === "object" && !Array.isArray(headers)
      && Object.values(headers).every(header => typeof header === "string");
  } catch {
    return false;
  }
}

const endpoint = (url?: string) => (url ?? "").trim().replace(/\/+$/, "");

function extractApiErrorMessage(error: unknown, fallback: string): string {
  if (error && typeof error === "object") {
    const detail = (error as { response?: { data?: { detail?: unknown } } }).response?.data?.detail;
    if (typeof detail === "string" && detail.trim()) {
      return detail.trim().replace(/^Value error,\s*/i, "");
    }
    if (Array.isArray(detail) && detail.length > 0) {
      const parts = detail
        .map(item =>
          item && typeof item === "object" && typeof (item as { msg?: unknown }).msg === "string"
            ? (item as { msg: string }).msg.replace(/^Value error,\s*/i, "")
            : ""
        )
        .filter(Boolean);
      if (parts.length > 0) return parts.join("; ");
    }
    if (error instanceof Error && error.message.trim()) {
      return error.message.trim();
    }
  }
  return fallback;
}

function normalizeAllowlistInput(raw: string): string | null {
  const cleaned = raw.trim();
  if (!cleaned || cleaned.length > 512 || /[\s\\?#*]/.test(cleaned)) return null;
  try {
    const parsed = new URL(cleaned);
    if (
      (parsed.protocol !== "http:" && parsed.protocol !== "https:") ||
      !parsed.hostname ||
      parsed.username ||
      parsed.password ||
      parsed.port === "0"
    ) {
      return null;
    }
    return cleaned.replace(/\/+$/, "");
  } catch {
    return null;
  }
}

const categories = ["international", "aggregator", "china", "local", "custom"] as const;
const providerFields = { llmModel: "", llmBaseUrl: "", llmApiKey: "", llmCustomHeaders: "", llmReasoningEffort: "" as LLMSettings["llmReasoningEffort"] };

export function SystemConfig({ onConfigChanged }: { onConfigChanged?: () => void } = {}) {
  const { isAdmin } = useAuth();
  const { t: translate } = useTranslation();
  const [saved, setSaved] = useState({ llm: defaultLlm, other: defaultOther });
  const [llm, setLlm] = useState(defaultLlm);
  const [other, setOther] = useState(defaultOther);
  const config = { ...llm, ...other };
  const dirtyLlm = (Object.keys(llm) as (keyof LLMSettings)[]).some(key =>
    key === "roleRouting"
      ? JSON.stringify(llm.roleRouting) !== JSON.stringify(saved.llm.roleRouting)
      : llm[key] !== saved.llm[key]
  );
  const dirtyOther = (Object.keys(other) as (keyof OtherSettings)[]).some(key =>
    key === "maskingConfig"
      ? JSON.stringify(other.maskingConfig) !== JSON.stringify(saved.other.maskingConfig)
      : other[key] !== saved.other[key]
  );
  const hasChanges = dirtyLlm || dirtyOther;
  const [providers, setProviders] = useState(fallbackProviders);
  const drafts = useRef(new Map<string, typeof providerFields>());
  const [metadata, setMetadata] = useState<Pick<UserConfigResponse, "hasEnvApiKey" | "envProvider" | "allowCustomEndpoints" | "allowedEndpoints" | "envAllowedEndpoints" | "maskingEnforcement">>({});
  const [envEndpoint, setEnvEndpoint] = useState("");
  const [loading, setLoading] = useState(true);
  const [configLoadError, setConfigLoadError] = useState(false);
  const configRequest = useRef(0);
  const [saving, setSaving] = useState(false);
  const [showApiKey, setShowApiKey] = useState(false);
  const [testingLLM, setTestingLLM] = useState(false);
  const [llmTestResult, setLlmTestResult] = useState<{ success: boolean; message: string; debug?: Record<string, unknown> } | null>(null);
  const [showDebugInfo, setShowDebugInfo] = useState(true);
  const [fetchingModels, setFetchingModels] = useState(false);
  const [fetchedModelsState, setFetchedModelsState] = useState<{
    key: string;
    models: string[];
    modelMetadata: Record<string, ModelMetadata>;
    source: "remote" | "catalog";
    message: string;
  } | null>(null);
  const [fetchModelsError, setFetchModelsError] = useState<{ key: string; message: string } | null>(null);
  const [modelFilter, setModelFilter] = useState("");
  const [allowlistDialogOpen, setAllowlistDialogOpen] = useState(false);
  const [allowlistInput, setAllowlistInput] = useState("");
  const [allowlistInputError, setAllowlistInputError] = useState<string | null>(null);
  const [savingAllowlist, setSavingAllowlist] = useState(false);

  // SSH Key states
  const [sshKey, setSSHKey] = useState<{ has_key: boolean; public_key?: string; fingerprint?: string }>({ has_key: false });
  const [generatingKey, setGeneratingKey] = useState(false);
  const [deletingKey, setDeletingKey] = useState(false);
  const [clearingKnownHosts, setClearingKnownHosts] = useState(false);
  const [testingKey, setTestingKey] = useState(false);
  const [testRepoUrl, setTestRepoUrl] = useState("");
  const [showDeleteKeyDialog, setShowDeleteKeyDialog] = useState(false);

  function displayConfig(data: UserConfigResponse | null) {
    const llm: LLMSettings = {
      ...readSection(defaultLlm, data?.llmConfig),
      roleRouting: normalizeRoleRouting(data?.llmConfig?.roleRouting),
    };
    const other: OtherSettings = {
      ...readSection(defaultOther, data?.otherConfig),
      maskingConfig: normalizeMaskingConfig(data?.otherConfig?.maskingConfig),
    };
    setSaved({ llm, other });
    setLlm(llm);
    setOther(other);
    setMetadata({
      hasEnvApiKey: data?.hasEnvApiKey,
      envProvider: data?.envProvider,
      allowCustomEndpoints: data?.allowCustomEndpoints,
      allowedEndpoints: data?.allowedEndpoints ?? [],
      envAllowedEndpoints: data?.envAllowedEndpoints ?? [],
      maskingEnforcement: data?.maskingEnforcement,
    });
    setLlmTestResult(null);
  }

  async function loadConfig() {
    const request = ++configRequest.current;
    setLoading(true);
    try {
      const data = await api.getUserConfig();
      if (request !== configRequest.current) return false;
      drafts.current.clear();
      displayConfig(data);
      setConfigLoadError(false);
      return true;
    } catch {
      if (request === configRequest.current) setConfigLoadError(true);
      return false;
    } finally {
      if (request === configRequest.current) setLoading(false);
    }
  }

  useEffect(() => {
    let active = true;
    api.getLLMProviders().then(({ providers }) => {
      if (active && providers.length) setProviders(providers);
    }).catch(() => { /* Keep the offline catalog. */ });
    void loadConfig();
    api.getDefaultConfig().then(data => {
      if (active) setEnvEndpoint(endpoint(data?.llmConfig?.llmBaseUrl));
    }).catch(() => { /* Only known provider endpoints can use the server key. */ });
    loadSSHKey();
    return () => { active = false; configRequest.current++; };
  }, []);

  // SSH Key functions
  const loadSSHKey = async () => {
    try {
      const data = await getSSHKey();
      setSSHKey(data);
    } catch (error) {
      console.error('Failed to load SSH key:', error);
    }
  };

  const handleGenerateSSHKey = async () => {
    try {
      setGeneratingKey(true);
      const data = await generateSSHKey();
      setSSHKey({ has_key: true, public_key: data.public_key, fingerprint: data.fingerprint });
      toast.success(data.message);
    } catch (error: any) {
      console.error('Failed to generate SSH key:', error);
      toast.error(error.response?.data?.detail || translate("system:couldNotGenerateSshKey"));
    } finally {
      setGeneratingKey(false);
    }
  };

  const handleDeleteSSHKey = async () => {
    try {
      setDeletingKey(true);
      await deleteSSHKey();
      setSSHKey({ has_key: false });
      toast.success(translate("system:sshKeyDeleted"));
      setShowDeleteKeyDialog(false);
    } catch (error: any) {
      console.error('Failed to delete SSH key:', error);
      toast.error(error.response?.data?.detail || translate("system:couldNotDeleteSshKey"));
    } finally {
      setDeletingKey(false);
    }
  };

  const handleTestSSHKey = async () => {
    if (!testRepoUrl) {
      toast.error(translate("system:enterARepositoryUrl"));
      return;
    }
    try {
      setTestingKey(true);
      const result = await testSSHKey(testRepoUrl);
      if (result.success) {
        toast.success(translate("system:sshConnectionSuccessful"));
        if (result.output) {
          console.log("SSH测试输出:", result.output);
        }
      } else {
        toast.error(result.message || translate("system:sshConnectionFailed"), {
          description: result.output ? translate("system:details", { value1: result.output.substring(0, 100) }) : undefined,
          duration: 5000,
        });
        if (result.output) {
          console.error("SSH test failed:", result.output);
        }
      }
    } catch (error: any) {
      console.error('Failed to test SSH key:', error);
      toast.error(error.response?.data?.detail || translate("system:couldNotTestSshKey"));
    } finally {
      setTestingKey(false);
    }
  };

  const handleClearKnownHosts = async () => {
    try {
      setClearingKnownHosts(true);
      const result = await clearKnownHosts();
      if (result.success) {
        toast.success(result.message || translate("system:knownHostsCleared"));
      } else {
        toast.error(translate("system:couldNotClearKnownHosts"));
      }
    } catch (error: any) {
      console.error('Failed to clear known_hosts:', error);
      toast.error(error.response?.data?.detail || translate("system:couldNotClearKnownHosts"));
    } finally {
      setClearingKnownHosts(false);
    }
  };

  const handleCopyPublicKey = () => {
    if (sshKey.public_key) {
      navigator.clipboard.writeText(sshKey.public_key);
      toast.success(translate("system:publicKeyCopiedToClipboard"));
    }
  };

  const currentProvider = providers.find(provider => provider.id === llm.llmProvider);
  const isOllama = llm.llmProvider === "ollama";
  const baseUrl = isOllama ? llm.llmBaseUrl || llm.ollamaBaseUrl : llm.llmBaseUrl;
  const url = endpoint(baseUrl);
  const officialUrl = endpoint(currentProvider?.defaultBaseUrl);
  const serverKey = !llm.llmApiKey && metadata.hasEnvApiKey && !isOllama
    && llm.llmProvider === saved.llm.llmProvider
    && (!url || url === officialUrl || (llm.llmProvider === metadata.envProvider && url === envEndpoint));
  const requiresUrl = currentProvider?.requiresBaseUrl && !url;
  const isConfigured = !!currentProvider && !requiresUrl && (!currentProvider.requiresApiKey || !!llm.llmApiKey.trim() || serverKey);
  const invalidHeaders = !headersValid(llm.llmCustomHeaders);
  const invalidTopP = llm.llmTopP != null && (llm.llmTopP < 0 || llm.llmTopP > 1);
  const invalidMaxTokens = !Number.isInteger(llm.llmMaxTokens) || llm.llmMaxTokens < 1;
  const invalidContextWindow = llm.llmContextWindow != null && (!Number.isInteger(llm.llmContextWindow) || llm.llmContextWindow < 1);
  const invalidMaxCostUsd = llm.maxCostUsd != null && (!Number.isFinite(llm.maxCostUsd) || llm.maxCostUsd < 0);
  const invalidMaxRetries = llm.maxRetries != null && (!Number.isInteger(llm.maxRetries) || llm.maxRetries < 0 || llm.maxRetries > 5);
  const effectiveOutputLimit = computeEffectiveOutputLimit(llm.llmProvider, llm.llmMaxTokens, llm.llmReasoningEffort);
  const canTestLlm = isConfigured && !invalidHeaders && !invalidTopP;
  const canFetchModels = !!currentProvider && !requiresUrl && !invalidHeaders
    && (!currentProvider.requiresApiKey || !!llm.llmApiKey.trim() || serverKey);
  const fetchKey = `${llm.llmProvider}|${url}`;
  const activeFetched = fetchedModelsState?.key === fetchKey ? fetchedModelsState : null;
  const activeFetchError = fetchModelsError?.key === fetchKey ? fetchModelsError.message : null;
  const selectedModelId = (config.llmModel || currentProvider?.defaultModel || "").trim();
  const selectedModelMeta = selectedModelId ? activeFetched?.modelMetadata?.[selectedModelId] : undefined;
  const selectedModelMetaParts: string[] = [];
  if (selectedModelMeta?.context_window) {
    selectedModelMetaParts.push(
      translate("system:modelMetaContext", { value: selectedModelMeta.context_window.toLocaleString("en-US") }),
    );
  }
  if (selectedModelMeta?.max_output_tokens) {
    selectedModelMetaParts.push(
      translate("system:modelMetaMaxOutput", { value: selectedModelMeta.max_output_tokens.toLocaleString("en-US") }),
    );
  }
  if (selectedModelMeta?.reasoning === true) {
    selectedModelMetaParts.push(
      selectedModelMeta.reasoning_levels?.length
        ? translate("system:modelMetaReasoningWithLevels", { levels: selectedModelMeta.reasoning_levels.join("/") })
        : translate("system:modelMetaReasoning"),
    );
  } else if (selectedModelMeta?.reasoning === false) {
    selectedModelMetaParts.push(translate("system:modelMetaNoReasoning"));
  }
  const filteredFetchedModels = activeFetched
    ? (modelFilter.trim()
        ? activeFetched.models.filter(name => name.toLowerCase().includes(modelFilter.trim().toLowerCase()))
        : activeFetched.models)
    : [];
  const activeModelSuggestions = activeFetched?.models.length
    ? activeFetched.models
    : (currentProvider?.models ?? []);
  const uiAllowlist = metadata.allowedEndpoints ?? [];
  const envAllowlist = metadata.envAllowedEndpoints ?? [];
  const isUrlAllowlisted = Boolean(url) && (
    url === officialUrl ||
    url === envEndpoint ||
    uiAllowlist.includes(url) ||
    envAllowlist.includes(url)
  );
  const totalAllowlistCount = uiAllowlist.length + envAllowlist.length;
  const needsQuickAllowlist = isAdmin && Boolean(url) && !isUrlAllowlisted && /^https?:\/\//i.test(url);
  const showAllowlistButton = isAdmin || totalAllowlistCount > 0 || metadata.allowCustomEndpoints === false;
  const editedTopP = llm.llmTopP !== saved.llm.llmTopP ? llm.llmTopP : undefined;
  const editedContextWindow = llm.llmContextWindow !== saved.llm.llmContextWindow ? llm.llmContextWindow : undefined;

  const saveConfig = async () => {
    if (loading || configLoadError || saving) return;
    if (dirtyLlm && (invalidHeaders || requiresUrl)) {
      toast.error(translate(invalidHeaders ? "system:invalidHeaders" : "system:baseUrlRequired"));
      return;
    }
    if (dirtyLlm && invalidTopP) {
      toast.error(translate("system:topPRangeError"));
      return;
    }
    if (dirtyLlm && invalidMaxTokens) {
      toast.error(translate("system:maxOutputTokensRangeError"));
      return;
    }
    if (dirtyLlm && invalidContextWindow) {
      toast.error(translate("system:contextWindowRangeError"));
      return;
    }
    if (dirtyLlm && invalidMaxCostUsd) {
      toast.error(translate("system:maxCostRangeError"));
      return;
    }
    if (dirtyLlm && invalidMaxRetries) {
      toast.error(translate("system:maxRetriesRangeError"));
      return;
    }
    setSaving(true);
    try {
      const data = await api.updateUserConfig({
        ...(dirtyLlm && { llmConfig: { ...llm, llmTopP: editedTopP, llmContextWindow: editedContextWindow } }),
        ...(dirtyOther && { otherConfig: other }),
      });
      displayConfig(data);
      onConfigChanged?.();
      toast.success(translate("system:settingsSaved"));
    } catch (error) {
      toast.error(translate("system:saveFailed", { value1: extractApiErrorMessage(error, translate("common:unknownError")) }));
    } finally {
      setSaving(false);
    }
  };

  const resetConfig = async () => {
    if (loading || configLoadError || saving) return;
    if (!window.confirm(translate("system:restoreDefaultSettings"))) return;
    setSaving(true);
    try {
      await api.deleteUserConfig();
      drafts.current.clear();
      if (await loadConfig()) {
        onConfigChanged?.();
        toast.success(translate("system:defaultSettingsRestored"));
      }
    } catch (error) {
      toast.error(translate("system:resetFailed", { value1: error instanceof Error ? error.message : translate("common:unknownError") }));
    } finally {
      setSaving(false);
    }
  };

  function updateConfig<K extends keyof typeof config>(key: K, value: (typeof config)[K]) {
    if (key in defaultOther) setOther(previous => ({ ...previous, [key]: value }));
    else {
      setLlmTestResult(null);
      setLlm(previous => ({ ...previous, [key]: value }));
    }
  }

  function updateRoleRouting(role: RoleKey, patch: Partial<RoleModelOverride>) {
    setLlmTestResult(null);
    setLlm(previous => {
      const current = normalizeRoleRouting(previous.roleRouting);
      return {
        ...previous,
        roleRouting: {
          ...current,
          [role]: { ...current[role], ...patch },
        },
      };
    });
  }

  function selectProvider(id: string) {
    drafts.current.set(llm.llmProvider, readSection(providerFields, llm));
    setLlm({ ...llm, ...(drafts.current.get(id) ?? providerFields), llmProvider: id });
    setShowApiKey(false);
    setLlmTestResult(null);
  }

  const testLLMConnection = async () => {
    if (!canTestLlm) return;
    setTestingLLM(true);
    setLlmTestResult(null);
    try {
      const result = await api.testLLMConnection({
        provider: config.llmProvider,
        apiKey: config.llmApiKey,
        model: config.llmModel,
        baseUrl,
        ...(editedTopP !== undefined && { topP: editedTopP }),
        reasoningEffort: config.llmReasoningEffort,
        customHeaders: config.llmCustomHeaders,
      });
      setLlmTestResult(result);
      if (result.success) toast.success(translate("system:connectedToModel", { model: result.model }));
      else toast.error(translate("system:connectionFailed", { message: result.message }));
    } catch (error) {
      const msg = extractApiErrorMessage(error, translate("common:unknownError"));
      setLlmTestResult({ success: false, message: msg });
      toast.error(translate("system:connectionTestFailed", { msg }));
    } finally {
      setTestingLLM(false);
    }
  };

  const handleFetchModels = async () => {
    if (!canFetchModels || fetchingModels) return;
    const requestKey = fetchKey;
    setFetchingModels(true);
    setFetchModelsError(null);
    setModelFilter("");
    try {
      const result = await api.fetchLLMModels({
        provider: config.llmProvider,
        apiKey: config.llmApiKey,
        baseUrl,
        customHeaders: config.llmCustomHeaders,
      });
      if (result.success && result.models.length > 0) {
        setFetchedModelsState({
          key: requestKey,
          models: result.models,
          modelMetadata: result.model_metadata ?? {},
          source: result.source,
          message: result.message,
        });
        toast.success(
          result.source === "catalog"
            ? translate("system:fetchedModelsCatalogFallback", { message: result.message, count: result.models.length })
            : translate("system:fetchedModelsCount", { count: result.models.length })
        );
      } else {
        const msg = result.message || translate("common:unknownError");
        setFetchModelsError({ key: requestKey, message: msg });
        toast.error(translate("system:fetchModelsFailed", { message: msg }));
      }
    } catch (error) {
      const msg = extractApiErrorMessage(error, translate("common:unknownError"));
      setFetchModelsError({ key: requestKey, message: msg });
      toast.error(translate("system:fetchModelsFailed", { message: msg }));
    } finally {
      setFetchingModels(false);
    }
  };

  const openAllowlistDialog = async () => {
    setAllowlistInputError(null);
    setAllowlistDialogOpen(true);
    try {
      const data = await api.getEndpointAllowlist();
      setMetadata(previous => ({
        ...previous,
        allowedEndpoints: data.endpoints,
        envAllowedEndpoints: data.envEndpoints,
        allowCustomEndpoints: data.allowCustomEndpoints,
      }));
    } catch {
      /* Keep last known allowlist metadata if refresh fails. */
    }
  };

  const persistAllowlist = async (nextEndpoints: string[], successMessage: string) => {
    if (!isAdmin || savingAllowlist) return false;
    setSavingAllowlist(true);
    try {
      const data = await api.updateEndpointAllowlist(nextEndpoints);
      setMetadata(previous => ({
        ...previous,
        allowedEndpoints: data.endpoints,
        envAllowedEndpoints: data.envEndpoints,
        allowCustomEndpoints: data.allowCustomEndpoints,
      }));
      toast.success(successMessage);
      return true;
    } catch (error) {
      toast.error(
        translate("system:endpointAllowlistSaveFailed", {
          message: extractApiErrorMessage(error, translate("common:unknownError")),
        })
      );
      return false;
    } finally {
      setSavingAllowlist(false);
    }
  };

  const handleQuickAddAllowlist = async () => {
    const normalized = normalizeAllowlistInput(url);
    if (!normalized) {
      toast.error(translate("system:endpointAllowlistInvalidUrl"));
      return;
    }
    if (uiAllowlist.includes(normalized) || envAllowlist.includes(normalized)) {
      toast.info(translate("system:alreadyAllowlisted"));
      return;
    }
    await persistAllowlist(
      [...uiAllowlist, normalized],
      translate("system:addedToAllowlist", { url: normalized })
    );
  };

  const handleAddAllowlistEntry = async () => {
    const normalized = normalizeAllowlistInput(allowlistInput);
    if (!normalized) {
      setAllowlistInputError(translate("system:endpointAllowlistInvalidUrl"));
      return;
    }
    if (uiAllowlist.includes(normalized) || envAllowlist.includes(normalized)) {
      setAllowlistInputError(translate("system:alreadyAllowlisted"));
      return;
    }
    setAllowlistInputError(null);
    const ok = await persistAllowlist(
      [...uiAllowlist, normalized],
      translate("system:endpointAllowlistSaved")
    );
    if (ok) setAllowlistInput("");
  };

  const handleRemoveAllowlistEntry = async (target: string) => {
    await persistAllowlist(
      uiAllowlist.filter(item => item !== target),
      translate("system:endpointAllowlistSaved")
    );
  };

  return (
    <fieldset disabled={loading || saving || testingLLM} aria-busy={loading || saving} className="space-y-6 min-w-0">
      {/* Status Bar */}
      <div className="flex items-center justify-between flex-wrap gap-4 border-b border-border/60 pb-4">
        {configLoadError ? (
          <div role="alert" className="flex items-center gap-3 text-sm">
            <AlertCircle className="h-5 w-5 shrink-0 text-destructive" />
            <span>{translate("system:configLoadFailed")}</span>
            <Button onClick={loadConfig} size="sm" variant="outline">{translate("common:retry")}</Button>
          </div>
        ) : (
          <div className="flex items-center gap-2">
            <span className="font-mono text-sm">
              {isConfigured ? (
                <span className="text-emerald-700 dark:text-emerald-400 flex items-center gap-2">
                  <CheckCircle2 className="h-4 w-4" /> {serverKey ? translate("system:envConfigured") : translate("system:providerConfigured", { provider: translate(`system:provider_${llm.llmProvider}`, { defaultValue: currentProvider?.name ?? llm.llmProvider }) })}
                </span>
              ) : (
                <span className="text-amber-700 dark:text-amber-400 flex items-center gap-2">
                  <AlertCircle className="h-4 w-4" /> {translate(requiresUrl ? "system:baseUrlRequired" : "system:configureAnLlmApiKey")}
                </span>
              )}
            </span>
          </div>
        )}
        <div className="flex gap-2">
          {(hasChanges || configLoadError) && (
            <Button onClick={saveConfig} disabled={configLoadError} size="sm" className="cyber-btn-primary h-8">
              <Save className="w-3 h-3 mr-2" /> {translate("common:save")}
            </Button>
          )}
          <Button onClick={resetConfig} disabled={configLoadError} variant="outline" size="sm" className="cyber-btn-ghost h-8">
            <RotateCcw className="w-3 h-3 mr-2" /> {translate("common:reset")}
          </Button>
        </div>
      </div>

      <Tabs defaultValue="llm" className="w-full">
        <TabsList className="flex w-full items-center justify-start gap-6 overflow-x-auto border-0 border-b border-border bg-transparent p-0 h-auto rounded-none mb-6">
          <TabsTrigger value="llm" className="flex-none h-auto rounded-none border-0 border-b-2 border-transparent -mb-px pb-2.5 pt-1 px-1 text-xs font-medium text-muted-foreground hover:text-foreground data-[state=active]:border-primary data-[state=active]:bg-transparent data-[state=active]:text-foreground data-[state=active]:shadow-none transition-colors flex items-center gap-2">
            <Zap className="w-3.5 h-3.5" /> {translate("system:llmSettings")}
          </TabsTrigger>
          <TabsTrigger value="analysis" className="flex-none h-auto rounded-none border-0 border-b-2 border-transparent -mb-px pb-2.5 pt-1 px-1 text-xs font-medium text-muted-foreground hover:text-foreground data-[state=active]:border-primary data-[state=active]:bg-transparent data-[state=active]:text-foreground data-[state=active]:shadow-none transition-colors flex items-center gap-2">
            <Settings className="w-3.5 h-3.5" /> {translate("system:analysisParameters")}
          </TabsTrigger>
          <TabsTrigger value="git" className="flex-none h-auto rounded-none border-0 border-b-2 border-transparent -mb-px pb-2.5 pt-1 px-1 text-xs font-medium text-muted-foreground hover:text-foreground data-[state=active]:border-primary data-[state=active]:bg-transparent data-[state=active]:text-foreground data-[state=active]:shadow-none transition-colors flex items-center gap-2">
            <Globe className="w-3.5 h-3.5" /> {translate("system:gitIntegration")}
          </TabsTrigger>
          <TabsTrigger value="masking" className="flex-none h-auto rounded-none border-0 border-b-2 border-transparent -mb-px pb-2.5 pt-1 px-1 text-xs font-medium text-muted-foreground hover:text-foreground data-[state=active]:border-primary data-[state=active]:bg-transparent data-[state=active]:text-foreground data-[state=active]:shadow-none transition-colors flex items-center gap-2">
            <Shield className="w-3.5 h-3.5" /> {translate("system:dataMasking")}
          </TabsTrigger>
        </TabsList>

        {/* LLM Config */}
        <TabsContent value="llm" className="space-y-8">
          <div className="space-y-6">
            {/* Provider Selection */}
            <div className="space-y-2">
              <Label className="text-xs font-bold text-muted-foreground uppercase">{translate("system:selectLlmProvider")}</Label>
              <Select value={config.llmProvider} onValueChange={selectProvider}>
                <SelectTrigger aria-label={translate("system:selectLlmProvider")} className="h-10 cyber-input font-mono text-sm">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent className="cyber-dialog border-border max-h-80">
                  {categories.map(category => (
                    <SelectGroup key={category}>
                      <SelectLabel className="px-2 py-1.5 text-xs font-bold uppercase tracking-wider text-muted-foreground">
                        {translate(`system:category_${category}`)}
                      </SelectLabel>
                      {providers.filter(provider => provider.category === category).map(provider => (
                        <SelectItem key={provider.id} value={provider.id} className="font-mono text-sm py-1.5">
                          {translate(`system:provider_${provider.id}`, { defaultValue: provider.name })}
                        </SelectItem>
                      ))}
                    </SelectGroup>
                  ))}
                </SelectContent>
              </Select>
            </div>

            {/* API Key */}
            {currentProvider?.requiresApiKey && (
              <div className="space-y-2">
                <Label className="text-xs font-bold text-muted-foreground uppercase">API Key</Label>
                <div className="flex gap-2">
                  <Input
                    type={showApiKey ? 'text' : 'password'}
                    aria-label="API Key"
                    value={config.llmApiKey}
                    onChange={(e) => updateConfig('llmApiKey', e.target.value)}
                    placeholder={config.llmProvider === 'baidu' ? translate("system:apiKeySecretKeyFormat") : translate("system:enterYourApiKey")}
                    className="h-10 cyber-input font-mono text-sm"
                  />
                  <Button
                    variant="outline"
                    size="icon"
                    aria-label={translate(showApiKey ? "system:hideKey" : "system:showKey")}
                    onClick={() => setShowApiKey(!showApiKey)}
                    className="h-10 w-10 shrink-0 cyber-btn-ghost"
                  >
                    {showApiKey ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
                  </Button>
                </div>
              </div>
            )}

            {/* Model and Base URL */}
            <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
              <div className="space-y-2">
                <Label htmlFor="llm-model" className="text-xs font-bold text-muted-foreground uppercase">{translate("system:modelNameOptional")}</Label>
                <div className="flex gap-2">
                  <Input
                    id="llm-model"
                    value={config.llmModel}
                    onChange={(e) => updateConfig('llmModel', e.target.value)}
                    placeholder={translate("system:default", { value1: currentProvider?.defaultModel || 'auto' })}
                    className="h-10 cyber-input font-mono text-sm flex-1 min-w-0"
                  />
                  <Button
                    type="button"
                    variant="outline"
                    onClick={handleFetchModels}
                    disabled={!canFetchModels || fetchingModels}
                    className="h-10 shrink-0 cyber-btn-outline font-mono text-xs whitespace-nowrap"
                  >
                    <RefreshCw className={`h-3.5 w-3.5 mr-1.5 ${fetchingModels ? "motion-safe:animate-spin" : ""}`} />
                    {translate(fetchingModels ? "system:fetchingModels" : "system:fetchModels")}
                  </Button>
                </div>
                {selectedModelMetaParts.length > 0 && (
                  <p data-testid="model-metadata-readout" className="text-xs font-mono text-muted-foreground">
                    {selectedModelMetaParts.join(" · ")}
                  </p>
                )}
              </div>
              <div className="space-y-2">
                <div className="flex items-center justify-between gap-2">
                  <Label htmlFor="llm-base-url" className="text-xs font-bold text-muted-foreground uppercase">{isOllama ? translate("system:ollamaUrl") : currentProvider?.requiresBaseUrl ? "API Base URL *" : translate("system:apiBaseUrlOptional")}</Label>
                  {(needsQuickAllowlist || showAllowlistButton) && (
                    <div className="flex items-center gap-1.5 shrink-0">
                      {needsQuickAllowlist && (
                        <Button
                          type="button"
                          variant="outline"
                          size="sm"
                          onClick={handleQuickAddAllowlist}
                          disabled={savingAllowlist}
                          className="h-6 px-2 text-[11px] font-mono border-primary/50 text-primary hover:bg-primary/10"
                        >
                          <ShieldPlus className="h-3 w-3 mr-1" />
                          {translate(savingAllowlist ? "system:addingToAllowlist" : "system:addToAllowlist")}
                        </Button>
                      )}
                      {showAllowlistButton && (
                        <Button
                          type="button"
                          variant="ghost"
                          size="sm"
                          onClick={openAllowlistDialog}
                          className="h-6 px-2 text-[11px] font-mono text-muted-foreground hover:text-foreground"
                        >
                          <Shield className="h-3 w-3 mr-1" />
                          {translate("system:endpointAllowlistButton")}
                          {totalAllowlistCount > 0 ? ` (${totalAllowlistCount})` : ""}
                        </Button>
                      )}
                    </div>
                  )}
                </div>
                <Input
                  id="llm-base-url"
                  value={baseUrl}
                  required={currentProvider?.requiresBaseUrl}
                  onChange={event => {
                    const value = event.target.value;
                    if (isOllama) {
                      setLlm(previous => ({ ...previous, llmBaseUrl: "", ollamaBaseUrl: value }));
                      setLlmTestResult(null);
                    } else updateConfig("llmBaseUrl", value);
                  }}
                  placeholder={currentProvider?.defaultBaseUrl || "https://your-relay.com/v1"}
                  className="h-10 cyber-input font-mono text-sm"
                />
              </div>
            </div>

            {activeFetchError && (
              <p role="alert" className="text-xs text-destructive font-mono break-words">
                {activeFetchError}
              </p>
            )}

            {activeFetched ? (
              <div className="space-y-2 border-t border-border/50 pt-3">
                <div className="flex flex-wrap items-center justify-between gap-2 text-xs text-muted-foreground font-mono">
                  <span>
                    {activeFetched.source === "catalog"
                      ? translate("system:fetchedModelsCatalogFallback", {
                          message: activeFetched.message,
                          count: activeFetched.models.length,
                        })
                      : translate("system:fetchedModelsCount", { count: activeFetched.models.length })}
                  </span>
                  <button
                    type="button"
                    onClick={() => { setFetchedModelsState(null); setModelFilter(""); }}
                    className="text-xs text-muted-foreground hover:text-foreground underline underline-offset-2"
                  >
                    {translate("system:clearFetchedModels")}
                  </button>
                </div>
                {activeFetched.models.length > 8 && (
                  <Input
                    value={modelFilter}
                    onChange={e => setModelFilter(e.target.value)}
                    aria-label={translate("system:filterFetchedModels")}
                    placeholder={translate("system:filterFetchedModels")}
                    className="h-8 max-w-xs cyber-input font-mono text-xs"
                  />
                )}
                {filteredFetchedModels.length > 0 ? (
                  <div className="flex max-h-36 flex-wrap gap-1.5 overflow-y-auto pr-1">
                    {filteredFetchedModels.map(model => {
                      const selected = (config.llmModel || currentProvider?.defaultModel) === model;
                      return (
                        <Button
                          key={model}
                          type="button"
                          size="sm"
                          variant="outline"
                          className={`h-7 px-2.5 py-0 font-mono text-xs transition-colors ${
                            selected
                              ? "border-primary/60 bg-primary/15 text-primary hover:bg-primary/20"
                              : "border-border bg-muted/40 text-muted-foreground hover:border-primary/40 hover:text-foreground"
                          }`}
                          onClick={() => updateConfig("llmModel", model)}
                        >
                          {model}
                        </Button>
                      );
                    })}
                  </div>
                ) : (
                  <p className="text-xs text-muted-foreground">{translate("system:noMatchingModels")}</p>
                )}
              </div>
            ) : currentProvider && currentProvider.models.length > 0 && (
              <div className="flex flex-wrap items-center gap-1.5">
                {currentProvider.models.slice(0, 6).map(model => {
                  const selected = (config.llmModel || currentProvider.defaultModel) === model;
                  return (
                    <Button
                      key={model}
                      type="button"
                      size="sm"
                      variant="outline"
                      className={`h-7 px-2.5 py-0 font-mono text-xs transition-colors ${
                        selected
                          ? "border-primary/60 bg-primary/15 text-primary hover:bg-primary/20"
                          : "border-border bg-muted/40 text-muted-foreground hover:border-primary/40 hover:text-foreground"
                      }`}
                      onClick={() => updateConfig("llmModel", model)}
                    >
                      {model}
                    </Button>
                  );
                })}
              </div>
            )}
            <datalist id="llm-model-suggestions">
              {activeModelSuggestions.map(model => (
                <option key={model} value={model} />
              ))}
            </datalist>

            <div className="space-y-1 text-xs text-muted-foreground">
              <p>{translate("system:publicRelayHelp")}</p>
              <p>{translate("system:privateRelayHelp")}</p>
              {metadata.allowCustomEndpoints === false && <p role="note" className="font-semibold text-amber-500">{translate("system:restrictedEndpoints")}</p>}
            </div>

            <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
              <div className="space-y-2">
                <Label htmlFor="llm-effort" className="text-xs font-bold text-muted-foreground uppercase">{translate("system:reasoningEffort")}</Label>
                <Select value={llm.llmReasoningEffort || "default"} disabled={!currentProvider?.supportsReasoningEffort}
                  onValueChange={value => updateConfig("llmReasoningEffort", value === "default" ? "" : value as LLMSettings["llmReasoningEffort"])}>
                  <SelectTrigger id="llm-effort" className="h-10 cyber-input font-mono text-sm"><SelectValue /></SelectTrigger>
                  <SelectContent className="cyber-dialog border-border">
                    {(["default", "none", "low", "medium", "high", "xhigh", "max"] as const).map(value =>
                      <SelectItem key={value} value={value} className="font-mono text-sm py-1.5">{translate(`system:effort_${value}`)}</SelectItem>
                    )}
                  </SelectContent>
                </Select>
              </div>
              <div className="space-y-2">
                <Label htmlFor="llmMaxTokens" className="text-xs font-bold text-muted-foreground uppercase">{translate("system:maxOutputTokens")}</Label>
                <div className="flex flex-wrap items-center gap-2">
                  <Input
                    id="llmMaxTokens"
                    type="number"
                    min={1}
                    step={1024}
                    value={config.llmMaxTokens}
                    onChange={(e) => updateConfig("llmMaxTokens", e.target.value === "" ? 0 : Number(e.target.value))}
                    aria-invalid={invalidMaxTokens}
                    aria-describedby="llmMaxTokens-help"
                    className="h-10 cyber-input font-mono text-sm flex-1 min-w-[7rem]"
                  />
                  <div className="flex items-center gap-1 shrink-0" role="group" aria-label={translate("system:maxOutputTokensPresets")}>
                    {MAX_TOKEN_PRESETS.map(preset => {
                      const active = config.llmMaxTokens === preset.value;
                      return (
                        <button
                          key={preset.label}
                          type="button"
                          onClick={() => updateConfig("llmMaxTokens", preset.value)}
                          aria-pressed={active}
                          className={`h-10 px-2.5 font-mono text-xs border rounded-sm transition-colors ${
                            active
                              ? "border-primary bg-primary/10 text-primary"
                              : "border-border bg-transparent text-muted-foreground hover:border-border-strong hover:text-foreground"
                          }`}
                        >
                          {preset.label}
                        </button>
                      );
                    })}
                  </div>
                </div>
                <p
                  id="llmMaxTokens-help"
                  className={invalidMaxTokens ? "text-xs text-destructive" : "text-xs text-muted-foreground"}
                >
                  {invalidMaxTokens
                    ? translate("system:maxOutputTokensRangeError")
                    : translate("system:effectiveOutputLimitHint", { limit: effectiveOutputLimit.toLocaleString("en-US") })}
                </p>
              </div>
            </div>

            <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
              <div className="space-y-2">
                <Label htmlFor="llmContextWindow" className="text-xs font-bold text-muted-foreground uppercase">{translate("system:contextWindowLimit")}</Label>
                <Input
                  id="llmContextWindow"
                  type="number"
                  min={1}
                  step={1024}
                  value={llm.llmContextWindow ?? ""}
                  onChange={e => updateConfig("llmContextWindow", e.target.value === "" ? null : e.target.valueAsNumber)}
                  placeholder={translate("system:contextWindowPlaceholder")}
                  aria-invalid={invalidContextWindow}
                  aria-describedby="llmContextWindow-help"
                  className="h-10 cyber-input font-mono text-sm"
                />
                <p
                  id="llmContextWindow-help"
                  className={invalidContextWindow ? "text-xs text-destructive" : "text-xs text-muted-foreground"}
                >
                  {translate(invalidContextWindow ? "system:contextWindowRangeError" : "system:contextWindowLimitHelp")}
                </p>
              </div>
              <div className="space-y-2">
                <Label htmlFor="llm-headers" className="text-xs font-bold text-muted-foreground uppercase">{translate("system:customHeaders")}</Label>
                <Textarea id="llm-headers" rows={1} className="min-h-10 cyber-input font-mono text-sm" value={llm.llmCustomHeaders}
                  aria-invalid={invalidHeaders} aria-describedby={invalidHeaders ? "llm-headers-error" : undefined}
                  placeholder='{"X-Gateway-ID": "example"}' onChange={event => updateConfig("llmCustomHeaders", event.target.value)} />
                {invalidHeaders && <p role="alert" id="llm-headers-error" className="text-xs text-destructive">{translate("system:invalidHeaders")}</p>}
              </div>
            </div>

            {/* Test Connection */}
            <div className="pt-5 border-t border-border/60 flex items-center justify-between flex-wrap gap-4">
              <div className="text-sm">
                <span className="font-bold text-foreground">{translate("system:testConnection")}</span>
                <span className="text-muted-foreground ml-2">{translate("system:verifyYourConfiguration")}</span>
              </div>
              <Button
                onClick={testLLMConnection}
                disabled={testingLLM || !canTestLlm}
                className="cyber-btn-primary h-10"
              >
                {testingLLM ? (
                  <>
                    <div className="loading-spinner w-4 h-4 mr-2" />
                    {translate("system:testing")}
                  </>
                ) : (
                  <>
                    <PlayCircle className="w-4 h-4 mr-2" />
                    {translate("system:testConnection")}
                  </>
                )}
              </Button>
            </div>
            {llmTestResult && (
              <div className={`border-l-2 pl-3 py-1 ${llmTestResult.success ? 'border-emerald-500/60' : 'border-rose-500/60'}`}>
                <div className="flex items-center justify-between">
                  <div className="flex items-center gap-2 text-sm">
                    {llmTestResult.success ? (
                      <CheckCircle2 className="h-4 w-4 text-emerald-700 dark:text-emerald-400" />
                    ) : (
                      <AlertCircle className="h-4 w-4 text-rose-700 dark:text-rose-400" />
                    )}
                    <span className={llmTestResult.success ? 'text-emerald-700 dark:text-emerald-300/90' : 'text-rose-700 dark:text-rose-300/90'}>
                      {llmTestResult.message}
                    </span>
                  </div>
                  {llmTestResult.debug && (
                    <button
                      onClick={() => setShowDebugInfo(!showDebugInfo)}
                      className="text-xs text-muted-foreground hover:text-foreground underline"
                    >
                      {showDebugInfo ? translate("system:hideDebugInformation") : translate("system:showDebugInformation")}
                    </button>
                  )}
                </div>
                {showDebugInfo && llmTestResult.debug && (
                  <div className="mt-3 pt-3 border-t border-border/50">
                    <div className="text-xs font-mono space-y-1 text-muted-foreground">
                      <div className="font-bold text-foreground mb-2">{translate("system:connectionDetails")}</div>
                      <div>{translate("common:uiProvider")} <span className="text-foreground">{String(llmTestResult.debug.provider)}</span></div>
                      <div>{translate("common:uiModel")} <span className="text-foreground">{String(llmTestResult.debug.model_used || llmTestResult.debug.model_requested || 'N/A')}</span></div>
                      <div>Base URL: <span className="text-foreground">{String(llmTestResult.debug.base_url_used || llmTestResult.debug.base_url_requested || '(default)')}</span></div>
                      <div>{translate("common:uiAdapter")} <span className="text-foreground">{String(llmTestResult.debug.adapter_type || 'N/A')}</span></div>
                      {typeof llmTestResult.debug.api_key_length === "number" && (
                        <div>{translate("system:explicitKeyLength", { length: llmTestResult.debug.api_key_length })}</div>
                      )}
                      <div>{translate("system:elapsed")} <span className="text-foreground">{String(llmTestResult.debug.elapsed_time_ms ?? 'N/A')} ms</span></div>

                      {/* 用户保存的配置参数 */}
                      {llmTestResult.debug.saved_config && (
                        <div className="mt-3 pt-2 border-t border-border/30">
                          <div className="font-bold text-cyan-700 dark:text-cyan-400 mb-2">{translate("system:savedSettings")}</div>
                          <div className="grid grid-cols-2 gap-x-4 gap-y-1">
                            <div>{translate("system:temperature")} <span className="text-foreground">{String((llmTestResult.debug.saved_config as Record<string, unknown>).temperature ?? 'N/A')}</span></div>
                            <div>{translate("system:maximumTokens")} <span className="text-foreground">{String((llmTestResult.debug.saved_config as Record<string, unknown>).max_tokens ?? 'N/A')}</span></div>
                            <div>{translate("system:timeout")} <span className="text-foreground">{String((llmTestResult.debug.saved_config as Record<string, unknown>).timeout_ms ?? 'N/A')} ms</span></div>
                            <div>{translate("system:requestInterval")} <span className="text-foreground">{String((llmTestResult.debug.saved_config as Record<string, unknown>).gap_ms ?? 'N/A')} ms</span></div>
                            <div>{translate("system:concurrency")} <span className="text-foreground">{String((llmTestResult.debug.saved_config as Record<string, unknown>).concurrency ?? 'N/A')}</span></div>
                            <div>{translate("system:maximumFiles")} <span className="text-foreground">{String((llmTestResult.debug.saved_config as Record<string, unknown>).max_analyze_files ?? 'N/A')}</span></div>
                            <div>{translate("system:outputLanguage")} <span className="text-foreground">{String((llmTestResult.debug.saved_config as Record<string, unknown>).output_language ?? 'N/A')}</span></div>
                          </div>
                        </div>
                      )}

                      {/* 测试时实际使用的参数 */}
                      {llmTestResult.debug.test_params && (
                        <div className="mt-2 pt-2 border-t border-border/30">
                          <div className="font-bold text-emerald-700 dark:text-emerald-400 mb-2">{translate("system:testParameters")}</div>
                          <div className="grid grid-cols-3 gap-x-4">
                            <div>{translate("system:temperature")} <span className="text-foreground">{String((llmTestResult.debug.test_params as Record<string, unknown>).temperature ?? 'N/A')}</span></div>
                            <div>{translate("system:timeout")} <span className="text-foreground">{String((llmTestResult.debug.test_params as Record<string, unknown>).timeout ?? 'N/A')}s</span></div>
                            <div>{translate("common:uiMaxtokens")} <span className="text-foreground">{String((llmTestResult.debug.test_params as Record<string, unknown>).max_tokens ?? 'N/A')}</span></div>
                          </div>
                        </div>
                      )}

                      {llmTestResult.debug.error_category && (
                        <div className="mt-2">{translate("system:errorCategory")} <span className="text-rose-700 dark:text-rose-400">{String(llmTestResult.debug.error_category)}</span></div>
                      )}
                      {llmTestResult.debug.error_type && (
                        <div>{translate("system:exceptionType")} <span className="text-rose-700 dark:text-rose-400">{String(llmTestResult.debug.error_type)}</span></div>
                      )}
                      {llmTestResult.debug.status_code && (
                        <div>{translate("system:httpStatus")} <span className="text-rose-700 dark:text-rose-400">{String(llmTestResult.debug.status_code)}</span></div>
                      )}
                      {llmTestResult.debug.api_response && (
                        <div className="mt-2">
                          <div className="font-bold text-amber-700 dark:text-amber-400">{translate("system:apiResponse")}</div>
                          <pre className="mt-1 p-2.5 bg-amber-500/10 border-l-2 border-amber-500/50 rounded-r text-xs overflow-x-auto">
                            {String(llmTestResult.debug.api_response)}
                          </pre>
                        </div>
                      )}
                      {llmTestResult.debug.error_message && (
                        <div className="mt-2">
                          <div className="font-bold text-foreground">{translate("system:fullErrorMessage")}</div>
                          <pre className="mt-1 p-2 bg-background/50 rounded text-xs overflow-x-auto max-h-32 overflow-y-auto">
                            {String(llmTestResult.debug.error_message)}
                          </pre>
                        </div>
                      )}
                      {llmTestResult.debug.traceback && (
                        <details className="mt-2">
                          <summary className="cursor-pointer text-muted-foreground hover:text-foreground">{translate("system:fullStackTrace")}</summary>
                          <pre className="mt-1 p-2 bg-background/50 rounded text-xs overflow-x-auto max-h-48 overflow-y-auto whitespace-pre-wrap">
                            {String(llmTestResult.debug.traceback)}
                          </pre>
                        </details>
                      )}
                    </div>
                  </div>
                )}
              </div>
            )}

            {/* Advanced Parameters */}
            <details open className="pt-5 border-t border-border/60">
              <summary className="font-bold uppercase cursor-pointer hover:text-primary text-muted-foreground text-sm">{translate("system:advancedParameters")}</summary>

              {/* LLM基础参数 */}
              <div className="mt-4 mb-2">
                <span className="text-xs text-muted-foreground uppercase font-semibold">{translate("system:llmParameters")}</span>
              </div>
              <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
                <div className="space-y-2">
                  <Label htmlFor="llmTimeout" className="text-xs text-muted-foreground uppercase">{translate("system:requestTimeoutMs")}</Label>
                  <Input id="llmTimeout"
                    type="number"
                    value={config.llmTimeout}
                    onChange={(e) => updateConfig('llmTimeout', Number(e.target.value))}
                    className="h-10 cyber-input"
                  />
                  <p className="text-xs text-muted-foreground">{translate("system:timeLimitForASingleLlmRequest")}</p>
                </div>
                <div className="space-y-2">
                  <Label htmlFor="llmTemperature" className="text-xs text-muted-foreground uppercase">{translate("system:temperature02")}</Label>
                  <Input id="llmTemperature"
                    type="number"
                    step="0.1"
                    min="0"
                    max="2"
                    value={config.llmTemperature}
                    onChange={(e) => updateConfig('llmTemperature', Number(e.target.value))}
                    className="h-10 cyber-input"
                  />
                  <p className="text-xs text-muted-foreground">{translate("system:lowerValuesMakeOutputMoreDeterministic")}</p>
                </div>
                <div className="space-y-2">
                  <Label htmlFor="llmTopP" className="text-xs text-muted-foreground uppercase">{translate("system:topP")}</Label>
                  <Input id="llmTopP" type="number" min="0" max="1" step="0.05"
                    value={llm.llmTopP ?? ""}
                    onChange={e => updateConfig("llmTopP", e.target.value === "" ? null : e.target.valueAsNumber)}
                    aria-invalid={invalidTopP} aria-describedby="llmTopP-help" className="h-10 cyber-input"
                  />
                  <p id="llmTopP-help" className={invalidTopP ? "text-xs text-destructive" : "text-xs text-muted-foreground"}>
                    {translate(invalidTopP ? "system:topPRangeError" : "system:topPDefault")}
                  </p>
                </div>
              </div>

              {/* Agent超时配置 */}
              <div className="mt-6 mb-2">
                <span className="text-xs text-muted-foreground uppercase font-semibold">{translate("system:agentTimeouts")}</span>
                <p className="mt-1 text-xs text-muted-foreground">{translate("system:engineTimeouts")}</p>
              </div>
              <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
                <div className="space-y-2">
                  <Label htmlFor="llmFirstTokenTimeout" className="text-xs text-muted-foreground uppercase">{translate("system:firstTokenTimeoutSeconds")}</Label>
                  <Input id="llmFirstTokenTimeout"
                    type="number"
                    value={config.llmFirstTokenTimeout}
                    onChange={(e) => updateConfig('llmFirstTokenTimeout', Number(e.target.value))}
                    className="h-10 cyber-input"
                  />
                  <p className="text-xs text-muted-foreground">{translate("system:timeToWaitForTheFirstToken")}</p>
                </div>
                <div className="space-y-2">
                  <Label htmlFor="llmStreamTimeout" className="text-xs text-muted-foreground uppercase">{translate("system:streamTimeoutSeconds")}</Label>
                  <Input id="llmStreamTimeout"
                    type="number"
                    value={config.llmStreamTimeout}
                    onChange={(e) => updateConfig('llmStreamTimeout', Number(e.target.value))}
                    className="h-10 cyber-input"
                  />
                  <p className="text-xs text-muted-foreground">{translate("system:maximumTimeBetweenStreamedTokens")}</p>
                </div>
                <div className="space-y-2">
                  <Label htmlFor="toolTimeout" className="text-xs text-muted-foreground uppercase">{translate("system:toolTimeoutSeconds")}</Label>
                  <Input id="toolTimeout"
                    type="number"
                    value={config.toolTimeout}
                    onChange={(e) => updateConfig('toolTimeout', Number(e.target.value))}
                    className="h-10 cyber-input"
                  />
                  <p className="text-xs text-muted-foreground">{translate("system:defaultTimeLimitForOneToolInvocation")}</p>
                </div>
                <div className="space-y-2">
                  <Label htmlFor="subAgentTimeout" className="text-xs text-muted-foreground uppercase">{translate("system:subAgentTimeoutArchitectHunterCriticVerifier")}</Label>
                  <Input id="subAgentTimeout"
                    type="number"
                    min={0}
                    value={config.subAgentTimeout}
                    onChange={(e) => updateConfig('subAgentTimeout', Number(e.target.value))}
                    className="h-10 cyber-input"
                  />
                  <p className="text-xs text-muted-foreground">{translate("system:subAgentSeconds")}</p>
                </div>
                <div className="space-y-2">
                  <Label htmlFor="agentTimeout" className="text-xs text-muted-foreground uppercase">{translate("system:totalTimeoutSeconds")}</Label>
                  <Input id="agentTimeout"
                    type="number"
                    min={0}
                    value={config.agentTimeout}
                    onChange={(e) => updateConfig('agentTimeout', Number(e.target.value))}
                    className="h-10 cyber-input"
                  />
                  <p className="text-xs text-muted-foreground">{translate("system:maximumDurationOfTheAuditTask")}</p>
                </div>
              </div>
            </details>
          </div>

          {/* Role Model Routing & Budget Guardrails */}
          <div className="pt-8 border-t border-border/60 space-y-5">
            <div className="space-y-1">
              <h3 className="text-sm font-bold uppercase tracking-wider text-foreground">
                {translate("system:roleRoutingTitle")}
              </h3>
              <p className="text-xs text-muted-foreground">
                {translate("system:roleRoutingDescription")}
              </p>
            </div>

            <div className="space-y-1">
              {ROLE_KEYS.map(role => {
                const entry = llm.roleRouting?.[role] ?? DEFAULT_ROLE_ROUTING[role];
                return (
                  <div
                    key={role}
                    className="grid grid-cols-1 md:grid-cols-[9rem_1fr_13rem] items-center gap-3 py-1.5"
                  >
                    <Label
                      htmlFor={`role-model-${role}`}
                      className="text-xs font-mono font-bold uppercase text-foreground"
                    >
                      {translate(`system:role_${role}`)}
                    </Label>
                    <Input
                      id={`role-model-${role}`}
                      list="llm-model-suggestions"
                      value={entry.model}
                      onChange={event => updateRoleRouting(role, { model: event.target.value })}
                      placeholder={translate("system:inheritGlobalModel")}
                      aria-label={`${translate(`system:role_${role}`)} ${translate("system:roleModelOverride")}`}
                      className="h-9 cyber-input font-mono text-sm"
                    />
                    <Select
                      value={entry.reasoningEffort || "default"}
                      onValueChange={value =>
                        updateRoleRouting(role, {
                          reasoningEffort:
                            value === "default" ? "" : (value as RoleModelOverride["reasoningEffort"]),
                        })
                      }
                    >
                      <SelectTrigger
                        id={`role-effort-${role}`}
                        aria-label={`${translate(`system:role_${role}`)} ${translate("system:roleEffortOverride")}`}
                        className="h-9 cyber-input font-mono text-sm"
                      >
                        <SelectValue />
                      </SelectTrigger>
                      <SelectContent className="cyber-dialog border-border">
                        {(["default", "none", "low", "medium", "high", "xhigh", "max"] as const).map(value => (
                          <SelectItem key={value} value={value} className="font-mono text-sm py-1.5">
                            {translate(`system:effort_${value}`)}
                          </SelectItem>
                        ))}
                      </SelectContent>
                    </Select>
                  </div>
                );
              })}
            </div>

            <div className="pt-5 border-t border-border/60 space-y-3">
              <span className="text-xs text-muted-foreground uppercase font-semibold">
                {translate("system:budgetGuardrailsTitle")}
              </span>
              <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                <div className="space-y-2">
                  <Label htmlFor="maxCostUsd" className="text-xs text-muted-foreground uppercase">
                    {translate("system:maxCostPerTaskUsd")}
                  </Label>
                  <Input
                    id="maxCostUsd"
                    type="number"
                    min="0"
                    step="0.01"
                    value={llm.maxCostUsd ?? ""}
                    onChange={event =>
                      updateConfig(
                        "maxCostUsd",
                        event.target.value === "" ? null : event.target.valueAsNumber
                      )
                    }
                    aria-invalid={invalidMaxCostUsd}
                    aria-describedby="maxCostUsd-help"
                    placeholder="0.00"
                    className="h-10 cyber-input font-mono"
                  />
                  <p
                    id="maxCostUsd-help"
                    className={invalidMaxCostUsd ? "text-xs text-destructive" : "text-xs text-muted-foreground"}
                  >
                    {translate(invalidMaxCostUsd ? "system:maxCostRangeError" : "system:maxCostPerTaskHelp")}
                  </p>
                </div>
                <div className="space-y-2">
                  <Label htmlFor="maxRetries" className="text-xs text-muted-foreground uppercase">
                    {translate("system:maxAutoRetries")}
                  </Label>
                  <Input
                    id="maxRetries"
                    type="number"
                    min="0"
                    max="5"
                    step="1"
                    value={llm.maxRetries ?? 1}
                    onChange={event =>
                      updateConfig(
                        "maxRetries",
                        event.target.value === "" ? 0 : event.target.valueAsNumber
                      )
                    }
                    aria-invalid={invalidMaxRetries}
                    aria-describedby="maxRetries-help"
                    className="h-10 cyber-input font-mono"
                  />
                  <p
                    id="maxRetries-help"
                    className={invalidMaxRetries ? "text-xs text-destructive" : "text-xs text-muted-foreground"}
                  >
                    {translate(invalidMaxRetries ? "system:maxRetriesRangeError" : "system:maxAutoRetriesHelp")}
                  </p>
                </div>
              </div>
            </div>
          </div>

        </TabsContent>

        {/* Analysis Parameters */}
        <TabsContent value="analysis" className="space-y-6">
          <div className="space-y-6">
            <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
              <div className="space-y-2">
                <Label htmlFor="maxAnalyzeFiles" className="text-xs font-bold text-muted-foreground uppercase">{translate("system:maximumFilesToAnalyze")}</Label>
                <Input id="maxAnalyzeFiles"
                  type="number"
                  value={config.maxAnalyzeFiles}
                  onChange={(e) => updateConfig('maxAnalyzeFiles', Number(e.target.value))}
                  className="h-10 cyber-input"
                />
                <p className="text-xs text-muted-foreground">{translate("system:maximumFilesPerTaskSetTo0ForUnlimited")}</p>
              </div>
              <div className="space-y-2">
                <Label htmlFor="llmConcurrency" className="text-xs font-bold text-muted-foreground uppercase">{translate("system:llmConcurrency")}</Label>
                <Input id="llmConcurrency"
                  type="number"
                  value={config.llmConcurrency}
                  onChange={(e) => updateConfig('llmConcurrency', Number(e.target.value))}
                  className="h-10 cyber-input"
                />
                <p className="text-xs text-muted-foreground">{translate("system:numberOfSimultaneousLlmRequests")}</p>
              </div>
              <div className="space-y-2">
                <Label htmlFor="llmGapMs" className="text-xs font-bold text-muted-foreground uppercase">{translate("system:requestIntervalMs")}</Label>
                <Input id="llmGapMs"
                  type="number"
                  value={config.llmGapMs}
                  onChange={(e) => updateConfig('llmGapMs', Number(e.target.value))}
                  className="h-10 cyber-input"
                />
                <p className="text-xs text-muted-foreground">{translate("system:delayBetweenRequests")}</p>
              </div>
              <div className="space-y-2">
                <Label htmlFor="output-language" className="text-xs font-bold text-muted-foreground uppercase">{translate("system:outputLanguageLabel")}</Label>
                <Select value={config.outputLanguage} onValueChange={(v) => updateConfig('outputLanguage', v)}>
                  <SelectTrigger id="output-language" className="h-10 cyber-input">
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent className="cyber-dialog border-border">
                    <SelectItem value="zh-CN" className="font-mono">{translate("system:chinese")}</SelectItem>
                    <SelectItem value="en-US" className="font-mono">English (EN)</SelectItem>
                  </SelectContent>
                </Select>
                <p className="text-xs text-muted-foreground">{translate("system:languageForCodeReviewResults")}</p>
              </div>
            </div>
          </div>
        </TabsContent>

        {/* Git Integration */}
        <TabsContent value="git" className="space-y-8">
          <div className="space-y-6">
            <div className="space-y-2">
              <Label htmlFor="githubToken" className="text-xs font-bold text-muted-foreground uppercase">{translate("system:githubTokenOptional")}</Label>
              <Input id="githubToken"
                type="password"
                value={config.githubToken}
                onChange={(e) => updateConfig('githubToken', e.target.value)}
                placeholder="ghp_xxxxxxxxxxxx"
                className="h-10 cyber-input"
              />
              <p className="text-xs text-muted-foreground">
                {translate("system:forPrivateRepositoriesGetATokenFrom")}{' '}
                <a href="https://github.com/settings/tokens" target="_blank" rel="noopener noreferrer" className="text-primary hover:underline">
                  github.com/settings/tokens
                </a>
              </p>
            </div>
            <div className="space-y-2">
              <Label htmlFor="gitlabToken" className="text-xs font-bold text-muted-foreground uppercase">{translate("system:gitlabTokenOptional")}</Label>
              <Input id="gitlabToken"
                type="password"
                value={config.gitlabToken}
                onChange={(e) => updateConfig('gitlabToken', e.target.value)}
                placeholder="glpat-xxxxxxxxxxxx"
                className="h-10 cyber-input"
              />
              <p className="text-xs text-muted-foreground">
                {translate("system:forPrivateRepositoriesGetATokenFrom")}{' '}
                <a href="https://gitlab.com/-/profile/personal_access_tokens" target="_blank" rel="noopener noreferrer" className="text-primary hover:underline">
                  gitlab.com/-/profile/personal_access_tokens
                </a>
              </p>
            </div>
            <div className="space-y-2">
              <Label htmlFor="giteaToken" className="text-xs font-bold text-muted-foreground uppercase">{translate("system:giteaTokenOptional")}</Label>
              <Input id="giteaToken"
                type="password"
                value={config.giteaToken}
                onChange={(e) => updateConfig('giteaToken', e.target.value)}
                placeholder="sha1_xxxxxxxxxxxx"
                className="h-10 cyber-input"
              />
              <p className="text-xs text-muted-foreground">
                {translate("system:forPrivateGiteaRepositoriesGetATokenFrom")}{' '}
                <span className="text-primary">
                  [your-gitea-instance]/user/settings/applications
                </span>
              </p>
            </div>
            <div className="space-y-2">
              <Label htmlFor="bitbucketToken" className="text-xs font-bold text-muted-foreground uppercase">{translate("system:bitbucketTokenOptional")}</Label>
              <Input id="bitbucketToken"
                type="password"
                value={config.bitbucketToken}
                onChange={(e) => updateConfig('bitbucketToken', e.target.value)}
                aria-describedby="bitbucket-token-help"
                className="h-10 cyber-input"
              />
              <p id="bitbucket-token-help" className="text-xs text-muted-foreground">{translate("system:bitbucketTokenHelp")}</p>
            </div>
            <div className="space-y-2">
              <Label htmlFor="gitblitToken" className="text-xs font-bold text-muted-foreground uppercase">{translate("system:gitblitTokenOptional")}</Label>
              <Input id="gitblitToken"
                type="password"
                value={config.gitblitToken}
                onChange={(e) => updateConfig('gitblitToken', e.target.value)}
                placeholder={translate("system:gitblitCredentialFormat")}
                className="h-10 cyber-input"
              />
            </div>
            <div className="border-l-2 border-border-strong pl-3.5 py-0.5 text-xs space-y-1 text-muted-foreground">
              <p className="font-semibold text-foreground flex items-center gap-1.5">
                <Info className="w-3.5 h-3.5 text-sky-700 dark:text-sky-400" />
                {translate("common:tip")}
              </p>
              <p>{translate("system:publicRepositoriesDoNotRequireAToken")}</p>
              <p>{translate("system:privateRepositoriesRequireATokenForTheirHostingPlatform")}</p>
            </div>
          </div>

          {/* SSH Key Management */}
          <div className="pt-8 border-t border-border/60 space-y-5">
            <div className="flex items-center gap-3 mb-2">
              <Key className="w-5 h-5 text-emerald-400" />
              <h3 className="text-lg font-bold uppercase tracking-wider text-foreground">{translate("system:sshKeys")}</h3>
            </div>

            <div className="border-l-2 border-emerald-500/50 pl-3.5 py-0.5 space-y-1">
              <p className="text-sm text-foreground font-medium">
                {translate("system:accessGitRepositoriesOverSsh")}
              </p>
              <p className="text-xs text-muted-foreground leading-relaxed">
                {translate("system:generateAnSshKeyPairAndAddThePublic")}
              </p>
            </div>

            {!sshKey.has_key ? (
              <div className="text-center py-8">
                <div className="inline-flex items-center justify-center w-16 h-16 rounded-full bg-muted/50 mb-4">
                  <Key className="w-8 h-8 text-muted-foreground" />
                </div>
                <p className="text-sm text-muted-foreground mb-4">{translate("system:noSshKeyYet")}</p>
                <Button
                  onClick={handleGenerateSSHKey}
                  disabled={generatingKey}
                  className="cyber-btn-primary h-10"
                >
                  {generatingKey ? (
                    <>
                      <div className="loading-spinner w-4 h-4 mr-2" />
                      {translate("system:generating")}
                    </>
                  ) : (
                    <>
                      <Key className="w-4 h-4 mr-2" />
                      {translate("system:generateSshKey")}
                    </>
                  )}
                </Button>
              </div>
            ) : (
              <div className="space-y-4">
                {/* Public Key Display */}
                <div className="space-y-2">
                  <div className="flex items-center justify-between">
                    <Label className="text-xs font-bold text-muted-foreground uppercase flex items-center gap-2">
                      <CheckCircle2 className="w-3 h-3 text-emerald-400" />
                      {translate("system:sshPublicKey")}
                    </Label>
                    <Button
                      size="sm"
                      variant="ghost"
                      onClick={handleCopyPublicKey}
                      className="h-8 text-xs"
                    >
                      <Copy className="w-3 h-3 mr-1" />
                      {translate("common:copy")}
                    </Button>
                  </div>
                  <Textarea
                    value={sshKey.public_key || ""}
                    readOnly
                    className="cyber-input font-mono text-xs h-24 resize-none"
                  />

                  {/* 显示指纹 */}
                  {sshKey.fingerprint && (
                    <div className="space-y-1">
                      <Label className="text-xs font-bold text-muted-foreground uppercase block">
                        {translate("system:publicKeyFingerprintSha256")}
                      </Label>
                      <pre className="px-3 py-2 bg-surface-sunken rounded-md text-xs text-emerald-700 dark:text-emerald-400 font-mono break-all whitespace-pre-wrap">
                        <code>{sshKey.fingerprint}</code>
                      </pre>
                    </div>
                  )}

                  <p className="text-xs text-muted-foreground">
                    {translate("system:addThisPublicKeyToYour")} <a href="https://github.com/settings/keys" target="_blank" rel="noopener noreferrer" className="text-primary hover:underline">GitHub</a> {translate("system:or")} <a href="https://gitlab.com/-/profile/keys" target="_blank" rel="noopener noreferrer" className="text-primary hover:underline">GitLab</a> {translate("system:account")}
                  </p>
                </div>

                {/* Test SSH Connection */}
                <div className="space-y-2 pt-5 border-t border-border/60">
                  <Label className="text-xs font-bold text-muted-foreground uppercase">
                    {translate("system:testSshConnection")}
                  </Label>
                  <div className="flex gap-2">
                    <Input
                      placeholder="git@github.com:username/repo.git"
                      value={testRepoUrl}
                      onChange={(e) => setTestRepoUrl(e.target.value)}
                      className="cyber-input font-mono text-xs"
                    />
                    <Button
                      variant="outline"
                      onClick={handleTestSSHKey}
                      disabled={testingKey}
                      className="cyber-btn-outline whitespace-nowrap"
                    >
                      {testingKey ? (
                        <>
                          <div className="loading-spinner w-4 h-4 mr-2" />
                          {translate("system:testing")}
                        </>
                      ) : (
                        <>
                          <Terminal className="w-4 h-4 mr-2" />
                          {translate("system:testConnection")}
                        </>
                      )}
                    </Button>
                  </div>
                </div>

                {/* Delete Key and Clear Known Hosts */}
                <div className="flex justify-end gap-2 pt-5 border-t border-border/60">
                  {isAdmin && (
                    <Button
                      variant="outline"
                      onClick={handleClearKnownHosts}
                      disabled={clearingKnownHosts}
                      className="cyber-btn-outline h-10"
                    >
                      {clearingKnownHosts ? (
                        <>
                          <div className="loading-spinner w-4 h-4 mr-2" />
                          {translate("system:clearing")}
                        </>
                      ) : (
                        <>
                          <ServerCrash className="w-4 h-4 mr-2" />
                          {translate("system:clearKnownHosts")}
                        </>
                      )}
                    </Button>
                  )}
                  <Button
                    variant="destructive"
                    onClick={() => setShowDeleteKeyDialog(true)}
                    className="bg-rose-500/20 hover:bg-rose-500/30 text-rose-400 border border-rose-500/30 h-10"
                  >
                    <Trash2 className="w-4 h-4 mr-2" />
                    {translate("system:deleteKey")}
                  </Button>
                </div>
              </div>
            )}
          </div>
        </TabsContent>

        {/* Data Masking */}
        <TabsContent value="masking" className="space-y-6">
          <LLMMaskingPanel
            value={other.maskingConfig ?? DEFAULT_MASKING_CONFIG}
            onChange={next => updateConfig("maskingConfig", next)}
            enforcement={metadata.maskingEnforcement}
            disabled={configLoadError || loading}
          />
        </TabsContent>
      </Tabs>

      {/* Floating Save Button */}
      {hasChanges && (
        <div className="fixed bottom-6 right-6 z-50">
          <Button onClick={saveConfig} disabled={configLoadError} className="cyber-btn-primary h-10 px-5 shadow-lg">
            <Save className="w-4 h-4 mr-2" /> {translate("system:saveAllChanges")}
          </Button>
        </div>
      )}

      {/* Model Endpoint Allowlist Dialog */}
      <Dialog open={allowlistDialogOpen} onOpenChange={setAllowlistDialogOpen}>
        <DialogContent className="cyber-dialog w-[min(94vw,34rem)] max-w-none">
          <DialogHeader>
            <DialogTitle className="font-mono text-base font-bold flex items-center gap-2 text-foreground">
              <Shield className="h-4 w-4 text-primary" />
              {translate("system:endpointAllowlistTitle")}
            </DialogTitle>
            <DialogDescription className="text-xs leading-relaxed text-muted-foreground">
              {translate("system:endpointAllowlistDescription")}
            </DialogDescription>
          </DialogHeader>

          <div className="space-y-4 py-1">
            {envAllowlist.length > 0 && (
              <div className="space-y-1.5">
                <p className="text-[11px] font-mono font-semibold uppercase text-muted-foreground">
                  {translate("system:endpointAllowlistEnvSection")}
                </p>
                <ul className="divide-y divide-border/50 border-t border-b border-border/50">
                  {envAllowlist.map(entry => (
                    <li key={entry} className="py-1.5 font-mono text-xs text-muted-foreground break-all">
                      {entry}
                    </li>
                  ))}
                </ul>
              </div>
            )}

            <div className="space-y-1.5">
              <p className="text-[11px] font-mono font-semibold uppercase text-muted-foreground">
                {translate("system:endpointAllowlistUiSection")}
              </p>
              {uiAllowlist.length > 0 ? (
                <ul className="divide-y divide-border/50 border-t border-b border-border/50 max-h-48 overflow-y-auto">
                  {uiAllowlist.map(entry => (
                    <li key={entry} className="flex items-center justify-between gap-2 py-1.5">
                      <span className="font-mono text-xs text-foreground break-all">{entry}</span>
                      {isAdmin && (
                        <Button
                          type="button"
                          variant="ghost"
                          size="icon"
                          aria-label={translate("system:endpointAllowlistRemove", { url: entry })}
                          disabled={savingAllowlist}
                          onClick={() => handleRemoveAllowlistEntry(entry)}
                          className="h-7 w-7 shrink-0 text-muted-foreground hover:text-destructive"
                        >
                          <Trash2 className="h-3.5 w-3.5" />
                        </Button>
                      )}
                    </li>
                  ))}
                </ul>
              ) : (
                <p className="border-t border-b border-border/50 py-3 text-xs text-muted-foreground">
                  {translate("system:endpointAllowlistEmpty")}
                </p>
              )}
            </div>

            {isAdmin ? (
              <div className="space-y-1.5">
                <div className="flex gap-2">
                  <Input
                    value={allowlistInput}
                    onChange={e => { setAllowlistInput(e.target.value); setAllowlistInputError(null); }}
                    onKeyDown={e => {
                      if (e.key === "Enter") {
                        e.preventDefault();
                        void handleAddAllowlistEntry();
                      }
                    }}
                    aria-label={translate("system:endpointAllowlistTitle")}
                    placeholder={translate("system:endpointAllowlistPlaceholder")}
                    className="h-9 cyber-input font-mono text-xs flex-1 min-w-0"
                    disabled={savingAllowlist}
                  />
                  <Button
                    type="button"
                    size="sm"
                    onClick={handleAddAllowlistEntry}
                    disabled={savingAllowlist || !allowlistInput.trim()}
                    className="h-9 shrink-0 cyber-btn-primary font-mono text-xs"
                  >
                    <Plus className="h-3.5 w-3.5 mr-1" />
                    {translate("system:endpointAllowlistAdd")}
                  </Button>
                </div>
                {allowlistInputError && (
                  <p role="alert" className="text-xs text-destructive">
                    {allowlistInputError}
                  </p>
                )}
              </div>
            ) : (
              <p className="text-xs text-muted-foreground">
                {translate("system:endpointAllowlistAdminOnly")}
              </p>
            )}
          </div>

          <DialogFooter>
            <Button type="button" variant="outline" size="sm" onClick={() => setAllowlistDialogOpen(false)} className="cyber-btn-outline">
              {translate("common:close")}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      {/* Delete SSH Key Confirmation Dialog */}
      <AlertDialog open={showDeleteKeyDialog} onOpenChange={setShowDeleteKeyDialog}>
        <AlertDialogContent className="border-rose-500/30 cyber-dialog">
          <AlertDialogHeader>
            <AlertDialogTitle className="text-lg font-bold uppercase text-foreground flex items-center gap-2">
              <Trash2 className="w-5 h-5 text-rose-400" />
              {translate("system:deleteSshKey")}
            </AlertDialogTitle>
            <AlertDialogDescription className="text-muted-foreground">
              {translate("system:deletingTheKeyRemovesSshAccessToGitRepositories")}
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel className="cyber-btn-outline" disabled={deletingKey}>
              {translate("common:cancel")}
            </AlertDialogCancel>
            <AlertDialogAction
              onClick={handleDeleteSSHKey}
              disabled={deletingKey}
              className="bg-rose-500/20 hover:bg-rose-500/30 text-rose-400 border border-rose-500/30"
            >
              {deletingKey ? (
                <>
                  <div className="loading-spinner w-4 h-4 mr-2" />
                  {translate("system:deleting")}
                </>
              ) : (
                translate("common:confirmDeletion")
              )}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </fieldset>
  );
}
