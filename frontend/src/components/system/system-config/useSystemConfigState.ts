import { useEffect, useRef, useState } from "react";
import { useTranslation } from "react-i18next";
import { toast } from "sonner";
import { api } from "@/shared/api/database";
import {
  normalizeMaskingConfig,
  normalizeRoleRouting,
  type LLMSettings,
  type OtherSettings,
  type RoleKey,
  type RoleModelOverride,
  type UserConfigResponse,
} from "@/shared/api/llmConfig";
import { fallbackProviders } from "../providerCatalog";
import {
  computeEffectiveOutputLimit,
  defaultLlm,
  defaultOther,
  endpoint,
  extractApiErrorMessage,
  headersValid,
  providerFields,
  readSection,
  type CombinedConfig,
  type FetchedModelsState,
  type LlmTestResult,
  type ProviderDraftFields,
  type SystemConfigMetadata,
} from "./helpers";

export function useSystemConfigState({ onConfigChanged }: { onConfigChanged?: () => void } = {}) {
  const { t: translate } = useTranslation();
  const [saved, setSaved] = useState({ llm: defaultLlm, other: defaultOther });
  const [llm, setLlm] = useState(defaultLlm);
  const [other, setOther] = useState(defaultOther);
  const config: CombinedConfig = { ...llm, ...other };

  const dirtyLlm = (Object.keys(llm) as (keyof LLMSettings)[]).some(key =>
    key === "roleRouting"
      ? JSON.stringify(llm.roleRouting) !== JSON.stringify(saved.llm.roleRouting)
      : llm[key] !== saved.llm[key],
  );
  const dirtyOther = (Object.keys(other) as (keyof OtherSettings)[]).some(key =>
    key === "maskingConfig"
      ? JSON.stringify(other.maskingConfig) !== JSON.stringify(saved.other.maskingConfig)
      : other[key] !== saved.other[key],
  );
  const hasChanges = dirtyLlm || dirtyOther;

  const [providers, setProviders] = useState(fallbackProviders);
  const drafts = useRef(new Map<string, ProviderDraftFields>());
  const [metadata, setMetadata] = useState<SystemConfigMetadata>({});
  const [envEndpoint, setEnvEndpoint] = useState("");
  const [loading, setLoading] = useState(true);
  const [configLoadError, setConfigLoadError] = useState(false);
  const configRequest = useRef(0);
  const [saving, setSaving] = useState(false);
  const [showApiKey, setShowApiKey] = useState(false);
  const [testingLLM, setTestingLLM] = useState(false);
  const [llmTestResult, setLlmTestResult] = useState<LlmTestResult | null>(null);
  const [showDebugInfo, setShowDebugInfo] = useState(true);
  const [fetchingModels, setFetchingModels] = useState(false);
  const [fetchedModelsState, setFetchedModelsState] = useState<FetchedModelsState | null>(null);
  const [fetchModelsError, setFetchModelsError] = useState<{ key: string; message: string } | null>(null);
  const [modelFilter, setModelFilter] = useState("");

  function displayConfig(data: UserConfigResponse | null) {
    const nextLlm: LLMSettings = {
      ...readSection(defaultLlm, data?.llmConfig),
      roleRouting: normalizeRoleRouting(data?.llmConfig?.roleRouting),
    };
    const nextOther: OtherSettings = {
      ...readSection(defaultOther, data?.otherConfig),
      maskingConfig: normalizeMaskingConfig(data?.otherConfig?.maskingConfig),
    };
    setSaved({ llm: nextLlm, other: nextOther });
    setLlm(nextLlm);
    setOther(nextOther);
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
    api
      .getLLMProviders()
      .then(({ providers: remoteProviders }) => {
        if (active && remoteProviders.length) setProviders(remoteProviders);
      })
      .catch(() => {
        /* Keep the offline catalog. */
      });
    void loadConfig();
    api
      .getDefaultConfig()
      .then(data => {
        if (active) setEnvEndpoint(endpoint(data?.llmConfig?.llmBaseUrl));
      })
      .catch(() => {
        /* Only known provider endpoints can use the server key. */
      });
    return () => {
      active = false;
      configRequest.current++;
    };
  }, []);

  const currentProvider = providers.find(provider => provider.id === llm.llmProvider);
  const isOllama = llm.llmProvider === "ollama";
  const baseUrl = isOllama ? llm.llmBaseUrl || llm.ollamaBaseUrl : llm.llmBaseUrl;
  const url = endpoint(baseUrl);
  const officialUrl = endpoint(currentProvider?.defaultBaseUrl);
  const serverKey =
    !llm.llmApiKey &&
    metadata.hasEnvApiKey &&
    !isOllama &&
    llm.llmProvider === saved.llm.llmProvider &&
    (!url || url === officialUrl || (llm.llmProvider === metadata.envProvider && url === envEndpoint));
  const requiresUrl = Boolean(currentProvider?.requiresBaseUrl && !url);
  const isConfigured =
    !!currentProvider && !requiresUrl && (!currentProvider.requiresApiKey || !!llm.llmApiKey.trim() || Boolean(serverKey));
  const invalidHeaders = !headersValid(llm.llmCustomHeaders);
  const invalidTopP = llm.llmTopP != null && (llm.llmTopP < 0 || llm.llmTopP > 1);
  const invalidMaxTokens = !Number.isInteger(llm.llmMaxTokens) || llm.llmMaxTokens < 1;
  const invalidContextWindow =
    llm.llmContextWindow != null && (!Number.isInteger(llm.llmContextWindow) || llm.llmContextWindow < 1);
  const invalidMaxCostUsd = llm.maxCostUsd != null && (!Number.isFinite(llm.maxCostUsd) || llm.maxCostUsd < 0);
  const invalidMaxRetries =
    llm.maxRetries != null && (!Number.isInteger(llm.maxRetries) || llm.maxRetries < 0 || llm.maxRetries > 5);
  const effectiveOutputLimit = computeEffectiveOutputLimit(llm.llmProvider, llm.llmMaxTokens, llm.llmReasoningEffort);
  const canTestLlm = isConfigured && !invalidHeaders && !invalidTopP;
  const canFetchModels =
    !!currentProvider &&
    !requiresUrl &&
    !invalidHeaders &&
    (!currentProvider.requiresApiKey || !!llm.llmApiKey.trim() || Boolean(serverKey));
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
    ? modelFilter.trim()
      ? activeFetched.models.filter(name => name.toLowerCase().includes(modelFilter.trim().toLowerCase()))
      : activeFetched.models
    : [];
  const activeModelSuggestions = activeFetched?.models.length
    ? activeFetched.models
    : (currentProvider?.models ?? []);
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
      toast.error(
        translate("system:saveFailed", { value1: extractApiErrorMessage(error, translate("common:unknownError")) }),
      );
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
      toast.error(
        translate("system:resetFailed", {
          value1: error instanceof Error ? error.message : translate("common:unknownError"),
        }),
      );
    } finally {
      setSaving(false);
    }
  };

  function updateConfig<K extends keyof CombinedConfig>(key: K, value: CombinedConfig[K]) {
    if (key in defaultOther) setOther(previous => ({ ...previous, [key]: value }));
    else {
      setLlmTestResult(null);
      setLlm(previous => ({ ...previous, [key]: value }));
    }
  }

  function updateBaseUrl(value: string) {
    if (isOllama) {
      setLlm(previous => ({ ...previous, llmBaseUrl: "", ollamaBaseUrl: value }));
      setLlmTestResult(null);
    } else {
      updateConfig("llmBaseUrl", value);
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
            ? translate("system:fetchedModelsCatalogFallback", {
                message: result.message,
                count: result.models.length,
              })
            : translate("system:fetchedModelsCount", { count: result.models.length }),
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

  const clearFetchedModels = () => {
    setFetchedModelsState(null);
    setModelFilter("");
  };

  return {
    llm,
    other,
    config,
    hasChanges,
    providers,
    metadata,
    setMetadata,
    envEndpoint,
    loading,
    configLoadError,
    saving,
    showApiKey,
    setShowApiKey,
    testingLLM,
    llmTestResult,
    showDebugInfo,
    setShowDebugInfo,
    fetchingModels,
    modelFilter,
    setModelFilter,
    currentProvider,
    isOllama,
    baseUrl,
    url,
    officialUrl,
    serverKey,
    requiresUrl,
    isConfigured,
    invalidHeaders,
    invalidTopP,
    invalidMaxTokens,
    invalidContextWindow,
    invalidMaxCostUsd,
    invalidMaxRetries,
    effectiveOutputLimit,
    canTestLlm,
    canFetchModels,
    activeFetched,
    activeFetchError,
    selectedModelMetaParts,
    filteredFetchedModels,
    activeModelSuggestions,
    loadConfig,
    saveConfig,
    resetConfig,
    updateConfig,
    updateBaseUrl,
    updateRoleRouting,
    selectProvider,
    testLLMConnection,
    handleFetchModels,
    clearFetchedModels,
  };
}
