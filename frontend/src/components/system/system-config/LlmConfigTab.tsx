import { useTranslation } from "react-i18next";
import { Eye, EyeOff, PlayCircle, RefreshCw, Shield, ShieldPlus } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import {
  Select,
  SelectContent,
  SelectGroup,
  SelectItem,
  SelectLabel,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import { Textarea } from "@/components/ui/textarea";
import type { LLMProvider, LLMSettings, RoleKey, RoleModelOverride } from "@/shared/api/llmConfig";
import {
  MAX_TOKEN_PRESETS,
  PROVIDER_CATEGORIES,
  REASONING_EFFORT_OPTIONS,
  type CombinedConfig,
  type FetchedModelsState,
  type LlmTestResult,
  type UpdateConfigFn,
} from "./helpers";
import { LlmAdvancedParamsSection } from "./LlmAdvancedParamsSection";
import { LlmModelPicker } from "./LlmModelPicker";
import { LlmTestResultPanel } from "./LlmTestResultPanel";
import { RoleRoutingSection } from "./RoleRoutingSection";

interface LlmConfigTabProps {
  llm: LLMSettings;
  config: CombinedConfig;
  providers: LLMProvider[];
  currentProvider?: LLMProvider;
  isOllama: boolean;
  baseUrl: string;
  allowCustomEndpoints?: boolean;
  showApiKey: boolean;
  onToggleShowApiKey: () => void;
  fetchingModels: boolean;
  canFetchModels: boolean;
  activeFetched: FetchedModelsState | null;
  activeFetchError: string | null;
  modelFilter: string;
  onModelFilterChange: (value: string) => void;
  filteredFetchedModels: string[];
  activeModelSuggestions: string[];
  selectedModelMetaParts: string[];
  needsQuickAllowlist: boolean;
  showAllowlistButton: boolean;
  totalAllowlistCount: number;
  savingAllowlist: boolean;
  onQuickAddAllowlist: () => void;
  onOpenAllowlistDialog: () => void;
  invalidHeaders: boolean;
  invalidTopP: boolean;
  invalidMaxTokens: boolean;
  invalidContextWindow: boolean;
  invalidMaxCostUsd: boolean;
  invalidMaxRetries: boolean;
  effectiveOutputLimit: number;
  testingLLM: boolean;
  canTestLlm: boolean;
  llmTestResult: LlmTestResult | null;
  showDebugInfo: boolean;
  onToggleDebugInfo: () => void;
  onSelectProvider: (id: string) => void;
  onUpdateConfig: UpdateConfigFn;
  onUpdateBaseUrl: (value: string) => void;
  onUpdateRoleRouting: (role: RoleKey, patch: Partial<RoleModelOverride>) => void;
  onFetchModels: () => void;
  onClearFetchedModels: () => void;
  onTestConnection: () => void;
}

export function LlmConfigTab({
  llm,
  config,
  providers,
  currentProvider,
  isOllama,
  baseUrl,
  allowCustomEndpoints,
  showApiKey,
  onToggleShowApiKey,
  fetchingModels,
  canFetchModels,
  activeFetched,
  activeFetchError,
  modelFilter,
  onModelFilterChange,
  filteredFetchedModels,
  activeModelSuggestions,
  selectedModelMetaParts,
  needsQuickAllowlist,
  showAllowlistButton,
  totalAllowlistCount,
  savingAllowlist,
  onQuickAddAllowlist,
  onOpenAllowlistDialog,
  invalidHeaders,
  invalidTopP,
  invalidMaxTokens,
  invalidContextWindow,
  invalidMaxCostUsd,
  invalidMaxRetries,
  effectiveOutputLimit,
  testingLLM,
  canTestLlm,
  llmTestResult,
  showDebugInfo,
  onToggleDebugInfo,
  onSelectProvider,
  onUpdateConfig,
  onUpdateBaseUrl,
  onUpdateRoleRouting,
  onFetchModels,
  onClearFetchedModels,
  onTestConnection,
}: LlmConfigTabProps) {
  const { t: translate } = useTranslation();

  return (
    <>
      <div className="space-y-6">
        <div className="space-y-2">
          <Label className="text-xs font-bold text-muted-foreground uppercase">
            {translate("system:selectLlmProvider")}
          </Label>
          <Select value={config.llmProvider} onValueChange={onSelectProvider}>
            <SelectTrigger
              aria-label={translate("system:selectLlmProvider")}
              className="h-10 cyber-input font-mono text-sm"
            >
              <SelectValue />
            </SelectTrigger>
            <SelectContent className="cyber-dialog border-border max-h-80">
              {PROVIDER_CATEGORIES.map(category => (
                <SelectGroup key={category}>
                  <SelectLabel className="px-2 py-1.5 text-xs font-bold uppercase tracking-wider text-muted-foreground">
                    {translate(`system:category_${category}`)}
                  </SelectLabel>
                  {providers
                    .filter(provider => provider.category === category)
                    .map(provider => (
                      <SelectItem key={provider.id} value={provider.id} className="font-mono text-sm py-1.5">
                        {translate(`system:provider_${provider.id}`, { defaultValue: provider.name })}
                      </SelectItem>
                    ))}
                </SelectGroup>
              ))}
            </SelectContent>
          </Select>
        </div>

        {currentProvider?.requiresApiKey && (
          <div className="space-y-2">
            <Label className="text-xs font-bold text-muted-foreground uppercase">API Key</Label>
            <div className="flex gap-2">
              <Input
                type={showApiKey ? "text" : "password"}
                aria-label="API Key"
                value={config.llmApiKey}
                onChange={e => onUpdateConfig("llmApiKey", e.target.value)}
                placeholder={
                  config.llmProvider === "baidu"
                    ? translate("system:apiKeySecretKeyFormat")
                    : translate("system:enterYourApiKey")
                }
                className="h-10 cyber-input font-mono text-sm"
              />
              <Button
                variant="outline"
                size="icon"
                aria-label={translate(showApiKey ? "system:hideKey" : "system:showKey")}
                onClick={onToggleShowApiKey}
                className="h-10 w-10 shrink-0 cyber-btn-ghost"
              >
                {showApiKey ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
              </Button>
            </div>
          </div>
        )}

        <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
          <div className="space-y-2">
            <Label htmlFor="llm-model" className="text-xs font-bold text-muted-foreground uppercase">
              {translate("system:modelNameOptional")}
            </Label>
            <div className="flex gap-2">
              <Input
                id="llm-model"
                value={config.llmModel}
                onChange={e => onUpdateConfig("llmModel", e.target.value)}
                placeholder={translate("system:default", { value1: currentProvider?.defaultModel || "auto" })}
                className="h-10 cyber-input font-mono text-sm flex-1 min-w-0"
              />
              <Button
                type="button"
                variant="outline"
                onClick={onFetchModels}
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
              <Label htmlFor="llm-base-url" className="text-xs font-bold text-muted-foreground uppercase">
                {isOllama
                  ? translate("system:ollamaUrl")
                  : currentProvider?.requiresBaseUrl
                    ? "API Base URL *"
                    : translate("system:apiBaseUrlOptional")}
              </Label>
              {(needsQuickAllowlist || showAllowlistButton) && (
                <div className="flex items-center gap-1.5 shrink-0">
                  {needsQuickAllowlist && (
                    <Button
                      type="button"
                      variant="outline"
                      size="sm"
                      onClick={onQuickAddAllowlist}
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
                      onClick={onOpenAllowlistDialog}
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
              onChange={event => onUpdateBaseUrl(event.target.value)}
              placeholder={currentProvider?.defaultBaseUrl || "https://your-relay.com/v1"}
              className="h-10 cyber-input font-mono text-sm"
            />
          </div>
        </div>

        <LlmModelPicker
          currentProvider={currentProvider}
          selectedModel={config.llmModel}
          activeFetched={activeFetched}
          activeFetchError={activeFetchError}
          modelFilter={modelFilter}
          onModelFilterChange={onModelFilterChange}
          filteredFetchedModels={filteredFetchedModels}
          activeModelSuggestions={activeModelSuggestions}
          onSelectModel={model => onUpdateConfig("llmModel", model)}
          onClearFetchedModels={onClearFetchedModels}
        />

        <div className="space-y-1 text-xs text-muted-foreground">
          <p>{translate("system:publicRelayHelp")}</p>
          <p>{translate("system:privateRelayHelp")}</p>
          {allowCustomEndpoints === false && (
            <p role="note" className="font-semibold text-amber-500">
              {translate("system:restrictedEndpoints")}
            </p>
          )}
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
          <div className="space-y-2">
            <Label htmlFor="llm-effort" className="text-xs font-bold text-muted-foreground uppercase">
              {translate("system:reasoningEffort")}
            </Label>
            <Select
              value={llm.llmReasoningEffort || "default"}
              disabled={!currentProvider?.supportsReasoningEffort}
              onValueChange={value =>
                onUpdateConfig("llmReasoningEffort", value === "default" ? "" : (value as LLMSettings["llmReasoningEffort"]))
              }
            >
              <SelectTrigger id="llm-effort" className="h-10 cyber-input font-mono text-sm">
                <SelectValue />
              </SelectTrigger>
              <SelectContent className="cyber-dialog border-border">
                {REASONING_EFFORT_OPTIONS.map(value => (
                  <SelectItem key={value} value={value} className="font-mono text-sm py-1.5">
                    {translate(`system:effort_${value}`)}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
          </div>
          <div className="space-y-2">
            <Label htmlFor="llmMaxTokens" className="text-xs font-bold text-muted-foreground uppercase">
              {translate("system:maxOutputTokens")}
            </Label>
            <div className="flex flex-wrap items-center gap-2">
              <Input
                id="llmMaxTokens"
                type="number"
                min={1}
                step={1024}
                value={config.llmMaxTokens}
                onChange={e => onUpdateConfig("llmMaxTokens", e.target.value === "" ? 0 : Number(e.target.value))}
                aria-invalid={invalidMaxTokens}
                aria-describedby="llmMaxTokens-help"
                className="h-10 cyber-input font-mono text-sm flex-1 min-w-[7rem]"
              />
              <div
                className="flex items-center gap-1 shrink-0"
                role="group"
                aria-label={translate("system:maxOutputTokensPresets")}
              >
                {MAX_TOKEN_PRESETS.map(preset => {
                  const active = config.llmMaxTokens === preset.value;
                  return (
                    <button
                      key={preset.label}
                      type="button"
                      onClick={() => onUpdateConfig("llmMaxTokens", preset.value)}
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
                : translate("system:effectiveOutputLimitHint", {
                    limit: effectiveOutputLimit.toLocaleString("en-US"),
                  })}
            </p>
          </div>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
          <div className="space-y-2">
            <Label htmlFor="llmContextWindow" className="text-xs font-bold text-muted-foreground uppercase">
              {translate("system:contextWindowLimit")}
            </Label>
            <Input
              id="llmContextWindow"
              type="number"
              min={1}
              step={1024}
              value={llm.llmContextWindow ?? ""}
              onChange={e =>
                onUpdateConfig("llmContextWindow", e.target.value === "" ? null : e.target.valueAsNumber)
              }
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
            <Label htmlFor="llm-headers" className="text-xs font-bold text-muted-foreground uppercase">
              {translate("system:customHeaders")}
            </Label>
            <Textarea
              id="llm-headers"
              rows={1}
              className="min-h-10 cyber-input font-mono text-sm"
              value={llm.llmCustomHeaders}
              aria-invalid={invalidHeaders}
              aria-describedby={invalidHeaders ? "llm-headers-error" : undefined}
              placeholder='{"X-Gateway-ID": "example"}'
              onChange={event => onUpdateConfig("llmCustomHeaders", event.target.value)}
            />
            {invalidHeaders && (
              <p role="alert" id="llm-headers-error" className="text-xs text-destructive">
                {translate("system:invalidHeaders")}
              </p>
            )}
          </div>
        </div>

        <div className="pt-5 border-t border-border/60 flex items-center justify-between flex-wrap gap-4">
          <div className="text-sm">
            <span className="font-bold text-foreground">{translate("system:testConnection")}</span>
            <span className="text-muted-foreground ml-2">{translate("system:verifyYourConfiguration")}</span>
          </div>
          <Button onClick={onTestConnection} disabled={testingLLM || !canTestLlm} className="cyber-btn-primary h-10">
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
          <LlmTestResultPanel
            result={llmTestResult}
            showDebugInfo={showDebugInfo}
            onToggleDebugInfo={onToggleDebugInfo}
          />
        )}

        <LlmAdvancedParamsSection
          config={config}
          llmTopP={llm.llmTopP}
          invalidTopP={invalidTopP}
          onUpdateConfig={onUpdateConfig}
        />
      </div>

      <RoleRoutingSection
        llm={llm}
        invalidMaxCostUsd={invalidMaxCostUsd}
        invalidMaxRetries={invalidMaxRetries}
        onUpdateConfig={onUpdateConfig}
        onUpdateRoleRouting={onUpdateRoleRouting}
      />
    </>
  );
}
