/**
 * System Config Component
 * Cyberpunk Terminal Aesthetic
 */

import { useTranslation } from "react-i18next";
import { AlertCircle, CheckCircle2, Globe, RotateCcw, Save, Settings, Shield, Zap } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { DEFAULT_MASKING_CONFIG } from "@/shared/api/llmConfig";
import { useAuth } from "@/shared/context/AuthContext";
import { LLMMaskingPanel } from "./LLMMaskingPanel";
import { AnalysisParamsTab } from "./system-config/AnalysisParamsTab";
import { EndpointAllowlistDialog } from "./system-config/EndpointAllowlistDialog";
import { GitIntegrationTab } from "./system-config/GitIntegrationTab";
import { LlmConfigTab } from "./system-config/LlmConfigTab";
import { DeleteSshKeyDialog } from "./system-config/SshKeySection";
import { useEndpointAllowlist } from "./system-config/useEndpointAllowlist";
import { useSshKeyState } from "./system-config/useSshKeyState";
import { useSystemConfigState } from "./system-config/useSystemConfigState";

const TAB_TRIGGER_CLASS =
  "flex-none h-auto rounded-none border-0 border-b-2 border-transparent -mb-px pb-2.5 pt-1 px-1 text-xs font-medium text-muted-foreground hover:text-foreground data-[state=active]:border-primary data-[state=active]:bg-transparent data-[state=active]:text-foreground data-[state=active]:shadow-none transition-colors flex items-center gap-2";

export function SystemConfig({ onConfigChanged }: { onConfigChanged?: () => void } = {}) {
  const { isAdmin } = useAuth();
  const { t: translate } = useTranslation();
  const state = useSystemConfigState({ onConfigChanged });
  const allowlist = useEndpointAllowlist({
    isAdmin,
    url: state.url,
    officialUrl: state.officialUrl,
    envEndpoint: state.envEndpoint,
    metadata: state.metadata,
    setMetadata: state.setMetadata,
  });
  const ssh = useSshKeyState();

  return (
    <fieldset
      disabled={state.loading || state.saving || state.testingLLM}
      aria-busy={state.loading || state.saving}
      className="space-y-6 min-w-0"
    >
      {/* Status Bar */}
      <div className="flex items-center justify-between flex-wrap gap-4 border-b border-border/60 pb-4">
        {state.configLoadError ? (
          <div role="alert" className="flex items-center gap-3 text-sm">
            <AlertCircle className="h-5 w-5 shrink-0 text-destructive" />
            <span>{translate("system:configLoadFailed")}</span>
            <Button onClick={state.loadConfig} size="sm" variant="outline">
              {translate("common:retry")}
            </Button>
          </div>
        ) : (
          <div className="flex items-center gap-2">
            <span className="font-mono text-sm">
              {state.isConfigured ? (
                <span className="text-emerald-700 dark:text-emerald-400 flex items-center gap-2">
                  <CheckCircle2 className="h-4 w-4" />{" "}
                  {state.serverKey
                    ? translate("system:envConfigured")
                    : translate("system:providerConfigured", {
                        provider: translate(`system:provider_${state.llm.llmProvider}`, {
                          defaultValue: state.currentProvider?.name ?? state.llm.llmProvider,
                        }),
                      })}
                </span>
              ) : (
                <span className="text-amber-700 dark:text-amber-400 flex items-center gap-2">
                  <AlertCircle className="h-4 w-4" />{" "}
                  {translate(state.requiresUrl ? "system:baseUrlRequired" : "system:configureAnLlmApiKey")}
                </span>
              )}
            </span>
          </div>
        )}
        <div className="flex gap-2">
          {(state.hasChanges || state.configLoadError) && (
            <Button
              onClick={state.saveConfig}
              disabled={state.configLoadError}
              size="sm"
              className="cyber-btn-primary h-8"
            >
              <Save className="w-3 h-3 mr-2" /> {translate("common:save")}
            </Button>
          )}
          <Button
            onClick={state.resetConfig}
            disabled={state.configLoadError}
            variant="outline"
            size="sm"
            className="cyber-btn-ghost h-8"
          >
            <RotateCcw className="w-3 h-3 mr-2" /> {translate("common:reset")}
          </Button>
        </div>
      </div>

      <Tabs defaultValue="llm" className="w-full">
        <TabsList className="flex w-full items-center justify-start gap-6 overflow-x-auto border-0 border-b border-border bg-transparent p-0 h-auto rounded-none mb-6">
          <TabsTrigger value="llm" className={TAB_TRIGGER_CLASS}>
            <Zap className="w-3.5 h-3.5" /> {translate("system:llmSettings")}
          </TabsTrigger>
          <TabsTrigger value="analysis" className={TAB_TRIGGER_CLASS}>
            <Settings className="w-3.5 h-3.5" /> {translate("system:analysisParameters")}
          </TabsTrigger>
          <TabsTrigger value="git" className={TAB_TRIGGER_CLASS}>
            <Globe className="w-3.5 h-3.5" /> {translate("system:gitIntegration")}
          </TabsTrigger>
          <TabsTrigger value="masking" className={TAB_TRIGGER_CLASS}>
            <Shield className="w-3.5 h-3.5" /> {translate("system:dataMasking")}
          </TabsTrigger>
        </TabsList>

        <TabsContent value="llm" className="space-y-8">
          <LlmConfigTab
            llm={state.llm}
            config={state.config}
            providers={state.providers}
            currentProvider={state.currentProvider}
            isOllama={state.isOllama}
            baseUrl={state.baseUrl}
            allowCustomEndpoints={state.metadata.allowCustomEndpoints}
            showApiKey={state.showApiKey}
            onToggleShowApiKey={() => state.setShowApiKey(prev => !prev)}
            fetchingModels={state.fetchingModels}
            canFetchModels={state.canFetchModels}
            activeFetched={state.activeFetched}
            activeFetchError={state.activeFetchError}
            modelFilter={state.modelFilter}
            onModelFilterChange={state.setModelFilter}
            filteredFetchedModels={state.filteredFetchedModels}
            activeModelSuggestions={state.activeModelSuggestions}
            selectedModelMetaParts={state.selectedModelMetaParts}
            needsQuickAllowlist={allowlist.needsQuickAllowlist}
            showAllowlistButton={allowlist.showAllowlistButton}
            totalAllowlistCount={allowlist.totalAllowlistCount}
            savingAllowlist={allowlist.savingAllowlist}
            onQuickAddAllowlist={allowlist.handleQuickAddAllowlist}
            onOpenAllowlistDialog={allowlist.openAllowlistDialog}
            invalidHeaders={state.invalidHeaders}
            invalidTopP={state.invalidTopP}
            invalidMaxTokens={state.invalidMaxTokens}
            invalidContextWindow={state.invalidContextWindow}
            invalidMaxCostUsd={state.invalidMaxCostUsd}
            invalidMaxRetries={state.invalidMaxRetries}
            effectiveOutputLimit={state.effectiveOutputLimit}
            testingLLM={state.testingLLM}
            canTestLlm={state.canTestLlm}
            llmTestResult={state.llmTestResult}
            showDebugInfo={state.showDebugInfo}
            onToggleDebugInfo={() => state.setShowDebugInfo(prev => !prev)}
            onSelectProvider={state.selectProvider}
            onUpdateConfig={state.updateConfig}
            onUpdateBaseUrl={state.updateBaseUrl}
            onUpdateRoleRouting={state.updateRoleRouting}
            onFetchModels={state.handleFetchModels}
            onClearFetchedModels={state.clearFetchedModels}
            onTestConnection={state.testLLMConnection}
          />
        </TabsContent>

        <TabsContent value="analysis" className="space-y-6">
          <AnalysisParamsTab config={state.config} onUpdateConfig={state.updateConfig} />
        </TabsContent>

        <TabsContent value="git" className="space-y-8">
          <GitIntegrationTab
            config={state.config}
            onUpdateConfig={state.updateConfig}
            isAdmin={isAdmin}
            sshKey={ssh.sshKey}
            generatingKey={ssh.generatingKey}
            clearingKnownHosts={ssh.clearingKnownHosts}
            testingKey={ssh.testingKey}
            testRepoUrl={ssh.testRepoUrl}
            onTestRepoUrlChange={ssh.setTestRepoUrl}
            onGenerateKey={ssh.handleGenerateSSHKey}
            onCopyPublicKey={ssh.handleCopyPublicKey}
            onTestKey={ssh.handleTestSSHKey}
            onClearKnownHosts={ssh.handleClearKnownHosts}
            onRequestDeleteKey={() => ssh.setShowDeleteKeyDialog(true)}
          />
        </TabsContent>

        <TabsContent value="masking" className="space-y-6">
          <LLMMaskingPanel
            value={state.other.maskingConfig ?? DEFAULT_MASKING_CONFIG}
            onChange={next => state.updateConfig("maskingConfig", next)}
            enforcement={state.metadata.maskingEnforcement}
            disabled={state.configLoadError || state.loading}
          />
        </TabsContent>
      </Tabs>

      {/* Floating Save Button */}
      {state.hasChanges && (
        <div className="fixed bottom-6 right-6 z-50">
          <Button
            onClick={state.saveConfig}
            disabled={state.configLoadError}
            className="cyber-btn-primary h-10 px-5 shadow-lg"
          >
            <Save className="w-4 h-4 mr-2" /> {translate("system:saveAllChanges")}
          </Button>
        </div>
      )}

      <EndpointAllowlistDialog
        open={allowlist.allowlistDialogOpen}
        onOpenChange={allowlist.setAllowlistDialogOpen}
        isAdmin={isAdmin}
        envAllowlist={allowlist.envAllowlist}
        uiAllowlist={allowlist.uiAllowlist}
        allowlistInput={allowlist.allowlistInput}
        allowlistInputError={allowlist.allowlistInputError}
        savingAllowlist={allowlist.savingAllowlist}
        onInputChange={allowlist.handleAllowlistInputChange}
        onAddEntry={() => {
          void allowlist.handleAddAllowlistEntry();
        }}
        onRemoveEntry={target => {
          void allowlist.handleRemoveAllowlistEntry(target);
        }}
      />

      <DeleteSshKeyDialog
        open={ssh.showDeleteKeyDialog}
        onOpenChange={ssh.setShowDeleteKeyDialog}
        deletingKey={ssh.deletingKey}
        onConfirmDelete={ssh.handleDeleteSSHKey}
      />
    </fieldset>
  );
}
