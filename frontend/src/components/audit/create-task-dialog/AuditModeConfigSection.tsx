import { FileCode2 } from "lucide-react";
import { useTranslation } from "react-i18next";
import { AgentEngineOptions } from "@/components/agent/AgentEngineOptions";
import type { AuditMode } from "@/components/agent/AgentModeSelector";
import AuditDepthSelector from "@/components/agent/AuditDepthSelector";
import PromptTemplateSelector, {
  BUILTIN_PROMPT_TEMPLATE_VALUE,
} from "@/components/agent/PromptTemplateSelector";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import type { AuditProfile, EngineMode } from "@/shared/api/agentTasks";
import type { PromptTemplate } from "@/shared/api/prompts";
import type { AuditRuleSet } from "@/shared/api/rules";

interface AuditModeConfigSectionProps {
  auditMode: AuditMode;
  auditProfile: AuditProfile;
  onAuditProfileChange: (value: AuditProfile) => void;
  engineMode: EngineMode;
  onEngineModeChange: (value: EngineMode) => void;
  maxConcurrency: string;
  onMaxConcurrencyChange: (value: string) => void;
  tokenBudget: string;
  onTokenBudgetChange: (value: string) => void;
  timeoutSeconds: string;
  onTimeoutSecondsChange: (value: string) => void;
  ruleSets: AuditRuleSet[];
  selectedRuleSetId: string;
  onSelectedRuleSetIdChange: (value: string) => void;
  promptTemplates: PromptTemplate[];
  selectedPromptTemplateId: string;
  onSelectedPromptTemplateIdChange: (value: string) => void;
  disabled: boolean;
}

/**
 * Mode-specific configuration fields for Agent Audit vs Quick Scan.
 */
export function AuditModeConfigSection({
  auditMode,
  auditProfile,
  onAuditProfileChange,
  engineMode,
  onEngineModeChange,
  maxConcurrency,
  onMaxConcurrencyChange,
  tokenBudget,
  onTokenBudgetChange,
  timeoutSeconds,
  onTimeoutSecondsChange,
  ruleSets,
  selectedRuleSetId,
  onSelectedRuleSetIdChange,
  promptTemplates,
  selectedPromptTemplateId,
  onSelectedPromptTemplateIdChange,
  disabled,
}: AuditModeConfigSectionProps) {
  const { t: translate } = useTranslation();

  if (auditMode === "agent") {
    return (
      <>
        <AuditDepthSelector
          value={auditProfile}
          onChange={onAuditProfileChange}
          disabled={disabled}
        />
        {promptTemplates.length > 0 && (
          <PromptTemplateSelector
            id="create-task-agent-prompt-template"
            templates={promptTemplates}
            value={selectedPromptTemplateId}
            onChange={onSelectedPromptTemplateIdChange}
            disabled={disabled}
            allowBuiltinDefault
          />
        )}
        <AgentEngineOptions
          engine={engineMode}
          onEngineChange={onEngineModeChange}
          concurrency={maxConcurrency}
          onConcurrencyChange={onMaxConcurrencyChange}
          budget={tokenBudget}
          onBudgetChange={onTokenBudgetChange}
          timeout={timeoutSeconds}
          onTimeoutChange={onTimeoutSecondsChange}
          disabled={disabled}
        />
      </>
    );
  }

  return (
    <div className="p-3 border border-border rounded bg-violet-50 dark:bg-violet-950/20 space-y-3">
      <p className="border-l-2 border-primary/50 pl-2.5 text-xs leading-relaxed text-muted-foreground">
        {translate("audit:legacyReconNotice")}
      </p>
      <div className="flex items-center gap-2 mb-2">
        <FileCode2 className="w-4 h-4 text-violet-600 dark:text-violet-400" />
        <span className="font-mono text-sm font-bold text-violet-700 dark:text-violet-300 uppercase">
          {translate("audit:auditSettings")}
        </span>
      </div>
      <div className="grid grid-cols-2 gap-3">
        <div>
          <label className="block text-xs font-mono font-bold text-muted-foreground mb-1 uppercase">
            {translate("audit:ruleSet")}
          </label>
          <Select value={selectedRuleSetId} onValueChange={onSelectedRuleSetIdChange}>
            <SelectTrigger className="h-9 cyber-input text-xs">
              <SelectValue placeholder={translate("audit:selectRuleSet")} />
            </SelectTrigger>
            <SelectContent className="cyber-dialog border-border">
              {ruleSets.map((rs) => (
                <SelectItem key={rs.id} value={rs.id} className="font-mono text-xs">
                  {rs.name} {rs.is_default && translate("audit:default")} ({rs.enabled_rules_count})
                </SelectItem>
              ))}
            </SelectContent>
          </Select>
        </div>
        <div>
          <label className="block text-xs font-mono font-bold text-muted-foreground mb-1 uppercase">
            {translate("common:promptTemplate")}
          </label>
          <Select
            value={
              selectedPromptTemplateId === BUILTIN_PROMPT_TEMPLATE_VALUE
                ? ""
                : selectedPromptTemplateId
            }
            onValueChange={onSelectedPromptTemplateIdChange}
          >
            <SelectTrigger className="h-9 cyber-input text-xs">
              <SelectValue placeholder={translate("audit:selectPromptTemplate")} />
            </SelectTrigger>
            <SelectContent className="cyber-dialog border-border">
              {promptTemplates.map((pt) => (
                <SelectItem key={pt.id} value={pt.id} className="font-mono text-xs">
                  {pt.name} {pt.is_default && translate("audit:default")}
                </SelectItem>
              ))}
            </SelectContent>
          </Select>
        </div>
      </div>
    </div>
  );
}
