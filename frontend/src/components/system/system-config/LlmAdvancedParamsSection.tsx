import { useTranslation } from "react-i18next";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import type { LLMSettings } from "@/shared/api/llmConfig";
import type { CombinedConfig, UpdateConfigFn } from "./helpers";

interface LlmAdvancedParamsSectionProps {
  config: CombinedConfig;
  llmTopP: LLMSettings["llmTopP"];
  invalidTopP: boolean;
  onUpdateConfig: UpdateConfigFn;
}

export function LlmAdvancedParamsSection({
  config,
  llmTopP,
  invalidTopP,
  onUpdateConfig,
}: LlmAdvancedParamsSectionProps) {
  const { t: translate } = useTranslation();

  return (
    <details open className="pt-5 border-t border-border/60">
      <summary className="font-bold uppercase cursor-pointer hover:text-primary text-muted-foreground text-sm">
        {translate("system:advancedParameters")}
      </summary>

      <div className="mt-4 mb-2">
        <span className="text-xs text-muted-foreground uppercase font-semibold">
          {translate("system:llmParameters")}
        </span>
      </div>
      <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
        <div className="space-y-2">
          <Label htmlFor="llmTimeout" className="text-xs text-muted-foreground uppercase">
            {translate("system:requestTimeoutMs")}
          </Label>
          <Input
            id="llmTimeout"
            type="number"
            value={config.llmTimeout}
            onChange={e => onUpdateConfig("llmTimeout", Number(e.target.value))}
            className="h-10 cyber-input"
          />
          <p className="text-xs text-muted-foreground">{translate("system:timeLimitForASingleLlmRequest")}</p>
        </div>
        <div className="space-y-2">
          <Label htmlFor="llmTemperature" className="text-xs text-muted-foreground uppercase">
            {translate("system:temperature02")}
          </Label>
          <Input
            id="llmTemperature"
            type="number"
            step="0.1"
            min="0"
            max="2"
            value={config.llmTemperature}
            onChange={e => onUpdateConfig("llmTemperature", Number(e.target.value))}
            className="h-10 cyber-input"
          />
          <p className="text-xs text-muted-foreground">
            {translate("system:lowerValuesMakeOutputMoreDeterministic")}
          </p>
        </div>
        <div className="space-y-2">
          <Label htmlFor="llmTopP" className="text-xs text-muted-foreground uppercase">
            {translate("system:topP")}
          </Label>
          <Input
            id="llmTopP"
            type="number"
            min="0"
            max="1"
            step="0.05"
            value={llmTopP ?? ""}
            onChange={e => onUpdateConfig("llmTopP", e.target.value === "" ? null : e.target.valueAsNumber)}
            aria-invalid={invalidTopP}
            aria-describedby="llmTopP-help"
            className="h-10 cyber-input"
          />
          <p id="llmTopP-help" className={invalidTopP ? "text-xs text-destructive" : "text-xs text-muted-foreground"}>
            {translate(invalidTopP ? "system:topPRangeError" : "system:topPDefault")}
          </p>
        </div>
      </div>

      <div className="mt-6 mb-2">
        <span className="text-xs text-muted-foreground uppercase font-semibold">
          {translate("system:agentTimeouts")}
        </span>
        <p className="mt-1 text-xs text-muted-foreground">{translate("system:engineTimeouts")}</p>
      </div>
      <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
        <div className="space-y-2">
          <Label htmlFor="llmFirstTokenTimeout" className="text-xs text-muted-foreground uppercase">
            {translate("system:firstTokenTimeoutSeconds")}
          </Label>
          <Input
            id="llmFirstTokenTimeout"
            type="number"
            value={config.llmFirstTokenTimeout}
            onChange={e => onUpdateConfig("llmFirstTokenTimeout", Number(e.target.value))}
            className="h-10 cyber-input"
          />
          <p className="text-xs text-muted-foreground">{translate("system:timeToWaitForTheFirstToken")}</p>
        </div>
        <div className="space-y-2">
          <Label htmlFor="llmStreamTimeout" className="text-xs text-muted-foreground uppercase">
            {translate("system:streamTimeoutSeconds")}
          </Label>
          <Input
            id="llmStreamTimeout"
            type="number"
            value={config.llmStreamTimeout}
            onChange={e => onUpdateConfig("llmStreamTimeout", Number(e.target.value))}
            className="h-10 cyber-input"
          />
          <p className="text-xs text-muted-foreground">{translate("system:maximumTimeBetweenStreamedTokens")}</p>
        </div>
        <div className="space-y-2">
          <Label htmlFor="toolTimeout" className="text-xs text-muted-foreground uppercase">
            {translate("system:toolTimeoutSeconds")}
          </Label>
          <Input
            id="toolTimeout"
            type="number"
            value={config.toolTimeout}
            onChange={e => onUpdateConfig("toolTimeout", Number(e.target.value))}
            className="h-10 cyber-input"
          />
          <p className="text-xs text-muted-foreground">{translate("system:defaultTimeLimitForOneToolInvocation")}</p>
        </div>
        <div className="space-y-2">
          <Label htmlFor="subAgentTimeout" className="text-xs text-muted-foreground uppercase">
            {translate("system:subAgentTimeoutArchitectHunterCriticVerifier")}
          </Label>
          <Input
            id="subAgentTimeout"
            type="number"
            min={0}
            value={config.subAgentTimeout}
            onChange={e => onUpdateConfig("subAgentTimeout", Number(e.target.value))}
            className="h-10 cyber-input"
          />
          <p className="text-xs text-muted-foreground">{translate("system:subAgentSeconds")}</p>
        </div>
        <div className="space-y-2">
          <Label htmlFor="agentTimeout" className="text-xs text-muted-foreground uppercase">
            {translate("system:totalTimeoutSeconds")}
          </Label>
          <Input
            id="agentTimeout"
            type="number"
            min={0}
            value={config.agentTimeout}
            onChange={e => onUpdateConfig("agentTimeout", Number(e.target.value))}
            className="h-10 cyber-input"
          />
          <p className="text-xs text-muted-foreground">{translate("system:maximumDurationOfTheAuditTask")}</p>
        </div>
      </div>
    </details>
  );
}
