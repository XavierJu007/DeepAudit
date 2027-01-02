import { useTranslation } from "react-i18next";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import type { CombinedConfig, UpdateConfigFn } from "./helpers";

interface AnalysisParamsTabProps {
  config: CombinedConfig;
  onUpdateConfig: UpdateConfigFn;
}

export function AnalysisParamsTab({ config, onUpdateConfig }: AnalysisParamsTabProps) {
  const { t: translate } = useTranslation();

  return (
    <div className="space-y-6">
      <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
        <div className="space-y-2">
          <Label htmlFor="maxAnalyzeFiles" className="text-xs font-bold text-muted-foreground uppercase">
            {translate("system:maximumFilesToAnalyze")}
          </Label>
          <Input
            id="maxAnalyzeFiles"
            type="number"
            value={config.maxAnalyzeFiles}
            onChange={e => onUpdateConfig("maxAnalyzeFiles", Number(e.target.value))}
            className="h-10 cyber-input"
          />
          <p className="text-xs text-muted-foreground">
            {translate("system:maximumFilesPerTaskSetTo0ForUnlimited")}
          </p>
        </div>
        <div className="space-y-2">
          <Label htmlFor="llmConcurrency" className="text-xs font-bold text-muted-foreground uppercase">
            {translate("system:llmConcurrency")}
          </Label>
          <Input
            id="llmConcurrency"
            type="number"
            value={config.llmConcurrency}
            onChange={e => onUpdateConfig("llmConcurrency", Number(e.target.value))}
            className="h-10 cyber-input"
          />
          <p className="text-xs text-muted-foreground">{translate("system:numberOfSimultaneousLlmRequests")}</p>
        </div>
        <div className="space-y-2">
          <Label htmlFor="llmGapMs" className="text-xs font-bold text-muted-foreground uppercase">
            {translate("system:requestIntervalMs")}
          </Label>
          <Input
            id="llmGapMs"
            type="number"
            value={config.llmGapMs}
            onChange={e => onUpdateConfig("llmGapMs", Number(e.target.value))}
            className="h-10 cyber-input"
          />
          <p className="text-xs text-muted-foreground">{translate("system:delayBetweenRequests")}</p>
        </div>
        <div className="space-y-2">
          <Label htmlFor="output-language" className="text-xs font-bold text-muted-foreground uppercase">
            {translate("system:outputLanguageLabel")}
          </Label>
          <Select value={config.outputLanguage} onValueChange={v => onUpdateConfig("outputLanguage", v)}>
            <SelectTrigger id="output-language" className="h-10 cyber-input">
              <SelectValue />
            </SelectTrigger>
            <SelectContent className="cyber-dialog border-border">
              <SelectItem value="zh-CN" className="font-mono">
                {translate("system:chinese")}
              </SelectItem>
              <SelectItem value="en-US" className="font-mono">
                English (EN)
              </SelectItem>
            </SelectContent>
          </Select>
          <p className="text-xs text-muted-foreground">{translate("system:languageForCodeReviewResults")}</p>
        </div>
      </div>
    </div>
  );
}
