import { ChevronRight, FolderOpen, Settings2 } from "lucide-react";
import type { Dispatch, SetStateAction } from "react";
import { useTranslation } from "react-i18next";
import { AgentMetadataFields } from "@/components/agent/AgentEngineOptions";
import type { AuditMode } from "@/components/agent/AgentModeSelector";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Collapsible, CollapsibleContent, CollapsibleTrigger } from "@/components/ui/collapsible";
import { Input } from "@/components/ui/input";
import { DEFAULT_EXCLUDES, QUICK_EXCLUDE_PATTERNS } from "./constants";

interface AdvancedOptionsSectionProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  auditMode: AuditMode;
  selectedProjectName: string;
  taskName: string;
  onTaskNameChange: (value: string) => void;
  taskDescription: string;
  onTaskDescriptionChange: (value: string) => void;
  targetVulnerabilities: string;
  onTargetVulnerabilitiesChange: (value: string) => void;
  maxCostUsd: string;
  onMaxCostUsdChange: (value: string) => void;
  excludePatterns: string[];
  onExcludePatternsChange: Dispatch<SetStateAction<string[]>>;
  selectedFiles: string[] | undefined;
  onResetFiles: () => void;
  onOpenFileSelection: () => void;
  canSelectFiles: boolean;
  disabled: boolean;
}

/**
 * Collapsible advanced settings: Agent metadata, cost cap, exclude patterns, and file scope.
 */
export function AdvancedOptionsSection({
  open,
  onOpenChange,
  auditMode,
  selectedProjectName,
  taskName,
  onTaskNameChange,
  taskDescription,
  onTaskDescriptionChange,
  targetVulnerabilities,
  onTargetVulnerabilitiesChange,
  maxCostUsd,
  onMaxCostUsdChange,
  excludePatterns,
  onExcludePatternsChange,
  selectedFiles,
  onResetFiles,
  onOpenFileSelection,
  canSelectFiles,
  disabled,
}: AdvancedOptionsSectionProps) {
  const { t: translate } = useTranslation();

  return (
    <Collapsible open={open} onOpenChange={onOpenChange}>
      <CollapsibleTrigger className="flex items-center gap-2 text-xs font-mono text-muted-foreground hover:text-foreground transition-colors">
        <ChevronRight className={`w-4 h-4 transition-transform ${open ? "rotate-90" : ""}`} />
        <Settings2 className="w-4 h-4" />
        <span className="uppercase font-bold">{translate("audit:advancedOptions")}</span>
      </CollapsibleTrigger>
      <CollapsibleContent className="mt-3 space-y-3">
        {auditMode === "agent" && (
          <div className="p-3 border border-dashed border-border rounded bg-muted/50 space-y-3">
            <AgentMetadataFields
              name={taskName}
              onNameChange={onTaskNameChange}
              defaultNamePlaceholder={
                selectedProjectName
                  ? translate("agent:whiteBoxAudit", { name: selectedProjectName })
                  : ""
              }
              description={taskDescription}
              onDescriptionChange={onTaskDescriptionChange}
              targets={targetVulnerabilities}
              onTargetsChange={onTargetVulnerabilitiesChange}
              disabled={disabled}
            />
            <label className="block space-y-1 font-mono text-xs text-muted-foreground">
              <span>{translate("audit:maxCostUsd")}</span>
              <Input
                type="number"
                min="0"
                step="0.01"
                value={maxCostUsd}
                onChange={(e) => onMaxCostUsdChange(e.target.value)}
                placeholder={translate("audit:maxCostUsdPlaceholder")}
                disabled={disabled}
                className="h-9 cyber-input font-mono text-sm"
              />
            </label>
          </div>
        )}

        <div className="p-3 border border-dashed border-border rounded bg-muted/50 space-y-3">
          <div className="flex items-center justify-between">
            <span className="font-mono text-xs uppercase font-bold text-muted-foreground">
              {translate("audit:exclusionPatterns")}
            </span>
            <button
              type="button"
              onClick={() => onExcludePatternsChange(DEFAULT_EXCLUDES)}
              className="text-xs font-mono text-primary hover:text-primary/80"
            >
              {translate("audit:restoreDefaults")}
            </button>
          </div>

          <div className="flex flex-wrap gap-1.5">
            {excludePatterns.map((p) => (
              <Badge
                key={p}
                className="bg-muted text-foreground border-0 font-mono text-xs cursor-pointer hover:bg-rose-100 dark:hover:bg-rose-900/50 hover:text-rose-600 dark:hover:text-rose-400"
                onClick={() =>
                  onExcludePatternsChange((prev) => prev.filter((x) => x !== p))
                }
              >
                {p} ×
              </Badge>
            ))}
            {excludePatterns.length === 0 && (
              <span className="text-xs text-muted-foreground font-mono">
                {translate("audit:noExclusionPatterns")}
              </span>
            )}
          </div>

          <div className="flex flex-wrap gap-1">
            <span className="text-xs text-muted-foreground font-mono mr-1">
              {translate("audit:quickAdd")}
            </span>
            {QUICK_EXCLUDE_PATTERNS.map((pattern) => (
              <button
                key={pattern}
                type="button"
                disabled={excludePatterns.includes(pattern)}
                onClick={() => {
                  if (!excludePatterns.includes(pattern)) {
                    onExcludePatternsChange((prev) => [...prev, pattern]);
                  }
                }}
                className="text-xs font-mono px-1.5 py-0.5 border border-border bg-muted hover:bg-muted text-muted-foreground hover:text-foreground disabled:opacity-40 disabled:cursor-not-allowed rounded"
              >
                +{pattern}
              </button>
            ))}
          </div>

          <Input
            placeholder={translate("audit:enterACustomExclusionPatternAndPressEnter")}
            className="h-8 cyber-input text-sm"
            onKeyDown={(e) => {
              if (e.key === "Enter" && e.currentTarget.value) {
                const val = e.currentTarget.value.trim();
                if (val && !excludePatterns.includes(val)) {
                  onExcludePatternsChange((prev) => [...prev, val]);
                }
                e.currentTarget.value = "";
              }
            }}
          />
        </div>

        <div className="flex items-center justify-between p-3 border border-dashed border-border rounded bg-muted/50">
          <div>
            <p className="font-mono text-xs uppercase font-bold text-muted-foreground">
              {translate("audit:scanScope")}
            </p>
            <p className="text-sm font-bold text-foreground mt-1">
              {selectedFiles
                ? translate("audit:filesSelected", { length: selectedFiles.length })
                : translate("audit:allFiles")}
            </p>
          </div>
          <div className="flex gap-2">
            {selectedFiles && canSelectFiles && (
              <Button
                size="sm"
                variant="ghost"
                onClick={onResetFiles}
                className="h-8 text-xs text-rose-600 dark:text-rose-400 hover:bg-rose-100 dark:hover:bg-rose-900/30 hover:text-rose-700 dark:hover:text-rose-300"
              >
                {translate("common:reset")}
              </Button>
            )}
            <Button
              size="sm"
              variant="outline"
              onClick={onOpenFileSelection}
              disabled={!canSelectFiles}
              className="h-8 text-xs cyber-btn-outline font-mono font-bold disabled:opacity-50"
            >
              <FolderOpen className="w-3 h-3 mr-1" />
              {translate("common:selectFiles")}
            </Button>
          </div>
        </div>
      </CollapsibleContent>
    </Collapsible>
  );
}
