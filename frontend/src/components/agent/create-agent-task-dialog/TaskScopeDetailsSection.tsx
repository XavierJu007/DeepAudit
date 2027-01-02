import { useTranslation } from "react-i18next";
import { FolderOpen } from "lucide-react";
import { Button } from "@/components/ui/button";
import { ChoiceIndicator } from "@/components/ui/ChoiceIndicator";
import { Textarea } from "@/components/ui/textarea";
import { AgentMetadataFields } from "@/components/agent/AgentEngineOptions";
import type { Project } from "@/shared/types";

interface TaskScopeDetailsSectionProps {
  initialTargetFile?: string;
  project: Project | undefined;
  name: string;
  onNameChange: (value: string) => void;
  description: string;
  onDescriptionChange: (value: string) => void;
  targets: string;
  onTargetsChange: (value: string) => void;
  patterns: string;
  onPatternsChange: (value: string) => void;
  files: string;
  onFilesChange: (value: string) => void;
  sourceReady: boolean;
  hasReplacement: boolean;
  onOpenFilePicker: () => void;
  autoDualProof: boolean;
  onAutoDualProofChange: (checked: boolean) => void;
  saving: boolean;
}

export function TaskScopeDetailsSection({
  initialTargetFile,
  project,
  name,
  onNameChange,
  description,
  onDescriptionChange,
  targets,
  onTargetsChange,
  patterns,
  onPatternsChange,
  files,
  onFilesChange,
  sourceReady,
  hasReplacement,
  onOpenFilePicker,
  autoDualProof,
  onAutoDualProofChange,
  saving,
}: TaskScopeDetailsSectionProps) {
  const { t: translate } = useTranslation();

  return (
    <details open={Boolean(initialTargetFile)} className="rounded-lg border border-border bg-muted/30 p-3">
      <summary className="cursor-pointer rounded font-mono text-xs font-bold uppercase text-muted-foreground hover:text-foreground">
        {translate("agent:taskDetailsAndAuditScope")}
      </summary>
      <div className="mt-3 space-y-3">
        <AgentMetadataFields
          name={name}
          onNameChange={onNameChange}
          defaultNamePlaceholder={project ? translate("agent:whiteBoxAudit", { name: project.name }) : ""}
          description={description}
          onDescriptionChange={onDescriptionChange}
          targets={targets}
          onTargetsChange={onTargetsChange}
          disabled={saving}
        />
        <label className="block space-y-1 font-mono text-xs text-muted-foreground">
          <span>{translate("agent:exclusionPatternsOnePerLine")}</span>
          <Textarea className="cyber-input font-mono text-xs" value={patterns} onChange={e => onPatternsChange(e.target.value)} rows={3} />
        </label>
        <label className="block space-y-1 font-mono text-xs text-muted-foreground">
          <span>{translate("agent:targetFilesOnePathPerLine")}</span>
          <Textarea
            className="cyber-input font-mono text-xs"
            value={files}
            onChange={e => onFilesChange(e.target.value)}
            placeholder={translate("agent:leaveBlankToAuditTheEntireProject")}
            rows={3}
          />
        </label>
        <Button
          type="button"
          size="sm"
          variant="outline"
          className="cyber-btn-outline font-mono text-xs"
          disabled={!sourceReady || hasReplacement}
          onClick={onOpenFilePicker}
        >
          <FolderOpen className="mr-1.5 h-3.5 w-3.5" />
          {translate("agent:selectProjectFiles")}
        </Button>
        <label className="flex cursor-pointer items-start gap-2.5 border-t border-border/60 pt-3 text-xs text-muted-foreground">
          <ChoiceIndicator
            type="checkbox"
            checked={autoDualProof}
            disabled={saving}
            onChange={e => onAutoDualProofChange(e.target.checked)}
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
  );
}
