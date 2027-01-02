import { GitBranch, Loader2 } from "lucide-react";
import { useTranslation } from "react-i18next";
import { BranchSelector } from "@/components/ui/branch-selector";
import { Input } from "@/components/ui/input";
import type { Project } from "@/shared/types";
import { isRepositoryProject } from "@/shared/utils/projectUtils";
import type { useZipFile } from "../hooks/useZipFile";
import { ZipUploadCard } from "./ZipUploadCard";

interface SourceConfigSectionProps {
  project: Project;
  branch: string;
  onBranchChange: (value: string) => void;
  branches: string[];
  loadingBranches: boolean;
  diffBase: string;
  onDiffBaseChange: (value: string) => void;
  creating: boolean;
  zipState: ReturnType<typeof useZipFile>;
  canManageSource: boolean;
  onZipUpload: () => void;
  uploading: boolean;
}

/**
 * Source input controls for either a repository project (branch + diff base) or ZIP upload.
 */
export function SourceConfigSection({
  project,
  branch,
  onBranchChange,
  branches,
  loadingBranches,
  diffBase,
  onDiffBaseChange,
  creating,
  zipState,
  canManageSource,
  onZipUpload,
  uploading,
}: SourceConfigSectionProps) {
  const { t: translate } = useTranslation();

  if (!isRepositoryProject(project)) {
    return (
      <ZipUploadCard
        key={project.id}
        zipState={zipState}
        canManageSource={canManageSource}
        onUpload={onZipUpload}
        uploading={uploading}
      />
    );
  }

  return (
    <div className="space-y-2">
      <div className="flex items-center gap-3 p-3 border border-border rounded bg-blue-50 dark:bg-blue-950/20">
        <GitBranch className="w-5 h-5 text-blue-600 dark:text-blue-400" />
        <span className="font-mono text-base text-muted-foreground w-12">
          {translate("common:branch")}
        </span>
        {loadingBranches ? (
          <div className="flex items-center gap-2 flex-1">
            <Loader2 className="w-4 h-4 animate-spin text-blue-600 dark:text-blue-400" />
            <span className="text-sm text-blue-600 dark:text-blue-400 font-mono">
              {translate("common:loading")}
            </span>
          </div>
        ) : (
          <BranchSelector
            value={branch}
            onChange={onBranchChange}
            branches={branches}
            placeholder={translate("common:selectBranch")}
            className="flex-1"
          />
        )}
      </div>
      <div className="flex items-center gap-3 px-3 py-2 border border-dashed border-border rounded bg-muted/40">
        <label
          htmlFor="create-task-diff-base"
          className="font-mono text-xs uppercase font-bold text-muted-foreground whitespace-nowrap"
        >
          {translate("audit:diffBase")}
        </label>
        <Input
          id="create-task-diff-base"
          value={diffBase}
          onChange={(e) => onDiffBaseChange(e.target.value)}
          placeholder={translate("audit:diffBasePlaceholder")}
          disabled={creating}
          className="h-8 flex-1 cyber-input font-mono text-xs"
        />
      </div>
    </div>
  );
}
