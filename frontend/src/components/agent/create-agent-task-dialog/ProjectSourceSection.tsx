import { useTranslation } from "react-i18next";
import { GitBranch, Loader2 } from "lucide-react";
import { toast } from "sonner";
import { FileUploadField } from "@/components/ui/FileUploadField";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { BranchSelector } from "@/components/ui/branch-selector";
import { validateZipFile } from "@/features/projects/services/repoZipScan";
import type { ZipFileMeta } from "@/shared/utils/zipStorage";
import type { Project } from "@/shared/types";

interface ProjectSourceSectionProps {
  projects: Project[];
  project: Project | undefined;
  projectId: string;
  onProjectIdChange: (value: string) => void;
  loading: boolean;
  saving: boolean;
  repo: boolean;
  branch: string;
  branches: string[];
  loadingBranches: boolean;
  onBranchChange: (value: string) => void;
  archive: ZipFileMeta | null;
  canManageSource: boolean;
  replacement: File | null;
  onReplacementChange: (file: File | null) => void;
  onResetFiles: () => void;
}

export function ProjectSourceSection({
  projects,
  project,
  projectId,
  onProjectIdChange,
  loading,
  saving,
  repo,
  branch,
  branches,
  loadingBranches,
  onBranchChange,
  archive,
  canManageSource,
  replacement,
  onReplacementChange,
  onResetFiles,
}: ProjectSourceSectionProps) {
  const { t: translate } = useTranslation();

  return (
    <>
      <div className="space-y-1.5">
        <Label htmlFor="agent-project-select" className="block font-mono text-xs font-bold uppercase text-muted-foreground">
          {translate("common:project")}
        </Label>
        <Select value={projectId} onValueChange={onProjectIdChange} disabled={loading || saving || !projects.length}>
          <SelectTrigger id="agent-project-select" aria-label={translate("common:project")} className="h-10 cyber-input font-mono text-sm">
            <SelectValue placeholder={translate(loading ? "agent:loadingProjects" : projects.length ? "common:selectProject" : "projects:noScannableProjects")} />
          </SelectTrigger>
          <SelectContent className="cyber-dialog border-border max-h-72">
            {projects.map(item => (
              <SelectItem key={item.id} value={item.id} className="font-mono text-sm py-1.5">
                {item.name}
              </SelectItem>
            ))}
          </SelectContent>
        </Select>
      </div>

      {repo && (
        <div className="flex items-center gap-3 rounded-lg border border-border bg-blue-50 p-3 text-sm dark:bg-blue-950/20">
          <GitBranch className="h-4 w-4 shrink-0 text-blue-600 dark:text-blue-400" />
          <span className="font-mono text-sm text-muted-foreground">{translate("common:branch")}</span>
          {loadingBranches ? (
            <Loader2 className="h-4 w-4 motion-safe:animate-spin text-blue-600 dark:text-blue-400" />
          ) : (
            <BranchSelector
              className="flex-1"
              value={branch}
              branches={branches}
              onChange={value => {
                onBranchChange(value);
                onResetFiles();
              }}
            />
          )}
        </div>
      )}

      {project && !repo && (
        <div className="space-y-2 rounded-lg border border-border bg-muted/40 p-3">
          {archive?.has_file && (
            <p className="font-mono text-sm text-foreground">
              {translate("agent:currentProjectZip")} <span className="text-emerald-600 dark:text-emerald-400">{archive.original_filename}</span>
            </p>
          )}
          {canManageSource ? (
            <div className="space-y-1.5 font-mono text-xs text-muted-foreground">
              <Label htmlFor="agent-project-zip" className="block font-mono text-xs font-normal text-muted-foreground">
                {archive?.has_file ? translate("agent:replaceProjectZipOptional") : translate("agent:projectZip")}
              </Label>
              <FileUploadField
                id="agent-project-zip"
                accept=".zip"
                file={replacement}
                placeholder={translate("common:dropFileOrClick")}
                disabled={saving}
                onFileChange={(file, input) => {
                  if (!file) {
                    onReplacementChange(null);
                    return;
                  }
                  const validation = validateZipFile(file);
                  if (!validation.valid) {
                    toast.error(validation.error);
                    input.value = "";
                    onReplacementChange(null);
                    return;
                  }
                  onResetFiles();
                  onReplacementChange(file);
                }}
              />
            </div>
          ) : (
            <p className="text-sm text-muted-foreground">
              {translate(!archive ? "projects:checkingZipFile" : archive.has_file ? "projects:zipReadOnly" : "projects:zipUnavailable")}
            </p>
          )}
        </div>
      )}
    </>
  );
}
