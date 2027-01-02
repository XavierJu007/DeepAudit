import { useTranslation } from "react-i18next";
import { CheckCircle, Edit, GitBranch, Upload } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import { Textarea } from "@/components/ui/textarea";
import { REPOSITORY_PLATFORMS } from "@/shared/constants";
import type { CreateProjectForm, RepositoryPlatform } from "@/shared/types";
import { repositoryUrlPlaceholder, withRepositoryUrl } from "@/shared/utils/projectUtils";
import { SUPPORTED_LANGUAGE_LABELS } from "../hooks/projectDetailUtils";
import { TestProfilesSection } from "./TestProfilesSection";

export interface ProjectDetailSettingsTabProps {
  projectId: string;
  editForm: CreateProjectForm;
  onEditFormChange: (next: CreateProjectForm) => void;
  onToggleLanguage: (lang: string) => void;
  onSaveSettings: () => void;
}

export function ProjectDetailSettingsTab({
  projectId,
  editForm,
  onEditFormChange,
  onToggleLanguage,
  onSaveSettings,
}: ProjectDetailSettingsTabProps) {
  const { t: translate } = useTranslation();

  return (
    <div className="max-w-3xl space-y-6">
      <div className="flex items-center gap-2 pb-3 border-b border-border/60">
        <Edit className="w-4 h-4 text-primary shrink-0" />
        <h3 className="text-sm font-semibold tracking-tight text-foreground">
          {translate("projects:editProjectSettings")}
        </h3>
      </div>

      <div className="flex flex-col gap-6">
        {/* 基本信息 */}
        <div className="space-y-4">
          <div>
            <Label
              htmlFor="edit-name"
              className="font-mono font-bold uppercase text-xs text-muted-foreground"
            >
              {translate("projects:projectName")}
            </Label>
            <Input
              id="edit-name"
              value={editForm.name}
              onChange={(e) => onEditFormChange({ ...editForm, name: e.target.value })}
              placeholder={translate("projects:enterProjectName")}
              className="cyber-input mt-1"
            />
          </div>

          <div>
            <Label
              htmlFor="edit-description"
              className="font-mono font-bold uppercase text-xs text-muted-foreground"
            >
              {translate("common:projectDescription")}
            </Label>
            <Textarea
              id="edit-description"
              value={editForm.description}
              onChange={(e) => onEditFormChange({ ...editForm, description: e.target.value })}
              placeholder={translate("projects:enterProjectDescription")}
              rows={3}
              className="cyber-input mt-1 min-h-[80px]"
            />
          </div>
        </div>

        {/* 仓库信息 - 仅远程仓库类型显示 */}
        {editForm.source_type === "repository" && (
          <div className="space-y-4 border-t border-border pt-4">
            <h3 className="font-mono font-bold uppercase text-sm text-muted-foreground flex items-center gap-2">
              <GitBranch className="w-4 h-4" />
              {translate("projects:repositoryDetails")}
            </h3>

            <div>
              <Label
                htmlFor="edit-repo-url"
                className="font-mono font-bold uppercase text-xs text-muted-foreground"
              >
                {translate("projects:repositoryUrl")}
              </Label>
              <Input
                id="edit-repo-url"
                value={editForm.repository_url}
                onChange={(e) => onEditFormChange(withRepositoryUrl(editForm, e.target.value))}
                placeholder={repositoryUrlPlaceholder(editForm.repository_type)}
                className="cyber-input mt-1"
              />
            </div>

            <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
              <div>
                <Label
                  htmlFor="edit-repo-type"
                  className="font-mono font-bold uppercase text-xs text-muted-foreground"
                >
                  {translate("common:repositoryPlatform")}
                </Label>
                <Select
                  value={editForm.repository_type}
                  onValueChange={(value) =>
                    onEditFormChange({
                      ...editForm,
                      repository_type: value as RepositoryPlatform,
                    })
                  }
                >
                  <SelectTrigger id="edit-repo-type" className="cyber-input mt-1">
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent className="cyber-dialog border-border">
                    {REPOSITORY_PLATFORMS.map((platform) => (
                      <SelectItem key={platform.value} value={platform.value}>
                        {platform.label}
                      </SelectItem>
                    ))}
                  </SelectContent>
                </Select>
              </div>

              <div>
                <Label
                  htmlFor="edit-branch"
                  className="font-mono font-bold uppercase text-xs text-muted-foreground"
                >
                  {translate("common:defaultBranch")}
                </Label>
                <Input
                  id="edit-branch"
                  value={editForm.default_branch}
                  onChange={(e) =>
                    onEditFormChange({ ...editForm, default_branch: e.target.value })
                  }
                  placeholder="main"
                  className="cyber-input mt-1"
                />
              </div>
            </div>
          </div>
        )}

        {/* ZIP项目提示 */}
        {editForm.source_type === "zip" && (
          <div className="border-t border-border/60 pt-4">
            <div className="border-l-2 border-amber-500/70 bg-amber-500/5 px-4 py-3">
              <div className="flex items-start space-x-3">
                <Upload className="w-4 h-4 text-amber-700 dark:text-amber-400 mt-0.5 shrink-0" />
                <div className="text-sm font-mono">
                  <p className="font-semibold text-amber-800 dark:text-amber-300 mb-1 uppercase">
                    {translate("projects:zipProject")}
                  </p>
                  <p className="text-amber-700 dark:text-amber-400/90 text-xs">
                    {translate("projects:thisProjectWasCreatedFromAZipFileUpload")}
                  </p>
                </div>
              </div>
            </div>
          </div>
        )}

        {/* 编程语言 */}
        <div className="space-y-4 border-t border-border pt-4">
          <h3 className="font-mono font-bold uppercase text-sm text-muted-foreground">
            {translate("common:programmingLanguage")}
          </h3>
          <div className="grid grid-cols-2 sm:grid-cols-3 gap-3">
            {SUPPORTED_LANGUAGE_LABELS.map((lang) => (
              <div
                key={lang}
                className={`flex items-center space-x-2 p-3 border cursor-pointer transition-all rounded ${
                  editForm.programming_languages?.includes(lang)
                    ? "border-primary bg-primary/10 text-primary"
                    : "border-border hover:border-border text-muted-foreground"
                }`}
                onClick={() => onToggleLanguage(lang)}
              >
                <div
                  className={`w-4 h-4 border-2 rounded-sm flex items-center justify-center ${
                    editForm.programming_languages?.includes(lang)
                      ? "bg-primary border-primary"
                      : "border-border"
                  }`}
                >
                  {editForm.programming_languages?.includes(lang) && (
                    <CheckCircle className="w-3 h-3 text-foreground" />
                  )}
                </div>
                <span className="text-sm font-bold font-mono">{lang}</span>
              </div>
            ))}
          </div>
        </div>

        <div className="flex justify-end space-x-3 pt-6 border-t border-border">
          <Button onClick={onSaveSettings} className="cyber-btn-primary">
            <Edit className="w-4 h-4 mr-2" />
            {translate("common:saveChanges")}
          </Button>
        </div>
      </div>

      <TestProfilesSection key={projectId} projectId={projectId} />
    </div>
  );
}
