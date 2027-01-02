import { AlertCircle, CheckCircle, Edit, FileText, GitBranch, Upload } from "lucide-react";
import type { Dispatch, RefObject, SetStateAction } from "react";
import { useTranslation } from "react-i18next";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Dialog, DialogContent, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Textarea } from "@/components/ui/textarea";
import { uiLocale } from "@/i18n";
import { REPOSITORY_PLATFORMS } from "@/shared/constants";
import type { CreateProjectForm, Project } from "@/shared/types";
import { repositoryUrlPlaceholder, withRepositoryUrl } from "@/shared/utils/projectUtils";
import type { ZipFileMeta } from "@/shared/utils/zipStorage";

import { repositoryUrlHintKey, SUPPORTED_LANGUAGE_LABELS } from "./projectHelpers";

interface EditProjectDialogProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  project: Project | null;
  canManageSource: boolean;
  editForm: CreateProjectForm;
  setEditForm: Dispatch<SetStateAction<CreateProjectForm>>;
  editZipInfo: ZipFileMeta | null;
  editZipFile: File | null;
  setEditZipFile: Dispatch<SetStateAction<File | null>>;
  loadingEditZipInfo: boolean;
  editZipInputRef: RefObject<HTMLInputElement | null>;
  onEditZipSelect: (event: React.ChangeEvent<HTMLInputElement>) => void;
  onToggleLanguage: (lang: string) => void;
  onSave: () => void;
}

export function EditProjectDialog({
  open,
  onOpenChange,
  project,
  canManageSource,
  editForm,
  setEditForm,
  editZipInfo,
  editZipFile,
  setEditZipFile,
  loadingEditZipInfo,
  editZipInputRef,
  onEditZipSelect,
  onToggleLanguage,
  onSave,
}: EditProjectDialogProps) {
  const { t: translate } = useTranslation();

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="!w-[min(90vw,700px)] !max-w-none max-h-[85vh] flex flex-col p-0 gap-0 cyber-dialog border border-border rounded-lg">
        {/* Terminal Header */}
        <div className="flex items-center gap-2 px-4 py-3 cyber-bg-elevated border-b border-border flex-shrink-0">
          <div className="flex items-center gap-1.5">
            <div className="w-3 h-3 rounded-full bg-red-500/80" />
            <div className="w-3 h-3 rounded-full bg-yellow-500/80" />
            <div className="w-3 h-3 rounded-full bg-green-500/80" />
          </div>
          <span className="ml-2 font-mono text-xs text-muted-foreground tracking-wider">
            edit_project@shadowlens
          </span>
        </div>

        <DialogHeader className="px-6 pt-4 flex-shrink-0">
          <DialogTitle className="font-mono text-lg uppercase tracking-wider flex items-center gap-2 text-foreground">
            <Edit className="w-5 h-5 text-primary" />
            {translate("projects:editProjectSettings")}
            {project && (
              <Badge
                className={`ml-2 ${
                  editForm.source_type === "repository" ? "cyber-badge-info" : "cyber-badge-warning"
                }`}
              >
                {editForm.source_type === "repository"
                  ? translate("common:remoteRepository")
                  : translate("common:zipUpload")}
              </Badge>
            )}
          </DialogTitle>
        </DialogHeader>

        <div className="flex-1 min-h-0 overflow-y-auto p-6 space-y-6">
          {/* 基本信息 */}
          <div className="space-y-4">
            <h3 className="font-mono font-bold uppercase text-sm text-muted-foreground border-b border-border pb-2">
              {translate("common:profileDetails")}
            </h3>
            <div>
              <Label htmlFor="edit-name" className="font-mono font-bold uppercase text-xs text-muted-foreground">
                {translate("projects:projectName")}
              </Label>
              <Input
                id="edit-name"
                value={editForm.name}
                onChange={(e) => setEditForm({ ...editForm, name: e.target.value })}
                className="cyber-input mt-1"
              />
            </div>
            <div>
              <Label
                htmlFor="edit-description"
                className="font-mono font-bold uppercase text-xs text-muted-foreground"
              >
                {translate("common:description")}
              </Label>
              <Textarea
                id="edit-description"
                value={editForm.description}
                onChange={(e) => setEditForm({ ...editForm, description: e.target.value })}
                rows={3}
                className="cyber-input mt-1"
              />
            </div>
          </div>

          {/* 仓库信息 - 仅远程仓库类型显示 */}
          {editForm.source_type === "repository" && (
            <div className="space-y-4">
              <h3 className="font-mono font-bold uppercase text-sm text-muted-foreground border-b border-border pb-2 flex items-center gap-2">
                <GitBranch className="w-4 h-4" />
                {translate("projects:repositoryDetails")}
              </h3>

              <div>
                <Label htmlFor="edit-repo-url" className="font-mono font-bold uppercase text-xs text-muted-foreground">
                  {translate("projects:repositoryUrl")}
                </Label>
                <Input
                  id="edit-repo-url"
                  value={editForm.repository_url}
                  onChange={(e) => setEditForm(withRepositoryUrl(editForm, e.target.value))}
                  placeholder={repositoryUrlPlaceholder(editForm.repository_type)}
                  className="cyber-input mt-1"
                />
                <p className="text-xs text-muted-foreground font-mono mt-1">
                  {translate(repositoryUrlHintKey(editForm.repository_type))}
                </p>
              </div>

              <div className="grid grid-cols-2 gap-4">
                <div>
                  <Label htmlFor="edit-repo-type" className="font-mono font-bold uppercase text-xs text-muted-foreground">
                    {translate("common:repositoryPlatform")}
                  </Label>
                  <Select
                    value={editForm.repository_type}
                    onValueChange={(value) => {
                      const platform = REPOSITORY_PLATFORMS.find((p) => p.value === value)?.value;
                      if (platform) setEditForm({ ...editForm, repository_type: platform });
                    }}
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
                    htmlFor="edit-default-branch"
                    className="font-mono font-bold uppercase text-xs text-muted-foreground"
                  >
                    {translate("common:defaultBranch")}
                  </Label>
                  <Input
                    id="edit-default-branch"
                    value={editForm.default_branch}
                    onChange={(e) => setEditForm({ ...editForm, default_branch: e.target.value })}
                    placeholder="main"
                    className="cyber-input mt-1"
                  />
                </div>
              </div>
            </div>
          )}

          {/* ZIP项目文件管理 */}
          {editForm.source_type === "zip" && canManageSource && (
            <div className="space-y-4">
              <h3 className="font-mono font-bold uppercase text-sm text-muted-foreground border-b border-border pb-2 flex items-center gap-2">
                <Upload className="w-4 h-4" />
                {translate("projects:manageZipFile")}
              </h3>

              {loadingEditZipInfo ? (
                <div className="flex items-center space-x-3 p-4 bg-sky-500/10 border border-sky-500/30 rounded">
                  <div className="loading-spinner w-5 h-5" />
                  <p className="text-sm text-sky-700 dark:text-sky-400 font-bold font-mono">
                    {translate("projects:loadingZipDetails")}
                  </p>
                </div>
              ) : editZipInfo?.has_file ? (
                <div className="bg-emerald-500/10 border border-emerald-500/30 p-4 rounded">
                  <div className="flex items-start space-x-3">
                    <FileText className="w-5 h-5 text-emerald-700 dark:text-emerald-400 mt-0.5" />
                    <div className="flex-1 text-sm font-mono">
                      <p className="font-bold text-emerald-800 dark:text-emerald-300 mb-1 uppercase">
                        {translate("projects:storedZipFile")}
                      </p>
                      <p className="text-emerald-700 dark:text-emerald-400/90 text-xs">
                        {translate("projects:filename")} {editZipInfo.original_filename}
                        {editZipInfo.file_size && (
                          <>
                            {" "}
                            (
                            {editZipInfo.file_size >= 1024 * 1024
                              ? `${(editZipInfo.file_size / 1024 / 1024).toFixed(2)} MB`
                              : `${(editZipInfo.file_size / 1024).toFixed(2)} KB`}
                            )
                          </>
                        )}
                      </p>
                      {editZipInfo.uploaded_at && (
                        <p className="text-emerald-700 dark:text-emerald-400/90 text-xs mt-0.5">
                          {translate("projects:uploaded")} {new Date(editZipInfo.uploaded_at).toLocaleString(uiLocale())}
                        </p>
                      )}
                    </div>
                  </div>
                </div>
              ) : (
                <div className="bg-amber-500/10 border border-amber-500/30 p-4 rounded">
                  <div className="flex items-start space-x-3">
                    <AlertCircle className="w-5 h-5 text-amber-700 dark:text-amber-400 mt-0.5" />
                    <div className="text-sm font-mono">
                      <p className="font-bold text-amber-800 dark:text-amber-300 mb-1 uppercase">
                        {translate("projects:noZipFileYet")}
                      </p>
                      <p className="text-amber-700 dark:text-amber-400/90 text-xs">
                        {translate("projects:uploadAZipFileToAuditThisProject")}
                      </p>
                    </div>
                  </div>
                </div>
              )}

              {/* 上传新文件 */}
              <div className="space-y-2">
                <Label className="font-mono font-bold uppercase text-xs text-muted-foreground">
                  {editZipInfo?.has_file ? translate("projects:updateZip") : translate("projects:uploadZip")}
                </Label>
                <input
                  ref={editZipInputRef}
                  type="file"
                  accept=".zip"
                  className="hidden"
                  onChange={onEditZipSelect}
                />

                {editZipFile ? (
                  <div className="flex items-center justify-between p-3 bg-sky-500/10 border border-sky-500/30 rounded">
                    <div className="flex items-center space-x-2">
                      <FileText className="w-4 h-4 text-sky-700 dark:text-sky-400" />
                      <span className="text-sm font-mono font-bold text-sky-800 dark:text-sky-300">
                        {editZipFile.name}
                      </span>
                      <span className="text-xs text-muted-foreground">
                        ({(editZipFile.size / 1024 / 1024).toFixed(2)} MB)
                      </span>
                    </div>
                    <Button
                      size="sm"
                      variant="outline"
                      onClick={() => setEditZipFile(null)}
                      className="cyber-btn-ghost h-7 text-xs"
                    >
                      {translate("common:cancel")}
                    </Button>
                  </div>
                ) : (
                  <Button
                    variant="outline"
                    onClick={() => editZipInputRef.current?.click()}
                    className="cyber-btn-outline w-full"
                  >
                    <Upload className="w-4 h-4 mr-2" />
                    {editZipInfo?.has_file
                      ? translate("projects:selectReplacementFile")
                      : translate("projects:selectZipFile")}
                  </Button>
                )}
              </div>
            </div>
          )}

          {/* 技术栈 */}
          <div className="space-y-4">
            <h3 className="font-mono font-bold uppercase text-sm text-muted-foreground border-b border-border pb-2">
              {translate("projects:technologyStack")}
            </h3>
            <div className="grid grid-cols-2 sm:grid-cols-3 gap-3">
              {SUPPORTED_LANGUAGE_LABELS.map((lang) => (
                <div
                  key={lang}
                  className={`flex items-center space-x-2 p-2 border cursor-pointer transition-all rounded ${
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
                  <span className="text-sm font-mono font-bold uppercase">{lang}</span>
                </div>
              ))}
            </div>
          </div>
        </div>

        <div className="flex-shrink-0 flex justify-end gap-3 px-6 py-4 bg-muted border-t border-border">
          <Button variant="outline" onClick={() => onOpenChange(false)} className="cyber-btn-outline">
            {translate("common:cancel")}
          </Button>
          <Button onClick={onSave} className="cyber-btn-primary">
            {translate("projects:saveChanges")}
          </Button>
        </div>
      </DialogContent>
    </Dialog>
  );
}
