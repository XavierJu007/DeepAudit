import { AlertCircle, FileText, GitBranch, Plus, Terminal, Trash2, Upload } from "lucide-react";
import type { Dispatch, RefObject, SetStateAction } from "react";
import { useTranslation } from "react-i18next";

import { Button } from "@/components/ui/button";
import { ChoiceIndicator } from "@/components/ui/ChoiceIndicator";
import { Dialog, DialogContent, DialogHeader, DialogTitle, DialogTrigger } from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Progress } from "@/components/ui/progress";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { Textarea } from "@/components/ui/textarea";
import { REPOSITORY_PLATFORMS } from "@/shared/constants";
import type { CreateProjectForm, RepositoryPlatform } from "@/shared/types";
import { repositoryUrlPlaceholder } from "@/shared/utils/projectUtils";

import { repositoryUrlHintKey, SUPPORTED_LANGUAGE_LABELS } from "./projectHelpers";

interface CreateTechStackFieldProps {
  selectedLanguages: string[];
  onToggle: (lang: string, checked: boolean) => void;
}

function CreateTechStackField({ selectedLanguages, onToggle }: CreateTechStackFieldProps) {
  const { t: translate } = useTranslation();

  return (
    <div className="space-y-2">
      <Label className="font-mono font-bold uppercase text-xs text-muted-foreground">
        {translate("projects:technologyStack")}
      </Label>
      <div className="flex flex-wrap gap-2">
        {SUPPORTED_LANGUAGE_LABELS.map((lang) => (
          <label
            key={lang}
            className={`flex items-center space-x-2 px-3 py-1.5 border cursor-pointer transition-all rounded ${
              selectedLanguages.includes(lang)
                ? "border-primary bg-primary/10 text-primary"
                : "border-border hover:border-border text-muted-foreground"
            }`}
          >
            <ChoiceIndicator
              type="checkbox"
              checked={selectedLanguages.includes(lang)}
              onChange={(e) => onToggle(lang, e.target.checked)}
            />
            <span className="text-xs font-mono font-bold uppercase">{lang}</span>
          </label>
        ))}
      </div>
    </div>
  );
}

interface CreateProjectDialogProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  createTab: "repository" | "upload";
  setCreateTab: (tab: "repository" | "upload") => void;
  createForm: CreateProjectForm;
  setCreateForm: Dispatch<SetStateAction<CreateProjectForm>>;
  createPlatform: RepositoryPlatform;
  selectedFile: File | null;
  setSelectedFile: Dispatch<SetStateAction<File | null>>;
  uploading: boolean;
  uploadProgress: number;
  fileInputRef: RefObject<HTMLInputElement | null>;
  onFileSelect: (event: React.ChangeEvent<HTMLInputElement>) => void;
  onToggleLanguage: (lang: string, checked: boolean) => void;
  onCreateProject: () => void;
  onUploadAndCreate: () => void;
}

export function CreateProjectDialog({
  open,
  onOpenChange,
  createTab,
  setCreateTab,
  createForm,
  setCreateForm,
  createPlatform,
  selectedFile,
  setSelectedFile,
  uploading,
  uploadProgress,
  fileInputRef,
  onFileSelect,
  onToggleLanguage,
  onCreateProject,
  onUploadAndCreate,
}: CreateProjectDialogProps) {
  const { t: translate } = useTranslation();

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogTrigger asChild className="hidden">
        <Button className="cyber-btn-primary">
          <Plus className="w-5 h-5 mr-2" />
          {translate("projects:initializeProject")}
        </Button>
      </DialogTrigger>
      <DialogContent className="!w-[min(90vw,700px)] !max-w-none max-h-[85vh] flex flex-col p-0 gap-0 cyber-dialog border border-border rounded-lg">
        {/* Terminal Header */}
        <div className="flex items-center gap-2 px-4 py-3 cyber-bg-elevated border-b border-border flex-shrink-0">
          <div className="flex items-center gap-1.5">
            <div className="w-3 h-3 rounded-full bg-red-500/80" />
            <div className="w-3 h-3 rounded-full bg-yellow-500/80" />
            <div className="w-3 h-3 rounded-full bg-green-500/80" />
          </div>
          <span className="ml-2 font-mono text-xs text-muted-foreground tracking-wider">
            new_project@shadowlens
          </span>
        </div>

        <DialogHeader className="px-6 pt-4 flex-shrink-0">
          <DialogTitle className="font-mono text-lg uppercase tracking-wider flex items-center gap-2 text-foreground">
            <Terminal className="w-5 h-5 text-primary" />
            {translate("projects:initializeNewProject")}
          </DialogTitle>
        </DialogHeader>

        <Tabs
          value={createTab}
          onValueChange={(value) => setCreateTab(value === "upload" ? "upload" : "repository")}
          className="flex-1 min-h-0 gap-0"
        >
          <div className="shrink-0 px-6 pt-4">
            <TabsList className="flex w-full bg-muted border border-border p-1 h-auto gap-1 rounded">
              <TabsTrigger
                value="repository"
                disabled={uploading}
                className="flex-1 data-[state=active]:bg-primary data-[state=active]:text-primary-foreground font-mono font-bold uppercase py-2 text-muted-foreground transition-all rounded-sm"
              >
                <GitBranch className="w-4 h-4 mr-2" />
                {translate("projects:gitRepository")}
              </TabsTrigger>
              <TabsTrigger
                value="upload"
                className="flex-1 data-[state=active]:bg-primary data-[state=active]:text-primary-foreground font-mono font-bold uppercase py-2 text-muted-foreground transition-all rounded-sm"
              >
                <Upload className="w-4 h-4 mr-2" />
                {translate("projects:uploadSource")}
              </TabsTrigger>
            </TabsList>
          </div>

          <div className="flex-1 min-h-0 overflow-y-auto px-6 py-5">
            <TabsContent value="repository" className="data-[state=active]:flex flex-col gap-5">
              <div className="grid grid-cols-2 gap-5">
                <div className="space-y-1.5">
                  <Label htmlFor="name" className="font-mono font-bold uppercase text-xs text-muted-foreground">
                    {translate("projects:projectName")}
                  </Label>
                  <Input
                    id="name"
                    value={createForm.name}
                    onChange={(e) => setCreateForm({ ...createForm, name: e.target.value })}
                    placeholder={translate("projects:enterProjectName")}
                    className="cyber-input"
                  />
                </div>
                <div className="space-y-1.5">
                  <Label
                    htmlFor="repository_type"
                    className="font-mono font-bold uppercase text-xs text-muted-foreground"
                  >
                    {translate("common:repositoryPlatform")}
                  </Label>
                  <Select
                    value={createPlatform}
                    onValueChange={(value) => {
                      const platform = REPOSITORY_PLATFORMS.find((p) => p.value === value)?.value;
                      if (platform) setCreateForm({ ...createForm, repository_type: platform });
                    }}
                  >
                    <SelectTrigger id="repository_type" className="cyber-input">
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
              </div>

              <div className="space-y-1.5">
                <Label htmlFor="description" className="font-mono font-bold uppercase text-xs text-muted-foreground">
                  {translate("common:description")}
                </Label>
                <Textarea
                  id="description"
                  value={createForm.description}
                  onChange={(e) => setCreateForm({ ...createForm, description: e.target.value })}
                  placeholder={translate("projects:projectDescription")}
                  rows={3}
                  className="cyber-input min-h-[80px]"
                />
              </div>

              <div className="grid grid-cols-2 gap-5">
                <div className="space-y-1.5">
                  <Label htmlFor="repository_url" className="font-mono font-bold uppercase text-xs text-muted-foreground">
                    {translate("projects:repositoryUrl")}
                  </Label>
                  <Input
                    id="repository_url"
                    value={createForm.repository_url}
                    onChange={(e) => setCreateForm({ ...createForm, repository_url: e.target.value })}
                    placeholder={repositoryUrlPlaceholder(createPlatform)}
                    className="cyber-input"
                  />
                  <p className="text-xs text-muted-foreground font-mono">
                    {translate(repositoryUrlHintKey(createPlatform))}
                  </p>
                </div>
                <div className="space-y-1.5">
                  <Label htmlFor="default_branch" className="font-mono font-bold uppercase text-xs text-muted-foreground">
                    {translate("common:defaultBranch")}
                  </Label>
                  <Input
                    id="default_branch"
                    value={createForm.default_branch}
                    onChange={(e) => setCreateForm({ ...createForm, default_branch: e.target.value })}
                    placeholder="main"
                    className="cyber-input"
                  />
                </div>
              </div>

              <CreateTechStackField
                selectedLanguages={createForm.programming_languages}
                onToggle={onToggleLanguage}
              />
            </TabsContent>

            <TabsContent value="upload" className="data-[state=active]:flex flex-col gap-5">
              <div className="space-y-1.5">
                <Label htmlFor="upload-name" className="font-mono font-bold uppercase text-xs text-muted-foreground">
                  {translate("projects:projectName")}
                </Label>
                <Input
                  id="upload-name"
                  value={createForm.name}
                  onChange={(e) => setCreateForm({ ...createForm, name: e.target.value })}
                  placeholder={translate("projects:enterProjectName")}
                  className="cyber-input"
                />
              </div>

              <div className="space-y-1.5">
                <Label htmlFor="upload-description" className="font-mono font-bold uppercase text-xs text-muted-foreground">
                  {translate("common:description")}
                </Label>
                <Textarea
                  id="upload-description"
                  value={createForm.description}
                  onChange={(e) => setCreateForm({ ...createForm, description: e.target.value })}
                  placeholder={translate("projects:projectDescription")}
                  rows={3}
                  className="cyber-input min-h-[80px]"
                />
              </div>

              <CreateTechStackField
                selectedLanguages={createForm.programming_languages}
                onToggle={onToggleLanguage}
              />

              <div className="space-y-4">
                <Label className="font-mono font-bold uppercase text-xs text-muted-foreground">
                  {translate("projects:sourceCode")}
                </Label>

                {!selectedFile ? (
                  <div
                    className="border border-dashed border-border bg-muted/50 rounded p-6 text-center hover:bg-muted hover:border-border transition-colors cursor-pointer group"
                    onClick={() => fileInputRef.current?.click()}
                  >
                    <Upload className="w-10 h-10 text-muted-foreground mx-auto mb-3 group-hover:text-primary transition-colors" />
                    <h3 className="text-base font-bold text-foreground uppercase mb-1">
                      {translate("projects:uploadZipArchive")}
                    </h3>
                    <p className="text-xs font-mono text-muted-foreground mb-3">
                      {translate("projects:maximum500MbFormatZip")}
                    </p>
                    <input
                      ref={fileInputRef}
                      type="file"
                      accept=".zip"
                      onChange={onFileSelect}
                      className="hidden"
                      disabled={uploading}
                    />
                    <Button
                      type="button"
                      variant="outline"
                      className="cyber-btn-outline h-8 text-xs"
                      disabled={uploading || !createForm.name.trim()}
                      onClick={(e) => {
                        e.stopPropagation();
                        fileInputRef.current?.click();
                      }}
                    >
                      <FileText className="w-3 h-3 mr-2" />
                      {translate("common:selectFiles")}
                    </Button>
                  </div>
                ) : (
                  <div className="border border-border bg-muted/50 p-4 flex items-center justify-between rounded">
                    <div className="flex items-center space-x-3 overflow-hidden">
                      <div className="w-10 h-10 bg-muted border border-border rounded flex items-center justify-center flex-shrink-0">
                        <FileText className="w-5 h-5 text-primary" />
                      </div>
                      <div className="min-w-0">
                        <p className="font-mono font-bold text-sm text-foreground truncate">{selectedFile.name}</p>
                        <p className="font-mono text-xs text-muted-foreground">
                          {(selectedFile.size / 1024 / 1024).toFixed(2)} MB
                        </p>
                      </div>
                    </div>
                    <Button
                      variant="ghost"
                      size="icon"
                      onClick={() => setSelectedFile(null)}
                      disabled={uploading}
                      className="hover:bg-rose-500/10 hover:text-rose-600 dark:hover:text-rose-400"
                    >
                      <Trash2 className="w-4 h-4" />
                    </Button>
                  </div>
                )}

                {uploading && (
                  <div className="space-y-1.5">
                    <div className="flex items-center justify-between text-xs font-mono text-muted-foreground">
                      <span>{translate("projects:uploadingAndAnalyzing")}</span>
                      <span className="text-primary">{uploadProgress}%</span>
                    </div>
                    <Progress value={uploadProgress} className="h-2 bg-muted [&>div]:bg-primary" />
                  </div>
                )}

                <div className="bg-amber-500/10 border border-amber-500/30 p-3 rounded">
                  <div className="flex items-start space-x-3">
                    <AlertCircle className="w-4 h-4 text-amber-700 dark:text-amber-400 mt-0.5" />
                    <div className="text-xs font-mono text-amber-800 dark:text-amber-300">
                      <p className="font-bold mb-1 uppercase">{translate("projects:uploadChecklist")}</p>
                      <ul className="space-y-0.5 list-disc list-inside text-amber-700 dark:text-amber-400/90">
                        <li>{translate("projects:includeTheCompleteProjectSource")}</li>
                        <li>{translate("projects:removeDependencyDirectoriesSuchAsNodeModules")}</li>
                        <li>{translate("projects:includeRequiredConfigurationFiles")}</li>
                      </ul>
                    </div>
                  </div>
                </div>
              </div>
            </TabsContent>
          </div>
        </Tabs>

        <div className="sticky bottom-0 shrink-0 border-t border-border px-6 py-4 flex justify-end gap-3 cyber-bg-elevated">
          <Button
            variant="outline"
            onClick={() => onOpenChange(false)}
            disabled={uploading}
            className="cyber-btn-outline"
          >
            {translate("common:cancel")}
          </Button>
          <Button
            onClick={createTab === "upload" ? onUploadAndCreate : onCreateProject}
            disabled={uploading || (createTab === "upload" && !selectedFile)}
            className="cyber-btn-primary"
          >
            {uploading ? translate("projects:uploading") : translate("projects:createProject")}
          </Button>
        </div>
      </DialogContent>
    </Dialog>
  );
}
