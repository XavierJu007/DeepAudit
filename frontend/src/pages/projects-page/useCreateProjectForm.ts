import { useEffect, useRef, useState } from "react";
import { useTranslation } from "react-i18next";
import { toast } from "sonner";

import { validateZipFile } from "@/features/projects/services";
import { api } from "@/shared/config/database";
import type { CreateProjectForm } from "@/shared/types";
import { sanitizeLogData } from "@/shared/utils/logRedaction";
import { defaultRepositoryPlatform } from "@/shared/utils/projectUtils";
import { uploadZipFile } from "@/shared/utils/zipStorage";

import { createEmptyProjectForm } from "./projectHelpers";

export function useCreateProjectForm(onProjectsChanged: () => void) {
  const { t: translate } = useTranslation();
  const [showCreateDialog, setShowCreateDialog] = useState(false);
  const [createTab, setCreateTab] = useState<"repository" | "upload">("repository");
  const [uploadProgress, setUploadProgress] = useState(0);
  const [uploading, setUploading] = useState(false);
  const progressIntervalRef = useRef<ReturnType<typeof setInterval> | null>(null);
  const fileInputRef = useRef<HTMLInputElement>(null);

  const [createForm, setCreateForm] = useState<CreateProjectForm>(createEmptyProjectForm);
  const [selectedFile, setSelectedFile] = useState<File | null>(null);

  const createPlatform =
    createForm.repository_type ?? defaultRepositoryPlatform(createForm.repository_url);

  const clearProgressInterval = () => {
    if (progressIntervalRef.current !== null) {
      clearInterval(progressIntervalRef.current);
      progressIntervalRef.current = null;
    }
  };

  useEffect(() => {
    return () => {
      clearProgressInterval();
    };
  }, []);

  const handleOpenChange = (open: boolean) => {
    if (open) setCreateTab("repository");
    setShowCreateDialog(open);
  };

  const resetCreateForm = () => {
    setCreateForm(createEmptyProjectForm());
    setSelectedFile(null);
    if (fileInputRef.current) {
      fileInputRef.current.value = "";
    }
  };

  const handleToggleCreateLanguage = (lang: string, checked: boolean) => {
    setCreateForm((prev) => ({
      ...prev,
      programming_languages: checked
        ? [...prev.programming_languages, lang]
        : prev.programming_languages.filter((l) => l !== lang),
    }));
  };

  const handleCreateProject = async () => {
    if (!createForm.name.trim()) {
      toast.error(translate("projects:projectNamePrompt"));
      return;
    }

    try {
      await api.createProject({
        ...createForm,
        repository_type: createPlatform,
      });

      import("@/shared/utils/logger").then(({ logger }) => {
        logger.logUserAction("Create project", {
          projectName: createForm.name,
          repositoryType: createPlatform,
          languages: createForm.programming_languages,
        });
      });

      toast.success(translate("projects:projectCreated"));
      setShowCreateDialog(false);
      resetCreateForm();
      onProjectsChanged();
    } catch (error) {
      import("@/shared/utils/errorHandler").then(({ handleError }) => {
        handleError(error, translate("projects:couldNotCreateProject"));
      });
      const errorMessage = error instanceof Error ? error.message : translate("common:unknownError");
      toast.error(translate("projects:projectCreationError", { errorMessage }));
    }
  };

  const handleFileSelect = (event: React.ChangeEvent<HTMLInputElement>) => {
    const file = event.target.files?.[0];
    if (!file) return;

    const validation = validateZipFile(file);
    if (!validation.valid) {
      toast.error(validation.error);
      return;
    }

    setSelectedFile(file);
    event.target.value = "";
  };

  const handleUploadAndCreate = async () => {
    if (!selectedFile) {
      toast.error(translate("projects:selectAZipFileFirst"));
      return;
    }

    if (!createForm.name.trim()) {
      toast.error(translate("projects:enterAProjectNameFirst"));
      return;
    }

    try {
      setUploading(true);
      setUploadProgress(0);

      clearProgressInterval();
      progressIntervalRef.current = setInterval(() => {
        setUploadProgress((prev) => {
          if (prev >= 100) {
            clearProgressInterval();
            return 100;
          }
          return prev + 20;
        });
      }, 100);

      const project = await api.createProject({
        ...createForm,
        source_type: "zip",
        repository_type: "other",
        repository_url: undefined,
      });

      const uploadResult = await uploadZipFile(project.id, selectedFile);
      if (!uploadResult.success) {
        console.error("Could not save ZIP file:", sanitizeLogData(uploadResult.message));
        onProjectsChanged();
        toast.error(translate("projects:zipUploadFailed", { message: uploadResult.message }));
        return;
      }

      clearProgressInterval();
      setUploadProgress(100);

      import("@/shared/utils/logger").then(({ logger }) => {
        logger.logUserAction("Create project from ZIP", {
          projectName: project.name,
          fileName: selectedFile.name,
          fileSize: selectedFile.size,
        });
      });

      setShowCreateDialog(false);
      resetCreateForm();
      onProjectsChanged();

      toast.success(translate("projects:namedProjectCreated", { name: project.name }), {
        description: translate("projects:zipSavedTheProjectIsReadyToAudit"),
        duration: 4000,
      });
    } catch (error: unknown) {
      import("@/shared/utils/errorHandler").then(({ handleError }) => {
        handleError(error, translate("projects:couldNotUploadZip"));
      });
      const errorMessage = error instanceof Error ? error.message : translate("common:unknownError");
      toast.error(translate("projects:uploadFailed", { errorMessage }));
    } finally {
      clearProgressInterval();
      setUploading(false);
      setUploadProgress(0);
    }
  };

  return {
    open: showCreateDialog,
    onOpenChange: handleOpenChange,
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
    handleFileSelect,
    handleToggleCreateLanguage,
    handleCreateProject,
    handleUploadAndCreate,
  };
}
