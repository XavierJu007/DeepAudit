import { useRef, useState } from "react";
import { useTranslation } from "react-i18next";
import { toast } from "sonner";

import { validateZipFile } from "@/features/projects/services";
import { api } from "@/shared/config/database";
import type { CreateProjectForm, Project } from "@/shared/types";
import { sanitizeLogData } from "@/shared/utils/logRedaction";
import { getProjectCapabilities } from "@/shared/utils/permissions";
import { getZipFileInfo, uploadZipFile, type ZipFileMeta } from "@/shared/utils/zipStorage";

import { createEmptyProjectForm, parseProgrammingLanguages, type ProjectActor } from "./projectHelpers";

export function useEditProjectDialog(user: ProjectActor, onSaved: () => void) {
  const { t: translate } = useTranslation();
  const [showEditDialog, setShowEditDialog] = useState(false);
  const [projectToEdit, setProjectToEdit] = useState<Project | null>(null);
  const editCaps = getProjectCapabilities(projectToEdit, user);

  const [editForm, setEditForm] = useState<CreateProjectForm>(() => ({
    ...createEmptyProjectForm(),
    repository_type: "github",
  }));

  const [editZipInfo, setEditZipInfo] = useState<ZipFileMeta | null>(null);
  const [editZipFile, setEditZipFile] = useState<File | null>(null);
  const [loadingEditZipInfo, setLoadingEditZipInfo] = useState(false);
  const editZipInputRef = useRef<HTMLInputElement>(null);
  const zipReqIdRef = useRef(0);

  const handleOpenChange = (open: boolean) => {
    setShowEditDialog(open);
    if (!open) {
      zipReqIdRef.current += 1;
      setLoadingEditZipInfo(false);
      setEditZipInfo(null);
    }
  };

  const handleEditClick = async (project: Project) => {
    const reqId = ++zipReqIdRef.current;
    setProjectToEdit(project);
    setEditForm({
      name: project.name,
      description: project.description || "",
      source_type: project.source_type || "repository",
      repository_url: project.repository_url || "",
      repository_type: project.repository_type || "github",
      default_branch: project.default_branch || "main",
      programming_languages: parseProgrammingLanguages(project.programming_languages),
    });
    setEditZipFile(null);
    setEditZipInfo(null);
    setLoadingEditZipInfo(false);
    setShowEditDialog(true);

    if (project.source_type === "zip") {
      setLoadingEditZipInfo(true);
      try {
        const zipInfo = await getZipFileInfo(project.id);
        if (zipReqIdRef.current !== reqId) return;
        setEditZipInfo(zipInfo);
      } catch (error) {
        if (zipReqIdRef.current !== reqId) return;
        console.error("Could not load ZIP details:", sanitizeLogData(error));
      } finally {
        if (zipReqIdRef.current === reqId) {
          setLoadingEditZipInfo(false);
        }
      }
    }
  };

  const handleSaveEdit = async () => {
    if (!projectToEdit || !editCaps.can_edit) return;

    if (!editForm.name.trim()) {
      toast.error(translate("projects:enterAProjectName"));
      return;
    }

    try {
      await api.updateProject(projectToEdit.id, editForm);

      if (editCaps.can_manage_source && editZipFile && editForm.source_type === "zip") {
        const result = await uploadZipFile(projectToEdit.id, editZipFile);
        if (!result.success) {
          toast.error(translate("projects:zipUploadFailed", { message: result.message }));
          onSaved();
          return;
        }
        toast.success(translate("projects:zipUpdated", { original_filename: result.original_filename }));
      }

      toast.success(translate("projects:projectUpdated", { name: editForm.name }));
      handleOpenChange(false);
      setProjectToEdit(null);
      setEditZipFile(null);
      onSaved();
    } catch (error) {
      console.error("Failed to update project:", sanitizeLogData(error));
      toast.error(translate("projects:couldNotUpdateProject"));
    }
  };

  const handleToggleLanguage = (lang: string) => {
    const currentLanguages = editForm.programming_languages || [];
    const newLanguages = currentLanguages.includes(lang)
      ? currentLanguages.filter((l) => l !== lang)
      : [...currentLanguages, lang];

    setEditForm({ ...editForm, programming_languages: newLanguages });
  };

  const handleEditZipSelect = (event: React.ChangeEvent<HTMLInputElement>) => {
    const file = event.target.files?.[0];
    if (!file) return;

    const validation = validateZipFile(file);
    if (!validation.valid) {
      toast.error(validation.error || translate("common:invalidFile"));
      event.target.value = "";
      return;
    }
    setEditZipFile(file);
    toast.success(translate("projects:selectedFile", { name: file.name }));
  };

  return {
    open: showEditDialog,
    onOpenChange: handleOpenChange,
    project: projectToEdit,
    canManageSource: editCaps.can_manage_source,
    editForm,
    setEditForm,
    editZipInfo,
    editZipFile,
    setEditZipFile,
    loadingEditZipInfo,
    editZipInputRef,
    openEditDialog: handleEditClick,
    handleSaveEdit,
    handleToggleLanguage,
    handleEditZipSelect,
  };
}
