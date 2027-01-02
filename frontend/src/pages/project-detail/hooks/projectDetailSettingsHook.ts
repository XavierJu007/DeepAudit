import { useCallback, useEffect, useState } from "react";
import { useTranslation } from "react-i18next";
import { toast } from "sonner";
import { api } from "@/shared/config/database";
import type { CreateProjectForm, Project } from "@/shared/types";
import { parseProgrammingLanguages } from "./projectDetailUtils";

const DEFAULT_EDIT_FORM: CreateProjectForm = {
  name: "",
  description: "",
  source_type: "repository",
  repository_url: "",
  repository_type: "github",
  default_branch: "main",
  programming_languages: [],
};

interface UseProjectDetailSettingsParams {
  id: string | undefined;
  project: Project | null;
  canEdit: boolean;
  activeTab: string;
  setActiveTab: (tab: string) => void;
  onProjectUpdated: () => Promise<void>;
}

export function useProjectDetailSettings({
  id,
  project,
  canEdit,
  activeTab,
  setActiveTab,
  onProjectUpdated,
}: UseProjectDetailSettingsParams) {
  const { t: translate } = useTranslation();
  const [editForm, setEditForm] = useState<CreateProjectForm>(DEFAULT_EDIT_FORM);

  useEffect(() => {
    if (activeTab === "settings" && !canEdit) {
      setActiveTab("overview");
    }
  }, [activeTab, canEdit, setActiveTab]);

  useEffect(() => {
    setEditForm(DEFAULT_EDIT_FORM);
  }, [id]);

  const handleOpenSettings = useCallback(() => {
    if (!project) return;

    setEditForm({
      name: project.name,
      description: project.description || "",
      source_type: project.source_type || "repository",
      repository_url: project.repository_url || "",
      repository_type: project.repository_type || "github",
      default_branch: project.default_branch || "main",
      programming_languages: parseProgrammingLanguages(project.programming_languages),
    });

    setActiveTab("settings");
  }, [project, setActiveTab]);

  const handleSaveSettings = useCallback(async () => {
    if (!id || !canEdit) return;

    if (!editForm.name.trim()) {
      toast.error(translate("projects:enterAProjectName"));
      return;
    }

    try {
      await api.updateProject(id, editForm);
      toast.success(translate("projects:projectDetailsSaved"));
      void onProjectUpdated();
    } catch (error) {
      console.error("Failed to update project:", error);
      toast.error(translate("projects:couldNotSave"));
    }
  }, [id, canEdit, editForm, translate, onProjectUpdated]);

  const handleToggleLanguage = useCallback((lang: string) => {
    setEditForm((prev) => {
      const currentLanguages = prev.programming_languages || [];
      const newLanguages = currentLanguages.includes(lang)
        ? currentLanguages.filter((l) => l !== lang)
        : [...currentLanguages, lang];
      return { ...prev, programming_languages: newLanguages };
    });
  }, []);

  return {
    editForm,
    setEditForm,
    handleOpenSettings,
    handleSaveSettings,
    handleToggleLanguage,
  };
}
