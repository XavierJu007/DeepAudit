/**
 * Projects Page
 * Cyberpunk Terminal Aesthetic
 */

import { useState } from "react";
import { useTranslation } from "react-i18next";
import { toast } from "sonner";

import CreateTaskDialog from "@/components/audit/CreateTaskDialog";
import TerminalProgressDialog from "@/components/audit/TerminalProgressDialog";
import { api } from "@/shared/config/database";
import { useAuth } from "@/shared/context/AuthContext";
import type { Project } from "@/shared/types";

import { CreateProjectDialog } from "./projects-page/CreateProjectDialog";
import { DeleteProjectDialog } from "./projects-page/DeleteProjectDialog";
import { EditProjectDialog } from "./projects-page/EditProjectDialog";
import { ProjectsGrid } from "./projects-page/ProjectsGrid";
import { ProjectsStatsBar } from "./projects-page/ProjectsStatsBar";
import { ProjectsToolbar } from "./projects-page/ProjectsToolbar";
import { useCreateProjectForm } from "./projects-page/useCreateProjectForm";
import { useEditProjectDialog } from "./projects-page/useEditProjectDialog";
import { useProjectsList } from "./projects-page/useProjectsList";

export default function Projects() {
  const { t: translate } = useTranslation();
  const { user, isAdmin } = useAuth();

  const list = useProjectsList(isAdmin);
  const createDialog = useCreateProjectForm(() => {
    list.setPage(1);
    list.refreshProjects();
  });
  const editDialog = useEditProjectDialog(user, list.refreshProjects);

  const [showCreateTaskDialog, setShowCreateTaskDialog] = useState(false);
  const [selectedProjectForTask, setSelectedProjectForTask] = useState<string>("");
  const [showTerminal, setShowTerminal] = useState(false);
  const [currentTaskId, setCurrentTaskId] = useState<string | null>(null);
  const currentTaskType =
    list.projects.find((project) => project.id === selectedProjectForTask)?.source_type === "zip"
      ? "zip"
      : "repository";

  const [showDeleteDialog, setShowDeleteDialog] = useState(false);
  const [projectToDelete, setProjectToDelete] = useState<Project | null>(null);

  const handleFastScanStarted = (taskId: string) => {
    setCurrentTaskId(taskId);
    setShowTerminal(true);
  };

  const handleCreateTask = (projectId: string) => {
    setSelectedProjectForTask(projectId);
    setShowCreateTaskDialog(true);
  };

  const handleTaskCreated = () => {
    toast.success(translate("projects:auditTaskCreated"), {
      description: translate("projects:auditsUsuallyTakeAtLeastAMinuteDependingOn"),
      duration: 5000,
    });
  };

  const handleDeleteClick = (project: Project) => {
    setProjectToDelete(project);
    setShowDeleteDialog(true);
  };

  const handleConfirmDelete = async () => {
    if (!projectToDelete) return;

    try {
      await api.deleteProject(projectToDelete.id);

      import("@/shared/utils/logger").then(({ logger }) => {
        logger.logUserAction("Delete project", {
          projectId: projectToDelete.id,
          projectName: projectToDelete.name,
        });
      });

      toast.success(translate("projects:projectMovedToTheRecycleBin", { name: projectToDelete.name }), {
        description: translate("projects:restoreThisProjectFromTheRecycleBin"),
        duration: 4000,
      });
      setShowDeleteDialog(false);
      setProjectToDelete(null);
      list.refreshProjects();
    } catch (error) {
      import("@/shared/utils/errorHandler").then(({ handleError }) => {
        handleError(error, translate("projects:couldNotDeleteProject"));
      });
      const errorMessage = error instanceof Error ? error.message : translate("common:unknownError");
      toast.error(translate("projects:projectDeletionError", { errorMessage }));
    }
  };

  return (
    <div className="space-y-6 p-6 cyber-bg-elevated min-h-screen relative">
      {/* Grid background */}
      <div className="absolute inset-0 cyber-grid-subtle pointer-events-none" />

      <CreateProjectDialog
        open={createDialog.open}
        onOpenChange={createDialog.onOpenChange}
        createTab={createDialog.createTab}
        setCreateTab={createDialog.setCreateTab}
        createForm={createDialog.createForm}
        setCreateForm={createDialog.setCreateForm}
        createPlatform={createDialog.createPlatform}
        selectedFile={createDialog.selectedFile}
        setSelectedFile={createDialog.setSelectedFile}
        uploading={createDialog.uploading}
        uploadProgress={createDialog.uploadProgress}
        fileInputRef={createDialog.fileInputRef}
        onFileSelect={createDialog.handleFileSelect}
        onToggleLanguage={createDialog.handleToggleCreateLanguage}
        onCreateProject={createDialog.handleCreateProject}
        onUploadAndCreate={createDialog.handleUploadAndCreate}
      />

      <ProjectsStatsBar
        ready={list.ready}
        total={list.total}
        hasFilters={list.hasFilters}
        projects={list.projects}
      />

      <ProjectsToolbar
        isAdmin={isAdmin}
        scope={list.scope}
        onScopeChange={list.handleScopeChange}
        searchTerm={list.searchTerm}
        onSearchChange={list.handleSearchChange}
        sourceType={list.sourceType}
        onSourceTypeChange={list.handleSourceTypeChange}
        onNewProject={() => createDialog.onOpenChange(true)}
      />

      <ProjectsGrid
        listStatus={list.listStatus}
        projects={list.projects}
        currentUser={user}
        hasFilters={list.hasFilters}
        ready={list.ready}
        page={list.page}
        totalPages={list.totalPages}
        onRetry={list.refreshProjects}
        onNewProject={() => createDialog.onOpenChange(true)}
        onPageChange={list.setPage}
        onAudit={handleCreateTask}
        onEdit={editDialog.openEditDialog}
        onDelete={handleDeleteClick}
      />

      <CreateTaskDialog
        open={showCreateTaskDialog}
        onOpenChange={setShowCreateTaskDialog}
        onTaskCreated={handleTaskCreated}
        onFastScanStarted={handleFastScanStarted}
        preselectedProjectId={selectedProjectForTask}
      />

      <TerminalProgressDialog
        open={showTerminal}
        onOpenChange={setShowTerminal}
        taskId={currentTaskId}
        taskType={currentTaskType}
      />

      <EditProjectDialog
        open={editDialog.open}
        onOpenChange={editDialog.onOpenChange}
        project={editDialog.project}
        canManageSource={editDialog.canManageSource}
        editForm={editDialog.editForm}
        setEditForm={editDialog.setEditForm}
        editZipInfo={editDialog.editZipInfo}
        editZipFile={editDialog.editZipFile}
        setEditZipFile={editDialog.setEditZipFile}
        loadingEditZipInfo={editDialog.loadingEditZipInfo}
        editZipInputRef={editDialog.editZipInputRef}
        onEditZipSelect={editDialog.handleEditZipSelect}
        onToggleLanguage={editDialog.handleToggleLanguage}
        onSave={editDialog.handleSaveEdit}
      />

      <DeleteProjectDialog
        open={showDeleteDialog}
        onOpenChange={setShowDeleteDialog}
        project={projectToDelete}
        onConfirm={handleConfirmDelete}
      />
    </div>
  );
}
