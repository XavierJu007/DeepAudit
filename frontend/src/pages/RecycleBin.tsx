/**
 * Recycle Bin Page
 * Cyberpunk Terminal Aesthetic
 */

import { uiLocale } from "@/i18n";
import { useTranslation } from "react-i18next";
import { useState, useEffect } from "react";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { AlertDialog, AlertDialogAction, AlertDialogCancel, AlertDialogContent, AlertDialogDescription, AlertDialogFooter, AlertDialogHeader, AlertDialogTitle } from "@/components/ui/alert-dialog";
import {
  Search,
  Folder,
  GitBranch,
  Calendar,
  Users,
  ExternalLink,
  Trash2,
  RotateCcw,
  AlertTriangle,
  Inbox,
} from "lucide-react";
import { isAxiosError } from "axios";
import { api } from "@/shared/config/database";
import type { Project } from "@/shared/types";
import { toast } from "sonner";
import { isRepositoryProject, getSourceTypeBadge } from "@/shared/utils/projectUtils";

function isSafeHref(raw: string): boolean {
  try {
    const u = new URL(raw);
    return u.protocol === "http:" || u.protocol === "https:";
  } catch {
    return false;
  }
}

function logSafeError(context: string, error: unknown): void {
  const detail = isAxiosError(error)
    ? (error.response?.status ?? error.code ?? "axios_error")
    : error instanceof Error
      ? error.message
      : "unknown";
  console.error(context, detail);
}

export default function RecycleBin() {
  const { t: translate } = useTranslation();
  const [deletedProjects, setDeletedProjects] = useState<Project[]>([]);
  const [loading, setLoading] = useState(true);
  const [searchTerm, setSearchTerm] = useState("");
  const [showRestoreDialog, setShowRestoreDialog] = useState(false);
  const [showPermanentDeleteDialog, setShowPermanentDeleteDialog] = useState(false);
  const [selectedProject, setSelectedProject] = useState<Project | null>(null);

  useEffect(() => {
    loadDeletedProjects();
  }, []);

  const loadDeletedProjects = async () => {
    try {
      setLoading(true);
      const data = await api.getDeletedProjects();
      setDeletedProjects(data);
    } catch (error) {
      logSafeError('Failed to load deleted projects:', error);
      toast.error(translate("dashboard:couldNotLoadDeletedProjects"));
    } finally {
      setLoading(false);
    }
  };

  const handleRestoreClick = (project: Project) => {
    setSelectedProject(project);
    setShowRestoreDialog(true);
  };

  const handlePermanentDeleteClick = (project: Project) => {
    setSelectedProject(project);
    setShowPermanentDeleteDialog(true);
  };

  const handleConfirmRestore = async () => {
    if (!selectedProject) return;

    try {
      await api.restoreProject(selectedProject.id);
      toast.success(translate("dashboard:projectRestored", { name: selectedProject.name }));
      setShowRestoreDialog(false);
      setSelectedProject(null);
      loadDeletedProjects();
    } catch (error) {
      logSafeError('Failed to restore project:', error);
      toast.error(translate("dashboard:couldNotRestoreProject"));
    }
  };

  const handleConfirmPermanentDelete = async () => {
    if (!selectedProject) return;

    try {
      await api.permanentlyDeleteProject(selectedProject.id);

      toast.success(translate("dashboard:projectPermanentlyDeleted", { name: selectedProject.name }));
      setShowPermanentDeleteDialog(false);
      setSelectedProject(null);
      loadDeletedProjects();
    } catch (error) {
      logSafeError('Failed to permanently delete project:', error);
      toast.error(translate("dashboard:couldNotPermanentlyDeleteProject"));
    }
  };

  const filteredProjects = deletedProjects.filter(project =>
    project.name.toLowerCase().includes(searchTerm.toLowerCase()) ||
    project.description?.toLowerCase().includes(searchTerm.toLowerCase())
  );

  const renderProjectIcon = (project: Project) => (
    isRepositoryProject(project)
      ? <GitBranch className="w-4 h-4 shrink-0 text-primary" />
      : <Folder className="w-4 h-4 shrink-0 text-muted-foreground" />
  );

  const formatDate = (dateString: string) => {
    return new Date(dateString).toLocaleDateString(uiLocale());
  };

  if (loading) {
    return (
      <div className="flex items-center justify-center min-h-screen cyber-bg-elevated">
        <div className="text-center space-y-4">
          <div className="loading-spinner mx-auto" />
          <p className="text-muted-foreground font-mono text-sm uppercase tracking-wider">{translate("common:loading")}</p>
        </div>
      </div>
    );
  }

  return (
    <div className="space-y-6 p-6 cyber-bg-elevated min-h-screen relative">
      {/* Grid background */}
      <div className="absolute inset-0 cyber-grid-subtle pointer-events-none" />

      <div className="relative z-10 max-w-6xl space-y-6">
        {/* Header & Search */}
        <header className="flex flex-wrap items-center justify-between gap-4 border-b border-border/60 pb-4 max-md:pl-14">
          <div className="flex min-w-0 items-center gap-2.5">
            <Trash2 className="w-5 h-5 shrink-0 text-rose-700 dark:text-rose-400" />
            <h1 className="text-xl font-semibold tracking-tight text-foreground">{translate("common:recycleBin")}</h1>
            <span className="ml-1 inline-flex items-center gap-1.5 text-xs text-muted-foreground tabular-nums">
              <span aria-hidden="true" className="h-1.5 w-1.5 rounded-full bg-muted-foreground/50" />
              {deletedProjects.length} {translate("dashboard:projects")}
            </span>
          </div>
          <div className="relative w-full sm:w-72">
            <Search className="absolute left-3 top-1/2 -translate-y-1/2 text-muted-foreground w-4 h-4" />
            <Input
              placeholder={translate("dashboard:searchDeletedProjects")}
              value={searchTerm}
              onChange={(e) => setSearchTerm(e.target.value)}
              className="!pl-9 cyber-input h-9"
            />
          </div>
        </header>

        {/* Deleted Projects List */}
        {filteredProjects.length > 0 ? (
          <div className="divide-y divide-border/60 border-b border-border/60">
            {filteredProjects.map((project) => {
              const languages: string[] = project.programming_languages ? JSON.parse(project.programming_languages) : [];
              const isRepo = isRepositoryProject(project);
              return (
                <article
                  key={project.id}
                  className="flex flex-col gap-4 py-5 transition-colors hover:bg-muted/30 -mx-3 px-3 rounded-md lg:flex-row lg:items-start lg:justify-between"
                >
                  <div className="min-w-0 flex-1 space-y-2.5">
                    <div className="flex flex-wrap items-center gap-x-3 gap-y-1.5">
                      {renderProjectIcon(project)}
                      <h3 className="min-w-0 break-words text-base font-semibold text-foreground">
                        {project.name}
                      </h3>
                      <span className="inline-flex items-center gap-1.5 text-xs text-rose-700 dark:text-rose-400">
                        <span aria-hidden="true" className="h-1.5 w-1.5 rounded-full bg-rose-500" />
                        {translate("dashboard:deleted")}
                      </span>
                      <span className={`inline-flex items-center gap-1.5 text-xs font-mono ${isRepo ? 'text-sky-700 dark:text-sky-400' : 'text-amber-700 dark:text-amber-400'}`}>
                        <span aria-hidden="true" className={`h-1.5 w-1.5 rounded-full ${isRepo ? 'bg-sky-500' : 'bg-amber-500'}`} />
                        {getSourceTypeBadge(project.source_type)}
                      </span>
                    </div>

                    {project.description && (
                      <p className="text-sm text-muted-foreground break-words">
                        {project.description}
                      </p>
                    )}

                    <div className="flex flex-wrap items-center gap-x-5 gap-y-1.5 text-xs text-muted-foreground">
                      {isRepo && project.repository_url && (
                        isSafeHref(project.repository_url) ? (
                          <a
                            href={project.repository_url}
                            target="_blank"
                            rel="noopener noreferrer"
                            className="inline-flex min-w-0 items-center gap-1.5 hover:text-primary transition-colors"
                          >
                            <GitBranch className="w-3.5 h-3.5 shrink-0" />
                            <span className="break-all">{project.repository_url.replace('https://', '')}</span>
                            <ExternalLink className="w-3 h-3 shrink-0" />
                          </a>
                        ) : (
                          <span className="inline-flex min-w-0 items-center gap-1.5">
                            <GitBranch className="w-3.5 h-3.5 shrink-0" />
                            <span className="break-all">{project.repository_url}</span>
                          </span>
                        )
                      )}
                      <span className="inline-flex items-center gap-1.5">
                        <Calendar className="w-3.5 h-3.5 shrink-0" />
                        {translate("dashboard:deletedOn")} {formatDate(project.updated_at)}
                      </span>
                      <span className="inline-flex items-center gap-1.5">
                        <Users className="w-3.5 h-3.5 shrink-0" />
                        {project.owner?.full_name || translate("common:unknown")}
                      </span>
                    </div>

                    {languages.length > 0 && (
                      <div className="flex flex-wrap items-center gap-x-2 gap-y-1 font-mono text-xs text-muted-foreground">
                        {languages.slice(0, 4).map((lang) => (
                          <span key={lang} className="rounded-sm bg-muted/60 px-1.5 py-0.5">
                            {lang}
                          </span>
                        ))}
                        {languages.length > 4 && (
                          <span className="rounded-sm bg-muted/60 px-1.5 py-0.5">
                            +{languages.length - 4}
                          </span>
                        )}
                      </div>
                    )}
                  </div>

                  {/* Action Buttons */}
                  <div className="flex flex-wrap items-center gap-2 shrink-0 lg:justify-end">
                    <Button
                      size="sm"
                      variant="outline"
                      className="h-9 cyber-btn-outline text-emerald-700 dark:text-emerald-400 border-emerald-500/30 hover:bg-emerald-500/10 hover:border-emerald-500/50"
                      onClick={() => handleRestoreClick(project)}
                    >
                      <RotateCcw className="w-4 h-4 mr-1.5" />
                      {translate("common:restore")}
                    </Button>
                    <Button
                      size="sm"
                      variant="outline"
                      className="h-9 cyber-btn-outline text-rose-700 dark:text-rose-400 border-rose-500/30 hover:bg-rose-500/10 hover:border-rose-500/50"
                      onClick={() => handlePermanentDeleteClick(project)}
                    >
                      <Trash2 className="w-4 h-4 mr-1.5" />
                      {translate("dashboard:permanentlyDelete")}
                    </Button>
                  </div>
                </article>
              );
            })}
          </div>
        ) : (
          <div className="py-16 text-center">
            <div className="empty-state">
              <Inbox className="empty-state-icon" />
              <p className="empty-state-title">
                {searchTerm ? translate("common:noMatchingProjects") : translate("dashboard:recycleBinIsEmpty")}
              </p>
              <p className="empty-state-description">
                {searchTerm ? translate("dashboard:tryChangingYourSearch") : translate("dashboard:thereAreNoDeletedProjectsInTheRecycleBin")}
              </p>
            </div>
          </div>
        )}
      </div>

      {/* Restore Dialog */}
      <AlertDialog open={showRestoreDialog} onOpenChange={setShowRestoreDialog}>
        <AlertDialogContent className="p-0 cyber-dialog max-w-md !fixed">
          <AlertDialogHeader className="p-4 border-b border-border flex flex-row items-center gap-2">
            <RotateCcw className="w-5 h-5 text-emerald-700 dark:text-emerald-400" />
            <AlertDialogTitle className="text-lg font-bold uppercase tracking-wider text-foreground">
              {translate("dashboard:restoreProject")}
            </AlertDialogTitle>
          </AlertDialogHeader>
          <AlertDialogDescription className="p-6 text-muted-foreground">
            {translate("dashboard:restoreProjectPrompt", { name: selectedProject?.name })}
            <br /><br />
            {translate("dashboard:theProjectWillReappearInTheProjectsListWith")}
          </AlertDialogDescription>
          <AlertDialogFooter className="p-4 border-t border-border flex gap-3">
            <AlertDialogCancel className="cyber-btn-outline">{translate("common:cancel")}</AlertDialogCancel>
            <AlertDialogAction
              onClick={handleConfirmRestore}
              className="cyber-btn-primary bg-emerald-600 hover:bg-emerald-500 border-emerald-500"
            >
              {translate("dashboard:confirmRestore")}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>

      {/* Permanent Delete Dialog */}
      <AlertDialog open={showPermanentDeleteDialog} onOpenChange={setShowPermanentDeleteDialog}>
        <AlertDialogContent className="p-0 cyber-dialog max-w-md !fixed">
          <AlertDialogHeader className="p-4 border-b border-rose-500/30 bg-rose-500/10 flex flex-row items-center gap-2">
            <AlertTriangle className="w-5 h-5 text-rose-700 dark:text-rose-400" />
            <AlertDialogTitle className="text-lg font-bold uppercase tracking-wider text-rose-700 dark:text-rose-400">
              {translate("dashboard:permanentlyDeleteProject")}
            </AlertDialogTitle>
          </AlertDialogHeader>
          <AlertDialogDescription className="p-6 text-muted-foreground">
            {translate("dashboard:deleteProjectPrompt", { name: selectedProject?.name })}
            <br /><br />
            <div className="bg-rose-500/10 border border-rose-500/30 p-4 rounded">
              <p className="text-rose-700 dark:text-rose-400 font-bold mb-2 uppercase flex items-center">
                <AlertTriangle className="w-4 h-4 mr-2" />
                {translate("dashboard:thisActionCannotBeUndone")}
              </p>
              <ul className="list-disc list-inside text-rose-700 dark:text-rose-300/90 space-y-1 text-xs">
                <li>{translate("dashboard:projectDataWillBePermanentlyDeleted")}</li>
                <li>{translate("dashboard:relatedAuditTasksMayBeAffected")}</li>
                <li>{translate("dashboard:recoveryWillBeImpossible")}</li>
              </ul>
            </div>
          </AlertDialogDescription>
          <AlertDialogFooter className="p-4 border-t border-border flex gap-3">
            <AlertDialogCancel className="cyber-btn-outline">{translate("common:cancel")}</AlertDialogCancel>
            <AlertDialogAction
              onClick={handleConfirmPermanentDelete}
              className="cyber-btn-primary bg-rose-600 hover:bg-rose-500 border-rose-500"
            >
              {translate("dashboard:confirmPermanentDeletion")}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </div>
  );
}
