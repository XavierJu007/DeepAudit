import { ChevronLeft, ChevronRight, Code, Plus } from "lucide-react";
import { useTranslation } from "react-i18next";

import { Button } from "@/components/ui/button";
import type { Project } from "@/shared/types";

import { ProjectCard } from "./ProjectCard";
import type { ProjectActor } from "./projectHelpers";

interface ProjectsGridProps {
  listStatus: "loading" | "ready" | "error";
  projects: Project[];
  currentUser: ProjectActor;
  hasFilters: boolean;
  ready: boolean;
  page: number;
  totalPages: number;
  onRetry: () => void;
  onNewProject: () => void;
  onPageChange: (page: number) => void;
  onAudit: (projectId: string) => void;
  onEdit: (project: Project) => void;
  onDelete: (project: Project) => void;
}

export function ProjectsGrid({
  listStatus,
  projects,
  currentUser,
  hasFilters,
  ready,
  page,
  totalPages,
  onRetry,
  onNewProject,
  onPageChange,
  onAudit,
  onEdit,
  onDelete,
}: ProjectsGridProps) {
  const { t: translate } = useTranslation();

  return (
    <>
      <div
        aria-busy={listStatus === "loading"}
        className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-x-8 gap-y-0 relative z-10"
      >
        {listStatus === "loading" ? (
          <div role="status" className="col-span-full py-16 text-center space-y-4">
            <div className="loading-spinner mx-auto" />
            <p className="text-muted-foreground text-sm">{translate("projects:loadingProjectData")}</p>
          </div>
        ) : listStatus === "error" ? (
          <div className="col-span-full py-16 text-center space-y-4">
            <p role="alert">{translate("common:couldNotLoadProjects")}</p>
            <Button variant="outline" className="cyber-btn-outline" onClick={onRetry}>
              {translate("common:retry")}
            </Button>
          </div>
        ) : projects.length > 0 ? (
          projects.map((project) => (
            <ProjectCard
              key={project.id}
              project={project}
              currentUser={currentUser}
              onAudit={onAudit}
              onEdit={onEdit}
              onDelete={onDelete}
            />
          ))
        ) : (
          <div className="col-span-full py-16 text-center">
            <Code className="w-12 h-12 text-muted-foreground/70 mx-auto mb-4" />
            <h3 className="text-lg font-semibold text-foreground mb-2">
              {hasFilters ? translate("projects:noMatches") : translate("projects:noProjectsYet")}
            </h3>
            <p className="text-sm text-muted-foreground mb-6">
              {hasFilters
                ? translate("audit:tryChangingYourSearchOrFilters")
                : translate("projects:initializeYourFirstProjectToGetStarted")}
            </p>
            {!hasFilters && (
              <Button onClick={onNewProject} className="cyber-btn-primary">
                <Plus className="w-4 h-4 mr-2" />
                {translate("projects:initializeProject")}
              </Button>
            )}
          </div>
        )}
      </div>

      {totalPages > 1 && (
        <nav
          aria-label={translate("common:uiPagination")}
          className="relative z-10 flex flex-wrap items-center justify-center gap-3"
        >
          <Button
            variant="outline"
            size="sm"
            className="cyber-btn-outline"
            disabled={!ready || page === 1}
            onClick={() => onPageChange(page - 1)}
          >
            <ChevronLeft /> {translate("common:uiPrevious")}
          </Button>
          <span aria-live="polite" className="text-sm tabular-nums text-muted-foreground">
            {translate("projects:pageIndicator", { page, totalPages })}
          </span>
          <Button
            variant="outline"
            size="sm"
            className="cyber-btn-outline"
            disabled={!ready || page === totalPages}
            onClick={() => onPageChange(page + 1)}
          >
            {translate("common:uiNext")} <ChevronRight />
          </Button>
        </nav>
      )}
    </>
  );
}
