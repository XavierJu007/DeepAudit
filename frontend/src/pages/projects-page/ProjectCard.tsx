import { ArrowUpRight, Calendar, Code, Edit, GitBranch, Shield, Trash2, Users } from "lucide-react";
import { useTranslation } from "react-i18next";
import { Link } from "react-router-dom";

import { Button } from "@/components/ui/button";
import type { Project } from "@/shared/types";
import { getProjectCapabilities, getProjectRole, projectRoleLabels } from "@/shared/utils/permissions";
import { getSourceTypeBadge, isRepositoryProject } from "@/shared/utils/projectUtils";

import {
  formatProjectDate,
  getRepositoryIcon,
  isSafeHref,
  parseProgrammingLanguages,
  type ProjectActor,
} from "./projectHelpers";

interface ProjectCardProps {
  project: Project;
  currentUser: ProjectActor;
  onAudit: (projectId: string) => void;
  onEdit: (project: Project) => void;
  onDelete: (project: Project) => void;
}

export function ProjectCard({
  project,
  currentUser,
  onAudit,
  onEdit,
  onDelete,
}: ProjectCardProps) {
  const { t: translate } = useTranslation();
  const caps = getProjectCapabilities(project, currentUser);
  const role = getProjectRole(project, currentUser);
  const languages = parseProgrammingLanguages(project.programming_languages);

  return (
    <div className="flex flex-col h-full group border-b border-border/60 py-5 -mx-2 px-2 rounded-md transition-colors hover:bg-surface-hover/25">
      {/* Header */}
      <div className="flex items-start gap-2.5 min-w-0">
        <span className="mt-0.5 shrink-0 text-muted-foreground">{getRepositoryIcon(project.repository_type)}</span>
        <div className="min-w-0 flex-1">
          <h3 className="font-semibold text-base text-foreground group-hover:text-primary transition-colors truncate">
            <Link to={`/projects/${project.id}`}>{project.name}</Link>
          </h3>
          <div className="mt-1 flex flex-wrap items-center gap-x-3 gap-y-1 text-xs">
            <span
              className={`inline-flex items-center gap-1.5 font-medium ${
                project.is_active ? "text-emerald-700 dark:text-emerald-400" : "text-muted-foreground"
              }`}
            >
              <span
                aria-hidden="true"
                className={`h-1.5 w-1.5 rounded-full ${project.is_active ? "bg-emerald-500" : "bg-muted-foreground/60"}`}
              />
              {project.is_active ? translate("common:activeStatus") : translate("common:pausedStatus")}
            </span>
            <span
              className={`font-medium ${
                isRepositoryProject(project) ? "text-sky-700 dark:text-sky-400" : "text-amber-700 dark:text-amber-400"
              }`}
            >
              {getSourceTypeBadge(project.source_type)}
            </span>
            {role && <span className="font-medium text-primary">{translate(projectRoleLabels[role])}</span>}
          </div>
        </div>
      </div>

      {/* Body */}
      <div className="mt-3 flex-1 space-y-2.5">
        {project.description && (
          <p className="text-sm text-muted-foreground line-clamp-2">{project.description}</p>
        )}

        <div className="space-y-1.5">
          {project.repository_url && (
            <div className="flex items-center text-xs font-mono text-muted-foreground min-w-0">
              <GitBranch className="w-3 h-3 mr-1.5 shrink-0 text-muted-foreground" />
              {isSafeHref(project.repository_url) ? (
                <a
                  href={project.repository_url}
                  target="_blank"
                  rel="noopener noreferrer"
                  className="hover:text-primary transition-colors truncate"
                >
                  {project.repository_url.replace("https://", "")}
                </a>
              ) : (
                <span className="truncate">{project.repository_url}</span>
              )}
            </div>
          )}

          <div className="flex justify-between items-center text-xs font-mono text-muted-foreground tabular-nums">
            <span className="flex items-center">
              <Calendar className="w-3 h-3 mr-1" /> {formatProjectDate(project.created_at)}
            </span>
            {project.owner_id !== currentUser?.id && (
              <span className="ml-3 flex min-w-0 items-center gap-1" title={translate("projects:owner")}>
                <Users className="size-3 shrink-0" />
                <span className="truncate">
                  {project.owner?.full_name || project.owner?.email || project.owner_id}
                </span>
              </span>
            )}
          </div>
        </div>

        {project.code_stats?.available === true && (
          <p data-project-code-stats="" className="truncate font-mono text-xs tabular-nums text-muted-foreground">
            {translate("projects:codeStatsCardSummary", {
              total: (project.code_stats.total_lines ?? 0).toLocaleString(),
              frontend: (project.code_stats.frontend_lines ?? 0).toLocaleString(),
              backend: (project.code_stats.backend_lines ?? 0).toLocaleString(),
            })}
          </p>
        )}

        {languages.length > 0 && (
          <div className="flex flex-wrap gap-x-2.5 gap-y-1 text-[11px] font-mono font-semibold">
            {languages.slice(0, 4).map((lang: string) => (
              <span key={lang} className="text-primary">
                {lang.toUpperCase()}
              </span>
            ))}
            {languages.length > 4 && (
              <span className="text-muted-foreground">+{languages.length - 4}</span>
            )}
          </div>
        )}
      </div>

      {/* Footer */}
      <div className="mt-auto pt-4 flex flex-wrap items-center gap-2">
        <Button asChild variant="ghost" size="sm" className="h-8 px-2 text-xs text-muted-foreground hover:text-foreground">
          <Link to={`/projects/${project.id}`}>
            <Code className="w-3.5 h-3.5 mr-1.5" />
            {translate("common:viewDetails")}
            <ArrowUpRight className="w-3 h-3 ml-1" />
          </Link>
        </Button>
        {caps.can_scan && (
          <Button size="sm" className="cyber-btn-primary h-8 ml-auto text-xs" onClick={() => onAudit(project.id)}>
            <Shield className="w-3.5 h-3.5 mr-1.5" />
            {translate("projects:audit")}
          </Button>
        )}
        {caps.can_edit && (
          <Button
            size="sm"
            variant="ghost"
            aria-label={translate("projects:editProjectSettings")}
            className={`h-8 w-8 p-0 text-muted-foreground hover:text-foreground ${!caps.can_scan ? "ml-auto" : ""}`}
            onClick={() => onEdit(project)}
          >
            <Edit className="w-3.5 h-3.5" />
          </Button>
        )}
        {caps.can_delete && (
          <Button
            size="sm"
            variant="ghost"
            aria-label={translate("projects:moveProjectToRecycleBin", { name: project.name })}
            className={`h-8 w-8 p-0 text-muted-foreground hover:bg-rose-500/10 hover:text-rose-600 dark:hover:text-rose-400 ${
              !caps.can_scan && !caps.can_edit ? "ml-auto" : ""
            }`}
            onClick={() => onDelete(project)}
          >
            <Trash2 className="w-3.5 h-3.5" />
          </Button>
        )}
      </div>
    </div>
  );
}
