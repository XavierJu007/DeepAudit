import { useTranslation } from "react-i18next";
import { Link } from "react-router-dom";
import { Activity, Clock, ExternalLink, Terminal } from "lucide-react";
import type { ProjectCodeStats } from "@/shared/api/projects";
import type { AuditTask, Project, UnifiedTask } from "@/shared/types";
import {
  getRepositoryPlatformLabel,
  getSourceTypeLabel,
  isRepositoryProject,
} from "@/shared/utils/projectUtils";
import {
  formatProjectDate,
  isSafeHref,
  parseProgrammingLanguages,
} from "../hooks/projectDetailUtils";
import { ProjectDetailCodeStatsSection } from "./ProjectDetailCodeStatsSection";
import { renderTaskStatusBadge, renderTaskStatusIcon } from "./ProjectDetailTaskStatus";

export interface ProjectDetailOverviewTabProps {
  project: Project;
  unifiedTasks: UnifiedTask[];
  codeStats: ProjectCodeStats | null;
  codeStatsLoading: boolean;
  codeStatsError: boolean;
}

export function ProjectDetailOverviewTab({
  project,
  unifiedTasks,
  codeStats,
  codeStatsLoading,
  codeStatsError,
}: ProjectDetailOverviewTabProps) {
  const { t: translate } = useTranslation();
  const languages = parseProgrammingLanguages(project.programming_languages);

  return (
    <>
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-8 lg:gap-0">
        {/* 项目信息 */}
        <section className="min-w-0 lg:pr-8 space-y-4">
          <div className="flex items-center gap-2 pb-3 border-b border-border/60">
            <Terminal className="w-4 h-4 text-primary shrink-0" />
            <h3 className="text-sm font-semibold tracking-tight text-foreground">
              {translate("common:projectInformation")}
            </h3>
          </div>
          <div className="divide-y divide-border/50">
            {project.repository_url && (
              <div className="flex flex-wrap items-center justify-between gap-2 py-2.5 first:pt-0">
                <span className="text-xs text-muted-foreground uppercase tracking-wider">
                  {translate("projects:repositoryUrl")}
                </span>
                {isSafeHref(project.repository_url) ? (
                  <a
                    href={project.repository_url}
                    target="_blank"
                    rel="noopener noreferrer"
                    className="text-sm text-primary hover:underline flex items-center font-medium"
                  >
                    {translate("projects:viewRepository")}
                    <ExternalLink className="w-3 h-3 ml-1" />
                  </a>
                ) : (
                  <span className="text-sm font-mono text-muted-foreground break-all">
                    {project.repository_url}
                  </span>
                )}
              </div>
            )}

            <div className="flex flex-wrap items-center justify-between gap-2 py-2.5 first:pt-0">
              <span className="text-xs text-muted-foreground uppercase tracking-wider">
                {translate("common:projectType")}
              </span>
              <span
                className={`inline-flex items-center gap-1.5 text-xs font-medium ${
                  isRepositoryProject(project)
                    ? "text-sky-700 dark:text-sky-400"
                    : "text-amber-700 dark:text-amber-400"
                }`}
              >
                <span
                  aria-hidden="true"
                  className={`h-1.5 w-1.5 rounded-full ${
                    isRepositoryProject(project) ? "bg-sky-500" : "bg-amber-500"
                  }`}
                />
                {getSourceTypeLabel(project.source_type)}
              </span>
            </div>

            {isRepositoryProject(project) && (
              <>
                <div className="flex flex-wrap items-center justify-between gap-2 py-2.5">
                  <span className="text-xs text-muted-foreground uppercase tracking-wider">
                    {translate("common:repositoryPlatform")}
                  </span>
                  <span className="text-xs font-mono font-medium text-foreground">
                    {getRepositoryPlatformLabel(project.repository_type)}
                  </span>
                </div>

                <div className="flex flex-wrap items-center justify-between gap-2 py-2.5">
                  <span className="text-xs text-muted-foreground uppercase tracking-wider">
                    {translate("common:defaultBranch")}
                  </span>
                  <span className="text-xs font-mono font-medium text-foreground">
                    {project.default_branch}
                  </span>
                </div>
              </>
            )}

            <div className="flex flex-wrap items-center justify-between gap-2 py-2.5">
              <span className="text-xs text-muted-foreground uppercase tracking-wider">
                {translate("common:created")}
              </span>
              <span className="text-sm tabular-nums text-foreground">
                {formatProjectDate(project.created_at)}
              </span>
            </div>

            <div className="flex flex-wrap items-center justify-between gap-2 py-2.5">
              <span className="text-xs text-muted-foreground uppercase tracking-wider">
                {translate("projects:owner")}
              </span>
              <span className="text-sm text-foreground">
                {project.owner?.full_name || project.owner?.email || translate("common:unknown")}
              </span>
            </div>
          </div>

          {languages.length > 0 && (
            <div className="pt-4 border-t border-border/60">
              <h4 className="text-xs font-medium mb-2 uppercase tracking-wider text-muted-foreground">
                {translate("projects:supportedLanguages")}
              </h4>
              <div className="flex flex-wrap gap-x-3 gap-y-1 text-xs font-mono font-semibold">
                {languages.map((lang) => (
                  <span key={lang} className="text-primary">
                    {lang}
                  </span>
                ))}
              </div>
            </div>
          )}
        </section>

        {/* 最近活动 */}
        <section className="min-w-0 lg:border-l lg:border-border/60 lg:pl-8 space-y-4">
          <div className="flex items-center gap-2 pb-3 border-b border-border/60">
            <Clock className="w-4 h-4 text-emerald-700 dark:text-emerald-400 shrink-0" />
            <h3 className="text-sm font-semibold tracking-tight text-foreground">
              {translate("projects:recentActivity")}
            </h3>
          </div>
          <div>
            {unifiedTasks.length > 0 ? (
              <div className="divide-y divide-border/50">
                {unifiedTasks.slice(0, 5).map((t) => (
                  <Link
                    key={`${t.kind}:${t.task.id}`}
                    to={t.kind === "audit" ? `/tasks/${t.task.id}` : `/agent-audit/${t.task.id}`}
                    className="flex flex-wrap items-center justify-between gap-3 py-3 first:pt-0 -mx-2 px-2 rounded-md hover:bg-surface-hover/30 transition-colors group"
                  >
                    <div className="flex items-center gap-3 min-w-0">
                      <span className="shrink-0">{renderTaskStatusIcon(t.task.status)}</span>
                      <div className="min-w-0">
                        <p className="text-sm font-medium text-foreground group-hover:text-primary transition-colors truncate">
                          {t.kind === "audit"
                            ? (t.task as AuditTask).task_type === "repository"
                              ? translate("common:auditTasks")
                              : translate("common:instantAnalysis")
                            : translate("common:agentAuditMode")}
                        </p>
                        <p className="text-xs text-muted-foreground font-mono tabular-nums">
                          {formatProjectDate(t.task.created_at)}
                        </p>
                      </div>
                    </div>
                    <div className="flex items-center gap-3 shrink-0">
                      <span
                        className={`text-[11px] font-mono font-medium uppercase tracking-wider ${
                          t.kind === "agent"
                            ? "text-sky-700 dark:text-sky-400"
                            : "text-muted-foreground"
                        }`}
                      >
                        {t.kind === "agent" ? "AGENT" : "AUDIT"}
                      </span>
                      {renderTaskStatusBadge(t.task.status, translate)}
                    </div>
                  </Link>
                ))}
              </div>
            ) : (
              <div className="py-12 text-center">
                <Activity className="w-10 h-10 text-muted-foreground/70 mx-auto mb-3" />
                <p className="text-sm text-muted-foreground">{translate("common:noActivityYet")}</p>
              </div>
            )}
          </div>
        </section>
      </div>

      <ProjectDetailCodeStatsSection
        codeStats={codeStats}
        codeStatsLoading={codeStatsLoading}
        codeStatsError={codeStatsError}
      />
    </>
  );
}
