import {
  Calendar,
  CheckCircle,
  ChevronDown,
  ChevronRight,
  FileText,
  GitBranch,
  Shield,
} from "lucide-react";
import { useState } from "react";
import { useTranslation } from "react-i18next";
import { Link } from "react-router-dom";
import type { AuditTask } from "@/shared/types";
import {
  getRepositoryPlatformLabel,
  getSourceTypeLabel,
  isRepositoryProject,
} from "@/shared/utils/projectUtils";
import { formatScanConfigJson, formatTaskDate, parseStringListJson } from "./utils";

export interface TaskMetadataGridProps {
  task: AuditTask;
}

/** Render the two-column task configuration and project metadata summary. */
export function TaskMetadataGrid({ task }: TaskMetadataGridProps) {
  const { t: translate } = useTranslation();
  const [scanConfigExpanded, setScanConfigExpanded] = useState(false);

  const excludePatterns = parseStringListJson(task.exclude_patterns);
  const projectLanguages = parseStringListJson(task.project?.programming_languages);

  return (
    <div className="grid grid-cols-1 lg:grid-cols-[1.6fr_1fr] gap-8 pb-8 border-b border-border/60 relative z-10">
      <div>
        <h3 className="flex items-center gap-2 text-xs font-semibold uppercase tracking-wider text-muted-foreground mb-4">
          <Shield className="w-3.5 h-3.5 text-primary" />
          {translate("audit:taskInformation")}
        </h3>
        <div className="space-y-4">
          <div className="grid grid-cols-2 gap-4">
            <div>
              <p className="text-xs font-medium text-muted-foreground uppercase mb-1">
                {translate("audit:taskType")}
              </p>
              <p className="text-sm font-semibold text-foreground">
                {task.task_type === "repository"
                  ? translate("audit:repositoryAuditTask")
                  : translate("common:instantAnalysisTask")}
              </p>
            </div>
            <div>
              <p className="text-xs font-medium text-muted-foreground uppercase mb-1">
                {translate("audit:targetBranch")}
              </p>
              <p className="text-sm font-semibold text-foreground flex items-center">
                <GitBranch className="w-3.5 h-3.5 mr-1.5 text-muted-foreground" />
                {task.branch_name || translate("common:defaultBranch")}
              </p>
            </div>
            <div>
              <p className="text-xs font-medium text-muted-foreground uppercase mb-1">
                {translate("common:created")}
              </p>
              <p className="text-sm font-semibold text-foreground flex items-center tabular-nums">
                <Calendar className="w-3.5 h-3.5 mr-1.5 text-muted-foreground" />
                {formatTaskDate(task.created_at)}
              </p>
            </div>
            {task.completed_at && (
              <div>
                <p className="text-xs font-medium text-muted-foreground uppercase mb-1">
                  {translate("audit:completedAt")}
                </p>
                <p className="text-sm font-semibold text-foreground flex items-center tabular-nums">
                  <CheckCircle className="w-3.5 h-3.5 mr-1.5 text-muted-foreground" />
                  {formatTaskDate(task.completed_at)}
                </p>
              </div>
            )}
          </div>

          {excludePatterns.length > 0 && (
            <div>
              <p className="text-xs font-medium text-muted-foreground uppercase mb-1.5">
                {translate("audit:exclusionPatterns")}
              </p>
              <div className="flex flex-wrap gap-x-3 gap-y-1">
                {excludePatterns.map((pattern) => (
                  <span key={pattern} className="font-mono text-xs text-muted-foreground">
                    {pattern}
                  </span>
                ))}
              </div>
            </div>
          )}

          {task.scan_config && (
            <div>
              <button
                type="button"
                onClick={() => setScanConfigExpanded(!scanConfigExpanded)}
                className="flex items-center gap-1.5 text-xs font-medium text-muted-foreground uppercase mb-2 hover:text-foreground transition-colors"
              >
                {scanConfigExpanded ? (
                  <ChevronDown className="w-3.5 h-3.5" />
                ) : (
                  <ChevronRight className="w-3.5 h-3.5" />
                )}
                {translate("audit:scanSettings")}
              </button>
              {scanConfigExpanded && (
                <pre className="cyber-bg-elevated border border-border p-3 rounded text-xs text-emerald-700 dark:text-emerald-400 font-mono overflow-x-auto">
                  {formatScanConfigJson(task.scan_config)}
                </pre>
              )}
            </div>
          )}
        </div>
      </div>

      <div className="lg:border-l lg:border-border/50 lg:pl-8">
        <h3 className="flex items-center gap-2 text-xs font-semibold uppercase tracking-wider text-muted-foreground mb-4">
          <FileText className="w-3.5 h-3.5 text-primary" />
          {translate("common:projectInformation")}
        </h3>
        <div className="space-y-4">
          {task.project ? (
            <>
              <div>
                <p className="text-xs font-medium text-muted-foreground uppercase mb-1">
                  {translate("audit:projectNameLabel")}
                </p>
                <Link
                  to={`/projects/${task.project.id}`}
                  className="text-sm font-semibold text-primary hover:underline"
                >
                  {task.project.name}
                </Link>
              </div>
              {task.project.description && (
                <div>
                  <p className="text-xs font-medium text-muted-foreground uppercase mb-1">
                    {translate("common:projectDescription")}
                  </p>
                  <p className="text-sm text-foreground">{task.project.description}</p>
                </div>
              )}
              <div>
                <p className="text-xs font-medium text-muted-foreground uppercase mb-1">
                  {translate("common:projectType")}
                </p>
                <p className="text-sm font-semibold text-foreground">
                  {getSourceTypeLabel(task.project.source_type)}
                </p>
              </div>
              {isRepositoryProject(task.project) && (
                <div>
                  <p className="text-xs font-medium text-muted-foreground uppercase mb-1">
                    {translate("common:repositoryPlatform")}
                  </p>
                  <p className="text-sm font-semibold text-foreground">
                    {getRepositoryPlatformLabel(task.project.repository_type)}
                  </p>
                </div>
              )}
              {projectLanguages.length > 0 && (
                <div>
                  <p className="text-xs font-medium text-muted-foreground uppercase mb-1.5">
                    {translate("common:programmingLanguage")}
                  </p>
                  <div className="flex flex-wrap gap-x-3 gap-y-1">
                    {projectLanguages.map((lang) => (
                      <span key={lang} className="text-xs font-medium text-primary">
                        {lang}
                      </span>
                    ))}
                  </div>
                </div>
              )}
            </>
          ) : (
            <p className="text-sm text-muted-foreground">
              {translate("audit:projectDetailsUnavailable")}
            </p>
          )}
        </div>
      </div>
    </div>
  );
}
