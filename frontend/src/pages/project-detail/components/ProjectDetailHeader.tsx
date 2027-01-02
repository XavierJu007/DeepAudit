import { useTranslation } from "react-i18next";
import { Link } from "react-router-dom";
import { Activity, AlertTriangle, ArrowLeft, CheckCircle, Code, Edit, Shield } from "lucide-react";
import { Button } from "@/components/ui/button";
import type { Project } from "@/shared/types";
import type { ProjectCombinedStats } from "./ProjectStatsCards";

export interface ProjectDetailHeaderProps {
  project: Project;
  combinedStats: ProjectCombinedStats;
  canScan: boolean;
  canEdit: boolean;
  onRunAudit: () => void;
  onOpenSettings: () => void;
}

export function ProjectDetailHeader({
  project,
  combinedStats,
  canScan,
  canEdit,
  onRunAudit,
  onOpenSettings,
}: ProjectDetailHeaderProps) {
  const { t: translate } = useTranslation();

  return (
    <>
      {/* 顶部操作栏 */}
      <div className="relative z-10 flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-3 min-w-0">
          <Link to="/projects" className="shrink-0">
            <Button
              variant="outline"
              size="sm"
              className="cyber-btn-ghost h-9 w-9 p-0 flex items-center justify-center"
            >
              <ArrowLeft className="w-4 h-4" />
            </Button>
          </Link>
          <div className="flex flex-wrap items-center gap-x-3 gap-y-1 min-w-0">
            <h1 className="text-2xl font-bold text-foreground tracking-tight break-words">
              {project.name}
            </h1>
            <span
              className={`inline-flex items-center gap-1.5 text-xs font-medium whitespace-nowrap ${
                project.is_active ? "text-emerald-700 dark:text-emerald-400" : "text-muted-foreground"
              }`}
            >
              <span
                aria-hidden="true"
                className={`h-1.5 w-1.5 shrink-0 rounded-full ${
                  project.is_active ? "bg-emerald-500" : "bg-muted-foreground/60"
                }`}
              />
              {project.is_active
                ? translate("common:activeStatus")
                : translate("common:pausedStatus")}
            </span>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-3 shrink-0">
          {canScan && (
            <Button onClick={onRunAudit} className="cyber-btn-primary">
              <Shield className="w-4 h-4 mr-2" />
              {translate("projects:startAudit")}
            </Button>
          )}
          {canEdit && (
            <Button variant="outline" onClick={onOpenSettings} className="cyber-btn-outline">
              <Edit className="w-4 h-4 mr-2" />
              {translate("common:edit")}
            </Button>
          )}
        </div>
      </div>

      {/* 统计指标 */}
      <div className="grid grid-cols-2 md:grid-cols-4 gap-y-4 md:gap-y-0 md:divide-x md:divide-border/50 border-b border-border/60 pb-5 pt-2 relative z-10">
        <div className="min-w-0 md:px-6 md:first:pl-0 md:last:pr-0">
          <div className="flex items-center gap-1.5">
            <Activity className="w-3.5 h-3.5 text-sky-600 dark:text-sky-400 shrink-0" />
            <p className="stat-label">{translate("common:auditTasks")}</p>
          </div>
          <p className="stat-value tabular-nums mt-1">{combinedStats.totalTasks}</p>
        </div>

        <div className="min-w-0 md:px-6 md:first:pl-0 md:last:pr-0">
          <div className="flex items-center gap-1.5">
            <CheckCircle className="w-3.5 h-3.5 text-emerald-600 dark:text-emerald-400 shrink-0" />
            <p className="stat-label">{translate("common:completed")}</p>
          </div>
          <p className="stat-value tabular-nums mt-1">{combinedStats.completedTasks}</p>
        </div>

        <div className="min-w-0 md:px-6 md:first:pl-0 md:last:pr-0">
          <div className="flex items-center gap-1.5">
            <AlertTriangle className="w-3.5 h-3.5 text-amber-600 dark:text-amber-400 shrink-0" />
            <p className="stat-label">{translate("common:issuesFound")}</p>
          </div>
          <p className="stat-value tabular-nums mt-1">{combinedStats.totalIssues}</p>
        </div>

        <div className="min-w-0 md:px-6 md:first:pl-0 md:last:pr-0">
          <div className="flex items-center gap-1.5">
            <Code className="w-3.5 h-3.5 text-violet-600 dark:text-violet-400 shrink-0" />
            <p className="stat-label">{translate("common:averageQualityScore")}</p>
          </div>
          <p className="stat-value tabular-nums mt-1">{combinedStats.avgQualityScore.toFixed(1)}</p>
        </div>
      </div>
    </>
  );
}
