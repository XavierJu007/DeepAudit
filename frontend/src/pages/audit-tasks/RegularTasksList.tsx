import { Activity, ArrowUpRight, Calendar, CheckCircle, Download, FileText, Plus, XCircle } from "lucide-react";
import { useTranslation } from "react-i18next";
import { Link } from "react-router-dom";

import { Button } from "@/components/ui/button";
import { Progress } from "@/components/ui/progress";
import type { AuditTask } from "@/shared/types";
import { calculateTaskProgress } from "@/shared/utils/utils";

import { formatTaskDate, renderStatusBadge, renderStatusIcon } from "./taskUtils";

interface RegularTasksListProps {
  tasks: AuditTask[];
  searchTerm: string;
  statusFilter: string;
  cancellingTaskId: string | null;
  exportingTaskId: string | null;
  onCancelTask: (taskId: string) => void;
  onOpenExportDialog: (task: AuditTask) => void;
  onCreateTask: () => void;
}

export function RegularTasksList({
  tasks,
  searchTerm,
  statusFilter,
  cancellingTaskId,
  exportingTaskId,
  onCancelTask,
  onOpenExportDialog,
  onCreateTask,
}: RegularTasksListProps) {
  const { t: translate } = useTranslation();

  if (tasks.length === 0) {
    return (
      <div className="py-16 text-center relative z-10">
        <Activity className="w-12 h-12 text-muted-foreground/70 mx-auto mb-4" />
        <h3 className="text-lg font-semibold text-foreground mb-2">
          {searchTerm || statusFilter !== "all" ? translate("audit:noMatchingTasks") : translate("common:noAuditTasksYet")}
        </h3>
        <p className="text-sm text-muted-foreground mb-6">
          {searchTerm || statusFilter !== "all"
            ? translate("audit:tryChangingYourSearchOrFilters")
            : translate("common:createATaskToStartAnalyzingCodeQuality")}
        </p>
        {!searchTerm && statusFilter === "all" && (
          <Button className="cyber-btn-primary" onClick={onCreateTask}>
            <Plus className="w-4 h-4 mr-2" />
            {translate("common:createTask")}
          </Button>
        )}
      </div>
    );
  }

  return (
    <div className="divide-y divide-border/60 relative z-10">
      {tasks.map((task) => (
        <div key={task.id} className="py-6 transition-colors hover:bg-surface-hover/30 -mx-3 px-3 rounded-md">
          {/* Task Header */}
          <div className="flex items-start justify-between gap-4">
            <div className="flex items-start gap-2.5 min-w-0">
              <span className="mt-1 shrink-0">{renderStatusIcon(task.status)}</span>
              <div className="min-w-0">
                <h3 className="font-semibold text-lg text-foreground tracking-tight truncate">
                  {task.project?.name || translate("common:unknownProject")}
                </h3>
                <p className="text-xs text-muted-foreground font-mono mt-0.5">
                  {task.task_type === "repository"
                    ? translate("audit:repositoryAuditTask")
                    : translate("common:instantAnalysisTask")}
                </p>
              </div>
            </div>
            <div className="shrink-0">
              {renderStatusBadge(task.status, translate)}
            </div>
          </div>

          {/* Metrics Row */}
          <div className="mt-4 flex flex-wrap items-baseline gap-x-6 gap-y-2 font-mono text-xs tabular-nums">
            <div className="inline-flex items-baseline gap-1.5">
              <span className="text-muted-foreground uppercase">{translate("audit:files")}</span>
              <span className="text-sm font-semibold text-foreground">{task.total_files}</span>
            </div>
            <div className="inline-flex items-baseline gap-1.5">
              <span className="text-muted-foreground uppercase">{translate("common:linesOfCode")}</span>
              <span className="text-sm font-semibold text-foreground">{task.total_lines.toLocaleString()}</span>
            </div>
            <div className="inline-flex items-baseline gap-1.5">
              <span className="text-muted-foreground uppercase">{translate("common:issuesFound")}</span>
              <span className="text-sm font-semibold text-amber-700 dark:text-amber-400">{task.issues_count}</span>
            </div>
            <div className="inline-flex items-baseline gap-1.5">
              <span className="text-muted-foreground uppercase">{translate("common:qualityScore")}</span>
              <span className="text-sm font-semibold text-primary">{task.quality_score.toFixed(1)}</span>
            </div>
          </div>

          {/* Progress Bar */}
          <div className="mt-4 font-mono">
            <div className="flex items-center justify-between gap-4 mb-1.5 text-xs text-muted-foreground tabular-nums">
              <span className="font-medium uppercase">{translate("audit:scanProgress")}</span>
              <div className="flex items-center gap-3">
                <span>
                  {task.scanned_files || 0} / {task.total_files || 0} {translate("common:files")}
                </span>
                <span>
                  {calculateTaskProgress(task.scanned_files, task.total_files, task.status)}{translate("audit:complete")}
                </span>
              </div>
            </div>
            <Progress
              value={calculateTaskProgress(task.scanned_files, task.total_files, task.status)}
              className="h-1.5 bg-muted [&>div]:bg-primary"
            />
          </div>

          {/* Task Footer */}
          <div className="mt-3 flex flex-wrap items-center justify-between gap-4">
            <div className="flex flex-wrap items-center gap-x-5 gap-y-1 text-xs text-muted-foreground font-mono tabular-nums">
              <div className="flex items-center">
                <Calendar className="w-3.5 h-3.5 mr-1.5" />
                {formatTaskDate(task.created_at)}
              </div>
              {task.completed_at && (
                <div className="flex items-center">
                  <CheckCircle className="w-3.5 h-3.5 mr-1.5" />
                  {formatTaskDate(task.completed_at)}
                </div>
              )}
            </div>

            <div className="flex flex-wrap gap-2">
              {(task.status === "running" || task.status === "pending") && (
                <Button
                  size="sm"
                  className="cyber-btn bg-rose-500/90 border-rose-500/50 text-foreground hover:bg-rose-500 h-8"
                  onClick={() => onCancelTask(task.id)}
                  disabled={cancellingTaskId === task.id}
                >
                  <XCircle className="w-3.5 h-3.5 mr-1.5" />
                  {cancellingTaskId === task.id ? translate("audit:cancelling") : translate("common:cancel")}
                </Button>
              )}
              {(task.issues_count > 0 || task.status === "completed") && (
                <Button
                  variant="ghost"
                  size="sm"
                  className="h-8 text-muted-foreground hover:text-foreground"
                  onClick={() => onOpenExportDialog(task)}
                  disabled={exportingTaskId === task.id}
                >
                  <Download className="w-3.5 h-3.5 mr-1.5" />
                  {exportingTaskId === task.id ? translate("common:loading") : translate("common:exportReport")}
                </Button>
              )}
              <Link to={`/tasks/${task.id}`}>
                <Button variant="ghost" size="sm" className="h-8 text-muted-foreground hover:text-foreground">
                  <FileText className="w-3.5 h-3.5 mr-1.5" />
                  {translate("common:viewDetails")}
                </Button>
              </Link>
              {task.project && (
                <Link to={`/projects/${task.project.id}`}>
                  <Button size="sm" className="cyber-btn-primary h-8">
                    {translate("audit:viewProject")}
                    <ArrowUpRight className="w-3 h-3 ml-1.5" />
                  </Button>
                </Link>
              )}
            </div>
          </div>
        </div>
      ))}
    </div>
  );
}
