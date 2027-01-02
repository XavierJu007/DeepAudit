import {
  ArrowLeft,
  Clock,
  Coins,
  Download,
  GitBranch,
  GitCommitHorizontal,
  GitCompare,
  XCircle,
} from "lucide-react";
import { useTranslation } from "react-i18next";
import { Link } from "react-router-dom";
import { Button } from "@/components/ui/button";
import { Progress } from "@/components/ui/progress";
import type { AuditTask } from "@/shared/types";
import { TaskStatusBadge } from "./TaskStatusBadge";
import { formatDurationMs } from "./utils";

export interface TaskDetailHeaderProps {
  task: AuditTask;
  progressPercentage: number;
  canCancel: boolean;
  cancelling: boolean;
  diffOpen: boolean;
  exportingSarif: boolean;
  onCancelTask: () => void;
  onToggleDiff: () => void;
  onExportSarif: () => void;
  onOpenExportDialog: () => void;
}

/** Render the task detail top action bar, KPI summary strip, and telemetry bar. */
export function TaskDetailHeader({
  task,
  progressPercentage,
  canCancel,
  cancelling,
  diffOpen,
  exportingSarif,
  onCancelTask,
  onToggleDiff,
  onExportSarif,
  onOpenExportDialog,
}: TaskDetailHeaderProps) {
  const { t: translate } = useTranslation();

  const hasTelemetry = Boolean(
    task.commit_sha ||
      task.diff_base ||
      (task.tokens_used ?? 0) > 0 ||
      task.estimated_cost_usd != null ||
      (task.duration_ms ?? 0) > 0,
  );

  return (
    <>
      {/* Top Action Bar */}
      <div className="flex items-center justify-between relative z-10">
        <Link to="/audit-tasks">
          <Button variant="outline" size="sm" className="cyber-btn-ghost h-10 w-10 p-0">
            <ArrowLeft className="w-5 h-5" />
          </Button>
        </Link>

        <div className="flex items-center space-x-3">
          <TaskStatusBadge status={task.status} />

          {canCancel && (task.status === "running" || task.status === "pending") && (
            <Button
              size="sm"
              className="cyber-btn bg-rose-500/90 border-rose-500/50 text-foreground hover:bg-rose-500 h-10"
              onClick={onCancelTask}
              disabled={cancelling}
            >
              <XCircle className="w-4 h-4 mr-2" />
              {cancelling ? translate("audit:cancelling") : translate("audit:cancelTask")}
            </Button>
          )}

          {task.status === "completed" && (
            <>
              <Button
                type="button"
                variant="outline"
                size="sm"
                aria-expanded={diffOpen}
                className="h-10 gap-2 border-border bg-transparent text-foreground hover:bg-surface-hover"
                onClick={onToggleDiff}
              >
                <GitCompare className="w-4 h-4" />
                {diffOpen ? translate("audit:hideBaselineDiff") : translate("audit:compareBaseline")}
              </Button>
              <Button
                type="button"
                variant="outline"
                size="sm"
                className="h-10 gap-2 border-border bg-transparent text-foreground hover:bg-surface-hover"
                onClick={onExportSarif}
                disabled={exportingSarif}
              >
                <Download className="w-4 h-4" />
                {exportingSarif ? translate("audit:exportingSarif") : translate("audit:exportSarif")}
              </Button>
              <Button size="sm" className="cyber-btn-primary h-10" onClick={onOpenExportDialog}>
                <Download className="w-4 h-4 mr-2" />
                {translate("common:exportReport")}
              </Button>
            </>
          )}
        </div>
      </div>

      {/* Top KPI Strip */}
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-y-5 lg:gap-y-0 lg:divide-x lg:divide-border/50 border-y border-border/60 py-5 relative z-10">
        <div className="lg:px-6 lg:first:pl-0 lg:last:pr-0">
          <p className="stat-label">{translate("audit:scanProgress")}</p>
          <p className="stat-value mb-2 tabular-nums">{progressPercentage}%</p>
          <Progress value={progressPercentage} className="h-1.5 bg-muted [&>div]:bg-primary" />
        </div>

        <div className="lg:px-6 lg:first:pl-0 lg:last:pr-0">
          <p className="stat-label">{translate("common:issuesFound")}</p>
          <p className="stat-value tabular-nums text-amber-600 dark:text-amber-400">
            {task.issues_count}
          </p>
        </div>

        <div className="lg:px-6 lg:first:pl-0 lg:last:pr-0">
          <p className="stat-label">{translate("common:qualityScore")}</p>
          <p className="stat-value tabular-nums text-emerald-600 dark:text-emerald-400">
            {task.quality_score.toFixed(1)}
          </p>
        </div>

        <div className="lg:px-6 lg:first:pl-0 lg:last:pr-0">
          <p className="stat-label">{translate("common:linesOfCode")}</p>
          <p className="stat-value tabular-nums text-violet-600 dark:text-violet-400">
            {task.total_lines.toLocaleString()}
          </p>
        </div>
      </div>

      {/* Provenance & Usage Telemetry Bar */}
      {hasTelemetry && (
        <div className="relative z-10 flex flex-wrap items-center gap-x-5 gap-y-2 border-b border-border/50 pb-4 text-xs">
          {task.commit_sha && (
            <div className="flex items-center gap-1.5">
              <GitCommitHorizontal className="size-3.5 text-primary" />
              <span className="text-muted-foreground">
                {translate("audit:commitSha", { defaultValue: "Commit" })}:
              </span>
              <code title={task.commit_sha} className="font-mono text-foreground">
                {task.commit_sha.slice(0, 8)}
              </code>
            </div>
          )}
          {task.diff_base && (
            <div className="flex items-center gap-1.5">
              <GitBranch className="size-3.5 text-primary" />
              <span className="text-muted-foreground">
                {translate("audit:diffBase", { defaultValue: "Diff base" })}:
              </span>
              <span className="font-mono text-primary">{task.diff_base}</span>
            </div>
          )}
          {(task.tokens_used ?? 0) > 0 && (
            <div className="flex items-center gap-1.5">
              <Coins className="size-3.5 text-primary" />
              <span className="text-muted-foreground">
                {translate("audit:tokensUsed", { defaultValue: "Tokens" })}:
              </span>
              <span className="font-mono font-semibold text-foreground tabular-nums">
                {(task.tokens_used ?? 0).toLocaleString()}
              </span>
            </div>
          )}
          {task.estimated_cost_usd != null && (
            <div className="flex items-center gap-1.5">
              <span className="text-muted-foreground">
                {translate("audit:estimatedCost", { defaultValue: "Est. cost" })}:
              </span>
              <span className="font-mono font-semibold text-foreground tabular-nums">
                ${task.estimated_cost_usd.toFixed(4)}
              </span>
            </div>
          )}
          {(task.duration_ms ?? 0) > 0 && (
            <div className="flex items-center gap-1.5">
              <Clock className="size-3.5 text-primary" />
              <span className="text-muted-foreground">
                {translate("audit:duration", { defaultValue: "Duration" })}:
              </span>
              <span className="font-mono font-semibold text-foreground tabular-nums">
                {formatDurationMs(task.duration_ms ?? 0)}
              </span>
            </div>
          )}
        </div>
      )}
    </>
  );
}
