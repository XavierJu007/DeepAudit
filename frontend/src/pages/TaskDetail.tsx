/**
 * Task Detail Page
 * Cyberpunk Terminal Aesthetic
 */

import { AlertTriangle, ArrowLeft, Bug } from "lucide-react";
import { useState } from "react";
import { useTranslation } from "react-i18next";
import { Link, useParams } from "react-router-dom";
import { BaselineDiffPanel } from "@/components/audit/BaselineDiffPanel";
import ExportReportDialog from "@/components/reports/ExportReportDialog";
import { Button } from "@/components/ui/button";
import { calculateTaskProgress } from "@/shared/utils/utils";
import { TaskDetailHeader } from "./task-detail/TaskDetailHeader";
import { TaskIssuesList } from "./task-detail/TaskIssuesList";
import { TaskMetadataGrid } from "./task-detail/TaskMetadataGrid";
import { useTaskDetailData } from "./task-detail/useTaskDetailData";

export default function TaskDetail() {
  const { t: translate } = useTranslation();
  const { id } = useParams<{ id: string }>();
  const [exportDialogOpen, setExportDialogOpen] = useState(false);
  const [diffOpen, setDiffOpen] = useState(false);

  const {
    task,
    issues,
    loading,
    canCancel,
    canScan,
    canTriage,
    cancelling,
    exportingSarif,
    baselineCandidates,
    handleCancelTask,
    handleExportSarif,
    handleIssueStatusChange,
  } = useTaskDetailData(id, diffOpen);

  if (loading) {
    return (
      <div className="flex items-center justify-center min-h-[60vh]">
        <div className="text-center space-y-4">
          <div className="loading-spinner mx-auto" />
          <p className="text-muted-foreground font-mono text-sm uppercase tracking-wider">
            {translate("audit:loadingTaskDetails")}
          </p>
        </div>
      </div>
    );
  }

  if (!task) {
    return (
      <div className="space-y-6 p-6 cyber-bg-elevated min-h-screen">
        <div className="flex items-center space-x-4">
          <Link to="/audit-tasks">
            <Button variant="outline" size="sm" className="cyber-btn-ghost h-10 w-10 p-0">
              <ArrowLeft className="w-5 h-5" />
            </Button>
          </Link>
        </div>
        <div className="py-16 text-center">
          <AlertTriangle className="w-12 h-12 text-rose-700 dark:text-rose-400 mx-auto mb-4" />
          <h3 className="text-lg font-semibold text-foreground mb-2">
            {translate("audit:taskNotFound")}
          </h3>
          <p className="text-sm text-muted-foreground">{translate("audit:checkTheTaskId")}</p>
        </div>
      </div>
    );
  }

  const progressPercentage = calculateTaskProgress(
    task.scanned_files,
    task.total_files,
    task.status,
  );

  return (
    <div className="space-y-6 p-6 cyber-bg-elevated min-h-screen relative">
      {/* Grid background */}
      <div className="absolute inset-0 cyber-grid-subtle pointer-events-none" />

      <TaskDetailHeader
        task={task}
        progressPercentage={progressPercentage}
        canCancel={canCancel}
        cancelling={cancelling}
        diffOpen={diffOpen}
        exportingSarif={exportingSarif}
        onCancelTask={() => void handleCancelTask()}
        onToggleDiff={() => setDiffOpen((prev) => !prev)}
        onExportSarif={() => void handleExportSarif()}
        onOpenExportDialog={() => setExportDialogOpen(true)}
      />

      <TaskMetadataGrid key={task.id} task={task} />

      {/* Baseline Diff */}
      {diffOpen && (
        <div className="relative z-10">
          <BaselineDiffPanel kind="audit" taskId={task.id} candidates={baselineCandidates} />
        </div>
      )}

      {/* Issues List */}
      {issues.length > 0 && (
        <section className="relative z-10">
          <div className="flex items-center gap-2 mb-4">
            <Bug className="w-4 h-4 text-amber-600 dark:text-amber-400" />
            <h3 className="text-sm font-semibold uppercase tracking-wider text-foreground">
              {translate("audit:issuesHeading")}
              {issues.length})
            </h3>
          </div>
          <TaskIssuesList
            taskId={task.id}
            projectId={task.project_id}
            canVerify={canTriage || canScan}
            issues={issues}
            onStatusChange={canTriage ? handleIssueStatusChange : undefined}
          />
        </section>
      )}

      {/* Export Report Dialog */}
      <ExportReportDialog
        open={exportDialogOpen}
        onOpenChange={setExportDialogOpen}
        task={task}
        issues={issues}
      />
    </div>
  );
}
