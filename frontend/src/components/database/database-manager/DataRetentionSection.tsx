import { Clock, Eye, Trash2 } from "lucide-react";
import { useTranslation } from "react-i18next";
import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
} from "@/components/ui/alert-dialog";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import type { RetentionPreviewResult } from "@/shared/api/database";
import type { DatabaseBannerMessage, RetentionBusyState } from "./helpers";
import { StatusBanner } from "./StatusBanner";

interface DataRetentionSectionProps {
  isAdmin: boolean;
  taskDays: string;
  recycleBinDays: string;
  auditLogDays: string;
  retentionError: string | null;
  retentionPreview: RetentionPreviewResult | null;
  retentionBusy: RetentionBusyState;
  retentionConfirmOpen: boolean;
  retentionResult: DatabaseBannerMessage | null;
  onTaskDaysChange: (value: string) => void;
  onRecycleBinDaysChange: (value: string) => void;
  onAuditLogDaysChange: (value: string) => void;
  onPreview: () => void;
  onOpenConfirm: () => void;
  onConfirmOpenChange: (open: boolean) => void;
  onExecute: () => void;
}

export function DataRetentionSection({
  isAdmin,
  taskDays,
  recycleBinDays,
  auditLogDays,
  retentionError,
  retentionPreview,
  retentionBusy,
  retentionConfirmOpen,
  retentionResult,
  onTaskDaysChange,
  onRecycleBinDaysChange,
  onAuditLogDaysChange,
  onPreview,
  onOpenConfirm,
  onConfirmOpenChange,
  onExecute,
}: DataRetentionSectionProps) {
  const { t: translate } = useTranslation();

  return (
    <>
      {isAdmin && (
        <section className="pt-6 space-y-5">
          <div className="space-y-1">
            <div className="flex items-center gap-2.5">
              <Clock className="w-4 h-4 text-amber-700 dark:text-amber-400" />
              <h3 className="text-sm font-semibold uppercase tracking-wider text-foreground">
                {translate("system:dataRetentionTitle")}
              </h3>
            </div>
            <p className="text-xs text-muted-foreground">
              {translate("system:dataRetentionDescription")}
            </p>
          </div>

          <div className="grid grid-cols-1 gap-4 sm:grid-cols-3">
            <div className="space-y-1.5">
              <Label
                htmlFor="retention-task-days"
                className="text-xs font-medium text-muted-foreground"
              >
                {translate("system:retentionTaskDays")}
              </Label>
              <Input
                id="retention-task-days"
                type="number"
                min={7}
                max={3650}
                step={1}
                value={taskDays}
                onChange={(e) => onTaskDaysChange(e.target.value)}
                placeholder={translate("system:retentionLeaveBlankToSkip")}
                className="cyber-input font-mono tabular-nums"
              />
              <p className="text-xs text-muted-foreground">
                {translate("system:retentionTaskDaysHelp")}
              </p>
            </div>
            <div className="space-y-1.5">
              <Label
                htmlFor="retention-recycle-days"
                className="text-xs font-medium text-muted-foreground"
              >
                {translate("system:retentionRecycleBinDays")}
              </Label>
              <Input
                id="retention-recycle-days"
                type="number"
                min={1}
                max={3650}
                step={1}
                value={recycleBinDays}
                onChange={(e) => onRecycleBinDaysChange(e.target.value)}
                placeholder={translate("system:retentionLeaveBlankToSkip")}
                className="cyber-input font-mono tabular-nums"
              />
              <p className="text-xs text-muted-foreground">
                {translate("system:retentionRecycleBinDaysHelp")}
              </p>
            </div>
            <div className="space-y-1.5">
              <Label
                htmlFor="retention-audit-days"
                className="text-xs font-medium text-muted-foreground"
              >
                {translate("system:retentionAuditLogDays")}
              </Label>
              <Input
                id="retention-audit-days"
                type="number"
                min={7}
                max={3650}
                step={1}
                value={auditLogDays}
                onChange={(e) => onAuditLogDaysChange(e.target.value)}
                placeholder={translate("system:retentionLeaveBlankToSkip")}
                className="cyber-input font-mono tabular-nums"
              />
              <p className="text-xs text-muted-foreground">
                {translate("system:retentionAuditLogDaysHelp")}
              </p>
            </div>
          </div>

          {retentionError && (
            <p role="alert" className="text-xs text-destructive">
              {retentionError}
            </p>
          )}

          <div className="flex flex-wrap items-center gap-3">
            <Button
              type="button"
              variant="outline"
              onClick={onPreview}
              disabled={retentionBusy !== null}
              className="cyber-btn-outline h-9"
            >
              <Eye className="mr-2 h-4 w-4" />
              {retentionBusy === "preview"
                ? translate("system:retentionPreviewing")
                : translate("system:retentionPreview")}
            </Button>
            <Button
              type="button"
              variant="outline"
              onClick={onOpenConfirm}
              disabled={retentionBusy !== null}
              className="h-9 border border-rose-500/30 bg-rose-500/15 text-rose-700 hover:bg-rose-500/25 dark:text-rose-400"
            >
              <Trash2 className="mr-2 h-4 w-4" />
              {retentionBusy === "execute"
                ? translate("system:retentionRunning")
                : translate("system:retentionRun")}
            </Button>
          </div>

          {retentionPreview && (
            <div className="space-y-3 border-b border-t border-border/60 py-4">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <span className="text-xs font-semibold uppercase tracking-wider text-muted-foreground">
                  {translate("system:retentionPreviewHeading")}
                </span>
                <span className="font-mono text-sm font-semibold tabular-nums text-foreground">
                  {translate("system:retentionTotalCandidates")}:{" "}
                  {retentionPreview.total.toLocaleString()}
                </span>
              </div>
              {retentionPreview.total === 0 ? (
                <p className="text-xs text-muted-foreground">
                  {translate("system:retentionNothingToClean")}
                </p>
              ) : (
                <div className="grid grid-cols-2 gap-y-4 sm:grid-cols-4 sm:gap-y-0 sm:divide-x sm:divide-border/60">
                  {[
                    {
                      label: translate("system:retentionAuditTasks"),
                      count: retentionPreview.audit_tasks,
                    },
                    {
                      label: translate("system:retentionAgentTasks"),
                      count: retentionPreview.agent_tasks,
                    },
                    {
                      label: translate("system:retentionRecycleBinProjects"),
                      count: retentionPreview.recycle_bin_projects,
                    },
                    {
                      label: translate("system:retentionAuditLogs"),
                      count: retentionPreview.audit_logs,
                    },
                  ].map((entry) => (
                    <div key={entry.label} className="pr-4 sm:px-5 sm:first:pl-0 sm:last:pr-0">
                      <p className="text-xs text-muted-foreground">{entry.label}</p>
                      <p className="font-mono text-xl font-semibold tabular-nums text-foreground">
                        {entry.count.toLocaleString()}
                      </p>
                    </div>
                  ))}
                </div>
              )}
            </div>
          )}

          {retentionResult && <StatusBanner banner={retentionResult} />}
        </section>
      )}

      <AlertDialog open={retentionConfirmOpen} onOpenChange={onConfirmOpenChange}>
        <AlertDialogContent className="cyber-dialog motion-reduce:animate-none">
          <AlertDialogHeader>
            <AlertDialogTitle>{translate("system:retentionConfirmTitle")}</AlertDialogTitle>
            <AlertDialogDescription>
              {translate("system:retentionConfirmDescription")}
              {retentionPreview
                ? ` (${translate("system:retentionTotalCandidates")}: ${retentionPreview.total.toLocaleString()})`
                : ""}
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel
              className="cyber-btn-outline"
              disabled={retentionBusy === "execute"}
            >
              {translate("common:cancel")}
            </AlertDialogCancel>
            <AlertDialogAction
              disabled={retentionBusy === "execute"}
              onClick={(e) => {
                e.preventDefault();
                onExecute();
              }}
              className="border border-rose-500/40 bg-rose-500/15 font-semibold text-rose-700 hover:bg-rose-500/25 dark:border-rose-500/30 dark:text-rose-400"
            >
              {retentionBusy === "execute"
                ? translate("system:retentionRunning")
                : translate("system:retentionConfirmAction")}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </>
  );
}
