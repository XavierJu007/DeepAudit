import { useEffect, useRef, useState, type Dispatch, type SetStateAction } from "react";
import { useTranslation } from "react-i18next";
import { AlertTriangle, CalendarClock, Loader2, Play, Trash2 } from "lucide-react";
import { toast } from "sonner";

import { Button } from "@/components/ui/button";
import {
  deleteProjectSchedule,
  getProjectSchedules,
  runProjectScheduleNow,
  updateProjectSchedule,
  type ProjectSchedule,
} from "@/shared/api/automation";
import {
  extractErrorMessage,
  formatAuditDomain,
  formatTimestamp,
  statusDotClass,
} from "./helpers";
import { ScheduleCreateForm } from "./ScheduleCreateForm";

export interface SchedulesSectionProps {
  projectId: string;
  canManage: boolean;
  defaultBranch: string;
  schedules: ProjectSchedule[];
  loadError: string | null;
  onSchedulesChange: Dispatch<SetStateAction<ProjectSchedule[]>>;
}

export function SchedulesSection({
  projectId,
  canManage,
  defaultBranch,
  schedules,
  loadError,
  onSchedulesChange,
}: SchedulesSectionProps) {
  const { t: translate } = useTranslation();

  const [actionError, setActionError] = useState<string | null>(null);
  const [busyScheduleId, setBusyScheduleId] = useState<string | null>(null);
  const [runningScheduleId, setRunningScheduleId] = useState<string | null>(null);

  const activeProjectIdRef = useRef<string | null>(projectId);

  useEffect(() => {
    activeProjectIdRef.current = projectId;
    setActionError(null);
    return () => {
      activeProjectIdRef.current = null;
    };
  }, [projectId]);

  async function handleToggleSchedule(schedule: ProjectSchedule) {
    if (!canManage || busyScheduleId || runningScheduleId) return;
    setBusyScheduleId(schedule.id);
    setActionError(null);
    try {
      const updated = await updateProjectSchedule(projectId, schedule.id, {
        enabled: !schedule.enabled,
      });
      if (activeProjectIdRef.current !== projectId) return;
      onSchedulesChange((prev) => prev.map((item) => (item.id === schedule.id ? updated : item)));
      toast.success(translate("projects:automationScheduleUpdated"));
    } catch (error) {
      if (activeProjectIdRef.current !== projectId) return;
      const message = extractErrorMessage(error, translate("projects:automationScheduleUpdateFailed"));
      setActionError(message);
      toast.error(message);
    } finally {
      if (activeProjectIdRef.current === projectId) setBusyScheduleId(null);
    }
  }

  async function handleRunScheduleNow(schedule: ProjectSchedule) {
    if (!canManage || busyScheduleId || runningScheduleId) return;
    setRunningScheduleId(schedule.id);
    setActionError(null);
    try {
      await runProjectScheduleNow(projectId, schedule.id);
      if (activeProjectIdRef.current !== projectId) return;
      toast.success(translate("projects:automationScheduleTriggered"));
      try {
        const refreshed = await getProjectSchedules(projectId);
        if (activeProjectIdRef.current === projectId) onSchedulesChange(refreshed);
      } catch {
        // Trigger succeeded; keep existing list if refresh fails transiently.
      }
    } catch (error) {
      if (activeProjectIdRef.current !== projectId) return;
      const message = extractErrorMessage(error, translate("projects:automationScheduleRunFailed"));
      setActionError(message);
      toast.error(message);
    } finally {
      if (activeProjectIdRef.current === projectId) setRunningScheduleId(null);
    }
  }

  async function handleDeleteSchedule(schedule: ProjectSchedule) {
    if (!canManage || busyScheduleId || runningScheduleId) return;
    setBusyScheduleId(schedule.id);
    setActionError(null);
    try {
      await deleteProjectSchedule(projectId, schedule.id);
      if (activeProjectIdRef.current !== projectId) return;
      onSchedulesChange((prev) => prev.filter((item) => item.id !== schedule.id));
      toast.success(translate("projects:automationScheduleDeleted"));
    } catch (error) {
      if (activeProjectIdRef.current !== projectId) return;
      const message = extractErrorMessage(error, translate("projects:automationScheduleDeleteFailed"));
      setActionError(message);
      toast.error(message);
    } finally {
      if (activeProjectIdRef.current === projectId) setBusyScheduleId(null);
    }
  }

  return (
    <section className="py-6 space-y-5" aria-labelledby="automation-schedules-heading">
      <div className="space-y-1">
        <div className="flex items-center gap-2">
          <CalendarClock className="w-4 h-4 text-primary shrink-0" />
          <h4
            id="automation-schedules-heading"
            className="text-sm font-semibold tracking-tight text-foreground"
          >
            {translate("projects:automationSchedulesTitle")}
          </h4>
          <span className="font-mono text-xs text-muted-foreground tabular-nums">
            {schedules.length}
          </span>
        </div>
        <p className="text-xs text-muted-foreground">
          {translate("projects:automationSchedulesSubtitle")}
        </p>
      </div>

      {loadError && (
        <div
          role="alert"
          className="border-l-2 border-rose-500/60 bg-rose-500/5 px-3 py-2 flex items-start gap-2 text-xs text-rose-700 dark:text-rose-300"
        >
          <AlertTriangle className="h-3.5 w-3.5 mt-0.5 shrink-0" />
          <span>{loadError}</span>
        </div>
      )}

      {actionError && (
        <div
          role="alert"
          className="border-l-2 border-rose-500/60 bg-rose-500/5 px-3 py-2 flex items-start gap-2 text-xs text-rose-700 dark:text-rose-300"
        >
          <AlertTriangle className="h-3.5 w-3.5 mt-0.5 shrink-0" />
          <span>{actionError}</span>
        </div>
      )}

      {schedules.length === 0 ? (
        <p className="py-2 text-xs text-muted-foreground font-mono">
          {translate("projects:automationSchedulesEmpty")}
        </p>
      ) : (
        <ul className="divide-y divide-border/50 border-t border-b border-border/50">
          {schedules.map((schedule) => {
            const isBusy = busyScheduleId === schedule.id;
            const isRunning = runningScheduleId === schedule.id;
            return (
              <li
                key={schedule.id}
                className="py-4 flex flex-col gap-3 sm:flex-row sm:items-start sm:justify-between"
              >
                <div className="min-w-0 flex-1 space-y-1.5">
                  <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
                    <span className="inline-flex items-center gap-1.5">
                      <span
                        aria-hidden="true"
                        className={`h-2 w-2 shrink-0 rounded-full ${statusDotClass(
                          schedule.last_status,
                          schedule.enabled,
                        )}`}
                      />
                      <span className="text-sm font-medium text-foreground">{schedule.name}</span>
                    </span>
                    <code className="font-mono text-xs text-foreground/90">
                      {schedule.cron_expr}
                    </code>
                    <span className="font-mono text-xs text-muted-foreground">
                      {schedule.branch || defaultBranch || "main"}
                    </span>
                    <span className="font-mono text-xs text-muted-foreground">
                      {schedule.audit_profile}
                    </span>
                    {schedule.audit_domain && schedule.audit_domain !== "security" && (
                      <span className="font-mono text-xs text-primary">
                        {formatAuditDomain(schedule.audit_domain, translate)}
                      </span>
                    )}
                    <span className="text-xs text-muted-foreground">
                      {schedule.enabled
                        ? translate("projects:automationStatusEnabled")
                        : translate("projects:automationStatusDisabled")}
                    </span>
                  </div>

                  <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-[11px] font-mono text-muted-foreground tabular-nums">
                    <span>
                      {schedule.next_run_at
                        ? translate("projects:automationScheduleNextRun", {
                            time: formatTimestamp(schedule.next_run_at),
                          })
                        : translate("projects:automationScheduleUnscheduled")}
                    </span>
                    <span>
                      {schedule.last_run_at
                        ? translate("projects:automationScheduleLastRun", {
                            time: formatTimestamp(schedule.last_run_at),
                          })
                        : translate("projects:automationScheduleNeverRun")}
                    </span>
                    {schedule.last_status && <span>{schedule.last_status}</span>}
                    {schedule.last_task_id && (
                      <span>
                        {translate("projects:automationLastTask", { id: schedule.last_task_id })}
                      </span>
                    )}
                  </div>
                </div>

                <div className="flex flex-wrap items-center gap-2 shrink-0">
                  <Button
                    type="button"
                    variant="outline"
                    size="sm"
                    disabled={!canManage || isBusy || isRunning}
                    aria-label={translate("projects:automationScheduleRunNowNamed", {
                      name: schedule.name,
                    })}
                    onClick={() => void handleRunScheduleNow(schedule)}
                    className="cyber-btn-ghost h-7 px-2.5 text-xs gap-1"
                  >
                    {isRunning ? (
                      <Loader2 className="h-3 w-3 motion-safe:animate-spin" />
                    ) : (
                      <Play className="h-3 w-3" />
                    )}
                    {translate("projects:automationScheduleRunNow")}
                  </Button>
                  <Button
                    type="button"
                    variant="outline"
                    size="sm"
                    disabled={!canManage || isBusy || isRunning}
                    aria-label={
                      schedule.enabled
                        ? translate("projects:automationScheduleDisableNamed", {
                            name: schedule.name,
                          })
                        : translate("projects:automationScheduleEnableNamed", {
                            name: schedule.name,
                          })
                    }
                    onClick={() => void handleToggleSchedule(schedule)}
                    className="cyber-btn-ghost h-7 px-2.5 text-xs"
                  >
                    {isBusy ? (
                      <Loader2 className="h-3.5 w-3.5 motion-safe:animate-spin" />
                    ) : schedule.enabled ? (
                      translate("projects:automationActionDisable")
                    ) : (
                      translate("projects:automationActionEnable")
                    )}
                  </Button>
                  <Button
                    type="button"
                    variant="ghost"
                    size="sm"
                    disabled={!canManage || isBusy || isRunning}
                    aria-label={translate("projects:automationScheduleDeleteNamed", {
                      name: schedule.name,
                    })}
                    onClick={() => void handleDeleteSchedule(schedule)}
                    className="h-7 px-2 text-xs text-muted-foreground hover:text-destructive"
                  >
                    <Trash2 className="h-3.5 w-3.5" />
                  </Button>
                </div>
              </li>
            );
          })}
        </ul>
      )}

      <ScheduleCreateForm
        projectId={projectId}
        canManage={canManage}
        defaultBranch={defaultBranch}
        onCreated={(created) => onSchedulesChange((prev) => [created, ...prev])}
        onActionError={setActionError}
      />
    </section>
  );
}
