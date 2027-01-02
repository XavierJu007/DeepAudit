import { useEffect, useState } from "react";
import { useTranslation } from "react-i18next";
import { toast } from "sonner";
import type { BaselineTaskCandidate } from "@/components/audit/BaselineDiffPanel";
import { uiLocale } from "@/i18n";
import { downloadTaskSarif } from "@/shared/api/diffAndSarif";
import type { ReviewSubmitOptions } from "@/shared/api/researchWorkbench";
import { api } from "@/shared/config/database";
import { useAuth } from "@/shared/context/AuthContext";
import type { AuditIssue, AuditTask } from "@/shared/types";
import { useTaskPermissions } from "@/shared/utils/permissions";
import { ZOMBIE_TIMEOUT_MS } from "./constants";

/** Manage audit task fetching, progress polling, baseline candidates, and issue triage actions. */
export function useTaskDetailData(id: string | undefined, diffOpen: boolean) {
  const { t: translate } = useTranslation();
  const { user } = useAuth();
  const [task, setTask] = useState<AuditTask | null>(null);
  const { canCancel, canScan, canTriage } = useTaskPermissions(task?.id === id ? task : null, user);
  const [issues, setIssues] = useState<AuditIssue[]>([]);
  const [loading, setLoading] = useState(true);
  const [exportingSarif, setExportingSarif] = useState(false);
  const [baselineCandidates, setBaselineCandidates] = useState<BaselineTaskCandidate[]>([]);
  const [cancelling, setCancelling] = useState(false);
  const [lastProgressTime, setLastProgressTime] = useState<number>(Date.now());
  const [lastProgress, setLastProgress] = useState<number>(0);

  useEffect(() => {
    if (!id) return;
    let active = true;

    const loadTaskDetail = async () => {
      try {
        setLoading(true);
        const [taskData, issuesData] = await Promise.all([
          api.getAuditTaskById(id),
          api.getAuditIssues(id),
        ]);
        if (!active) return;
        setTask(taskData);
        setIssues(issuesData);
      } catch (error) {
        console.error("Failed to load task detail:", error);
        if (active) {
          toast.error(translate("audit:couldNotLoadTaskDetails"));
        }
      } finally {
        if (active) {
          setLoading(false);
        }
      }
    };

    void loadTaskDetail();
    return () => {
      active = false;
    };
  }, [id]);

  // Silent progress update for running tasks
  useEffect(() => {
    if (!task || !id) return;
    if (task.status !== "running" && task.status !== "pending") return;

    const intervalId = setInterval(async () => {
      try {
        const [taskData, issuesData] = await Promise.all([
          api.getAuditTaskById(id),
          api.getAuditIssues(id),
        ]);

        if (!taskData) {
          console.error("Could not fetch task data");
          return;
        }

        const currentProgress = taskData.scanned_files || 0;
        if (currentProgress !== lastProgress) {
          setLastProgress(currentProgress);
          setLastProgressTime(Date.now());
        } else if (
          taskData.status === "running" &&
          Date.now() - lastProgressTime > ZOMBIE_TIMEOUT_MS
        ) {
          toast.warning(
            canCancel
              ? translate("audit:taskMayHaveStoppedRespondingCancelItAndTry")
              : translate("audit:taskMayHaveStoppedResponding", { value1: id }),
            { id: "zombie-warning", duration: 10000 },
          );
        }

        if (
          taskData.status !== task.status ||
          taskData.scanned_files !== task.scanned_files ||
          taskData.issues_count !== task.issues_count
        ) {
          setTask(taskData);
          setIssues(issuesData);

          if (["completed", "failed", "cancelled"].includes(taskData.status)) {
            clearInterval(intervalId);
          }
        }
      } catch (error) {
        console.error("Could not refresh task:", error);
        toast.error(translate("audit:couldNotGetTaskStatusCheckYourConnection"), {
          id: "network-error",
          duration: 5000,
        });
      }
    }, 3000);

    return () => clearInterval(intervalId);
  }, [task?.status, task?.scanned_files, task?.issues_count, id, lastProgress, lastProgressTime, canCancel]);

  useEffect(() => {
    if (!diffOpen || !task?.project_id) return;
    let active = true;
    api
      .getAuditTasks(task.project_id)
      .then((allTasks) => {
        if (!active) return;
        const candidates = allTasks
          .filter((item) => item.id !== task.id && item.status === "completed")
          .sort(
            (a, b) =>
              Date.parse(b.completed_at || b.created_at) -
              Date.parse(a.completed_at || a.created_at),
          )
          .map((item) => ({
            id: item.id,
            label: `${item.id.slice(0, 8)} · ${new Date(
              item.completed_at || item.created_at,
            ).toLocaleDateString(uiLocale())}${
              item.commit_sha ? ` · ${item.commit_sha.slice(0, 8)}` : ""
            }`,
            createdAt: item.completed_at || item.created_at,
          }));
        setBaselineCandidates(candidates);
      })
      .catch((error) => {
        if (active) console.warn("Failed to load baseline task candidates:", error);
      });
    return () => {
      active = false;
    };
  }, [diffOpen, task?.project_id, task?.id]);

  const handleCancelTask = async () => {
    if (!id || !canCancel || cancelling) return;

    try {
      setCancelling(true);
      await api.cancelAuditTask(id);
      toast.success(translate("common:taskCancelled"));
      const taskData = await api.getAuditTaskById(id);
      if (taskData) {
        setTask(taskData);
      }
    } catch (error: unknown) {
      console.error("Could not cancel task:", error);
      const detail = (error as { response?: { data?: { detail?: string } } })?.response?.data
        ?.detail;
      toast.error(detail || translate("audit:couldNotCancelTask"));
    } finally {
      setCancelling(false);
    }
  };

  const handleExportSarif = async () => {
    if (!task || exportingSarif) return;
    try {
      setExportingSarif(true);
      await downloadTaskSarif("audit", task.id);
      toast.success(translate("audit:sarifExported"));
    } catch (error) {
      console.error("Failed to export SARIF report:", error);
      toast.error(translate("audit:sarifExportFailed"));
    } finally {
      setExportingSarif(false);
    }
  };

  const handleIssueStatusChange = async (
    issue: AuditIssue,
    newStatus: AuditIssue["status"],
    note?: string,
    options?: ReviewSubmitOptions,
  ) => {
    if (!id || !canTriage) return;
    try {
      const payload: Partial<AuditIssue> & {
        note?: string;
        remember_fp?: boolean;
        memory_days?: number;
      } = {
        status: newStatus,
        ...(note ? { note } : {}),
        ...(options?.rememberFp
          ? { remember_fp: true, memory_days: options.memoryDays ?? 90 }
          : {}),
      };
      await api.updateAuditIssue(id, issue.id, payload);
      toast.success(translate("common:statusUpdated"));
      const issuesData = await api.getAuditIssues(id);
      setIssues(issuesData);
    } catch (error) {
      console.error("Failed to update issue status:", error);
      toast.error(translate("common:couldNotUpdateStatus"));
      if (note !== undefined || options?.rememberFp) throw error;
    }
  };

  return {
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
  };
}
