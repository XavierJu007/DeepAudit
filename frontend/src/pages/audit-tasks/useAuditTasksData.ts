import { useEffect, useRef, useState } from "react";
import { useTranslation } from "react-i18next";
import { toast } from "sonner";

import { type AgentFinding, type AgentTask, cancelAgentTask } from "@/shared/api/agentTasks";
import { apiClient } from "@/shared/api/serverClient";
import { api } from "@/shared/config/database";
import type { AuditIssue, AuditTask } from "@/shared/types";

import { fetchAllAgentFindings, fetchAllAgentTasks, ZOMBIE_TIMEOUT } from "./taskUtils";

function getAxiosErrorDetail(error: unknown): string | undefined {
  if (typeof error !== "object" || error === null || !("response" in error)) return undefined;
  const detail = (error as { response?: { data?: { detail?: unknown } } }).response?.data?.detail;
  return typeof detail === "string" && detail ? detail : undefined;
}

export function useAuditTasksData() {
  const { t: translate } = useTranslation();

  // 普通任务状态
  const [tasks, setTasks] = useState<AuditTask[]>([]);
  const [loading, setLoading] = useState(true);
  const [cancellingTaskId, setCancellingTaskId] = useState<string | null>(null);

  // Agent任务状态
  const [agentTasks, setAgentTasks] = useState<AgentTask[]>([]);
  const [agentLoading, setAgentLoading] = useState(true);
  const [cancellingAgentTaskId, setCancellingAgentTaskId] = useState<string | null>(null);

  // 导出对话框状态
  const [exportingTaskId, setExportingTaskId] = useState<string | null>(null);
  const [showExportDialog, setShowExportDialog] = useState(false);
  const [exportTask, setExportTask] = useState<AuditTask | null>(null);
  const [exportIssues, setExportIssues] = useState<AuditIssue[]>([]);
  // Agent 任务导出对话框状态
  const [showAgentExportDialog, setShowAgentExportDialog] = useState(false);
  const [exportAgentTask, setExportAgentTask] = useState<AgentTask | null>(null);
  const [exportAgentFindings, setExportAgentFindings] = useState<AgentFinding[]>([]);

  // Zombie task detection: track progress and time for each task
  const taskProgressRef = useRef<Map<string, { progress: number; time: number }>>(new Map());

  const loadTasks = async () => {
    try {
      setLoading(true);
      const data = await api.getAuditTasks();
      setTasks(data);
    } catch (error) {
      console.error("Failed to load tasks:", error);
      toast.error(translate("audit:couldNotLoadTask"));
    } finally {
      setLoading(false);
    }
  };

  // 加载Agent任务（支持静默更新，不触发 loading 状态）
  const loadAgentTasks = async (silent = false) => {
    try {
      if (!silent) {
        setAgentLoading(true);
      }
      const data = await fetchAllAgentTasks();
      setAgentTasks(data);
    } catch (error) {
      console.error("Failed to load agent tasks:", error);
      if (!silent) {
        toast.error(translate("audit:couldNotLoadAgentTasks"));
      }
    } finally {
      if (!silent) {
        setAgentLoading(false);
      }
    }
  };

  const handleCancelTask = async (taskId: string) => {
    if (cancellingTaskId) return;

    try {
      setCancellingTaskId(taskId);
      await api.cancelAuditTask(taskId);
      toast.success(translate("common:taskCancelled"));
      await loadTasks();
    } catch (error: unknown) {
      console.error("Could not cancel task:", error);
      toast.error(getAxiosErrorDetail(error) || translate("audit:couldNotCancelTask"));
    } finally {
      setCancellingTaskId(null);
    }
  };

  const handleCancelAgentTask = async (taskId: string) => {
    if (cancellingAgentTaskId) return;

    try {
      setCancellingAgentTaskId(taskId);
      await cancelAgentTask(taskId);
      toast.success(translate("audit:agentTaskCancelled"));
      // 取消后刷新列表，不使用静默模式以显示最新状态
      await loadAgentTasks(false);
    } catch (error: unknown) {
      console.error("Could not cancel agent task:", error);
      toast.error(getAxiosErrorDetail(error) || translate("audit:couldNotCancelAgentTask"));
    } finally {
      setCancellingAgentTaskId(null);
    }
  };

  // 打开快速扫描任务导出对话框
  const handleOpenExportDialog = async (task: AuditTask) => {
    try {
      setExportingTaskId(task.id);
      // 获取任务的问题列表
      const issuesResponse = await apiClient.get(`/tasks/${task.id}/issues`);
      setExportTask(task);
      setExportIssues(issuesResponse.data || []);
      setShowExportDialog(true);
    } catch (error: unknown) {
      console.error("Could not load issues:", error);
      toast.error(translate("audit:couldNotLoadIssues"));
    } finally {
      setExportingTaskId(null);
    }
  };

  // 打开 Agent 任务导出对话框
  const handleOpenAgentExportDialog = async (task: AgentTask) => {
    try {
      setExportingTaskId(task.id);
      // 分页拉取完整 findings 列表，避免默认 limit=200 截断导出结果
      const findings = await fetchAllAgentFindings(task.id);
      setExportAgentTask(task);
      setExportAgentFindings(findings);
      setShowAgentExportDialog(true);
    } catch (error: unknown) {
      console.error("Could not load findings:", error);
      toast.error(translate("audit:couldNotLoadAuditResults"));
    } finally {
      setExportingTaskId(null);
    }
  };

  useEffect(() => {
    loadTasks();
    loadAgentTasks();
  }, []);

  // Silently update active tasks progress (no loading state trigger)
  useEffect(() => {
    const activeTasks = tasks.filter(
      (task) => task.status === "running" || task.status === "pending",
    );

    if (activeTasks.length === 0) {
      taskProgressRef.current.clear();
      return;
    }

    const intervalId = setInterval(async () => {
      try {
        const updatedData = await api.getAuditTasks();

        setTasks((prevTasks) => {
          return prevTasks.map((prevTask) => {
            const updated = updatedData.find((t) => t.id === prevTask.id);
            if (!updated) return prevTask;

            // Zombie task detection
            if (updated.status === "running") {
              const currentProgress = updated.scanned_files || 0;
              const lastRecord = taskProgressRef.current.get(updated.id);

              if (lastRecord) {
                if (currentProgress !== lastRecord.progress) {
                  taskProgressRef.current.set(updated.id, { progress: currentProgress, time: Date.now() });
                } else if (Date.now() - lastRecord.time > ZOMBIE_TIMEOUT) {
                  toast.warning(
                    translate("audit:taskMayHaveStoppedResponding", {
                      value1: updated.project?.name || translate("common:unknown"),
                    }),
                    {
                      id: `zombie-${updated.id}`,
                      duration: 10000,
                      action: {
                        label: translate("audit:cancelTask"),
                        onClick: () => handleCancelTask(updated.id),
                      },
                    },
                  );
                  taskProgressRef.current.set(updated.id, { progress: currentProgress, time: Date.now() });
                }
              } else {
                taskProgressRef.current.set(updated.id, { progress: currentProgress, time: Date.now() });
              }
            } else {
              taskProgressRef.current.delete(updated.id);
            }

            if (
              updated.status !== prevTask.status ||
              updated.scanned_files !== prevTask.scanned_files ||
              updated.issues_count !== prevTask.issues_count
            ) {
              return updated;
            }
            return prevTask;
          });
        });
      } catch (error) {
        console.error("Could not refresh task list:", error);
        toast.error(translate("audit:couldNotGetTaskStatusCheckYourConnection"), {
          id: "network-error",
          duration: 5000,
        });
      }
    }, 3000);

    return () => clearInterval(intervalId);
  }, [tasks.map((t) => t.id + t.status).join(",")]);

  // 自动刷新Agent任务（静默更新，不显示 loading）
  useEffect(() => {
    const activeAgentTasks = agentTasks.filter(
      (task) => task.status === "running" || task.status === "pending",
    );

    if (activeAgentTasks.length === 0) return;

    const intervalId = setInterval(() => loadAgentTasks(true), 5000);
    return () => clearInterval(intervalId);
  }, [agentTasks.map((t) => t.id + t.status).join(",")]);

  return {
    tasks,
    loading,
    loadTasks,
    cancellingTaskId,
    handleCancelTask,
    agentTasks,
    agentLoading,
    cancellingAgentTaskId,
    handleCancelAgentTask,
    exportingTaskId,
    showExportDialog,
    setShowExportDialog,
    exportTask,
    exportIssues,
    handleOpenExportDialog,
    showAgentExportDialog,
    setShowAgentExportDialog,
    exportAgentTask,
    exportAgentFindings,
    handleOpenAgentExportDialog,
  };
}
