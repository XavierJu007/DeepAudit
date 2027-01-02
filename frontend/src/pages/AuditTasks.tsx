/**
 * Audit Tasks Page
 * Cyberpunk Terminal Aesthetic
 * 支持普通审计任务和Agent审计任务
 */

import { uiLocale } from "@/i18n";
import { useTranslation } from "react-i18next";
import { useState, useEffect, useRef } from "react";

import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Progress } from "@/components/ui/progress";
import {
  Activity,
  AlertTriangle,
  CheckCircle,
  Clock,
  Search,
  FileText,
  Calendar,
  Plus,
  XCircle,
  ArrowUpRight,
  Shield,
  Terminal,
  Bot,
  Zap,
  Download
} from "lucide-react";
import { api } from "@/shared/config/database";
import { apiClient } from "@/shared/api/serverClient";
import type { AuditTask } from "@/shared/types";
import { Link, useNavigate } from "react-router-dom";
import { toast } from "sonner";
import CreateTaskDialog from "@/components/audit/CreateTaskDialog";
import TerminalProgressDialog, { getTerminalTaskType } from "@/components/audit/TerminalProgressDialog";
import ExportReportDialog from "@/components/reports/ExportReportDialog";
import { calculateTaskProgress } from "@/shared/utils/utils";
import { getAgentTasks, cancelAgentTask, getAgentFindings, type AgentTask, type AgentFinding, type AuditDomain } from "@/shared/api/agentTasks";
import ReportExportDialog from "@/pages/AgentAudit/components/LazyReportExportDialog";

// Zombie task detection config
const ZOMBIE_TIMEOUT = 180000; // 3 minutes without progress is potentially stuck
const AGENT_TASKS_PAGE_SIZE = 100;
const AGENT_FINDINGS_PAGE_SIZE = 500;

async function fetchAllAgentTasks(): Promise<AgentTask[]> {
  const all: AgentTask[] = [];
  let skip = 0;
  while (true) {
    const page = await getAgentTasks({ skip, limit: AGENT_TASKS_PAGE_SIZE });
    if (!Array.isArray(page) || page.length === 0) break;
    all.push(...page);
    if (page.length < AGENT_TASKS_PAGE_SIZE) break;
    skip += page.length;
  }
  return all;
}

async function fetchAllAgentFindings(taskId: string): Promise<AgentFinding[]> {
  const all: AgentFinding[] = [];
  let skip = 0;
  while (true) {
    const page = await getAgentFindings(taskId, { skip, limit: AGENT_FINDINGS_PAGE_SIZE });
    if (!Array.isArray(page) || page.length === 0) break;
    all.push(...page);
    if (page.length < AGENT_FINDINGS_PAGE_SIZE) break;
    skip += page.length;
  }
  return all;
}

// 任务类型标签
type TaskTab = "regular" | "agent";

export default function AuditTasks() {
  const { t: translate } = useTranslation();
  const navigate = useNavigate();
  const [activeTab, setActiveTab] = useState<TaskTab>("agent"); // 默认显示Agent任务

  // 普通任务状态
  const [tasks, setTasks] = useState<AuditTask[]>([]);
  const [loading, setLoading] = useState(true);
  const [searchTerm, setSearchTerm] = useState("");
  const [statusFilter, setStatusFilter] = useState<string>("all");
  const [showCreateDialog, setShowCreateDialog] = useState(false);
  const [cancellingTaskId, setCancellingTaskId] = useState<string | null>(null);
  const [showTerminal, setShowTerminal] = useState(false);
  const [currentTaskId, setCurrentTaskId] = useState<string | null>(null);
  const currentTaskType = getTerminalTaskType(tasks.find(task => task.id === currentTaskId)) ?? "repository";

  // Agent任务状态
  const [agentTasks, setAgentTasks] = useState<AgentTask[]>([]);
  const [agentLoading, setAgentLoading] = useState(true);
  const [domainFilter, setDomainFilter] = useState<"any" | AuditDomain>("any");
  const [cancellingAgentTaskId, setCancellingAgentTaskId] = useState<string | null>(null);
  const [exportingTaskId, setExportingTaskId] = useState<string | null>(null);
  const [showExportDialog, setShowExportDialog] = useState(false);
  const [exportTask, setExportTask] = useState<AuditTask | null>(null);
  const [exportIssues, setExportIssues] = useState<any[]>([]);
  // Agent 任务导出对话框状态
  const [showAgentExportDialog, setShowAgentExportDialog] = useState(false);
  const [exportAgentTask, setExportAgentTask] = useState<AgentTask | null>(null);
  const [exportAgentFindings, setExportAgentFindings] = useState<AgentFinding[]>([]);

  // Zombie task detection: track progress and time for each task
  const taskProgressRef = useRef<Map<string, { progress: number; time: number }>>(new Map());

  useEffect(() => {
    loadTasks();
    loadAgentTasks();
  }, []);

  // 加载Agent任务（支持静默更新，不触发 loading 状态）
  const loadAgentTasks = async (silent = false) => {
    try {
      if (!silent) {
        setAgentLoading(true);
      }
      const data = await fetchAllAgentTasks();
      setAgentTasks(data);
    } catch (error) {
      console.error('Failed to load agent tasks:', error);
      if (!silent) {
        toast.error(translate("audit:couldNotLoadAgentTasks"));
      }
    } finally {
      if (!silent) {
        setAgentLoading(false);
      }
    }
  };

  // Silently update active tasks progress (no loading state trigger)
  useEffect(() => {
    const activeTasks = tasks.filter(
      task => task.status === 'running' || task.status === 'pending'
    );

    if (activeTasks.length === 0) {
      taskProgressRef.current.clear();
      return;
    }

    const intervalId = setInterval(async () => {
      try {
        const updatedData = await api.getAuditTasks();

        setTasks(prevTasks => {
          return prevTasks.map(prevTask => {
            const updated = updatedData.find(t => t.id === prevTask.id);
            if (!updated) return prevTask;

            // Zombie task detection
            if (updated.status === 'running') {
              const currentProgress = updated.scanned_files || 0;
              const lastRecord = taskProgressRef.current.get(updated.id);

              if (lastRecord) {
                if (currentProgress !== lastRecord.progress) {
                  taskProgressRef.current.set(updated.id, { progress: currentProgress, time: Date.now() });
                } else if (Date.now() - lastRecord.time > ZOMBIE_TIMEOUT) {
                  toast.warning(translate("audit:taskMayHaveStoppedResponding", { value1: updated.project?.name || translate("common:unknown") }), {
                    id: `zombie-${updated.id}`,
                    duration: 10000,
                    action: {
                      label: translate("audit:cancelTask"),
                      onClick: () => handleCancelTask(updated.id),
                    },
                  });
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
        console.error('Could not refresh task list:', error);
        toast.error(translate("audit:couldNotGetTaskStatusCheckYourConnection"), {
          id: 'network-error',
          duration: 5000,
        });
      }
    }, 3000);

    return () => clearInterval(intervalId);
  }, [tasks.map(t => t.id + t.status).join(',')]);

  // 自动刷新Agent任务（静默更新，不显示 loading）
  useEffect(() => {
    const activeAgentTasks = agentTasks.filter(
      task => task.status === 'running' || task.status === 'pending'
    );

    if (activeAgentTasks.length === 0) return;

    const intervalId = setInterval(() => loadAgentTasks(true), 5000);
    return () => clearInterval(intervalId);
  }, [agentTasks.map(t => t.id + t.status).join(',')]);

  const handleCancelTask = async (taskId: string) => {
    if (cancellingTaskId) return;

    try {
      setCancellingTaskId(taskId);
      await api.cancelAuditTask(taskId);
      toast.success(translate("common:taskCancelled"));
      await loadTasks();
    } catch (error: any) {
      console.error('Could not cancel task:', error);
      toast.error(error?.response?.data?.detail || translate("audit:couldNotCancelTask"));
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
    } catch (error: any) {
      console.error('Could not cancel agent task:', error);
      toast.error(error?.response?.data?.detail || translate("audit:couldNotCancelAgentTask"));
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
    } catch (error: any) {
      console.error('Could not load issues:', error);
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
    } catch (error: any) {
      console.error('Could not load findings:', error);
      toast.error(translate("audit:couldNotLoadAuditResults"));
    } finally {
      setExportingTaskId(null);
    }
  };

  const loadTasks = async () => {
    try {
      setLoading(true);
      const data = await api.getAuditTasks();
      setTasks(data);
    } catch (error) {
      console.error('Failed to load tasks:', error);
      toast.error(translate("audit:couldNotLoadTask"));
    } finally {
      setLoading(false);
    }
  };

  const handleFastScanStarted = (taskId: string) => {
    setCurrentTaskId(taskId);
    setShowTerminal(true);
  };

  const getStatusBadge = (status: string) => {
    switch (status) {
      case 'completed':
        return (
          <span className="inline-flex items-center gap-1.5 text-xs font-medium text-emerald-700 dark:text-emerald-400">
            <span aria-hidden="true" className="h-1.5 w-1.5 rounded-full bg-emerald-500" />
            {translate("common:complete")}
          </span>
        );
      case 'partial':
        return (
          <span className="inline-flex items-center gap-1.5 text-xs font-medium text-amber-700 dark:text-amber-400">
            <span aria-hidden="true" className="h-1.5 w-1.5 rounded-full bg-amber-500" />
            {translate("common:partial")}
          </span>
        );
      case 'running':
        return (
          <span className="inline-flex items-center gap-1.5 text-xs font-medium text-sky-700 dark:text-sky-400">
            <span aria-hidden="true" className="h-1.5 w-1.5 rounded-full bg-sky-500 animate-pulse" />
            {translate("common:running")}
          </span>
        );
      case 'failed':
        return (
          <span className="inline-flex items-center gap-1.5 text-xs font-medium text-rose-700 dark:text-rose-400">
            <span aria-hidden="true" className="h-1.5 w-1.5 rounded-full bg-rose-500" />
            {translate("common:failed")}
          </span>
        );
      case 'cancelled':
        return (
          <span className="inline-flex items-center gap-1.5 text-xs font-medium text-muted-foreground">
            <span aria-hidden="true" className="h-1.5 w-1.5 rounded-full bg-muted-foreground/60" />
            {translate("common:cancelled")}
          </span>
        );
      default:
        return (
          <span className="inline-flex items-center gap-1.5 text-xs font-medium text-muted-foreground">
            <span aria-hidden="true" className="h-1.5 w-1.5 rounded-full bg-muted-foreground/60" />
            {translate("common:waiting")}
          </span>
        );
    }
  };

  const getStatusIcon = (status: string) => {
    switch (status) {
      case 'completed': return <CheckCircle className="w-4 h-4 text-emerald-700 dark:text-emerald-400" />;
      case 'partial': return <AlertTriangle className="w-4 h-4 text-amber-600 dark:text-amber-400" />;
      case 'running': return <Activity className="w-4 h-4 text-sky-700 dark:text-sky-400" />;
      case 'failed': return <AlertTriangle className="w-4 h-4 text-rose-600 dark:text-rose-400" />;
      case 'cancelled': return <XCircle className="w-4 h-4 text-muted-foreground" />;
      default: return <Clock className="w-4 h-4 text-muted-foreground" />;
    }
  };

  const formatDate = (dateString: string) => {
    return new Date(dateString).toLocaleDateString(uiLocale(), {
      year: 'numeric',
      month: 'short',
      day: 'numeric',
      hour: '2-digit',
      minute: '2-digit'
    });
  };

  const filteredTasks = tasks.filter(task => {
    const matchesSearch = task.project?.name.toLowerCase().includes(searchTerm.toLowerCase()) ||
      task.task_type.toLowerCase().includes(searchTerm.toLowerCase());
    const matchesStatus = statusFilter === "all" || task.status === statusFilter;
    return matchesSearch && matchesStatus;
  });

  const resolveTaskDomain = (task: AgentTask): AuditDomain => {
    const raw = task.audit_domain;
    if (raw === "quality" || raw === "performance" || raw === "all" || raw === "security") {
      return raw;
    }
    return "security";
  };

  const renderDomainLabel = (domain: AuditDomain) => {
    const meta =
      domain === "quality"
        ? { dot: "bg-primary", text: "text-primary", label: translate("audit:domainQuality") }
        : domain === "performance"
          ? { dot: "bg-amber-500", text: "text-amber-700 dark:text-amber-400", label: translate("audit:domainPerformance") }
          : domain === "all"
            ? { dot: "bg-sky-500", text: "text-sky-700 dark:text-sky-400", label: translate("audit:domainFullStack") }
            : { dot: "bg-muted-foreground/60", text: "text-muted-foreground", label: translate("audit:domainSecurity") };
    return (
      <span
        data-task-domain={domain}
        className={`inline-flex items-center gap-1.5 text-xs font-medium whitespace-nowrap ${meta.text}`}
      >
        <span aria-hidden="true" className={`h-1.5 w-1.5 rounded-full ${meta.dot}`} />
        {meta.label}
      </span>
    );
  };

  const filteredAgentTasks = agentTasks.filter(task => {
    const matchesSearch = (task.name || '').toLowerCase().includes(searchTerm.toLowerCase()) ||
      task.task_type.toLowerCase().includes(searchTerm.toLowerCase());
    const matchesStatus = statusFilter === "all" || task.status === statusFilter;
    const matchesDomain = domainFilter === "any" || resolveTaskDomain(task) === domainFilter;
    return matchesSearch && matchesStatus && matchesDomain;
  });

  // 统计数据
  const regularStats = {
    total: tasks.length,
    completed: tasks.filter(t => t.status === 'completed').length,
    running: tasks.filter(t => t.status === 'running').length,
    failed: tasks.filter(t => t.status === 'failed').length,
  };

  const agentStats = {
    total: agentTasks.length,
    completed: agentTasks.filter(t => t.status === 'completed').length,
    running: agentTasks.filter(t => t.status === 'running').length,
    failed: agentTasks.filter(t => t.status === 'failed').length,
  };

  const currentStats = activeTab === "agent" ? agentStats : regularStats;

  if ((activeTab === "regular" && loading) || (activeTab === "agent" && agentLoading)) {
    return (
      <div className="flex items-center justify-center min-h-[60vh]">
        <div className="text-center space-y-4">
          <div className="loading-spinner mx-auto" />
          <p className="text-muted-foreground font-mono text-sm uppercase tracking-wider">{translate("audit:loadingTaskData")}</p>
        </div>
      </div>
    );
  }

  return (
    <div className="space-y-6 p-6 cyber-bg-elevated min-h-screen relative">
      {/* Grid background */}
      <div className="absolute inset-0 cyber-grid-subtle pointer-events-none" />

      {/* Mode Switcher */}
      <div className="relative z-10">
        <div role="group" aria-label={translate("audit:taskType", { defaultValue: "Task mode" })} className="flex flex-wrap items-end gap-8 border-b border-border/60">
          <button
            type="button"
            aria-pressed={activeTab === "agent"}
            onClick={() => setActiveTab("agent")}
            className={`group -mb-px flex items-center gap-2.5 border-b-2 pb-3 text-left transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring ${
              activeTab === "agent"
                ? "border-primary text-foreground"
                : "border-transparent text-muted-foreground hover:text-foreground"
            }`}
          >
            <Bot className={`w-4 h-4 transition-colors ${activeTab === "agent" ? "text-primary" : "text-muted-foreground group-hover:text-primary"}`} />
            <span className="text-base font-semibold tracking-tight">{translate("common:agentAuditHeading")}</span>
            <span className="font-mono text-xs tabular-nums text-muted-foreground">{agentStats.total}</span>
            {agentStats.running > 0 && (
              <span className="inline-flex items-center gap-1.5 text-xs font-medium text-primary tabular-nums">
                <span aria-hidden="true" className="h-1.5 w-1.5 rounded-full bg-primary animate-pulse" />
                {agentStats.running} {translate("common:running")}
              </span>
            )}
          </button>

          <button
            type="button"
            aria-pressed={activeTab === "regular"}
            onClick={() => setActiveTab("regular")}
            className={`group -mb-px flex items-center gap-2.5 border-b-2 pb-3 text-left transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring ${
              activeTab === "regular"
                ? "border-brand-secondary text-foreground"
                : "border-transparent text-muted-foreground hover:text-foreground"
            }`}
          >
            <Zap className={`w-4 h-4 transition-colors ${activeTab === "regular" ? "text-brand-secondary" : "text-muted-foreground group-hover:text-brand-secondary"}`} />
            <span className="text-base font-semibold tracking-tight">{translate("audit:quickScanTasks")}</span>
            <span className="font-mono text-xs tabular-nums text-muted-foreground">{regularStats.total}</span>
            {regularStats.running > 0 && (
              <span className="inline-flex items-center gap-1.5 text-xs font-medium text-brand-secondary tabular-nums">
                <span aria-hidden="true" className="h-1.5 w-1.5 rounded-full bg-brand-secondary animate-pulse" />
                {regularStats.running} {translate("common:running")}
              </span>
            )}
          </button>
        </div>
        <p className="mt-2.5 text-sm text-muted-foreground">
          {activeTab === "agent"
            ? translate("audit:llmPoweredAgentsReviewTheCodeTogetherAndVerify")
            : translate("audit:fastRuleBasedCodeScanningForLargeBatches")}
        </p>
      </div>

      {/* Stats Summary */}
      <div className="grid grid-cols-2 md:grid-cols-4 gap-y-4 md:gap-y-0 md:divide-x md:divide-border/50 border-b border-border/60 py-4 relative z-10">
        <div className="md:px-6 md:first:pl-0 md:last:pr-0">
          <p className="stat-label">{translate("audit:totalTasks")}</p>
          <p className="stat-value tabular-nums">{currentStats.total}</p>
        </div>

        <div className="md:px-6 md:first:pl-0 md:last:pr-0">
          <p className="stat-label">{translate("common:completed")}</p>
          <p className="stat-value tabular-nums text-emerald-700 dark:text-emerald-400">{currentStats.completed}</p>
        </div>

        <div className="md:px-6 md:first:pl-0 md:last:pr-0">
          <p className="stat-label">{translate("common:running")}</p>
          <p className="stat-value tabular-nums text-sky-700 dark:text-sky-400">{currentStats.running}</p>
        </div>

        <div className="md:px-6 md:first:pl-0 md:last:pr-0">
          <p className="stat-label">{translate("common:failed")}</p>
          <p className="stat-value tabular-nums text-rose-600 dark:text-rose-400">{currentStats.failed}</p>
        </div>
      </div>

      {/* Search and Filter */}
      <div className="flex flex-col md:flex-row items-center gap-4 relative z-10">
        <div className="flex-1 relative w-full">
          <Search className="absolute left-3 top-1/2 transform -translate-y-1/2 text-muted-foreground w-4 h-4 z-10" />
          <Input
            placeholder={activeTab === "agent" ? translate("audit:searchAgentTasksByName") : translate("audit:searchByProjectOrTaskType")}
            value={searchTerm}
            onChange={(e) => setSearchTerm(e.target.value)}
            className="cyber-input !pl-10"
          />
        </div>
        {activeTab === "regular" && (
          <Button className="cyber-btn-primary h-10" onClick={() => setShowCreateDialog(true)}>
            <Plus className="w-4 h-4 mr-2" />
            {translate("common:newTask")}
          </Button>
        )}
        {activeTab === "agent" && (
          <Button className="cyber-btn-primary h-10" onClick={() => navigate("/")}>
            <Bot className="w-4 h-4 mr-2" />
            {translate("audit:newAgentAudit")}
          </Button>
        )}
        <div role="group" aria-label={translate("audit:statusFilter", { defaultValue: "Status filter" })} className="flex items-center gap-4 w-full md:w-auto overflow-x-auto border-b border-border/60">
          {[
            { key: "all", label: translate("audit:all"), activeClass: "border-primary text-foreground" },
            { key: "running", label: translate("common:running"), activeClass: "border-sky-500 text-sky-700 dark:text-sky-400" },
            { key: "completed", label: translate("common:completed"), activeClass: "border-emerald-500 text-emerald-700 dark:text-emerald-400" },
            { key: "partial", label: translate("common:partial"), activeClass: "border-amber-500 text-amber-700 dark:text-amber-400" },
            { key: "failed", label: translate("common:failed"), activeClass: "border-rose-500 text-rose-700 dark:text-rose-400" },
          ].map(({ key, label, activeClass }) => {
            const active = statusFilter === key;
            return (
              <button
                key={key}
                type="button"
                aria-pressed={active}
                onClick={() => setStatusFilter(key)}
                className={`-mb-px whitespace-nowrap border-b-2 px-1 pb-2 pt-1.5 text-xs transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring ${
                  active
                    ? `${activeClass} font-medium`
                    : "border-transparent text-muted-foreground hover:text-foreground"
                }`}
              >
                {label}
              </button>
            );
          })}
        </div>
      </div>

      {/* Agent Task List */}
      {activeTab === "agent" && (
        <>
          <div
            role="group"
            aria-label={translate("audit:domainFilterLabel")}
            className="flex flex-wrap items-center gap-5 border-b border-border/50 text-xs relative z-10"
          >
            {(
              [
                { key: "any", label: translate("audit:domainAll") },
                { key: "security", label: translate("audit:domainSecurity") },
                { key: "quality", label: translate("audit:domainQuality") },
                { key: "performance", label: translate("audit:domainPerformance") },
                { key: "all", label: translate("audit:domainFullStack") },
              ] as const
            ).map(({ key, label }) => {
              const active = domainFilter === key;
              return (
                <button
                  key={key}
                  type="button"
                  data-task-domain-filter={key}
                  aria-pressed={active}
                  onClick={() => setDomainFilter(key)}
                  className={`-mb-px whitespace-nowrap border-b-2 pb-2 transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring ${
                    active
                      ? "border-primary font-medium text-foreground"
                      : "border-transparent text-muted-foreground hover:text-foreground"
                  }`}
                >
                  {label}
                </button>
              );
            })}
          </div>
          {filteredAgentTasks.length > 0 ? (
            <div className="divide-y divide-border/60 relative z-10">
              {filteredAgentTasks.map((task) => (
                <div key={task.id} className="py-6 transition-colors hover:bg-surface-hover/30 -mx-3 px-3 rounded-md">
                  {/* Task Header */}
                  <div className="flex items-start justify-between gap-4">
                    <div className="flex items-start gap-2.5 min-w-0">
                      <Bot className={`w-4 h-4 mt-1 shrink-0 ${task.status === 'completed' ? 'text-emerald-700 dark:text-emerald-400' :
                        task.status === 'partial' ? 'text-amber-600 dark:text-amber-400' :
                          task.status === 'running' ? 'text-sky-700 dark:text-sky-400' :
                            task.status === 'failed' ? 'text-rose-600 dark:text-rose-400' :
                              'text-muted-foreground'
                        }`} />
                      <div className="min-w-0">
                        <h3 className="font-semibold text-lg text-foreground tracking-tight truncate">
                          {task.name || translate("common:agentAuditTask")}
                        </h3>
                        <p className="text-xs text-muted-foreground font-mono mt-0.5">
                          {task.current_phase || task.task_type}
                        </p>
                        {(task.status === 'partial' || task.status === 'failed') && task.error_message && (
                          <p className="text-xs text-amber-700 dark:text-amber-400 mt-1 truncate max-w-2xl" title={task.error_message}>
                            {task.error_message}
                          </p>
                        )}
                      </div>
                    </div>
                    <div className="flex items-center gap-3 shrink-0">
                      {renderDomainLabel(resolveTaskDomain(task))}
                      {getStatusBadge(task.status)}
                    </div>
                  </div>

                  {/* Metrics Row */}
                  <div className="mt-4 flex flex-wrap items-baseline gap-x-6 gap-y-2 font-mono text-xs tabular-nums">
                    <div className="inline-flex items-baseline gap-1.5">
                      <span className="text-muted-foreground uppercase">{translate("audit:files")}</span>
                      <span className="text-sm font-semibold text-foreground">{task.total_files}</span>
                    </div>
                    <div className="inline-flex items-baseline gap-1.5">
                      <span className="text-muted-foreground uppercase">{translate("audit:analyzed")}</span>
                      <span className="text-sm font-semibold text-foreground">{task.analyzed_files}</span>
                    </div>
                    <div className="inline-flex items-baseline gap-1.5">
                      <span className="text-muted-foreground uppercase">{translate("common:issuesFound")}</span>
                      <span className="text-sm font-semibold text-amber-700 dark:text-amber-400">{task.findings_count}</span>
                    </div>
                    {(task.suppressed_findings_count ?? 0) > 0 && (
                      <div className="inline-flex items-baseline gap-1.5" data-suppressed-count={task.suppressed_findings_count}>
                        <span className="text-muted-foreground uppercase">{translate("audit:suppressedCountLabel")}</span>
                        <span className="text-sm font-semibold text-muted-foreground">{task.suppressed_findings_count}</span>
                      </div>
                    )}
                    <div className="inline-flex items-baseline gap-1.5">
                      <span className="text-muted-foreground uppercase">{translate("common:toolCalls")}</span>
                      <span className="text-sm font-semibold text-sky-700 dark:text-sky-400">{task.tool_calls_count || 0}</span>
                    </div>
                    <div className="inline-flex items-baseline gap-1.5">
                      <span className="text-muted-foreground uppercase">{translate("common:securityScore")}</span>
                      <span className="text-sm font-semibold text-primary">{task.security_score?.toFixed(1) || '-'}</span>
                    </div>
                  </div>

                  {/* Severity Distribution */}
                  {task.findings_count > 0 && (
                    <div className="mt-2 flex flex-wrap items-center gap-x-4 gap-y-1 font-mono text-xs tabular-nums">
                      {task.critical_count > 0 && (
                        <span className="text-rose-500">{translate("common:uiCritical")} {task.critical_count}</span>
                      )}
                      {task.high_count > 0 && (
                        <span className="text-orange-500">{translate("common:uiHigh")} {task.high_count}</span>
                      )}
                      {task.medium_count > 0 && (
                        <span className="text-yellow-500">{translate("common:uiMedium")} {task.medium_count}</span>
                      )}
                      {task.low_count > 0 && (
                        <span className="text-green-500">{translate("common:uiLow")} {task.low_count}</span>
                      )}
                    </div>
                  )}

                  {/* Progress Bar */}
                  <div className="mt-4 font-mono">
                    <div className="flex items-center justify-between gap-4 mb-1.5 text-xs text-muted-foreground tabular-nums">
                      <span className="font-medium uppercase">{translate("common:auditProgress")}</span>
                      <div className="flex items-center gap-3">
                        <span>
                          {task.slices_total > 0
                            ? `${task.slices_completed || 0} / ${task.slices_total} ${translate("agent:slices")}`
                            : `${task.analyzed_files || 0} / ${task.total_files || 0} ${translate("common:files")}`}
                        </span>
                        <span>
                          {(task.progress_percentage || 0).toFixed(0)}{translate("audit:complete")}
                        </span>
                      </div>
                    </div>
                    <Progress
                      value={task.progress_percentage || 0}
                      className="h-1.5 bg-muted [&>div]:bg-primary"
                    />
                  </div>

                  {/* Task Footer */}
                  <div className="mt-3 flex flex-wrap items-center justify-between gap-4">
                    <div className="flex flex-wrap items-center gap-x-5 gap-y-1 text-xs text-muted-foreground font-mono tabular-nums">
                      <div className="flex items-center">
                        <Calendar className="w-3.5 h-3.5 mr-1.5" />
                        {formatDate(task.created_at)}
                      </div>
                      {task.completed_at && (
                        <div className="flex items-center">
                          <CheckCircle className="w-3.5 h-3.5 mr-1.5" />
                          {formatDate(task.completed_at)}
                        </div>
                      )}
                      {task.tokens_used > 0 && (
                        <div className="flex items-center text-muted-foreground">
                          <span>{task.tokens_used.toLocaleString()} tokens</span>
                        </div>
                      )}
                    </div>

                    <div className="flex flex-wrap gap-2">
                      {(task.status === 'running' || task.status === 'pending') && (
                        <>
                          {/* 🔥 查看终端实时流按钮 */}
                          <Link to={`/agent-audit/${task.id}`}>
                            <Button size="sm" className="cyber-btn bg-sky-500/90 border-sky-500/50 text-foreground hover:bg-sky-500 h-8">
                              <Terminal className="w-3.5 h-3.5 mr-1.5" />
                              {translate("audit:viewLiveTrace")}
                            </Button>
                          </Link>
                          <Button
                            size="sm"
                            className="cyber-btn bg-rose-500/90 border-rose-500/50 text-foreground hover:bg-rose-500 h-8"
                            onClick={() => handleCancelAgentTask(task.id)}
                            disabled={cancellingAgentTaskId === task.id}
                          >
                            <XCircle className="w-3.5 h-3.5 mr-1.5" />
                            {cancellingAgentTaskId === task.id ? translate("audit:cancelling") : translate("common:cancel")}
                          </Button>
                        </>
                      )}
                      {(task.status === 'completed' || task.status === 'partial' || (task.findings_count != null && task.findings_count > 0)) && (
                        <Button
                          variant="ghost"
                          size="sm"
                          className="h-8 text-muted-foreground hover:text-foreground"
                          onClick={() => handleOpenAgentExportDialog(task)}
                          disabled={exportingTaskId === task.id}
                        >
                          <Download className="w-3.5 h-3.5 mr-1.5" />
                          {exportingTaskId === task.id ? translate("common:loading") : translate("common:exportReport")}
                        </Button>
                      )}
                      {/* 任务详情按钮 */}
                      <Link to={`/agent-audit/${task.id}`}>
                        <Button variant="ghost" size="sm" className="h-8 text-muted-foreground hover:text-foreground">
                          <FileText className="w-3.5 h-3.5 mr-1.5" />
                          {translate("common:viewDetails")}
                        </Button>
                      </Link>
                    </div>
                  </div>
                </div>
              ))}
            </div>
          ) : (
            <div className="py-16 text-center relative z-10">
              <Bot className="w-12 h-12 text-muted-foreground/70 mx-auto mb-4" />
              <h3 className="text-lg font-semibold text-foreground mb-2">
                {searchTerm || statusFilter !== "all" || domainFilter !== "any" ? translate("audit:noMatchingAgentTasks") : translate("audit:noAgentAuditsYet")}
              </h3>
              <p className="text-sm text-muted-foreground mb-6">
                {searchTerm || statusFilter !== "all" || domainFilter !== "any" ? translate("audit:tryChangingYourSearchOrFilters") : translate("audit:createYourFirstAgentAuditToBeginASecurity")}
              </p>
              {!searchTerm && statusFilter === "all" && domainFilter === "any" && (
                <Button className="cyber-btn-primary" onClick={() => navigate("/")}>
                  <Bot className="w-4 h-4 mr-2" />
                  {translate("audit:createAgentAudit")}
                </Button>
              )}
            </div>
          )}
        </>
      )}

      {/* Regular Task List */}
      {activeTab === "regular" && (
        <>
          {filteredTasks.length > 0 ? (
            <div className="divide-y divide-border/60 relative z-10">
              {filteredTasks.map((task) => (
                <div key={task.id} className="py-6 transition-colors hover:bg-surface-hover/30 -mx-3 px-3 rounded-md">
                  {/* Task Header */}
                  <div className="flex items-start justify-between gap-4">
                    <div className="flex items-start gap-2.5 min-w-0">
                      <span className="mt-1 shrink-0">{getStatusIcon(task.status)}</span>
                      <div className="min-w-0">
                        <h3 className="font-semibold text-lg text-foreground tracking-tight truncate">
                          {task.project?.name || translate("common:unknownProject")}
                        </h3>
                        <p className="text-xs text-muted-foreground font-mono mt-0.5">
                          {task.task_type === 'repository' ? translate("audit:repositoryAuditTask") : translate("common:instantAnalysisTask")}
                        </p>
                      </div>
                    </div>
                    <div className="shrink-0">
                      {getStatusBadge(task.status)}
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
                        {formatDate(task.created_at)}
                      </div>
                      {task.completed_at && (
                        <div className="flex items-center">
                          <CheckCircle className="w-3.5 h-3.5 mr-1.5" />
                          {formatDate(task.completed_at)}
                        </div>
                      )}
                    </div>

                    <div className="flex flex-wrap gap-2">
                      {(task.status === 'running' || task.status === 'pending') && (
                        <Button
                          size="sm"
                          className="cyber-btn bg-rose-500/90 border-rose-500/50 text-foreground hover:bg-rose-500 h-8"
                          onClick={() => handleCancelTask(task.id)}
                          disabled={cancellingTaskId === task.id}
                        >
                          <XCircle className="w-3.5 h-3.5 mr-1.5" />
                          {cancellingTaskId === task.id ? translate("audit:cancelling") : translate("common:cancel")}
                        </Button>
                      )}
                      {(task.issues_count > 0 || task.status === 'completed') && (
                        <Button
                          variant="ghost"
                          size="sm"
                          className="h-8 text-muted-foreground hover:text-foreground"
                          onClick={() => handleOpenExportDialog(task)}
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
          ) : (
            <div className="py-16 text-center relative z-10">
              <Activity className="w-12 h-12 text-muted-foreground/70 mx-auto mb-4" />
              <h3 className="text-lg font-semibold text-foreground mb-2">
                {searchTerm || statusFilter !== "all" ? translate("audit:noMatchingTasks") : translate("common:noAuditTasksYet")}
              </h3>
              <p className="text-sm text-muted-foreground mb-6">
                {searchTerm || statusFilter !== "all" ? translate("audit:tryChangingYourSearchOrFilters") : translate("common:createATaskToStartAnalyzingCodeQuality")}
              </p>
              {!searchTerm && statusFilter === "all" && (
                <Button className="cyber-btn-primary" onClick={() => setShowCreateDialog(true)}>
                  <Plus className="w-4 h-4 mr-2" />
                  {translate("common:createTask")}
                </Button>
              )}
            </div>
          )}
        </>
      )}

      {/* Create Task Dialog */}
      <CreateTaskDialog
        open={showCreateDialog}
        onOpenChange={setShowCreateDialog}
        onTaskCreated={loadTasks}
        onFastScanStarted={handleFastScanStarted}
      />

      {/* Terminal Progress Dialog for Fast Scan */}
      <TerminalProgressDialog
        open={showTerminal}
        onOpenChange={setShowTerminal}
        taskId={currentTaskId}
        taskType={currentTaskType}
      />

      {/* 快速扫描任务导出对话框 */}
      {exportTask && (
        <ExportReportDialog
          open={showExportDialog}
          onOpenChange={setShowExportDialog}
          task={exportTask}
          issues={exportIssues}
        />
      )}

      {/* Agent 任务导出对话框 */}
      {exportAgentTask && (
        <ReportExportDialog
          open={showAgentExportDialog}
          onOpenChange={setShowAgentExportDialog}
          task={exportAgentTask}
          findings={exportAgentFindings}
        />
      )}
    </div>
  );
}
