import type { TFunction } from "i18next";
import {
  Activity,
  AlertTriangle,
  CheckCircle,
  Clock,
  XCircle,
} from "lucide-react";

import { uiLocale } from "@/i18n";
import {
  getAgentFindings,
  getAgentTasks,
  type AgentFinding,
  type AgentTask,
  type AuditDomain,
} from "@/shared/api/agentTasks";

// Zombie task detection config
export const ZOMBIE_TIMEOUT = 180000; // 3 minutes without progress is potentially stuck
export const AGENT_TASKS_PAGE_SIZE = 100;
export const AGENT_FINDINGS_PAGE_SIZE = 500;

// 任务类型标签
export type TaskTab = "regular" | "agent";

export interface TaskStats {
  total: number;
  completed: number;
  running: number;
  failed: number;
}

export async function fetchAllAgentTasks(): Promise<AgentTask[]> {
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

export async function fetchAllAgentFindings(taskId: string): Promise<AgentFinding[]> {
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

export function resolveTaskDomain(task: AgentTask): AuditDomain {
  const raw = task.audit_domain;
  if (raw === "quality" || raw === "performance" || raw === "all" || raw === "security") {
    return raw;
  }
  return "security";
}

export function computeTaskStats(tasks: ReadonlyArray<{ status: string }>): TaskStats {
  return {
    total: tasks.length,
    completed: tasks.filter((t) => t.status === "completed").length,
    running: tasks.filter((t) => t.status === "running").length,
    failed: tasks.filter((t) => t.status === "failed").length,
  };
}

export function formatTaskDate(dateString: string): string {
  return new Date(dateString).toLocaleDateString(uiLocale(), {
    year: "numeric",
    month: "short",
    day: "numeric",
    hour: "2-digit",
    minute: "2-digit",
  });
}

export function renderStatusBadge(status: string, translate: TFunction) {
  switch (status) {
    case "completed":
      return (
        <span className="inline-flex items-center gap-1.5 text-xs font-medium text-emerald-700 dark:text-emerald-400">
          <span aria-hidden="true" className="h-1.5 w-1.5 rounded-full bg-emerald-500" />
          {translate("common:complete")}
        </span>
      );
    case "partial":
      return (
        <span className="inline-flex items-center gap-1.5 text-xs font-medium text-amber-700 dark:text-amber-400">
          <span aria-hidden="true" className="h-1.5 w-1.5 rounded-full bg-amber-500" />
          {translate("common:partial")}
        </span>
      );
    case "running":
      return (
        <span className="inline-flex items-center gap-1.5 text-xs font-medium text-sky-700 dark:text-sky-400">
          <span aria-hidden="true" className="h-1.5 w-1.5 rounded-full bg-sky-500 animate-pulse" />
          {translate("common:running")}
        </span>
      );
    case "failed":
      return (
        <span className="inline-flex items-center gap-1.5 text-xs font-medium text-rose-700 dark:text-rose-400">
          <span aria-hidden="true" className="h-1.5 w-1.5 rounded-full bg-rose-500" />
          {translate("common:failed")}
        </span>
      );
    case "cancelled":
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
}

export function renderStatusIcon(status: string) {
  switch (status) {
    case "completed":
      return <CheckCircle className="w-4 h-4 text-emerald-700 dark:text-emerald-400" />;
    case "partial":
      return <AlertTriangle className="w-4 h-4 text-amber-600 dark:text-amber-400" />;
    case "running":
      return <Activity className="w-4 h-4 text-sky-700 dark:text-sky-400" />;
    case "failed":
      return <AlertTriangle className="w-4 h-4 text-rose-600 dark:text-rose-400" />;
    case "cancelled":
      return <XCircle className="w-4 h-4 text-muted-foreground" />;
    default:
      return <Clock className="w-4 h-4 text-muted-foreground" />;
  }
}

export function renderDomainLabel(domain: AuditDomain, translate: TFunction) {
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
}
