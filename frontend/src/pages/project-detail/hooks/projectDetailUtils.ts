import { uiLocale } from "@/i18n";
import type { TFunction } from "i18next";
import type { AgentFinding, AgentTask } from "@/shared/api/agentTasks";
import { getAgentTasks } from "@/shared/api/agentTasks";
import { apiClient } from "@/shared/api/serverClient";
import {
  PROJECT_DETAIL_ISSUES_MAX_TASKS as ISSUES_MAX_TASKS,
  PROJECT_DETAIL_REQUEST_TIMEOUT_MS as REQUEST_TIMEOUT_MS,
  SUPPORTED_LANGUAGES,
} from "@/shared/constants";
import type {
  AggregatedAgentFinding,
  AggregatedAuditIssue,
  AuditIssue,
  AuditTask,
  IssuesSummary,
  LatestProblem,
  UnifiedTask,
} from "@/shared/types";
import type { ProjectCombinedStats } from "../components/ProjectStatsCards";

export const AGENT_TASKS_PAGE_SIZE = 100;

const SEVERITY_RANK: Record<string, number> = {
  critical: 4,
  high: 3,
  medium: 2,
  low: 1,
};

const LANGUAGE_NAME_MAP: Record<string, string> = {
  javascript: "JavaScript",
  typescript: "TypeScript",
  python: "Python",
  java: "Java",
  go: "Go",
  rust: "Rust",
  cpp: "C++",
  csharp: "C#",
  php: "PHP",
  ruby: "Ruby",
  swift: "Swift",
  kotlin: "Kotlin",
};

export function createEmptyIssuesSummary(): IssuesSummary {
  return {
    completedAuditTasksCount: 0,
    completedAgentTasksCount: 0,
    fetchedAuditTasksCount: 0,
    fetchedAgentTasksCount: 0,
    isLimited: false,
    maxTasks: ISSUES_MAX_TASKS,
  };
}

export function isSafeHref(raw: string): boolean {
  try {
    const u = new URL(raw);
    return u.protocol === "http:" || u.protocol === "https:";
  } catch {
    return false;
  }
}

export function parseProgrammingLanguages(raw?: string | null): string[] {
  if (!raw) return [];
  try {
    const parsed: unknown = JSON.parse(raw);
    return Array.isArray(parsed)
      ? parsed.filter((item): item is string => typeof item === "string")
      : [];
  } catch {
    return [];
  }
}

export function formatLanguageName(lang: string): string {
  return LANGUAGE_NAME_MAP[lang] || lang.charAt(0).toUpperCase() + lang.slice(1);
}

export const SUPPORTED_LANGUAGE_LABELS: string[] = SUPPORTED_LANGUAGES.map(formatLanguageName);

export function formatProjectDate(dateString: string): string {
  return new Date(dateString).toLocaleDateString(uiLocale(), {
    year: "numeric",
    month: "short",
    day: "numeric",
    hour: "2-digit",
    minute: "2-digit",
  });
}

export async function withAbortableTimeout<T>(
  executor: (signal: AbortSignal) => Promise<T>,
  timeoutMs: number,
  parentSignal: AbortSignal,
  label: string,
): Promise<T> {
  const controller = new AbortController();
  const onParentAbort = () => controller.abort();
  if (parentSignal.aborted) {
    controller.abort();
  } else {
    parentSignal.addEventListener("abort", onParentAbort, { once: true });
  }
  let timedOut = false;
  const timeoutId = window.setTimeout(() => {
    timedOut = true;
    controller.abort();
  }, timeoutMs);
  try {
    return await executor(controller.signal);
  } catch (err) {
    if (timedOut) {
      throw new Error(`${label} timed out after ${timeoutMs}ms`);
    }
    throw err;
  } finally {
    window.clearTimeout(timeoutId);
    parentSignal.removeEventListener("abort", onParentAbort);
  }
}

export async function mapWithConcurrency<T, R>(
  items: T[],
  concurrency: number,
  mapper: (item: T) => Promise<R>,
): Promise<PromiseSettledResult<R>[]> {
  const results: PromiseSettledResult<R>[] = new Array(items.length);
  let nextIndex = 0;

  async function worker(): Promise<void> {
    while (true) {
      const currentIndex = nextIndex++;
      if (currentIndex >= items.length) return;
      try {
        const value = await mapper(items[currentIndex]);
        results[currentIndex] = { status: "fulfilled", value };
      } catch (reason) {
        results[currentIndex] = { status: "rejected", reason };
      }
    }
  }

  const workers = Array.from({ length: Math.max(1, concurrency) }, () => worker());
  await Promise.all(workers);
  return results;
}

export async function fetchAuditIssues(
  taskId: string,
  parentSignal: AbortSignal,
): Promise<AuditIssue[]> {
  // Use apiClient directly so we can cancel timed-out or stale requests
  const res = await withAbortableTimeout(
    (signal) => apiClient.get(`/tasks/${taskId}/issues`, { signal }),
    REQUEST_TIMEOUT_MS,
    parentSignal,
    `GET /tasks/${taskId}/issues`,
  );
  return res.data;
}

export async function fetchAgentFindings(
  taskId: string,
  parentSignal: AbortSignal,
): Promise<AgentFinding[]> {
  const res = await withAbortableTimeout(
    (signal) => apiClient.get(`/agent-tasks/${taskId}/findings`, { signal }),
    REQUEST_TIMEOUT_MS,
    parentSignal,
    `GET /agent-tasks/${taskId}/findings`,
  );
  return res.data;
}

export async function fetchAllProjectAgentTasks(
  projectId: string,
  isStale: () => boolean,
): Promise<AgentTask[]> {
  const all: AgentTask[] = [];
  let skip = 0;
  while (true) {
    const page = await getAgentTasks({
      project_id: projectId,
      skip,
      limit: AGENT_TASKS_PAGE_SIZE,
    });
    if (isStale()) return [];
    if (!Array.isArray(page) || page.length === 0) break;
    all.push(...page);
    if (page.length < AGENT_TASKS_PAGE_SIZE) break;
    skip += page.length;
  }
  return all;
}

export function compareByCreatedAndSeverity<
  T extends { created_at: string; severity?: unknown; task_created_at?: string },
>(a: T, b: T): number {
  const createdAtA = new Date(a.created_at).getTime();
  const createdAtB = new Date(b.created_at).getTime();
  if (createdAtA !== createdAtB) return createdAtB - createdAtA;

  const severityA = SEVERITY_RANK[String(a.severity || "").toLowerCase()] ?? 0;
  const severityB = SEVERITY_RANK[String(b.severity || "").toLowerCase()] ?? 0;
  if (severityA !== severityB) return severityB - severityA;

  const taskCreatedAtA = a.task_created_at ? new Date(a.task_created_at).getTime() : 0;
  const taskCreatedAtB = b.task_created_at ? new Date(b.task_created_at).getTime() : 0;
  return taskCreatedAtB - taskCreatedAtA;
}

function parsePathLineFromTitle(title: string) {
  // Security hardening: cap length, restrict acceptable chars, reject traversal & absolute paths
  const safeTitle = String(title || "").slice(0, 500);
  const match = safeTitle.match(/^([A-Za-z0-9_.\-/]+):(\d+)(?:-(\d+))?\s*-\s*(.+)$/);
  if (!match) return null;
  const [, rawPath, lineStartStr, lineEndStr, rest] = match;

  if (rawPath.startsWith("/") || rawPath.includes("..") || rawPath.includes("\u0000")) return null;

  const lineStart = Number(lineStartStr);
  const lineEnd = lineEndStr ? Number(lineEndStr) : null;
  const normalizedLineStart = Number.isFinite(lineStart) ? lineStart : NaN;
  const normalizedLineEnd = lineEnd != null && Number.isFinite(lineEnd) ? lineEnd : null;
  if (!Number.isFinite(normalizedLineStart) || normalizedLineStart <= 0) return null;
  return {
    file_path: rawPath,
    line_start: normalizedLineStart,
    line_end: normalizedLineEnd != null && normalizedLineEnd > 0 ? normalizedLineEnd : null,
    rest_title: rest,
  };
}

function normalizeProblemSeverity(s: unknown): LatestProblem["severity"] {
  const v = String(s || "").toLowerCase();
  if (v === "critical") return "critical";
  if (v === "high") return "high";
  if (v === "medium") return "medium";
  return "low";
}

export function buildLatestProblems(
  latestIssues: AggregatedAuditIssue[],
  latestFindings: AggregatedAgentFinding[],
  translate: TFunction,
): LatestProblem[] {
  const audit: LatestProblem[] = latestIssues.map((i) => {
    const legacy = i as AggregatedAuditIssue & {
      message?: string | null;
      ai_explanation?: string | null;
      suggestion?: string | null;
      code_snippet?: string | null;
      issue_type?: string | null;
    };
    return {
      kind: "audit",
      id: i.id,
      task_id: i.task_id,
      task_created_at: i.task_created_at,
      created_at: i.created_at,
      severity: normalizeProblemSeverity(i.severity),
      title: i.title || translate("projects:untitledIssue"),
      description:
        i.description ??
        legacy.message ??
        legacy.ai_explanation ??
        legacy.suggestion ??
        legacy.code_snippet ??
        null,
      file_path: i.file_path,
      line_number: i.line_number ?? null,
      category: legacy.issue_type ?? null,
      status: i.status ?? undefined,
    };
  });

  const agent: LatestProblem[] = latestFindings.map((f) => {
    const rawTitle = f.title || translate("projects:untitledVulnerability");
    const parsed = !f.file_path || f.file_path === "-" ? parsePathLineFromTitle(rawTitle) : null;
    const extra = f as AggregatedAgentFinding & {
      line_start?: number | null;
      line_end?: number | null;
      vulnerability_type?: string | null;
    };

    return {
      kind: "agent",
      id: f.id,
      task_id: f.task_id,
      task_created_at: f.task_created_at,
      created_at: f.created_at,
      severity: normalizeProblemSeverity(f.severity),
      title: parsed?.rest_title || rawTitle,
      description: f.description,
      file_path: f.file_path ?? parsed?.file_path ?? null,
      line_number: extra.line_start ?? parsed?.line_start ?? null,
      line_end: extra.line_end ?? parsed?.line_end ?? null,
      category: extra.vulnerability_type ?? null,
      status: f.status ?? undefined,
    };
  });

  const merged = [...audit, ...agent];
  merged.sort(compareByCreatedAndSeverity);
  return merged;
}

export function buildUnifiedTasks(
  auditTasks: AuditTask[],
  agentTasks: AgentTask[],
): UnifiedTask[] {
  const merged: UnifiedTask[] = [
    ...auditTasks.map((t) => ({ kind: "audit" as const, task: t })),
    ...agentTasks.map((t) => ({ kind: "agent" as const, task: t })),
  ];
  merged.sort(
    (a, b) =>
      new Date(b.task.created_at).getTime() - new Date(a.task.created_at).getTime(),
  );
  return merged;
}

export function computeCombinedStats(
  auditTasks: AuditTask[],
  agentTasks: AgentTask[],
): ProjectCombinedStats {
  const totalTasks = auditTasks.length + agentTasks.length;
  const completedTasks =
    auditTasks.filter((t) => t.status === "completed").length +
    agentTasks.filter((t) => t.status === "completed").length;
  const totalIssues =
    auditTasks.reduce((sum, t) => sum + (t.issues_count || 0), 0) +
    agentTasks.reduce((sum, t) => sum + (t.findings_count || 0), 0);
  const avgQualityScore =
    totalTasks > 0
      ? (auditTasks.reduce((sum, t) => sum + (t.quality_score || 0), 0) +
          agentTasks.reduce((sum, t) => sum + (t.quality_score || 0), 0)) /
        totalTasks
      : 0;
  return { totalTasks, completedTasks, totalIssues, avgQualityScore };
}
