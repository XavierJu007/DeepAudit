/**
 * Project Detail Page
 * Cyberpunk Terminal Aesthetic
 */

import { uiLocale } from "@/i18n";
import { useTranslation } from "react-i18next";
import { useMemo, useState, useEffect, useRef } from "react";
import { useParams, Link } from "react-router-dom";

import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Textarea } from "@/components/ui/textarea";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import {
  ArrowLeft,
  Edit,
  ExternalLink,
  Shield,
  Activity,
  AlertTriangle,
  CheckCircle,
  Clock,
  XCircle,
  Code,
  BarChart3,
  Upload,
  GitBranch,
  Terminal
} from "lucide-react";
import { api } from "@/shared/config/database";
import type { Project, AuditTask, CreateProjectForm, AuditIssue } from "@/shared/types";
import type { AgentFinding, AgentTask } from "@/shared/api/agentTasks";
import { getAgentTasks, updateAgentFinding } from "@/shared/api/agentTasks";
import { getProjectCodeStats, type ProjectCodeStats } from "@/shared/api/projects";
import { apiClient } from "@/shared/api/serverClient";
import { isRepositoryProject, getSourceTypeLabel, getRepositoryPlatformLabel, repositoryUrlPlaceholder, withRepositoryUrl } from "@/shared/utils/projectUtils";
import { toast } from "sonner";
import CreateTaskDialog from "@/components/audit/CreateTaskDialog";
import TerminalProgressDialog from "@/components/audit/TerminalProgressDialog";
import { SUPPORTED_LANGUAGES, REPOSITORY_PLATFORMS } from "@/shared/constants";
import type { AggregatedAgentFinding, AggregatedAuditIssue, IssuesSummary, LatestProblem, UnifiedTask } from "@/shared/types";
import {
  PROJECT_DETAIL_ISSUES_FETCH_CONCURRENCY as ISSUES_FETCH_CONCURRENCY,
  PROJECT_DETAIL_ISSUES_MAX_TASKS as ISSUES_MAX_TASKS,
  PROJECT_DETAIL_REQUEST_TIMEOUT_MS as REQUEST_TIMEOUT_MS
} from "@/shared/constants";
import { useAuth } from "@/shared/context/AuthContext";
import { getProjectCapabilities } from "@/shared/utils/permissions";
import { ProjectMembersTab } from "@/pages/project-detail/components/ProjectMembersTab";
import { ProjectIssuesTab } from "@/pages/project-detail/components/ProjectIssuesTab";
import { RouteMatrixTab } from "@/pages/project-detail/components/RouteMatrixTab";
import { AutomationTab } from "@/pages/project-detail/components/AutomationTab";
import { GovernancePanel } from "@/pages/project-detail/components/GovernancePanel";
import { TriageMemoryPanel } from "@/components/audit/TriageMemoryPanel";
import { ReachableScaPanel } from "@/pages/project-detail/components/ReachableScaPanel";
import { TestProfilesSection } from "@/pages/project-detail/components/TestProfilesSection";
import { ProjectTasksTab } from "@/pages/project-detail/components/ProjectTasksTab";
import type { ProjectCombinedStats } from "@/pages/project-detail/components/ProjectStatsCards";

const AGENT_TASKS_PAGE_SIZE = 100;

function isSafeHref(raw: string): boolean {
  try {
    const u = new URL(raw);
    return u.protocol === "http:" || u.protocol === "https:";
  } catch {
    return false;
  }
}

export default function ProjectDetail() {
  const { t: translate } = useTranslation();
  const { id } = useParams<{ id: string }>();
  const [project, setProject] = useState<Project | null>(null);
  const { user } = useAuth();
  const caps = getProjectCapabilities(project, user);
  const [auditTasks, setAuditTasks] = useState<AuditTask[]>([]);
  const [agentTasks, setAgentTasks] = useState<AgentTask[]>([]);
  const [codeStats, setCodeStats] = useState<ProjectCodeStats | null>(null);
  const [codeStatsLoading, setCodeStatsLoading] = useState(false);
  const [codeStatsError, setCodeStatsError] = useState(false);
  const [loading, setLoading] = useState(true);
  const [showCreateTaskDialog, setShowCreateTaskDialog] = useState(false);
  const [showTerminalDialog, setShowTerminalDialog] = useState(false);
  const [currentTaskId, setCurrentTaskId] = useState<string | null>(null);
  const currentTaskType = project?.source_type === "zip" ? "zip" : "repository";
  const [editForm, setEditForm] = useState<CreateProjectForm>({
    name: "",
    description: "",
    source_type: "repository",
    repository_url: "",
    repository_type: "github",
    default_branch: "main",
    programming_languages: []
  });
  const [activeTab, setActiveTab] = useState("overview");
  useEffect(() => {
    if (activeTab === "settings" && !caps.can_edit) setActiveTab("overview");
  }, [activeTab, caps.can_edit]);
  const [latestIssues, setLatestIssues] = useState<AggregatedAuditIssue[]>([]);
  const [latestFindings, setLatestFindings] = useState<AggregatedAgentFinding[]>([]);
  const [loadingIssues, setLoadingIssues] = useState(false);
  const [failedIssueFetches, setFailedIssueFetches] = useState(0);
  const [issuesSummary, setIssuesSummary] = useState<IssuesSummary>({
    completedAuditTasksCount: 0,
    completedAgentTasksCount: 0,
    fetchedAuditTasksCount: 0,
    fetchedAgentTasksCount: 0,
    isLimited: false,
    maxTasks: 20
  });
  const projectReqIdRef = useRef(0);
  const issuesReqIdRef = useRef(0);
  const issuesAbortRef = useRef<AbortController | null>(null);

  // ============ Helpers ============

  async function withAbortableTimeout<T>(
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

  async function mapWithConcurrency<T, R>(
    items: T[],
    concurrency: number,
    mapper: (item: T) => Promise<R>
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

  async function fetchAuditIssues(taskId: string, parentSignal: AbortSignal): Promise<AuditIssue[]> {
    // Use apiClient directly so we can cancel timed-out or stale requests
    const res = await withAbortableTimeout(
      (signal) => apiClient.get(`/tasks/${taskId}/issues`, { signal }),
      REQUEST_TIMEOUT_MS,
      parentSignal,
      `GET /tasks/${taskId}/issues`,
    );
    return res.data;
  }

  async function fetchAgentFindings(taskId: string, parentSignal: AbortSignal): Promise<AgentFinding[]> {
    const res = await withAbortableTimeout(
      (signal) => apiClient.get(`/agent-tasks/${taskId}/findings`, { signal }),
      REQUEST_TIMEOUT_MS,
      parentSignal,
      `GET /agent-tasks/${taskId}/findings`,
    );
    return res.data;
  }

  useEffect(() => {
    if (activeTab === 'issues' && (auditTasks.length > 0 || agentTasks.length > 0)) {
      loadLatestIssues();
    }
  }, [activeTab, auditTasks, agentTasks]);

  const loadLatestIssues = async () => {
    issuesAbortRef.current?.abort();
    const controller = new AbortController();
    issuesAbortRef.current = controller;
    const reqId = ++issuesReqIdRef.current;

    const completedAuditTasks = auditTasks
      .filter((t: AuditTask) => t.status === 'completed')
      .sort((a: AuditTask, b: AuditTask) => new Date(b.created_at).getTime() - new Date(a.created_at).getTime());
    const completedAgentTasks = agentTasks
      .filter((t: AgentTask) => t.status === 'completed' || t.status === 'partial')
      .sort((a: AgentTask, b: AgentTask) => new Date(b.created_at).getTime() - new Date(a.created_at).getTime());

    const limitedAuditTasks = completedAuditTasks.slice(0, ISSUES_MAX_TASKS);
    const limitedAgentTasks = completedAgentTasks.slice(0, ISSUES_MAX_TASKS);

    setIssuesSummary({
      completedAuditTasksCount: completedAuditTasks.length,
      completedAgentTasksCount: completedAgentTasks.length,
      fetchedAuditTasksCount: limitedAuditTasks.length,
      fetchedAgentTasksCount: limitedAgentTasks.length,
      isLimited: completedAuditTasks.length > ISSUES_MAX_TASKS || completedAgentTasks.length > ISSUES_MAX_TASKS,
      maxTasks: ISSUES_MAX_TASKS
    });

    if (limitedAuditTasks.length === 0 && limitedAgentTasks.length === 0) {
      setLatestIssues([]);
      setLatestFindings([]);
      setFailedIssueFetches(0);
      return;
    }

    setLoadingIssues(true);
    setFailedIssueFetches(0);
    try {
      const [issuesResults, findingsResults] = await Promise.all([
        mapWithConcurrency(limitedAuditTasks, ISSUES_FETCH_CONCURRENCY, async (task: AuditTask) => {
          const issues = await fetchAuditIssues(task.id, controller.signal);
          const enriched: AggregatedAuditIssue[] = (issues || []).map((issue) => ({
            ...(issue as AuditIssue),
            task_created_at: task.created_at,
            task_completed_at: task.completed_at
          }));
          return enriched;
        }),
        mapWithConcurrency(limitedAgentTasks, ISSUES_FETCH_CONCURRENCY, async (task: AgentTask) => {
          const findings = await fetchAgentFindings(task.id, controller.signal);
          const enriched: AggregatedAgentFinding[] = (findings || []).map((finding) => ({
            ...(finding as AgentFinding),
            task_created_at: task.created_at,
            task_completed_at: task.completed_at
          }));
          return enriched;
        })
      ]);

      if (controller.signal.aborted || reqId !== issuesReqIdRef.current) return;

      const rejectedIssues = issuesResults.filter((r): r is PromiseRejectedResult => r.status === 'rejected');
      const rejectedFindings = findingsResults.filter((r): r is PromiseRejectedResult => r.status === 'rejected');
      const totalRejected = rejectedIssues.length + rejectedFindings.length;
      if (totalRejected > 0) {
        console.warn('Some project issue/finding fetches failed:', totalRejected);
      }
      setFailedIssueFetches(totalRejected);

      const flatIssues = issuesResults
        .filter((r: PromiseSettledResult<AggregatedAuditIssue[]>): r is PromiseFulfilledResult<AggregatedAuditIssue[]> => r.status === 'fulfilled')
        .flatMap((r: PromiseFulfilledResult<AggregatedAuditIssue[]>) => r.value);
      const flatFindings = findingsResults
        .filter((r: PromiseSettledResult<AggregatedAgentFinding[]>): r is PromiseFulfilledResult<AggregatedAgentFinding[]> => r.status === 'fulfilled')
        .flatMap((r: PromiseFulfilledResult<AggregatedAgentFinding[]>) => r.value);

      const severityRank: Record<string, number> = { critical: 4, high: 3, medium: 2, low: 1 };
      flatIssues.sort((a: AggregatedAuditIssue, b: AggregatedAuditIssue) => {
        const createdAtA = new Date(a.created_at).getTime();
        const createdAtB = new Date(b.created_at).getTime();
        if (createdAtA !== createdAtB) return createdAtB - createdAtA;

        const severityA = severityRank[a.severity] ?? 0;
        const severityB = severityRank[b.severity] ?? 0;
        if (severityA !== severityB) return severityB - severityA;

        const taskCreatedAtA = a.task_created_at ? new Date(a.task_created_at).getTime() : 0;
        const taskCreatedAtB = b.task_created_at ? new Date(b.task_created_at).getTime() : 0;
        return taskCreatedAtB - taskCreatedAtA;
      });

      setLatestIssues(flatIssues);
      flatFindings.sort((a: AggregatedAgentFinding, b: AggregatedAgentFinding) => {
        const createdAtA = new Date(a.created_at).getTime();
        const createdAtB = new Date(b.created_at).getTime();
        if (createdAtA !== createdAtB) return createdAtB - createdAtA;

        const severityA = severityRank[String(a.severity || '').toLowerCase()] ?? 0;
        const severityB = severityRank[String(b.severity || '').toLowerCase()] ?? 0;
        if (severityA !== severityB) return severityB - severityA;

        const taskCreatedAtA = a.task_created_at ? new Date(a.task_created_at).getTime() : 0;
        const taskCreatedAtB = b.task_created_at ? new Date(b.task_created_at).getTime() : 0;
        return taskCreatedAtB - taskCreatedAtA;
      });
      setLatestFindings(flatFindings);
    } catch (error) {
      if (controller.signal.aborted || reqId !== issuesReqIdRef.current) return;
      console.error('Failed to load issues:', error);
      toast.error(translate("projects:couldNotLoadIssues"));
    } finally {
      if (!controller.signal.aborted && reqId === issuesReqIdRef.current) {
        setLoadingIssues(false);
      }
    }
  };

  const latestProblems: LatestProblem[] = useMemo(() => {
    const parsePathLineFromTitle = (title: string) => {
      // Pattern examples:
      // "path/to/File.java:66 - Something"
      // "path/to/File.java:137-138 - Something"
      // Security hardening:
      // - Cap title length
      // - Restrict acceptable path characters
      // - Reject absolute paths and path traversal segments
      const safeTitle = String(title || "").slice(0, 500);
      const match = safeTitle.match(/^([A-Za-z0-9_.\-\/]+):(\d+)(?:-(\d+))?\s*-\s*(.+)$/);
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
    };

    const normalizeSeverity = (s: unknown): LatestProblem['severity'] => {
      const v = String(s || '').toLowerCase();
      if (v === 'critical') return 'critical';
      if (v === 'high') return 'high';
      if (v === 'medium') return 'medium';
      return 'low';
    };

    const audit: LatestProblem[] = latestIssues.map((i) => ({
      // AuditIssue 在后端 schema 里可能叫 message（frontend type 没显式定义），这里做兼容兜底
      // 同时优先展示更"可读"的说明字段，避免 UI 出现大量 '-'
      kind: 'audit',
      id: i.id,
      task_id: i.task_id,
      task_created_at: i.task_created_at,
      created_at: i.created_at,
      severity: normalizeSeverity(i.severity),
      title: i.title || translate("projects:untitledIssue"),
      description:
        i.description ??
        (i as any).message ??
        (i as any).ai_explanation ??
        (i as any).suggestion ??
        (i as any).code_snippet ??
        null,
      file_path: i.file_path,
      line_number: i.line_number ?? null,
      category: (i as any).issue_type ?? null,
      status: i.status ?? null,
    }));

    const agent: LatestProblem[] = latestFindings.map((f) => {
      const rawTitle = f.title || translate("projects:untitledVulnerability");
      const parsed = (!f.file_path || f.file_path === '-') ? parsePathLineFromTitle(rawTitle) : null;

      return {
        kind: 'agent',
        id: f.id,
        task_id: f.task_id,
        task_created_at: f.task_created_at,
        created_at: f.created_at,
        severity: normalizeSeverity(f.severity),
        // 如果 title 里带了 "path:line - xxx"，则剥离掉路径前缀，仅保留 xxx，避免标题重复且过长
        title: parsed?.rest_title || rawTitle,
        description: f.description,
        // 如果后端没给 file_path，尽量从 title 解析出来填到"文件"列
        file_path: f.file_path ?? parsed?.file_path ?? null,
        line_number: ((f.line_start ?? parsed?.line_start ?? null) as any),
        line_end: ((f.line_end ?? parsed?.line_end ?? null) as any),
        category: (f as any).vulnerability_type ?? null,
        status: f.status ?? null,
      };
    });

    const merged = [...audit, ...agent];
    // 按时间倒序（最新在前），时间相同再按严重程度
    const severityRank: Record<string, number> = { critical: 4, high: 3, medium: 2, low: 1 };
    merged.sort((a, b) => {
      const createdAtA = new Date(a.created_at).getTime();
      const createdAtB = new Date(b.created_at).getTime();
      if (createdAtA !== createdAtB) return createdAtB - createdAtA;

      const severityA = severityRank[a.severity] ?? 0;
      const severityB = severityRank[b.severity] ?? 0;
      if (severityA !== severityB) return severityB - severityA;

      const taskCreatedAtA = a.task_created_at ? new Date(a.task_created_at).getTime() : 0;
      const taskCreatedAtB = b.task_created_at ? new Date(b.task_created_at).getTime() : 0;
      return taskCreatedAtB - taskCreatedAtA;
    });
    return merged;
  }, [latestIssues, latestFindings, translate]);

  const handleStatusChange = async (problem: LatestProblem, newStatus: string) => {
    try {
      if (problem.kind === "agent") {
        await updateAgentFinding(problem.task_id, problem.id, { status: newStatus });
      } else {
        await api.updateAuditIssue(problem.task_id, problem.id, { status: newStatus } as any);
      }
      toast.success(translate("common:statusUpdated"));
      await loadLatestIssues();
    } catch (error) {
      console.error("Failed to update status:", error);
      toast.error(translate("common:couldNotUpdateStatus"));
    }
  };

  const handleOpenSettings = () => {
    if (!project) return;

    setEditForm({
      name: project.name,
      description: project.description || "",
      source_type: project.source_type || "repository",
      repository_url: project.repository_url || "",
      repository_type: project.repository_type || "github",
      default_branch: project.default_branch || "main",
      programming_languages: project.programming_languages ? JSON.parse(project.programming_languages) : []
    });

    setActiveTab("settings");
  };

  const formatLanguageName = (lang: string): string => {
    const nameMap: Record<string, string> = {
      'javascript': 'JavaScript',
      'typescript': 'TypeScript',
      'python': 'Python',
      'java': 'Java',
      'go': 'Go',
      'rust': 'Rust',
      'cpp': 'C++',
      'csharp': 'C#',
      'php': 'PHP',
      'ruby': 'Ruby',
      'swift': 'Swift',
      'kotlin': 'Kotlin'
    };
    return nameMap[lang] || lang.charAt(0).toUpperCase() + lang.slice(1);
  };

  const supportedLanguages = SUPPORTED_LANGUAGES.map(formatLanguageName);

  useEffect(() => {
    issuesAbortRef.current?.abort();
    issuesReqIdRef.current += 1;
    setProject(null);
    setAuditTasks([]);
    setAgentTasks([]);
    setLatestIssues([]);
    setLatestFindings([]);
    setFailedIssueFetches(0);
    setIssuesSummary({
      completedAuditTasksCount: 0,
      completedAgentTasksCount: 0,
      fetchedAuditTasksCount: 0,
      fetchedAgentTasksCount: 0,
      isLimited: false,
      maxTasks: ISSUES_MAX_TASKS,
    });
    setShowCreateTaskDialog(false);
    setShowTerminalDialog(false);
    setCurrentTaskId(null);
    if (id) {
      loadProjectData();
    }
    return () => {
      projectReqIdRef.current += 1;
      issuesReqIdRef.current += 1;
      issuesAbortRef.current?.abort();
    };
  }, [id]);

  useEffect(() => {
    if (!id) return;
    let ignore = false;
    setCodeStats(null);
    setCodeStatsError(false);
    setCodeStatsLoading(true);
    getProjectCodeStats(id)
      .then((data) => {
        if (ignore) return;
        setCodeStats(data && typeof data === "object" && !Array.isArray(data) ? data : null);
      })
      .catch((error) => {
        if (ignore) return;
        console.warn("Failed to load project code stats:", error);
        setCodeStatsError(true);
      })
      .finally(() => {
        if (!ignore) setCodeStatsLoading(false);
      });
    return () => {
      ignore = true;
    };
  }, [id]);

  async function fetchAllProjectAgentTasks(projectId: string, reqId: number): Promise<AgentTask[]> {
    const all: AgentTask[] = [];
    let skip = 0;
    while (true) {
      const page = await getAgentTasks({ project_id: projectId, skip, limit: AGENT_TASKS_PAGE_SIZE });
      if (reqId !== projectReqIdRef.current) return [];
      if (!Array.isArray(page) || page.length === 0) break;
      all.push(...page);
      if (page.length < AGENT_TASKS_PAGE_SIZE) break;
      skip += page.length;
    }
    return all;
  }

  const loadProjectData = async () => {
    if (!id) return;
    const reqId = ++projectReqIdRef.current;

    try {
      setLoading(true);
      const [projectRes, auditTasksRes, agentTasksRes] = await Promise.allSettled([
        api.getProjectById(id),
        api.getAuditTasks(id),
        fetchAllProjectAgentTasks(id, reqId),
      ]);

      if (reqId !== projectReqIdRef.current) return;

      if (projectRes.status === 'fulfilled') {
        setProject(projectRes.value);
      } else {
        console.error('Failed to load project:', projectRes.reason);
        setProject(null);
      }

      if (auditTasksRes.status === 'fulfilled') {
        setAuditTasks(Array.isArray(auditTasksRes.value) ? auditTasksRes.value : []);
      } else {
        console.error('Failed to load audit tasks:', auditTasksRes.reason);
        setAuditTasks([]);
      }

      if (agentTasksRes.status === 'fulfilled') {
        setAgentTasks(Array.isArray(agentTasksRes.value) ? agentTasksRes.value : []);
      } else {
        // do not silently swallow: log for debugging and degrade gracefully
        console.warn('Failed to load agent tasks:', agentTasksRes.reason);
        setAgentTasks([]);
      }

    } catch (error) {
      if (reqId !== projectReqIdRef.current) return;
      console.error('Failed to load project data:', error);
      toast.error(translate("projects:couldNotLoadProjectData"));
    } finally {
      if (reqId === projectReqIdRef.current) {
        setLoading(false);
      }
    }
  };

  const unifiedTasks: UnifiedTask[] = useMemo(() => {
    const merged: UnifiedTask[] = [
      ...auditTasks.map((t) => ({ kind: 'audit' as const, task: t })),
      ...agentTasks.map((t) => ({ kind: 'agent' as const, task: t })),
    ];
    merged.sort((a, b) => new Date((b.task as any).created_at).getTime() - new Date((a.task as any).created_at).getTime());
    return merged;
  }, [auditTasks, agentTasks]);

  const combinedStats: ProjectCombinedStats = useMemo(() => {
    const totalTasks = auditTasks.length + agentTasks.length;
    const completedTasks =
      auditTasks.filter((t) => t.status === 'completed').length +
      agentTasks.filter((t) => t.status === 'completed').length;
    const totalIssues =
      auditTasks.reduce((sum, t) => sum + (t.issues_count || 0), 0) +
      agentTasks.reduce((sum, t) => sum + (t.findings_count || 0), 0);
    const avgQualityScore = totalTasks > 0
      ? (
        (auditTasks.reduce((sum, t) => sum + (t.quality_score || 0), 0) +
          agentTasks.reduce((sum, t) => sum + (t.quality_score || 0), 0)) / totalTasks
      )
      : 0;
    return { totalTasks, completedTasks, totalIssues, avgQualityScore };
  }, [auditTasks, agentTasks]);

  const handleRunAudit = () => {
    setShowCreateTaskDialog(true);
  };

  const handleSaveSettings = async () => {
    if (!id || !caps.can_edit) return;

    if (!editForm.name.trim()) {
      toast.error(translate("projects:enterAProjectName"));
      return;
    }

    try {
      await api.updateProject(id, editForm);
      toast.success(translate("projects:projectDetailsSaved"));
      loadProjectData();
    } catch (error) {
      console.error('Failed to update project:', error);
      toast.error(translate("projects:couldNotSave"));
    }
  };

  const handleToggleLanguage = (lang: string) => {
    const currentLanguages = editForm.programming_languages || [];
    const newLanguages = currentLanguages.includes(lang)
      ? currentLanguages.filter(l => l !== lang)
      : [...currentLanguages, lang];

    setEditForm({ ...editForm, programming_languages: newLanguages });
  };

  const getStatusBadge = (status: string) => {
    const config =
      status === 'completed'
        ? { text: 'text-emerald-700 dark:text-emerald-400', dot: 'bg-emerald-500', label: translate("common:complete") }
        : status === 'partial'
          ? { text: 'text-amber-700 dark:text-amber-400', dot: 'bg-amber-500', label: translate("common:partial") }
          : status === 'running'
          ? { text: 'text-sky-700 dark:text-sky-400', dot: 'bg-sky-500', label: translate("common:running") }
          : status === 'failed'
            ? { text: 'text-rose-700 dark:text-rose-400', dot: 'bg-rose-500', label: translate("common:failed") }
            : status === 'cancelled'
              ? { text: 'text-muted-foreground', dot: 'bg-muted-foreground/60', label: translate("common:cancelled") }
              : { text: 'text-muted-foreground', dot: 'bg-muted-foreground/60', label: translate("common:waiting") };
    return (
      <span className={`inline-flex items-center gap-1.5 text-xs font-medium whitespace-nowrap ${config.text}`}>
        <span aria-hidden="true" className={`h-1.5 w-1.5 shrink-0 rounded-full ${config.dot}`} />
        {config.label}
      </span>
    );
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

  const handleCreateTask = () => {
    setShowCreateTaskDialog(true);
  };

  const handleTaskCreated = () => {
    toast.success(translate("projects:auditTaskCreated"), {
      description: translate("projects:auditsUsuallyTakeAtLeastAMinuteDependingOn"),
      duration: 5000
    });
    loadProjectData();
  };

  const handleFastScanStarted = (taskId: string) => {
    setCurrentTaskId(taskId);
    setShowTerminalDialog(true);
  };

  if (loading) {
    return (
      <div className="flex items-center justify-center min-h-[60vh]">
        <div className="text-center space-y-4">
          <div className="loading-spinner mx-auto" />
          <p className="text-muted-foreground font-mono text-sm uppercase tracking-wider">{translate("projects:loadingProjectData")}</p>
        </div>
      </div>
    );
  }

  if (!project) {
    return (
      <div className="flex items-center justify-center min-h-[60vh]">
        <div className="p-8 text-center">
          <AlertTriangle className="w-16 h-16 text-rose-600 dark:text-rose-400 mx-auto mb-4" />
          <h2 className="text-2xl font-bold text-foreground mb-2 uppercase">{translate("projects:projectNotFound")}</h2>
          <p className="text-muted-foreground mb-4 font-mono">{translate("projects:checkTheProjectId")}</p>
          <Link to="/projects">
            <Button className="cyber-btn-primary">
              <ArrowLeft className="w-4 h-4 mr-2" />
              {translate("projects:backToProjects")}
            </Button>
          </Link>
        </div>
      </div>
    );
  }

  return (
    <div className="space-y-6 p-6 lg:px-8 cyber-bg-elevated min-h-screen relative">
      {/* Grid background */}
      <div className="absolute inset-0 cyber-grid-subtle pointer-events-none" />

      {/* 顶部操作栏 */}
      <div className="relative z-10 flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-3 min-w-0">
          <Link to="/projects" className="shrink-0">
            <Button variant="outline" size="sm" className="cyber-btn-ghost h-9 w-9 p-0 flex items-center justify-center">
              <ArrowLeft className="w-4 h-4" />
            </Button>
          </Link>
          <div className="flex flex-wrap items-center gap-x-3 gap-y-1 min-w-0">
            <h1 className="text-2xl font-bold text-foreground tracking-tight break-words">{project.name}</h1>
            <span className={`inline-flex items-center gap-1.5 text-xs font-medium whitespace-nowrap ${project.is_active ? 'text-emerald-700 dark:text-emerald-400' : 'text-muted-foreground'}`}>
              <span aria-hidden="true" className={`h-1.5 w-1.5 shrink-0 rounded-full ${project.is_active ? 'bg-emerald-500' : 'bg-muted-foreground/60'}`} />
              {project.is_active ? translate("common:activeStatus") : translate("common:pausedStatus")}
            </span>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-3 shrink-0">
          {caps.can_scan && (
            <Button onClick={handleRunAudit} className="cyber-btn-primary">
              <Shield className="w-4 h-4 mr-2" />
              {translate("projects:startAudit")}
            </Button>
          )}
          {caps.can_edit && (
            <Button variant="outline" onClick={handleOpenSettings} className="cyber-btn-outline">
              <Edit className="w-4 h-4 mr-2" />
              {translate("common:edit")}
            </Button>
          )}
        </div>
      </div>

      {/* 统计指标 */}
      <div className="grid grid-cols-2 md:grid-cols-4 gap-y-4 md:gap-y-0 md:divide-x md:divide-border/50 border-b border-border/60 pb-5 pt-2 relative z-10">
        <div className="min-w-0 md:px-6 md:first:pl-0 md:last:pr-0">
          <div className="flex items-center gap-1.5">
            <Activity className="w-3.5 h-3.5 text-sky-600 dark:text-sky-400 shrink-0" />
            <p className="stat-label">{translate("common:auditTasks")}</p>
          </div>
          <p className="stat-value tabular-nums mt-1">{combinedStats.totalTasks}</p>
        </div>

        <div className="min-w-0 md:px-6 md:first:pl-0 md:last:pr-0">
          <div className="flex items-center gap-1.5">
            <CheckCircle className="w-3.5 h-3.5 text-emerald-600 dark:text-emerald-400 shrink-0" />
            <p className="stat-label">{translate("common:completed")}</p>
          </div>
          <p className="stat-value tabular-nums mt-1">{combinedStats.completedTasks}</p>
        </div>

        <div className="min-w-0 md:px-6 md:first:pl-0 md:last:pr-0">
          <div className="flex items-center gap-1.5">
            <AlertTriangle className="w-3.5 h-3.5 text-amber-600 dark:text-amber-400 shrink-0" />
            <p className="stat-label">{translate("common:issuesFound")}</p>
          </div>
          <p className="stat-value tabular-nums mt-1">{combinedStats.totalIssues}</p>
        </div>

        <div className="min-w-0 md:px-6 md:first:pl-0 md:last:pr-0">
          <div className="flex items-center gap-1.5">
            <Code className="w-3.5 h-3.5 text-violet-600 dark:text-violet-400 shrink-0" />
            <p className="stat-label">{translate("common:averageQualityScore")}</p>
          </div>
          <p className="stat-value tabular-nums mt-1">{combinedStats.avgQualityScore.toFixed(1)}</p>
        </div>
      </div>

      {/* 主要内容 */}
      <Tabs value={activeTab} onValueChange={tab => tab === "settings" ? handleOpenSettings() : setActiveTab(tab)} className="w-full relative z-10">
        <div className="overflow-x-auto">
          <TabsList className="flex w-full min-w-max items-center justify-start gap-4 bg-transparent border-0 border-b border-border/60 p-0 h-auto rounded-none">
            {[
              ["overview", "common:projectOverview"],
              ["tasks", "common:auditTasks"],
              ["issues", "projects:issueManagement"],
              ["route-matrix", "projects:routeMatrix"],
              ["governance", "projects:governanceTab"],
              ["reachable-sca", "projects:reachableScaTab"],
              ["automation", "projects:automationTab"],
              ["members", "projects:members"],
              ...(caps.can_edit ? [["settings", "projects:projectSettings"]] : []),
            ].map(([value, label]) => (
              <TabsTrigger
                key={value}
                value={value}
                className="flex-none h-auto rounded-none border-0 border-b-2 border-transparent -mb-px px-3 pb-2.5 pt-1.5 text-xs sm:text-sm font-medium text-muted-foreground hover:text-foreground data-[state=active]:border-primary data-[state=active]:bg-transparent data-[state=active]:text-foreground data-[state=active]:shadow-none motion-reduce:transition-none whitespace-nowrap"
              >
                {translate(label)}
              </TabsTrigger>
            ))}
          </TabsList>
        </div>

        <TabsContent value="overview" className="data-[state=active]:flex flex-col gap-6 mt-6">
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-8 lg:gap-0">
            {/* 项目信息 */}
            <section className="min-w-0 lg:pr-8 space-y-4">
              <div className="flex items-center gap-2 pb-3 border-b border-border/60">
                <Terminal className="w-4 h-4 text-primary shrink-0" />
                <h3 className="text-sm font-semibold tracking-tight text-foreground">{translate("common:projectInformation")}</h3>
              </div>
              <div className="divide-y divide-border/50">
                {project.repository_url && (
                  <div className="flex flex-wrap items-center justify-between gap-2 py-2.5 first:pt-0">
                    <span className="text-xs text-muted-foreground uppercase tracking-wider">{translate("projects:repositoryUrl")}</span>
                    {isSafeHref(project.repository_url) ? (
                      <a
                        href={project.repository_url}
                        target="_blank"
                        rel="noopener noreferrer"
                        className="text-sm text-primary hover:underline flex items-center font-medium"
                      >
                        {translate("projects:viewRepository")}
                        <ExternalLink className="w-3 h-3 ml-1" />
                      </a>
                    ) : (
                      <span className="text-sm font-mono text-muted-foreground break-all">{project.repository_url}</span>
                    )}
                  </div>
                )}

                <div className="flex flex-wrap items-center justify-between gap-2 py-2.5 first:pt-0">
                  <span className="text-xs text-muted-foreground uppercase tracking-wider">{translate("common:projectType")}</span>
                  <span className={`inline-flex items-center gap-1.5 text-xs font-medium ${isRepositoryProject(project) ? 'text-sky-700 dark:text-sky-400' : 'text-amber-700 dark:text-amber-400'}`}>
                    <span aria-hidden="true" className={`h-1.5 w-1.5 rounded-full ${isRepositoryProject(project) ? 'bg-sky-500' : 'bg-amber-500'}`} />
                    {getSourceTypeLabel(project.source_type)}
                  </span>
                </div>

                {isRepositoryProject(project) && (
                  <>
                    <div className="flex flex-wrap items-center justify-between gap-2 py-2.5">
                      <span className="text-xs text-muted-foreground uppercase tracking-wider">{translate("common:repositoryPlatform")}</span>
                      <span className="text-xs font-mono font-medium text-foreground">
                        {getRepositoryPlatformLabel(project.repository_type)}
                      </span>
                    </div>

                    <div className="flex flex-wrap items-center justify-between gap-2 py-2.5">
                      <span className="text-xs text-muted-foreground uppercase tracking-wider">{translate("common:defaultBranch")}</span>
                      <span className="text-xs font-mono font-medium text-foreground">{project.default_branch}</span>
                    </div>
                  </>
                )}

                <div className="flex flex-wrap items-center justify-between gap-2 py-2.5">
                  <span className="text-xs text-muted-foreground uppercase tracking-wider">{translate("common:created")}</span>
                  <span className="text-sm tabular-nums text-foreground">{formatDate(project.created_at)}</span>
                </div>

                <div className="flex flex-wrap items-center justify-between gap-2 py-2.5">
                  <span className="text-xs text-muted-foreground uppercase tracking-wider">{translate("projects:owner")}</span>
                  <span className="text-sm text-foreground">{project.owner?.full_name || project.owner?.email || translate("common:unknown")}</span>
                </div>
              </div>

              {project.programming_languages && (() => {
                const languages: string[] = JSON.parse(project.programming_languages);
                if (languages.length === 0) return null;
                return (
                  <div className="pt-4 border-t border-border/60">
                    <h4 className="text-xs font-medium mb-2 uppercase tracking-wider text-muted-foreground">{translate("projects:supportedLanguages")}</h4>
                    <div className="flex flex-wrap gap-x-3 gap-y-1 text-xs font-mono font-semibold">
                      {languages.map((lang: string) => (
                        <span key={lang} className="text-primary">
                          {lang}
                        </span>
                      ))}
                    </div>
                  </div>
                );
              })()}
            </section>

            {/* 最近活动 */}
            <section className="min-w-0 lg:border-l lg:border-border/60 lg:pl-8 space-y-4">
              <div className="flex items-center gap-2 pb-3 border-b border-border/60">
                <Clock className="w-4 h-4 text-emerald-700 dark:text-emerald-400 shrink-0" />
                <h3 className="text-sm font-semibold tracking-tight text-foreground">{translate("projects:recentActivity")}</h3>
              </div>
              <div>
                {unifiedTasks.length > 0 ? (
                  <div className="divide-y divide-border/50">
                    {unifiedTasks.slice(0, 5).map((t) => (
                      <Link
                        key={`${t.kind}:${t.task.id}`}
                        to={t.kind === 'audit' ? `/tasks/${t.task.id}` : `/agent-audit/${t.task.id}`}
                        className="flex flex-wrap items-center justify-between gap-3 py-3 first:pt-0 -mx-2 px-2 rounded-md hover:bg-surface-hover/30 transition-colors group"
                      >
                        <div className="flex items-center gap-3 min-w-0">
                          <span className="shrink-0">{getStatusIcon(t.task.status)}</span>
                          <div className="min-w-0">
                            <p className="text-sm font-medium text-foreground group-hover:text-primary transition-colors truncate">
                              {t.kind === 'audit'
                                ? ((t.task as AuditTask).task_type === 'repository' ? translate("common:auditTasks") : translate("common:instantAnalysis"))
                                : translate("common:agentAuditMode")}
                            </p>
                            <p className="text-xs text-muted-foreground font-mono tabular-nums">
                              {formatDate(t.task.created_at)}
                            </p>
                          </div>
                        </div>
                        <div className="flex items-center gap-3 shrink-0">
                          <span className={`text-[11px] font-mono font-medium uppercase tracking-wider ${t.kind === 'agent' ? 'text-sky-700 dark:text-sky-400' : 'text-muted-foreground'}`}>
                            {t.kind === 'agent' ? 'AGENT' : 'AUDIT'}
                          </span>
                          {getStatusBadge(t.task.status)}
                        </div>
                      </Link>
                    ))}
                  </div>
                ) : (
                  <div className="py-12 text-center">
                    <Activity className="w-10 h-10 text-muted-foreground/70 mx-auto mb-3" />
                    <p className="text-sm text-muted-foreground">{translate("common:noActivityYet")}</p>
                  </div>
                )}
              </div>
            </section>
          </div>

          {/* 代码量统计 */}
          <section
            data-code-stats-panel=""
            aria-label={translate("projects:codeStatsTitle")}
            className="border-t border-border/60 pt-6 space-y-5 min-w-0"
          >
            <div className="flex flex-wrap items-baseline justify-between gap-2 pb-3 border-b border-border/60">
              <div className="flex items-center gap-2 min-w-0">
                <BarChart3 className="w-4 h-4 text-primary shrink-0" />
                <h3 className="text-sm font-semibold tracking-tight text-foreground">
                  {translate("projects:codeStatsTitle")}
                </h3>
              </div>
              <span className="text-xs text-muted-foreground">
                {translate("projects:codeStatsSubtitle")}
              </span>
            </div>

            {codeStatsLoading ? (
              <div role="status" className="flex items-center gap-2.5 py-6 text-xs font-mono text-muted-foreground">
                <div className="loading-spinner w-4 h-4 shrink-0" />
                <span>{translate("projects:codeStatsLoading")}</span>
              </div>
            ) : codeStats?.available === true ? (() => {
              const totalLines = codeStats.total_lines ?? 0;
              const nonEmptyLines = codeStats.non_empty_lines ?? 0;
              const totalFiles = codeStats.total_files ?? 0;
              const frontendLines = codeStats.frontend_lines ?? 0;
              const frontendFiles = codeStats.frontend_files ?? 0;
              const backendLines = codeStats.backend_lines ?? 0;
              const backendFiles = codeStats.backend_files ?? 0;
              const otherLines = codeStats.other_lines ?? 0;
              const otherFiles = codeStats.other_files ?? 0;
              const pctOf = (part: number) => (totalLines > 0 ? (part / totalLines) * 100 : 0);
              const frontendPct = pctOf(frontendLines);
              const backendPct = pctOf(backendLines);
              const otherPct = pctOf(otherLines);
              const byLanguage = Array.isArray(codeStats.by_language) ? codeStats.by_language : [];

              return (
                <div className="space-y-5 min-w-0">
                  <dl className="grid grid-cols-2 md:grid-cols-4 gap-y-4 md:gap-y-0 md:divide-x md:divide-border/50 border-b border-border/50 pb-5">
                    <div className="min-w-0 md:pr-6">
                      <dt className="stat-label">{translate("projects:codeStatsTotalLines")}</dt>
                      <dd className="stat-value tabular-nums mt-1">{totalLines.toLocaleString()}</dd>
                      <p className="mt-1 font-mono text-xs tabular-nums text-muted-foreground">
                        {translate("projects:codeStatsNonEmptyFiles", {
                          nonEmpty: nonEmptyLines.toLocaleString(),
                          files: totalFiles.toLocaleString(),
                        })}
                      </p>
                    </div>

                    <div className="min-w-0 md:px-6">
                      <dt className="stat-label inline-flex items-center gap-1.5">
                        <span aria-hidden="true" className="h-2 w-2 shrink-0 rounded-full bg-severity-low" />
                        {translate("projects:codeStatsFrontend")}
                      </dt>
                      <dd className="stat-value tabular-nums mt-1 text-severity-low">{frontendLines.toLocaleString()}</dd>
                      <p className="mt-1 font-mono text-xs tabular-nums text-muted-foreground">
                        {translate("projects:codeStatsShareFiles", {
                          pct: frontendPct.toFixed(1),
                          files: frontendFiles.toLocaleString(),
                        })}
                      </p>
                    </div>

                    <div className="min-w-0 md:px-6">
                      <dt className="stat-label inline-flex items-center gap-1.5">
                        <span aria-hidden="true" className="h-2 w-2 shrink-0 rounded-full bg-primary" />
                        {translate("projects:codeStatsBackend")}
                      </dt>
                      <dd className="stat-value tabular-nums mt-1 text-primary">{backendLines.toLocaleString()}</dd>
                      <p className="mt-1 font-mono text-xs tabular-nums text-muted-foreground">
                        {translate("projects:codeStatsShareFiles", {
                          pct: backendPct.toFixed(1),
                          files: backendFiles.toLocaleString(),
                        })}
                      </p>
                    </div>

                    <div className="min-w-0 md:pl-6">
                      <dt className="stat-label inline-flex items-center gap-1.5">
                        <span aria-hidden="true" className="h-2 w-2 shrink-0 rounded-full bg-muted-foreground/60" />
                        {translate("projects:codeStatsOther")}
                      </dt>
                      <dd className="stat-value tabular-nums mt-1">{otherLines.toLocaleString()}</dd>
                      <p className="mt-1 font-mono text-xs tabular-nums text-muted-foreground">
                        {translate("projects:codeStatsShareFiles", {
                          pct: otherPct.toFixed(1),
                          files: otherFiles.toLocaleString(),
                        })}
                      </p>
                    </div>
                  </dl>

                  {/* 3-segment stacked proportion bar */}
                  <div className="space-y-2">
                    <div
                      role="img"
                      aria-label={`${translate("projects:codeStatsCompositionLabel")}: ${translate("projects:codeStatsFrontend")} ${frontendPct.toFixed(1)}%, ${translate("projects:codeStatsBackend")} ${backendPct.toFixed(1)}%, ${translate("projects:codeStatsOther")} ${otherPct.toFixed(1)}%`}
                      className="flex h-2 w-full overflow-hidden border border-border/50 bg-surface-sunken"
                    >
                      {frontendPct > 0 && (
                        <div
                          data-segment="frontend"
                          className="h-full bg-severity-low transition-[width]"
                          style={{ width: `${frontendPct}%` }}
                        />
                      )}
                      {backendPct > 0 && (
                        <div
                          data-segment="backend"
                          className="h-full bg-primary transition-[width]"
                          style={{ width: `${backendPct}%` }}
                        />
                      )}
                      {otherPct > 0 && (
                        <div
                          data-segment="other"
                          className="h-full bg-muted-foreground/50 transition-[width]"
                          style={{ width: `${otherPct}%` }}
                        />
                      )}
                    </div>
                    <div className="flex flex-wrap items-center gap-x-5 gap-y-1 font-mono text-[11px] tabular-nums text-muted-foreground">
                      <span className="inline-flex items-center gap-1.5">
                        <span aria-hidden="true" className="h-1.5 w-1.5 rounded-full bg-severity-low" />
                        {translate("projects:codeStatsFrontend")} {frontendPct.toFixed(1)}%
                      </span>
                      <span className="inline-flex items-center gap-1.5">
                        <span aria-hidden="true" className="h-1.5 w-1.5 rounded-full bg-primary" />
                        {translate("projects:codeStatsBackend")} {backendPct.toFixed(1)}%
                      </span>
                      <span className="inline-flex items-center gap-1.5">
                        <span aria-hidden="true" className="h-1.5 w-1.5 rounded-full bg-muted-foreground/50" />
                        {translate("projects:codeStatsOther")} {otherPct.toFixed(1)}%
                      </span>
                    </div>
                  </div>

                  {/* Breakdown by language */}
                  <div className="space-y-2.5 min-w-0">
                    <h4 className="text-xs font-medium uppercase tracking-wider text-muted-foreground">
                      {translate("projects:codeStatsByLanguage")}
                    </h4>
                    {byLanguage.length === 0 ? (
                      <p className="border-y border-border/50 py-5 text-center text-xs text-muted-foreground">
                        {translate("projects:codeStatsNoLanguages")}
                      </p>
                    ) : (
                      <div className="overflow-x-auto border-y border-border/60">
                        <table className="w-full min-w-[520px] border-collapse text-left text-xs">
                          <thead>
                            <tr className="border-b border-border/60 text-[11px] font-medium text-muted-foreground">
                              <th scope="col" className="py-2 pr-4 font-medium">
                                {translate("projects:codeStatsColLanguage")}
                              </th>
                              <th scope="col" className="w-20 px-3 py-2 text-right font-medium">
                                {translate("projects:codeStatsColFiles")}
                              </th>
                              <th scope="col" className="w-28 px-3 py-2 text-right font-medium">
                                {translate("projects:codeStatsColTotalLines")}
                              </th>
                              <th scope="col" className="w-24 px-3 py-2 text-right font-medium">
                                {translate("projects:codeStatsColFrontend")}
                              </th>
                              <th scope="col" className="w-24 px-3 py-2 text-right font-medium">
                                {translate("projects:codeStatsColBackend")}
                              </th>
                              <th scope="col" className="w-36 py-2 pl-3 text-right font-medium">
                                {translate("projects:codeStatsColShare")}
                              </th>
                            </tr>
                          </thead>
                          <tbody className="divide-y divide-border/40">
                            {byLanguage.map((lang) => {
                              const share = Number.isFinite(lang.percentage) ? lang.percentage : 0;
                              const barWidth = Math.max(0, Math.min(100, share));
                              return (
                                <tr key={lang.language} className="transition-colors hover:bg-surface-hover/30">
                                  <td className="py-2.5 pr-4 font-mono font-medium text-foreground">
                                    {lang.language}
                                  </td>
                                  <td className="px-3 py-2.5 text-right font-mono tabular-nums text-muted-foreground">
                                    {lang.files.toLocaleString()}
                                  </td>
                                  <td className="px-3 py-2.5 text-right font-mono font-medium tabular-nums text-foreground">
                                    {lang.lines.toLocaleString()}
                                  </td>
                                  <td className="px-3 py-2.5 text-right font-mono tabular-nums text-severity-low">
                                    {lang.frontend_lines.toLocaleString()}
                                  </td>
                                  <td className="px-3 py-2.5 text-right font-mono tabular-nums text-primary">
                                    {lang.backend_lines.toLocaleString()}
                                  </td>
                                  <td className="py-2.5 pl-3 text-right font-mono tabular-nums text-muted-foreground">
                                    <div className="flex items-center justify-end gap-2">
                                      <div className="h-1 w-16 overflow-hidden bg-border/40 shrink-0">
                                        <div
                                          className="h-full bg-primary/80"
                                          style={{ width: `${barWidth}%` }}
                                        />
                                      </div>
                                      <span className="w-12 text-right">{share.toFixed(1)}%</span>
                                    </div>
                                  </td>
                                </tr>
                              );
                            })}
                          </tbody>
                        </table>
                      </div>
                    )}
                  </div>
                </div>
              );
            })() : (
              <div className="border-y border-border/50 py-6 text-center space-y-1.5">
                <p className="text-sm font-medium text-foreground">
                  {codeStatsError
                    ? translate("projects:codeStatsLoadFailed")
                    : translate("projects:codeStatsUnavailable")}
                </p>
                {!codeStatsError && (
                  <p className="text-xs text-muted-foreground">
                    {translate("projects:codeStatsUnavailableHint")}
                  </p>
                )}
                {codeStats?.reason && (
                  <p className="font-mono text-[11px] text-muted-foreground">
                    {codeStats.reason}
                  </p>
                )}
              </div>
            )}
          </section>
        </TabsContent>

        <TabsContent value="tasks" className="data-[state=active]:flex flex-col gap-6 mt-6">
          <ProjectTasksTab
            unifiedTasks={unifiedTasks}
            canCreateTask={caps.can_scan}
            onCreateTask={handleCreateTask}
            formatDate={formatDate}
            renderStatusBadge={getStatusBadge}
            renderStatusIcon={getStatusIcon}
          />
        </TabsContent>

        <TabsContent value="issues" className="data-[state=active]:flex flex-col gap-6 mt-6">
          <ProjectIssuesTab
            hasAnyTasks={auditTasks.length > 0 || agentTasks.length > 0}
            issuesSummary={issuesSummary}
            loading={loadingIssues}
            failedTasksCount={failedIssueFetches}
            latestProblems={latestProblems}
            formatDate={formatDate}
            onStatusChange={caps.can_triage ? handleStatusChange : undefined}
          />
        </TabsContent>

        <TabsContent value="route-matrix" className="data-[state=active]:flex flex-col gap-6 mt-6">
          <RouteMatrixTab key={project.id} projectId={project.id} />
        </TabsContent>

        <TabsContent value="governance" className="data-[state=active]:flex flex-col gap-6 mt-6">
          <GovernancePanel key={project.id} projectId={project.id} canTriage={caps.can_triage} />
          <div className="border-t border-border/60 pt-6">
            <TriageMemoryPanel key={project.id} projectId={project.id} canDelete={caps.can_edit} />
          </div>
        </TabsContent>

        <TabsContent value="reachable-sca" className="data-[state=active]:flex flex-col gap-6 mt-6">
          <ReachableScaPanel key={project.id} projectId={project.id} />
        </TabsContent>

        <TabsContent value="automation" className="data-[state=active]:flex flex-col gap-6 mt-6">
          <AutomationTab
            key={project.id}
            projectId={project.id}
            canManage={caps.can_edit}
            defaultBranch={project.default_branch}
          />
        </TabsContent>

        <TabsContent value="members" className="mt-6">
          <ProjectMembersTab key={project.id} project={project} />
        </TabsContent>

        {caps.can_edit && <TabsContent value="settings" className="data-[state=active]:flex flex-col gap-6 mt-6">
          <div className="max-w-3xl space-y-6">
            <div className="flex items-center gap-2 pb-3 border-b border-border/60">
              <Edit className="w-4 h-4 text-primary shrink-0" />
              <h3 className="text-sm font-semibold tracking-tight text-foreground">{translate("projects:editProjectSettings")}</h3>
            </div>

            <div className="flex flex-col gap-6">
              {/* 基本信息 */}
              <div className="space-y-4">
                <div>
                  <Label htmlFor="edit-name" className="font-mono font-bold uppercase text-xs text-muted-foreground">{translate("projects:projectName")}</Label>
                  <Input
                    id="edit-name"
                    value={editForm.name}
                    onChange={(e) => setEditForm({ ...editForm, name: e.target.value })}
                    placeholder={translate("projects:enterProjectName")}
                    className="cyber-input mt-1"
                  />
                </div>

                <div>
                  <Label htmlFor="edit-description" className="font-mono font-bold uppercase text-xs text-muted-foreground">{translate("common:projectDescription")}</Label>
                  <Textarea
                    id="edit-description"
                    value={editForm.description}
                    onChange={(e) => setEditForm({ ...editForm, description: e.target.value })}
                    placeholder={translate("projects:enterProjectDescription")}
                    rows={3}
                    className="cyber-input mt-1 min-h-[80px]"
                  />
                </div>
              </div>

              {/* 仓库信息 - 仅远程仓库类型显示 */}
              {editForm.source_type === 'repository' && (
                <div className="space-y-4 border-t border-border pt-4">
                  <h3 className="font-mono font-bold uppercase text-sm text-muted-foreground flex items-center gap-2">
                    <GitBranch className="w-4 h-4" />
                    {translate("projects:repositoryDetails")}
                  </h3>

                  <div>
                    <Label htmlFor="edit-repo-url" className="font-mono font-bold uppercase text-xs text-muted-foreground">{translate("projects:repositoryUrl")}</Label>
                    <Input
                      id="edit-repo-url"
                      value={editForm.repository_url}
                      onChange={(e) => setEditForm(withRepositoryUrl(editForm, e.target.value))}
                      placeholder={repositoryUrlPlaceholder(editForm.repository_type)}
                      className="cyber-input mt-1"
                    />
                  </div>

                  <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                    <div>
                      <Label htmlFor="edit-repo-type" className="font-mono font-bold uppercase text-xs text-muted-foreground">{translate("common:repositoryPlatform")}</Label>
                      <Select
                        value={editForm.repository_type}
                        onValueChange={(value: any) => setEditForm({ ...editForm, repository_type: value })}
                      >
                        <SelectTrigger id="edit-repo-type" className="cyber-input mt-1">
                          <SelectValue />
                        </SelectTrigger>
                        <SelectContent className="cyber-dialog border-border">
                          {REPOSITORY_PLATFORMS.map((platform) => (
                            <SelectItem key={platform.value} value={platform.value}>
                              {platform.label}
                            </SelectItem>
                          ))}
                        </SelectContent>
                      </Select>
                    </div>

                    <div>
                      <Label htmlFor="edit-branch" className="font-mono font-bold uppercase text-xs text-muted-foreground">{translate("common:defaultBranch")}</Label>
                      <Input
                        id="edit-branch"
                        value={editForm.default_branch}
                        onChange={(e) => setEditForm({ ...editForm, default_branch: e.target.value })}
                        placeholder="main"
                        className="cyber-input mt-1"
                      />
                    </div>
                  </div>
                </div>
              )}

              {/* ZIP项目提示 */}
              {editForm.source_type === 'zip' && (
                <div className="border-t border-border/60 pt-4">
                  <div className="border-l-2 border-amber-500/70 bg-amber-500/5 px-4 py-3">
                    <div className="flex items-start space-x-3">
                      <Upload className="w-4 h-4 text-amber-700 dark:text-amber-400 mt-0.5 shrink-0" />
                      <div className="text-sm font-mono">
                        <p className="font-semibold text-amber-800 dark:text-amber-300 mb-1 uppercase">{translate("projects:zipProject")}</p>
                        <p className="text-amber-700 dark:text-amber-400/90 text-xs">
                          {translate("projects:thisProjectWasCreatedFromAZipFileUpload")}
                        </p>
                      </div>
                    </div>
                  </div>
                </div>
              )}

              {/* 编程语言 */}
              <div className="space-y-4 border-t border-border pt-4">
                <h3 className="font-mono font-bold uppercase text-sm text-muted-foreground">{translate("common:programmingLanguage")}</h3>
                <div className="grid grid-cols-2 sm:grid-cols-3 gap-3">
                  {supportedLanguages.map((lang) => (
                    <div
                      key={lang}
                      className={`flex items-center space-x-2 p-3 border cursor-pointer transition-all rounded ${editForm.programming_languages?.includes(lang)
                        ? 'border-primary bg-primary/10 text-primary'
                        : 'border-border hover:border-border text-muted-foreground'
                        }`}
                      onClick={() => handleToggleLanguage(lang)}
                    >
                      <div
                        className={`w-4 h-4 border-2 rounded-sm flex items-center justify-center ${editForm.programming_languages?.includes(lang)
                          ? 'bg-primary border-primary'
                          : 'border-border'
                          }`}
                      >
                        {editForm.programming_languages?.includes(lang) && (
                          <CheckCircle className="w-3 h-3 text-foreground" />
                        )}
                      </div>
                      <span className="text-sm font-bold font-mono">{lang}</span>
                    </div>
                  ))}
                </div>
              </div>

              <div className="flex justify-end space-x-3 pt-6 border-t border-border">
                <Button onClick={handleSaveSettings} className="cyber-btn-primary">
                  <Edit className="w-4 h-4 mr-2" />
                  {translate("common:saveChanges")}
                </Button>
              </div>
            </div>

            <TestProfilesSection key={project.id} projectId={project.id} />
          </div>
        </TabsContent>}
      </Tabs>

      {/* 创建任务对话框 */}
      {caps.can_scan && <CreateTaskDialog
        open={showCreateTaskDialog}
        onOpenChange={setShowCreateTaskDialog}
        onTaskCreated={handleTaskCreated}
        onFastScanStarted={handleFastScanStarted}
        preselectedProjectId={id}
      />}

      {/* 终端进度对话框 */}
      <TerminalProgressDialog
        open={showTerminalDialog}
        onOpenChange={setShowTerminalDialog}
        taskId={currentTaskId}
        taskType={currentTaskType}
      />
    </div>
  );
}
