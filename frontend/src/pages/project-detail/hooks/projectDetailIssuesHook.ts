import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { useTranslation } from "react-i18next";
import { toast } from "sonner";
import type { AgentFinding, AgentTask } from "@/shared/api/agentTasks";
import { updateAgentFinding } from "@/shared/api/agentTasks";
import { api } from "@/shared/config/database";
import {
  PROJECT_DETAIL_ISSUES_FETCH_CONCURRENCY as ISSUES_FETCH_CONCURRENCY,
  PROJECT_DETAIL_ISSUES_MAX_TASKS as ISSUES_MAX_TASKS,
} from "@/shared/constants";
import type {
  AggregatedAgentFinding,
  AggregatedAuditIssue,
  AuditIssue,
  AuditTask,
  IssuesSummary,
  LatestProblem,
} from "@/shared/types";
import {
  buildLatestProblems,
  compareByCreatedAndSeverity,
  createEmptyIssuesSummary,
  fetchAgentFindings,
  fetchAuditIssues,
  mapWithConcurrency,
} from "./projectDetailUtils";

interface UseProjectDetailIssuesParams {
  id: string | undefined;
  tasksProjectId: string | null;
  activeTab: string;
  auditTasks: AuditTask[];
  agentTasks: AgentTask[];
}

export function useProjectDetailIssues({
  id,
  tasksProjectId,
  activeTab,
  auditTasks,
  agentTasks,
}: UseProjectDetailIssuesParams) {
  const { t: translate } = useTranslation();
  const translateRef = useRef(translate);
  translateRef.current = translate;

  const [latestIssues, setLatestIssues] = useState<AggregatedAuditIssue[]>([]);
  const [latestFindings, setLatestFindings] = useState<AggregatedAgentFinding[]>([]);
  const [loadingIssues, setLoadingIssues] = useState(false);
  const [failedIssueFetches, setFailedIssueFetches] = useState(0);
  const [issuesSummary, setIssuesSummary] = useState<IssuesSummary>(createEmptyIssuesSummary);
  const issuesReqIdRef = useRef(0);
  const issuesAbortRef = useRef<AbortController | null>(null);
  const activeIdRef = useRef<string | null | undefined>(id);

  const loadLatestIssues = useCallback(async () => {
    issuesAbortRef.current?.abort();
    const controller = new AbortController();
    issuesAbortRef.current = controller;
    const reqId = ++issuesReqIdRef.current;

    const completedAuditTasks = auditTasks
      .filter((t) => t.status === "completed")
      .sort(
        (a, b) => new Date(b.created_at).getTime() - new Date(a.created_at).getTime(),
      );
    const completedAgentTasks = agentTasks
      .filter((t) => t.status === "completed" || t.status === "partial")
      .sort(
        (a, b) => new Date(b.created_at).getTime() - new Date(a.created_at).getTime(),
      );

    const limitedAuditTasks = completedAuditTasks.slice(0, ISSUES_MAX_TASKS);
    const limitedAgentTasks = completedAgentTasks.slice(0, ISSUES_MAX_TASKS);

    setIssuesSummary({
      completedAuditTasksCount: completedAuditTasks.length,
      completedAgentTasksCount: completedAgentTasks.length,
      fetchedAuditTasksCount: limitedAuditTasks.length,
      fetchedAgentTasksCount: limitedAgentTasks.length,
      isLimited:
        completedAuditTasks.length > ISSUES_MAX_TASKS ||
        completedAgentTasks.length > ISSUES_MAX_TASKS,
      maxTasks: ISSUES_MAX_TASKS,
    });

    if (limitedAuditTasks.length === 0 && limitedAgentTasks.length === 0) {
      setLatestIssues([]);
      setLatestFindings([]);
      setFailedIssueFetches(0);
      setLoadingIssues(false);
      return;
    }

    setLoadingIssues(true);
    setFailedIssueFetches(0);
    try {
      const [issuesResults, findingsResults] = await Promise.all([
        mapWithConcurrency(limitedAuditTasks, ISSUES_FETCH_CONCURRENCY, async (task) => {
          const issues = await fetchAuditIssues(task.id, controller.signal);
          const enriched: AggregatedAuditIssue[] = (issues || []).map((issue: AuditIssue) => ({
            ...issue,
            task_created_at: task.created_at,
            task_completed_at: task.completed_at,
          }));
          return enriched;
        }),
        mapWithConcurrency(limitedAgentTasks, ISSUES_FETCH_CONCURRENCY, async (task) => {
          const findings = await fetchAgentFindings(task.id, controller.signal);
          const enriched: AggregatedAgentFinding[] = (findings || []).map(
            (finding: AgentFinding) => ({
              ...finding,
              task_created_at: task.created_at,
              task_completed_at: task.completed_at,
            }),
          );
          return enriched;
        }),
      ]);

      if (controller.signal.aborted || reqId !== issuesReqIdRef.current) return;

      const rejectedIssues = issuesResults.filter(
        (r): r is PromiseRejectedResult => r.status === "rejected",
      );
      const rejectedFindings = findingsResults.filter(
        (r): r is PromiseRejectedResult => r.status === "rejected",
      );
      const totalRejected = rejectedIssues.length + rejectedFindings.length;
      if (totalRejected > 0) {
        console.warn("Some project issue/finding fetches failed:", totalRejected);
      }
      setFailedIssueFetches(totalRejected);

      const flatIssues = issuesResults
        .filter(
          (r): r is PromiseFulfilledResult<AggregatedAuditIssue[]> => r.status === "fulfilled",
        )
        .flatMap((r) => r.value);
      const flatFindings = findingsResults
        .filter(
          (r): r is PromiseFulfilledResult<AggregatedAgentFinding[]> => r.status === "fulfilled",
        )
        .flatMap((r) => r.value);

      flatIssues.sort(compareByCreatedAndSeverity);
      flatFindings.sort(compareByCreatedAndSeverity);
      setLatestIssues(flatIssues);
      setLatestFindings(flatFindings);
    } catch (error) {
      if (controller.signal.aborted || reqId !== issuesReqIdRef.current) return;
      console.error("Failed to load issues:", error);
      toast.error(translateRef.current("projects:couldNotLoadIssues"));
    } finally {
      if (!controller.signal.aborted && reqId === issuesReqIdRef.current) {
        setLoadingIssues(false);
      }
    }
  }, [auditTasks, agentTasks]);

  useEffect(() => {
    activeIdRef.current = id;
    issuesAbortRef.current?.abort();
    issuesReqIdRef.current += 1;
    setLatestIssues([]);
    setLatestFindings([]);
    setFailedIssueFetches(0);
    setIssuesSummary(createEmptyIssuesSummary());
    setLoadingIssues(false);
    return () => {
      activeIdRef.current = null;
      issuesReqIdRef.current += 1;
      issuesAbortRef.current?.abort();
    };
  }, [id]);

  useEffect(() => {
    if (
      activeTab === "issues" &&
      id &&
      tasksProjectId === id &&
      (auditTasks.length > 0 || agentTasks.length > 0)
    ) {
      void loadLatestIssues();
    }
  }, [activeTab, auditTasks, agentTasks, id, tasksProjectId, loadLatestIssues]);

  const latestProblems: LatestProblem[] = useMemo(
    () => buildLatestProblems(latestIssues, latestFindings, translate),
    [latestIssues, latestFindings, translate],
  );

  const handleStatusChange = useCallback(
    async (problem: LatestProblem, newStatus: string) => {
      try {
        if (problem.kind === "agent") {
          await updateAgentFinding(problem.task_id, problem.id, { status: newStatus });
        } else {
          await api.updateAuditIssue(problem.task_id, problem.id, {
            status: newStatus as AuditIssue["status"],
          });
        }
        toast.success(translateRef.current("common:statusUpdated"));
        if (activeIdRef.current === id) {
          await loadLatestIssues();
        }
      } catch (error) {
        console.error("Failed to update status:", error);
        toast.error(translateRef.current("common:couldNotUpdateStatus"));
      }
    },
    [id, loadLatestIssues],
  );

  return {
    loadingIssues,
    failedIssueFetches,
    issuesSummary,
    latestProblems,
    handleStatusChange,
  };
}
