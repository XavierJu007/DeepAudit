/**
 * Task Detail Page
 * Cyberpunk Terminal Aesthetic
 */

import { uiLocale } from "@/i18n";
import { useTranslation } from "react-i18next";
import { useState, useEffect, useMemo } from "react";
import { useParams, Link } from "react-router-dom";
import { Button } from "@/components/ui/button";
import { Progress } from "@/components/ui/progress";
import { Input } from "@/components/ui/input";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { AnchoredCodeBlock } from "@/components/audit/AnchoredCodeBlock";
import { BaselineDiffPanel, type BaselineTaskCandidate } from "@/components/audit/BaselineDiffPanel";
import { FindingReviewTimeline } from "@/components/audit/FindingReviewTimeline";
import { FixDiffBlock } from "@/components/audit/FixDiffBlock";
import { IssueStatusMenu, issueStatusLabel } from "@/components/audit/IssueStatusMenu";
import {
  ArrowLeft,
  Activity,
  AlertTriangle,
  CheckCircle,
  Clock,
  Coins,
  FileText,
  Calendar,
  GitBranch,
  GitCommitHorizontal,
  GitCompare,
  Shield,
  ShieldAlert,
  Bug,
  Download,
  Code,
  Info,
  Zap,
  XCircle,
  ChevronDown,
  ChevronRight
} from "lucide-react";
import { AUDIT_ISSUE_STATUSES, ISSUE_TYPES } from "@/shared/constants";
import { useAuth } from "@/shared/context/AuthContext";
import { useTaskPermissions } from "@/shared/utils/permissions";
import { downloadTaskSarif } from "@/shared/api/diffAndSarif";
import type { ReviewSubmitOptions } from "@/shared/api/researchWorkbench";
import { api } from "@/shared/config/database";
import type { AuditTask, AuditIssue } from "@/shared/types";
import { toast } from "sonner";
import ExportReportDialog from "@/components/reports/ExportReportDialog";
import { calculateTaskProgress } from "@/shared/utils/utils";
import { isRepositoryProject, getSourceTypeLabel, getRepositoryPlatformLabel } from "@/shared/utils/projectUtils";
import { parseAiExplain } from "@/shared/utils/parseAiExplain";

const TASK_ISSUE_STATUSES = [
  ...AUDIT_ISSUE_STATUSES,
  "needs_review",
  "accepted_risk",
  "closed",
] as const;

function formatDurationMs(durationMs: number): string {
  if (durationMs >= 60_000) {
    const minutes = Math.floor(durationMs / 60_000);
    const seconds = Math.round((durationMs % 60_000) / 1000);
    return `${minutes}m ${seconds}s`;
  }
  if (durationMs >= 1000) return `${(durationMs / 1000).toFixed(1)}s`;
  return `${durationMs}ms`;
}

function AuditGroundingPill({ status }: { status?: string | null }) {
  const { t: translate } = useTranslation();
  const normalized = status?.toLowerCase();
  if (normalized === "grounded") {
    return (
      <span className="inline-flex items-center gap-1.5 text-xs font-medium text-emerald-700 dark:text-emerald-300">
        <span aria-hidden="true" className="h-1.5 w-1.5 rounded-full bg-emerald-500" />
        {translate("audit:diskAnchored", { defaultValue: "Disk Anchored" })}
      </span>
    );
  }
  if (normalized === "reanchored") {
    return (
      <span className="inline-flex items-center gap-1.5 text-xs font-medium text-amber-700 dark:text-amber-300">
        <span aria-hidden="true" className="h-1.5 w-1.5 rounded-full bg-amber-500" />
        {translate("audit:reanchored", { defaultValue: "Re-anchored" })}
      </span>
    );
  }
  if (normalized === "ungrounded") {
    return (
      <span className="inline-flex items-center gap-1.5 text-xs font-medium text-slate-600 dark:text-slate-300">
        <span aria-hidden="true" className="h-1.5 w-1.5 rounded-full bg-slate-400" />
        {translate("audit:needsVerification", { defaultValue: "Needs Verification" })}
      </span>
    );
  }
  return null;
}

const issueTypeLabels = {
  [ISSUE_TYPES.SECURITY]: "audit:security",
  [ISSUE_TYPES.BUG]: "dashboard:potentialBugs",
  [ISSUE_TYPES.PERFORMANCE]: "common:performance",
  [ISSUE_TYPES.STYLE]: "common:codeStyle",
  [ISSUE_TYPES.MAINTAINABILITY]: "common:maintainability",
};

const severityTabs = [
  {
    severity: "critical", activeClass: "data-[state=active]:border-rose-500 data-[state=active]:text-rose-700 dark:data-[state=active]:text-rose-400",
    emptyTitle: "audit:noCriticalIssuesFound", emptyDetail: "audit:theCodePassedCriticalSeverityChecks",
  },
  {
    severity: "high", activeClass: "data-[state=active]:border-orange-500 data-[state=active]:text-orange-700 dark:data-[state=active]:text-orange-400",
    emptyTitle: "audit:noHighPriorityIssuesFound", emptyDetail: "audit:theCodePassedHighPriorityChecks",
  },
  {
    severity: "medium", activeClass: "data-[state=active]:border-amber-500 data-[state=active]:text-amber-700 dark:data-[state=active]:text-amber-400",
    emptyTitle: "audit:noMediumPriorityIssuesFound", emptyDetail: "audit:theCodePassedMediumPriorityChecks",
  },
  {
    severity: "low", activeClass: "data-[state=active]:border-sky-500 data-[state=active]:text-sky-700 dark:data-[state=active]:text-sky-400",
    emptyTitle: "audit:noLowPriorityIssuesFound", emptyDetail: "audit:theCodePassedLowPriorityChecks",
  },
] as const;

function IssuesList({ taskId, projectId, canVerify, issues, onStatusChange }: {
  taskId: string;
  projectId?: string;
  canVerify?: boolean;
  issues: AuditIssue[];
  onStatusChange?: (
    issue: AuditIssue,
    newStatus: AuditIssue["status"],
    note?: string,
    options?: ReviewSubmitOptions,
  ) => Promise<void> | void;
}) {
  const { t: translate } = useTranslation();
  const [search, setSearch] = useState("");
  const [issueType, setIssueType] = useState("all");
  const [status, setStatus] = useState("all");
  const [severity, setSeverity] = useState("all");
  const keyword = search.trim().toLowerCase();
  const matchingIssues = useMemo(() => issues.filter(issue =>
    (issueType === "all" || issue.issue_type === issueType) &&
    (status === "all" || issue.status === status) &&
    (!keyword || [issue.title, issue.file_path, issue.description, issue.code_snippet, issue.message]
      .some(field => field?.toLowerCase().includes(keyword)))
  ), [issues, issueType, status, keyword]);
  const tabs = useMemo(() => severityTabs.map(tab => ({
    ...tab, issues: matchingIssues.filter(issue => issue.severity === tab.severity),
  })), [matchingIssues]);
  const listFilterCount = [Boolean(keyword), issueType !== "all", status !== "all"].filter(Boolean).length;
  const activeFilterCount = listFilterCount + Number(severity !== "all");
  function clearFilters() {
    setSearch("");
    setIssueType("all");
    setStatus("all");
    setSeverity("all");
  }

  const getSeverityIndicator = (severity: string) => {
    switch (severity) {
      case 'critical': return { dot: 'bg-severity-critical', text: 'text-severity-critical', label: translate("common:critical") };
      case 'high': return { dot: 'bg-severity-high', text: 'text-severity-high', label: translate("common:high") };
      case 'medium': return { dot: 'bg-severity-medium', text: 'text-severity-medium', label: translate("common:medium") };
      default: return { dot: 'bg-severity-low', text: 'text-severity-low', label: translate("common:low") };
    }
  };

  const getTypeIcon = (type: string) => {
    switch (type) {
      case 'security': return <Shield className="w-4 h-4" />;
      case 'bug': return <AlertTriangle className="w-4 h-4" />;
      case 'performance': return <Zap className="w-4 h-4" />;
      case 'style': return <Code className="w-4 h-4" />;
      case 'maintainability': return <FileText className="w-4 h-4" />;
      default: return <Info className="w-4 h-4" />;
    }
  };

  const renderIssue = (issue: AuditIssue, index: number) => (
    <div key={issue.id || index} className="py-6 first:pt-2 transition-colors group">
      <div className="flex items-start justify-between gap-4 mb-3">
        <div className="flex items-start gap-2.5 min-w-0">
          <span className={`mt-1 shrink-0 ${issue.severity === 'critical' ? 'text-rose-700 dark:text-rose-400' :
              issue.severity === 'high' ? 'text-orange-700 dark:text-orange-400' :
                issue.severity === 'medium' ? 'text-amber-700 dark:text-amber-400' :
                  'text-sky-700 dark:text-sky-400'
            }`}>
            {getTypeIcon(issue.issue_type)}
          </span>
          <div className="flex-1 min-w-0">
            <h4 className="font-semibold text-base text-foreground mb-1 group-hover:text-primary transition-colors">{issue.title || issue.message}</h4>
            <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-xs text-muted-foreground font-mono">
              <span className="inline-flex items-center gap-1 min-w-0">
                <FileText className="w-3 h-3 shrink-0" />
                <span className="truncate">{issue.file_path}</span>
              </span>
              {issue.line_number && (
                <span className="inline-flex items-center gap-1 tabular-nums">
                  <span className="text-primary">&gt;</span>
                  <span>
                    {translate("common:uiLine")} {issue.line_number}
                    {issue.line_end && issue.line_end > issue.line_number ? `-${issue.line_end}` : ""}
                  </span>
                  {issue.column_number && <span>{translate("common:uiCol")} {issue.column_number}</span>}
                </span>
              )}
            </div>
          </div>
        </div>
        <div className="flex flex-wrap items-center justify-end gap-2 shrink-0">
          {!(issue.code_context || issue.code_snippet) && <AuditGroundingPill status={issue.grounding_status} />}
          {onStatusChange ? (
            <IssueStatusMenu status={issue.status} options={TASK_ISSUE_STATUSES} onChange={value => onStatusChange(issue, value)} />
          ) : <span className="inline-flex items-center text-xs font-medium text-muted-foreground">{issueStatusLabel(issue.status)}</span>}
          {(() => {
            const sev = getSeverityIndicator(issue.severity);
            return (
              <span className={`inline-flex items-center gap-1.5 text-xs font-semibold uppercase tracking-wide ${sev.text}`}>
                <span aria-hidden="true" className={`h-1.5 w-1.5 rounded-full ${sev.dot}`} />
                {sev.label}
              </span>
            );
          })()}
        </div>
      </div>

      {issue.historical_review && (
        <div
          role="status"
          className="mb-3 border-l-2 border-amber-500/70 bg-amber-500/5 px-3 py-2 text-xs text-amber-800 dark:text-amber-200"
        >
          <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
            <span className="inline-flex items-center gap-1.5 font-semibold">
              <ShieldAlert className="size-3.5 shrink-0 text-amber-600 dark:text-amber-400" />
              {translate("audit:historicalFpBanner", { defaultValue: "Historical FP · Needs re-confirmation" })}
            </span>
            <span className="text-foreground/85">
              {translate("audit:historicalFpPreviousStatus", {
                status: issueStatusLabel(issue.historical_review.to_status),
                defaultValue: `Previous review: ${issueStatusLabel(issue.historical_review.to_status)}`,
              })}
            </span>
            {issue.historical_review.expires_at && (
              <span className="ml-auto font-mono text-[11px] text-muted-foreground tabular-nums">
                {translate("audit:historicalFpExpiresAt", {
                  date: new Date(issue.historical_review.expires_at).toLocaleDateString(uiLocale()),
                })}
              </span>
            )}
          </div>
          {issue.historical_review.note && (
            <p className="mt-1 whitespace-pre-wrap text-foreground/90">{issue.historical_review.note}</p>
          )}
          {issue.historical_review.code_changed && (
            <p className="mt-1 font-medium text-amber-700 dark:text-amber-300">
              {translate("audit:historicalFpCodeChanged", { defaultValue: "Code changed since the previous review." })}
            </p>
          )}
        </div>
      )}

      {issue.description && (
        <div className="mb-3 space-y-1">
          <div className="flex items-center gap-1.5 text-xs font-semibold uppercase tracking-wide text-muted-foreground">
            <Info className="w-3 h-3" />
            <span>{translate("audit:issueDetails")}</span>
          </div>
          <p className="text-foreground text-sm leading-relaxed">
            {issue.description}
          </p>
        </div>
      )}

      {!!issue.counter_evidence?.length && (
        <div className="mb-3 space-y-1.5">
          <div className="flex items-center gap-1.5 text-xs font-semibold text-muted-foreground">
            <ShieldAlert className="size-3.5 text-amber-600 dark:text-amber-400" />
            <span>{translate("audit:counterEvidence", { defaultValue: "Counter-Evidence" })}</span>
          </div>
          <ul className="border-l-2 border-amber-500/60 pl-3 space-y-1 text-xs text-amber-800 dark:text-amber-200">
            {issue.counter_evidence.map((entry, idx) => (
              <li key={idx}>
                {entry}
              </li>
            ))}
          </ul>
        </div>
      )}

      {(issue.code_context || issue.code_snippet) && (
        <div className="mb-3">
          <AnchoredCodeBlock
            filePath={issue.file_path}
            lineStart={issue.line_number}
            lineEnd={issue.line_end}
            codeSnippet={issue.code_snippet}
            codeContext={issue.code_context}
            groundingStatus={issue.grounding_status}
            namespace="audit"
            defaultExpanded
          />
        </div>
      )}

      <div className="space-y-3">
        {(issue.suggestion || issue.fix_code) && (
          <FixDiffBlock
            remediation={issue.suggestion}
            fixDiff={issue.fix_code}
            filePath={issue.file_path}
            projectId={projectId}
            findingKind="audit_issue"
            findingId={issue.id}
            taskId={taskId}
            canVerify={canVerify}
            defaultExpanded
          />
        )}

        <FindingReviewTimeline
          currentStatus={issue.status}
          statusOptions={TASK_ISSUE_STATUSES}
          onSubmitReview={async (toStatus, note, options) => {
            if (!onStatusChange) return;
            await onStatusChange(issue, toStatus as AuditIssue["status"], note, options);
          }}
          loadReviews={() => api.getAuditIssueReviews(taskId, issue.id)}
          statusLabel={issueStatusLabel}
          namespace="audit"
          disabled={!onStatusChange}
        />

        {issue.ai_explanation && (() => {
          const parsedExplanation = parseAiExplain(issue.ai_explanation);

          if (typeof parsedExplanation !== "string") {
            return (
              <div className="border-l-2 border-violet-500/60 pl-4 py-1">
                <div className="flex items-center gap-1.5 mb-2">
                  <Zap className="w-3.5 h-3.5 text-violet-600 dark:text-violet-400" />
                  <span className="font-semibold text-violet-700 dark:text-violet-300 text-xs uppercase tracking-wide">{translate("audit:aiExplanation")}</span>
                </div>

                <div className="space-y-2 text-xs leading-relaxed">
                  {parsedExplanation.what && (
                    <div>
                      <span className="font-semibold text-rose-600 dark:text-rose-400 uppercase">{translate("audit:issue")}</span>
                      <span className="text-foreground ml-1.5">{parsedExplanation.what}</span>
                    </div>
                  )}

                  {parsedExplanation.why && (
                    <div>
                      <span className="font-semibold text-amber-600 dark:text-amber-400 uppercase">{translate("audit:cause")}</span>
                      <span className="text-foreground ml-1.5">{parsedExplanation.why}</span>
                    </div>
                  )}

                  {parsedExplanation.how && (
                    <div>
                      <span className="font-semibold text-emerald-600 dark:text-emerald-400 uppercase">{translate("audit:solution")}</span>
                      <span className="text-foreground ml-1.5">{parsedExplanation.how}</span>
                    </div>
                  )}

                  {parsedExplanation.learn_more && (
                    <div>
                      <span className="font-semibold text-sky-600 dark:text-sky-400 uppercase">{translate("audit:link")}</span>
                      <a
                        href={parsedExplanation.learn_more}
                        target="_blank"
                        rel="noopener noreferrer"
                        className="text-sky-600 dark:text-sky-400 hover:text-sky-500 dark:hover:text-sky-300 hover:underline ml-1.5 font-medium"
                      >
                        {parsedExplanation.learn_more}
                      </a>
                    </div>
                  )}
                </div>
              </div>
            );
          } else {
            return (
              <div className="border-l-2 border-violet-500/60 pl-4 py-1">
                <div className="flex items-center gap-1.5 mb-1.5">
                  <Zap className="w-3.5 h-3.5 text-violet-600 dark:text-violet-400" />
                  <span className="font-semibold text-violet-700 dark:text-violet-300 text-xs uppercase tracking-wide">{translate("audit:aiExplanation")}</span>
                </div>
                <p className="text-foreground text-xs leading-relaxed">{parsedExplanation}</p>
              </div>
            );
          }
        })()}
      </div>
    </div>
  );

  if (issues.length === 0) {
    return (
      <div className="py-12 text-center">
        <CheckCircle className="w-12 h-12 text-emerald-600 dark:text-emerald-400 mx-auto mb-4" />
        <h3 className="text-lg font-semibold text-emerald-700 dark:text-emerald-300 mb-2">{translate("audit:excellentCodeQuality")}</h3>
        <p className="text-emerald-600 dark:text-emerald-400/80 mb-2 text-sm">{translate("audit:noIssuesFound")}</p>
        <p className="text-muted-foreground text-sm max-w-md mx-auto">
          {translate("audit:theCodePassedAllQualityChecksIncludingSecurityPerformance")}
        </p>
      </div>
    );
  }

  const activeTab = tabs.find(tab => tab.severity === severity);
  const visibleIssues = activeTab?.issues ?? matchingIssues;
  const emptyState = activeTab && listFilterCount === 0 ? (
    <div className="py-12 text-center">
      <CheckCircle className="w-12 h-12 text-emerald-600 dark:text-emerald-400 mx-auto mb-4" />
      <h3 className="text-base font-semibold text-foreground mb-1">{translate(activeTab.emptyTitle)}</h3>
      <p className="text-sm text-muted-foreground">{translate(activeTab.emptyDetail)}</p>
    </div>
  ) : (
    <p className="py-12 text-center text-sm text-muted-foreground">
      {translate("agent:noFindingsMatchTheseFilters")}
    </p>
  );
  return (
    <Tabs value={severity} onValueChange={setSeverity} className="w-full">
      <div className="mb-2 flex flex-wrap items-center gap-2">
        <Input type="search" aria-label={translate("audit:searchIssues")} placeholder={translate("audit:searchIssues")}
          value={search} onChange={event => setSearch(event.target.value)} className="h-9 flex-[1_1_14rem] px-3 py-1 text-sm" />
        <Select value={issueType} onValueChange={setIssueType}>
          <SelectTrigger aria-label={translate("audit:issueType")} className="h-9 w-auto gap-2 px-3 py-1 text-sm"><SelectValue /></SelectTrigger>
          <SelectContent>
            <SelectItem value="all">{translate("audit:allTypes")}</SelectItem>
            {Object.entries(issueTypeLabels).map(([value, key]) => <SelectItem key={value} value={value}>{translate(key)}</SelectItem>)}
          </SelectContent>
        </Select>
        <Select value={status} onValueChange={setStatus}>
          <SelectTrigger aria-label={translate("audit:triageStatus")} className="h-9 w-auto gap-2 px-3 py-1 text-sm"><SelectValue /></SelectTrigger>
          <SelectContent>
            <SelectItem value="all">{translate("agent:allTriageStatuses")}</SelectItem>
            {TASK_ISSUE_STATUSES.map(value => <SelectItem key={value} value={value}>{issueStatusLabel(value)}</SelectItem>)}
          </SelectContent>
        </Select>
        {activeFilterCount > 0 && <>
          <span className="text-xs text-muted-foreground">{translate("audit:activeFilterCount", { count: activeFilterCount })}</span>
          <Button type="button" variant="ghost" size="sm" onClick={clearFilters}>{translate("agent:clearFilters")}</Button>
        </>}
      </div>
      <TabsList className="flex w-full items-center justify-start gap-1 border-0 border-b border-border bg-transparent p-0 rounded-none h-auto overflow-x-auto">
        <TabsTrigger value="all" className="flex-none h-auto rounded-none border-0 border-b-2 border-transparent -mb-px px-3 py-2 text-xs font-medium text-muted-foreground hover:text-foreground data-[state=active]:border-primary data-[state=active]:bg-transparent data-[state=active]:text-foreground data-[state=active]:shadow-none transition-colors">
          {translate("audit:allIssuesTab")}{matchingIssues.length})
        </TabsTrigger>
        {tabs.map(tab => <TabsTrigger key={tab.severity} value={tab.severity} className={`flex-none h-auto rounded-none border-0 border-b-2 border-transparent -mb-px px-3 py-2 text-xs font-medium text-muted-foreground hover:text-foreground data-[state=active]:bg-transparent data-[state=active]:shadow-none transition-colors ${tab.activeClass}`}>
          {translate(`audit:${tab.severity}`)}{tab.issues.length})
        </TabsTrigger>)}
      </TabsList>

      {["all", ...tabs.map(tab => tab.severity)].map(value => (
        <TabsContent key={value} value={value} className="mt-2 divide-y divide-border/60">
          {value === severity && (visibleIssues.length ? visibleIssues.map(renderIssue) : emptyState)}
        </TabsContent>
      ))}
    </Tabs>
  );
}

export default function TaskDetail() {
  const { t: translate } = useTranslation();
  const { id } = useParams<{ id: string }>();
  const [task, setTask] = useState<AuditTask | null>(null);
  const { user } = useAuth();
  const { canCancel, canScan, canTriage } = useTaskPermissions(task?.id === id ? task : null, user);
  const [issues, setIssues] = useState<AuditIssue[]>([]);
  const [loading, setLoading] = useState(true);
  const [exportDialogOpen, setExportDialogOpen] = useState(false);
  const [exportingSarif, setExportingSarif] = useState(false);
  const [diffOpen, setDiffOpen] = useState(false);
  const [baselineCandidates, setBaselineCandidates] = useState<BaselineTaskCandidate[]>([]);
  const [cancelling, setCancelling] = useState(false);
  const [scanConfigExpanded, setScanConfigExpanded] = useState(false);

  // Zombie task detection
  const [lastProgressTime, setLastProgressTime] = useState<number>(Date.now());
  const [lastProgress, setLastProgress] = useState<number>(0);
  const ZOMBIE_TIMEOUT = 180000;

  useEffect(() => {
    if (id) {
      loadTaskDetail();
    }
  }, [id]);

  // Silent progress update for running tasks
  useEffect(() => {
    if (!task || !id) {
      return;
    }

    if (task.status === 'running' || task.status === 'pending') {
      const intervalId = setInterval(async () => {
        try {
          const [taskData, issuesData] = await Promise.all([
            api.getAuditTaskById(id),
            api.getAuditIssues(id)
          ]);

          if (!taskData) {
            console.error('Could not fetch task data');
            return;
          }

          const currentProgress = taskData.scanned_files || 0;
          if (currentProgress !== lastProgress) {
            setLastProgress(currentProgress);
            setLastProgressTime(Date.now());
          } else if (taskData.status === 'running' && Date.now() - lastProgressTime > ZOMBIE_TIMEOUT) {
            toast.warning(canCancel ? translate("audit:taskMayHaveStoppedRespondingCancelItAndTry") : translate("audit:taskMayHaveStoppedResponding", { value1: id }), {
              id: 'zombie-warning',
              duration: 10000,
            });
          }

          if (
            taskData.status !== task.status ||
            taskData.scanned_files !== task.scanned_files ||
            taskData.issues_count !== task.issues_count
          ) {
            setTask(taskData);
            setIssues(issuesData);

            if (['completed', 'failed', 'cancelled'].includes(taskData.status)) {
              clearInterval(intervalId);
            }
          }
        } catch (error) {
          console.error('Could not refresh task:', error);
          toast.error(translate("audit:couldNotGetTaskStatusCheckYourConnection"), {
            id: 'network-error',
            duration: 5000,
          });
        }
      }, 3000);

      return () => clearInterval(intervalId);
    }
  }, [task?.status, task?.scanned_files, id, lastProgress, lastProgressTime, canCancel]);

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
    } catch (error: any) {
      console.error('Could not cancel task:', error);
      toast.error(error?.response?.data?.detail || translate("audit:couldNotCancelTask"));
    } finally {
      setCancelling(false);
    }
  };

  useEffect(() => {
    if (!diffOpen || !task?.project_id) return;
    let active = true;
    api.getAuditTasks(task.project_id)
      .then(allTasks => {
        if (!active) return;
        const candidates = allTasks
          .filter(item => item.id !== task.id && item.status === "completed")
          .sort((a, b) => Date.parse(b.completed_at || b.created_at) - Date.parse(a.completed_at || a.created_at))
          .map(item => ({
            id: item.id,
            label: `${item.id.slice(0, 8)} · ${new Date(item.completed_at || item.created_at).toLocaleDateString(uiLocale())}${item.commit_sha ? ` · ${item.commit_sha.slice(0, 8)}` : ""}`,
            createdAt: item.completed_at || item.created_at,
          }));
        setBaselineCandidates(candidates);
      })
      .catch(error => {
        if (active) console.warn("Failed to load baseline task candidates:", error);
      });
    return () => { active = false; };
  }, [diffOpen, task?.project_id, task?.id]);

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

  const loadTaskDetail = async () => {
    if (!id) return;

    try {
      setLoading(true);
      const [taskData, issuesData] = await Promise.all([
        api.getAuditTaskById(id),
        api.getAuditIssues(id)
      ]);

      setTask(taskData);
      setIssues(issuesData);
    } catch (error) {
      console.error('Failed to load task detail:', error);
      toast.error(translate("audit:couldNotLoadTaskDetails"));
    } finally {
      setLoading(false);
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
      const payload: Partial<AuditIssue> & { note?: string; remember_fp?: boolean; memory_days?: number } = {
        status: newStatus,
        ...(note ? { note } : {}),
        ...(options?.rememberFp ? { remember_fp: true, memory_days: options.memoryDays ?? 90 } : {}),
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
      case 'completed': return <CheckCircle className="w-4 h-4 text-emerald-600 dark:text-emerald-400" />;
      case 'partial': return <AlertTriangle className="w-4 h-4 text-amber-600 dark:text-amber-400" />;
      case 'running': return <Activity className="w-4 h-4 text-sky-700 dark:text-sky-400" />;
      case 'failed': return <AlertTriangle className="w-4 h-4 text-rose-700 dark:text-rose-400" />;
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

  if (loading) {
    return (
      <div className="flex items-center justify-center min-h-[60vh]">
        <div className="text-center space-y-4">
          <div className="loading-spinner mx-auto" />
          <p className="text-muted-foreground font-mono text-sm uppercase tracking-wider">{translate("audit:loadingTaskDetails")}</p>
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
          <h3 className="text-lg font-semibold text-foreground mb-2">{translate("audit:taskNotFound")}</h3>
          <p className="text-sm text-muted-foreground">{translate("audit:checkTheTaskId")}</p>
        </div>
      </div>
    );
  }

  const progressPercentage = calculateTaskProgress(task.scanned_files, task.total_files, task.status);

  return (
    <div className="space-y-6 p-6 cyber-bg-elevated min-h-screen relative">
      {/* Grid background */}
      <div className="absolute inset-0 cyber-grid-subtle pointer-events-none" />

      {/* Top Action Bar */}
      <div className="flex items-center justify-between relative z-10">
        <Link to="/audit-tasks">
          <Button variant="outline" size="sm" className="cyber-btn-ghost h-10 w-10 p-0">
            <ArrowLeft className="w-5 h-5" />
          </Button>
        </Link>

        <div className="flex items-center space-x-3">
          {getStatusBadge(task.status)}

          {canCancel && (task.status === 'running' || task.status === 'pending') && (
            <Button
              size="sm"
              className="cyber-btn bg-rose-500/90 border-rose-500/50 text-foreground hover:bg-rose-500 h-10"
              onClick={handleCancelTask}
              disabled={cancelling}
            >
              <XCircle className="w-4 h-4 mr-2" />
              {cancelling ? translate("audit:cancelling") : translate("audit:cancelTask")}
            </Button>
          )}

          {task.status === 'completed' && (
            <>
              <Button
                type="button"
                variant="outline"
                size="sm"
                aria-expanded={diffOpen}
                className="h-10 gap-2 border-border bg-transparent text-foreground hover:bg-surface-hover"
                onClick={() => setDiffOpen(prev => !prev)}
              >
                <GitCompare className="w-4 h-4" />
                {diffOpen ? translate("audit:hideBaselineDiff") : translate("audit:compareBaseline")}
              </Button>
              <Button
                type="button"
                variant="outline"
                size="sm"
                className="h-10 gap-2 border-border bg-transparent text-foreground hover:bg-surface-hover"
                onClick={() => void handleExportSarif()}
                disabled={exportingSarif}
              >
                <Download className="w-4 h-4" />
                {exportingSarif ? translate("audit:exportingSarif") : translate("audit:exportSarif")}
              </Button>
              <Button
                size="sm"
                className="cyber-btn-primary h-10"
                onClick={() => setExportDialogOpen(true)}
              >
                <Download className="w-4 h-4 mr-2" />
                {translate("common:exportReport")}
              </Button>
            </>
          )}
        </div>
      </div>

      {/* Top KPI Strip */}
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-y-5 lg:gap-y-0 lg:divide-x lg:divide-border/50 border-y border-border/60 py-5 relative z-10">
        <div className="lg:px-6 lg:first:pl-0 lg:last:pr-0">
          <p className="stat-label">{translate("audit:scanProgress")}</p>
          <p className="stat-value mb-2 tabular-nums">{progressPercentage}%</p>
          <Progress value={progressPercentage} className="h-1.5 bg-muted [&>div]:bg-primary" />
        </div>

        <div className="lg:px-6 lg:first:pl-0 lg:last:pr-0">
          <p className="stat-label">{translate("common:issuesFound")}</p>
          <p className="stat-value tabular-nums text-amber-600 dark:text-amber-400">{task.issues_count}</p>
        </div>

        <div className="lg:px-6 lg:first:pl-0 lg:last:pr-0">
          <p className="stat-label">{translate("common:qualityScore")}</p>
          <p className="stat-value tabular-nums text-emerald-600 dark:text-emerald-400">{task.quality_score.toFixed(1)}</p>
        </div>

        <div className="lg:px-6 lg:first:pl-0 lg:last:pr-0">
          <p className="stat-label">{translate("common:linesOfCode")}</p>
          <p className="stat-value tabular-nums text-violet-600 dark:text-violet-400">{task.total_lines.toLocaleString()}</p>
        </div>
      </div>

      {/* Provenance & Usage Telemetry Bar */}
      {(task.commit_sha || task.diff_base || (task.tokens_used ?? 0) > 0 || task.estimated_cost_usd != null || (task.duration_ms ?? 0) > 0) && (
        <div className="relative z-10 flex flex-wrap items-center gap-x-5 gap-y-2 border-b border-border/50 pb-4 text-xs">
          {task.commit_sha && (
            <div className="flex items-center gap-1.5">
              <GitCommitHorizontal className="size-3.5 text-primary" />
              <span className="text-muted-foreground">{translate("audit:commitSha", { defaultValue: "Commit" })}:</span>
              <code title={task.commit_sha} className="font-mono text-foreground">
                {task.commit_sha.slice(0, 8)}
              </code>
            </div>
          )}
          {task.diff_base && (
            <div className="flex items-center gap-1.5">
              <GitBranch className="size-3.5 text-primary" />
              <span className="text-muted-foreground">{translate("audit:diffBase", { defaultValue: "Diff base" })}:</span>
              <span className="font-mono text-primary">
                {task.diff_base}
              </span>
            </div>
          )}
          {(task.tokens_used ?? 0) > 0 && (
            <div className="flex items-center gap-1.5">
              <Coins className="size-3.5 text-primary" />
              <span className="text-muted-foreground">{translate("audit:tokensUsed", { defaultValue: "Tokens" })}:</span>
              <span className="font-mono font-semibold text-foreground tabular-nums">{(task.tokens_used ?? 0).toLocaleString()}</span>
            </div>
          )}
          {task.estimated_cost_usd != null && (
            <div className="flex items-center gap-1.5">
              <span className="text-muted-foreground">{translate("audit:estimatedCost", { defaultValue: "Est. cost" })}:</span>
              <span className="font-mono font-semibold text-foreground tabular-nums">${task.estimated_cost_usd.toFixed(4)}</span>
            </div>
          )}
          {(task.duration_ms ?? 0) > 0 && (
            <div className="flex items-center gap-1.5">
              <Clock className="size-3.5 text-primary" />
              <span className="text-muted-foreground">{translate("audit:duration", { defaultValue: "Duration" })}:</span>
              <span className="font-mono font-semibold text-foreground tabular-nums">{formatDurationMs(task.duration_ms ?? 0)}</span>
            </div>
          )}
        </div>
      )}

      {/* Task Info & Project Info */}
      <div className="grid grid-cols-1 lg:grid-cols-[1.6fr_1fr] gap-8 pb-8 border-b border-border/60 relative z-10">
        <div>
          <h3 className="flex items-center gap-2 text-xs font-semibold uppercase tracking-wider text-muted-foreground mb-4">
            <Shield className="w-3.5 h-3.5 text-primary" />
            {translate("audit:taskInformation")}
          </h3>
          <div className="space-y-4">
            <div className="grid grid-cols-2 gap-4">
              <div>
                <p className="text-xs font-medium text-muted-foreground uppercase mb-1">{translate("audit:taskType")}</p>
                <p className="text-sm font-semibold text-foreground">
                  {task.task_type === 'repository' ? translate("audit:repositoryAuditTask") : translate("common:instantAnalysisTask")}
                </p>
              </div>
              <div>
                <p className="text-xs font-medium text-muted-foreground uppercase mb-1">{translate("audit:targetBranch")}</p>
                <p className="text-sm font-semibold text-foreground flex items-center">
                  <GitBranch className="w-3.5 h-3.5 mr-1.5 text-muted-foreground" />
                  {task.branch_name || translate("common:defaultBranch")}
                </p>
              </div>
              <div>
                <p className="text-xs font-medium text-muted-foreground uppercase mb-1">{translate("common:created")}</p>
                <p className="text-sm font-semibold text-foreground flex items-center tabular-nums">
                  <Calendar className="w-3.5 h-3.5 mr-1.5 text-muted-foreground" />
                  {formatDate(task.created_at)}
                </p>
              </div>
              {task.completed_at && (
                <div>
                  <p className="text-xs font-medium text-muted-foreground uppercase mb-1">{translate("audit:completedAt")}</p>
                  <p className="text-sm font-semibold text-foreground flex items-center tabular-nums">
                    <CheckCircle className="w-3.5 h-3.5 mr-1.5 text-muted-foreground" />
                    {formatDate(task.completed_at)}
                  </p>
                </div>
              )}
            </div>

            {task.exclude_patterns && (() => {
              let patterns: string[] = [];
              try {
                const parsed: unknown = JSON.parse(task.exclude_patterns);
                if (Array.isArray(parsed)) {
                  patterns = parsed.filter((p): p is string => typeof p === "string");
                }
              } catch {
                patterns = [];
              }
              if (patterns.length === 0) return null;
              return (
                <div>
                  <p className="text-xs font-medium text-muted-foreground uppercase mb-1.5">{translate("audit:exclusionPatterns")}</p>
                  <div className="flex flex-wrap gap-x-3 gap-y-1">
                    {patterns.map((pattern) => (
                      <span key={pattern} className="font-mono text-xs text-muted-foreground">
                        {pattern}
                      </span>
                    ))}
                  </div>
                </div>
              );
            })()}

            {task.scan_config && (
              <div>
                <button
                  type="button"
                  onClick={() => setScanConfigExpanded(!scanConfigExpanded)}
                  className="flex items-center gap-1.5 text-xs font-medium text-muted-foreground uppercase mb-2 hover:text-foreground transition-colors"
                >
                  {scanConfigExpanded ? (
                    <ChevronDown className="w-3.5 h-3.5" />
                  ) : (
                    <ChevronRight className="w-3.5 h-3.5" />
                  )}
                  {translate("audit:scanSettings")}
                </button>
                {scanConfigExpanded && (
                  <pre className="cyber-bg-elevated border border-border p-3 rounded text-xs text-emerald-700 dark:text-emerald-400 font-mono overflow-x-auto">
                    {(() => {
                      try {
                        return JSON.stringify(JSON.parse(task.scan_config), null, 2);
                      } catch {
                        return task.scan_config;
                      }
                    })()}
                  </pre>
                )}
              </div>
            )}
          </div>
        </div>

        <div className="lg:border-l lg:border-border/50 lg:pl-8">
          <h3 className="flex items-center gap-2 text-xs font-semibold uppercase tracking-wider text-muted-foreground mb-4">
            <FileText className="w-3.5 h-3.5 text-primary" />
            {translate("common:projectInformation")}
          </h3>
          <div className="space-y-4">
            {task.project ? (
              <>
                <div>
                  <p className="text-xs font-medium text-muted-foreground uppercase mb-1">{translate("audit:projectNameLabel")}</p>
                  <Link to={`/projects/${task.project.id}`} className="text-sm font-semibold text-primary hover:underline">
                    {task.project.name}
                  </Link>
                </div>
                {task.project.description && (
                  <div>
                    <p className="text-xs font-medium text-muted-foreground uppercase mb-1">{translate("common:projectDescription")}</p>
                    <p className="text-sm text-foreground">{task.project.description}</p>
                  </div>
                )}
                <div>
                  <p className="text-xs font-medium text-muted-foreground uppercase mb-1">{translate("common:projectType")}</p>
                  <p className="text-sm font-semibold text-foreground">{getSourceTypeLabel(task.project.source_type)}</p>
                </div>
                {isRepositoryProject(task.project) && (
                  <div>
                    <p className="text-xs font-medium text-muted-foreground uppercase mb-1">{translate("common:repositoryPlatform")}</p>
                    <p className="text-sm font-semibold text-foreground">{getRepositoryPlatformLabel(task.project.repository_type)}</p>
                  </div>
                )}
                {task.project.programming_languages && (() => {
                  let languages: string[] = [];
                  try {
                    const parsed: unknown = JSON.parse(task.project.programming_languages);
                    if (Array.isArray(parsed)) {
                      languages = parsed.filter((l): l is string => typeof l === "string");
                    }
                  } catch {
                    languages = [];
                  }
                  if (languages.length === 0) return null;
                  return (
                    <div>
                      <p className="text-xs font-medium text-muted-foreground uppercase mb-1.5">{translate("common:programmingLanguage")}</p>
                      <div className="flex flex-wrap gap-x-3 gap-y-1">
                        {languages.map((lang) => (
                          <span key={lang} className="text-xs font-medium text-primary">
                            {lang}
                          </span>
                        ))}
                      </div>
                    </div>
                  );
                })()}
              </>
            ) : (
              <p className="text-sm text-muted-foreground">{translate("audit:projectDetailsUnavailable")}</p>
            )}
          </div>
        </div>
      </div>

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
            <h3 className="text-sm font-semibold uppercase tracking-wider text-foreground">{translate("audit:issuesHeading")}{issues.length})</h3>
          </div>
          <IssuesList
            taskId={task.id}
            projectId={task.project_id}
            canVerify={canTriage || canScan}
            issues={issues}
            onStatusChange={canTriage ? handleIssueStatusChange : undefined}
          />
        </section>
      )}

      {/* Export Report Dialog */}
      {task && (
        <ExportReportDialog
          open={exportDialogOpen}
          onOpenChange={setExportDialogOpen}
          task={task}
          issues={issues}
        />
      )}
    </div>
  );
}
