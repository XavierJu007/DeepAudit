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
  Shield,
  ShieldAlert,
  Bug,
  TrendingUp,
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

function IssuesList({ taskId, issues, onStatusChange }: {
  taskId: string;
  issues: AuditIssue[];
  onStatusChange?: (issue: AuditIssue, newStatus: AuditIssue["status"], note?: string) => Promise<void> | void;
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
    <div key={issue.id || index} className="cyber-card p-4 hover:border-border transition-all group">
      <div className="flex items-start justify-between mb-3">
        <div className="flex items-start space-x-3">
          <div className={`w-10 h-10 rounded-lg flex items-center justify-center ${issue.severity === 'critical' ? 'bg-rose-500/20 text-rose-700 dark:text-rose-400' :
              issue.severity === 'high' ? 'bg-orange-500/20 text-orange-700 dark:text-orange-400' :
                issue.severity === 'medium' ? 'bg-amber-500/20 text-amber-700 dark:text-amber-400' :
                  'bg-sky-500/20 text-sky-700 dark:text-sky-400'
            }`}>
            {getTypeIcon(issue.issue_type)}
          </div>
          <div className="flex-1">
            <h4 className="font-bold text-base text-foreground mb-1 group-hover:text-primary transition-colors uppercase">{issue.title || issue.message}</h4>
            <div className="flex items-center space-x-1 text-xs text-muted-foreground font-mono">
              <FileText className="w-3 h-3" />
              <span className="text-xs font-mono text-muted-foreground">{issue.file_path}</span>
            </div>
            {issue.line_number && (
              <div className="flex items-center space-x-1 text-xs text-muted-foreground mt-1 font-mono">
                <span className="text-primary">&gt;</span>
                <span>
                  {translate("common:uiLine")} {issue.line_number}
                  {issue.line_end && issue.line_end > issue.line_number ? `-${issue.line_end}` : ""}
                </span>
                {issue.column_number && <span>{translate("common:uiCol")} {issue.column_number}</span>}
              </div>
            )}
          </div>
        </div>
        <div className="flex flex-wrap items-center justify-end gap-2">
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

      {issue.description && (
        <div className="bg-muted border border-border p-3 mb-3 rounded font-mono">
          <div className="flex items-center mb-1 border-b border-border pb-1">
            <Info className="w-3 h-3 text-muted-foreground mr-1" />
            <span className="font-bold text-muted-foreground text-xs uppercase">{translate("audit:issueDetails")}</span>
          </div>
          <p className="text-foreground text-xs leading-relaxed mt-1">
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
            defaultExpanded
          />
        )}

        <FindingReviewTimeline
          currentStatus={issue.status}
          statusOptions={TASK_ISSUE_STATUSES}
          onSubmitReview={async (toStatus, note) => {
            if (!onStatusChange) return;
            await onStatusChange(issue, toStatus as AuditIssue["status"], note);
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
              <div className="bg-violet-500/10 border border-violet-500/30 p-3 rounded">
                <div className="flex items-center mb-2 border-b border-violet-500/20 pb-1">
                  <div className="w-5 h-5 bg-violet-500/20 border border-violet-500/40 rounded flex items-center justify-center mr-2">
                    <Zap className="w-3 h-3 text-violet-600 dark:text-violet-400" />
                  </div>
                  <span className="font-bold text-violet-700 dark:text-violet-300 text-sm uppercase">{translate("audit:aiExplanation")}</span>
                </div>

                <div className="space-y-2 text-xs font-mono">
                  {parsedExplanation.what && (
                    <div className="border-l-2 border-rose-500 pl-2">
                      <span className="font-bold text-rose-600 dark:text-rose-400 uppercase">{translate("audit:issue")}</span>
                      <span className="text-foreground ml-1">{parsedExplanation.what}</span>
                    </div>
                  )}

                  {parsedExplanation.why && (
                    <div className="border-l-2 border-amber-500 pl-2">
                      <span className="font-bold text-amber-600 dark:text-amber-400 uppercase">{translate("audit:cause")}</span>
                      <span className="text-foreground ml-1">{parsedExplanation.why}</span>
                    </div>
                  )}

                  {parsedExplanation.how && (
                    <div className="border-l-2 border-emerald-500 pl-2">
                      <span className="font-bold text-emerald-600 dark:text-emerald-400 uppercase">{translate("audit:solution")}</span>
                      <span className="text-foreground ml-1">{parsedExplanation.how}</span>
                    </div>
                  )}

                  {parsedExplanation.learn_more && (
                    <div className="border-l-2 border-sky-500 pl-2">
                      <span className="font-bold text-sky-600 dark:text-sky-400 uppercase">{translate("audit:link")}</span>
                      <a
                        href={parsedExplanation.learn_more}
                        target="_blank"
                        rel="noopener noreferrer"
                        className="text-sky-600 dark:text-sky-400 hover:text-sky-500 dark:hover:text-sky-300 hover:underline ml-1 font-bold"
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
              <div className="bg-violet-500/10 border border-violet-500/30 p-3 rounded">
                <div className="flex items-center mb-2 border-b border-violet-500/20 pb-1">
                  <Zap className="w-4 h-4 text-violet-600 dark:text-violet-400 mr-2" />
                  <span className="font-bold text-violet-700 dark:text-violet-300 text-sm uppercase">{translate("audit:aiExplanation")}</span>
                </div>
                <p className="text-foreground text-xs leading-relaxed font-mono">{parsedExplanation}</p>
              </div>
            );
          }
        })()}
      </div>
    </div>
  );

  if (issues.length === 0) {
    return (
      <div className="cyber-card p-16 text-center border-dashed">
        <CheckCircle className="w-16 h-16 text-emerald-600 dark:text-emerald-400 mx-auto mb-4" />
        <h3 className="text-xl font-bold text-emerald-700 dark:text-emerald-300 mb-2 uppercase">{translate("audit:excellentCodeQuality")}</h3>
        <p className="text-emerald-600 dark:text-emerald-400/80 mb-4 font-mono">{translate("audit:noIssuesFound")}</p>
        <div className="bg-emerald-500/10 border border-emerald-500/30 p-4 max-w-md mx-auto rounded">
          <p className="text-emerald-700 dark:text-emerald-300/80 text-sm font-mono">
            {translate("audit:theCodePassedAllQualityChecksIncludingSecurityPerformance")}
          </p>
        </div>
      </div>
    );
  }

  const activeTab = tabs.find(tab => tab.severity === severity);
  const visibleIssues = activeTab?.issues ?? matchingIssues;
  const emptyState = activeTab && listFilterCount === 0 ? (
    <div className="cyber-card p-12 text-center border-dashed">
      <CheckCircle className="w-16 h-16 text-emerald-600 dark:text-emerald-400 mx-auto mb-4" />
      <h3 className="text-lg font-bold text-foreground uppercase mb-2">{translate(activeTab.emptyTitle)}</h3>
      <p className="text-muted-foreground font-mono">{translate(activeTab.emptyDetail)}</p>
    </div>
  ) : (
    <p className="cyber-card border-dashed p-6 text-center text-sm text-muted-foreground">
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
        <TabsContent key={value} value={value} className="space-y-4 mt-6">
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
  const { canCancel, canTriage } = useTaskPermissions(task?.id === id ? task : null, user);
  const [issues, setIssues] = useState<AuditIssue[]>([]);
  const [loading, setLoading] = useState(true);
  const [exportDialogOpen, setExportDialogOpen] = useState(false);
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

  const handleIssueStatusChange = async (issue: AuditIssue, newStatus: AuditIssue["status"], note?: string) => {
    if (!id || !canTriage) return;
    try {
      await api.updateAuditIssue(id, issue.id, note ? { status: newStatus, note } : { status: newStatus });
      toast.success(translate("common:statusUpdated"));
      const issuesData = await api.getAuditIssues(id);
      setIssues(issuesData);
    } catch (error) {
      console.error("Failed to update issue status:", error);
      toast.error(translate("common:couldNotUpdateStatus"));
      if (note !== undefined) throw error;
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
        <div className="cyber-card p-16 text-center">
          <AlertTriangle className="w-16 h-16 text-rose-700 dark:text-rose-400 mx-auto mb-4" />
          <h3 className="text-xl font-bold text-foreground uppercase mb-2">{translate("audit:taskNotFound")}</h3>
          <p className="text-muted-foreground font-mono">{translate("audit:checkTheTaskId")}</p>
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
            <Button
              size="sm"
              className="cyber-btn-primary h-10"
              onClick={() => setExportDialogOpen(true)}
            >
              <Download className="w-4 h-4 mr-2" />
              {translate("common:exportReport")}
            </Button>
          )}
        </div>
      </div>

      {/* Stats Cards */}
      <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-4 relative z-10">
        <div className="cyber-card p-4">
          <div className="flex items-center justify-between">
            <div className="w-full">
              <p className="stat-label">{translate("audit:scanProgress")}</p>
              <p className="stat-value mb-2">{progressPercentage}%</p>
              <Progress value={progressPercentage} className="h-2 bg-muted [&>div]:bg-primary" />
            </div>
            <div className="stat-icon text-primary ml-4">
              <Activity className="w-6 h-6" />
            </div>
          </div>
        </div>

        <div className="cyber-card p-4">
          <div className="flex items-center justify-between">
            <div>
              <p className="stat-label">{translate("common:issuesFound")}</p>
              <p className="stat-value text-amber-600 dark:text-amber-400">{task.issues_count}</p>
            </div>
            <div className="stat-icon text-amber-600 dark:text-amber-400">
              <Bug className="w-6 h-6" />
            </div>
          </div>
        </div>

        <div className="cyber-card p-4">
          <div className="flex items-center justify-between">
            <div>
              <p className="stat-label">{translate("common:qualityScore")}</p>
              <p className="stat-value text-emerald-600 dark:text-emerald-400">{task.quality_score.toFixed(1)}</p>
            </div>
            <div className="stat-icon text-emerald-600 dark:text-emerald-400">
              <TrendingUp className="w-6 h-6" />
            </div>
          </div>
        </div>

        <div className="cyber-card p-4">
          <div className="flex items-center justify-between">
            <div>
              <p className="stat-label">{translate("common:linesOfCode")}</p>
              <p className="stat-value text-violet-600 dark:text-violet-400">{task.total_lines.toLocaleString()}</p>
            </div>
            <div className="stat-icon text-violet-600 dark:text-violet-400">
              <FileText className="w-6 h-6" />
            </div>
          </div>
        </div>
      </div>

      {/* Provenance & Usage Telemetry Bar */}
      {(task.commit_sha || task.diff_base || (task.tokens_used ?? 0) > 0 || task.estimated_cost_usd != null || (task.duration_ms ?? 0) > 0) && (
        <div className="cyber-card relative z-10 flex flex-wrap items-center gap-x-5 gap-y-2 px-4 py-2.5 text-xs">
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

      {/* Task Info */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6 relative z-10">
        <div className="lg:col-span-2">
          <div className="cyber-card p-0">
            <div className="cyber-card-header">
              <Shield className="w-5 h-5 text-primary" />
              <h3 className="text-lg font-bold uppercase tracking-wider text-foreground">{translate("audit:taskInformation")}</h3>
            </div>
            <div className="p-6 space-y-4">
              <div className="grid grid-cols-2 gap-4">
                <div>
                  <p className="text-xs font-bold text-muted-foreground uppercase mb-1">{translate("audit:taskType")}</p>
                  <p className="text-base font-bold text-foreground">
                    {task.task_type === 'repository' ? translate("audit:repositoryAuditTask") : translate("common:instantAnalysisTask")}
                  </p>
                </div>
                <div>
                  <p className="text-xs font-bold text-muted-foreground uppercase mb-1">{translate("audit:targetBranch")}</p>
                  <p className="text-base font-bold text-foreground flex items-center">
                    <GitBranch className="w-4 h-4 mr-1" />
                    {task.branch_name || translate("common:defaultBranch")}
                  </p>
                </div>
                <div>
                  <p className="text-xs font-bold text-muted-foreground uppercase mb-1">{translate("common:created")}</p>
                  <p className="text-base font-bold text-foreground flex items-center">
                    <Calendar className="w-4 h-4 mr-1" />
                    {formatDate(task.created_at)}
                  </p>
                </div>
                {task.completed_at && (
                  <div>
                    <p className="text-xs font-bold text-muted-foreground uppercase mb-1">{translate("audit:completedAt")}</p>
                    <p className="text-base font-bold text-foreground flex items-center">
                      <CheckCircle className="w-4 h-4 mr-1" />
                      {formatDate(task.completed_at)}
                    </p>
                  </div>
                )}
              </div>

              {task.exclude_patterns && (
                <div>
                  <p className="text-xs font-bold text-muted-foreground uppercase mb-2">{translate("audit:exclusionPatterns")}</p>
                  <div className="flex flex-wrap gap-x-3 gap-y-1">
                    {JSON.parse(task.exclude_patterns).map((pattern: string) => (
                      <span key={pattern} className="font-mono text-xs text-muted-foreground">
                        {pattern}
                      </span>
                    ))}
                  </div>
                </div>
              )}

              {task.scan_config && (
                <div>
                  <button
                    type="button"
                    onClick={() => setScanConfigExpanded(!scanConfigExpanded)}
                    className="flex items-center gap-2 text-xs font-bold text-muted-foreground uppercase mb-2 hover:text-foreground transition-colors"
                  >
                    {scanConfigExpanded ? (
                      <ChevronDown className="w-4 h-4" />
                    ) : (
                      <ChevronRight className="w-4 h-4" />
                    )}
                    {translate("audit:scanSettings")}
                  </button>
                  {scanConfigExpanded && (
                    <div className="cyber-bg-elevated border border-border p-3 rounded">
                      <pre className="text-xs text-emerald-700 dark:text-emerald-400 font-mono overflow-x-auto">
                        {JSON.stringify(JSON.parse(task.scan_config), null, 2)}
                      </pre>
                    </div>
                  )}
                </div>
              )}
            </div>
          </div>
        </div>

        <div>
          <div className="cyber-card p-0">
            <div className="cyber-card-header">
              <FileText className="w-5 h-5 text-primary" />
              <h3 className="text-lg font-bold uppercase tracking-wider text-foreground">{translate("common:projectInformation")}</h3>
            </div>
            <div className="p-6 space-y-4">
              {task.project ? (
                <>
                  <div>
                    <p className="text-xs font-bold text-muted-foreground uppercase mb-1">{translate("audit:projectNameLabel")}</p>
                    <Link to={`/projects/${task.project.id}`} className="text-base font-bold text-primary hover:underline">
                      {task.project.name}
                    </Link>
                  </div>
                  {task.project.description && (
                    <div>
                      <p className="text-xs font-bold text-muted-foreground uppercase mb-1">{translate("common:projectDescription")}</p>
                      <p className="text-sm text-foreground">{task.project.description}</p>
                    </div>
                  )}
                  <div>
                    <p className="text-xs font-bold text-muted-foreground uppercase mb-1">{translate("common:projectType")}</p>
                    <p className="text-base font-bold text-foreground">{getSourceTypeLabel(task.project.source_type)}</p>
                  </div>
                  {isRepositoryProject(task.project) && (
                    <div>
                      <p className="text-xs font-bold text-muted-foreground uppercase mb-1">{translate("common:repositoryPlatform")}</p>
                      <p className="text-base font-bold text-foreground">{getRepositoryPlatformLabel(task.project.repository_type)}</p>
                    </div>
                  )}
                  {task.project.programming_languages && (
                    <div>
                      <p className="text-xs font-bold text-muted-foreground uppercase mb-2">{translate("common:programmingLanguage")}</p>
                      <div className="flex flex-wrap gap-x-3 gap-y-1">
                        {JSON.parse(task.project.programming_languages).map((lang: string) => (
                          <span key={lang} className="text-xs font-medium text-primary">
                            {lang}
                          </span>
                        ))}
                      </div>
                    </div>
                  )}
                </>
              ) : (
                <p className="text-muted-foreground font-bold">{translate("audit:projectDetailsUnavailable")}</p>
              )}
            </div>
          </div>
        </div>
      </div>

      {/* Issues List */}
      {issues.length > 0 && (
        <div className="cyber-card p-0 relative z-10">
          <div className="cyber-card-header">
            <Bug className="w-5 h-5 text-amber-600 dark:text-amber-400" />
            <h3 className="text-lg font-bold uppercase tracking-wider text-foreground">{translate("audit:issuesHeading")}{issues.length})</h3>
          </div>
          <div className="p-6">
            <IssuesList taskId={task.id} issues={issues} onStatusChange={canTriage ? handleIssueStatusChange : undefined} />
          </div>
        </div>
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
