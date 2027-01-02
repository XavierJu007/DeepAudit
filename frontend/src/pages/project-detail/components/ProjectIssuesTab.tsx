import { useTranslation } from "react-i18next";
import { Link } from "react-router-dom";
import { AlertTriangle, CheckCircle, FileText } from "lucide-react";

import { IssueStatusMenu, issueStatusLabel } from "@/components/audit/IssueStatusMenu";
import { Button } from "@/components/ui/button";
import { AUDIT_ISSUE_STATUSES } from "@/shared/constants";
import type { IssuesSummary, LatestProblem } from "@/shared/types";

const agentStatusOptions = ["fixed", "wont_fix", "false_positive", "new"] as const;

const severityIndicator = (severity: string) => {
  switch (severity) {
    case "critical":
      return { text: "text-rose-700 dark:text-rose-400", dot: "bg-rose-500" };
    case "high":
      return { text: "text-orange-700 dark:text-orange-400", dot: "bg-orange-500" };
    case "medium":
      return { text: "text-amber-700 dark:text-amber-400", dot: "bg-amber-500" };
    default:
      return { text: "text-sky-700 dark:text-sky-400", dot: "bg-sky-500" };
  }
};

export function ProjectIssuesTab(props: {
  hasAnyTasks: boolean;
  issuesSummary: IssuesSummary;
  loading: boolean;
  failedTasksCount?: number;
  latestProblems: LatestProblem[];
  formatDate: (dateString: string) => string;
  onStatusChange?: (problem: LatestProblem, newStatus: string) => void;
}) {
  const { t: translate } = useTranslation();
  const { hasAnyTasks, issuesSummary, loading, failedTasksCount = 0, latestProblems, formatDate, onStatusChange } = props;

  return (
    <>
      <div className="flex flex-wrap items-center justify-between gap-2 pb-3 border-b border-border/60">
        <div className="flex items-center gap-2">
          <AlertTriangle className="w-4 h-4 text-amber-600 dark:text-amber-400 shrink-0" />
          <h3 className="text-sm font-semibold tracking-tight text-foreground">{translate("projects:latestFindings")}</h3>
        </div>
        {hasAnyTasks && (
          <p className="text-xs text-muted-foreground font-mono tabular-nums">
            {translate("projects:auditSummary", { audits: issuesSummary.completedAuditTasksCount, agents: issuesSummary.completedAgentTasksCount })}
            {issuesSummary.isLimited ? translate("projects:showingTheLatestOfEach", { maxTasks: issuesSummary.maxTasks }) : ""}
            {translate("projects:findingTotal", { count: latestProblems.length })}
          </p>
        )}
      </div>

      {!loading && failedTasksCount > 0 && (
        <div
          role="alert"
          className="border-l-2 border-amber-500/70 bg-amber-500/10 px-4 py-3 text-xs text-amber-800 dark:text-amber-300 flex items-center gap-2"
        >
          <AlertTriangle className="w-4 h-4 shrink-0" />
          <span>
            {translate("projects:partialIssuesLoadWarning", {
              count: failedTasksCount,
              defaultValue: "Failed to load issues from {{count}} task(s). Results may be incomplete.",
            })}
          </span>
        </div>
      )}

      {loading ? (
        <div className="text-center py-12">
          <div className="loading-spinner mx-auto mb-4"></div>
          <p className="text-muted-foreground font-mono text-sm">{translate("projects:loadingIssues")}</p>
        </div>
      ) : latestProblems.length > 0 ? (
        <div className="divide-y divide-border/60">
          {latestProblems.map((issue, index) => {
            const sev = severityIndicator(issue.severity);
            return (
              <div key={index} className="py-5 first:pt-2 -mx-2 px-2 rounded-md hover:bg-surface-hover/25 transition-colors">
                <div className="flex flex-wrap items-start justify-between gap-3">
                  <div className="flex items-start gap-2.5 min-w-0 flex-1">
                    <AlertTriangle className={`w-4 h-4 mt-0.5 shrink-0 ${sev.text}`} />
                    <div className="min-w-0">
                      <h4 className="font-semibold text-sm text-foreground mb-1 break-words">{issue.title}</h4>
                      <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-xs text-muted-foreground font-mono">
                        <span className="break-all">
                          {issue.file_path || translate("projects:unknownFile")}
                          {issue.line_number != null
                            ? issue.line_end != null && issue.line_end !== issue.line_number
                              ? `:${issue.line_number}-${issue.line_end}`
                              : `:${issue.line_number}`
                            : ""}
                        </span>
                        <span>{issue.category || "-"}</span>
                        {issue.task_created_at && (
                          <span className="tabular-nums">
                            {issue.kind === "agent" ? "Agent" : "Audit"} {issue.task_id?.slice(0, 8)} /{" "}
                            {formatDate(issue.task_created_at)}
                          </span>
                        )}
                      </div>
                    </div>
                  </div>
                  <div className="flex flex-wrap items-center gap-3 shrink-0">
                    <span className={`inline-flex items-center gap-1.5 text-xs font-medium uppercase whitespace-nowrap ${sev.text}`}>
                      <span aria-hidden="true" className={`h-1.5 w-1.5 shrink-0 rounded-full ${sev.dot}`} />
                      {issue.severity === "critical" ? translate("common:critical") : issue.severity === "high" ? translate("common:high") : issue.severity === "medium" ? translate("common:medium") : translate("common:low")}
                    </span>
                    {onStatusChange ? (
                      <IssueStatusMenu status={issue.status}
                        options={issue.kind === "audit" ? AUDIT_ISSUE_STATUSES : agentStatusOptions}
                        onChange={status => onStatusChange(issue, status)} />
                    ) : <span className="text-xs font-medium text-muted-foreground whitespace-nowrap">{issueStatusLabel(issue.status)}</span>}
                    <Link to={issue.kind === "agent" ? `/agent-audit/${issue.task_id}` : `/tasks/${issue.task_id}`}>
                      <Button variant="outline" size="sm" className="cyber-btn-outline h-8">
                        <FileText className="w-3.5 h-3.5 mr-1.5" />
                        {translate("projects:viewTask")}
                      </Button>
                    </Link>
                  </div>
                </div>
                {issue.description && (
                  <p className="mt-2.5 pl-6 text-xs leading-relaxed text-muted-foreground font-mono">{issue.description}</p>
                )}
              </div>
            );
          })}
        </div>
      ) : failedTasksCount > 0 ? (
        <div className="py-12 text-center">
          <AlertTriangle className="w-10 h-10 text-amber-600 dark:text-amber-400 mx-auto mb-3" />
          <p className="text-sm text-muted-foreground font-mono">{translate("projects:couldNotLoadIssues")}</p>
        </div>
      ) : (
        <div className="py-16 text-center">
          <CheckCircle className="w-12 h-12 text-emerald-600 dark:text-emerald-500 mx-auto mb-3" />
          <h3 className="text-base font-semibold text-foreground mb-1">{translate("common:noIssuesFound")}</h3>
          <p className="text-sm text-muted-foreground font-mono">{translate("projects:noIssuesFoundInTheLatestAuditOrNo")}</p>
        </div>
      )}
    </>
  );
}
