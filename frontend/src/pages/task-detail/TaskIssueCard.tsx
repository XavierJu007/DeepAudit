import {
  AlertTriangle,
  Code,
  FileText,
  Info,
  Shield,
  ShieldAlert,
  Zap,
} from "lucide-react";
import { useTranslation } from "react-i18next";
import { AnchoredCodeBlock } from "@/components/audit/AnchoredCodeBlock";
import { FindingReviewTimeline } from "@/components/audit/FindingReviewTimeline";
import { FixDiffBlock } from "@/components/audit/FixDiffBlock";
import { IssueStatusMenu, issueStatusLabel } from "@/components/audit/IssueStatusMenu";
import { uiLocale } from "@/i18n";
import type { ReviewSubmitOptions } from "@/shared/api/researchWorkbench";
import { api } from "@/shared/config/database";
import type { AuditIssue } from "@/shared/types";
import { parseAiExplain } from "@/shared/utils/parseAiExplain";
import { AuditGroundingPill } from "./TaskStatusBadge";
import { TASK_ISSUE_STATUSES } from "./constants";

export interface TaskIssueCardProps {
  taskId: string;
  projectId?: string;
  canVerify?: boolean;
  issue: AuditIssue;
  onStatusChange?: (
    issue: AuditIssue,
    newStatus: AuditIssue["status"],
    note?: string,
    options?: ReviewSubmitOptions,
  ) => Promise<void> | void;
}

const SEVERITY_HEADER_TEXT: Record<string, string> = {
  critical: "text-rose-700 dark:text-rose-400",
  high: "text-orange-700 dark:text-orange-400",
  medium: "text-amber-700 dark:text-amber-400",
};

const SEVERITY_INDICATORS: Record<string, { dot: string; text: string; labelKey: string }> = {
  critical: { dot: "bg-severity-critical", text: "text-severity-critical", labelKey: "common:critical" },
  high: { dot: "bg-severity-high", text: "text-severity-high", labelKey: "common:high" },
  medium: { dot: "bg-severity-medium", text: "text-severity-medium", labelKey: "common:medium" },
};

function renderTypeIcon(type: string) {
  switch (type) {
    case "security":
      return <Shield className="w-4 h-4" />;
    case "bug":
      return <AlertTriangle className="w-4 h-4" />;
    case "performance":
      return <Zap className="w-4 h-4" />;
    case "style":
      return <Code className="w-4 h-4" />;
    case "maintainability":
      return <FileText className="w-4 h-4" />;
    default:
      return <Info className="w-4 h-4" />;
  }
}

function IssueAiExplanation({ aiExplanation }: { aiExplanation: string }) {
  const { t: translate } = useTranslation();
  const parsedExplanation = parseAiExplain(aiExplanation);

  if (typeof parsedExplanation === "string") {
    return (
      <div className="border-l-2 border-violet-500/60 pl-4 py-1">
        <div className="flex items-center gap-1.5 mb-1.5">
          <Zap className="w-3.5 h-3.5 text-violet-600 dark:text-violet-400" />
          <span className="font-semibold text-violet-700 dark:text-violet-300 text-xs uppercase tracking-wide">
            {translate("audit:aiExplanation")}
          </span>
        </div>
        <p className="text-foreground text-xs leading-relaxed">{parsedExplanation}</p>
      </div>
    );
  }

  return (
    <div className="border-l-2 border-violet-500/60 pl-4 py-1">
      <div className="flex items-center gap-1.5 mb-2">
        <Zap className="w-3.5 h-3.5 text-violet-600 dark:text-violet-400" />
        <span className="font-semibold text-violet-700 dark:text-violet-300 text-xs uppercase tracking-wide">
          {translate("audit:aiExplanation")}
        </span>
      </div>

      <div className="space-y-2 text-xs leading-relaxed">
        {parsedExplanation.what && (
          <div>
            <span className="font-semibold text-rose-600 dark:text-rose-400 uppercase">
              {translate("audit:issue")}
            </span>
            <span className="text-foreground ml-1.5">{parsedExplanation.what}</span>
          </div>
        )}

        {parsedExplanation.why && (
          <div>
            <span className="font-semibold text-amber-600 dark:text-amber-400 uppercase">
              {translate("audit:cause")}
            </span>
            <span className="text-foreground ml-1.5">{parsedExplanation.why}</span>
          </div>
        )}

        {parsedExplanation.how && (
          <div>
            <span className="font-semibold text-emerald-600 dark:text-emerald-400 uppercase">
              {translate("audit:solution")}
            </span>
            <span className="text-foreground ml-1.5">{parsedExplanation.how}</span>
          </div>
        )}

        {parsedExplanation.learn_more && (
          <div>
            <span className="font-semibold text-sky-600 dark:text-sky-400 uppercase">
              {translate("audit:link")}
            </span>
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
}

/** Render a single audit issue row with triage actions, evidence, code anchor, and AI explanation. */
export function TaskIssueCard({
  taskId,
  projectId,
  canVerify,
  issue,
  onStatusChange,
}: TaskIssueCardProps) {
  const { t: translate } = useTranslation();

  const headerSeverityClass =
    SEVERITY_HEADER_TEXT[issue.severity] ?? "text-sky-700 dark:text-sky-400";
  const sev = SEVERITY_INDICATORS[issue.severity] ?? {
    dot: "bg-severity-low",
    text: "text-severity-low",
    labelKey: "common:low",
  };

  return (
    <div className="py-6 first:pt-2 transition-colors group">
      <div className="flex items-start justify-between gap-4 mb-3">
        <div className="flex items-start gap-2.5 min-w-0">
          <span className={`mt-1 shrink-0 ${headerSeverityClass}`}>
            {renderTypeIcon(issue.issue_type)}
          </span>
          <div className="flex-1 min-w-0">
            <h4 className="font-semibold text-base text-foreground mb-1 group-hover:text-primary transition-colors">
              {issue.title || issue.message}
            </h4>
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
                    {issue.line_end && issue.line_end > issue.line_number
                      ? `-${issue.line_end}`
                      : ""}
                  </span>
                  {issue.column_number && (
                    <span>
                      {translate("common:uiCol")} {issue.column_number}
                    </span>
                  )}
                </span>
              )}
            </div>
          </div>
        </div>
        <div className="flex flex-wrap items-center justify-end gap-2 shrink-0">
          {!(issue.code_context || issue.code_snippet) && (
            <AuditGroundingPill status={issue.grounding_status} />
          )}
          {onStatusChange ? (
            <IssueStatusMenu
              status={issue.status}
              options={TASK_ISSUE_STATUSES}
              onChange={(value) => onStatusChange(issue, value)}
            />
          ) : (
            <span className="inline-flex items-center text-xs font-medium text-muted-foreground">
              {issueStatusLabel(issue.status)}
            </span>
          )}
          <span
            className={`inline-flex items-center gap-1.5 text-xs font-semibold uppercase tracking-wide ${sev.text}`}
          >
            <span aria-hidden="true" className={`h-1.5 w-1.5 rounded-full ${sev.dot}`} />
            {translate(sev.labelKey)}
          </span>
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
              {translate("audit:historicalFpBanner", {
                defaultValue: "Historical FP · Needs re-confirmation",
              })}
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
            <p className="mt-1 whitespace-pre-wrap text-foreground/90">
              {issue.historical_review.note}
            </p>
          )}
          {issue.historical_review.code_changed && (
            <p className="mt-1 font-medium text-amber-700 dark:text-amber-300">
              {translate("audit:historicalFpCodeChanged", {
                defaultValue: "Code changed since the previous review.",
              })}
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
          <p className="text-foreground text-sm leading-relaxed">{issue.description}</p>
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
              <li key={idx}>{entry}</li>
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

        {issue.ai_explanation && <IssueAiExplanation aiExplanation={issue.ai_explanation} />}
      </div>
    </div>
  );
}
