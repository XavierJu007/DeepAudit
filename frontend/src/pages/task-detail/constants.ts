import { AUDIT_ISSUE_STATUSES, ISSUE_TYPES } from "@/shared/constants";

export const ZOMBIE_TIMEOUT_MS = 180_000;

export const TASK_ISSUE_STATUSES = [
  ...AUDIT_ISSUE_STATUSES,
  "needs_review",
  "accepted_risk",
  "closed",
] as const;

export const ISSUE_TYPE_LABELS: Record<string, string> = {
  [ISSUE_TYPES.SECURITY]: "audit:security",
  [ISSUE_TYPES.BUG]: "dashboard:potentialBugs",
  [ISSUE_TYPES.PERFORMANCE]: "common:performance",
  [ISSUE_TYPES.STYLE]: "common:codeStyle",
  [ISSUE_TYPES.MAINTAINABILITY]: "common:maintainability",
};

export const SEVERITY_TABS = [
  {
    severity: "critical",
    activeClass:
      "data-[state=active]:border-rose-500 data-[state=active]:text-rose-700 dark:data-[state=active]:text-rose-400",
    emptyTitle: "audit:noCriticalIssuesFound",
    emptyDetail: "audit:theCodePassedCriticalSeverityChecks",
  },
  {
    severity: "high",
    activeClass:
      "data-[state=active]:border-orange-500 data-[state=active]:text-orange-700 dark:data-[state=active]:text-orange-400",
    emptyTitle: "audit:noHighPriorityIssuesFound",
    emptyDetail: "audit:theCodePassedHighPriorityChecks",
  },
  {
    severity: "medium",
    activeClass:
      "data-[state=active]:border-amber-500 data-[state=active]:text-amber-700 dark:data-[state=active]:text-amber-400",
    emptyTitle: "audit:noMediumPriorityIssuesFound",
    emptyDetail: "audit:theCodePassedMediumPriorityChecks",
  },
  {
    severity: "low",
    activeClass:
      "data-[state=active]:border-sky-500 data-[state=active]:text-sky-700 dark:data-[state=active]:text-sky-400",
    emptyTitle: "audit:noLowPriorityIssuesFound",
    emptyDetail: "audit:theCodePassedLowPriorityChecks",
  },
] as const;
