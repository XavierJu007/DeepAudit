import { CheckCircle } from "lucide-react";
import { useMemo, useState } from "react";
import { useTranslation } from "react-i18next";
import { issueStatusLabel } from "@/components/audit/IssueStatusMenu";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import type { ReviewSubmitOptions } from "@/shared/api/researchWorkbench";
import type { AuditIssue } from "@/shared/types";
import { TaskIssueCard } from "./TaskIssueCard";
import { ISSUE_TYPE_LABELS, SEVERITY_TABS, TASK_ISSUE_STATUSES } from "./constants";

export interface TaskIssuesListProps {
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
}

/** Render filterable, severity-tabbed audit issues for a task. */
export function TaskIssuesList({
  taskId,
  projectId,
  canVerify,
  issues,
  onStatusChange,
}: TaskIssuesListProps) {
  const { t: translate } = useTranslation();
  const [search, setSearch] = useState("");
  const [issueType, setIssueType] = useState("all");
  const [status, setStatus] = useState("all");
  const [severity, setSeverity] = useState("all");

  const keyword = search.trim().toLowerCase();
  const matchingIssues = useMemo(
    () =>
      issues.filter(
        (issue) =>
          (issueType === "all" || issue.issue_type === issueType) &&
          (status === "all" || issue.status === status) &&
          (!keyword ||
            [issue.title, issue.file_path, issue.description, issue.code_snippet, issue.message].some(
              (field) => field?.toLowerCase().includes(keyword),
            )),
      ),
    [issues, issueType, status, keyword],
  );

  const tabs = useMemo(
    () =>
      SEVERITY_TABS.map((tab) => ({
        ...tab,
        issues: matchingIssues.filter((issue) => issue.severity === tab.severity),
      })),
    [matchingIssues],
  );

  const listFilterCount = [Boolean(keyword), issueType !== "all", status !== "all"].filter(
    Boolean,
  ).length;
  const activeFilterCount = listFilterCount + Number(severity !== "all");

  function clearFilters() {
    setSearch("");
    setIssueType("all");
    setStatus("all");
    setSeverity("all");
  }

  if (issues.length === 0) {
    return (
      <div className="py-12 text-center">
        <CheckCircle className="w-12 h-12 text-emerald-600 dark:text-emerald-400 mx-auto mb-4" />
        <h3 className="text-lg font-semibold text-emerald-700 dark:text-emerald-300 mb-2">
          {translate("audit:excellentCodeQuality")}
        </h3>
        <p className="text-emerald-600 dark:text-emerald-400/80 mb-2 text-sm">
          {translate("audit:noIssuesFound")}
        </p>
        <p className="text-muted-foreground text-sm max-w-md mx-auto">
          {translate("audit:theCodePassedAllQualityChecksIncludingSecurityPerformance")}
        </p>
      </div>
    );
  }

  const activeTab = tabs.find((tab) => tab.severity === severity);
  const visibleIssues = activeTab?.issues ?? matchingIssues;
  const emptyState =
    activeTab && listFilterCount === 0 ? (
      <div className="py-12 text-center">
        <CheckCircle className="w-12 h-12 text-emerald-600 dark:text-emerald-400 mx-auto mb-4" />
        <h3 className="text-base font-semibold text-foreground mb-1">
          {translate(activeTab.emptyTitle)}
        </h3>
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
        <Input
          type="search"
          aria-label={translate("audit:searchIssues")}
          placeholder={translate("audit:searchIssues")}
          value={search}
          onChange={(event) => setSearch(event.target.value)}
          className="h-9 flex-[1_1_14rem] px-3 py-1 text-sm"
        />
        <Select value={issueType} onValueChange={setIssueType}>
          <SelectTrigger
            aria-label={translate("audit:issueType")}
            className="h-9 w-auto gap-2 px-3 py-1 text-sm"
          >
            <SelectValue />
          </SelectTrigger>
          <SelectContent>
            <SelectItem value="all">{translate("audit:allTypes")}</SelectItem>
            {Object.entries(ISSUE_TYPE_LABELS).map(([value, key]) => (
              <SelectItem key={value} value={value}>
                {translate(key)}
              </SelectItem>
            ))}
          </SelectContent>
        </Select>
        <Select value={status} onValueChange={setStatus}>
          <SelectTrigger
            aria-label={translate("audit:triageStatus")}
            className="h-9 w-auto gap-2 px-3 py-1 text-sm"
          >
            <SelectValue />
          </SelectTrigger>
          <SelectContent>
            <SelectItem value="all">{translate("agent:allTriageStatuses")}</SelectItem>
            {TASK_ISSUE_STATUSES.map((value) => (
              <SelectItem key={value} value={value}>
                {issueStatusLabel(value)}
              </SelectItem>
            ))}
          </SelectContent>
        </Select>
        {activeFilterCount > 0 && (
          <>
            <span className="text-xs text-muted-foreground">
              {translate("audit:activeFilterCount", { count: activeFilterCount })}
            </span>
            <Button type="button" variant="ghost" size="sm" onClick={clearFilters}>
              {translate("agent:clearFilters")}
            </Button>
          </>
        )}
      </div>
      <TabsList className="flex w-full items-center justify-start gap-1 border-0 border-b border-border bg-transparent p-0 rounded-none h-auto overflow-x-auto">
        <TabsTrigger
          value="all"
          className="flex-none h-auto rounded-none border-0 border-b-2 border-transparent -mb-px px-3 py-2 text-xs font-medium text-muted-foreground hover:text-foreground data-[state=active]:border-primary data-[state=active]:bg-transparent data-[state=active]:text-foreground data-[state=active]:shadow-none transition-colors"
        >
          {translate("audit:allIssuesTab")}
          {matchingIssues.length})
        </TabsTrigger>
        {tabs.map((tab) => (
          <TabsTrigger
            key={tab.severity}
            value={tab.severity}
            className={`flex-none h-auto rounded-none border-0 border-b-2 border-transparent -mb-px px-3 py-2 text-xs font-medium text-muted-foreground hover:text-foreground data-[state=active]:bg-transparent data-[state=active]:shadow-none transition-colors ${tab.activeClass}`}
          >
            {translate(`audit:${tab.severity}`)}
            {tab.issues.length})
          </TabsTrigger>
        ))}
      </TabsList>

      {["all", ...tabs.map((tab) => tab.severity)].map((value) => (
        <TabsContent key={value} value={value} className="mt-2 divide-y divide-border/60">
          {value === severity &&
            (visibleIssues.length
              ? visibleIssues.map((issue, index) => (
                  <TaskIssueCard
                    key={issue.id || index}
                    taskId={taskId}
                    projectId={projectId}
                    canVerify={canVerify}
                    issue={issue}
                    onStatusChange={onStatusChange}
                  />
                ))
              : emptyState)}
        </TabsContent>
      ))}
    </Tabs>
  );
}
