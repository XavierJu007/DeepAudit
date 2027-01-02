import { Bot, Calendar, CheckCircle, Download, FileText, Terminal, XCircle } from "lucide-react";
import { useTranslation } from "react-i18next";
import { Link } from "react-router-dom";

import { Button } from "@/components/ui/button";
import { Progress } from "@/components/ui/progress";
import type { AgentTask, AuditDomain } from "@/shared/api/agentTasks";

import { formatTaskDate, renderDomainLabel, renderStatusBadge, resolveTaskDomain } from "./taskUtils";

interface AgentTasksListProps {
  tasks: AgentTask[];
  searchTerm: string;
  statusFilter: string;
  domainFilter: "any" | AuditDomain;
  onDomainFilterChange: (domain: "any" | AuditDomain) => void;
  cancellingAgentTaskId: string | null;
  exportingTaskId: string | null;
  onCancelTask: (taskId: string) => void;
  onOpenExportDialog: (task: AgentTask) => void;
  onCreateAgentAudit: () => void;
}

export function AgentTasksList({
  tasks,
  searchTerm,
  statusFilter,
  domainFilter,
  onDomainFilterChange,
  cancellingAgentTaskId,
  exportingTaskId,
  onCancelTask,
  onOpenExportDialog,
  onCreateAgentAudit,
}: AgentTasksListProps) {
  const { t: translate } = useTranslation();

  return (
    <>
      <div
        role="group"
        aria-label={translate("audit:domainFilterLabel")}
        className="flex flex-wrap items-center gap-5 border-b border-border/50 text-xs relative z-10"
      >
        {(
          [
            { key: "any", label: translate("audit:domainAll") },
            { key: "security", label: translate("audit:domainSecurity") },
            { key: "quality", label: translate("audit:domainQuality") },
            { key: "performance", label: translate("audit:domainPerformance") },
            { key: "all", label: translate("audit:domainFullStack") },
          ] as const
        ).map(({ key, label }) => {
          const active = domainFilter === key;
          return (
            <button
              key={key}
              type="button"
              data-task-domain-filter={key}
              aria-pressed={active}
              onClick={() => onDomainFilterChange(key)}
              className={`-mb-px whitespace-nowrap border-b-2 pb-2 transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring ${
                active
                  ? "border-primary font-medium text-foreground"
                  : "border-transparent text-muted-foreground hover:text-foreground"
              }`}
            >
              {label}
            </button>
          );
        })}
      </div>
      {tasks.length > 0 ? (
        <div className="divide-y divide-border/60 relative z-10">
          {tasks.map((task) => (
            <div key={task.id} className="py-6 transition-colors hover:bg-surface-hover/30 -mx-3 px-3 rounded-md">
              {/* Task Header */}
              <div className="flex items-start justify-between gap-4">
                <div className="flex items-start gap-2.5 min-w-0">
                  <Bot
                    className={`w-4 h-4 mt-1 shrink-0 ${
                      task.status === "completed"
                        ? "text-emerald-700 dark:text-emerald-400"
                        : task.status === "partial"
                          ? "text-amber-600 dark:text-amber-400"
                          : task.status === "running"
                            ? "text-sky-700 dark:text-sky-400"
                            : task.status === "failed"
                              ? "text-rose-600 dark:text-rose-400"
                              : "text-muted-foreground"
                    }`}
                  />
                  <div className="min-w-0">
                    <h3 className="font-semibold text-lg text-foreground tracking-tight truncate">
                      {task.name || translate("common:agentAuditTask")}
                    </h3>
                    <p className="text-xs text-muted-foreground font-mono mt-0.5">
                      {task.current_phase || task.task_type}
                    </p>
                    {(task.status === "partial" || task.status === "failed") && task.error_message && (
                      <p
                        className="text-xs text-amber-700 dark:text-amber-400 mt-1 truncate max-w-2xl"
                        title={task.error_message}
                      >
                        {task.error_message}
                      </p>
                    )}
                  </div>
                </div>
                <div className="flex items-center gap-3 shrink-0">
                  {renderDomainLabel(resolveTaskDomain(task), translate)}
                  {renderStatusBadge(task.status, translate)}
                </div>
              </div>

              {/* Metrics Row */}
              <div className="mt-4 flex flex-wrap items-baseline gap-x-6 gap-y-2 font-mono text-xs tabular-nums">
                <div className="inline-flex items-baseline gap-1.5">
                  <span className="text-muted-foreground uppercase">{translate("audit:files")}</span>
                  <span className="text-sm font-semibold text-foreground">{task.total_files}</span>
                </div>
                <div className="inline-flex items-baseline gap-1.5">
                  <span className="text-muted-foreground uppercase">{translate("audit:analyzed")}</span>
                  <span className="text-sm font-semibold text-foreground">{task.analyzed_files}</span>
                </div>
                <div className="inline-flex items-baseline gap-1.5">
                  <span className="text-muted-foreground uppercase">{translate("common:issuesFound")}</span>
                  <span className="text-sm font-semibold text-amber-700 dark:text-amber-400">{task.findings_count}</span>
                </div>
                {(task.suppressed_findings_count ?? 0) > 0 && (
                  <div className="inline-flex items-baseline gap-1.5" data-suppressed-count={task.suppressed_findings_count}>
                    <span className="text-muted-foreground uppercase">{translate("audit:suppressedCountLabel")}</span>
                    <span className="text-sm font-semibold text-muted-foreground">{task.suppressed_findings_count}</span>
                  </div>
                )}
                <div className="inline-flex items-baseline gap-1.5">
                  <span className="text-muted-foreground uppercase">{translate("common:toolCalls")}</span>
                  <span className="text-sm font-semibold text-sky-700 dark:text-sky-400">{task.tool_calls_count || 0}</span>
                </div>
                <div className="inline-flex items-baseline gap-1.5">
                  <span className="text-muted-foreground uppercase">{translate("common:securityScore")}</span>
                  <span className="text-sm font-semibold text-primary">{task.security_score?.toFixed(1) || "-"}</span>
                </div>
              </div>

              {/* Severity Distribution */}
              {task.findings_count > 0 && (
                <div className="mt-2 flex flex-wrap items-center gap-x-4 gap-y-1 font-mono text-xs tabular-nums">
                  {task.critical_count > 0 && (
                    <span className="text-rose-500">{translate("common:uiCritical")} {task.critical_count}</span>
                  )}
                  {task.high_count > 0 && (
                    <span className="text-orange-500">{translate("common:uiHigh")} {task.high_count}</span>
                  )}
                  {task.medium_count > 0 && (
                    <span className="text-yellow-500">{translate("common:uiMedium")} {task.medium_count}</span>
                  )}
                  {task.low_count > 0 && (
                    <span className="text-green-500">{translate("common:uiLow")} {task.low_count}</span>
                  )}
                </div>
              )}

              {/* Progress Bar */}
              <div className="mt-4 font-mono">
                <div className="flex items-center justify-between gap-4 mb-1.5 text-xs text-muted-foreground tabular-nums">
                  <span className="font-medium uppercase">{translate("common:auditProgress")}</span>
                  <div className="flex items-center gap-3">
                    <span>
                      {task.slices_total > 0
                        ? `${task.slices_completed || 0} / ${task.slices_total} ${translate("agent:slices")}`
                        : `${task.analyzed_files || 0} / ${task.total_files || 0} ${translate("common:files")}`}
                    </span>
                    <span>
                      {(task.progress_percentage || 0).toFixed(0)}{translate("audit:complete")}
                    </span>
                  </div>
                </div>
                <Progress
                  value={task.progress_percentage || 0}
                  className="h-1.5 bg-muted [&>div]:bg-primary"
                />
              </div>

              {/* Task Footer */}
              <div className="mt-3 flex flex-wrap items-center justify-between gap-4">
                <div className="flex flex-wrap items-center gap-x-5 gap-y-1 text-xs text-muted-foreground font-mono tabular-nums">
                  <div className="flex items-center">
                    <Calendar className="w-3.5 h-3.5 mr-1.5" />
                    {formatTaskDate(task.created_at)}
                  </div>
                  {task.completed_at && (
                    <div className="flex items-center">
                      <CheckCircle className="w-3.5 h-3.5 mr-1.5" />
                      {formatTaskDate(task.completed_at)}
                    </div>
                  )}
                  {task.tokens_used > 0 && (
                    <div className="flex items-center text-muted-foreground">
                      <span>{task.tokens_used.toLocaleString()} tokens</span>
                    </div>
                  )}
                </div>

                <div className="flex flex-wrap gap-2">
                  {(task.status === "running" || task.status === "pending") && (
                    <>
                      {/* 🔥 查看终端实时流按钮 */}
                      <Link to={`/agent-audit/${task.id}`}>
                        <Button size="sm" className="cyber-btn bg-sky-500/90 border-sky-500/50 text-foreground hover:bg-sky-500 h-8">
                          <Terminal className="w-3.5 h-3.5 mr-1.5" />
                          {translate("audit:viewLiveTrace")}
                        </Button>
                      </Link>
                      <Button
                        size="sm"
                        className="cyber-btn bg-rose-500/90 border-rose-500/50 text-foreground hover:bg-rose-500 h-8"
                        onClick={() => onCancelTask(task.id)}
                        disabled={cancellingAgentTaskId === task.id}
                      >
                        <XCircle className="w-3.5 h-3.5 mr-1.5" />
                        {cancellingAgentTaskId === task.id ? translate("audit:cancelling") : translate("common:cancel")}
                      </Button>
                    </>
                  )}
                  {(task.status === "completed" || task.status === "partial" || (task.findings_count != null && task.findings_count > 0)) && (
                    <Button
                      variant="ghost"
                      size="sm"
                      className="h-8 text-muted-foreground hover:text-foreground"
                      onClick={() => onOpenExportDialog(task)}
                      disabled={exportingTaskId === task.id}
                    >
                      <Download className="w-3.5 h-3.5 mr-1.5" />
                      {exportingTaskId === task.id ? translate("common:loading") : translate("common:exportReport")}
                    </Button>
                  )}
                  {/* 任务详情按钮 */}
                  <Link to={`/agent-audit/${task.id}`}>
                    <Button variant="ghost" size="sm" className="h-8 text-muted-foreground hover:text-foreground">
                      <FileText className="w-3.5 h-3.5 mr-1.5" />
                      {translate("common:viewDetails")}
                    </Button>
                  </Link>
                </div>
              </div>
            </div>
          ))}
        </div>
      ) : (
        <div className="py-16 text-center relative z-10">
          <Bot className="w-12 h-12 text-muted-foreground/70 mx-auto mb-4" />
          <h3 className="text-lg font-semibold text-foreground mb-2">
            {searchTerm || statusFilter !== "all" || domainFilter !== "any"
              ? translate("audit:noMatchingAgentTasks")
              : translate("audit:noAgentAuditsYet")}
          </h3>
          <p className="text-sm text-muted-foreground mb-6">
            {searchTerm || statusFilter !== "all" || domainFilter !== "any"
              ? translate("audit:tryChangingYourSearchOrFilters")
              : translate("audit:createYourFirstAgentAuditToBeginASecurity")}
          </p>
          {!searchTerm && statusFilter === "all" && domainFilter === "any" && (
            <Button className="cyber-btn-primary" onClick={onCreateAgentAudit}>
              <Bot className="w-4 h-4 mr-2" />
              {translate("audit:createAgentAudit")}
            </Button>
          )}
        </div>
      )}
    </>
  );
}
