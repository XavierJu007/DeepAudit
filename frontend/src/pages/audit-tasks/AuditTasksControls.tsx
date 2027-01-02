import { Bot, Plus, Search, Zap } from "lucide-react";
import { useTranslation } from "react-i18next";

import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";

import type { TaskStats, TaskTab } from "./taskUtils";

interface AuditTasksControlsProps {
  activeTab: TaskTab;
  onTabChange: (tab: TaskTab) => void;
  agentStats: TaskStats;
  regularStats: TaskStats;
  currentStats: TaskStats;
  searchTerm: string;
  onSearchTermChange: (value: string) => void;
  statusFilter: string;
  onStatusFilterChange: (status: string) => void;
  onNewRegularTask: () => void;
  onNewAgentAudit: () => void;
}

export function AuditTasksControls({
  activeTab,
  onTabChange,
  agentStats,
  regularStats,
  currentStats,
  searchTerm,
  onSearchTermChange,
  statusFilter,
  onStatusFilterChange,
  onNewRegularTask,
  onNewAgentAudit,
}: AuditTasksControlsProps) {
  const { t: translate } = useTranslation();

  return (
    <>
      {/* Mode Switcher */}
      <div className="relative z-10">
        <div
          role="group"
          aria-label={translate("audit:taskType", { defaultValue: "Task mode" })}
          className="flex flex-wrap items-end gap-8 border-b border-border/60"
        >
          <button
            type="button"
            aria-pressed={activeTab === "agent"}
            onClick={() => onTabChange("agent")}
            className={`group -mb-px flex items-center gap-2.5 border-b-2 pb-3 text-left transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring ${
              activeTab === "agent"
                ? "border-primary text-foreground"
                : "border-transparent text-muted-foreground hover:text-foreground"
            }`}
          >
            <Bot
              className={`w-4 h-4 transition-colors ${
                activeTab === "agent" ? "text-primary" : "text-muted-foreground group-hover:text-primary"
              }`}
            />
            <span className="text-base font-semibold tracking-tight">{translate("common:agentAuditHeading")}</span>
            <span className="font-mono text-xs tabular-nums text-muted-foreground">{agentStats.total}</span>
            {agentStats.running > 0 && (
              <span className="inline-flex items-center gap-1.5 text-xs font-medium text-primary tabular-nums">
                <span aria-hidden="true" className="h-1.5 w-1.5 rounded-full bg-primary animate-pulse" />
                {agentStats.running} {translate("common:running")}
              </span>
            )}
          </button>

          <button
            type="button"
            aria-pressed={activeTab === "regular"}
            onClick={() => onTabChange("regular")}
            className={`group -mb-px flex items-center gap-2.5 border-b-2 pb-3 text-left transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring ${
              activeTab === "regular"
                ? "border-brand-secondary text-foreground"
                : "border-transparent text-muted-foreground hover:text-foreground"
            }`}
          >
            <Zap
              className={`w-4 h-4 transition-colors ${
                activeTab === "regular"
                  ? "text-brand-secondary"
                  : "text-muted-foreground group-hover:text-brand-secondary"
              }`}
            />
            <span className="text-base font-semibold tracking-tight">{translate("audit:quickScanTasks")}</span>
            <span className="font-mono text-xs tabular-nums text-muted-foreground">{regularStats.total}</span>
            {regularStats.running > 0 && (
              <span className="inline-flex items-center gap-1.5 text-xs font-medium text-brand-secondary tabular-nums">
                <span aria-hidden="true" className="h-1.5 w-1.5 rounded-full bg-brand-secondary animate-pulse" />
                {regularStats.running} {translate("common:running")}
              </span>
            )}
          </button>
        </div>
        <p className="mt-2.5 text-sm text-muted-foreground">
          {activeTab === "agent"
            ? translate("audit:llmPoweredAgentsReviewTheCodeTogetherAndVerify")
            : translate("audit:fastRuleBasedCodeScanningForLargeBatches")}
        </p>
      </div>

      {/* Stats Summary */}
      <div className="grid grid-cols-2 md:grid-cols-4 gap-y-4 md:gap-y-0 md:divide-x md:divide-border/50 border-b border-border/60 py-4 relative z-10">
        <div className="md:px-6 md:first:pl-0 md:last:pr-0">
          <p className="stat-label">{translate("audit:totalTasks")}</p>
          <p className="stat-value tabular-nums">{currentStats.total}</p>
        </div>

        <div className="md:px-6 md:first:pl-0 md:last:pr-0">
          <p className="stat-label">{translate("common:completed")}</p>
          <p className="stat-value tabular-nums text-emerald-700 dark:text-emerald-400">{currentStats.completed}</p>
        </div>

        <div className="md:px-6 md:first:pl-0 md:last:pr-0">
          <p className="stat-label">{translate("common:running")}</p>
          <p className="stat-value tabular-nums text-sky-700 dark:text-sky-400">{currentStats.running}</p>
        </div>

        <div className="md:px-6 md:first:pl-0 md:last:pr-0">
          <p className="stat-label">{translate("common:failed")}</p>
          <p className="stat-value tabular-nums text-rose-600 dark:text-rose-400">{currentStats.failed}</p>
        </div>
      </div>

      {/* Search and Filter */}
      <div className="flex flex-col md:flex-row items-center gap-4 relative z-10">
        <div className="flex-1 relative w-full">
          <Search className="absolute left-3 top-1/2 transform -translate-y-1/2 text-muted-foreground w-4 h-4 z-10" />
          <Input
            placeholder={
              activeTab === "agent"
                ? translate("audit:searchAgentTasksByName")
                : translate("audit:searchByProjectOrTaskType")
            }
            value={searchTerm}
            onChange={(e) => onSearchTermChange(e.target.value)}
            className="cyber-input !pl-10"
          />
        </div>
        {activeTab === "regular" && (
          <Button className="cyber-btn-primary h-10" onClick={onNewRegularTask}>
            <Plus className="w-4 h-4 mr-2" />
            {translate("common:newTask")}
          </Button>
        )}
        {activeTab === "agent" && (
          <Button className="cyber-btn-primary h-10" onClick={onNewAgentAudit}>
            <Bot className="w-4 h-4 mr-2" />
            {translate("audit:newAgentAudit")}
          </Button>
        )}
        <div
          role="group"
          aria-label={translate("audit:statusFilter", { defaultValue: "Status filter" })}
          className="flex items-center gap-4 w-full md:w-auto overflow-x-auto border-b border-border/60"
        >
          {[
            { key: "all", label: translate("audit:all"), activeClass: "border-primary text-foreground" },
            { key: "running", label: translate("common:running"), activeClass: "border-sky-500 text-sky-700 dark:text-sky-400" },
            { key: "completed", label: translate("common:completed"), activeClass: "border-emerald-500 text-emerald-700 dark:text-emerald-400" },
            { key: "partial", label: translate("common:partial"), activeClass: "border-amber-500 text-amber-700 dark:text-amber-400" },
            { key: "failed", label: translate("common:failed"), activeClass: "border-rose-500 text-rose-700 dark:text-rose-400" },
          ].map(({ key, label, activeClass }) => {
            const active = statusFilter === key;
            return (
              <button
                key={key}
                type="button"
                aria-pressed={active}
                onClick={() => onStatusFilterChange(key)}
                className={`-mb-px whitespace-nowrap border-b-2 px-1 pb-2 pt-1.5 text-xs transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring ${
                  active
                    ? `${activeClass} font-medium`
                    : "border-transparent text-muted-foreground hover:text-foreground"
                }`}
              >
                {label}
              </button>
            );
          })}
        </div>
      </div>
    </>
  );
}
