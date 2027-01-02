import { Database, Info, RefreshCw } from "lucide-react";
import { useTranslation } from "react-i18next";
import { Button } from "@/components/ui/button";
import type { DatabaseStats } from "./helpers";

interface DatabaseStatsSectionProps {
  stats: DatabaseStats | null;
  statsLoading: boolean;
  onRefresh: () => void;
}

export function DatabaseStatsSection({
  stats,
  statsLoading,
  onRefresh,
}: DatabaseStatsSectionProps) {
  const { t: translate } = useTranslation();

  return (
    <section className="py-6 space-y-4">
      <div className="flex flex-wrap items-center gap-2.5">
        <Database className="w-4 h-4 text-violet-700 dark:text-violet-400" />
        <h3 className="text-sm font-semibold uppercase tracking-wider text-foreground">
          {translate("system:databaseStatistics")}
        </h3>
        <div className="ml-auto">
          <Button
            variant="outline"
            size="sm"
            onClick={onRefresh}
            disabled={statsLoading}
            className="cyber-btn-ghost h-8"
          >
            <RefreshCw className={`h-3 w-3 mr-2 ${statsLoading ? "animate-spin" : ""}`} />
            {translate("common:refresh")}
          </Button>
        </div>
      </div>
      <div>
        {statsLoading ? (
          <div className="flex items-center justify-center py-8">
            <div className="loading-spinner" />
          </div>
        ) : stats ? (
          <div className="grid grid-cols-2 md:grid-cols-4 gap-y-5 md:gap-y-0 md:divide-x md:divide-border/60">
            <div className="pr-4 md:px-6 md:first:pl-0 md:last:pr-0">
              <p className="stat-label">{translate("common:project")}</p>
              <p className="stat-value text-primary">{stats.total_projects}</p>
              <p className="text-xs text-emerald-700 dark:text-emerald-400 mt-1">
                {translate("common:active")} {stats.active_projects}
              </p>
            </div>
            <div className="pr-4 md:px-6 md:first:pl-0 md:last:pr-0">
              <p className="stat-label">{translate("system:taskRecords")}</p>
              <p className="stat-value text-emerald-700 dark:text-emerald-400">
                {stats.total_tasks}
              </p>
              <p className="text-xs text-muted-foreground mt-1">
                {translate("system:completed")} {stats.completed_tasks}{" "}
                {translate("system:inProgress")} {stats.running_tasks}
              </p>
            </div>
            <div className="pr-4 md:px-6 md:first:pl-0 md:last:pr-0">
              <p className="stat-label">{translate("common:issues")}</p>
              <p className="stat-value text-amber-700 dark:text-amber-400">{stats.total_issues}</p>
              <p className="text-xs text-muted-foreground mt-1">
                {translate("system:open")} {stats.open_issues} {translate("system:resolved")}{" "}
                {stats.resolved_issues}
              </p>
            </div>
            <div className="pr-4 md:px-6 md:first:pl-0 md:last:pr-0">
              <p className="stat-label">{translate("system:analysisRecords")}</p>
              <p className="stat-value text-violet-700 dark:text-violet-400">
                {stats.total_analyses}
              </p>
              <p className="text-xs text-muted-foreground mt-1">
                {translate("common:instantAnalysis")}
              </p>
            </div>
          </div>
        ) : (
          <div className="border-l-2 border-sky-500/60 bg-sky-500/5 px-4 py-3 flex items-start gap-3">
            <Info className="h-4 w-4 text-sky-700 dark:text-sky-400 mt-0.5 shrink-0" />
            <p className="text-sm text-sky-700 dark:text-sky-300/90">
              {translate("system:couldNotLoadStatistics")}
            </p>
          </div>
        )}
      </div>
    </section>
  );
}
