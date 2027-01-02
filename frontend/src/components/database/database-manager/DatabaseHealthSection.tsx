import { Activity, AlertCircle, AlertTriangle, Info, RefreshCw } from "lucide-react";
import { useTranslation } from "react-i18next";
import { Button } from "@/components/ui/button";
import type { DatabaseHealth } from "./helpers";

interface DatabaseHealthSectionProps {
  health: DatabaseHealth | null;
  healthLoading: boolean;
  onRefresh: () => void;
}

function HealthStatusIndicator({ status }: { status: string }) {
  const { t: translate } = useTranslation();
  const style =
    status === "healthy"
      ? {
          dot: "bg-emerald-500",
          text: "text-emerald-700 dark:text-emerald-400",
          label: translate("system:healthy"),
        }
      : status === "warning"
        ? {
            dot: "bg-amber-500",
            text: "text-amber-700 dark:text-amber-400",
            label: translate("common:warning"),
          }
        : status === "error"
          ? {
              dot: "bg-rose-500",
              text: "text-rose-700 dark:text-rose-400",
              label: translate("common:error"),
            }
          : {
              dot: "bg-muted-foreground/50",
              text: "text-muted-foreground",
              label: translate("common:unknown"),
            };

  return (
    <span className="inline-flex items-center gap-2 text-sm font-medium">
      <span aria-hidden="true" className={`h-2 w-2 shrink-0 rounded-full ${style.dot}`} />
      <span className={style.text}>{style.label}</span>
    </span>
  );
}

export function DatabaseHealthSection({
  health,
  healthLoading,
  onRefresh,
}: DatabaseHealthSectionProps) {
  const { t: translate } = useTranslation();

  return (
    <section className="pb-6 space-y-4">
      <div className="flex flex-wrap items-center gap-2.5">
        <Activity className="w-4 h-4 text-emerald-700 dark:text-emerald-400" />
        <h3 className="text-sm font-semibold uppercase tracking-wider text-foreground">
          {translate("system:databaseHealth")}
        </h3>
        <div className="ml-auto">
          <Button
            variant="outline"
            size="sm"
            onClick={onRefresh}
            disabled={healthLoading}
            className="cyber-btn-ghost h-8"
          >
            <RefreshCw className={`h-3 w-3 mr-2 ${healthLoading ? "animate-spin" : ""}`} />
            {translate("common:refresh")}
          </Button>
        </div>
      </div>
      <div>
        {healthLoading ? (
          <div className="flex items-center justify-center py-8">
            <div className="loading-spinner" />
          </div>
        ) : health ? (
          <div className="space-y-4">
            <div className="flex items-center gap-x-6 gap-y-2 flex-wrap">
              <div className="flex items-center gap-2">
                <span className="text-xs font-semibold uppercase tracking-wider text-muted-foreground">
                  {translate("system:status")}
                </span>
                <HealthStatusIndicator status={health.status} />
              </div>
              <div className="flex items-center gap-2 text-sm text-muted-foreground">
                <span>{translate("system:databaseConnection")}</span>
                <span className="inline-flex items-center gap-1.5">
                  <span
                    aria-hidden="true"
                    className={`h-2 w-2 shrink-0 rounded-full ${
                      health.database_connected ? "bg-emerald-500" : "bg-rose-500"
                    }`}
                  />
                  <span
                    className={
                      health.database_connected
                        ? "text-emerald-700 dark:text-emerald-400"
                        : "text-rose-700 dark:text-rose-400"
                    }
                  >
                    {health.database_connected
                      ? translate("system:connectionHealthy")
                      : translate("system:unhealthy")}
                  </span>
                </span>
              </div>
              <span className="text-sm text-muted-foreground tabular-nums">
                {translate("system:totalRecords")}
                <span className="ml-1 font-mono font-semibold text-foreground">
                  {health.total_records.toLocaleString()}
                </span>
              </span>
            </div>

            {health.issues.length > 0 && (
              <div className="border-l-2 border-rose-500/60 bg-rose-500/5 px-4 py-3">
                <p className="font-semibold text-rose-700 dark:text-rose-400 uppercase text-xs mb-2 flex items-center gap-2">
                  <AlertCircle className="w-4 h-4" />
                  {translate("system:issuesFound")}
                </p>
                <ul className="list-disc list-inside space-y-1 text-sm text-rose-700 dark:text-rose-300/90">
                  {health.issues.map((issue, index) => (
                    <li key={`${index}-${issue}`}>{issue}</li>
                  ))}
                </ul>
              </div>
            )}

            {health.warnings.length > 0 && (
              <div className="border-l-2 border-amber-500/60 bg-amber-500/5 px-4 py-3">
                <p className="font-semibold text-amber-700 dark:text-amber-400 uppercase text-xs mb-2 flex items-center gap-2">
                  <AlertTriangle className="w-4 h-4" />
                  {translate("system:warnings")}
                </p>
                <ul className="list-disc list-inside space-y-1 text-sm text-amber-800 dark:text-amber-300/90">
                  {health.warnings.map((warning, index) => (
                    <li key={`${index}-${warning}`}>{warning}</li>
                  ))}
                </ul>
              </div>
            )}
          </div>
        ) : (
          <div className="border-l-2 border-sky-500/60 bg-sky-500/5 px-4 py-3 flex items-start gap-3">
            <Info className="h-4 w-4 text-sky-700 dark:text-sky-400 mt-0.5 shrink-0" />
            <p className="text-sm text-sky-700 dark:text-sky-300/90">
              {translate("system:couldNotLoadHealthStatus")}
            </p>
          </div>
        )}
      </div>
    </section>
  );
}
