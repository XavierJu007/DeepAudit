import { useTranslation } from "react-i18next";
import { cn } from "@/shared/utils/utils";
import {
  formatCompactTokens,
  formatDurationMs,
  type RoleEfficiencyRow,
} from "../helpers";
import { getTelemetryRoleLabelKey } from "./reportingSelectors";

export interface RoleEfficiencySectionProps {
  efficiency: {
    rows: RoleEfficiencyRow[];
    totalAgents: number;
    totalTokens: number;
  };
}

/** Displays per-role agent count, token share breakdown, and cumulative runtime. */
export function RoleEfficiencySection({
  efficiency,
}: RoleEfficiencySectionProps) {
  const { t: translate } = useTranslation();

  const resolveRoleLabel = (role: string): string => {
    const key = getTelemetryRoleLabelKey(role);
    return key ? translate(key) : role;
  };

  return (
    <section
      data-role-efficiency-strip=""
      aria-label={translate("agent:v15RoleEfficiencyTitle")}
      className="space-y-3 border-b border-border/60 pb-5"
    >
      <div className="flex flex-wrap items-baseline justify-between gap-2">
        <h3 className="text-sm font-semibold text-foreground">
          {translate("agent:v15RoleEfficiencyTitle")}
        </h3>
        <span className="font-mono text-[11px] tabular-nums text-muted-foreground">
          {translate("agent:v15RoleEfficiencyMeta", {
            agents: efficiency.totalAgents,
            tokens: formatCompactTokens(efficiency.totalTokens),
          })}
        </span>
      </div>

      {efficiency.totalTokens > 0 && (
        <div
          aria-hidden="true"
          className="flex h-1.5 w-full overflow-hidden bg-border/40"
        >
          {efficiency.rows
            .filter((row) => row.tokens > 0)
            .map((row) => (
              <div
                key={row.role}
                className={row.barClass}
                style={{ width: `${row.sharePct}%` }}
              />
            ))}
        </div>
      )}

      <div
        className={cn(
          "grid grid-cols-2 gap-x-4 gap-y-3 lg:gap-x-0 lg:gap-y-0 lg:divide-x lg:divide-border/50",
          efficiency.rows.length >= 5
            ? "sm:grid-cols-3 lg:grid-cols-5"
            : "sm:grid-cols-4",
        )}
      >
        {efficiency.rows.map((row, idx) => (
          <div
            key={row.role}
            data-role-metric={row.role}
            className={cn(
              "min-w-0 space-y-1.5",
              idx === 0
                ? "lg:pr-4"
                : idx === efficiency.rows.length - 1
                  ? "lg:pl-4"
                  : "lg:px-4",
            )}
          >
            <div className="flex items-baseline justify-between gap-2">
              <span className="inline-flex min-w-0 items-center gap-1.5 text-xs font-medium text-foreground">
                <span
                  aria-hidden="true"
                  className={cn("size-1.5 shrink-0 rounded-full", row.dotClass)}
                />
                <span className="truncate">{resolveRoleLabel(row.role)}</span>
              </span>
              <span className="shrink-0 font-mono text-xs font-semibold tabular-nums text-foreground">
                {row.sharePct.toFixed(1)}%
              </span>
            </div>
            <div className="flex items-baseline justify-between gap-2 font-mono text-[11px] tabular-nums text-muted-foreground">
              <span className="truncate">
                {translate("agent:v15RoleEfficiencyAgentCount", {
                  value: row.count,
                })}
                {" · "}
                {formatCompactTokens(row.tokens)}
              </span>
              <span className="shrink-0">
                {formatDurationMs(row.durationMs)}
              </span>
            </div>
            <div
              aria-hidden="true"
              className="h-0.5 w-full overflow-hidden bg-border/35"
            >
              <div
                className={cn("h-full", row.barClass)}
                style={{
                  width: `${Math.max(0, Math.min(100, row.sharePct))}%`,
                }}
              />
            </div>
          </div>
        ))}
      </div>
    </section>
  );
}
