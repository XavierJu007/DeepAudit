import { ChevronDown } from "lucide-react";
import { useState } from "react";
import { useTranslation } from "react-i18next";
import { cn } from "@/shared/utils/utils";
import type { LiveAuthzPanelData } from "../helpers";

export interface LiveAuthzProbeSectionProps {
  data: LiveAuthzPanelData;
}

const AUTHZ_VERDICT_KEY: Record<string, string> = {
  confirmed_vertical_privesc: "agent:v14AuthzVerticalPrivesc",
  confirmed_horizontal_idor: "agent:v14AuthzHorizontalIdor",
  confirmed_unauth_exposure: "agent:v14AuthzUnauthExposure",
};

/**
 * Displays live multi-role authorization probe metrics, sanitized role labels,
 * ManagedLiveStack status, and an expandable anomaly route list.
 */
export function LiveAuthzProbeSection({ data }: LiveAuthzProbeSectionProps) {
  const { t: translate } = useTranslation();
  const [expandAuthzAnomalies, setExpandAuthzAnomalies] = useState(false);

  const probeMetrics = [
    {
      metric: "routes_probed",
      label: translate("agent:v15LiveAuthzRoutesProbed"),
      value: data.routesProbed,
      cellClass: "py-1 sm:py-0 sm:pr-4",
      valueClass: "text-foreground",
    },
    {
      metric: "guarded_routes",
      label: translate("agent:v15LiveAuthzGuardedRoutes"),
      value: data.guardedCount,
      cellClass: "py-1 sm:px-4 sm:py-0",
      valueClass: "text-success",
    },
    {
      metric: "anomalies",
      label: translate("agent:v15LiveAuthzAnomalies"),
      value: data.anomaliesCount,
      cellClass: "py-1 sm:px-4 sm:py-0",
      valueClass:
        data.anomaliesCount > 0 ? "text-severity-critical" : "text-muted-foreground",
    },
    {
      metric: "inconclusive",
      label: translate("agent:v15LiveAuthzInconclusive"),
      value: data.inconclusiveCount,
      cellClass: "py-1 sm:py-0 sm:pl-4",
      valueClass: "text-muted-foreground",
    },
  ];

  return (
    <section
      data-live-authz-panel=""
      aria-label={translate("agent:v15LiveAuthzPanelTitle")}
      className="space-y-3 border-b border-border/60 pb-5"
    >
      <div className="flex flex-wrap items-baseline justify-between gap-2">
        <h3 className="text-sm font-semibold text-foreground">
          {translate("agent:v15LiveAuthzPanelTitle")}
        </h3>
        {data.hasProbe && (
          <span className="font-mono text-[11px] text-muted-foreground">
            {data.mutationsAllowed
              ? translate("agent:v14AuthzMutationsAllowed")
              : translate("agent:v14AuthzReadOnly")}
          </span>
        )}
      </div>

      {data.hasProbe && (
        <dl className="grid grid-cols-2 border-y border-border/60 py-3 sm:grid-cols-4 sm:divide-x sm:divide-border/50">
          {probeMetrics.map((item) => (
            <div key={item.metric} data-authz-metric={item.metric} className={item.cellClass}>
              <dt className="text-[11px] text-muted-foreground">{item.label}</dt>
              <dd
                className={cn(
                  "mt-1 font-mono text-lg font-semibold tabular-nums",
                  item.valueClass,
                )}
              >
                {item.value}
              </dd>
            </div>
          ))}
        </dl>
      )}

      {/* Provisioned role labels only — never cookies, tokens, or passwords */}
      {(data.provisionedRoles.length > 0 || data.skippedRoles.length > 0) && (
        <div
          data-live-authz-roles=""
          className="flex flex-wrap items-baseline gap-x-4 gap-y-1 text-xs"
        >
          <div className="flex flex-wrap items-baseline gap-x-2 gap-y-1">
            <span className="text-[11px] text-muted-foreground">
              {translate("agent:v15LiveAuthzProvisionedRoles")}
            </span>
            {data.provisionedRoles.length > 0 ? (
              <span className="inline-flex flex-wrap items-center gap-x-2.5 gap-y-0.5 font-mono text-[11px] font-medium text-success">
                {data.provisionedRoles.map((role) => (
                  <span key={role} className="inline-flex items-center gap-1">
                    <span aria-hidden="true" className="size-1.5 rounded-full bg-success" />
                    {role}
                  </span>
                ))}
              </span>
            ) : (
              <span className="font-mono text-[11px] text-muted-foreground">
                {translate("agent:v15LiveAuthzNoRolesProvisioned")}
              </span>
            )}
          </div>

          {data.skippedRoles.length > 0 && (
            <>
              <span aria-hidden="true" className="text-border-strong">
                ·
              </span>
              <div className="flex flex-wrap items-baseline gap-x-2 gap-y-1">
                <span className="text-[11px] text-muted-foreground">
                  {translate("agent:v15LiveAuthzSkippedRoles")}
                </span>
                <span className="font-mono text-[11px] text-muted-foreground">
                  {data.skippedRoles.join(" · ")}
                </span>
              </div>
            </>
          )}
        </div>
      )}

      {/* ManagedLiveStack status / degradation line */}
      {data.stack && (
        <div
          data-live-stack-status={data.stack.status}
          className={cn(
            "space-y-1.5 border-l-2 pl-3 text-xs",
            data.stack.status === "booted"
              ? "border-success/60"
              : data.stack.status === "degraded"
                ? "border-warning/75"
                : "border-border",
          )}
        >
          <div className="flex flex-wrap items-baseline justify-between gap-x-4 gap-y-1">
            <div className="flex min-w-0 flex-wrap items-center gap-x-2 gap-y-0.5">
              <span
                aria-hidden="true"
                className={cn(
                  "size-1.5 shrink-0 rounded-full",
                  data.stack.status === "booted"
                    ? "bg-success"
                    : data.stack.status === "degraded"
                      ? "bg-warning"
                      : "bg-muted-foreground/60",
                )}
              />
              <span className="font-mono text-[11px] font-semibold text-foreground">
                {data.stack.mode === "external_staging"
                  ? translate("agent:v15LiveStackExternalLabel")
                  : translate("agent:v15LiveStackLabel")}
              </span>
              <span
                className={cn(
                  "text-[11px] font-medium",
                  data.stack.status === "booted"
                    ? "text-success"
                    : data.stack.status === "degraded"
                      ? "text-warning"
                      : "text-muted-foreground",
                )}
              >
                {data.stack.status === "booted"
                  ? translate("agent:v15LiveStackBooted")
                  : data.stack.status === "degraded"
                    ? translate("agent:v15LiveStackDegraded")
                    : translate("agent:skipped")}
              </span>
            </div>
            <span className="font-mono text-[11px] tabular-nums text-muted-foreground">
              {translate("agent:v15LiveStackStats", {
                attempted: data.stack.attempted,
                reproduced: data.stack.liveReproduced,
                unrepro: data.stack.unreproducible,
                envError: data.stack.envError,
              })}
            </span>
          </div>

          {data.stack.reason && (
            <p className="break-words text-[11px] text-muted-foreground">
              {data.stack.reason}
            </p>
          )}

          {data.stack.errorHeadline && (
            <div className="space-y-1">
              <p className="break-words font-mono text-[11px] text-muted-foreground">
                {data.stack.errorHeadline}
              </p>
              {data.stack.errorDetail && (
                <details className="text-[11px]">
                  <summary className="w-fit cursor-pointer font-medium text-muted-foreground hover:text-foreground">
                    {translate("agent:v15LiveStackDetailsToggle")}
                  </summary>
                  <pre className="mt-1 max-h-40 overflow-auto whitespace-pre-wrap break-all border border-border/50 bg-surface-sunken/70 p-2 font-mono text-[11px] text-muted-foreground">
                    {data.stack.errorDetail}
                  </pre>
                </details>
              )}
            </div>
          )}
        </div>
      )}

      {/* Optional expandable anomaly route list (route & verdict only — zero raw HTTP headers/cookies/bodies) */}
      {data.anomalies.length > 0 && (
        <div className="space-y-2">
          <button
            type="button"
            aria-expanded={expandAuthzAnomalies}
            onClick={() => setExpandAuthzAnomalies((prev) => !prev)}
            className="inline-flex items-center gap-1 text-xs font-medium text-muted-foreground transition-colors hover:text-foreground"
          >
            <span>
              {expandAuthzAnomalies
                ? translate("agent:v15LiveAuthzCollapseAnomalies")
                : translate("agent:v15LiveAuthzExpandAnomalies", {
                    value: data.anomalies.length,
                  })}
            </span>
            <ChevronDown
              className={cn(
                "size-3.5 transition-transform",
                expandAuthzAnomalies && "rotate-180",
              )}
            />
          </button>

          {expandAuthzAnomalies && (
            <ul className="divide-y divide-border/40 border-y border-border/50 text-xs">
              {data.anomalies.map((row, idx) => {
                const verdictKey = AUTHZ_VERDICT_KEY[row.verdict];
                const verdictText = verdictKey ? translate(verdictKey) : row.verdict;
                return (
                  <li
                    key={`${row.verdict}-${row.method}-${row.route}-${idx}`}
                    className="space-y-0.5 py-2"
                  >
                    <div className="flex flex-wrap items-baseline justify-between gap-2">
                      <div className="flex min-w-0 flex-wrap items-center gap-x-2.5 gap-y-0.5">
                        <span className="inline-flex shrink-0 items-center gap-1.5 font-medium text-severity-critical">
                          <span
                            aria-hidden="true"
                            className="size-1.5 rounded-full bg-severity-critical"
                          />
                          {verdictText}
                        </span>
                        <span className="break-all font-mono font-semibold text-foreground">
                          {[row.method, row.route].filter(Boolean).join(" ")}
                        </span>
                      </div>
                      {row.loc && (
                        <span className="break-all font-mono text-[11px] text-muted-foreground">
                          {row.loc}
                        </span>
                      )}
                    </div>
                    {row.reason && (
                      <p className="pl-3 text-[11px] text-muted-foreground">{row.reason}</p>
                    )}
                  </li>
                );
              })}
            </ul>
          )}
        </div>
      )}
    </section>
  );
}
