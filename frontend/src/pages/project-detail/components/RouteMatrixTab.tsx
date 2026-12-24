import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { useTranslation } from "react-i18next";
import { useNavigate } from "react-router-dom";
import { AlertTriangle, RefreshCw, Route, Search, ShieldCheck } from "lucide-react";

import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import {
  getProjectRouteMatrix,
  type RouteGuardStatus,
  type RouteMatrixResponse,
} from "@/shared/api/routeMatrix";

type GuardFilter = "all" | RouteGuardStatus;

const GUARD_STATUS_ORDER: ReadonlyArray<RouteGuardStatus> = [
  "explicit_authz",
  "authenticated_only",
  "router_inherited",
  "public_declared",
  "missing_guard",
  "unknown",
];

const GUARD_STYLES: Record<RouteGuardStatus, { dot: string; text: string; labelKey: string }> = {
  explicit_authz: {
    dot: "bg-emerald-500",
    text: "text-emerald-700 dark:text-emerald-400",
    labelKey: "projects:routeMatrixGuardExplicitAuthz",
  },
  authenticated_only: {
    dot: "bg-sky-500",
    text: "text-sky-700 dark:text-sky-400",
    labelKey: "projects:routeMatrixGuardAuthenticatedOnly",
  },
  router_inherited: {
    dot: "bg-sky-500",
    text: "text-sky-700 dark:text-sky-400",
    labelKey: "projects:routeMatrixGuardRouterInherited",
  },
  public_declared: {
    dot: "bg-muted-foreground/50",
    text: "text-muted-foreground",
    labelKey: "projects:routeMatrixGuardPublicDeclared",
  },
  missing_guard: {
    dot: "bg-rose-500",
    text: "text-rose-700 dark:text-rose-400",
    labelKey: "projects:routeMatrixGuardMissingGuard",
  },
  unknown: {
    dot: "bg-amber-500",
    text: "text-amber-700 dark:text-amber-400",
    labelKey: "projects:routeMatrixGuardUnknown",
  },
};

function extractErrorMessage(error: unknown, fallback: string): string {
  if (error && typeof error === "object" && "response" in error) {
    const detail = (error as { response?: { data?: { detail?: unknown } } }).response?.data?.detail;
    if (typeof detail === "string" && detail.trim()) return detail;
  }
  if (error instanceof Error && error.message.trim()) return error.message;
  return fallback;
}

function GuardStatusIndicator({ status }: { status: RouteGuardStatus }) {
  const { t: translate } = useTranslation();
  const style = GUARD_STYLES[status] ?? GUARD_STYLES.unknown;
  return (
    <span className="inline-flex items-center gap-1.5 font-mono text-xs font-medium whitespace-nowrap">
      <span aria-hidden="true" className={`h-2 w-2 shrink-0 rounded-full ${style.dot}`} />
      <span className={style.text}>{translate(style.labelKey)}</span>
    </span>
  );
}

export function RouteMatrixTab({ projectId }: { projectId: string }) {
  const { t: translate } = useTranslation();
  const navigate = useNavigate();

  const [matrix, setMatrix] = useState<RouteMatrixResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [searchQuery, setSearchQuery] = useState("");
  const [guardFilter, setGuardFilter] = useState<GuardFilter>("all");
  const [anomaliesOnly, setAnomaliesOnly] = useState(false);

  const requestIdRef = useRef(0);

  const loadMatrix = useCallback(async () => {
    const requestId = ++requestIdRef.current;
    setLoading(true);
    setLoadError(null);
    try {
      const data = await getProjectRouteMatrix(projectId);
      if (requestId === requestIdRef.current) {
        setMatrix(data);
      }
    } catch (error) {
      if (requestId === requestIdRef.current) {
        setLoadError(extractErrorMessage(error, translate("projects:routeMatrixLoadFailed")));
      }
    } finally {
      if (requestId === requestIdRef.current) {
        setLoading(false);
      }
    }
  }, [projectId, translate]);

  useEffect(() => {
    void loadMatrix();
    return () => {
      requestIdRef.current += 1;
    };
  }, [loadMatrix]);

  const filteredRoutes = useMemo(() => {
    if (!matrix) return [];
    const term = searchQuery.trim().toLowerCase();
    return matrix.routes.filter((route) => {
      if (guardFilter !== "all" && route.guard_status !== guardFilter) return false;
      if (anomaliesOnly && !route.anomaly) return false;
      if (!term) return true;
      return (
        route.path.toLowerCase().includes(term) ||
        route.file_path.toLowerCase().includes(term) ||
        route.handler.toLowerCase().includes(term) ||
        route.framework.toLowerCase().includes(term) ||
        route.method.toLowerCase().includes(term)
      );
    });
  }, [matrix, searchQuery, guardFilter, anomaliesOnly]);

  const handleResetFilters = () => {
    setSearchQuery("");
    setGuardFilter("all");
    setAnomaliesOnly(false);
  };

  const handleAuditRoute = (filePath: string) => {
    navigate(
      `/agent-audit?projectId=${encodeURIComponent(projectId)}&targetFile=${encodeURIComponent(filePath)}`,
    );
  };

  if (loading && !matrix) {
    return (
      <div className="flex items-center justify-center py-12" role="status" aria-label={translate("common:loading")}>
        <div className="loading-spinner" />
      </div>
    );
  }

  if (loadError && !matrix) {
    return (
      <div className="space-y-4">
        <div
          role="alert"
          className="border-l-2 border-rose-500/60 bg-rose-500/5 px-4 py-3 flex items-start gap-3"
        >
          <AlertTriangle className="h-4 w-4 text-rose-700 dark:text-rose-400 mt-0.5 shrink-0" />
          <p className="text-sm text-rose-700 dark:text-rose-300/90">{loadError}</p>
        </div>
        <Button
          type="button"
          variant="outline"
          size="sm"
          onClick={() => void loadMatrix()}
          className="cyber-btn-ghost h-8"
        >
          <RefreshCw className="h-3.5 w-3.5 mr-2" />
          {translate("common:retry")}
        </Button>
      </div>
    );
  }

  if (!matrix) return null;

  const { summary } = matrix;
  const protectedCount =
    summary.explicit_authz + summary.authenticated_only + summary.router_inherited;
  const hasActiveFilters = Boolean(searchQuery.trim()) || guardFilter !== "all" || anomaliesOnly;

  return (
    <div className="divide-y divide-border/60">
      {/* Header */}
      <section className="pb-4 flex flex-wrap items-center justify-between gap-3">
        <div className="flex flex-wrap items-center gap-x-3 gap-y-1 min-w-0">
          <Route className="w-4 h-4 text-primary shrink-0" />
          <h3 className="text-sm font-semibold tracking-tight text-foreground">
            {translate("projects:routeMatrixTitle")}
          </h3>
          <span className="text-xs font-mono text-muted-foreground tabular-nums">
            {translate("projects:routeMatrixFilesScanned", { count: matrix.files_scanned })}
          </span>
          {matrix.frameworks.length > 0 && (
            <span className="text-xs font-mono text-muted-foreground">
              {matrix.frameworks.join(" · ")}
            </span>
          )}
        </div>
        <Button
          type="button"
          variant="outline"
          size="sm"
          onClick={() => void loadMatrix()}
          disabled={loading}
          className="cyber-btn-ghost h-8"
        >
          <RefreshCw className={`h-3.5 w-3.5 mr-2 ${loading ? "animate-spin" : ""}`} />
          {translate("common:refresh")}
        </Button>
      </section>

      {loadError && (
        <div
          role="alert"
          className="py-3"
        >
          <div className="border-l-2 border-rose-500/60 bg-rose-500/5 px-4 py-2.5 flex items-start gap-2.5">
            <AlertTriangle className="h-4 w-4 text-rose-700 dark:text-rose-400 mt-0.5 shrink-0" />
            <p className="text-xs text-rose-700 dark:text-rose-300/90">{loadError}</p>
          </div>
        </div>
      )}

      {/* Summary Row */}
      <section className="py-5 grid grid-cols-2 sm:grid-cols-4 gap-y-4 sm:gap-y-0 sm:divide-x sm:divide-border/60">
        <div className="pr-4 sm:px-5 sm:first:pl-0 sm:last:pr-0">
          <p className="text-xs text-muted-foreground">{translate("projects:routeMatrixSummaryTotal")}</p>
          <p className="font-mono text-xl font-semibold text-foreground tabular-nums mt-1">
            {summary.total_routes}
          </p>
        </div>
        <div className="pr-4 sm:px-5 sm:first:pl-0 sm:last:pr-0">
          <p className="text-xs text-muted-foreground">{translate("projects:routeMatrixSummaryProtected")}</p>
          <p className="font-mono text-xl font-semibold text-emerald-700 dark:text-emerald-400 tabular-nums mt-1">
            {protectedCount}
          </p>
        </div>
        <div className="pr-4 sm:px-5 sm:first:pl-0 sm:last:pr-0">
          <p className="text-xs text-muted-foreground">{translate("projects:routeMatrixSummaryMissingGuard")}</p>
          <p
            className={`font-mono text-xl font-semibold tabular-nums mt-1 ${
              summary.missing_guard > 0 ? "text-rose-700 dark:text-rose-400" : "text-foreground"
            }`}
          >
            {summary.missing_guard}
          </p>
        </div>
        <div className="pr-4 sm:px-5 sm:first:pl-0 sm:last:pr-0">
          <p className="text-xs text-muted-foreground">{translate("projects:routeMatrixSummaryAnomalies")}</p>
          <p
            className={`font-mono text-xl font-semibold tabular-nums mt-1 ${
              summary.anomalies > 0 ? "text-amber-700 dark:text-amber-400" : "text-foreground"
            }`}
          >
            {summary.anomalies}
          </p>
        </div>
      </section>

      {/* Filter Controls */}
      <section className="py-4 flex flex-wrap items-center gap-3">
        <div className="relative flex-1 min-w-[200px] max-w-sm">
          <Search className="w-3.5 h-3.5 text-muted-foreground absolute left-2.5 top-1/2 -translate-y-1/2 pointer-events-none" />
          <Input
            type="search"
            value={searchQuery}
            onChange={(e) => setSearchQuery(e.target.value)}
            aria-label={translate("projects:routeMatrixSearchPlaceholder")}
            placeholder={translate("projects:routeMatrixSearchPlaceholder")}
            className="cyber-input h-8 pl-8 text-xs font-mono"
          />
        </div>

        <select
          value={guardFilter}
          onChange={(e) => setGuardFilter(e.target.value as GuardFilter)}
          aria-label={translate("projects:routeMatrixFilterGuard")}
          className="h-8 rounded border border-border/70 bg-transparent px-2.5 text-xs font-mono text-foreground focus:outline-none focus:ring-1 focus:ring-primary"
        >
          <option value="all" className="bg-background text-foreground">
            {translate("projects:routeMatrixFilterAllGuards")}
          </option>
          {GUARD_STATUS_ORDER.map((status) => (
            <option key={status} value={status} className="bg-background text-foreground">
              {translate(GUARD_STYLES[status].labelKey)}
            </option>
          ))}
        </select>

        <Button
          type="button"
          variant="outline"
          size="sm"
          aria-pressed={anomaliesOnly}
          onClick={() => setAnomaliesOnly((prev) => !prev)}
          className={`h-8 px-3 text-xs font-mono ${
            anomaliesOnly
              ? "border-amber-500/60 bg-amber-500/10 text-amber-800 hover:bg-amber-500/15 dark:text-amber-300"
              : "cyber-btn-ghost"
          }`}
        >
          <AlertTriangle className="h-3.5 w-3.5 mr-1.5" />
          {translate("projects:routeMatrixAnomaliesOnly")}
        </Button>

        {hasActiveFilters && (
          <Button
            type="button"
            variant="ghost"
            size="sm"
            onClick={handleResetFilters}
            className="h-8 px-2 text-xs text-muted-foreground hover:text-foreground"
          >
            {translate("common:reset")}
          </Button>
        )}

        <span className="ml-auto text-xs font-mono text-muted-foreground tabular-nums">
          {translate("projects:routeMatrixShowingCount", {
            shown: filteredRoutes.length,
            total: matrix.routes.length,
          })}
        </span>
      </section>

      {/* Routes Table */}
      <section className="pt-2">
        {matrix.routes.length === 0 ? (
          <div className="py-16 text-center">
            <ShieldCheck className="w-10 h-10 text-muted-foreground/70 mx-auto mb-3" />
            <h4 className="text-sm font-semibold text-foreground mb-1">
              {translate("projects:routeMatrixEmptyTitle")}
            </h4>
            <p className="text-xs text-muted-foreground font-mono">
              {translate("projects:routeMatrixEmptyDesc")}
            </p>
          </div>
        ) : filteredRoutes.length === 0 ? (
          <div className="py-12 text-center space-y-3">
            <p className="text-sm text-muted-foreground font-mono">
              {translate("projects:routeMatrixNoMatches")}
            </p>
            <Button
              type="button"
              variant="outline"
              size="sm"
              onClick={handleResetFilters}
              className="cyber-btn-ghost h-8"
            >
              {translate("common:reset")}
            </Button>
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="border-b border-border/60 text-xs font-medium uppercase tracking-wider text-muted-foreground">
                  <th className="py-2 pr-4">{translate("projects:routeMatrixColMethod")}</th>
                  <th className="py-2 pr-4">{translate("projects:routeMatrixColPath")}</th>
                  <th className="py-2 pr-4">{translate("projects:routeMatrixColLocation")}</th>
                  <th className="py-2 pr-4">{translate("projects:routeMatrixColFramework")}</th>
                  <th className="py-2 pr-4">{translate("projects:routeMatrixColGuard")}</th>
                  <th className="py-2 pr-4">{translate("projects:routeMatrixColGuards")}</th>
                  <th className="py-2 text-right">{translate("projects:routeMatrixColAction")}</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-border/50">
                {filteredRoutes.map((route, index) => (
                  <tr
                    key={`${route.method}:${route.path}:${route.file_path}:${route.line}:${index}`}
                    className={`align-top ${route.anomaly ? "bg-amber-500/5" : "hover:bg-surface-hover/20"}`}
                  >
                    <td className="py-3 pr-4 font-mono text-xs font-semibold uppercase text-foreground whitespace-nowrap">
                      {route.method}
                    </td>
                    <td className="py-3 pr-4 min-w-[220px]">
                      <p className="font-mono text-xs font-medium text-foreground break-all">
                        {route.path}
                      </p>
                      <p className="text-xs text-muted-foreground font-mono mt-0.5 break-all">
                        {route.handler || "—"}
                      </p>
                      {route.anomaly && route.anomaly_reason && (
                        <p className="mt-1.5 flex items-start gap-1.5 text-xs text-amber-800 dark:text-amber-300">
                          <AlertTriangle className="h-3.5 w-3.5 mt-0.5 shrink-0" />
                          <span>{route.anomaly_reason}</span>
                        </p>
                      )}
                      {route.anomaly && route.recommended_action && (
                        <p className="mt-0.5 pl-5 text-xs text-muted-foreground">
                          {route.recommended_action}
                        </p>
                      )}
                    </td>
                    <td className="py-3 pr-4 font-mono text-xs text-muted-foreground break-all min-w-[180px]">
                      {route.file_path}:{route.line}
                    </td>
                    <td className="py-3 pr-4 font-mono text-xs text-muted-foreground whitespace-nowrap">
                      {route.framework}
                    </td>
                    <td className="py-3 pr-4 whitespace-nowrap">
                      <GuardStatusIndicator status={route.guard_status} />
                    </td>
                    <td className="py-3 pr-4 font-mono text-xs text-muted-foreground min-w-[140px]">
                      {route.guards.length > 0 ? route.guards.join(", ") : "—"}
                    </td>
                    <td className="py-3 text-right whitespace-nowrap">
                      <Button
                        type="button"
                        variant="outline"
                        size="sm"
                        onClick={() => handleAuditRoute(route.file_path)}
                        className="cyber-btn-ghost h-7 px-2.5 text-xs"
                      >
                        {translate("projects:routeMatrixAuditRoute")}
                      </Button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </div>
  );
}
