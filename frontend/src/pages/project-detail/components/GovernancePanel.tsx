import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { useTranslation } from "react-i18next";
import { AlertTriangle, Loader2, RefreshCw, RotateCcw, ShieldCheck, TrendingDown } from "lucide-react";
import { toast } from "sonner";

import { uiLocale } from "@/i18n";
import { Button } from "@/components/ui/button";
import {
  deleteProjectSuppression,
  getProjectHealthTrend,
  getProjectSuppressions,
  type HealthTrendPoint,
  type SuppressionRule,
} from "@/shared/api/governance";

export interface GovernancePanelProps {
  projectId: string;
  canTriage?: boolean;
}

function isRuleActive(rule: SuppressionRule): boolean {
  if (!rule.expires_at) return true;
  const ts = Date.parse(rule.expires_at);
  return Number.isFinite(ts) && ts > Date.now();
}

function formatDate(value: string | null | undefined): string {
  if (!value) return "";
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return value;
  return date.toLocaleDateString(uiLocale(), {
    year: "numeric",
    month: "short",
    day: "numeric",
  });
}

function domainLabel(domain: string, translate: (key: string) => string): string {
  switch (domain) {
    case "quality":
      return translate("projects:automationDomainQuality");
    case "performance":
      return translate("projects:automationDomainPerformance");
    case "all":
      return translate("projects:automationDomainAll");
    default:
      return translate("projects:automationDomainSecurity");
  }
}

function statusLabel(status: string, translate: (key: string) => string): string {
  switch (status) {
    case "false_positive":
      return translate("projects:governanceStatusFalsePositive");
    case "accepted_risk":
      return translate("projects:governanceStatusAcceptedRisk");
    case "wont_fix":
      return translate("projects:governanceStatusWontFix");
    default:
      return status;
  }
}

function extractError(error: unknown, fallback: string): string {
  if (error && typeof error === "object" && "response" in error) {
    const detail = (error as { response?: { data?: { detail?: unknown } } }).response?.data?.detail;
    if (typeof detail === "string" && detail.trim()) return detail;
  }
  if (error instanceof Error && error.message.trim()) return error.message;
  return fallback;
}

export function GovernancePanel({ projectId, canTriage = false }: GovernancePanelProps) {
  const { t: translate } = useTranslation();
  const [trend, setTrend] = useState<HealthTrendPoint[]>([]);
  const [rules, setRules] = useState<SuppressionRule[]>([]);
  const [activeOnly, setActiveOnly] = useState(false);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [revokingId, setRevokingId] = useState<string | null>(null);
  const requestIdRef = useRef(0);
  const projectIdRef = useRef(projectId);
  projectIdRef.current = projectId;

  const loadData = useCallback(
    async (signal?: AbortSignal) => {
      const requestId = ++requestIdRef.current;
      setLoading(true);
      setError(null);
      try {
        const [trendRes, rulesRes] = await Promise.all([
          getProjectHealthTrend(projectId, 20, signal),
          getProjectSuppressions(projectId, false, signal),
        ]);
        if (signal?.aborted || requestId !== requestIdRef.current) return;
        setTrend(Array.isArray(trendRes.points) ? trendRes.points : []);
        setRules(Array.isArray(rulesRes.items) ? rulesRes.items : []);
      } catch (err) {
        if (signal?.aborted || requestId !== requestIdRef.current) return;
        setError(extractError(err, translate("projects:governanceLoadFailed")));
      } finally {
        if (!signal?.aborted && requestId === requestIdRef.current) {
          setLoading(false);
        }
      }
    },
    [projectId, translate],
  );

  useEffect(() => {
    setTrend([]);
    setRules([]);
    setActiveOnly(false);
    setError(null);
    setRevokingId(null);
    const controller = new AbortController();
    void loadData(controller.signal);
    return () => {
      requestIdRef.current += 1;
      controller.abort();
    };
  }, [loadData]);

  const filteredRules = useMemo(
    () => (activeOnly ? rules.filter(isRuleActive) : rules),
    [rules, activeOnly],
  );

  const maxBarTotal = useMemo(
    () => Math.max(1, ...trend.map((pt) => pt.active_count + pt.suppressed_count)),
    [trend],
  );

  const latestPoint = trend.length > 0 ? trend[trend.length - 1] : null;

  async function handleRevoke(ruleId: string) {
    if (!canTriage || revokingId) return;
    const activeProject = projectId;
    setRevokingId(ruleId);
    try {
      await deleteProjectSuppression(activeProject, ruleId);
      if (projectIdRef.current !== activeProject) return;
      setRules((prev) => prev.filter((item) => item.id !== ruleId));
      toast.success(translate("projects:governanceRuleRevoked"));
      void loadData();
    } catch (err) {
      if (projectIdRef.current !== activeProject) return;
      toast.error(extractError(err, translate("projects:governanceRuleRevokeFailed")));
    } finally {
      if (projectIdRef.current === activeProject) setRevokingId(null);
    }
  }

  if (loading && trend.length === 0 && rules.length === 0) {
    return (
      <div className="flex items-center justify-center py-12" role="status" aria-label={translate("common:loading")}>
        <div className="loading-spinner" />
      </div>
    );
  }

  return (
    <div className="divide-y divide-border/60">
      <section className="pb-4 flex flex-wrap items-start justify-between gap-3">
        <div className="space-y-1 min-w-0">
          <div className="flex items-center gap-2">
            <TrendingDown className="w-4 h-4 text-primary shrink-0" />
            <h3 className="text-sm font-semibold tracking-tight text-foreground">
              {translate("projects:governanceTitle")}
            </h3>
          </div>
          <p className="text-xs text-muted-foreground">{translate("projects:governanceSubtitle")}</p>
        </div>
        <Button
          type="button"
          variant="outline"
          size="sm"
          onClick={() => void loadData()}
          disabled={loading}
          className="cyber-btn-ghost h-8 shrink-0"
        >
          <RefreshCw className={`h-3.5 w-3.5 mr-2 ${loading ? "animate-spin" : ""}`} />
          {translate("common:refresh")}
        </Button>
      </section>

      {error && (
        <section className="py-4">
          <div
            role="alert"
            className="border-l-2 border-rose-500/60 bg-rose-500/5 px-3 py-2 flex items-center justify-between gap-3 text-xs text-rose-700 dark:text-rose-300"
          >
            <span className="flex items-center gap-2">
              <AlertTriangle className="h-3.5 w-3.5 shrink-0" />
              {error}
            </span>
            <Button type="button" variant="ghost" size="sm" onClick={() => void loadData()} className="h-7 text-xs">
              {translate("common:retry")}
            </Button>
          </div>
        </section>
      )}

      {/* Cross-Run Health Trend */}
      <section className="py-6 space-y-5" aria-labelledby="governance-trend-heading">
        <div className="flex items-center gap-2">
          <h4 id="governance-trend-heading" className="text-sm font-semibold tracking-tight text-foreground">
            {translate("projects:governanceTrendHeading")}
          </h4>
          <span className="font-mono text-xs text-muted-foreground tabular-nums">{trend.length}</span>
        </div>

        <dl className="grid grid-cols-3 gap-y-3 sm:divide-x sm:divide-border/50 border-b border-border/50 pb-4">
          <div className="sm:pr-6">
            <dt className="stat-label">{translate("projects:governanceTrendTotalRuns")}</dt>
            <dd className="stat-value tabular-nums mt-1">{trend.length}</dd>
          </div>
          <div className="sm:px-6">
            <dt className="stat-label inline-flex items-center gap-1.5">
              <span aria-hidden="true" className="h-1.5 w-1.5 rounded-full bg-primary" />
              {translate("projects:governanceTrendLatestActive")}
            </dt>
            <dd className="stat-value tabular-nums mt-1 text-primary">{latestPoint?.active_count ?? 0}</dd>
          </div>
          <div className="sm:pl-6">
            <dt className="stat-label inline-flex items-center gap-1.5">
              <span aria-hidden="true" className="h-1.5 w-1.5 rounded-full bg-muted-foreground/60" />
              {translate("projects:governanceTrendLatestSuppressed")}
            </dt>
            <dd className="stat-value tabular-nums mt-1 text-muted-foreground">{latestPoint?.suppressed_count ?? 0}</dd>
          </div>
        </dl>

        {trend.length === 0 ? (
          <p className="py-2 text-xs font-mono text-muted-foreground">
            {translate("projects:governanceTrendEmpty")}
          </p>
        ) : (
          <div className="space-y-5">
            {/* Minimal stacked bar visual */}
            <div className="flex items-end gap-2 h-24 border-b border-border/60 pb-1 px-1" aria-label={translate("projects:governanceTrendHeading")}>
              {trend.map((pt) => {
                const total = pt.active_count + pt.suppressed_count;
                const activePct = Math.round((pt.active_count / maxBarTotal) * 100);
                const suppressedPct = Math.round((pt.suppressed_count / maxBarTotal) * 100);
                return (
                  <div
                    key={pt.task_id}
                    title={`${pt.task_id.slice(0, 8)} · ${pt.active_count} active / ${pt.suppressed_count} suppressed`}
                    className="flex-1 flex flex-col justify-end h-full min-w-[8px] max-w-[36px]"
                  >
                    {total === 0 ? (
                      <div className="h-[2px] w-full bg-border" />
                    ) : (
                      <>
                        {suppressedPct > 0 && (
                          <div
                            className="w-full bg-muted-foreground/35 transition-[height]"
                            style={{ height: `${Math.max(4, suppressedPct)}%` }}
                          />
                        )}
                        {activePct > 0 && (
                          <div
                            className="w-full bg-primary transition-[height]"
                            style={{ height: `${Math.max(4, activePct)}%` }}
                          />
                        )}
                      </>
                    )}
                  </div>
                );
              })}
            </div>

            <div className="overflow-x-auto border-y border-border/60">
              <table className="w-full min-w-[600px] border-collapse text-left text-xs">
                <thead>
                  <tr className="border-b border-border/60 text-[11px] font-medium text-muted-foreground">
                    <th scope="col" className="py-2 pr-4 font-medium">{translate("projects:governanceTrendColRun")}</th>
                    <th scope="col" className="px-3 py-2 font-medium">{translate("projects:governanceTrendColDomain")}</th>
                    <th scope="col" className="px-3 py-2 text-right font-medium">{translate("projects:governanceTrendColActive")}</th>
                    <th scope="col" className="px-3 py-2 text-right font-medium">{translate("projects:governanceTrendColSuppressed")}</th>
                    <th scope="col" className="px-3 py-2 text-right font-medium">{translate("projects:governanceTrendColSeverity")}</th>
                    <th scope="col" className="py-2 pl-3 text-right font-medium">{translate("projects:governanceTrendColDomains")}</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-border/40 font-mono tabular-nums">
                  {trend.map((pt) => (
                    <tr key={pt.task_id} className="hover:bg-surface-hover/30 transition-colors">
                      <td className="py-2.5 pr-4">
                        <span className="text-foreground">{pt.task_id.slice(0, 8)}</span>
                        {pt.created_at && (
                          <span className="ml-2 text-[11px] text-muted-foreground">{formatDate(pt.created_at)}</span>
                        )}
                      </td>
                      <td className="px-3 py-2.5 font-sans text-muted-foreground">
                        {domainLabel(pt.audit_domain, translate)}
                      </td>
                      <td className="px-3 py-2.5 text-right font-medium text-primary">{pt.active_count}</td>
                      <td className="px-3 py-2.5 text-right text-muted-foreground">{pt.suppressed_count}</td>
                      <td className="px-3 py-2.5 text-right text-muted-foreground">
                        {[
                          pt.by_severity?.critical ?? 0,
                          pt.by_severity?.high ?? 0,
                          pt.by_severity?.medium ?? 0,
                          pt.by_severity?.low ?? 0,
                        ].join(" / ")}
                      </td>
                      <td className="py-2.5 pl-3 text-right text-muted-foreground">
                        {[
                          pt.by_domain?.security ?? 0,
                          pt.by_domain?.quality ?? 0,
                          pt.by_domain?.performance ?? 0,
                        ].join(" / ")}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        )}
      </section>

      {/* Suppression Rules */}
      <section className="py-6 space-y-4" aria-labelledby="governance-suppressions-heading">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-2">
            <ShieldCheck className="w-4 h-4 text-primary shrink-0" />
            <h4 id="governance-suppressions-heading" className="text-sm font-semibold tracking-tight text-foreground">
              {translate("projects:governanceSuppressionsHeading")}
            </h4>
            <span className="font-mono text-xs text-muted-foreground tabular-nums">{filteredRules.length}</span>
          </div>
          <div className="flex items-center gap-4 border-b border-border/50 text-xs" role="group">
            {[
              { key: false, label: translate("projects:governanceFilterAll") },
              { key: true, label: translate("projects:governanceFilterActiveOnly") },
            ].map((opt) => (
              <button
                key={String(opt.key)}
                type="button"
                aria-pressed={activeOnly === opt.key}
                onClick={() => setActiveOnly(opt.key)}
                className={`-mb-px border-b-2 pb-1.5 transition-colors ${
                  activeOnly === opt.key
                    ? "border-primary font-medium text-foreground"
                    : "border-transparent text-muted-foreground hover:text-foreground"
                }`}
              >
                {opt.label}
              </button>
            ))}
          </div>
        </div>

        {filteredRules.length === 0 ? (
          <p className="py-2 text-xs font-mono text-muted-foreground">
            {translate("projects:governanceSuppressionsEmpty")}
          </p>
        ) : (
          <ul className="divide-y divide-border/50 border-y border-border/50">
            {filteredRules.map((rule) => {
              const active = isRuleActive(rule);
              const busy = revokingId === rule.id;
              return (
                <li
                  key={rule.id}
                  data-suppression-rule-id={rule.id}
                  className="py-3.5 flex flex-col gap-2 sm:flex-row sm:items-start sm:justify-between"
                >
                  <div className="min-w-0 flex-1 space-y-1">
                    <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
                      <span
                        className={`inline-flex items-center gap-1.5 text-xs font-medium ${
                          active ? "text-emerald-700 dark:text-emerald-400" : "text-muted-foreground"
                        }`}
                      >
                        <span
                          aria-hidden="true"
                          className={`h-1.5 w-1.5 rounded-full ${active ? "bg-emerald-500" : "bg-muted-foreground/50"}`}
                        />
                        {active ? translate("projects:governanceRuleActive") : translate("projects:governanceRuleExpired")}
                      </span>
                      <span className="text-sm font-medium text-foreground break-words">
                        {rule.finding_title || rule.rule_type || rule.fingerprint.slice(0, 12)}
                      </span>
                      <span className="text-xs text-muted-foreground">
                        {statusLabel(rule.status, translate)}
                      </span>
                      <span className="text-xs text-muted-foreground">
                        {domainLabel(rule.issue_domain, translate)}
                      </span>
                    </div>
                    <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-xs text-muted-foreground">
                      {rule.file_path && <span className="font-mono break-all">{rule.file_path}</span>}
                      {rule.reason && <span className="break-words">{rule.reason}</span>}
                      <span className="font-mono text-[11px] tabular-nums">
                        {rule.expires_at ? formatDate(rule.expires_at) : translate("projects:governanceRuleNoExpiry")}
                      </span>
                    </div>
                  </div>
                  {canTriage && (
                    <Button
                      type="button"
                      variant="outline"
                      size="sm"
                      disabled={busy}
                      onClick={() => void handleRevoke(rule.id)}
                      className="cyber-btn-ghost h-7 shrink-0 gap-1 px-2.5 text-xs"
                    >
                      {busy ? (
                        <Loader2 className="h-3 w-3 motion-safe:animate-spin" />
                      ) : (
                        <RotateCcw className="h-3 w-3" />
                      )}
                      {translate("projects:governanceRuleRevoke")}
                    </Button>
                  )}
                </li>
              );
            })}
          </ul>
        )}
      </section>
    </div>
  );
}
