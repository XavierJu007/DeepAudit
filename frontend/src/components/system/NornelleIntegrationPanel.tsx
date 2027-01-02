import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { useTranslation } from "react-i18next";
import {
  Activity,
  AlertTriangle,
  Check,
  Copy,
  Link2,
  RefreshCw,
  ShieldCheck,
  Trash2,
} from "lucide-react";
import { toast } from "sonner";

import { Button } from "@/components/ui/button";
import { useAuth } from "@/shared/context/AuthContext";
import {
  nornelleIntegrationApi,
  type NornelleIntegrationStatus,
  type NornelleSelfCheckResult,
} from "@/shared/api/nornelleIntegration";

const DEFAULT_ENDPOINTS = {
  stream_ndjson: "/api/v1/stream",
  stream_grpc: "/shadowlens.v1.StreamService/LiveStream",
  mcp_http: "/api/v1/mcp",
};

function resolveEndpointUrl(origin: string, path: string): string {
  if (/^https?:\/\//i.test(path)) return path;
  return `${origin}${path.startsWith("/") ? path : `/${path}`}`;
}

function formatTimestamp(iso: string): string {
  const parsed = new Date(iso);
  if (Number.isNaN(parsed.getTime())) return iso;
  return parsed.toLocaleString();
}

function formatLatencyMs(ms: number): string {
  return `${Number.isFinite(ms) ? ms.toFixed(1) : "0.0"} ms`;
}

function formatHitRate(rate: number): string {
  return `${(Number.isFinite(rate) ? rate * 100 : 0).toFixed(1)}%`;
}

function extractErrorMessage(error: unknown, fallback: string): string {
  if (error && typeof error === "object" && "response" in error) {
    const detail = (error as { response?: { data?: { detail?: unknown } } }).response?.data?.detail;
    if (typeof detail === "string" && detail.trim()) return detail;
  }
  if (error instanceof Error && error.message.trim()) return error.message;
  return fallback;
}

function getCheckTone(status: string): { dot: string; text: string; labelKey: string } {
  const normalized = status.trim().toLowerCase();
  if (normalized === "pass" || normalized === "ok" || normalized === "ready") {
    return {
      dot: "bg-emerald-500",
      text: "text-emerald-700 dark:text-emerald-400",
      labelKey: "system:nornelleCheckPass",
    };
  }
  if (normalized === "warn" || normalized === "warning" || normalized === "degraded") {
    return {
      dot: "bg-amber-500",
      text: "text-amber-700 dark:text-amber-400",
      labelKey: "system:nornelleCheckWarn",
    };
  }
  return {
    dot: "bg-rose-500",
    text: "text-rose-700 dark:text-rose-400",
    labelKey: "system:nornelleCheckFail",
  };
}

export function NornelleIntegrationPanel() {
  const { t: translate } = useTranslation();
  const { isAdmin } = useAuth();

  const [status, setStatus] = useState<NornelleIntegrationStatus | null>(null);
  const [loading, setLoading] = useState(true);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [checking, setChecking] = useState(false);
  const [selfCheck, setSelfCheck] = useState<NornelleSelfCheckResult | null>(null);
  const [clearingCache, setClearingCache] = useState(false);
  const [copiedKey, setCopiedKey] = useState<string | null>(null);

  const requestIdRef = useRef(0);
  const copyTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);

  const loadStatus = useCallback(async () => {
    const requestId = ++requestIdRef.current;
    setLoading(true);
    setLoadError(null);
    try {
      const data = await nornelleIntegrationApi.getStatus();
      if (requestId === requestIdRef.current) {
        setStatus(data);
      }
    } catch (error) {
      if (requestId === requestIdRef.current) {
        setLoadError(extractErrorMessage(error, translate("system:nornelleLoadFailed")));
      }
    } finally {
      if (requestId === requestIdRef.current) {
        setLoading(false);
      }
    }
  }, [translate]);

  useEffect(() => {
    void loadStatus();
    return () => {
      requestIdRef.current += 1;
      if (copyTimerRef.current) {
        clearTimeout(copyTimerRef.current);
      }
    };
  }, [loadStatus]);

  const endpoints = useMemo(() => {
    const origin = window.location.origin;
    return [
      {
        key: "stream_ndjson",
        labelKey: "system:nornelleEndpointNdjson",
        url: resolveEndpointUrl(
          origin,
          status?.endpoints.stream_ndjson || DEFAULT_ENDPOINTS.stream_ndjson,
        ),
      },
      {
        key: "stream_grpc",
        labelKey: "system:nornelleEndpointGrpc",
        url: resolveEndpointUrl(
          origin,
          status?.endpoints.stream_grpc || DEFAULT_ENDPOINTS.stream_grpc,
        ),
      },
      {
        key: "mcp_http",
        labelKey: "system:nornelleEndpointMcp",
        url: resolveEndpointUrl(
          origin,
          status?.endpoints.mcp_http || DEFAULT_ENDPOINTS.mcp_http,
        ),
      },
    ];
  }, [status?.endpoints]);

  const handleCopy = async (key: string, label: string, url: string) => {
    try {
      await navigator.clipboard.writeText(url);
      setCopiedKey(key);
      if (copyTimerRef.current) {
        clearTimeout(copyTimerRef.current);
      }
      copyTimerRef.current = setTimeout(() => {
        setCopiedKey((current) => (current === key ? null : current));
      }, 2000);
      toast.success(translate("system:nornelleEndpointCopied", { label }));
    } catch {
      toast.error(translate("system:nornelleCopyFailed"));
    }
  };

  const handleSelfCheck = async () => {
    if (checking) return;
    setChecking(true);
    try {
      const result = await nornelleIntegrationApi.runSelfCheck();
      setSelfCheck(result);
      if (result.ok) {
        toast.success(translate("system:nornelleSelfCheckPassed"));
      } else {
        toast.error(translate("system:nornelleSelfCheckFailed"));
      }
    } catch (error) {
      const message = extractErrorMessage(error, translate("common:unknown"));
      toast.error(translate("system:nornelleSelfCheckError", { message }));
    } finally {
      setChecking(false);
    }
  };

  const handleClearCache = async () => {
    if (!isAdmin || clearingCache) return;
    setClearingCache(true);
    try {
      const result = await nornelleIntegrationApi.clearCache();
      toast.success(translate("system:nornelleCacheCleared", { count: result.cleared }));
      setStatus((prev) => (prev ? { ...prev, cache: result.cache } : prev));
      await loadStatus();
    } catch (error) {
      const message = extractErrorMessage(error, translate("common:unknown"));
      toast.error(translate("system:nornelleCacheClearFailed", { message }));
    } finally {
      setClearingCache(false);
    }
  };

  const cacheHits = status?.cache.hits ?? 0;
  const cacheTotal = cacheHits + (status?.cache.misses ?? 0);
  const sessions = status?.stream.sessions ?? [];
  const recentEvents = status?.stream.recent_events ?? [];

  return (
    <div className="divide-y divide-border/60">
      {/* 1. Connection Endpoints & Quick Copy */}
      <section className="pb-6 space-y-4">
        <div className="flex flex-wrap items-start justify-between gap-3">
          <div className="space-y-1">
            <div className="flex flex-wrap items-center gap-2.5">
              <Link2 className="w-4 h-4 text-primary shrink-0" />
              <h3 className="text-sm font-semibold uppercase tracking-wider text-foreground">
                {translate("system:nornelleBridgeTitle")}
              </h3>
              {status?.protocol_version && (
                <span className="font-mono text-xs text-muted-foreground">
                  {status.protocol_version}
                </span>
              )}
            </div>
            <p className="text-xs text-muted-foreground">
              {translate("system:nornelleBridgeDescription")}
            </p>
          </div>

          <div className="flex items-center gap-2 shrink-0">
            <Button
              type="button"
              variant="outline"
              size="sm"
              onClick={() => void handleSelfCheck()}
              disabled={checking}
              className="cyber-btn-ghost h-8"
            >
              <ShieldCheck className="h-3.5 w-3.5 mr-1.5" />
              {checking ? translate("system:nornelleSelfChecking") : translate("system:nornelleSelfCheck")}
            </Button>
            <Button
              type="button"
              variant="outline"
              size="sm"
              onClick={() => void loadStatus()}
              disabled={loading}
              className="cyber-btn-ghost h-8"
            >
              <RefreshCw className={`h-3.5 w-3.5 mr-1.5 ${loading ? "animate-spin" : ""}`} />
              {translate("system:nornelleRefresh")}
            </Button>
          </div>
        </div>

        {loadError && (
          <div
            role="alert"
            className="border-l-2 border-rose-500/60 bg-rose-500/5 px-4 py-3 flex flex-wrap items-center justify-between gap-3 text-xs text-rose-800 dark:text-rose-200/90"
          >
            <div className="flex items-center gap-2 min-w-0">
              <AlertTriangle className="h-4 w-4 text-rose-600 dark:text-rose-400 shrink-0" />
              <span className="break-words">{loadError}</span>
            </div>
            <Button
              type="button"
              variant="outline"
              size="sm"
              onClick={() => void loadStatus()}
              className="cyber-btn-ghost h-7 px-2.5 text-xs shrink-0"
            >
              {translate("system:nornelleRetry")}
            </Button>
          </div>
        )}

        <ul className="divide-y divide-border/50 border-t border-border/50">
          {endpoints.map((ep) => {
            const label = translate(ep.labelKey);
            return (
              <li
                key={ep.key}
                className="flex flex-wrap items-center justify-between gap-3 py-3"
              >
                <div className="min-w-0 space-y-1">
                  <p className="text-xs font-medium uppercase tracking-wider text-muted-foreground">
                    {label}
                  </p>
                  <code className="block font-mono text-sm font-medium text-foreground break-all">
                    {ep.url}
                  </code>
                </div>
                <Button
                  type="button"
                  variant="outline"
                  size="sm"
                  aria-label={translate("system:nornelleCopyEndpointAria", { label })}
                  onClick={() => void handleCopy(ep.key, label, ep.url)}
                  className="cyber-btn-ghost h-8 shrink-0"
                >
                  {copiedKey === ep.key ? (
                    <Check className="h-3.5 w-3.5 mr-1.5 text-emerald-600 dark:text-emerald-400" />
                  ) : (
                    <Copy className="h-3.5 w-3.5 mr-1.5" />
                  )}
                  {translate("system:nornelleCopy")}
                </Button>
              </li>
            );
          })}
        </ul>
      </section>

      {/* 2. Live Telemetry Strip */}
      <section className="py-6 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2.5">
            <Activity className="w-4 h-4 text-emerald-700 dark:text-emerald-400 shrink-0" />
            <h4 className="text-sm font-semibold uppercase tracking-wider text-foreground">
              {translate("system:nornelleTelemetryTitle")}
            </h4>
          </div>
          {status?.capabilities?.length ? (
            <p className="font-mono text-xs text-muted-foreground">
              {status.capabilities.join(" · ")}
            </p>
          ) : null}
        </div>

        <div className="grid grid-cols-2 lg:grid-cols-5 divide-y lg:divide-y-0 lg:divide-x divide-border/60 border-y border-border/60">
          <div className="py-3 lg:pr-4 space-y-1">
            <p className="text-xs font-medium uppercase tracking-wider text-muted-foreground">
              {translate("system:nornelleMetricActiveStreams")}
            </p>
            <p className="font-mono text-lg font-semibold text-foreground" data-testid="nornelle-active-streams">
              {status ? status.stream.active_connections : "—"}
            </p>
            <p className="font-mono text-xs text-muted-foreground">
              {status
                ? translate("system:nornelleMetricFramesSummary", {
                    inCount: status.stream.frames_in,
                    outCount: status.stream.frames_out,
                  })
                : "—"}
            </p>
          </div>

          <div className="py-3 pl-4 lg:px-4 space-y-1">
            <p className="text-xs font-medium uppercase tracking-wider text-muted-foreground">
              {translate("system:nornelleMetricReverseSlice")}
            </p>
            <p className="font-mono text-lg font-semibold text-foreground" data-testid="nornelle-reverse-slice">
              {status ? status.stream.reverse_slice_count : "—"}
            </p>
            <p className="font-mono text-xs text-muted-foreground">
              {status ? formatLatencyMs(status.stream.reverse_slice_avg_ms) : "—"}
            </p>
          </div>

          <div className="py-3 lg:px-4 space-y-1 col-span-2 lg:col-span-1">
            <p className="text-xs font-medium uppercase tracking-wider text-muted-foreground">
              {translate("system:nornelleMetricCacheHitRate")}
            </p>
            <p className="font-mono text-lg font-semibold text-foreground" data-testid="nornelle-cache-hit-rate">
              {status ? formatHitRate(status.cache.hit_rate) : "—"}
            </p>
            <div className="flex flex-wrap items-center justify-between gap-2">
              <span className="font-mono text-xs text-muted-foreground" data-testid="nornelle-cache-hits-total">
                {status ? `${cacheHits}/${cacheTotal}` : "—"}
              </span>
              {isAdmin && (
                <Button
                  type="button"
                  variant="ghost"
                  size="sm"
                  onClick={() => void handleClearCache()}
                  disabled={clearingCache}
                  className="h-6 px-1.5 text-xs text-muted-foreground hover:text-foreground"
                >
                  <Trash2 className="h-3 w-3 mr-1" />
                  {clearingCache
                    ? translate("system:nornelleClearingCache")
                    : translate("system:nornelleClearCache")}
                </Button>
              )}
            </div>
          </div>

          <div className="py-3 lg:px-4 space-y-1">
            <p className="text-xs font-medium uppercase tracking-wider text-muted-foreground">
              {translate("system:nornelleMetricDiffCone")}
            </p>
            <p className="font-mono text-lg font-semibold text-foreground" data-testid="nornelle-diff-cone">
              {status ? status.stream.diff_cone_count : "—"}
            </p>
            <p className="font-mono text-xs text-muted-foreground">
              {status
                ? translate("system:nornelleMetricCacheEntries", {
                    entries: status.cache.entries,
                    max: status.cache.max_entries,
                  })
                : "—"}
            </p>
          </div>

          <div className="py-3 pl-4 lg:pl-4 space-y-1">
            <p className="text-xs font-medium uppercase tracking-wider text-muted-foreground">
              {translate("system:nornelleMetricWritebacks")}
            </p>
            <p className="font-mono text-lg font-semibold text-foreground" data-testid="nornelle-writebacks">
              {status ? status.stream.verifypack_writebacks : "—"}
            </p>
            <p className="font-mono text-xs text-muted-foreground">
              {status
                ? translate("system:nornelleMetricHeartbeatsSummary", {
                    inCount: status.stream.heartbeats_in,
                    outCount: status.stream.heartbeats_out,
                  })
                : "—"}
            </p>
          </div>
        </div>
      </section>

      {/* 3. Active Stream Sessions & Recent Integration Events */}
      <section className="py-6 space-y-6">
        <div className="space-y-3">
          <h4 className="text-sm font-semibold uppercase tracking-wider text-foreground">
            {translate("system:nornelleSessionsTitle", { count: sessions.length })}
          </h4>

          {sessions.length === 0 ? (
            <p className="text-xs text-muted-foreground py-2">
              {loading && !status
                ? translate("system:nornelleLoading")
                : translate("system:nornelleNoSessions")}
            </p>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse">
                <thead>
                  <tr className="border-b border-border/60 text-xs font-medium uppercase tracking-wider text-muted-foreground">
                    <th className="py-2 pr-4">{translate("system:nornelleColSession")}</th>
                    <th className="py-2 pr-4">{translate("system:nornelleColUser")}</th>
                    <th className="py-2 pr-4">{translate("system:nornelleColTransport")}</th>
                    <th className="py-2 pr-4">{translate("system:nornelleColConnectedAt")}</th>
                    <th className="py-2 pr-4">{translate("system:nornelleColFrames")}</th>
                    <th className="py-2">{translate("system:nornelleColHeartbeats")}</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-border/50">
                  {sessions.map((session) => (
                    <tr key={session.session_id} className="align-top">
                      <td className="py-2.5 pr-4 font-mono text-xs font-medium text-foreground whitespace-nowrap">
                        {session.session_id}
                      </td>
                      <td className="py-2.5 pr-4 font-mono text-xs text-muted-foreground whitespace-nowrap">
                        {session.user_id}
                      </td>
                      <td className="py-2.5 pr-4 font-mono text-xs uppercase text-foreground whitespace-nowrap">
                        {session.transport}
                      </td>
                      <td className="py-2.5 pr-4 font-mono text-xs text-muted-foreground whitespace-nowrap">
                        {formatTimestamp(session.connected_at)}
                      </td>
                      <td className="py-2.5 pr-4 font-mono text-xs text-muted-foreground whitespace-nowrap">
                        {session.frames_in}/{session.frames_out}
                      </td>
                      <td className="py-2.5 font-mono text-xs text-muted-foreground whitespace-nowrap">
                        {session.heartbeats_in}/{session.heartbeats_out}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>

        <div className="pt-4 border-t border-border/50 space-y-3">
          <h4 className="text-sm font-semibold uppercase tracking-wider text-foreground">
            {translate("system:nornelleEventsTitle", { count: recentEvents.length })}
          </h4>

          {recentEvents.length === 0 ? (
            <p className="text-xs text-muted-foreground py-2">
              {loading && !status
                ? translate("system:nornelleLoading")
                : translate("system:nornelleNoEvents")}
            </p>
          ) : (
            <ul className="divide-y divide-border/50">
              {recentEvents.map((event, idx) => (
                <li
                  key={`${event.event_type}-${event.timestamp}-${idx}`}
                  className="flex flex-wrap items-baseline justify-between gap-x-4 gap-y-1 py-2.5"
                >
                  <div className="min-w-0 flex flex-wrap items-baseline gap-x-3 gap-y-0.5">
                    <span className="font-mono text-xs font-medium text-foreground">
                      {event.event_type}
                    </span>
                    {event.project_id && (
                      <span className="font-mono text-xs text-muted-foreground">
                        {event.project_id}
                      </span>
                    )}
                    <span className="text-xs text-muted-foreground break-words">
                      {event.summary}
                    </span>
                  </div>
                  <span className="font-mono text-xs text-muted-foreground whitespace-nowrap">
                    {formatTimestamp(event.timestamp)}
                  </span>
                </li>
              ))}
            </ul>
          )}
        </div>
      </section>

      {/* 4. Self-Check Diagnostics */}
      {selfCheck && (
        <section className="pt-6 space-y-4" data-testid="nornelle-self-check-section">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2.5">
              <ShieldCheck className="w-4 h-4 text-sky-700 dark:text-sky-400 shrink-0" />
              <h4 className="text-sm font-semibold uppercase tracking-wider text-foreground">
                {translate("system:nornelleSelfCheckTitle")}
              </h4>
              <span className="inline-flex items-center gap-1.5 font-mono text-xs font-medium uppercase">
                <span
                  aria-hidden="true"
                  className={`h-2 w-2 rounded-full ${selfCheck.ok ? "bg-emerald-500" : "bg-rose-500"}`}
                />
                <span
                  className={
                    selfCheck.ok
                      ? "text-emerald-700 dark:text-emerald-400"
                      : "text-rose-700 dark:text-rose-400"
                  }
                >
                  {selfCheck.ok
                    ? translate("system:nornelleCheckPass")
                    : translate("system:nornelleCheckFail")}
                </span>
              </span>
            </div>
            <span className="font-mono text-xs text-muted-foreground">
              {translate("system:nornelleCheckedAt", {
                time: formatTimestamp(selfCheck.checked_at),
              })}
            </span>
          </div>

          <ul className="divide-y divide-border/50">
            {selfCheck.checks.map((check) => {
              const tone = getCheckTone(check.status);
              return (
                <li
                  key={check.name}
                  className="flex flex-wrap items-baseline justify-between gap-x-4 gap-y-1 py-2.5"
                >
                  <div className="flex items-center gap-3 min-w-0">
                    <span className="inline-flex items-center gap-1.5 font-mono text-xs uppercase shrink-0">
                      <span aria-hidden="true" className={`h-2 w-2 rounded-full ${tone.dot}`} />
                      <span className={tone.text}>{translate(tone.labelKey)}</span>
                    </span>
                    <span className="font-mono text-xs font-medium text-foreground">
                      {check.name}
                    </span>
                  </div>
                  <span className="text-xs text-muted-foreground break-words">{check.detail}</span>
                </li>
              );
            })}
          </ul>
        </section>
      )}
    </div>
  );
}
