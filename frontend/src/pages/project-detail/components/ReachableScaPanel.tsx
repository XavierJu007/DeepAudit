import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { useTranslation } from "react-i18next";
import { AlertTriangle, Loader2, PackageSearch, Play } from "lucide-react";

import { Button } from "@/components/ui/button";
import { Switch } from "@/components/ui/switch";
import {
  getProjectReachableSca,
  type ReachabilityStatus,
  type ReachableScaResponse,
} from "@/shared/api/governance";

export interface ReachableScaPanelProps {
  projectId: string;
}

type ReachabilityFilter = "all" | ReachabilityStatus;

function extractError(error: unknown, fallback: string): string {
  if (error && typeof error === "object" && "response" in error) {
    const detail = (error as { response?: { data?: { detail?: unknown } } }).response?.data?.detail;
    if (typeof detail === "string" && detail.trim()) return detail;
  }
  if (error instanceof Error && error.message.trim()) return error.message;
  return fallback;
}

function reachabilityMeta(status: ReachabilityStatus, translate: (key: string) => string) {
  switch (status) {
    case "reachable_confirmed":
      return {
        label: translate("projects:reachableScaConfirmed"),
        dot: "bg-rose-500",
        text: "text-rose-700 dark:text-rose-400",
      };
    case "imported_only":
      return {
        label: translate("projects:reachableScaImportedOnly"),
        dot: "bg-amber-500",
        text: "text-amber-700 dark:text-amber-400",
      };
    default:
      return {
        label: translate("projects:reachableScaUnreachable"),
        dot: "bg-muted-foreground/50",
        text: "text-muted-foreground",
      };
  }
}

function sourceLabel(source: string, translate: (key: string) => string): string {
  switch (source) {
    case "curated":
      return translate("projects:reachableScaSourceCurated");
    case "osv_online":
      return translate("projects:reachableScaSourceOsv");
    default:
      return translate("projects:reachableScaSourceOffline");
  }
}

function severityTextClass(severity: string): string {
  switch (severity.toLowerCase()) {
    case "critical":
      return "text-rose-700 dark:text-rose-400 font-semibold";
    case "high":
      return "text-orange-700 dark:text-orange-400 font-semibold";
    case "medium":
      return "text-amber-700 dark:text-amber-400 font-medium";
    default:
      return "text-muted-foreground";
  }
}

export function ReachableScaPanel({ projectId }: ReachableScaPanelProps) {
  const { t: translate } = useTranslation();
  const [onlineOsv, setOnlineOsv] = useState(false);
  const [scanning, setScanning] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<ReachableScaResponse | null>(null);
  const [filter, setFilter] = useState<ReachabilityFilter>("all");
  const abortRef = useRef<AbortController | null>(null);

  useEffect(() => {
    abortRef.current?.abort();
    setScanning(false);
    setError(null);
    setResult(null);
    setFilter("all");
    return () => {
      abortRef.current?.abort();
    };
  }, [projectId]);

  const runScan = useCallback(async () => {
    abortRef.current?.abort();
    const controller = new AbortController();
    abortRef.current = controller;
    setScanning(true);
    setError(null);
    try {
      const data = await getProjectReachableSca(projectId, onlineOsv, controller.signal);
      if (controller.signal.aborted || abortRef.current !== controller) return;
      setResult(data);
    } catch (err) {
      if (controller.signal.aborted || abortRef.current !== controller) return;
      setError(extractError(err, translate("projects:reachableScaLoadFailed")));
    } finally {
      if (!controller.signal.aborted && abortRef.current === controller) setScanning(false);
    }
  }, [projectId, onlineOsv, translate]);

  const filteredFindings = useMemo(() => {
    const items = result?.findings ?? [];
    if (filter === "all") return items;
    return items.filter((item) => item.reachability === filter);
  }, [result, filter]);

  const summary = result?.summary;

  return (
    <div className="divide-y divide-border/60">
      <section className="pb-5 flex flex-col gap-4 sm:flex-row sm:items-start sm:justify-between">
        <div className="space-y-1 min-w-0">
          <div className="flex items-center gap-2">
            <PackageSearch className="w-4 h-4 text-primary shrink-0" />
            <h3 className="text-sm font-semibold tracking-tight text-foreground">
              {translate("projects:reachableScaTitle")}
            </h3>
          </div>
          <p className="text-xs text-muted-foreground">{translate("projects:reachableScaSubtitle")}</p>
        </div>
        <div className="flex flex-wrap items-center gap-4 shrink-0">
          <div className="flex items-center gap-2">
            <Switch
              id="reachable-sca-osv"
              checked={onlineOsv}
              onCheckedChange={setOnlineOsv}
              disabled={scanning}
            />
            <label htmlFor="reachable-sca-osv" className="text-xs text-foreground cursor-pointer">
              {translate("projects:reachableScaOnlineOsv")}
            </label>
          </div>
          <Button
            type="button"
            size="sm"
            disabled={scanning}
            onClick={() => void runScan()}
            className="cyber-btn-primary h-8 gap-1.5 text-xs"
          >
            {scanning ? (
              <Loader2 className="h-3.5 w-3.5 motion-safe:animate-spin" />
            ) : (
              <Play className="h-3.5 w-3.5" />
            )}
            {scanning ? translate("projects:reachableScaScanning") : translate("projects:reachableScaRunScan")}
          </Button>
        </div>
      </section>

      <p className="py-2.5 text-[11px] text-muted-foreground">
        {translate("projects:reachableScaOnlineOsvHint")}
      </p>

      {error && (
        <section className="py-4">
          <div
            role="alert"
            className="border-l-2 border-rose-500/60 bg-rose-500/5 px-3 py-2 flex items-start gap-2 text-xs text-rose-700 dark:text-rose-300"
          >
            <AlertTriangle className="h-3.5 w-3.5 mt-0.5 shrink-0" />
            <span>{error}</span>
          </div>
        </section>
      )}

      {!result && !scanning && !error && (
        <section className="py-10 text-center">
          <p className="text-sm text-muted-foreground">{translate("projects:reachableScaPrompt")}</p>
        </section>
      )}

      {summary && (
        <section className="py-5">
          <dl className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-6 gap-y-4 lg:divide-x lg:divide-border/50">
            <div className="lg:pr-4">
              <dt className="stat-label">{translate("projects:reachableScaNoiseReduction")}</dt>
              <dd
                data-noise-reduction={summary.noise_reduction_pct}
                className="stat-value tabular-nums mt-1 text-emerald-700 dark:text-emerald-400"
              >
                {summary.noise_reduction_pct.toFixed(1)}%
              </dd>
            </div>
            <div className="lg:px-4">
              <dt className="stat-label">{translate("projects:reachableScaConfirmed")}</dt>
              <dd className="stat-value tabular-nums mt-1 text-rose-700 dark:text-rose-400">
                {summary.reachable_confirmed}
              </dd>
            </div>
            <div className="lg:px-4">
              <dt className="stat-label">{translate("projects:reachableScaImportedOnly")}</dt>
              <dd className="stat-value tabular-nums mt-1 text-amber-700 dark:text-amber-400">
                {summary.imported_only}
              </dd>
            </div>
            <div className="lg:px-4">
              <dt className="stat-label">{translate("projects:reachableScaUnreachable")}</dt>
              <dd className="stat-value tabular-nums mt-1 text-muted-foreground">
                {summary.unreachable_dependency}
              </dd>
            </div>
            <div className="lg:px-4">
              <dt className="stat-label">{translate("projects:reachableScaTotalDeps")}</dt>
              <dd className="stat-value tabular-nums mt-1">{summary.total_dependencies}</dd>
            </div>
            <div className="lg:pl-4">
              <dt className="stat-label">{translate("projects:reachableScaFilesScanned")}</dt>
              <dd className="stat-value tabular-nums mt-1">{summary.source_files_scanned}</dd>
            </div>
          </dl>
        </section>
      )}

      {result && (
        <section className="py-5 space-y-4">
          <div
            role="group"
            aria-label={translate("projects:reachableScaTitle")}
            className="flex flex-wrap items-center gap-5 border-b border-border/60 text-xs"
          >
            {(
              [
                { key: "all", label: translate("projects:reachableScaFilterAll"), count: result.findings.length },
                { key: "reachable_confirmed", label: translate("projects:reachableScaConfirmed"), count: summary?.reachable_confirmed ?? 0 },
                { key: "imported_only", label: translate("projects:reachableScaImportedOnly"), count: summary?.imported_only ?? 0 },
                { key: "unreachable_dependency", label: translate("projects:reachableScaUnreachable"), count: summary?.unreachable_dependency ?? 0 },
              ] as const
            ).map((tab) => (
              <button
                key={tab.key}
                type="button"
                data-sca-filter={tab.key}
                aria-pressed={filter === tab.key}
                onClick={() => setFilter(tab.key)}
                className={`-mb-px border-b-2 pb-2 transition-colors whitespace-nowrap ${
                  filter === tab.key
                    ? "border-primary font-semibold text-foreground"
                    : "border-transparent text-muted-foreground hover:text-foreground"
                }`}
              >
                {tab.label} <span className="ml-1 font-mono tabular-nums">{tab.count}</span>
              </button>
            ))}
          </div>

          {filteredFindings.length === 0 ? (
            <p className="py-4 text-xs font-mono text-muted-foreground">
              {translate("projects:reachableScaNoMatches")}
            </p>
          ) : (
            <ul className="divide-y divide-border/50 border-b border-border/50">
              {filteredFindings.map((item) => {
                const meta = reachabilityMeta(item.reachability, translate);
                return (
                  <li
                    key={`${item.cve_id}-${item.ecosystem}-${item.package}-${item.installed_version}`}
                    className="py-4 space-y-2"
                  >
                    <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
                      <span className={`inline-flex items-center gap-1.5 text-xs font-medium ${meta.text}`}>
                        <span aria-hidden="true" className={`h-1.5 w-1.5 rounded-full ${meta.dot}`} />
                        {meta.label}
                      </span>
                      <span className={`font-mono text-xs uppercase ${severityTextClass(item.severity)}`}>
                        {item.severity}
                      </span>
                      <span className="font-mono text-sm font-medium text-foreground">{item.cve_id}</span>
                      <span className="font-mono text-xs text-foreground">
                        {item.package}@{item.installed_version}
                      </span>
                      {item.fixed_version && (
                        <span className="font-mono text-xs text-emerald-700 dark:text-emerald-400">
                          {translate("projects:reachableScaFixVersion", { version: item.fixed_version })}
                        </span>
                      )}
                      <span className="text-[11px] font-mono text-muted-foreground">
                        {item.ecosystem} · {sourceLabel(item.source, translate)}
                      </span>
                    </div>

                    {item.summary && <p className="text-xs text-muted-foreground">{item.summary}</p>}

                    {item.manifest_path && (
                      <p className="font-mono text-[11px] text-muted-foreground break-all">{item.manifest_path}</p>
                    )}

                    {item.call_sites.length > 0 && (
                      <div className="space-y-1 border-l-2 border-rose-500/50 pl-3">
                        <h4 className="text-[11px] font-medium text-foreground">
                          {translate("projects:reachableScaCallSites")} ({item.call_sites.length})
                        </h4>
                        <ul className="space-y-1 font-mono text-[11px]">
                          {item.call_sites.map((site, idx) => (
                            <li key={`${site.file_path}-${site.line}-${idx}`} className="text-foreground/90">
                              <span className="text-primary">{site.file_path}:{site.line}</span>
                              {site.symbol && <span className="ml-2 text-muted-foreground">{site.symbol}</span>}
                              {site.snippet && (
                                <code className="block text-muted-foreground break-all">{site.snippet}</code>
                              )}
                            </li>
                          ))}
                        </ul>
                      </div>
                    )}

                    {item.call_sites.length === 0 && item.import_sites.length > 0 && (
                      <div className="space-y-1 border-l-2 border-amber-500/50 pl-3">
                        <h4 className="text-[11px] font-medium text-foreground">
                          {translate("projects:reachableScaImportSites")} ({item.import_sites.length})
                        </h4>
                        <ul className="space-y-0.5 font-mono text-[11px] text-muted-foreground">
                          {item.import_sites.map((site, idx) => (
                            <li key={`${site.file_path}-${site.line}-${idx}`}>
                              {site.file_path}:{site.line}
                            </li>
                          ))}
                        </ul>
                      </div>
                    )}
                  </li>
                );
              })}
            </ul>
          )}
        </section>
      )}
    </div>
  );
}
