import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { useTranslation } from "react-i18next";
import { AlertTriangle, Brain, Loader2, RefreshCw, Trash2 } from "lucide-react";
import { toast } from "sonner";

import { uiLocale } from "@/i18n";
import { Button } from "@/components/ui/button";
import { apiClient } from "@/shared/api/serverClient";

export interface TriageMemoryEntry {
  id: number | string;
  project_id: string;
  fingerprint?: string;
  cwe_id?: string;
  file_path?: string;
  symbol_name?: string;
  verdict: "confirmed" | "false_positive" | string;
  triage_reason?: string;
  note?: string;
  code_signature?: string;
  created_at?: number | string;
  updated_at?: number | string;
}

interface TriageMemoryResponse {
  project_id?: string;
  items?: TriageMemoryEntry[];
  total?: number;
  stats?: Record<string, unknown>;
}

export interface TriageMemoryPanelProps {
  projectId: string;
  canDelete?: boolean;
}

function extractError(error: unknown, fallback: string): string {
  if (error && typeof error === "object" && "response" in error) {
    const detail = (error as { response?: { data?: { detail?: unknown } } }).response?.data?.detail;
    if (typeof detail === "string" && detail.trim()) return detail.trim();
  }
  if (error instanceof Error && error.message.trim()) return error.message.trim();
  return fallback;
}

function formatEpochDate(value: number | string | undefined): string {
  if (value === undefined || value === null || value === "") return "";
  let date: Date;
  if (typeof value === "number") {
    if (!Number.isFinite(value) || value <= 0) return "";
    date = new Date(value > 1e12 ? value : value * 1000);
  } else {
    date = new Date(value);
  }
  if (Number.isNaN(date.getTime())) return "";
  return date.toLocaleDateString(uiLocale(), {
    year: "numeric",
    month: "short",
    day: "numeric",
  });
}

export function TriageMemoryPanel({ projectId, canDelete = false }: TriageMemoryPanelProps) {
  const { t: translate } = useTranslation();
  const [entries, setEntries] = useState<TriageMemoryEntry[]>([]);
  const [verdictFilter, setVerdictFilter] = useState<"all" | "false_positive" | "confirmed">("all");
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [actionError, setActionError] = useState<string | null>(null);
  const [deletingId, setDeletingId] = useState<string | null>(null);
  const requestIdRef = useRef(0);

  const loadEntries = useCallback(
    async (signal?: AbortSignal) => {
      const requestId = ++requestIdRef.current;
      setLoading(true);
      setError(null);
      try {
        const res = await apiClient.get<TriageMemoryResponse>(
          `/projects/${encodeURIComponent(projectId)}/triage-memory`,
          { signal },
        );
        if (signal?.aborted || requestId !== requestIdRef.current) return;
        const rawItems = res.data?.items;
        setEntries(Array.isArray(rawItems) ? rawItems : []);
      } catch (err) {
        if (signal?.aborted || requestId !== requestIdRef.current) return;
        setError(extractError(err, translate("projects:triageMemoryLoadFailed")));
      } finally {
        if (!signal?.aborted && requestId === requestIdRef.current) {
          setLoading(false);
        }
      }
    },
    [projectId, translate],
  );

  useEffect(() => {
    const controller = new AbortController();
    void loadEntries(controller.signal);
    return () => {
      requestIdRef.current += 1;
      controller.abort();
    };
  }, [loadEntries]);

  const counts = useMemo(() => {
    let fp = 0;
    let confirmed = 0;
    for (const item of entries) {
      if (item.verdict === "false_positive") fp += 1;
      else if (item.verdict === "confirmed") confirmed += 1;
    }
    return { all: entries.length, fp, confirmed };
  }, [entries]);

  const visibleEntries = useMemo(() => {
    if (verdictFilter === "all") return entries;
    return entries.filter((item) => item.verdict === verdictFilter);
  }, [entries, verdictFilter]);

  async function handleDelete(entryId: number | string) {
    const idKey = String(entryId);
    if (!canDelete || deletingId !== null) return;
    setDeletingId(idKey);
    setActionError(null);
    try {
      await apiClient.delete(
        `/projects/${encodeURIComponent(projectId)}/triage-memory/${encodeURIComponent(idKey)}`,
      );
      setEntries((prev) => prev.filter((item) => String(item.id) !== idKey));
      toast.success(translate("projects:triageMemoryDeleted"));
    } catch (err) {
      const msg = extractError(err, translate("projects:triageMemoryDeleteFailed"));
      setActionError(msg);
      toast.error(msg);
    } finally {
      setDeletingId(null);
    }
  }

  return (
    <section
      data-triage-memory-panel=""
      aria-labelledby="triage-memory-heading"
      className="space-y-4"
    >
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div className="min-w-0 space-y-1">
          <div className="flex flex-wrap items-center gap-2">
            <Brain className="h-4 w-4 shrink-0 text-primary" />
            <h3 id="triage-memory-heading" className="text-sm font-semibold tracking-tight text-foreground">
              {translate("projects:triageMemoryTitle")}
            </h3>
            <span className="font-mono text-xs tabular-nums text-muted-foreground">
              {translate("projects:triageMemoryCount", { count: entries.length })}
            </span>
          </div>
          <p className="text-xs text-muted-foreground">
            {translate("projects:triageMemorySubtitle")}
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          {entries.length > 0 && (
            <span className="font-mono text-[11px] tabular-nums text-muted-foreground">
              {translate("projects:triageMemoryStatsSummary", {
                fp: counts.fp,
                confirmed: counts.confirmed,
              })}
            </span>
          )}
          <Button
            type="button"
            variant="outline"
            size="sm"
            onClick={() => void loadEntries()}
            disabled={loading}
            className="cyber-btn-ghost h-8 shrink-0"
          >
            <RefreshCw className={`mr-2 h-3.5 w-3.5 ${loading ? "animate-spin" : ""}`} />
            {translate("common:refresh")}
          </Button>
        </div>
      </div>

      {entries.length > 0 && (
        <div role="group" className="flex flex-wrap items-center gap-4 border-b border-border/60 text-xs">
          {(
            [
              { key: "all", label: translate("projects:triageMemoryFilterAll"), count: counts.all },
              { key: "false_positive", label: translate("projects:triageMemoryFilterFp"), count: counts.fp },
              { key: "confirmed", label: translate("projects:triageMemoryFilterConfirmed"), count: counts.confirmed },
            ] as const
          ).map((tab) => (
            <button
              key={tab.key}
              type="button"
              aria-pressed={verdictFilter === tab.key}
              onClick={() => setVerdictFilter(tab.key)}
              className={`-mb-px border-b-2 pb-2 transition-colors ${
                verdictFilter === tab.key
                  ? "border-primary font-semibold text-foreground"
                  : "border-transparent text-muted-foreground hover:text-foreground"
              }`}
            >
              {tab.label} <span className="ml-1 font-mono tabular-nums">{tab.count}</span>
            </button>
          ))}
        </div>
      )}

      {error && (
        <div
          role="alert"
          className="flex items-center justify-between gap-3 border-l-2 border-rose-500/60 bg-rose-500/5 px-3 py-2 text-xs text-rose-700 dark:text-rose-300"
        >
          <span className="flex items-center gap-2">
            <AlertTriangle className="h-3.5 w-3.5 shrink-0" />
            {error}
          </span>
          <Button
            type="button"
            variant="ghost"
            size="sm"
            onClick={() => void loadEntries()}
            className="h-7 text-xs"
          >
            {translate("common:retry")}
          </Button>
        </div>
      )}

      {actionError && (
        <div
          role="alert"
          className="flex items-center gap-2 border-l-2 border-rose-500/60 bg-rose-500/5 px-3 py-2 text-xs text-rose-700 dark:text-rose-300"
        >
          <AlertTriangle className="h-3.5 w-3.5 shrink-0" />
          <span>{actionError}</span>
        </div>
      )}

      {loading && entries.length === 0 ? (
        <div
          className="flex items-center justify-center py-8"
          role="status"
          aria-label={translate("common:loading")}
        >
          <div className="loading-spinner" />
        </div>
      ) : !error && entries.length === 0 ? (
        <p
          data-triage-memory-empty=""
          className="border border-dashed border-border/70 px-4 py-6 text-center text-xs text-muted-foreground"
        >
          {translate("projects:triageMemoryEmpty")}
        </p>
      ) : visibleEntries.length === 0 && !error ? (
        <p className="border-y border-border/50 py-5 text-center text-xs text-muted-foreground">
          {translate("projects:triageMemoryFilteredEmpty")}
        </p>
      ) : visibleEntries.length > 0 ? (
        <ul className="divide-y divide-border/50 border-y border-border/60">
          {visibleEntries.map((entry) => {
            const idKey = String(entry.id);
            const isFp = entry.verdict === "false_positive";
            const timestamp = formatEpochDate(entry.updated_at ?? entry.created_at);
            const location = [entry.file_path, entry.symbol_name].filter(Boolean).join(" · ");
            return (
              <li
                key={idKey}
                data-triage-memory-id={idKey}
                className="flex flex-wrap items-start justify-between gap-3 py-3 text-xs"
              >
                <div className="min-w-0 flex-1 space-y-1">
                  <div className="flex flex-wrap items-center gap-x-2.5 gap-y-1">
                    <span
                      className={`inline-flex items-center gap-1.5 font-medium ${
                        isFp
                          ? "text-amber-700 dark:text-amber-300"
                          : "text-emerald-700 dark:text-emerald-300"
                      }`}
                    >
                      <span
                        aria-hidden="true"
                        className={`h-1.5 w-1.5 rounded-full ${isFp ? "bg-amber-500" : "bg-emerald-500"}`}
                      />
                      {isFp
                        ? translate("projects:triageMemoryVerdictFp")
                        : translate("projects:triageMemoryVerdictConfirmed")}
                    </span>
                    {entry.cwe_id && (
                      <span className="font-mono text-[11px] text-foreground">{entry.cwe_id}</span>
                    )}
                    {location && (
                      <span className="break-all font-mono text-[11px] text-muted-foreground">
                        {location}
                      </span>
                    )}
                    {timestamp && (
                      <span className="font-mono text-[11px] tabular-nums text-muted-foreground">
                        {timestamp}
                      </span>
                    )}
                  </div>
                  {entry.triage_reason && (
                    <p className="font-mono text-[11px] text-foreground/90">
                      {translate("projects:triageMemoryReasonPrefix")}: {entry.triage_reason}
                    </p>
                  )}
                  {entry.note && (
                    <p className="whitespace-pre-wrap break-words text-muted-foreground">
                      {entry.note}
                    </p>
                  )}
                  {entry.code_signature && (
                    <pre className="max-h-20 overflow-auto whitespace-pre-wrap break-all bg-surface-sunken px-2 py-1 font-mono text-[11px] text-foreground/85">
                      {entry.code_signature}
                    </pre>
                  )}
                </div>
                {canDelete && (
                  <Button
                    type="button"
                    variant="outline"
                    size="sm"
                    disabled={deletingId === idKey}
                    aria-label={translate("projects:triageMemoryDeleteAria", { id: idKey })}
                    onClick={() => void handleDelete(entry.id)}
                    className="h-7 shrink-0 gap-1 border-border/70 bg-transparent px-2 text-xs text-muted-foreground hover:border-rose-500/50 hover:text-rose-700 dark:hover:text-rose-300"
                  >
                    {deletingId === idKey ? (
                      <Loader2 className="h-3 w-3 animate-spin" />
                    ) : (
                      <Trash2 className="h-3 w-3" />
                    )}
                    {deletingId === idKey
                      ? translate("projects:triageMemoryDeleting")
                      : translate("projects:triageMemoryDelete")}
                  </Button>
                )}
              </li>
            );
          })}
        </ul>
      ) : null}
    </section>
  );
}
