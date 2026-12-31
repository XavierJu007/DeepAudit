import { useTranslation } from "react-i18next";
import { Database, Filter, GitCommitHorizontal } from "lucide-react";
import { cn } from "@/shared/utils/utils";
import { asObjectRecord } from "./helpers";

interface IndexCacheData {
  hitRatio: number | null;
  reusedFiles: number | null;
  reparsedFiles: number | null;
  elapsedMs: number | null;
}

function asFiniteNumber(value: unknown): number | null {
  return typeof value === "number" && Number.isFinite(value) && value >= 0 ? value : null;
}

function extractIndexCache(repoStats: Record<string, unknown> | null): IndexCacheData | null {
  const raw = asObjectRecord(repoStats?.index_cache);
  if (!raw) return null;
  const hitRatio = asFiniteNumber(raw.hit_ratio);
  const reusedFiles = asFiniteNumber(raw.reused_files);
  const reparsedFiles = asFiniteNumber(raw.reparsed_files);
  const elapsedMs = asFiniteNumber(raw.elapsed_ms);
  if (hitRatio === null && reusedFiles === null && reparsedFiles === null && elapsedMs === null) {
    return null;
  }
  return { hitRatio, reusedFiles, reparsedFiles, elapsedMs };
}

function extractCompactEntries(
  raw: Record<string, unknown> | null,
  maxEntries = 5,
): Array<{ key: string; value: string }> {
  if (!raw) return [];
  const entries: Array<{ key: string; value: string }> = [];
  for (const [key, value] of Object.entries(raw)) {
    if (entries.length >= maxEntries) break;
    if (typeof value === "number" && Number.isFinite(value)) {
      entries.push({ key, value: value.toLocaleString() });
    } else if (typeof value === "string" && value.trim().length > 0 && value.length <= 48) {
      entries.push({ key, value: value.trim() });
    } else if (typeof value === "boolean") {
      entries.push({ key, value: value ? "true" : "false" });
    }
  }
  return entries;
}

export function IncrementalIndexStrip({
  repoStats,
}: {
  repoStats: Record<string, unknown> | null | undefined;
}) {
  const { t } = useTranslation();
  const statsRecord = asObjectRecord(repoStats);
  const indexCache = extractIndexCache(statsRecord);
  const funnelEntries = extractCompactEntries(asObjectRecord(statsRecord?.funnel_telemetry));
  const incrementalEntries = extractCompactEntries(
    asObjectRecord(statsRecord?.incremental_summary),
  );

  if (!indexCache && funnelEntries.length === 0 && incrementalEntries.length === 0) {
    return null;
  }

  const hitPct =
    indexCache?.hitRatio !== null && indexCache?.hitRatio !== undefined
      ? indexCache.hitRatio <= 1
        ? indexCache.hitRatio * 100
        : Math.min(100, indexCache.hitRatio)
      : null;

  return (
    <section
      data-v31-incremental-index-strip=""
      aria-label={t("agent:v31IndexCacheTitle", "Incremental Index Cache")}
      className="flex flex-wrap items-center justify-between gap-x-5 gap-y-2 border-b border-border/50 pb-3.5 text-xs"
    >
      {indexCache && (
        <div
          data-v31-index-cache=""
          className="flex min-w-0 flex-wrap items-center gap-x-3 gap-y-1.5 font-mono tabular-nums"
        >
          <span className="inline-flex items-center gap-1.5 font-sans font-medium text-muted-foreground">
            <Database aria-hidden="true" className="size-3.5 text-primary" />
            {t("agent:v31IndexCacheTitle", "Incremental Index Cache")}
          </span>
          {hitPct !== null && (
            <span className="inline-flex items-center gap-1.5">
              <span className="font-sans text-muted-foreground">
                {t("agent:v31IndexHitRatio", "Hit Ratio")}
              </span>
              <span
                className={cn(
                  "font-semibold",
                  hitPct >= 70
                    ? "text-emerald-700 dark:text-emerald-300"
                    : hitPct >= 30
                      ? "text-amber-700 dark:text-amber-300"
                      : "text-foreground",
                )}
              >
                {hitPct.toFixed(1)}%
              </span>
              <span
                aria-hidden="true"
                className="inline-block h-1.5 w-14 overflow-hidden rounded-full bg-border/60"
              >
                <span
                  className={cn(
                    "block h-full",
                    hitPct >= 70
                      ? "bg-emerald-500"
                      : hitPct >= 30
                        ? "bg-amber-500"
                        : "bg-primary",
                  )}
                  style={{ width: `${Math.max(2, Math.round(hitPct))}%` }}
                />
              </span>
            </span>
          )}
          {indexCache.reusedFiles !== null && (
            <span className="text-muted-foreground">
              <span className="font-sans">{t("agent:v31IndexReusedFiles", "Reused")}:</span>{" "}
              <span className="text-foreground">{indexCache.reusedFiles.toLocaleString()}</span>
            </span>
          )}
          {indexCache.reparsedFiles !== null && (
            <span className="text-muted-foreground">
              <span className="font-sans">{t("agent:v31IndexReparsedFiles", "Reparsed")}:</span>{" "}
              <span className="text-foreground">{indexCache.reparsedFiles.toLocaleString()}</span>
            </span>
          )}
          {indexCache.elapsedMs !== null && (
            <span className="text-muted-foreground">
              <span className="font-sans">{t("agent:v31IndexElapsed", "Elapsed")}:</span>{" "}
              <span className="text-foreground">{Math.round(indexCache.elapsedMs)} ms</span>
            </span>
          )}
        </div>
      )}

      {(funnelEntries.length > 0 || incrementalEntries.length > 0) && (
        <div className="flex min-w-0 flex-wrap items-center gap-x-4 gap-y-1 font-mono text-[11px] tabular-nums text-muted-foreground">
          {funnelEntries.length > 0 && (
            <span data-v31-funnel-telemetry="" className="inline-flex flex-wrap items-center gap-x-2 gap-y-0.5">
              <span className="inline-flex items-center gap-1 font-sans text-muted-foreground">
                <Filter aria-hidden="true" className="size-3" />
                {t("agent:v31FunnelTelemetryTitle", "Scale Funnel")}
              </span>
              {funnelEntries.map((entry) => (
                <span key={entry.key} className="whitespace-nowrap">
                  {entry.key}: <span className="text-foreground">{entry.value}</span>
                </span>
              ))}
            </span>
          )}
          {incrementalEntries.length > 0 && (
            <span data-v31-incremental-summary="" className="inline-flex flex-wrap items-center gap-x-2 gap-y-0.5">
              <span className="inline-flex items-center gap-1 font-sans text-muted-foreground">
                <GitCommitHorizontal aria-hidden="true" className="size-3" />
                {t("agent:v31IncrementalSummaryTitle", "Incremental Summary")}
              </span>
              {incrementalEntries.map((entry) => (
                <span key={entry.key} className="whitespace-nowrap">
                  {entry.key}: <span className="text-foreground">{entry.value}</span>
                </span>
              ))}
            </span>
          )}
        </div>
      )}
    </section>
  );
}
