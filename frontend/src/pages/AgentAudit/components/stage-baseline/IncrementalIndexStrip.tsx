import { useTranslation } from "react-i18next";
import { Cpu, Database, Filter, GitCommitHorizontal, PackageSearch } from "lucide-react";
import { cn } from "@/shared/utils/utils";
import { asObjectRecord } from "./helpers";

interface IndexCacheData {
  hitRatio: number | null;
  reusedFiles: number | null;
  reparsedFiles: number | null;
  elapsedMs: number | null;
}

type ArtifactKind = "jvm" | "python" | "wasm" | "dockerfile";

const ARTIFACT_KINDS: readonly ArtifactKind[] = ["jvm", "python", "wasm", "dockerfile"];

const ARTIFACT_KIND_LABEL_KEY: Record<ArtifactKind, string> = {
  jvm: "agent:v32ArtifactKindJvm",
  python: "agent:v32ArtifactKindPython",
  wasm: "agent:v32ArtifactKindWasm",
  dockerfile: "agent:v32ArtifactKindDockerfile",
};

interface ArtifactAuditData {
  artifactsScanned: number | null;
  findingsCount: number | null;
  critical: number | null;
  high: number | null;
  byKind: Array<{ kind: ArtifactKind; count: number }>;
}

interface SliceSemanticCacheData {
  hits: number | null;
  misses: number | null;
  hitRatio: number | null;
  enabled: boolean | null;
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

function extractArtifactAudit(repoStats: Record<string, unknown> | null): ArtifactAuditData | null {
  const container = asObjectRecord(repoStats?.artifact_audit);
  if (!container) return null;
  const raw = asObjectRecord(container.summary) ?? container;
  const artifactsScanned = asFiniteNumber(raw.artifacts_scanned);
  const findingsCount = asFiniteNumber(raw.findings_count);
  const critical = asFiniteNumber(raw.critical);
  const high = asFiniteNumber(raw.high);
  const byKindRaw = asObjectRecord(raw.by_kind);
  const byKind: ArtifactAuditData["byKind"] = [];
  if (byKindRaw) {
    for (const kind of ARTIFACT_KINDS) {
      const count = asFiniteNumber(byKindRaw[kind]);
      if (count !== null && count > 0) {
        byKind.push({ kind, count });
      }
    }
  }
  if (
    artifactsScanned === null &&
    findingsCount === null &&
    critical === null &&
    high === null &&
    byKind.length === 0
  ) {
    return null;
  }
  return { artifactsScanned, findingsCount, critical, high, byKind };
}

function extractSliceSemanticCache(
  repoStats: Record<string, unknown> | null,
): SliceSemanticCacheData | null {
  const raw = asObjectRecord(repoStats?.slice_semantic_cache);
  if (!raw) return null;
  const hits = asFiniteNumber(raw.hits);
  const misses = asFiniteNumber(raw.misses);
  const hitRatio = asFiniteNumber(raw.hit_ratio);
  const enabled = typeof raw.enabled === "boolean" ? raw.enabled : null;
  if (hits === null && misses === null && hitRatio === null && enabled === null) {
    return null;
  }
  return { hits, misses, hitRatio, enabled };
}

function toHitPct(ratio: number | null | undefined): number | null {
  if (ratio === null || ratio === undefined) return null;
  return ratio <= 1 ? ratio * 100 : Math.min(100, ratio);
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
  const artifactAudit = extractArtifactAudit(statsRecord);
  const sliceSemanticCache = extractSliceSemanticCache(statsRecord);
  const funnelEntries = extractCompactEntries(asObjectRecord(statsRecord?.funnel_telemetry));
  const incrementalEntries = extractCompactEntries(
    asObjectRecord(statsRecord?.incremental_summary),
  );

  if (
    !indexCache &&
    !artifactAudit &&
    !sliceSemanticCache &&
    funnelEntries.length === 0 &&
    incrementalEntries.length === 0
  ) {
    return null;
  }

  const hitPct = toHitPct(indexCache?.hitRatio);
  const sliceHitPct = toHitPct(sliceSemanticCache?.hitRatio);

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

      {artifactAudit && (
        <div
          data-v32-artifact-audit=""
          className="flex min-w-0 flex-wrap items-center gap-x-2.5 gap-y-1 font-mono text-[11px] tabular-nums text-muted-foreground"
        >
          <span className="inline-flex items-center gap-1.5 font-sans text-xs font-medium text-muted-foreground">
            <PackageSearch aria-hidden="true" className="size-3.5 text-primary" />
            {t("agent:v32ArtifactAuditTitle", "Artifact Audit")}
          </span>
          {artifactAudit.artifactsScanned !== null && (
            <span>
              <span className="font-sans">{t("agent:v32ArtifactScanned", "Scanned")}:</span>{" "}
              <span className="text-foreground">{artifactAudit.artifactsScanned.toLocaleString()}</span>
            </span>
          )}
          {artifactAudit.findingsCount !== null && (
            <span>
              <span className="font-sans">{t("agent:v32ArtifactFindings", "Findings")}:</span>{" "}
              <span className="text-foreground">{artifactAudit.findingsCount.toLocaleString()}</span>
            </span>
          )}
          {artifactAudit.critical !== null && artifactAudit.critical > 0 && (
            <span className="rounded border border-rose-500/40 bg-rose-500/10 px-1.5 py-0.5 text-[10px] font-medium text-rose-700 dark:text-rose-300">
              {t("agent:v32ArtifactCritical", "Critical")}: {artifactAudit.critical.toLocaleString()}
            </span>
          )}
          {artifactAudit.high !== null && artifactAudit.high > 0 && (
            <span className="rounded border border-amber-500/40 bg-amber-500/10 px-1.5 py-0.5 text-[10px] font-medium text-amber-700 dark:text-amber-300">
              {t("agent:v32ArtifactHigh", "High")}: {artifactAudit.high.toLocaleString()}
            </span>
          )}
          {artifactAudit.byKind.map(({ kind, count }) => (
            <span
              key={kind}
              data-v32-artifact-kind={kind}
              className="rounded border border-border/70 bg-surface-sunken px-1.5 py-0.5 text-[10px] text-foreground"
            >
              {t(ARTIFACT_KIND_LABEL_KEY[kind], kind)} {count.toLocaleString()}
            </span>
          ))}
        </div>
      )}

      {sliceSemanticCache && (
        <div
          data-v32-slice-semantic-cache=""
          className="flex min-w-0 flex-wrap items-center gap-x-2.5 gap-y-1 font-mono text-[11px] tabular-nums text-muted-foreground"
        >
          <span className="inline-flex items-center gap-1.5 font-sans text-xs font-medium text-muted-foreground">
            <Cpu aria-hidden="true" className="size-3.5 text-primary" />
            {t("agent:v32SliceCacheTitle", "Slice Semantic Cache")}
          </span>
          {sliceSemanticCache.enabled === false && (
            <span className="rounded border border-border bg-muted/60 px-1.5 py-0.5 font-sans text-[10px] font-medium text-muted-foreground">
              {t("agent:v32SliceCacheDisabled", "Disabled")}
            </span>
          )}
          {sliceHitPct !== null && (
            <span className="inline-flex items-center gap-1.5">
              <span className="font-sans">{t("agent:v32SliceCacheHitRatio", "Hit Ratio")}</span>
              <span
                className={cn(
                  "font-semibold",
                  sliceHitPct >= 70
                    ? "text-emerald-700 dark:text-emerald-300"
                    : sliceHitPct >= 30
                      ? "text-amber-700 dark:text-amber-300"
                      : "text-foreground",
                )}
              >
                {sliceHitPct.toFixed(1)}%
              </span>
            </span>
          )}
          {sliceSemanticCache.hits !== null && (
            <span>
              <span className="font-sans">{t("agent:v32SliceCacheHits", "Hits")}:</span>{" "}
              <span className="text-foreground">{sliceSemanticCache.hits.toLocaleString()}</span>
            </span>
          )}
          {sliceSemanticCache.misses !== null && (
            <span>
              <span className="font-sans">{t("agent:v32SliceCacheMisses", "Misses")}:</span>{" "}
              <span className="text-foreground">{sliceSemanticCache.misses.toLocaleString()}</span>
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
