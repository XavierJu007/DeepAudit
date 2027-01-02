import { useTranslation } from "react-i18next";
import { Database, HardDrive, Trash2 } from "lucide-react";
import { Button } from "@/components/ui/button";
import type { AnalysisCacheHealth, SemanticCacheHealth } from "@/shared/api/systemHealth";
import { StatusDot } from "./StatusDot";
import {
  formatCacheSize,
  formatHitRate,
  formatMb,
  isKnownStatus,
  METRIC_CELL_CLASS,
  METRIC_GRID_CLASS,
} from "./helpers";

interface AnalysisCacheSectionProps {
  analysisCache: AnalysisCacheHealth;
  semanticCache?: SemanticCacheHealth;
  hasRecommendations: boolean;
  isAdmin: boolean;
  confirmingClear: boolean;
  clearing: boolean;
  onRequestClear: () => void;
  onCancelClear: () => void;
  onConfirmClear: () => void;
}

/** Displays analysis cache stats, per-engine usage, semantic cache telemetry, and admin clear CTA. */
export function AnalysisCacheSection({
  analysisCache,
  semanticCache,
  hasRecommendations,
  isAdmin,
  confirmingClear,
  clearing,
  onRequestClear,
  onCancelClear,
  onConfirmClear,
}: AnalysisCacheSectionProps) {
  const { t: translate } = useTranslation();
  const engineEntries = Object.entries(analysisCache.by_engine);

  return (
    <section className={`${hasRecommendations ? "py-6" : "pt-6"} space-y-4`}>
      <div className="flex flex-wrap items-center gap-2.5">
        <HardDrive className="w-4 h-4 text-amber-700 dark:text-amber-400 shrink-0" />
        <h4 className="text-sm font-semibold uppercase tracking-wider text-foreground">
          {translate("system:engineDoctorCacheTitle")}
        </h4>
        {!analysisCache.root_configured && (
          <span className="text-xs text-muted-foreground">
            {translate("system:engineDoctorCacheUnconfigured")}
          </span>
        )}
        {isAdmin && (
          <div className="ml-auto flex flex-wrap items-center gap-2">
            {confirmingClear ? (
              <>
                <span className="text-xs text-muted-foreground">
                  {translate("system:engineDoctorCacheConfirmPrompt")}
                </span>
                <Button
                  type="button"
                  variant="outline"
                  size="sm"
                  disabled={clearing}
                  onClick={onConfirmClear}
                  className="h-8 border border-rose-500/40 bg-rose-500/15 text-rose-700 hover:bg-rose-500/25 dark:text-rose-400"
                >
                  <Trash2 className="h-3.5 w-3.5 mr-1.5" />
                  {clearing
                    ? translate("system:engineDoctorCacheClearing")
                    : translate("system:engineDoctorCacheConfirm")}
                </Button>
                <Button
                  type="button"
                  variant="outline"
                  size="sm"
                  disabled={clearing}
                  onClick={onCancelClear}
                  className="cyber-btn-ghost h-8"
                >
                  {translate("common:cancel")}
                </Button>
              </>
            ) : (
              <Button
                type="button"
                variant="outline"
                size="sm"
                onClick={onRequestClear}
                className="h-8 border border-rose-500/30 bg-rose-500/10 text-rose-700 hover:bg-rose-500/20 dark:text-rose-400"
              >
                <Trash2 className="h-3.5 w-3.5 mr-1.5" />
                {translate("system:engineDoctorCacheClear")}
              </Button>
            )}
          </div>
        )}
      </div>

      <div className={METRIC_GRID_CLASS}>
        <div className={METRIC_CELL_CLASS}>
          <p className="text-xs text-muted-foreground">{translate("system:engineDoctorCacheEntries")}</p>
          <p className="font-mono text-sm font-medium text-foreground tabular-nums mt-1">
            {analysisCache.total_entries.toLocaleString()}
          </p>
        </div>
        <div className={METRIC_CELL_CLASS}>
          <p className="text-xs text-muted-foreground">
            {translate("system:engineDoctorCacheReadyCorrupt")}
          </p>
          <p className="font-mono text-sm font-medium tabular-nums mt-1">
            <span className="text-emerald-700 dark:text-emerald-400">
              {analysisCache.ready_entries.toLocaleString()}
            </span>
            <span className="text-muted-foreground"> / </span>
            <span
              className={
                analysisCache.corrupt_entries > 0
                  ? "text-amber-700 dark:text-amber-400"
                  : "text-foreground"
              }
            >
              {analysisCache.corrupt_entries.toLocaleString()}
            </span>
          </p>
        </div>
        <div className={METRIC_CELL_CLASS}>
          <p className="text-xs text-muted-foreground">{translate("system:engineDoctorCacheSize")}</p>
          <p className="font-mono text-sm font-medium text-foreground tabular-nums mt-1">
            {formatMb(analysisCache.total_bytes)}
          </p>
        </div>
        <div className={METRIC_CELL_CLASS}>
          <p className="text-xs text-muted-foreground">{translate("system:engineDoctorCacheTtl")}</p>
          <p className="font-mono text-sm font-medium text-foreground tabular-nums mt-1">
            {translate("system:engineDoctorCacheTtlDays", { days: analysisCache.ttl_days })}
          </p>
        </div>
      </div>

      <div className="pt-2 border-t border-border/50 space-y-2">
        <p className="text-xs font-medium uppercase tracking-wider text-muted-foreground">
          {translate("system:engineDoctorCacheByEngine")}
        </p>
        {engineEntries.length === 0 ? (
          <p className="text-xs text-muted-foreground">{translate("system:engineDoctorCacheNoEngines")}</p>
        ) : (
          <ul className="divide-y divide-border/50">
            {engineEntries.map(([engine, usage]) => (
              <li key={engine} className="flex items-center justify-between py-2 text-xs font-mono">
                <span className="text-foreground">{engine}</span>
                <span className="text-muted-foreground tabular-nums">
                  {translate("system:engineDoctorCacheEngineSummary", {
                    entries: usage.entries.toLocaleString(),
                    size: formatMb(usage.bytes),
                  })}
                </span>
              </li>
            ))}
          </ul>
        )}
      </div>

      {semanticCache && (
        <div className="pt-4 border-t border-border/50 space-y-3">
          <div className="flex flex-wrap items-center gap-2.5">
            <Database className="w-4 h-4 text-sky-700 dark:text-sky-400 shrink-0" />
            <h5 className="text-xs font-semibold uppercase tracking-wider text-foreground">
              {translate("system:engineDoctorSemanticCacheTitle")}
            </h5>
            {semanticCache.db_path && (
              <span className="font-mono text-xs text-muted-foreground break-all">
                {semanticCache.db_path}
              </span>
            )}
            <div className="ml-auto">
              {isKnownStatus(semanticCache.status) ? (
                <StatusDot status={semanticCache.status} />
              ) : (
                <span className="font-mono text-xs uppercase tracking-wider text-muted-foreground">
                  {semanticCache.status}
                </span>
              )}
            </div>
          </div>

          <div className={METRIC_GRID_CLASS}>
            <div className={METRIC_CELL_CLASS}>
              <p className="text-xs text-muted-foreground">
                {translate("system:engineDoctorSemanticCacheEntries")}
              </p>
              <p className="font-mono text-sm font-medium text-foreground tabular-nums mt-1">
                {semanticCache.entries.toLocaleString()}
              </p>
            </div>
            <div className={METRIC_CELL_CLASS}>
              <p className="text-xs text-muted-foreground">
                {translate("system:engineDoctorSemanticCacheSize")}
              </p>
              <p className="font-mono text-sm font-medium text-foreground tabular-nums mt-1">
                {formatCacheSize(semanticCache.size_bytes)}
              </p>
            </div>
            <div className={METRIC_CELL_CLASS}>
              <p className="text-xs text-muted-foreground">
                {translate("system:engineDoctorSemanticCacheHitRate")}
              </p>
              <p className="font-mono text-sm font-medium text-foreground tabular-nums mt-1">
                {formatHitRate(semanticCache.hit_rate)}
              </p>
            </div>
            <div className={METRIC_CELL_CLASS}>
              <p className="text-xs text-muted-foreground">
                {translate("system:engineDoctorSemanticCacheHitsMisses")}
              </p>
              <p className="font-mono text-sm font-medium text-foreground tabular-nums mt-1">
                {semanticCache.hits.toLocaleString()} / {semanticCache.misses.toLocaleString()}
              </p>
            </div>
          </div>
        </div>
      )}
    </section>
  );
}
