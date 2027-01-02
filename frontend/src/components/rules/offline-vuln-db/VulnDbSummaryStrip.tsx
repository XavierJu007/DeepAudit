import { useTranslation } from "react-i18next";
import { Button } from "@/components/ui/button";
import type { VulnDbStats } from "@/shared/api/vulnDb";

export interface VulnDbSummaryStripProps {
  stats: VulnDbStats | null;
  statsError: string | null;
  onRetryStats: () => void;
}

export function VulnDbSummaryStrip({ stats, statsError, onRetryStats }: VulnDbSummaryStripProps) {
  const { t: translate } = useTranslation();

  return (
    <>
      {/* Summary hairline strip */}
      <div className="grid grid-cols-2 gap-y-4 border-b border-border/60 pb-5 sm:grid-cols-3 md:grid-cols-5 md:gap-y-0 md:divide-x md:divide-border/50">
        <div className="min-w-0 md:px-5 md:first:pl-0 md:last:pr-0">
          <p className="stat-label">{translate("rulesPrompts:vulnDbCodePatterns")}</p>
          <p className="stat-value mt-1 tabular-nums text-primary">{stats?.total_patterns ?? "—"}</p>
          {stats && (
            <p className="mt-0.5 text-[11px] font-mono text-muted-foreground tabular-nums">
              {translate("rulesPrompts:vulnDbBuiltinCount", { count: stats.builtin_patterns })}
              {stats.pack_patterns > 0 && ` · ${translate("rulesPrompts:vulnDbPackCount", { count: stats.pack_patterns })}`}
            </p>
          )}
        </div>
        <div className="min-w-0 md:px-5 md:first:pl-0 md:last:pr-0">
          <p className="stat-label">{translate("rulesPrompts:vulnDbOfflineCves")}</p>
          <p className="stat-value mt-1 tabular-nums text-foreground">{stats?.total_cves ?? "—"}</p>
          {stats && (
            <p className="mt-0.5 text-[11px] font-mono text-muted-foreground tabular-nums">
              {translate("rulesPrompts:vulnDbBuiltinCount", { count: stats.builtin_cves })}
              {stats.imported_cves > 0 && ` · ${translate("rulesPrompts:vulnDbImportedCount", { count: stats.imported_cves })}`}
            </p>
          )}
        </div>
        <div className="min-w-0 md:px-5 md:first:pl-0 md:last:pr-0">
          <p className="stat-label">{translate("rulesPrompts:vulnDbLanguages")}</p>
          <p className="stat-value mt-1 tabular-nums text-foreground">{stats ? stats.languages.length : "—"}</p>
        </div>
        <div className="min-w-0 md:px-5 md:first:pl-0 md:last:pr-0">
          <p className="stat-label">{translate("rulesPrompts:vulnDbEcosystems")}</p>
          <p className="stat-value mt-1 tabular-nums text-foreground">{stats ? stats.ecosystems.length : "—"}</p>
        </div>
        <div className="min-w-0 md:px-5 md:first:pl-0 md:last:pr-0">
          <p className="stat-label">{translate("rulesPrompts:vulnDbImportedBundles")}</p>
          <p className="stat-value mt-1 tabular-nums text-foreground">{stats ? stats.bundles.length : "—"}</p>
        </div>
      </div>

      {statsError && (
        <div role="alert" className="flex flex-wrap items-center justify-between gap-2 border-b border-destructive/40 pb-3 text-sm text-destructive">
          <span>{statsError}</span>
          <Button type="button" size="sm" variant="outline" onClick={onRetryStats}>
            {translate("rulesPrompts:vulnDbRetry")}
          </Button>
        </div>
      )}
    </>
  );
}
