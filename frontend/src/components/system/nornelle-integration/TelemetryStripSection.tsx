import { Activity, Trash2 } from "lucide-react";
import { useTranslation } from "react-i18next";

import { Button } from "@/components/ui/button";
import type { NornelleIntegrationStatus } from "@/shared/api/nornelleIntegration";
import { formatHitRate, formatLatencyMs } from "./helpers";

interface TelemetryStripSectionProps {
  status: NornelleIntegrationStatus | null;
  isAdmin: boolean;
  clearingCache: boolean;
  onClearCache: () => void;
}

export function TelemetryStripSection({
  status,
  isAdmin,
  clearingCache,
  onClearCache,
}: TelemetryStripSectionProps) {
  const { t: translate } = useTranslation();

  const cacheHits = status?.cache.hits ?? 0;
  const cacheTotal = cacheHits + (status?.cache.misses ?? 0);

  return (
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
          <p
            className="font-mono text-lg font-semibold text-foreground"
            data-testid="nornelle-active-streams"
          >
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
          <p
            className="font-mono text-lg font-semibold text-foreground"
            data-testid="nornelle-reverse-slice"
          >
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
          <p
            className="font-mono text-lg font-semibold text-foreground"
            data-testid="nornelle-cache-hit-rate"
          >
            {status ? formatHitRate(status.cache.hit_rate) : "—"}
          </p>
          <div className="flex flex-wrap items-center justify-between gap-2">
            <span
              className="font-mono text-xs text-muted-foreground"
              data-testid="nornelle-cache-hits-total"
            >
              {status ? `${cacheHits}/${cacheTotal}` : "—"}
            </span>
            {isAdmin && (
              <Button
                type="button"
                variant="ghost"
                size="sm"
                onClick={onClearCache}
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
          <p
            className="font-mono text-lg font-semibold text-foreground"
            data-testid="nornelle-diff-cone"
          >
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
          <p
            className="font-mono text-lg font-semibold text-foreground"
            data-testid="nornelle-writebacks"
          >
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
  );
}
