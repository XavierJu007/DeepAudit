import { AlertTriangle, Check, Copy, Link2, RefreshCw, ShieldCheck } from "lucide-react";
import { useTranslation } from "react-i18next";

import { Button } from "@/components/ui/button";
import type { NornelleEndpointItem } from "./helpers";

interface EndpointsSectionProps {
  protocolVersion?: string;
  endpoints: NornelleEndpointItem[];
  loading: boolean;
  loadError: string | null;
  checking: boolean;
  copiedKey: string | null;
  onSelfCheck: () => void;
  onRefresh: () => void;
  onCopy: (key: string, label: string, url: string) => void;
}

export function EndpointsSection({
  protocolVersion,
  endpoints,
  loading,
  loadError,
  checking,
  copiedKey,
  onSelfCheck,
  onRefresh,
  onCopy,
}: EndpointsSectionProps) {
  const { t: translate } = useTranslation();

  return (
    <section className="pb-6 space-y-4">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div className="space-y-1">
          <div className="flex flex-wrap items-center gap-2.5">
            <Link2 className="w-4 h-4 text-primary shrink-0" />
            <h3 className="text-sm font-semibold uppercase tracking-wider text-foreground">
              {translate("system:nornelleBridgeTitle")}
            </h3>
            {protocolVersion && (
              <span className="font-mono text-xs text-muted-foreground">{protocolVersion}</span>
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
            onClick={onSelfCheck}
            disabled={checking}
            className="cyber-btn-ghost h-8"
          >
            <ShieldCheck className="h-3.5 w-3.5 mr-1.5" />
            {checking
              ? translate("system:nornelleSelfChecking")
              : translate("system:nornelleSelfCheck")}
          </Button>
          <Button
            type="button"
            variant="outline"
            size="sm"
            onClick={onRefresh}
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
            onClick={onRefresh}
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
            <li key={ep.key} className="flex flex-wrap items-center justify-between gap-3 py-3">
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
                onClick={() => onCopy(ep.key, label, ep.url)}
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
  );
}
