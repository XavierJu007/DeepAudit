import { ArrowRight } from "lucide-react";
import { useState } from "react";
import { useTranslation } from "react-i18next";
import { locationLabel } from "../../workbench";
import { AttackPathGraph, type CallChainItem } from "../AttackPathGraph";
import { Severity, Tag } from "../WorkbenchUI";

export function CallChainsSection({
  chains,
  compositionalSummaries,
}: {
  chains: CallChainItem[];
  compositionalSummaries?: Record<string, unknown>;
}) {
  const { t: translate } = useTranslation();
  const [viewMode, setViewMode] = useState<"list" | "graph">("list");

  return (
    <section aria-label={translate("agent:callChainsTitle")} className="space-y-3 border-b border-border/70 pb-5">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h3 className="flex items-center gap-2 text-sm font-semibold text-foreground">
          {translate("agent:callChainsTitle")}
          <Tag>{chains.length}</Tag>
        </h3>
        <div role="group" aria-label={translate("agent:callChainsTitle")} className="flex items-center gap-3 text-xs">
          {(["list", "graph"] as const).map((mode) => {
            const active = viewMode === mode;
            return (
              <button
                key={mode}
                type="button"
                aria-pressed={active}
                onClick={() => setViewMode(mode)}
                className={`border-b-2 pb-0.5 font-medium transition-colors ${
                  active
                    ? "border-primary text-foreground"
                    : "border-transparent text-muted-foreground hover:text-foreground"
                }`}
              >
                {translate(mode === "list" ? "agent:callChainViewList" : "agent:callChainViewGraph")}
              </button>
            );
          })}
        </div>
      </div>

      {viewMode === "graph" ? (
        <AttackPathGraph chains={chains} compositionalSummaries={compositionalSummaries} />
      ) : (
        <ul className="divide-y divide-border/50 border-t border-border/50">
        {chains.map((chain, i) => {
          const hops = Array.isArray(chain.hops) ? chain.hops : [];
          const edgeKinds = Array.isArray(chain.edge_kinds)
            ? [...new Set(chain.edge_kinds.filter((kind): kind is string => typeof kind === "string" && kind.length > 0))]
            : [];
          const guards = Array.isArray(chain.guards_along_chain) ? chain.guards_along_chain : [];
          const hopCount = typeof chain.hop_count === "number" ? chain.hop_count : hops.length;
          const sinkLoc = locationLabel(
            chain.sink_file ?? null,
            typeof chain.sink_line === "number" ? chain.sink_line : null,
          );
          const key = chain.chain_id || `${chain.entrypoint_label ?? "ep"}-${chain.sink_file ?? "sink"}-${i}`;

          return (
            <li key={key} className="py-2.5 text-xs">
              <details>
                <summary className="flex cursor-pointer flex-wrap items-center justify-between gap-2">
                  <div className="flex min-w-0 flex-1 flex-wrap items-center gap-x-2 gap-y-1">
                    <Severity value={(chain.severity || "high").toLowerCase()} />
                    <span className="font-mono tabular-nums text-muted-foreground">
                      {translate("agent:callChainHops", { count: hopCount })}
                    </span>
                    <span className="inline-flex min-w-0 flex-wrap items-center gap-1 font-mono text-foreground">
                      <span className="break-all">{chain.entrypoint_label || chain.entrypoint_file || "—"}</span>
                      <ArrowRight className="inline size-3 shrink-0 text-muted-foreground" />
                      <span className="break-all text-primary">{chain.sink_label || "—"}</span>
                    </span>
                    {edgeKinds.length > 0 && (
                      <span className="font-mono text-[11px] text-muted-foreground">
                        {edgeKinds.join(" · ")}
                      </span>
                    )}
                    {guards.length > 0 && (
                      <span className="text-[11px] text-muted-foreground">
                        {translate("agent:callChainGuards", { count: guards.length })}
                      </span>
                    )}
                  </div>
                  <div className="flex flex-wrap items-center gap-2 font-mono text-muted-foreground">
                    {chain.cwe_id && <span>{chain.cwe_id}</span>}
                    {chain.pattern_id && <span>{chain.pattern_id}</span>}
                    {sinkLoc && <span className="break-all">{sinkLoc}</span>}
                  </div>
                </summary>

                {(hops.length > 0 || guards.length > 0) && (
                  <div className="ml-1 mt-2.5 space-y-2.5 border-l-2 border-border pl-3">
                    {hops.length > 0 && (
                      <div className="space-y-1">
                        <h4 className="text-[11px] font-semibold uppercase tracking-wide text-muted-foreground">
                          {translate("agent:callChainHopsHeading")}
                        </h4>
                        <ol className="space-y-1 font-mono text-[11px]">
                          {hops.map((hop, hopIdx) => {
                            const hopLine = typeof hop.line === "number"
                              ? hop.line
                              : typeof hop.line_start === "number"
                                ? hop.line_start
                                : null;
                            const hopLoc = locationLabel(hop.file_path ?? null, hopLine);
                            const hopName = hop.symbol || hop.label || hop.name || "—";
                            return (
                              <li key={hop.symbol_id || `${hopName}-${hopIdx}`} className="flex flex-wrap items-baseline justify-between gap-2">
                                <span className="flex flex-wrap items-baseline gap-2">
                                  <span className="tabular-nums text-muted-foreground">{hopIdx + 1}.</span>
                                  <span className="break-all text-foreground">{hopName}</span>
                                  {typeof hop.edge_kind === "string" && hop.edge_kind.length > 0 && (
                                    <span className="text-muted-foreground">{hop.edge_kind}</span>
                                  )}
                                </span>
                                {hopLoc && <span className="break-all text-muted-foreground">{hopLoc}</span>}
                              </li>
                            );
                          })}
                        </ol>
                      </div>
                    )}

                    {guards.length > 0 && (
                      <div className="space-y-1">
                        <h4 className="text-[11px] font-semibold uppercase tracking-wide text-muted-foreground">
                          {translate("agent:callChainGuardsHeading")}
                        </h4>
                        <ul className="space-y-1 font-mono text-[11px] text-muted-foreground">
                          {guards.map((guard, guardIdx) => {
                            if (typeof guard === "string") {
                              return <li key={guardIdx} className="break-all">{guard}</li>;
                            }
                            const guardLoc = locationLabel(
                              typeof guard.file_path === "string" ? guard.file_path : null,
                              typeof guard.line === "number" ? guard.line : null,
                            );
                            const guardText = guard.detail || guard.symbol || guard.kind || "—";
                            return (
                              <li key={guardIdx} className="flex flex-wrap items-baseline justify-between gap-2">
                                <span className="flex flex-wrap items-baseline gap-2">
                                  {typeof guard.kind === "string" && guard.kind.length > 0 && (
                                    <span className="text-foreground">{guard.kind}</span>
                                  )}
                                  <span className="break-all">{guardText}</span>
                                </span>
                                {guardLoc && <span className="break-all">{guardLoc}</span>}
                              </li>
                            );
                          })}
                        </ul>
                      </div>
                    )}
                  </div>
                )}
              </details>
            </li>
          );
        })}
      </ul>
      )}
    </section>
  );
}
