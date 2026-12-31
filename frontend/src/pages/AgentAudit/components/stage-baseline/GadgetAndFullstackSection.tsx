import { useTranslation } from "react-i18next";
import { ChevronDown } from "lucide-react";
import type {
  FullstackGapsSummary,
  GadgetReachabilitySummary,
} from "@/shared/api/agentTasks";
import { cn } from "@/shared/utils/utils";
import { SEVERITY_DOT_CLASS } from "./helpers";

export function GadgetAndFullstackSection({
  gadgetReachability,
  expandGadgets,
  setExpandGadgets,
  fullstackGaps,
  expandFullstack,
  setExpandFullstack,
}: {
  gadgetReachability: GadgetReachabilitySummary | null | undefined;
  expandGadgets: boolean;
  setExpandGadgets: (updater: (prev: boolean) => boolean) => void;
  fullstackGaps: FullstackGapsSummary | null | undefined;
  expandFullstack: boolean;
  setExpandFullstack: (updater: (prev: boolean) => boolean) => void;
}) {
  const { t: translate } = useTranslation();
  return (
    <>
      {/* v14 Gadget Reachability Matrix */}
      {gadgetReachability && (() => {
        const gadgets = Array.isArray(gadgetReachability.gadgets) ? gadgetReachability.gadgets : [];
        const reachableCount =
          gadgetReachability.summary?.gadget_chain_reachable ??
          gadgets.filter((g) => g.classification === "gadget_chain_reachable").length;
        const sinkOnlyCount =
          gadgetReachability.summary?.sink_without_known_gadget ??
          gadgets.filter((g) => g.classification === "sink_without_known_gadget").length;
        const unusedCount =
          gadgetReachability.summary?.unused_transitive_dep ??
          gadgets.filter((g) => g.classification === "unused_transitive_dep").length;

        return (
          <section
            data-v14-gadgets=""
            aria-label={translate("agent:v14GadgetTitle")}
            className="space-y-3 border-t border-border/50 pt-5"
          >
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex min-w-0 flex-wrap items-baseline gap-x-3 gap-y-1">
                <h3 className="text-sm font-semibold text-foreground">
                  {translate("agent:v14GadgetTitle")}
                </h3>
                <span className="font-mono text-[11px] tabular-nums text-muted-foreground">
                  {translate("agent:v14GadgetCounts", {
                    reachable: reachableCount,
                    sinkOnly: sinkOnlyCount,
                    unused: unusedCount,
                  })}
                </span>
              </div>
              <button
                type="button"
                aria-expanded={expandGadgets}
                onClick={() => setExpandGadgets((prev) => !prev)}
                className="inline-flex items-center gap-1 text-xs font-medium text-muted-foreground transition-colors hover:text-foreground"
              >
                <span>
                  {expandGadgets
                    ? translate("agent:v14CollapseDetails")
                    : translate("agent:v14ExpandDetails", { count: gadgets.length })}
                </span>
                <ChevronDown
                  className={cn("size-3.5 transition-transform", expandGadgets && "rotate-180")}
                />
              </button>
            </div>

            {expandGadgets && (
              <ul className="divide-y divide-border/40 border-y border-border/60 text-xs">
                {gadgets.map((g, idx) => {
                  const isReachable = g.classification === "gadget_chain_reachable";
                  const isSinkOnly = g.classification === "sink_without_known_gadget";
                  return (
                    <li key={g.gadget_id || `${g.package || "g"}-${idx}`} className="space-y-0.5 py-2">
                      <div className="flex flex-wrap items-baseline justify-between gap-2">
                        <div className="flex min-w-0 flex-wrap items-center gap-x-2.5 gap-y-0.5">
                          <span
                            className={cn(
                              "inline-flex shrink-0 items-center gap-1.5 font-medium",
                              isReachable
                                ? "text-severity-critical"
                                : isSinkOnly
                                  ? "text-warning"
                                  : "text-muted-foreground",
                            )}
                          >
                            <span
                              aria-hidden="true"
                              className={cn(
                                "size-1.5 rounded-full",
                                isReachable
                                  ? "bg-severity-critical"
                                  : isSinkOnly
                                    ? "bg-warning"
                                    : "bg-muted-foreground/45",
                              )}
                            />
                            {isReachable
                              ? translate("agent:v14GadgetReachable")
                              : isSinkOnly
                                ? translate("agent:v14GadgetSinkOnly")
                                : translate("agent:v14GadgetUnused")}
                          </span>
                          <span className="break-all font-mono font-semibold text-foreground">
                            {g.package ? `${g.package}${g.version ? `@${g.version}` : ""}` : g.sink_family || "—"}
                          </span>
                          {g.ecosystem && (
                            <span className="font-mono text-[11px] text-muted-foreground">
                              {g.ecosystem}
                            </span>
                          )}
                          {g.entrypoint_reachable && (
                            <span className="text-[11px] font-medium text-severity-high">
                              {translate("agent:v14GadgetEntryReachable")}
                            </span>
                          )}
                        </div>
                        {g.cwe_id && (
                          <span className="font-mono text-[11px] text-muted-foreground">{g.cwe_id}</span>
                        )}
                      </div>
                      {g.reason && (
                        <p className="pl-3 text-[11px] text-muted-foreground">{g.reason}</p>
                      )}
                    </li>
                  );
                })}
              </ul>
            )}
          </section>
        );
      })()}

      {/* v14 Fullstack Authz & DOM-XSS Gaps */}
      {fullstackGaps && (() => {
        const authzGaps = Array.isArray(fullstackGaps.frontend_only_authz_gaps)
          ? fullstackGaps.frontend_only_authz_gaps
          : [];
        const domXss = Array.isArray(fullstackGaps.stored_dom_xss_candidates)
          ? fullstackGaps.stored_dom_xss_candidates
          : [];
        const clientSinks = Array.isArray(fullstackGaps.client_sinks)
          ? fullstackGaps.client_sinks
          : [];
        const combined = [
          ...authzGaps.map((g) => ({ label: translate("agent:v14FullstackAuthzGap"), item: g })),
          ...domXss.map((g) => ({ label: translate("agent:v14FullstackStoredXss"), item: g })),
          ...clientSinks.map((g) => ({ label: translate("agent:v14FullstackClientSink"), item: g })),
        ];

        return (
          <section
            data-v14-fullstack-gaps=""
            aria-label={translate("agent:v14FullstackTitle")}
            className="space-y-3 border-t border-border/50 pt-5"
          >
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex min-w-0 flex-wrap items-baseline gap-x-3 gap-y-1">
                <h3 className="text-sm font-semibold text-foreground">
                  {translate("agent:v14FullstackTitle")}
                </h3>
                <span className="font-mono text-[11px] tabular-nums text-muted-foreground">
                  {translate("agent:v14FullstackCounts", {
                    authz: authzGaps.length,
                    xss: domXss.length,
                    sinks: clientSinks.length,
                  })}
                </span>
              </div>
              <button
                type="button"
                aria-expanded={expandFullstack}
                onClick={() => setExpandFullstack((prev) => !prev)}
                className="inline-flex items-center gap-1 text-xs font-medium text-muted-foreground transition-colors hover:text-foreground"
              >
                <span>
                  {expandFullstack
                    ? translate("agent:v14CollapseDetails")
                    : translate("agent:v14ExpandDetails", { count: combined.length })}
                </span>
                <ChevronDown
                  className={cn("size-3.5 transition-transform", expandFullstack && "rotate-180")}
                />
              </button>
            </div>

            {expandFullstack && (
              <ul className="divide-y divide-border/40 border-y border-border/60 text-xs">
                {combined.map(({ label, item }, idx) => {
                  const sev = (item.severity || "medium").toLowerCase();
                  const target =
                    [item.method?.toUpperCase(), item.backend_path || item.frontend_path]
                      .filter(Boolean)
                      .join(" ") ||
                    item.sink_type ||
                    item.kind ||
                    "—";
                  const loc =
                    item.frontend_file || item.backend_file || item.file_path
                      ? `${item.frontend_file || item.backend_file || item.file_path}${item.line_start ? `:${item.line_start}` : ""}`
                      : "";
                  return (
                    <li key={`${label}-${target}-${idx}`} className="space-y-0.5 py-2">
                      <div className="flex flex-wrap items-baseline justify-between gap-2">
                        <div className="flex min-w-0 flex-wrap items-center gap-x-2.5 gap-y-0.5">
                          <span
                            aria-hidden="true"
                            className={cn(
                              "size-1.5 shrink-0 rounded-full",
                              SEVERITY_DOT_CLASS[sev] ?? SEVERITY_DOT_CLASS.medium,
                            )}
                          />
                          <span className="font-medium text-foreground">{label}</span>
                          <span className="break-all font-mono text-primary">{target}</span>
                          {item.sink_type && item.sink_type !== target && (
                            <span className="font-mono text-[11px] text-severity-high">
                              {item.sink_type}
                            </span>
                          )}
                          {item.cwe_id && (
                            <span className="font-mono text-[11px] text-muted-foreground">
                              {item.cwe_id}
                            </span>
                          )}
                        </div>
                        {loc && (
                          <span className="break-all font-mono text-[11px] text-muted-foreground">
                            {loc}
                          </span>
                        )}
                      </div>
                      {item.reason && (
                        <p className="pl-3.5 text-[11px] text-muted-foreground">{item.reason}</p>
                      )}
                    </li>
                  );
                })}
              </ul>
            )}
          </section>
        );
      })()}
    </>
  );
}
