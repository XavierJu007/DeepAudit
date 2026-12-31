import { useTranslation } from "react-i18next";
import { ChevronDown } from "lucide-react";
import type {
  FrameworkTruthSummary,
  LiveConfirmationGateSummary,
} from "@/shared/api/agentTasks";
import { cn } from "@/shared/utils/utils";
import {
  DEFAULT_BIZLOGIC_ROWS,
  SEVERITY_DOT_CLASS,
  type BusinessLogicAnomalyLike,
} from "./helpers";

export function BusinessLogicAndFrameworkSection({
  businessLogicAnomalies,
  businessLogicTotal,
  visibleAnomalies,
  hiddenAnomaliesCount,
  expandBizLogic,
  setExpandBizLogic,
  liveGate,
  frameworkTruth,
  truthSqlInterpolatedCount,
  expandTruth,
  setExpandTruth,
}: {
  businessLogicAnomalies: BusinessLogicAnomalyLike[];
  businessLogicTotal: number;
  visibleAnomalies: BusinessLogicAnomalyLike[];
  hiddenAnomaliesCount: number;
  expandBizLogic: boolean;
  setExpandBizLogic: (updater: (prev: boolean) => boolean) => void;
  liveGate: LiveConfirmationGateSummary | null;
  frameworkTruth: FrameworkTruthSummary | null | undefined;
  truthSqlInterpolatedCount: number;
  expandTruth: boolean;
  setExpandTruth: (updater: (prev: boolean) => boolean) => void;
}) {
  const { t: translate } = useTranslation();
  return (
    <>
      {/* Business Logic / IDOR Anomalies */}
      {businessLogicAnomalies.length > 0 && (
        <section
          aria-label={translate("agent:stageBaselineBizLogicTitle", {
            defaultValue: "业务逻辑与越权异常",
          })}
          className="space-y-3 border-t border-border/50 pt-5"
        >
          <div className="flex flex-wrap items-baseline justify-between gap-2">
            <h3 className="text-sm font-semibold text-foreground">
              {translate("agent:stageBaselineBizLogicTitle", {
                defaultValue: "业务逻辑与越权异常",
              })}
            </h3>
            <span className="font-mono text-xs tabular-nums text-muted-foreground">
              {translate("agent:stageBaselineBizLogicCount", {
                count: businessLogicTotal,
                defaultValue: "{{count}} 项异常",
              })}
            </span>
          </div>

          <ul className="divide-y divide-border/40 border-y border-border/60 text-xs">
            {visibleAnomalies.map((item, idx) => {
              const sev = (item.severity || "medium").toLowerCase();
              const kind = (item.kind || "").trim().toLowerCase();
              const kindMeta =
                kind === "sibling_missing_authz"
                  ? {
                      label: translate("agent:stageBaselineBizLogicKindSibling", {
                        defaultValue: "同控制器缺失鉴权",
                      }),
                      tone: "text-severity-high",
                    }
                  : kind === "horizontal_idor_candidate"
                    ? {
                        label: translate("agent:stageBaselineBizLogicKindIdor", {
                          defaultValue: "水平越权候选 (IDOR)",
                        }),
                        tone: "text-severity-critical",
                      }
                    : kind === "workflow_guard_missing"
                      ? {
                          label: translate("agent:stageBaselineBizLogicKindWorkflow", {
                            defaultValue: "状态流转守卫缺失",
                          }),
                          tone: "text-warning",
                        }
                      : {
                          label: item.kind || "anomaly",
                          tone: "text-foreground",
                        };

              const peerPct =
                typeof item.peer_protected_ratio === "number" &&
                Number.isFinite(item.peer_protected_ratio)
                  ? Math.max(
                      0,
                      Math.min(
                        100,
                        item.peer_protected_ratio <= 1
                          ? Math.round(item.peer_protected_ratio * 100)
                          : Math.round(item.peer_protected_ratio),
                      ),
                    )
                  : null;
              const loc = item.file_path
                ? typeof item.line === "number" && item.line > 0
                  ? `${item.file_path}:${item.line}`
                  : item.file_path
                : "";

              return (
                <li
                  key={item.anomaly_id || `${kind}-${item.file_path || idx}-${item.line || idx}`}
                  data-anomaly-kind={kind || "unknown"}
                  className="space-y-1 py-2.5 transition-colors hover:bg-surface-hover/40"
                >
                  <div className="flex flex-wrap items-baseline justify-between gap-x-3 gap-y-1">
                    <div className="flex min-w-0 flex-wrap items-center gap-x-2.5 gap-y-1">
                      <span
                        aria-hidden="true"
                        className={cn(
                          "size-1.5 shrink-0 rounded-full",
                          SEVERITY_DOT_CLASS[sev] ?? SEVERITY_DOT_CLASS.medium,
                        )}
                      />
                      <span className={cn("font-medium", kindMeta.tone)}>{kindMeta.label}</span>
                      {(item.method || item.path) && (
                        <span className="break-all font-mono font-semibold text-foreground">
                          {[item.method?.toUpperCase(), item.path].filter(Boolean).join(" ")}
                        </span>
                      )}
                      {peerPct !== null && (
                        <span className="font-mono text-[11px] tabular-nums text-muted-foreground">
                          {translate("agent:stageBaselineBizLogicPeerRatio", {
                            pct: peerPct,
                            defaultValue: "同文件受保护 {{pct}}%",
                          })}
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

                  {item.evidence && (
                    <p className="pl-3.5 text-xs leading-relaxed text-muted-foreground">
                      {item.evidence}
                    </p>
                  )}
                </li>
              );
            })}
          </ul>

          {(hiddenAnomaliesCount > 0 ||
            (expandBizLogic && businessLogicAnomalies.length > DEFAULT_BIZLOGIC_ROWS)) && (
            <button
              type="button"
              onClick={() => setExpandBizLogic((prev) => !prev)}
              className="inline-flex items-center gap-1 text-xs font-medium text-muted-foreground transition-colors hover:text-foreground"
            >
              <span>
                {expandBizLogic
                  ? translate("agent:stageCollapseList", { defaultValue: "收起" })
                  : translate("agent:stageExpandRemaining", {
                      count: hiddenAnomaliesCount,
                      defaultValue: "展开其余 {{count}} 项",
                    })}
              </span>
              <ChevronDown
                className={cn("size-3.5 transition-transform", expandBizLogic && "rotate-180")}
              />
            </button>
          )}
        </section>
      )}

      {/* v14 Live Confirmation Gate hairline summary */}
      {liveGate && (
        <section
          data-live-confirmation-gate=""
          aria-label={translate("agent:confirmationGateSummaryHeading")}
          className="flex flex-wrap items-baseline justify-between gap-2 border-t border-border/50 pt-4 text-xs"
        >
          <h3 className="font-semibold text-foreground">
            {translate("agent:confirmationGateSummaryHeading")}
          </h3>
          <p className="font-mono text-[11px] tabular-nums text-muted-foreground">
            {translate("agent:confirmationGateCounts", {
              confirmed: liveGate.live_confirmed_count ?? 0,
              review: liveGate.high_critical_needs_review_count ?? 0,
              liveChains: liveGate.live_confirmed_chains_count ?? 0,
              staticChains: liveGate.static_hypothesis_chains_count ?? 0,
            })}
          </p>
        </section>
      )}

      {/* v14 Framework Security Truth Table (masked config facts only — zero raw secrets) */}
      {frameworkTruth && (() => {
        const facts = Array.isArray(frameworkTruth.config_facts) ? frameworkTruth.config_facts : [];
        const rules = Array.isArray(frameworkTruth.filter_rules) ? frameworkTruth.filter_rules : [];
        const sqlSites = Array.isArray(frameworkTruth.sql_binding_sites)
          ? frameworkTruth.sql_binding_sites
          : [];
        const anonPaths = Array.isArray(frameworkTruth.anonymous_paths)
          ? frameworkTruth.anonymous_paths
          : [];
        const frameworks = Array.isArray(frameworkTruth.frameworks) ? frameworkTruth.frameworks : [];
        const detailTotal = facts.length + rules.length + sqlSites.length;

        return (
          <section
            data-v14-framework-truth=""
            aria-label={translate("agent:v14TruthTitle")}
            className="space-y-3 border-t border-border/50 pt-5"
          >
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex min-w-0 flex-wrap items-baseline gap-x-3 gap-y-1">
                <h3 className="text-sm font-semibold text-foreground">
                  {translate("agent:v14TruthTitle")}
                </h3>
                {frameworks.length > 0 && (
                  <span className="font-mono text-[11px] text-primary">{frameworks.join(" / ")}</span>
                )}
                <span className="font-mono text-[11px] tabular-nums text-muted-foreground">
                  {translate("agent:v14TruthSummary", {
                    facts: facts.length,
                    rules: rules.length,
                    interp: truthSqlInterpolatedCount,
                    anon: anonPaths.length,
                  })}
                </span>
              </div>
              {detailTotal > 0 && (
                <button
                  type="button"
                  aria-expanded={expandTruth}
                  onClick={() => setExpandTruth((prev) => !prev)}
                  className="inline-flex items-center gap-1 text-xs font-medium text-muted-foreground transition-colors hover:text-foreground"
                >
                  <span>
                    {expandTruth
                      ? translate("agent:v14CollapseDetails")
                      : translate("agent:v14ExpandDetails", { count: detailTotal })}
                  </span>
                  <ChevronDown
                    className={cn("size-3.5 transition-transform", expandTruth && "rotate-180")}
                  />
                </button>
              )}
            </div>

            {expandTruth && (
              <div className="space-y-4 border-y border-border/60 py-3 text-xs">
                {facts.length > 0 && (
                  <div className="space-y-1.5">
                    <h4 className="text-[11px] font-semibold text-muted-foreground">
                      {translate("agent:v14TruthConfigFacts")}
                    </h4>
                    <ul className="divide-y divide-border/40">
                      {facts.map((fact, idx) => (
                        <li
                          key={`${fact.key}-${fact.file_path || idx}-${idx}`}
                          className="flex flex-wrap items-baseline justify-between gap-x-3 gap-y-1 py-1.5"
                        >
                          <div className="flex min-w-0 flex-wrap items-baseline gap-x-2 gap-y-0.5 font-mono text-[11px]">
                            <span className="font-medium text-foreground">{fact.key}</span>
                            <span className="break-all text-muted-foreground">
                              {fact.value_masked}
                            </span>
                            {fact.framework && (
                              <span className="text-muted-foreground/80">· {fact.framework}</span>
                            )}
                          </div>
                          {fact.file_path && (
                            <span className="break-all font-mono text-[11px] text-muted-foreground">
                              {fact.line_start ? `${fact.file_path}:${fact.line_start}` : fact.file_path}
                            </span>
                          )}
                        </li>
                      ))}
                    </ul>
                  </div>
                )}

                {rules.length > 0 && (
                  <div className="space-y-1.5 border-t border-border/40 pt-3">
                    <h4 className="text-[11px] font-semibold text-muted-foreground">
                      {translate("agent:v14TruthFilterRules")}
                    </h4>
                    <ul className="divide-y divide-border/40">
                      {rules.map((rule, idx) => (
                        <li
                          key={`${rule.pattern}-${idx}`}
                          className="flex flex-wrap items-baseline justify-between gap-x-3 gap-y-1 py-1.5 font-mono text-[11px]"
                        >
                          <div className="flex min-w-0 flex-wrap items-center gap-x-2.5 gap-y-0.5">
                            <span className="break-all font-medium text-foreground">{rule.pattern}</span>
                            {rule.expression && (
                              <span className="text-muted-foreground">{rule.expression}</span>
                            )}
                            <span
                              className={cn(
                                "inline-flex items-center gap-1 font-sans",
                                rule.auth_required ? "text-success" : "text-warning",
                              )}
                            >
                              <span
                                aria-hidden="true"
                                className={cn(
                                  "size-1.5 rounded-full",
                                  rule.auth_required ? "bg-success" : "bg-warning",
                                )}
                              />
                              {rule.auth_required
                                ? translate("agent:v14TruthAuthRequired")
                                : translate("agent:v14TruthAuthOpen")}
                            </span>
                          </div>
                          {rule.file_path && (
                            <span className="break-all text-muted-foreground">
                              {rule.line_start ? `${rule.file_path}:${rule.line_start}` : rule.file_path}
                            </span>
                          )}
                        </li>
                      ))}
                    </ul>
                  </div>
                )}

                {sqlSites.length > 0 && (
                  <div className="space-y-1.5 border-t border-border/40 pt-3">
                    <h4 className="text-[11px] font-semibold text-muted-foreground">
                      {translate("agent:v14TruthSqlBindings")}
                    </h4>
                    <ul className="divide-y divide-border/40">
                      {sqlSites.map((site, idx) => {
                        const isInterp =
                          (site.kind || "").toLowerCase().includes("interp") ||
                          (site.snippet || "").includes("${");
                        return (
                          <li
                            key={`${site.file_path}-${site.line_start}-${idx}`}
                            className="space-y-0.5 py-1.5 font-mono text-[11px]"
                          >
                            <div className="flex flex-wrap items-baseline justify-between gap-2">
                              <span className={cn("font-sans font-medium", isInterp ? "text-severity-high" : "text-success")}>
                                {isInterp
                                  ? translate("agent:v14TruthInterpolated")
                                  : translate("agent:v14TruthParameterized")}
                              </span>
                              <span className="break-all text-muted-foreground">
                                {site.file_path}:{site.line_start}
                              </span>
                            </div>
                            {site.snippet && (
                              <p className="overflow-x-auto break-all text-foreground/85">{site.snippet}</p>
                            )}
                          </li>
                        );
                      })}
                    </ul>
                  </div>
                )}
              </div>
            )}
          </section>
        );
      })()}
    </>
  );
}
