import { CheckCircle, Clock, Download, Lightbulb } from "lucide-react";
import { useTranslation } from "react-i18next";
import { Button } from "@/components/ui/button";
import type {
  InstantAnalysisApiResult,
  InstantAuditDomain,
} from "@/shared/api/database";
import { parseAiExplain } from "@/shared/utils/parseAiExplain";
import { cn } from "@/shared/utils/utils";
import {
  domainSegmentLabel,
  getSeverityMeta,
  issueDomainLabel,
  type SeverityFilter,
  type UnifiedInstantItem,
} from "./instantAnalysisUtils";

export interface InstantResultsSectionProps {
  result: InstantAnalysisApiResult;
  language: string;
  auditDomain: InstantAuditDomain;
  analysisTime: number;
  unifiedFindings: UnifiedInstantItem[];
  deterministicCount: number;
  filteredFindings: UnifiedInstantItem[];
  severityFilter: SeverityFilter;
  onSeverityFilterChange: (filter: SeverityFilter) => void;
  onOpenExport: () => void;
}

export function InstantResultsSection({
  result,
  language,
  auditDomain,
  analysisTime,
  unifiedFindings,
  deterministicCount,
  filteredFindings,
  severityFilter,
  onSeverityFilterChange,
  onOpenExport,
}: InstantResultsSectionProps) {
  const { t: translate } = useTranslation();

  const filterTabs: ReadonlyArray<{ key: SeverityFilter; label: string }> = [
    { key: "all", label: `${translate("audit:all")} (${unifiedFindings.length})` },
    ...(deterministicCount > 0
      ? [
          {
            key: "deterministic" as const,
            label: translate("audit:instantSourceDeterministic", {
              count: deterministicCount,
            }),
          },
        ]
      : []),
    {
      key: "critical",
      label: `${translate("common:critical")} (${unifiedFindings.filter((i) => i.severity === "critical").length})`,
    },
    {
      key: "high",
      label: `${translate("common:high")} (${unifiedFindings.filter((i) => i.severity === "high").length})`,
    },
    {
      key: "medium",
      label: `${translate("common:medium")} (${unifiedFindings.filter((i) => i.severity === "medium").length})`,
    },
  ];

  return (
    <section
      aria-label={translate("common:analysisResults")}
      className="space-y-5 border-t border-border/60 pt-6"
    >
      {/* Compact One-Line Result Header */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex flex-wrap items-center gap-x-4 gap-y-1">
          <h2 className="text-sm font-semibold text-foreground inline-flex items-center gap-2">
            <CheckCircle className="w-4 h-4 text-success shrink-0" />
            <span>{translate("common:analysisResults")}</span>
          </h2>
          <span className="font-mono text-xs tabular-nums text-muted-foreground">
            {translate("audit:instantResultsSummary", {
              score: (result.quality_score ?? 0).toFixed(1),
              total: unifiedFindings.length,
              time: (analysisTime ?? 0).toFixed(2),
            })}
          </span>
          <span className="font-mono text-[11px] uppercase text-muted-foreground">
            {language} · {domainSegmentLabel(result.audit_domain || auditDomain, translate)}
          </span>
        </div>

        <Button
          type="button"
          variant="outline"
          size="sm"
          onClick={onOpenExport}
          className="h-8 text-xs"
        >
          <Download className="w-3.5 h-3.5 mr-1.5" />
          {translate("common:exportReport")}
        </Button>
      </div>

      {unifiedFindings.length > 0 ? (
        <div className="space-y-2">
          {/* Quiet Filter Strip */}
          <div className="flex items-center gap-4 overflow-x-auto border-b border-border/60 text-xs">
            {filterTabs.map((tab) => {
              const active = severityFilter === tab.key;
              return (
                <button
                  key={tab.key}
                  type="button"
                  aria-pressed={active}
                  onClick={() => onSeverityFilterChange(tab.key)}
                  className={cn(
                    "-mb-px border-b-2 pb-2 font-mono text-[11px] uppercase whitespace-nowrap transition-colors",
                    active
                      ? "border-primary text-foreground font-semibold"
                      : "border-transparent text-muted-foreground hover:text-foreground",
                  )}
                >
                  {tab.label}
                </button>
              );
            })}
          </div>

          {/* Hairline Findings List (Deterministic AST/Semantic + LLM unified) */}
          <ul className="divide-y divide-border/50">
            {filteredFindings.map((item) => {
              const sev = getSeverityMeta(item.severity, translate);
              const parsedExplain = item.aiExplanation
                ? parseAiExplain(item.aiExplanation)
                : null;
              return (
                <li
                  key={item.key}
                  data-finding-source={item.source}
                  data-finding-domain={item.domain}
                  className="py-5 space-y-3"
                >
                  <div className="flex flex-wrap items-start justify-between gap-3">
                    <div className="min-w-0 flex-1 space-y-1">
                      <div className="flex flex-wrap items-center gap-x-2.5 gap-y-1">
                        <span
                          className={cn(
                            "inline-flex items-center gap-1.5 font-mono text-[11px] font-semibold uppercase",
                            sev.text,
                          )}
                        >
                          <span
                            aria-hidden="true"
                            className={cn("h-1.5 w-1.5 rounded-full", sev.dot)}
                          />
                          {sev.label}
                        </span>
                        <h3 className="text-sm font-semibold text-foreground break-words">
                          {item.title}
                        </h3>
                      </div>
                      <p className="flex flex-wrap items-center gap-x-2.5 gap-y-0.5 text-[11px] font-mono tabular-nums text-muted-foreground">
                        <span>
                          L{item.lineStart}
                          {item.lineEnd ? `–${item.lineEnd}` : ""}
                          {item.column ? `:${item.column}` : ""}
                        </span>
                        <span aria-hidden="true" className="text-border">
                          ·
                        </span>
                        <span>{issueDomainLabel(item.domain, translate)}</span>
                        <span aria-hidden="true" className="text-border">
                          ·
                        </span>
                        <span className={item.source === "deterministic" ? "text-primary" : ""}>
                          {item.engineLabel}
                        </span>
                        {item.ruleId && (
                          <>
                            <span aria-hidden="true" className="text-border">
                              ·
                            </span>
                            <span>{item.ruleId}</span>
                          </>
                        )}
                        {item.cweId && (
                          <>
                            <span aria-hidden="true" className="text-border">
                              ·
                            </span>
                            <span>{item.cweId}</span>
                          </>
                        )}
                      </p>
                    </div>
                  </div>

                  {item.description && (
                    <p className="text-xs leading-relaxed text-foreground/90">
                      {item.description}
                    </p>
                  )}

                  {item.codeSnippet && (
                    <pre className="rounded bg-surface-sunken px-3 py-2.5 text-xs font-mono text-foreground overflow-x-auto">
                      <code>{item.codeSnippet}</code>
                    </pre>
                  )}

                  {item.remediation && (
                    <div className="border-l-2 border-primary/50 pl-3.5 py-0.5 space-y-0.5">
                      <p className="inline-flex items-center gap-1.5 text-[11px] font-medium uppercase tracking-wider text-primary">
                        <Lightbulb className="w-3 h-3" />
                        <span>{translate("common:remediation")}</span>
                      </p>
                      <p className="text-xs leading-relaxed text-muted-foreground">
                        {item.remediation}
                      </p>
                    </div>
                  )}

                  {parsedExplain && (
                    <div className="border-l-2 border-border pl-3.5 py-0.5 space-y-1 text-xs text-muted-foreground">
                      {typeof parsedExplain === "string" ? (
                        <p className="leading-relaxed">{parsedExplain}</p>
                      ) : (
                        <>
                          {parsedExplain.what && (
                            <p>
                              <strong className="text-foreground">
                                {translate("audit:issue")}
                              </strong>{" "}
                              {parsedExplain.what}
                            </p>
                          )}
                          {parsedExplain.why && (
                            <p>
                              <strong className="text-foreground">
                                {translate("audit:cause")}
                              </strong>{" "}
                              {parsedExplain.why}
                            </p>
                          )}
                          {parsedExplain.how && (
                            <p>
                              <strong className="text-foreground">
                                {translate("audit:solution")}
                              </strong>{" "}
                              {parsedExplain.how}
                            </p>
                          )}
                        </>
                      )}
                    </div>
                  )}
                </li>
              );
            })}
          </ul>
        </div>
      ) : (
        <div className="border-y border-border/60 py-12 text-center space-y-1.5">
          <CheckCircle className="w-8 h-8 mx-auto text-success" />
          <p className="text-sm font-medium text-foreground">
            {translate("audit:excellentCodeQuality")}
          </p>
          <p className="text-xs text-muted-foreground">{translate("audit:noIssuesFound")}</p>
        </div>
      )}

      <div className="flex items-center gap-1.5 text-[11px] font-mono text-muted-foreground">
        <Clock className="w-3 h-3" />
        <span>{(analysisTime ?? 0).toFixed(2)}s</span>
      </div>
    </section>
  );
}
