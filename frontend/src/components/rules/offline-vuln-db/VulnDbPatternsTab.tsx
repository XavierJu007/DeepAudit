import { ChevronDown, ChevronRight, ExternalLink, Search } from "lucide-react";
import { useTranslation } from "react-i18next";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { ThemedSelect } from "@/components/ui/ThemedSelect";
import type { CodePatternEntry } from "@/shared/api/vulnDb";
import {
  isSafeHttpUrl,
  SEVERITY_META,
  SEVERITY_OPTIONS,
  SeverityIndicator,
} from "./shared";

export interface VulnDbPatternsTabProps {
  isZh: boolean;
  languages: string[];
  query: string;
  language: string;
  severity: string;
  patterns: CodePatternEntry[];
  total: number;
  loading: boolean;
  error: string | null;
  expandedPatterns: ReadonlySet<string>;
  onQueryChange: (value: string) => void;
  onLanguageChange: (value: string) => void;
  onSeverityChange: (value: string) => void;
  onTogglePattern: (id: string) => void;
  onRetry: () => void;
}

export function VulnDbPatternsTab({
  isZh,
  languages,
  query,
  language,
  severity,
  patterns,
  total,
  loading,
  error,
  expandedPatterns,
  onQueryChange,
  onLanguageChange,
  onSeverityChange,
  onTogglePattern,
  onRetry,
}: VulnDbPatternsTabProps) {
  const { t: translate } = useTranslation();

  return (
    <div role="tabpanel" className="space-y-4">
      <div className="flex flex-wrap items-center gap-3">
        <div className="relative min-w-[220px] flex-1 max-w-md">
          <Search className="pointer-events-none absolute left-2.5 top-1/2 h-4 w-4 -translate-y-1/2 text-muted-foreground" />
          <Input
            type="search"
            aria-label={translate("rulesPrompts:vulnDbSearchPatternsPlaceholder")}
            placeholder={translate("rulesPrompts:vulnDbSearchPatternsPlaceholder")}
            value={query}
            onChange={(e) => onQueryChange(e.target.value)}
            className="h-9 !pl-8 text-sm"
          />
        </div>
        <ThemedSelect
          ariaLabel={translate("rulesPrompts:vulnDbLanguages")}
          value={language}
          onValueChange={onLanguageChange}
          triggerClassName="w-auto min-w-[8.5rem]"
          options={[
            { value: "", label: translate("rulesPrompts:vulnDbAllLanguages") },
            ...languages.map((lang) => ({ value: lang, label: lang })),
          ]}
        />
        <ThemedSelect
          ariaLabel={translate("rulesPrompts:severity")}
          value={severity}
          onValueChange={onSeverityChange}
          triggerClassName="w-auto min-w-[8rem] font-sans"
          options={[
            { value: "", label: translate("rulesPrompts:vulnDbAllSeverities") },
            ...SEVERITY_OPTIONS.map((sev) => ({ value: sev, label: translate(SEVERITY_META[sev].key) })),
          ]}
        />
        <span className="ml-auto font-mono text-xs tabular-nums text-muted-foreground">
          {translate("rulesPrompts:vulnDbShowingCount", { shown: patterns.length, total })}
        </span>
      </div>

      {error && (
        <div role="alert" className="flex items-center justify-between gap-2 border-b border-destructive/40 pb-3 text-sm text-destructive">
          <span>{error}</span>
          <Button type="button" size="sm" variant="outline" onClick={onRetry}>
            {translate("rulesPrompts:vulnDbRetry")}
          </Button>
        </div>
      )}

      {loading && patterns.length === 0 ? (
        <p className="py-10 text-center font-mono text-sm text-muted-foreground">{translate("common:loading")}</p>
      ) : patterns.length === 0 ? (
        <p className="py-12 text-center text-sm text-muted-foreground">{translate("rulesPrompts:vulnDbNoPatterns")}</p>
      ) : (
        <div className="divide-y divide-border/60 border-t border-border/60">
          {patterns.map((pattern) => {
            const expanded = expandedPatterns.has(pattern.id);
            const displayTitle = isZh && pattern.title_zh ? pattern.title_zh : pattern.title;
            return (
              <div key={pattern.id} className="py-3.5">
                <button
                  type="button"
                  aria-expanded={expanded}
                  onClick={() => onTogglePattern(pattern.id)}
                  className="flex w-full items-start gap-2.5 text-left transition-colors hover:text-primary"
                >
                  <span className="mt-0.5 shrink-0 text-muted-foreground">
                    {expanded ? <ChevronDown className="h-4 w-4" /> : <ChevronRight className="h-4 w-4" />}
                  </span>
                  <div className="min-w-0 flex-1 space-y-1">
                    <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
                      <span className="font-mono text-xs text-primary">{pattern.id}</span>
                      <span className="text-sm font-medium text-foreground">{displayTitle}</span>
                      {pattern.cwe_id && (
                        <span className="font-mono text-xs text-muted-foreground">{pattern.cwe_id}</span>
                      )}
                      <SeverityIndicator severity={pattern.severity} />
                    </div>
                    <div className="flex flex-wrap items-center gap-x-2 text-xs text-muted-foreground">
                      <span className="font-mono">{pattern.languages.join(" · ")}</span>
                      {pattern.category && (
                        <>
                          <span aria-hidden="true" className="text-border">·</span>
                          <span>{pattern.category}</span>
                        </>
                      )}
                      {pattern.source && pattern.source !== "builtin" && (
                        <>
                          <span aria-hidden="true" className="text-border">·</span>
                          <span className="font-mono">{pattern.source}</span>
                        </>
                      )}
                    </div>
                  </div>
                </button>

                {expanded && (
                  <div className="mt-3 ml-6 space-y-3 border-t border-border/40 pt-3 text-xs">
                    {(pattern.owasp || pattern.frameworks.length > 0) && (
                      <div className="flex flex-wrap gap-x-5 gap-y-1 text-muted-foreground">
                        {pattern.owasp && (
                          <span><strong className="font-medium text-foreground">OWASP:</strong> {pattern.owasp}</span>
                        )}
                        {pattern.frameworks.length > 0 && (
                          <span>
                            <strong className="font-medium text-foreground">{translate("rulesPrompts:vulnDbFrameworks")}:</strong>{" "}
                            {pattern.frameworks.join(", ")}
                          </span>
                        )}
                      </div>
                    )}
                    {pattern.sinks.length > 0 && (
                      <div>
                        <p className="mb-1 font-medium text-foreground">{translate("rulesPrompts:vulnDbSinks")}</p>
                        <ul className="space-y-0.5 font-mono text-[11px] text-muted-foreground">
                          {pattern.sinks.map((sink, i) => (
                            <li key={i} className="break-all">{sink}</li>
                          ))}
                        </ul>
                      </div>
                    )}
                    {pattern.sources.length > 0 && (
                      <div>
                        <p className="mb-1 font-medium text-foreground">{translate("rulesPrompts:vulnDbSources")}</p>
                        <p className="font-mono text-[11px] text-muted-foreground">{pattern.sources.join(", ")}</p>
                      </div>
                    )}
                    {pattern.bypass_techniques.length > 0 && (
                      <div>
                        <p className="mb-1 font-medium text-foreground">{translate("rulesPrompts:vulnDbBypassTechniques")}</p>
                        <ul className="list-disc space-y-0.5 pl-4 text-muted-foreground">
                          {pattern.bypass_techniques.map((item, i) => <li key={i}>{item}</li>)}
                        </ul>
                      </div>
                    )}
                    {pattern.effective_defenses.length > 0 && (
                      <div>
                        <p className="mb-1 font-medium text-foreground">{translate("rulesPrompts:vulnDbEffectiveDefenses")}</p>
                        <ul className="list-disc space-y-0.5 pl-4 text-muted-foreground">
                          {pattern.effective_defenses.map((item, i) => <li key={i}>{item}</li>)}
                        </ul>
                      </div>
                    )}
                    {pattern.remediation && (
                      <div>
                        <p className="mb-1 font-medium text-foreground">{translate("rulesPrompts:vulnDbRemediation")}</p>
                        <p className="leading-relaxed text-muted-foreground">{pattern.remediation}</p>
                      </div>
                    )}
                    {pattern.fix_example && (
                      <div>
                        <p className="mb-1 font-medium text-foreground">{translate("rulesPrompts:vulnDbFixExample")}</p>
                        <pre className="overflow-x-auto border-l-2 border-border bg-muted/30 px-3 py-2 font-mono text-[11px] leading-relaxed text-foreground">
                          <code>{pattern.fix_example}</code>
                        </pre>
                      </div>
                    )}
                    {pattern.references.length > 0 && (
                      <div>
                        <p className="mb-1 font-medium text-foreground">{translate("rulesPrompts:vulnDbReferences")}</p>
                        <ul className="space-y-1">
                          {pattern.references.map((ref, i) => (
                            <li key={i}>
                              {isSafeHttpUrl(ref) ? (
                                <a
                                  href={ref}
                                  target="_blank"
                                  rel="noopener noreferrer"
                                  className="inline-flex items-center gap-1 break-all text-primary hover:underline"
                                >
                                  {ref}
                                  <ExternalLink className="h-3 w-3 shrink-0" />
                                </a>
                              ) : (
                                <span className="break-all text-muted-foreground">{ref}</span>
                              )}
                            </li>
                          ))}
                        </ul>
                      </div>
                    )}
                  </div>
                )}
              </div>
            );
          })}
        </div>
      )}
    </div>
  );
}
