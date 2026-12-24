import { useTranslation } from "react-i18next";
import { useCallback, useEffect, useRef, useState, type FormEvent } from "react";
import { ChevronDown, ChevronRight, ExternalLink, Search, Trash2, Upload } from "lucide-react";
import { toast } from "sonner";
import { useAuth } from "@/shared/context/AuthContext";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { cn } from "@/shared/utils/utils";
import {
  deleteVulnDbBundle,
  getVulnDbCves,
  getVulnDbPatterns,
  getVulnDbStats,
  importVulnDbBundle,
  type CodePatternEntry,
  type CveAdvisoryEntry,
  type VulnDbStats,
} from "@/shared/api/vulnDb";

type SubTab = "patterns" | "cves" | "bundles";

const SEVERITY_OPTIONS = ["critical", "high", "medium", "low"] as const;

const SEVERITY_META: Record<string, { dot: string; text: string; key: string }> = {
  critical: { dot: "bg-rose-500", text: "text-rose-700 dark:text-rose-400", key: "rulesPrompts:vulnDbSeverityCritical" },
  high: { dot: "bg-orange-500", text: "text-orange-700 dark:text-orange-400", key: "rulesPrompts:vulnDbSeverityHigh" },
  medium: { dot: "bg-amber-500", text: "text-amber-700 dark:text-amber-400", key: "rulesPrompts:vulnDbSeverityMedium" },
  low: { dot: "bg-sky-500", text: "text-sky-700 dark:text-sky-400", key: "rulesPrompts:vulnDbSeverityLow" },
};

function SeverityIndicator({ severity }: { severity: string }) {
  const { t: translate } = useTranslation();
  const normalized = severity.toLowerCase();
  const meta = SEVERITY_META[normalized] ?? SEVERITY_META.medium;
  return (
    <span className={cn("inline-flex items-center gap-1.5 whitespace-nowrap text-xs font-medium", meta.text)}>
      <span aria-hidden="true" className={cn("h-1.5 w-1.5 shrink-0 rounded-full", meta.dot)} />
      {translate(meta.key)}
    </span>
  );
}

function isSafeHttpUrl(url: string): boolean {
  try {
    const parsed = new URL(url);
    return parsed.protocol === "https:" || parsed.protocol === "http:";
  } catch {
    return false;
  }
}

export default function OfflineVulnDbPanel() {
  const { t: translate, i18n } = useTranslation();
  const { isAdmin } = useAuth();
  const isZh = (i18n.language || "").toLowerCase().startsWith("zh");

  const [subTab, setSubTab] = useState<SubTab>("patterns");
  const [stats, setStats] = useState<VulnDbStats | null>(null);
  const [statsError, setStatsError] = useState<string | null>(null);

  const [patternQuery, setPatternQuery] = useState("");
  const [patternLanguage, setPatternLanguage] = useState("");
  const [patternSeverity, setPatternSeverity] = useState("");
  const [patterns, setPatterns] = useState<CodePatternEntry[]>([]);
  const [patternsTotal, setPatternsTotal] = useState(0);
  const [patternsLoading, setPatternsLoading] = useState(true);
  const [patternsError, setPatternsError] = useState<string | null>(null);
  const [expandedPatterns, setExpandedPatterns] = useState<Set<string>>(new Set());

  const [cveQuery, setCveQuery] = useState("");
  const [cveEcosystem, setCveEcosystem] = useState("");
  const [cveSeverity, setCveSeverity] = useState("");
  const [cves, setCves] = useState<CveAdvisoryEntry[]>([]);
  const [cvesTotal, setCvesTotal] = useState(0);
  const [cvesLoading, setCvesLoading] = useState(false);
  const [cvesError, setCvesError] = useState<string | null>(null);
  const [cvesLoaded, setCvesLoaded] = useState(false);

  const [selectedFile, setSelectedFile] = useState<File | null>(null);
  const [importing, setImporting] = useState(false);
  const [deletingId, setDeletingId] = useState<string | null>(null);
  const fileInputRef = useRef<HTMLInputElement | null>(null);

  const patternReqRef = useRef(0);
  const cveReqRef = useRef(0);

  const loadStats = useCallback(async () => {
    try {
      setStatsError(null);
      const data = await getVulnDbStats();
      setStats(data);
    } catch {
      setStatsError(translate("rulesPrompts:vulnDbLoadStatsFailed"));
    }
  }, [translate]);

  const loadPatterns = useCallback(async (q: string, language: string, severity: string) => {
    const reqId = ++patternReqRef.current;
    try {
      setPatternsLoading(true);
      setPatternsError(null);
      const res = await getVulnDbPatterns({
        q: q.trim() || undefined,
        language: language || undefined,
        severity: severity || undefined,
        limit: 50,
        offset: 0,
      });
      if (reqId !== patternReqRef.current) return;
      setPatterns(res.items);
      setPatternsTotal(res.total);
    } catch {
      if (reqId !== patternReqRef.current) return;
      setPatternsError(translate("rulesPrompts:vulnDbLoadPatternsFailed"));
    } finally {
      if (reqId === patternReqRef.current) setPatternsLoading(false);
    }
  }, [translate]);

  const loadCves = useCallback(async (q: string, ecosystem: string, severity: string) => {
    const reqId = ++cveReqRef.current;
    try {
      setCvesLoading(true);
      setCvesError(null);
      const res = await getVulnDbCves({
        q: q.trim() || undefined,
        ecosystem: ecosystem || undefined,
        severity: severity || undefined,
        limit: 50,
        offset: 0,
      });
      if (reqId !== cveReqRef.current) return;
      setCves(res.items);
      setCvesTotal(res.total);
      setCvesLoaded(true);
    } catch {
      if (reqId !== cveReqRef.current) return;
      setCvesError(translate("rulesPrompts:vulnDbLoadCvesFailed"));
    } finally {
      if (reqId === cveReqRef.current) setCvesLoading(false);
    }
  }, [translate]);

  useEffect(() => {
    void loadStats();
  }, [loadStats]);

  useEffect(() => {
    void loadPatterns(patternQuery, patternLanguage, patternSeverity);
  }, [loadPatterns, patternQuery, patternLanguage, patternSeverity]);

  useEffect(() => {
    if (subTab === "cves" || cvesLoaded) {
      void loadCves(cveQuery, cveEcosystem, cveSeverity);
    }
  }, [subTab, cvesLoaded, loadCves, cveQuery, cveEcosystem, cveSeverity]);

  const togglePattern = (id: string) => {
    setExpandedPatterns((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  };

  const handleImportSubmit = async (event: FormEvent) => {
    event.preventDefault();
    if (!isAdmin || !selectedFile || importing) return;
    const lower = selectedFile.name.toLowerCase();
    if (!lower.endsWith(".json") && !lower.endsWith(".zip")) {
      toast.error(translate("rulesPrompts:vulnDbImportInvalidType"));
      return;
    }
    try {
      setImporting(true);
      const res = await importVulnDbBundle(selectedFile);
      toast.success(
        translate("rulesPrompts:vulnDbImportSuccess", {
          imported: res.imported_count,
          skipped: res.skipped_count,
        })
      );
      setSelectedFile(null);
      if (fileInputRef.current) fileInputRef.current.value = "";
      await Promise.all([
        loadStats(),
        loadPatterns(patternQuery, patternLanguage, patternSeverity),
        cvesLoaded ? loadCves(cveQuery, cveEcosystem, cveSeverity) : Promise.resolve(),
      ]);
    } catch (error) {
      toast.error(error instanceof Error ? error.message : translate("rulesPrompts:vulnDbImportFailed"));
    } finally {
      setImporting(false);
    }
  };

  const handleDeleteBundle = async (bundleId: string) => {
    if (!isAdmin || deletingId) return;
    try {
      setDeletingId(bundleId);
      await deleteVulnDbBundle(bundleId);
      toast.success(translate("rulesPrompts:vulnDbDeleteBundleSuccess"));
      await Promise.all([
        loadStats(),
        loadPatterns(patternQuery, patternLanguage, patternSeverity),
        cvesLoaded ? loadCves(cveQuery, cveEcosystem, cveSeverity) : Promise.resolve(),
      ]);
    } catch (error) {
      toast.error(error instanceof Error ? error.message : translate("rulesPrompts:vulnDbDeleteBundleFailed"));
    } finally {
      setDeletingId(null);
    }
  };

  const selectClass =
    "h-9 rounded-md border border-input bg-background px-2.5 text-sm text-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-primary";

  return (
    <div className="relative z-10 space-y-5">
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
          <Button type="button" size="sm" variant="outline" onClick={() => void loadStats()}>
            {translate("rulesPrompts:vulnDbRetry")}
          </Button>
        </div>
      )}

      {/* Underline sub-tabs */}
      <div role="tablist" aria-label={translate("rulesPrompts:offlineVulnDbTab")} className="flex flex-wrap gap-6 border-b border-border/60">
        {([
          { id: "patterns", label: translate("rulesPrompts:vulnDbCodePatterns"), count: stats?.total_patterns },
          { id: "cves", label: translate("rulesPrompts:vulnDbOfflineCves"), count: stats?.total_cves },
          { id: "bundles", label: translate("rulesPrompts:vulnDbOfflineBundles"), count: stats?.bundles.length },
        ] as const).map((tab) => {
          const active = subTab === tab.id;
          return (
            <button
              key={tab.id}
              type="button"
              role="tab"
              aria-selected={active}
              onClick={() => setSubTab(tab.id)}
              className={cn(
                "-mb-px border-b-2 pb-2.5 text-sm font-medium transition-colors",
                active
                  ? "border-primary text-foreground"
                  : "border-transparent text-muted-foreground hover:text-foreground"
              )}
            >
              {tab.label}
              {tab.count !== undefined && (
                <span className="ml-1.5 font-mono text-xs tabular-nums text-muted-foreground">
                  {tab.count}
                </span>
              )}
            </button>
          );
        })}
      </div>

      {/* Code Patterns Tab */}
      {subTab === "patterns" && (
        <div role="tabpanel" className="space-y-4">
          <div className="flex flex-wrap items-center gap-3">
            <div className="relative min-w-[220px] flex-1 max-w-md">
              <Search className="pointer-events-none absolute left-2.5 top-1/2 h-4 w-4 -translate-y-1/2 text-muted-foreground" />
              <Input
                type="search"
                aria-label={translate("rulesPrompts:vulnDbSearchPatternsPlaceholder")}
                placeholder={translate("rulesPrompts:vulnDbSearchPatternsPlaceholder")}
                value={patternQuery}
                onChange={(e) => setPatternQuery(e.target.value)}
                className="h-9 !pl-8 text-sm"
              />
            </div>
            <select
              aria-label={translate("rulesPrompts:vulnDbLanguages")}
              value={patternLanguage}
              onChange={(e) => setPatternLanguage(e.target.value)}
              className={selectClass}
            >
              <option value="">{translate("rulesPrompts:vulnDbAllLanguages")}</option>
              {(stats?.languages ?? []).map((lang) => (
                <option key={lang} value={lang}>{lang}</option>
              ))}
            </select>
            <select
              aria-label={translate("rulesPrompts:severity")}
              value={patternSeverity}
              onChange={(e) => setPatternSeverity(e.target.value)}
              className={selectClass}
            >
              <option value="">{translate("rulesPrompts:vulnDbAllSeverities")}</option>
              {SEVERITY_OPTIONS.map((sev) => (
                <option key={sev} value={sev}>{translate(SEVERITY_META[sev].key)}</option>
              ))}
            </select>
            <span className="ml-auto font-mono text-xs tabular-nums text-muted-foreground">
              {translate("rulesPrompts:vulnDbShowingCount", { shown: patterns.length, total: patternsTotal })}
            </span>
          </div>

          {patternsError && (
            <div role="alert" className="flex items-center justify-between gap-2 border-b border-destructive/40 pb-3 text-sm text-destructive">
              <span>{patternsError}</span>
              <Button type="button" size="sm" variant="outline" onClick={() => void loadPatterns(patternQuery, patternLanguage, patternSeverity)}>
                {translate("rulesPrompts:vulnDbRetry")}
              </Button>
            </div>
          )}

          {patternsLoading && patterns.length === 0 ? (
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
                      onClick={() => togglePattern(pattern.id)}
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
      )}

      {/* Offline CVEs Tab */}
      {subTab === "cves" && (
        <div role="tabpanel" className="space-y-4">
          <div className="flex flex-wrap items-center gap-3">
            <div className="relative min-w-[220px] flex-1 max-w-md">
              <Search className="pointer-events-none absolute left-2.5 top-1/2 h-4 w-4 -translate-y-1/2 text-muted-foreground" />
              <Input
                type="search"
                aria-label={translate("rulesPrompts:vulnDbSearchCvesPlaceholder")}
                placeholder={translate("rulesPrompts:vulnDbSearchCvesPlaceholder")}
                value={cveQuery}
                onChange={(e) => setCveQuery(e.target.value)}
                className="h-9 !pl-8 text-sm"
              />
            </div>
            <select
              aria-label={translate("rulesPrompts:vulnDbEcosystems")}
              value={cveEcosystem}
              onChange={(e) => setCveEcosystem(e.target.value)}
              className={selectClass}
            >
              <option value="">{translate("rulesPrompts:vulnDbAllEcosystems")}</option>
              {(stats?.ecosystems ?? []).map((eco) => (
                <option key={eco} value={eco}>{eco}</option>
              ))}
            </select>
            <select
              aria-label={translate("rulesPrompts:severity")}
              value={cveSeverity}
              onChange={(e) => setCveSeverity(e.target.value)}
              className={selectClass}
            >
              <option value="">{translate("rulesPrompts:vulnDbAllSeverities")}</option>
              {SEVERITY_OPTIONS.map((sev) => (
                <option key={sev} value={sev}>{translate(SEVERITY_META[sev].key)}</option>
              ))}
            </select>
            <span className="ml-auto font-mono text-xs tabular-nums text-muted-foreground">
              {translate("rulesPrompts:vulnDbShowingCount", { shown: cves.length, total: cvesTotal })}
            </span>
          </div>

          {cvesError && (
            <div role="alert" className="flex items-center justify-between gap-2 border-b border-destructive/40 pb-3 text-sm text-destructive">
              <span>{cvesError}</span>
              <Button type="button" size="sm" variant="outline" onClick={() => void loadCves(cveQuery, cveEcosystem, cveSeverity)}>
                {translate("rulesPrompts:vulnDbRetry")}
              </Button>
            </div>
          )}

          {cvesLoading && cves.length === 0 ? (
            <p className="py-10 text-center font-mono text-sm text-muted-foreground">{translate("common:loading")}</p>
          ) : cves.length === 0 ? (
            <p className="py-12 text-center text-sm text-muted-foreground">{translate("rulesPrompts:vulnDbNoCves")}</p>
          ) : (
            <div className="overflow-x-auto border-t border-border/60">
              <table className="w-full text-left text-sm">
                <thead className="border-b border-border/70 text-xs font-mono text-muted-foreground">
                  <tr>
                    <th scope="col" className="py-2.5 pr-4 font-medium">{translate("rulesPrompts:vulnDbColId")}</th>
                    <th scope="col" className="py-2.5 pr-4 font-medium">{translate("rulesPrompts:vulnDbColEcosystem")}</th>
                    <th scope="col" className="py-2.5 pr-4 font-medium">{translate("rulesPrompts:vulnDbColPackage")}</th>
                    <th scope="col" className="py-2.5 pr-4 font-medium">{translate("rulesPrompts:vulnDbColFixedVersion")}</th>
                    <th scope="col" className="py-2.5 pr-4 font-medium">{translate("rulesPrompts:vulnDbColSeverity")}</th>
                    <th scope="col" className="py-2.5 font-medium">{translate("rulesPrompts:vulnDbColCwe")}</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-border/50">
                  {cves.map((cve) => (
                    <tr key={cve.id} className="align-top">
                      <td colSpan={6} className="py-3">
                        <div className="grid grid-cols-1 gap-y-1 sm:grid-cols-[minmax(10rem,1.2fr)_minmax(5.5rem,0.7fr)_minmax(9rem,1.1fr)_minmax(6.5rem,0.8fr)_minmax(6rem,0.8fr)_minmax(6rem,0.9fr)] sm:gap-x-4">
                          <div className="min-w-0">
                            <span className="font-mono text-xs font-medium text-primary">{cve.id}</span>
                            {cve.aliases.length > 0 && (
                              <span className="block font-mono text-[11px] text-muted-foreground">{cve.aliases.join(", ")}</span>
                            )}
                          </div>
                          <div className="font-mono text-xs text-muted-foreground">{cve.ecosystem}</div>
                          <div className="break-all font-mono text-xs text-foreground">{cve.package}</div>
                          <div className="font-mono text-xs tabular-nums text-foreground">{cve.fixed_version || "—"}</div>
                          <div className="flex flex-wrap items-center gap-1.5">
                            <SeverityIndicator severity={cve.severity} />
                            {cve.cvss !== null && cve.cvss !== undefined && (
                              <span className="font-mono text-[11px] tabular-nums text-muted-foreground">({cve.cvss})</span>
                            )}
                          </div>
                          <div className="font-mono text-xs text-muted-foreground">
                            {cve.cwe_ids.length > 0 ? cve.cwe_ids.join(", ") : "—"}
                          </div>
                        </div>
                        {(cve.summary || cve.remediation) && (
                          <div className="mt-2 space-y-1 text-xs leading-relaxed text-muted-foreground">
                            {cve.summary && <p>{cve.summary}</p>}
                            {cve.remediation && (
                              <p>
                                <strong className="font-medium text-foreground">{translate("rulesPrompts:vulnDbRemediation")}:</strong>{" "}
                                {cve.remediation}
                              </p>
                            )}
                          </div>
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      )}

      {/* Offline Bundles Tab */}
      {subTab === "bundles" && (
        <div role="tabpanel" className="space-y-5">
          {isAdmin ? (
            <form onSubmit={handleImportSubmit} className="flex flex-wrap items-end gap-3 border-b border-border/60 pb-5">
              <label className="min-w-[240px] flex-1 space-y-1.5 text-xs font-medium text-muted-foreground">
                <span className="block">{translate("rulesPrompts:vulnDbUploadLabel")}</span>
                <Input
                  ref={fileInputRef}
                  type="file"
                  accept=".json,.zip"
                  disabled={importing}
                  className="h-9 font-mono text-xs"
                  onChange={(e) => setSelectedFile(e.target.files?.[0] ?? null)}
                />
              </label>
              <Button
                type="submit"
                size="sm"
                className="cyber-btn-primary h-9"
                disabled={!selectedFile || importing}
              >
                <Upload className="mr-1.5 h-4 w-4" />
                {importing ? translate("rulesPrompts:vulnDbImporting") : translate("rulesPrompts:vulnDbImportButton")}
              </Button>
            </form>
          ) : (
            <p className="border-l-2 border-border pl-3 text-xs text-muted-foreground">
              {translate("rulesPrompts:vulnDbAdminOnlyNote")}
            </p>
          )}

          {!stats || stats.bundles.length === 0 ? (
            <p className="py-10 text-center text-sm text-muted-foreground">{translate("rulesPrompts:vulnDbNoBundles")}</p>
          ) : (
            <div className="overflow-x-auto border-t border-border/60">
              <table className="w-full text-left text-sm">
                <thead className="border-b border-border/70 text-xs font-mono text-muted-foreground">
                  <tr>
                    <th scope="col" className="py-2.5 pr-4 font-medium">{translate("rulesPrompts:vulnDbBundleFilename")}</th>
                    <th scope="col" className="py-2.5 pr-4 font-medium">{translate("rulesPrompts:vulnDbBundleEntries")}</th>
                    <th scope="col" className="py-2.5 pr-4 font-medium">{translate("rulesPrompts:vulnDbBundleSha256")}</th>
                    <th scope="col" className="py-2.5 pr-4 font-medium">{translate("rulesPrompts:vulnDbBundleImportedAt")}</th>
                    {isAdmin && (
                      <th scope="col" className="py-2.5 text-right font-medium">{translate("rulesPrompts:vulnDbBundleActions")}</th>
                    )}
                  </tr>
                </thead>
                <tbody className="divide-y divide-border/50">
                  {stats.bundles.map((bundle) => (
                    <tr key={bundle.id}>
                      <td className="py-3 pr-4 font-mono text-xs text-foreground">{bundle.filename}</td>
                      <td className="py-3 pr-4 font-mono text-xs tabular-nums text-foreground">{bundle.entry_count}</td>
                      <td className="py-3 pr-4 font-mono text-xs text-muted-foreground">{bundle.sha256.slice(0, 8)}</td>
                      <td className="py-3 pr-4 font-mono text-xs text-muted-foreground">{bundle.imported_at}</td>
                      {isAdmin && (
                        <td className="py-3 text-right">
                          <Button
                            type="button"
                            variant="ghost"
                            size="icon"
                            aria-label={`${translate("rulesPrompts:vulnDbDeleteBundle")} ${bundle.filename}`}
                            disabled={deletingId === bundle.id}
                            onClick={() => void handleDeleteBundle(bundle.id)}
                            className="h-8 w-8 text-muted-foreground hover:bg-rose-500/20 hover:text-rose-600 dark:hover:text-rose-400"
                          >
                            <Trash2 className="h-4 w-4" />
                          </Button>
                        </td>
                      )}
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      )}
    </div>
  );
}
