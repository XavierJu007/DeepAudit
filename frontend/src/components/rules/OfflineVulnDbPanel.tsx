import { type FormEvent, useCallback, useEffect, useRef, useState } from "react";
import { useTranslation } from "react-i18next";
import { toast } from "sonner";
import {
  type CodePatternEntry,
  type CveAdvisoryEntry,
  deleteVulnDbBundle,
  getVulnDbCves,
  getVulnDbPatterns,
  getVulnDbStats,
  importVulnDbBundle,
  type VulnDbStats,
} from "@/shared/api/vulnDb";
import { useAuth } from "@/shared/context/AuthContext";
import { cn } from "@/shared/utils/utils";
import type { SubTab } from "./offline-vuln-db/shared";
import { VulnDbBundlesTab } from "./offline-vuln-db/VulnDbBundlesTab";
import { VulnDbCvesTab } from "./offline-vuln-db/VulnDbCvesTab";
import { VulnDbPatternsTab } from "./offline-vuln-db/VulnDbPatternsTab";
import { VulnDbSummaryStrip } from "./offline-vuln-db/VulnDbSummaryStrip";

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

  return (
    <div className="relative z-10 space-y-5">
      <VulnDbSummaryStrip
        stats={stats}
        statsError={statsError}
        onRetryStats={() => void loadStats()}
      />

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

      {subTab === "patterns" && (
        <VulnDbPatternsTab
          isZh={isZh}
          languages={stats?.languages ?? []}
          query={patternQuery}
          language={patternLanguage}
          severity={patternSeverity}
          patterns={patterns}
          total={patternsTotal}
          loading={patternsLoading}
          error={patternsError}
          expandedPatterns={expandedPatterns}
          onQueryChange={setPatternQuery}
          onLanguageChange={setPatternLanguage}
          onSeverityChange={setPatternSeverity}
          onTogglePattern={togglePattern}
          onRetry={() => void loadPatterns(patternQuery, patternLanguage, patternSeverity)}
        />
      )}

      {subTab === "cves" && (
        <VulnDbCvesTab
          ecosystems={stats?.ecosystems ?? []}
          query={cveQuery}
          ecosystem={cveEcosystem}
          severity={cveSeverity}
          cves={cves}
          total={cvesTotal}
          loading={cvesLoading}
          error={cvesError}
          onQueryChange={setCveQuery}
          onEcosystemChange={setCveEcosystem}
          onSeverityChange={setCveSeverity}
          onRetry={() => void loadCves(cveQuery, cveEcosystem, cveSeverity)}
        />
      )}

      {subTab === "bundles" && (
        <VulnDbBundlesTab
          isAdmin={isAdmin}
          bundles={stats?.bundles ?? []}
          selectedFile={selectedFile}
          importing={importing}
          deletingId={deletingId}
          onSelectFile={setSelectedFile}
          onImportSubmit={(event) => void handleImportSubmit(event)}
          onDeleteBundle={(bundleId) => void handleDeleteBundle(bundleId)}
        />
      )}
    </div>
  );
}
