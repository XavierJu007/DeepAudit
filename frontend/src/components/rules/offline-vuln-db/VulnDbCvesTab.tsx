import { Search } from "lucide-react";
import { useTranslation } from "react-i18next";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { ThemedSelect } from "@/components/ui/ThemedSelect";
import type { CveAdvisoryEntry } from "@/shared/api/vulnDb";
import { SEVERITY_META, SEVERITY_OPTIONS, SeverityIndicator } from "./shared";

export interface VulnDbCvesTabProps {
  ecosystems: string[];
  query: string;
  ecosystem: string;
  severity: string;
  cves: CveAdvisoryEntry[];
  total: number;
  loading: boolean;
  error: string | null;
  onQueryChange: (value: string) => void;
  onEcosystemChange: (value: string) => void;
  onSeverityChange: (value: string) => void;
  onRetry: () => void;
}

export function VulnDbCvesTab({
  ecosystems,
  query,
  ecosystem,
  severity,
  cves,
  total,
  loading,
  error,
  onQueryChange,
  onEcosystemChange,
  onSeverityChange,
  onRetry,
}: VulnDbCvesTabProps) {
  const { t: translate } = useTranslation();

  return (
    <div role="tabpanel" className="space-y-4">
      <div className="flex flex-wrap items-center gap-3">
        <div className="relative min-w-[220px] flex-1 max-w-md">
          <Search className="pointer-events-none absolute left-2.5 top-1/2 h-4 w-4 -translate-y-1/2 text-muted-foreground" />
          <Input
            type="search"
            aria-label={translate("rulesPrompts:vulnDbSearchCvesPlaceholder")}
            placeholder={translate("rulesPrompts:vulnDbSearchCvesPlaceholder")}
            value={query}
            onChange={(e) => onQueryChange(e.target.value)}
            className="h-9 !pl-8 text-sm"
          />
        </div>
        <ThemedSelect
          ariaLabel={translate("rulesPrompts:vulnDbEcosystems")}
          value={ecosystem}
          onValueChange={onEcosystemChange}
          triggerClassName="w-auto min-w-[8.5rem]"
          options={[
            { value: "", label: translate("rulesPrompts:vulnDbAllEcosystems") },
            ...ecosystems.map((eco) => ({ value: eco, label: eco })),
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
          {translate("rulesPrompts:vulnDbShowingCount", { shown: cves.length, total })}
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

      {loading && cves.length === 0 ? (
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
  );
}
