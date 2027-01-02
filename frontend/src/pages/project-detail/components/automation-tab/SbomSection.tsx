import { useEffect, useRef, useState } from "react";
import { useTranslation } from "react-i18next";
import { AlertTriangle, Download, Loader2, PackageCheck } from "lucide-react";
import { toast } from "sonner";

import { Button } from "@/components/ui/button";
import { exportProjectSbom, type SbomExportResult } from "@/shared/api/automation";
import { extractErrorMessage } from "./helpers";

export interface SbomSectionProps {
  projectId: string;
}

export function SbomSection({ projectId }: SbomSectionProps) {
  const { t: translate } = useTranslation();

  const [exportingSbom, setExportingSbom] = useState(false);
  const [sbomError, setSbomError] = useState<string | null>(null);
  const [sbomResult, setSbomResult] = useState<SbomExportResult | null>(null);

  const activeProjectIdRef = useRef<string | null>(projectId);

  useEffect(() => {
    activeProjectIdRef.current = projectId;
    setSbomError(null);
    setSbomResult(null);
    return () => {
      activeProjectIdRef.current = null;
    };
  }, [projectId]);

  async function handleExportSbom() {
    if (exportingSbom) return;
    setExportingSbom(true);
    setSbomError(null);
    try {
      const result = await exportProjectSbom(projectId);
      if (activeProjectIdRef.current !== projectId) return;
      setSbomResult(result);
      toast.success(translate("projects:automationSbomExported", { filename: result.filename }));
    } catch (error) {
      if (activeProjectIdRef.current !== projectId) return;
      const message = extractErrorMessage(error, translate("projects:automationSbomExportFailed"));
      setSbomError(message);
      toast.error(message);
    } finally {
      if (activeProjectIdRef.current === projectId) setExportingSbom(false);
    }
  }

  return (
    <section className="py-6 space-y-3" aria-labelledby="automation-sbom-heading">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div className="space-y-1 min-w-0">
          <div className="flex items-center gap-2">
            <PackageCheck className="w-4 h-4 text-primary shrink-0" />
            <h4
              id="automation-sbom-heading"
              className="text-sm font-semibold tracking-tight text-foreground"
            >
              {translate("projects:automationSbomTitle")}
            </h4>
          </div>
          <p className="text-xs text-muted-foreground">
            {translate("projects:automationSbomSubtitle")}
          </p>
        </div>

        <Button
          type="button"
          variant="outline"
          size="sm"
          disabled={exportingSbom}
          onClick={() => void handleExportSbom()}
          className="cyber-btn-ghost h-8 gap-1.5 text-xs shrink-0"
        >
          {exportingSbom ? (
            <Loader2 className="h-3.5 w-3.5 motion-safe:animate-spin" />
          ) : (
            <Download className="h-3.5 w-3.5" />
          )}
          {translate("projects:automationSbomExport")}
        </Button>
      </div>

      {sbomError && (
        <div
          role="alert"
          className="border-l-2 border-rose-500/60 bg-rose-500/5 px-3 py-2 flex items-start gap-2 text-xs text-rose-700 dark:text-rose-300"
        >
          <AlertTriangle className="h-3.5 w-3.5 mt-0.5 shrink-0" />
          <span>{sbomError}</span>
        </div>
      )}

      {sbomResult && (
        <div className="flex flex-wrap items-center gap-x-6 gap-y-2 border-t border-border/50 pt-3 text-xs font-mono tabular-nums">
          <span className="text-muted-foreground">
            {translate("projects:automationSbomLastExport", { filename: sbomResult.filename })}
          </span>
          <span className="text-foreground">
            {translate("projects:automationSbomComponents")}:{" "}
            <strong className="font-semibold">
              {sbomResult.componentsCount !== null ? sbomResult.componentsCount : "—"}
            </strong>
          </span>
          <span
            className={
              sbomResult.vulnerabilitiesCount !== null && sbomResult.vulnerabilitiesCount > 0
                ? "text-amber-700 dark:text-amber-400"
                : "text-foreground"
            }
          >
            {translate("projects:automationSbomVulnerabilities")}:{" "}
            <strong className="font-semibold">
              {sbomResult.vulnerabilitiesCount !== null ? sbomResult.vulnerabilitiesCount : "—"}
            </strong>
          </span>
        </div>
      )}
    </section>
  );
}
