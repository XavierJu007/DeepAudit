import { useTranslation } from "react-i18next";
import { AlertTriangle, Download, Lightbulb, RefreshCw, Stethoscope } from "lucide-react";
import { Button } from "@/components/ui/button";
import { useAuth } from "@/shared/context/AuthContext";
import { AnalysisCacheSection } from "./engine-doctor/AnalysisCacheSection";
import { DockerRuntimeSection } from "./engine-doctor/DockerRuntimeSection";
import { formatTimestamp } from "./engine-doctor/helpers";
import {
  CliToolsSection,
  ExtensionPackSection,
  LlmProviderSummarySection,
} from "./engine-doctor/ReadinessSections";
import { SandboxProfilesSection, SandboxWebRuntimesSection } from "./engine-doctor/SandboxSections";
import { StatusDot } from "./engine-doctor/StatusDot";
import { useEngineDoctor } from "./engine-doctor/useEngineDoctor";

/** Runtime health diagnostics and remediation panel for Docker, sandboxes, tools, and caches. */
export function EngineDoctorPanel() {
  const { t: translate } = useTranslation();
  const { isAdmin } = useAuth();
  const {
    report,
    loading,
    loadError,
    exporting,
    copiedProfile,
    confirmingClear,
    setConfirmingClear,
    clearing,
    cleaningSandboxes,
    loadHealth,
    handleExport,
    handleCopyBuildCommand,
    handleConfirmClearCache,
    handleCleanupSandboxes,
  } = useEngineDoctor();

  if (loading && !report) {
    return (
      <div
        className="flex items-center justify-center py-12"
        role="status"
        aria-label={translate("common:loading")}
      >
        <div className="loading-spinner" />
      </div>
    );
  }

  if (loadError && !report) {
    return (
      <div className="space-y-4">
        <div
          role="alert"
          className="border-l-2 border-rose-500/60 bg-rose-500/5 px-4 py-3 flex items-start gap-3"
        >
          <AlertTriangle className="h-4 w-4 text-rose-700 dark:text-rose-400 mt-0.5 shrink-0" />
          <p className="text-sm text-rose-700 dark:text-rose-300/90">{loadError}</p>
        </div>
        <Button
          type="button"
          variant="outline"
          size="sm"
          onClick={() => void loadHealth()}
          className="cyber-btn-ghost h-8"
        >
          <RefreshCw className="h-3.5 w-3.5 mr-2" />
          {translate("system:engineDoctorRetry")}
        </Button>
      </div>
    );
  }

  if (!report) return null;

  return (
    <div className="divide-y divide-border/60">
      {/* 1. Overall Header */}
      <section className="pb-6 space-y-3">
        <div className="flex flex-wrap items-center gap-3">
          <Stethoscope className="w-4 h-4 text-primary shrink-0" />
          <h3 className="text-sm font-semibold uppercase tracking-wider text-foreground">
            {translate("system:engineDoctor")}
          </h3>
          <StatusDot status={report.overall_status} />
          <span className="text-xs font-mono text-muted-foreground tabular-nums">
            {translate("system:engineDoctorCheckedAt", { time: formatTimestamp(report.checked_at) })}
          </span>
          <div className="ml-auto flex flex-wrap items-center gap-2">
            <Button
              type="button"
              variant="outline"
              size="sm"
              onClick={() => void loadHealth()}
              disabled={loading}
              className="cyber-btn-ghost h-8"
            >
              <RefreshCw className={`h-3.5 w-3.5 mr-2 ${loading ? "animate-spin" : ""}`} />
              {translate("common:refresh")}
            </Button>
            <Button
              type="button"
              variant="outline"
              size="sm"
              onClick={() => void handleExport()}
              disabled={exporting}
              className="cyber-btn-ghost h-8"
            >
              <Download className="h-3.5 w-3.5 mr-2" />
              {exporting
                ? translate("system:engineDoctorExporting")
                : translate("system:engineDoctorExport")}
            </Button>
          </div>
        </div>
        {loadError && (
          <div
            role="alert"
            className="border-l-2 border-rose-500/60 bg-rose-500/5 px-4 py-2.5 flex items-start gap-2.5"
          >
            <AlertTriangle className="h-4 w-4 text-rose-700 dark:text-rose-400 mt-0.5 shrink-0" />
            <p className="text-xs text-rose-700 dark:text-rose-300/90">{loadError}</p>
          </div>
        )}
      </section>

      <DockerRuntimeSection
        docker={report.docker}
        reportManagedContainers={report.managed_containers}
        reportManagedVolumes={report.managed_volumes}
        reportManagedNetworks={report.managed_networks}
        isAdmin={isAdmin}
        cleaningSandboxes={cleaningSandboxes}
        onCleanupSandboxes={() => void handleCleanupSandboxes()}
      />

      <SandboxProfilesSection
        profiles={report.sandbox_profiles}
        copiedProfile={copiedProfile}
        onCopyBuildCommand={(profile, command) => void handleCopyBuildCommand(profile, command)}
      />

      {report.sandbox_web_runtimes && (
        <SandboxWebRuntimesSection webRuntimes={report.sandbox_web_runtimes} />
      )}

      <CliToolsSection tools={report.cli_tools} />

      {report.llm_provider_summary && (
        <LlmProviderSummarySection summary={report.llm_provider_summary} />
      )}

      <ExtensionPackSection extensionPack={report.extension_pack} />

      <AnalysisCacheSection
        analysisCache={report.analysis_cache}
        semanticCache={report.semantic_cache}
        hasRecommendations={report.recommendations.length > 0}
        isAdmin={isAdmin}
        confirmingClear={confirmingClear}
        clearing={clearing}
        onRequestClear={() => setConfirmingClear(true)}
        onCancelClear={() => setConfirmingClear(false)}
        onConfirmClear={() => void handleConfirmClearCache()}
      />

      {report.recommendations.length > 0 && (
        <section className="pt-6 space-y-3">
          <div className="flex items-center gap-2.5">
            <Lightbulb className="w-4 h-4 text-amber-700 dark:text-amber-400 shrink-0" />
            <h4 className="text-sm font-semibold uppercase tracking-wider text-foreground">
              {translate("system:engineDoctorRecommendationsTitle")}
            </h4>
          </div>
          <ul className="divide-y divide-border/50">
            {report.recommendations.map((item) => (
              <li key={item} className="py-2 text-sm text-foreground font-mono break-words">
                {item}
              </li>
            ))}
          </ul>
        </section>
      )}
    </div>
  );
}
