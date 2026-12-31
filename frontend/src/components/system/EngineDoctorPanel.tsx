import { useCallback, useEffect, useRef, useState } from "react";
import { useTranslation } from "react-i18next";
import {
  AlertTriangle,
  Box,
  Check,
  Container,
  Copy,
  Cpu,
  Database,
  Download,
  Globe,
  HardDrive,
  Lightbulb,
  Puzzle,
  RefreshCw,
  Stethoscope,
  Terminal,
  Trash2,
} from "lucide-react";
import { toast } from "sonner";
import { Button } from "@/components/ui/button";
import { cleanupManagedSandboxes } from "@/shared/api/observabilityLab";
import {
  systemHealthApi,
  type CliToolStatus,
  type DockerHealthStatus,
  type OverallRuntimeStatus,
  type RuntimeHealthReport,
  type SandboxProfileStatus,
} from "@/shared/api/systemHealth";
import { useAuth } from "@/shared/context/AuthContext";

type AnyStatus =
  | OverallRuntimeStatus
  | DockerHealthStatus
  | SandboxProfileStatus
  | CliToolStatus
  | "UNAVAILABLE";

const STATUS_STYLES: Record<AnyStatus, { dot: string; text: string; labelKey: string }> = {
  READY: {
    dot: "bg-emerald-500",
    text: "text-emerald-700 dark:text-emerald-400",
    labelKey: "system:engineDoctorStatusReady",
  },
  DEGRADED: {
    dot: "bg-amber-500",
    text: "text-amber-700 dark:text-amber-400",
    labelKey: "system:engineDoctorStatusDegraded",
  },
  NOT_AVAILABLE: {
    dot: "bg-rose-500",
    text: "text-rose-700 dark:text-rose-400",
    labelKey: "system:engineDoctorStatusNotAvailable",
  },
  UNAVAILABLE: {
    dot: "bg-rose-500",
    text: "text-rose-700 dark:text-rose-400",
    labelKey: "system:engineDoctorStatusUnavailable",
  },
  DOCKER_UNAVAILABLE: {
    dot: "bg-rose-500",
    text: "text-rose-700 dark:text-rose-400",
    labelKey: "system:engineDoctorStatusDockerUnavailable",
  },
  NOT_BUILT: {
    dot: "bg-muted-foreground/50",
    text: "text-muted-foreground",
    labelKey: "system:engineDoctorStatusNotBuilt",
  },
  MISSING: {
    dot: "bg-muted-foreground/50",
    text: "text-muted-foreground",
    labelKey: "system:engineDoctorStatusMissing",
  },
};

function StatusDot({ status }: { status: AnyStatus }) {
  const { t: translate } = useTranslation();
  const style = STATUS_STYLES[status];
  return (
    <span className="inline-flex items-center gap-1.5 font-mono text-xs font-medium uppercase tracking-wider">
      <span aria-hidden="true" className={`h-2 w-2 shrink-0 rounded-full ${style.dot}`} />
      <span className={style.text}>{translate(style.labelKey)}</span>
    </span>
  );
}

function formatMb(bytes: number | null): string {
  if (bytes === null) return "—";
  return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
}

function formatCacheSize(bytes: number | null): string {
  if (bytes === null) return "—";
  if (bytes < 1024 * 1024 * 0.1) {
    return `${(bytes / 1024).toFixed(1)} KB`;
  }
  return formatMb(bytes);
}

function formatHitRate(rate: number): string {
  return `${(rate * 100).toFixed(1)}%`;
}

function formatGb(bytes: number | null): string {
  if (bytes === null) return "—";
  return `${(bytes / (1024 * 1024 * 1024)).toFixed(1)} GB`;
}

function formatTimestamp(iso: string): string {
  const parsed = new Date(iso);
  if (Number.isNaN(parsed.getTime())) return iso;
  return parsed.toLocaleString();
}

function extractErrorMessage(error: unknown, fallback: string): string {
  if (error && typeof error === "object" && "response" in error) {
    const detail = (error as { response?: { data?: { detail?: unknown } } }).response?.data?.detail;
    if (typeof detail === "string" && detail.trim()) return detail;
  }
  if (error instanceof Error && error.message.trim()) return error.message;
  return fallback;
}

export function EngineDoctorPanel() {
  const { t: translate } = useTranslation();
  const { isAdmin } = useAuth();

  const [report, setReport] = useState<RuntimeHealthReport | null>(null);
  const [loading, setLoading] = useState(true);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [exporting, setExporting] = useState(false);
  const [copiedProfile, setCopiedProfile] = useState<string | null>(null);
  const [confirmingClear, setConfirmingClear] = useState(false);
  const [clearing, setClearing] = useState(false);
  const [cleaningSandboxes, setCleaningSandboxes] = useState(false);

  const requestIdRef = useRef(0);
  const copyTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);

  const loadHealth = useCallback(async () => {
    const requestId = ++requestIdRef.current;
    setLoading(true);
    setLoadError(null);
    try {
      const data = await systemHealthApi.getRuntimeHealth();
      if (requestId === requestIdRef.current) {
        setReport(data);
      }
    } catch (error) {
      if (requestId === requestIdRef.current) {
        setLoadError(extractErrorMessage(error, translate("system:engineDoctorLoadFailed")));
      }
    } finally {
      if (requestId === requestIdRef.current) {
        setLoading(false);
      }
    }
  }, [translate]);

  useEffect(() => {
    void loadHealth();
    return () => {
      requestIdRef.current += 1;
      if (copyTimerRef.current) {
        clearTimeout(copyTimerRef.current);
      }
    };
  }, [loadHealth]);

  const handleExport = async () => {
    setExporting(true);
    try {
      const blob = await systemHealthApi.exportRuntimeHealthDiagnostics();
      const url = URL.createObjectURL(blob);
      const anchor = document.createElement("a");
      anchor.href = url;
      anchor.download = "shadowlens-diagnostics.json";
      document.body.appendChild(anchor);
      anchor.click();
      document.body.removeChild(anchor);
      URL.revokeObjectURL(url);
      toast.success(translate("system:engineDoctorExportSuccess"));
    } catch (error) {
      const message = extractErrorMessage(error, translate("common:unknown"));
      toast.error(translate("system:engineDoctorExportFailed", { message }));
    } finally {
      setExporting(false);
    }
  };

  const handleCopyBuildCommand = async (profile: string, command: string) => {
    try {
      await navigator.clipboard.writeText(command);
      setCopiedProfile(profile);
      if (copyTimerRef.current) {
        clearTimeout(copyTimerRef.current);
      }
      copyTimerRef.current = setTimeout(() => {
        setCopiedProfile((current) => (current === profile ? null : current));
      }, 2000);
      toast.success(translate("system:engineDoctorBuildCmdCopied", { profile }));
    } catch {
      toast.error(translate("system:engineDoctorCopyFailed"));
    }
  };

  const handleConfirmClearCache = async () => {
    setClearing(true);
    try {
      const result = await systemHealthApi.clearAnalysisCache();
      setConfirmingClear(false);
      toast.success(
        translate("system:engineDoctorCacheCleared", {
          count: result.deleted_entries,
          size: formatMb(result.freed_bytes),
        }),
      );
      await loadHealth();
    } catch (error) {
      const message = extractErrorMessage(error, translate("common:unknown"));
      toast.error(translate("system:engineDoctorCacheClearFailed", { message }));
    } finally {
      setClearing(false);
    }
  };

  const handleCleanupSandboxes = async () => {
    if (cleaningSandboxes) return;
    setCleaningSandboxes(true);
    try {
      const result = (await cleanupManagedSandboxes()) as {
        containers_removed: number;
        volumes_removed: number;
        networks_removed?: number;
        temp_dirs_removed: number;
        errors: string[];
      };
      const networksRemoved = result.networks_removed;
      toast.success(
        typeof networksRemoved === "number"
          ? translate("system:engineDoctorSandboxCleanupSuccessWithNetworks", {
              containers: result.containers_removed,
              volumes: result.volumes_removed,
              networks: networksRemoved,
              tempDirs: result.temp_dirs_removed,
            })
          : translate("system:engineDoctorSandboxCleanupSuccess", {
              containers: result.containers_removed,
              volumes: result.volumes_removed,
              tempDirs: result.temp_dirs_removed,
            }),
      );
      if (result.errors && result.errors.length > 0) {
        toast.error(
          translate("system:engineDoctorSandboxCleanupFailed", {
            message: result.errors[0],
          }),
        );
      }
      await loadHealth();
    } catch (error) {
      const message = extractErrorMessage(error, translate("common:unknown"));
      toast.error(translate("system:engineDoctorSandboxCleanupFailed", { message }));
    } finally {
      setCleaningSandboxes(false);
    }
  };

  if (loading && !report) {
    return (
      <div className="flex items-center justify-center py-12" role="status" aria-label={translate("common:loading")}>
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

  const {
    docker,
    sandbox_profiles,
    sandbox_web_runtimes,
    llm_provider_summary,
    cli_tools,
    extension_pack,
    analysis_cache,
    semantic_cache,
    recommendations,
  } = report;
  const webRuntimeStatus: AnyStatus | null = sandbox_web_runtimes
    ? sandbox_web_runtimes.status === "ready"
      ? "READY"
      : sandbox_web_runtimes.status === "degraded"
        ? "DEGRADED"
        : "UNAVAILABLE"
    : null;
  const webRuntimeEntries = sandbox_web_runtimes
    ? Object.entries(sandbox_web_runtimes.runtimes ?? {})
    : [];
  const managedContainers =
    typeof report.managed_containers === "number"
      ? report.managed_containers
      : typeof docker.managed_containers === "number"
        ? docker.managed_containers
        : undefined;
  const managedVolumes =
    typeof report.managed_volumes === "number"
      ? report.managed_volumes
      : typeof docker.managed_volumes === "number"
        ? docker.managed_volumes
        : undefined;
  const managedNetworks =
    typeof report.managed_networks === "number"
      ? report.managed_networks
      : typeof docker.managed_networks === "number"
        ? docker.managed_networks
        : undefined;
  const hasManagedCounts =
    typeof managedContainers === "number" ||
    typeof managedVolumes === "number" ||
    typeof managedNetworks === "number";

  const platform = [docker.os_type, docker.architecture].filter(Boolean).join(" / ") || "—";
  const engineEntries = Object.entries(analysis_cache.by_engine);
  const packCounts =
    typeof extension_pack.prompt_count === "number" || typeof extension_pack.rule_count === "number"
      ? `${extension_pack.prompt_count ?? 0} / ${extension_pack.rule_count ?? 0}`
      : "—";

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

      {/* 2. Docker Runtime */}
      <section className="py-6 space-y-4">
        <div className="flex flex-wrap items-center gap-2.5">
          <Container className="w-4 h-4 text-sky-700 dark:text-sky-400 shrink-0" />
          <h4 className="text-sm font-semibold uppercase tracking-wider text-foreground">
            {translate("system:engineDoctorDockerTitle")}
          </h4>
          <div className="ml-auto">
            <StatusDot status={docker.status} />
          </div>
        </div>

        <div className="grid grid-cols-2 gap-y-4 sm:grid-cols-4 sm:gap-y-0 sm:divide-x sm:divide-border/60">
          <div className="pr-4 sm:px-5 sm:first:pl-0 sm:last:pr-0">
            <p className="text-xs text-muted-foreground">{translate("system:engineDoctorDockerVersion")}</p>
            <p className="font-mono text-sm font-medium text-foreground mt-1">
              {docker.server_version ?? "—"}
            </p>
          </div>
          <div className="pr-4 sm:px-5 sm:first:pl-0 sm:last:pr-0">
            <p className="text-xs text-muted-foreground">{translate("system:engineDoctorDockerPlatform")}</p>
            <p className="font-mono text-sm font-medium text-foreground mt-1">{platform}</p>
          </div>
          <div className="pr-4 sm:px-5 sm:first:pl-0 sm:last:pr-0">
            <p className="text-xs text-muted-foreground">{translate("system:engineDoctorDockerMemory")}</p>
            <p className="font-mono text-sm font-medium text-foreground tabular-nums mt-1">
              {formatGb(docker.mem_total_bytes)}
            </p>
          </div>
          <div className="pr-4 sm:px-5 sm:first:pl-0 sm:last:pr-0">
            <p className="text-xs text-muted-foreground">{translate("system:engineDoctorDockerCpus")}</p>
            <p className="font-mono text-sm font-medium text-foreground tabular-nums mt-1">
              {docker.cpus ?? "—"}
            </p>
          </div>
        </div>

        {(hasManagedCounts || isAdmin) && (
          <div
            data-managed-sandboxes=""
            className="flex flex-wrap items-center justify-between gap-3 border-t border-border/50 pt-3.5"
          >
            {hasManagedCounts ? (
              <div className="flex flex-wrap items-center gap-x-5 gap-y-1 text-xs">
                <span className="inline-flex items-baseline gap-2">
                  <span className="text-muted-foreground">
                    {translate("system:engineDoctorSandboxManagedContainers")}
                  </span>
                  <span
                    data-managed-containers=""
                    className={`font-mono text-sm font-medium tabular-nums ${
                      (managedContainers ?? 0) > 0 ? "text-warning" : "text-foreground"
                    }`}
                  >
                    {managedContainers ?? 0}
                  </span>
                </span>
                <span aria-hidden="true" className="text-border-strong">
                  ·
                </span>
                <span className="inline-flex items-baseline gap-2">
                  <span className="text-muted-foreground">
                    {translate("system:engineDoctorSandboxManagedVolumes")}
                  </span>
                  <span
                    data-managed-volumes=""
                    className={`font-mono text-sm font-medium tabular-nums ${
                      (managedVolumes ?? 0) > 0 ? "text-warning" : "text-foreground"
                    }`}
                  >
                    {managedVolumes ?? 0}
                  </span>
                </span>
                <span aria-hidden="true" className="text-border-strong">
                  ·
                </span>
                <span className="inline-flex items-baseline gap-2">
                  <span className="text-muted-foreground">
                    {translate("system:engineDoctorSandboxManagedNetworks")}
                  </span>
                  <span
                    data-managed-networks=""
                    className={`font-mono text-sm font-medium tabular-nums ${
                      (managedNetworks ?? 0) > 0 ? "text-warning" : "text-foreground"
                    }`}
                  >
                    {managedNetworks ?? 0}
                  </span>
                </span>
              </div>
            ) : (
              <span className="text-xs text-muted-foreground">
                {translate("system:engineDoctorSandboxCleanupHint")}
              </span>
            )}

            {isAdmin && (
              <Button
                type="button"
                variant="outline"
                size="sm"
                disabled={cleaningSandboxes}
                onClick={() => void handleCleanupSandboxes()}
                className="h-8 border border-warning/40 bg-warning/10 text-warning hover:bg-warning/20"
              >
                <Trash2 className="h-3.5 w-3.5 mr-1.5" />
                {cleaningSandboxes
                  ? translate("system:engineDoctorSandboxCleaning")
                  : translate("system:engineDoctorSandboxCleanup")}
              </Button>
            )}
          </div>
        )}

        {docker.error && (
          <div className="border-l-2 border-rose-500/60 bg-rose-500/5 px-4 py-2.5">
            <p className="font-mono text-xs text-rose-700 dark:text-rose-300/90 break-words">
              {docker.error}
            </p>
          </div>
        )}
      </section>

      {/* 3. Sandbox Profiles */}
      <section className="py-6 space-y-4">
        <div className="flex items-center gap-2.5">
          <Box className="w-4 h-4 text-violet-700 dark:text-violet-400 shrink-0" />
          <h4 className="text-sm font-semibold uppercase tracking-wider text-foreground">
            {translate("system:engineDoctorProfilesTitle")}
          </h4>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="border-b border-border/60 text-xs font-medium uppercase tracking-wider text-muted-foreground">
                <th className="py-2 pr-4">{translate("system:engineDoctorColProfile")}</th>
                <th className="py-2 pr-4">{translate("system:engineDoctorColImage")}</th>
                <th className="py-2 pr-4">{translate("system:engineDoctorColStatus")}</th>
                <th className="py-2 pr-4 text-right">{translate("system:engineDoctorColSize")}</th>
                <th className="py-2 text-right">{translate("system:engineDoctorColAction")}</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-border/50">
              {sandbox_profiles.map((entry) => {
                const isCopied = copiedProfile === entry.profile;
                return (
                  <tr key={entry.profile} className="align-top">
                    <td className="py-3 pr-4 font-mono text-sm font-medium text-foreground whitespace-nowrap">
                      {entry.profile}
                    </td>
                    <td className="py-3 pr-4 min-w-[220px]">
                      <p className="font-mono text-xs text-foreground break-all">{entry.image}</p>
                      {entry.features && (
                        <p className="text-xs text-muted-foreground mt-0.5">{entry.features}</p>
                      )}
                    </td>
                    <td className="py-3 pr-4 whitespace-nowrap">
                      <StatusDot status={entry.status} />
                    </td>
                    <td className="py-3 pr-4 font-mono text-xs text-muted-foreground tabular-nums text-right whitespace-nowrap">
                      {formatMb(entry.size_bytes)}
                    </td>
                    <td className="py-3 text-right whitespace-nowrap">
                      <Button
                        type="button"
                        variant="outline"
                        size="sm"
                        title={entry.build_command}
                        onClick={() => void handleCopyBuildCommand(entry.profile, entry.build_command)}
                        className="cyber-btn-ghost h-7 px-2.5 text-xs"
                      >
                        {isCopied ? (
                          <Check className="h-3 w-3 mr-1.5 text-emerald-600 dark:text-emerald-400" />
                        ) : (
                          <Copy className="h-3 w-3 mr-1.5" />
                        )}
                        {translate("system:engineDoctorCopyBuildCmd")}
                      </Button>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </section>

      {/* 3b. Sandbox Web Runtimes (optional, backward-compatible) */}
      {sandbox_web_runtimes && webRuntimeStatus && (
        <section data-sandbox-web-runtimes="" className="py-6 space-y-4">
          <div className="flex flex-wrap items-center gap-2.5">
            <Globe className="w-4 h-4 text-sky-700 dark:text-sky-400 shrink-0" />
            <h4 className="text-sm font-semibold uppercase tracking-wider text-foreground">
              {translate("system:engineDoctorWebRuntimesTitle")}
            </h4>
            <span className="font-mono text-xs text-muted-foreground break-all">
              {sandbox_web_runtimes.image}
            </span>
            <div className="ml-auto">
              <StatusDot status={webRuntimeStatus} />
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-xs font-mono text-muted-foreground">
            <span>
              {translate("system:engineDoctorWebRuntimesImage")}:{" "}
              <span
                className={
                  sandbox_web_runtimes.image_present
                    ? "text-emerald-700 dark:text-emerald-400"
                    : "text-muted-foreground"
                }
              >
                {sandbox_web_runtimes.image_present
                  ? translate("system:engineDoctorWebRuntimesPresent")
                  : translate("system:engineDoctorWebRuntimesAbsent")}
              </span>
            </span>
            {sandbox_web_runtimes.missing.length > 0 && (
              <span className="text-amber-700 dark:text-amber-400">
                {translate("system:engineDoctorWebRuntimesMissingList", {
                  items: sandbox_web_runtimes.missing.join(", "),
                })}
              </span>
            )}
          </div>

          {webRuntimeEntries.length > 0 && (
            <ul className="grid grid-cols-2 gap-2 sm:grid-cols-3 lg:grid-cols-6">
              {webRuntimeEntries.map(([name, available]) => (
                <li
                  key={name}
                  data-web-runtime={name}
                  className="flex items-center justify-between gap-2 border border-border/60 px-2.5 py-2 font-mono text-xs"
                >
                  <span className="text-foreground">{name}</span>
                  <span
                    className={`inline-flex items-center gap-1 ${
                      available
                        ? "text-emerald-700 dark:text-emerald-400"
                        : "text-muted-foreground"
                    }`}
                  >
                    <span
                      aria-hidden="true"
                      className={`h-1.5 w-1.5 rounded-full ${
                        available ? "bg-emerald-500" : "bg-muted-foreground/50"
                      }`}
                    />
                    {available
                      ? translate("system:engineDoctorWebRuntimesAvailable")
                      : translate("system:engineDoctorWebRuntimesMissingLabel")}
                  </span>
                </li>
              ))}
            </ul>
          )}

          {sandbox_web_runtimes.error && (
            <div className="border-l-2 border-amber-500/60 bg-amber-500/5 px-4 py-2">
              <p className="font-mono text-xs text-amber-800 dark:text-amber-300/90 break-words">
                {sandbox_web_runtimes.error}
              </p>
            </div>
          )}
        </section>
      )}

      {/* 4. CLI Tools */}
      <section className="py-6 space-y-4">
        <div className="flex items-center gap-2.5">
          <Terminal className="w-4 h-4 text-emerald-700 dark:text-emerald-400 shrink-0" />
          <h4 className="text-sm font-semibold uppercase tracking-wider text-foreground">
            {translate("system:engineDoctorCliTitle")}
          </h4>
        </div>

        <ul className="divide-y divide-border/50">
          {cli_tools.map((tool) => (
            <li key={tool.name} className="flex flex-wrap items-center gap-x-4 gap-y-1 py-2.5">
              <span className="font-mono text-sm font-medium text-foreground min-w-[120px]">
                {tool.name}
              </span>
              <span className="font-mono text-xs text-muted-foreground flex-1 truncate">
                {tool.version ?? "—"}
              </span>
              <span className="font-mono text-xs text-muted-foreground">
                {tool.source === "host"
                  ? translate("system:engineDoctorCliSourceHost")
                  : translate("system:engineDoctorCliSourceMissing")}
              </span>
              <StatusDot status={tool.status} />
            </li>
          ))}
        </ul>
      </section>

      {/* 4b. LLM Provider Readiness Summary (optional, non-secret booleans only) */}
      {llm_provider_summary && (
        <section data-llm-provider-summary="" className="py-6 space-y-4">
          <div className="flex flex-wrap items-center gap-2.5">
            <Cpu className="w-4 h-4 text-primary shrink-0" />
            <h4 className="text-sm font-semibold uppercase tracking-wider text-foreground">
              {translate("system:engineDoctorLlmTitle")}
            </h4>
            <div className="ml-auto">
              <StatusDot
                status={
                  llm_provider_summary.api_key_configured ||
                  llm_provider_summary.ollama_endpoint_configured
                    ? "READY"
                    : "DEGRADED"
                }
              />
            </div>
          </div>

          <div className="grid grid-cols-2 gap-y-4 sm:grid-cols-4 sm:gap-y-0 sm:divide-x sm:divide-border/60">
            <div className="pr-4 sm:px-5 sm:first:pl-0 sm:last:pr-0">
              <p className="text-xs text-muted-foreground">
                {translate("system:engineDoctorLlmProvider")}
              </p>
              <p className="font-mono text-sm font-medium text-foreground mt-1 break-all">
                {llm_provider_summary.provider || "—"}
              </p>
            </div>
            <div className="pr-4 sm:px-5 sm:first:pl-0 sm:last:pr-0">
              <p className="text-xs text-muted-foreground">
                {translate("system:engineDoctorLlmModel")}
              </p>
              <p className="font-mono text-sm font-medium text-foreground mt-1 break-all">
                {llm_provider_summary.model ?? "—"}
              </p>
            </div>
            <div className="pr-4 sm:px-5 sm:first:pl-0 sm:last:pr-0">
              <p className="text-xs text-muted-foreground">
                {translate("system:engineDoctorLlmApiKey")}
              </p>
              <p
                className={`font-mono text-xs font-medium mt-1.5 ${
                  llm_provider_summary.api_key_configured
                    ? "text-emerald-700 dark:text-emerald-400"
                    : "text-amber-700 dark:text-amber-400"
                }`}
              >
                {llm_provider_summary.api_key_configured
                  ? translate("system:engineDoctorLlmConfigured")
                  : translate("system:engineDoctorLlmNotConfigured")}
              </p>
            </div>
            <div className="pr-4 sm:px-5 sm:first:pl-0 sm:last:pr-0">
              <p className="text-xs text-muted-foreground">
                {translate("system:engineDoctorLlmCustomEndpoint")}
              </p>
              <p className="font-mono text-xs font-medium text-foreground mt-1.5">
                {llm_provider_summary.custom_endpoint_configured
                  ? translate("system:engineDoctorLlmConfigured")
                  : translate("system:engineDoctorLlmNotConfigured")}
                {" · "}
                {llm_provider_summary.allow_custom_endpoints
                  ? translate("system:engineDoctorLlmAllowed")
                  : translate("system:engineDoctorLlmBlocked")}
              </p>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-x-4 gap-y-1 border-t border-border/50 pt-3 font-mono text-xs text-muted-foreground">
            <span>
              {translate("system:engineDoctorLlmAllowlist")}:{" "}
              <span className="text-foreground">
                {llm_provider_summary.endpoint_allowlist_configured
                  ? translate("system:engineDoctorLlmConfigured")
                  : translate("system:engineDoctorLlmNotConfigured")}
              </span>
            </span>
            <span>
              {translate("system:engineDoctorLlmOllama")}:{" "}
              <span className="text-foreground">
                {llm_provider_summary.ollama_endpoint_configured
                  ? translate("system:engineDoctorLlmConfigured")
                  : translate("system:engineDoctorLlmNotConfigured")}
              </span>
            </span>
            <span>
              {translate("system:engineDoctorLlmConfiguredKeys")}:{" "}
              <span className="text-foreground">
                {llm_provider_summary.configured_provider_keys.length > 0
                  ? llm_provider_summary.configured_provider_keys.join(", ")
                  : translate("system:engineDoctorLlmNoKeys")}
              </span>
            </span>
          </div>
        </section>
      )}

      {/* 5. Extension Pack */}
      <section className="py-6 space-y-4">
        <div className="flex flex-wrap items-center gap-2.5">
          <Puzzle className="w-4 h-4 text-primary shrink-0" />
          <h4 className="text-sm font-semibold uppercase tracking-wider text-foreground">
            {translate("system:engineDoctorPackTitle")}
          </h4>
          <span className="ml-auto inline-flex items-center gap-3 text-xs font-mono">
            <span className="inline-flex items-center gap-1.5">
              <span
                aria-hidden="true"
                className={`h-2 w-2 rounded-full ${extension_pack.loaded ? "bg-emerald-500" : "bg-muted-foreground/50"}`}
              />
              <span className={extension_pack.loaded ? "text-emerald-700 dark:text-emerald-400" : "text-muted-foreground"}>
                {extension_pack.loaded
                  ? translate("system:engineDoctorPackLoaded")
                  : translate("system:engineDoctorPackNotLoaded")}
              </span>
            </span>
            <span className="text-muted-foreground">
              {extension_pack.enabled
                ? translate("system:engineDoctorPackEnabled")
                : translate("system:engineDoctorPackDisabled")}
            </span>
          </span>
        </div>

        <div className="grid grid-cols-2 gap-y-4 sm:grid-cols-4 sm:gap-y-0 sm:divide-x sm:divide-border/60">
          <div className="pr-4 sm:px-5 sm:first:pl-0 sm:last:pr-0">
            <p className="text-xs text-muted-foreground">{translate("system:engineDoctorPackId")}</p>
            <p className="font-mono text-sm font-medium text-foreground mt-1 break-all">
              {extension_pack.pack_id ?? "—"}
            </p>
          </div>
          <div className="pr-4 sm:px-5 sm:first:pl-0 sm:last:pr-0">
            <p className="text-xs text-muted-foreground">{translate("system:engineDoctorPackVersion")}</p>
            <p className="font-mono text-sm font-medium text-foreground mt-1">
              {extension_pack.version ?? "—"}
            </p>
          </div>
          <div className="pr-4 sm:px-5 sm:first:pl-0 sm:last:pr-0">
            <p className="text-xs text-muted-foreground">{translate("system:engineDoctorPackCounts")}</p>
            <p className="font-mono text-sm font-medium text-foreground tabular-nums mt-1">
              {packCounts}
            </p>
          </div>
          <div className="pr-4 sm:px-5 sm:first:pl-0 sm:last:pr-0">
            <p className="text-xs text-muted-foreground">{translate("system:engineDoctorColStatus")}</p>
            <p
              className={`font-mono text-xs font-medium mt-1.5 ${
                extension_pack.compatible === false
                  ? "text-amber-700 dark:text-amber-400"
                  : "text-emerald-700 dark:text-emerald-400"
              }`}
            >
              {extension_pack.compatible === false
                ? translate("system:engineDoctorPackIncompatible", {
                    constraint: extension_pack.core_version ?? "?",
                  })
                : translate("system:engineDoctorPackCompatible")}
            </p>
          </div>
        </div>

        {extension_pack.warnings && extension_pack.warnings.length > 0 && (
          <div className="border-l-2 border-amber-500/60 bg-amber-500/5 px-4 py-2.5 space-y-1">
            {extension_pack.warnings.map((warning) => (
              <p key={warning} className="text-xs text-amber-800 dark:text-amber-300/90 flex items-start gap-2">
                <AlertTriangle className="h-3.5 w-3.5 mt-0.5 shrink-0" />
                <span>{warning}</span>
              </p>
            ))}
          </div>
        )}
      </section>

      {/* 6. Analysis Cache */}
      <section className={`${recommendations.length > 0 ? "py-6" : "pt-6"} space-y-4`}>
        <div className="flex flex-wrap items-center gap-2.5">
          <HardDrive className="w-4 h-4 text-amber-700 dark:text-amber-400 shrink-0" />
          <h4 className="text-sm font-semibold uppercase tracking-wider text-foreground">
            {translate("system:engineDoctorCacheTitle")}
          </h4>
          {!analysis_cache.root_configured && (
            <span className="text-xs text-muted-foreground">
              {translate("system:engineDoctorCacheUnconfigured")}
            </span>
          )}
          {isAdmin && (
            <div className="ml-auto flex flex-wrap items-center gap-2">
              {confirmingClear ? (
                <>
                  <span className="text-xs text-muted-foreground">
                    {translate("system:engineDoctorCacheConfirmPrompt")}
                  </span>
                  <Button
                    type="button"
                    variant="outline"
                    size="sm"
                    disabled={clearing}
                    onClick={() => void handleConfirmClearCache()}
                    className="h-8 border border-rose-500/40 bg-rose-500/15 text-rose-700 hover:bg-rose-500/25 dark:text-rose-400"
                  >
                    <Trash2 className="h-3.5 w-3.5 mr-1.5" />
                    {clearing
                      ? translate("system:engineDoctorCacheClearing")
                      : translate("system:engineDoctorCacheConfirm")}
                  </Button>
                  <Button
                    type="button"
                    variant="outline"
                    size="sm"
                    disabled={clearing}
                    onClick={() => setConfirmingClear(false)}
                    className="cyber-btn-ghost h-8"
                  >
                    {translate("common:cancel")}
                  </Button>
                </>
              ) : (
                <Button
                  type="button"
                  variant="outline"
                  size="sm"
                  onClick={() => setConfirmingClear(true)}
                  className="h-8 border border-rose-500/30 bg-rose-500/10 text-rose-700 hover:bg-rose-500/20 dark:text-rose-400"
                >
                  <Trash2 className="h-3.5 w-3.5 mr-1.5" />
                  {translate("system:engineDoctorCacheClear")}
                </Button>
              )}
            </div>
          )}
        </div>

        <div className="grid grid-cols-2 gap-y-4 sm:grid-cols-4 sm:gap-y-0 sm:divide-x sm:divide-border/60">
          <div className="pr-4 sm:px-5 sm:first:pl-0 sm:last:pr-0">
            <p className="text-xs text-muted-foreground">{translate("system:engineDoctorCacheEntries")}</p>
            <p className="font-mono text-sm font-medium text-foreground tabular-nums mt-1">
              {analysis_cache.total_entries.toLocaleString()}
            </p>
          </div>
          <div className="pr-4 sm:px-5 sm:first:pl-0 sm:last:pr-0">
            <p className="text-xs text-muted-foreground">{translate("system:engineDoctorCacheReadyCorrupt")}</p>
            <p className="font-mono text-sm font-medium tabular-nums mt-1">
              <span className="text-emerald-700 dark:text-emerald-400">
                {analysis_cache.ready_entries.toLocaleString()}
              </span>
              <span className="text-muted-foreground"> / </span>
              <span
                className={
                  analysis_cache.corrupt_entries > 0
                    ? "text-amber-700 dark:text-amber-400"
                    : "text-foreground"
                }
              >
                {analysis_cache.corrupt_entries.toLocaleString()}
              </span>
            </p>
          </div>
          <div className="pr-4 sm:px-5 sm:first:pl-0 sm:last:pr-0">
            <p className="text-xs text-muted-foreground">{translate("system:engineDoctorCacheSize")}</p>
            <p className="font-mono text-sm font-medium text-foreground tabular-nums mt-1">
              {formatMb(analysis_cache.total_bytes)}
            </p>
          </div>
          <div className="pr-4 sm:px-5 sm:first:pl-0 sm:last:pr-0">
            <p className="text-xs text-muted-foreground">{translate("system:engineDoctorCacheTtl")}</p>
            <p className="font-mono text-sm font-medium text-foreground tabular-nums mt-1">
              {translate("system:engineDoctorCacheTtlDays", { days: analysis_cache.ttl_days })}
            </p>
          </div>
        </div>

        <div className="pt-2 border-t border-border/50 space-y-2">
          <p className="text-xs font-medium uppercase tracking-wider text-muted-foreground">
            {translate("system:engineDoctorCacheByEngine")}
          </p>
          {engineEntries.length === 0 ? (
            <p className="text-xs text-muted-foreground">{translate("system:engineDoctorCacheNoEngines")}</p>
          ) : (
            <ul className="divide-y divide-border/50">
              {engineEntries.map(([engine, usage]) => (
                <li key={engine} className="flex items-center justify-between py-2 text-xs font-mono">
                  <span className="text-foreground">{engine}</span>
                  <span className="text-muted-foreground tabular-nums">
                    {translate("system:engineDoctorCacheEngineSummary", {
                      entries: usage.entries.toLocaleString(),
                      size: formatMb(usage.bytes),
                    })}
                  </span>
                </li>
              ))}
            </ul>
          )}
        </div>

        {semantic_cache && (
          <div className="pt-4 border-t border-border/50 space-y-3">
            <div className="flex flex-wrap items-center gap-2.5">
              <Database className="w-4 h-4 text-sky-700 dark:text-sky-400 shrink-0" />
              <h5 className="text-xs font-semibold uppercase tracking-wider text-foreground">
                {translate("system:engineDoctorSemanticCacheTitle")}
              </h5>
              {semantic_cache.db_path && (
                <span className="font-mono text-xs text-muted-foreground break-all">
                  {semantic_cache.db_path}
                </span>
              )}
              <div className="ml-auto">
                {Object.prototype.hasOwnProperty.call(STATUS_STYLES, semantic_cache.status) ? (
                  <StatusDot status={semantic_cache.status as AnyStatus} />
                ) : (
                  <span className="font-mono text-xs uppercase tracking-wider text-muted-foreground">
                    {semantic_cache.status}
                  </span>
                )}
              </div>
            </div>

            <div className="grid grid-cols-2 gap-y-4 sm:grid-cols-4 sm:gap-y-0 sm:divide-x sm:divide-border/60">
              <div className="pr-4 sm:px-5 sm:first:pl-0 sm:last:pr-0">
                <p className="text-xs text-muted-foreground">
                  {translate("system:engineDoctorSemanticCacheEntries")}
                </p>
                <p className="font-mono text-sm font-medium text-foreground tabular-nums mt-1">
                  {semantic_cache.entries.toLocaleString()}
                </p>
              </div>
              <div className="pr-4 sm:px-5 sm:first:pl-0 sm:last:pr-0">
                <p className="text-xs text-muted-foreground">
                  {translate("system:engineDoctorSemanticCacheSize")}
                </p>
                <p className="font-mono text-sm font-medium text-foreground tabular-nums mt-1">
                  {formatCacheSize(semantic_cache.size_bytes)}
                </p>
              </div>
              <div className="pr-4 sm:px-5 sm:first:pl-0 sm:last:pr-0">
                <p className="text-xs text-muted-foreground">
                  {translate("system:engineDoctorSemanticCacheHitRate")}
                </p>
                <p className="font-mono text-sm font-medium text-foreground tabular-nums mt-1">
                  {formatHitRate(semantic_cache.hit_rate)}
                </p>
              </div>
              <div className="pr-4 sm:px-5 sm:first:pl-0 sm:last:pr-0">
                <p className="text-xs text-muted-foreground">
                  {translate("system:engineDoctorSemanticCacheHitsMisses")}
                </p>
                <p className="font-mono text-sm font-medium text-foreground tabular-nums mt-1">
                  {semantic_cache.hits.toLocaleString()} / {semantic_cache.misses.toLocaleString()}
                </p>
              </div>
            </div>
          </div>
        )}
      </section>

      {/* 7. Recommendations (only when non-empty) */}
      {recommendations.length > 0 && (
        <section className="pt-6 space-y-3">
          <div className="flex items-center gap-2.5">
            <Lightbulb className="w-4 h-4 text-amber-700 dark:text-amber-400 shrink-0" />
            <h4 className="text-sm font-semibold uppercase tracking-wider text-foreground">
              {translate("system:engineDoctorRecommendationsTitle")}
            </h4>
          </div>
          <ul className="divide-y divide-border/50">
            {recommendations.map((item) => (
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
