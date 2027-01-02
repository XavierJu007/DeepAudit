import { useCallback, useEffect, useRef, useState } from "react";
import { useTranslation } from "react-i18next";
import { toast } from "sonner";
import { cleanupManagedSandboxes } from "@/shared/api/observabilityLab";
import { systemHealthApi, type RuntimeHealthReport } from "@/shared/api/systemHealth";
import { extractErrorMessage, formatMb } from "./helpers";

/** Manages runtime health report loading, diagnostics export, cache clearing, and sandbox GC. */
export function useEngineDoctor() {
  const { t: translate } = useTranslation();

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

  return {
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
  };
}
