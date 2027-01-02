import { type ChangeEvent, useCallback, useEffect, useState } from "react";
import { useTranslation } from "react-i18next";
import { toast } from "sonner";
import {
  api,
  type RetentionPolicyInput,
  type RetentionPreviewResult,
} from "@/shared/api/database";
import {
  type DatabaseBannerMessage,
  type DatabaseHealth,
  type DatabaseStats,
  extractDatabaseErrorMessage,
  formatDatabaseSummary,
  MAX_IMPORT_FILE_SIZE_BYTES,
  parseRetentionField,
  type RetentionBusyState,
  triggerJsonBackupDownload,
} from "./helpers";

/** Manages database health, statistics, backup/restore/clear actions, and retention cleanup. */
export function useDatabaseManager() {
  const { t: translate } = useTranslation();
  const [loading, setLoading] = useState(false);
  const [healthLoading, setHealthLoading] = useState(false);
  const [statsLoading, setStatsLoading] = useState(false);
  const [message, setMessage] = useState<DatabaseBannerMessage | null>(null);
  const [taskDays, setTaskDays] = useState("90");
  const [recycleBinDays, setRecycleBinDays] = useState("30");
  const [auditLogDays, setAuditLogDays] = useState("180");
  const [retentionError, setRetentionError] = useState<string | null>(null);
  const [retentionPreview, setRetentionPreview] = useState<RetentionPreviewResult | null>(null);
  const [retentionBusy, setRetentionBusy] = useState<RetentionBusyState>(null);
  const [retentionConfirmOpen, setRetentionConfirmOpen] = useState(false);
  const [retentionResult, setRetentionResult] = useState<DatabaseBannerMessage | null>(null);
  const [health, setHealth] = useState<DatabaseHealth | null>(null);
  const [stats, setStats] = useState<DatabaseStats | null>(null);

  const loadHealth = useCallback(async () => {
    try {
      setHealthLoading(true);
      const healthData = await api.checkDatabaseHealth();
      setHealth(healthData);
    } catch (error: unknown) {
      console.error("Could not load health status:", error);
    } finally {
      setHealthLoading(false);
    }
  }, []);

  const loadStats = useCallback(async () => {
    try {
      setStatsLoading(true);
      const statsData = await api.getDatabaseStats();
      setStats(statsData);
    } catch (error: unknown) {
      console.error("Could not load statistics:", error);
    } finally {
      setStatsLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadHealth();
    void loadStats();
  }, [loadHealth, loadStats]);

  const handleExport = async () => {
    try {
      setLoading(true);
      setMessage(null);
      const exportData = await api.exportDatabase();
      triggerJsonBackupDownload(exportData);
      toast.success(translate("system:dataExported"));
      setMessage({ type: "success", text: translate("system:dataExported") });
      void loadStats();
    } catch (error: unknown) {
      const errorMsg = extractDatabaseErrorMessage(
        error,
        translate("system:couldNotExportDataTryAgain"),
      );
      toast.error(errorMsg);
      setMessage({ type: "error", text: errorMsg });
    } finally {
      setLoading(false);
    }
  };

  const handleImport = async (event: ChangeEvent<HTMLInputElement>) => {
    const file = event.target.files?.[0];
    if (!file) return;
    if (!file.name.endsWith(".json")) {
      toast.error(translate("system:selectAJsonFile"));
      event.target.value = "";
      return;
    }
    if (file.size > MAX_IMPORT_FILE_SIZE_BYTES) {
      toast.error(translate("system:fileSizeMustBe50MbOrLess"));
      event.target.value = "";
      return;
    }
    try {
      setLoading(true);
      setMessage(null);
      const result = await api.importDatabase(file);
      const summary = formatDatabaseSummary(result.imported, translate);
      toast.success(translate("system:importComplete", { summary }));
      setMessage({ type: "success", text: translate("system:importComplete", { summary }) });
      event.target.value = "";
      void loadStats();
      void loadHealth();
      setTimeout(() => window.location.reload(), 2000);
    } catch (error: unknown) {
      const errorMsg = extractDatabaseErrorMessage(
        error,
        translate("system:couldNotImportDataCheckTheFileFormat"),
      );
      toast.error(errorMsg);
      setMessage({ type: "error", text: errorMsg });
      event.target.value = "";
    } finally {
      setLoading(false);
    }
  };

  const handleClear = async () => {
    if (!window.confirm(translate("system:clearDatabaseConfirmation"))) {
      return;
    }
    if (!window.confirm(translate("system:confirmPermanentDeletionOfAllData"))) {
      return;
    }
    try {
      setLoading(true);
      setMessage(null);
      const result = await api.clearDatabase();
      const summary = formatDatabaseSummary(result.deleted, translate);
      toast.success(translate("system:dataClearedDeleted", { summary }));
      setMessage({ type: "success", text: translate("system:dataClearedDeleted", { summary }) });
      void loadStats();
      void loadHealth();
      setTimeout(() => window.location.reload(), 2000);
    } catch (error: unknown) {
      const errorMsg = extractDatabaseErrorMessage(
        error,
        translate("system:couldNotClearDataTryAgain"),
      );
      toast.error(errorMsg);
      setMessage({ type: "error", text: errorMsg });
    } finally {
      setLoading(false);
    }
  };

  const validateRetentionPolicy = (): RetentionPolicyInput | null => {
    const parsedTask = parseRetentionField(taskDays, 7, 3650);
    if (!parsedTask.valid) {
      setRetentionError(translate("system:retentionInvalidDays", { min: 7, max: 3650 }));
      return null;
    }
    const parsedRecycle = parseRetentionField(recycleBinDays, 1, 3650);
    if (!parsedRecycle.valid) {
      setRetentionError(translate("system:retentionInvalidDays", { min: 1, max: 3650 }));
      return null;
    }
    const parsedAudit = parseRetentionField(auditLogDays, 7, 3650);
    if (!parsedAudit.valid) {
      setRetentionError(translate("system:retentionInvalidDays", { min: 7, max: 3650 }));
      return null;
    }
    if (
      parsedTask.value === null &&
      parsedRecycle.value === null &&
      parsedAudit.value === null
    ) {
      setRetentionError(translate("system:retentionRequireThreshold"));
      return null;
    }
    setRetentionError(null);
    return {
      task_days: parsedTask.value,
      recycle_bin_days: parsedRecycle.value,
      audit_log_days: parsedAudit.value,
    };
  };

  const createRetentionInputChangeHandler =
    (setter: (value: string) => void) => (value: string) => {
      setter(value);
      setRetentionError(null);
      setRetentionPreview(null);
      setRetentionResult(null);
    };

  const handleTaskDaysChange = createRetentionInputChangeHandler(setTaskDays);
  const handleRecycleBinDaysChange = createRetentionInputChangeHandler(setRecycleBinDays);
  const handleAuditLogDaysChange = createRetentionInputChangeHandler(setAuditLogDays);

  const handlePreviewRetention = async () => {
    const policy = validateRetentionPolicy();
    if (!policy) return;
    try {
      setRetentionBusy("preview");
      setRetentionResult(null);
      const preview = await api.previewRetention(policy);
      setRetentionPreview(preview);
    } catch (error: unknown) {
      const errorMsg = extractDatabaseErrorMessage(
        error,
        translate("system:retentionPreviewFailed"),
      );
      toast.error(errorMsg);
      setRetentionResult({ type: "error", text: errorMsg });
    } finally {
      setRetentionBusy(null);
    }
  };

  const handleOpenRetentionConfirm = () => {
    if (!validateRetentionPolicy()) return;
    setRetentionConfirmOpen(true);
  };

  const handleExecuteRetention = async () => {
    const policy = validateRetentionPolicy();
    if (!policy) {
      setRetentionConfirmOpen(false);
      return;
    }
    try {
      setRetentionBusy("execute");
      setRetentionResult(null);
      const res = await api.executeRetention(policy);
      const text = translate("system:retentionExecuteSuccess", { total: res.total_deleted });
      toast.success(text);
      setRetentionResult({ type: "success", text });
      setRetentionPreview(null);
      setRetentionConfirmOpen(false);
      void loadStats();
      void loadHealth();
    } catch (error: unknown) {
      const errorMsg = extractDatabaseErrorMessage(
        error,
        translate("system:retentionExecuteFailed"),
      );
      toast.error(errorMsg);
      setRetentionResult({ type: "error", text: errorMsg });
      setRetentionConfirmOpen(false);
    } finally {
      setRetentionBusy(null);
    }
  };

  return {
    loading,
    healthLoading,
    statsLoading,
    message,
    health,
    stats,
    taskDays,
    recycleBinDays,
    auditLogDays,
    retentionError,
    retentionPreview,
    retentionBusy,
    retentionConfirmOpen,
    setRetentionConfirmOpen,
    retentionResult,
    loadHealth,
    loadStats,
    handleExport,
    handleImport,
    handleClear,
    handleTaskDaysChange,
    handleRecycleBinDaysChange,
    handleAuditLogDaysChange,
    handlePreviewRetention,
    handleOpenRetentionConfirm,
    handleExecuteRetention,
  };
}
