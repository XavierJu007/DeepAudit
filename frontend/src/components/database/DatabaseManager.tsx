/**
 * Database Manager Component
 * Cyberpunk Terminal Aesthetic
 */

import { useTranslation } from "react-i18next";
import { useState, useEffect } from 'react';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
} from '@/components/ui/alert-dialog';
import {
  Download,
  Upload,
  Trash2,
  AlertCircle,
  CheckCircle2,
  Activity,
  RefreshCw,
  Database,
  AlertTriangle,
  Info,
  Clock,
  Eye
} from 'lucide-react';
import { api, type RetentionPolicyInput, type RetentionPreviewResult } from '@/shared/api/database';
import { useAuth } from '@/shared/context/AuthContext';
import { toast } from 'sonner';

function parseRetentionField(raw: string, min: number, max: number): { valid: true; value: number | null } | { valid: false } {
  const trimmed = raw.trim();
  if (!trimmed) return { valid: true, value: null };
  if (!/^\d+$/.test(trimmed)) return { valid: false };
  const parsed = Number(trimmed);
  if (!Number.isSafeInteger(parsed) || parsed < min || parsed > max) return { valid: false };
  return { valid: true, value: parsed };
}

export function DatabaseManager() {
  const { t: translate } = useTranslation();
  const { isAdmin } = useAuth();
  const [loading, setLoading] = useState(false);
  const [healthLoading, setHealthLoading] = useState(false);
  const [statsLoading, setStatsLoading] = useState(false);
  const [message, setMessage] = useState<{ type: 'success' | 'error'; text: string } | null>(null);
  const [taskDays, setTaskDays] = useState("90");
  const [recycleBinDays, setRecycleBinDays] = useState("30");
  const [auditLogDays, setAuditLogDays] = useState("180");
  const [retentionError, setRetentionError] = useState<string | null>(null);
  const [retentionPreview, setRetentionPreview] = useState<RetentionPreviewResult | null>(null);
  const [retentionBusy, setRetentionBusy] = useState<"preview" | "execute" | null>(null);
  const [retentionConfirmOpen, setRetentionConfirmOpen] = useState(false);
  const [retentionResult, setRetentionResult] = useState<{ type: 'success' | 'error'; text: string } | null>(null);
  const [health, setHealth] = useState<{
    status: 'healthy' | 'warning' | 'error';
    database_connected: boolean;
    total_records: number;
    last_backup_date: string | null;
    issues: string[];
    warnings: string[];
  } | null>(null);
  const [stats, setStats] = useState<{
    total_projects: number;
    active_projects: number;
    total_tasks: number;
    completed_tasks: number;
    pending_tasks: number;
    running_tasks: number;
    failed_tasks: number;
    total_issues: number;
    open_issues: number;
    resolved_issues: number;
    critical_issues: number;
    high_issues: number;
    medium_issues: number;
    low_issues: number;
    total_analyses: number;
    total_members: number;
    has_config: boolean;
  } | null>(null);

  useEffect(() => {
    loadHealth();
    loadStats();
  }, []);

  const loadHealth = async () => {
    try {
      setHealthLoading(true);
      const healthData = await api.checkDatabaseHealth();
      setHealth(healthData);
    } catch (error) {
      console.error('Could not load health status:', error);
    } finally {
      setHealthLoading(false);
    }
  };

  const loadStats = async () => {
    try {
      setStatsLoading(true);
      const statsData = await api.getDatabaseStats();
      setStats(statsData);
    } catch (error) {
      console.error('Could not load statistics:', error);
    } finally {
      setStatsLoading(false);
    }
  };

  const handleExport = async () => {
    try {
      setLoading(true);
      setMessage(null);
      const exportData = await api.exportDatabase();
      const fullData = {
        version: "1.0.0",
        export_date: exportData.export_date,
        data: exportData.data
      };
      const blob = new Blob([JSON.stringify(fullData, null, 2)], { type: 'application/json' });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `shadowlens-backup-${new Date().toISOString().split('T')[0]}.json`;
      document.body.appendChild(a);
      a.click();
      document.body.removeChild(a);
      URL.revokeObjectURL(url);
      toast.success(translate("system:dataExported"));
      setMessage({ type: 'success', text: translate("system:dataExported") });
      loadStats();
    } catch (error: any) {
      const errorMsg = error?.response?.data?.detail || error?.message || translate("system:couldNotExportDataTryAgain");
      toast.error(errorMsg);
      setMessage({ type: 'error', text: errorMsg });
    } finally {
      setLoading(false);
    }
  };

  const handleImport = async (event: React.ChangeEvent<HTMLInputElement>) => {
    const file = event.target.files?.[0];
    if (!file) return;
    if (!file.name.endsWith('.json')) {
      toast.error(translate("system:selectAJsonFile"));
      event.target.value = '';
      return;
    }
    if (file.size > 50 * 1024 * 1024) {
      toast.error(translate("system:fileSizeMustBe50MbOrLess"));
      event.target.value = '';
      return;
    }
    try {
      setLoading(true);
      setMessage(null);
      const result = await api.importDatabase(file);
      const imported = result.imported;
      const summary = [
        imported.projects > 0 && translate("system:projects", { projects: imported.projects }),
        imported.tasks > 0 && translate("system:tasks", { tasks: imported.tasks }),
        imported.issues > 0 && translate("system:issues", { issues: imported.issues }),
        imported.analyses > 0 && translate("system:analyses", { analyses: imported.analyses }),
        imported.config > 0 && translate("system:userSettings"),
      ].filter(Boolean).join('、');
      toast.success(translate("system:importComplete", { summary }));
      setMessage({ type: 'success', text: translate("system:importComplete", { summary }) });
      event.target.value = '';
      loadStats();
      loadHealth();
      setTimeout(() => window.location.reload(), 2000);
    } catch (error: any) {
      const errorMsg = error?.response?.data?.detail || error?.message || translate("system:couldNotImportDataCheckTheFileFormat");
      toast.error(errorMsg);
      setMessage({ type: 'error', text: errorMsg });
      event.target.value = '';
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
      const deleted = result.deleted;
      const summary = [
        deleted.projects > 0 && translate("system:projects", { projects: deleted.projects }),
        deleted.tasks > 0 && translate("system:tasks", { tasks: deleted.tasks }),
        deleted.issues > 0 && translate("system:issues", { issues: deleted.issues }),
        deleted.analyses > 0 && translate("system:analyses", { analyses: deleted.analyses }),
        deleted.config > 0 && translate("system:userSettings"),
      ].filter(Boolean).join('、');
      toast.success(translate("system:dataClearedDeleted", { summary }));
      setMessage({ type: 'success', text: translate("system:dataClearedDeleted", { summary }) });
      loadStats();
      loadHealth();
      setTimeout(() => window.location.reload(), 2000);
    } catch (error: any) {
      const errorMsg = error?.response?.data?.detail || error?.message || translate("system:couldNotClearDataTryAgain");
      toast.error(errorMsg);
      setMessage({ type: 'error', text: errorMsg });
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
    if (parsedTask.value === null && parsedRecycle.value === null && parsedAudit.value === null) {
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

  const handleRetentionInputChange = (setter: (value: string) => void) => (value: string) => {
    setter(value);
    setRetentionError(null);
    setRetentionPreview(null);
    setRetentionResult(null);
  };

  const handlePreviewRetention = async () => {
    const policy = validateRetentionPolicy();
    if (!policy) return;
    try {
      setRetentionBusy("preview");
      setRetentionResult(null);
      const preview = await api.previewRetention(policy);
      setRetentionPreview(preview);
    } catch (error: any) {
      const detail = error?.response?.data?.detail;
      const errorMsg = (typeof detail === "string" ? detail : null) || error?.message || translate("system:retentionPreviewFailed");
      toast.error(errorMsg);
      setRetentionResult({ type: 'error', text: errorMsg });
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
      setRetentionResult({ type: 'success', text });
      setRetentionPreview(null);
      setRetentionConfirmOpen(false);
      loadStats();
      loadHealth();
    } catch (error: any) {
      const detail = error?.response?.data?.detail;
      const errorMsg = (typeof detail === "string" ? detail : null) || error?.message || translate("system:retentionExecuteFailed");
      toast.error(errorMsg);
      setRetentionResult({ type: 'error', text: errorMsg });
      setRetentionConfirmOpen(false);
    } finally {
      setRetentionBusy(null);
    }
  };

  const getHealthStatusIndicator = (status: string) => {
    const style =
      status === 'healthy'
        ? { dot: 'bg-emerald-500', text: 'text-emerald-700 dark:text-emerald-400', label: translate("system:healthy") }
        : status === 'warning'
          ? { dot: 'bg-amber-500', text: 'text-amber-700 dark:text-amber-400', label: translate("common:warning") }
          : status === 'error'
            ? { dot: 'bg-rose-500', text: 'text-rose-700 dark:text-rose-400', label: translate("common:error") }
            : { dot: 'bg-muted-foreground/50', text: 'text-muted-foreground', label: translate("common:unknown") };
    return (
      <span className="inline-flex items-center gap-2 text-sm font-medium">
        <span aria-hidden="true" className={`h-2 w-2 shrink-0 rounded-full ${style.dot}`} />
        <span className={style.text}>{style.label}</span>
      </span>
    );
  };

  return (
    <div className="divide-y divide-border/60">
      {/* Health Check */}
      <section className="pb-6 space-y-4">
        <div className="flex flex-wrap items-center gap-2.5">
          <Activity className="w-4 h-4 text-emerald-700 dark:text-emerald-400" />
          <h3 className="text-sm font-semibold uppercase tracking-wider text-foreground">{translate("system:databaseHealth")}</h3>
          <div className="ml-auto">
            <Button
              variant="outline"
              size="sm"
              onClick={loadHealth}
              disabled={healthLoading}
              className="cyber-btn-ghost h-8"
            >
              <RefreshCw className={`h-3 w-3 mr-2 ${healthLoading ? 'animate-spin' : ''}`} />
              {translate("common:refresh")}
            </Button>
          </div>
        </div>
        <div>
          {healthLoading ? (
            <div className="flex items-center justify-center py-8">
              <div className="loading-spinner" />
            </div>
          ) : health ? (
            <div className="space-y-4">
              <div className="flex items-center gap-x-6 gap-y-2 flex-wrap">
                <div className="flex items-center gap-2">
                  <span className="text-xs font-semibold uppercase tracking-wider text-muted-foreground">{translate("system:status")}</span>
                  {getHealthStatusIndicator(health.status)}
                </div>
                <div className="flex items-center gap-2 text-sm text-muted-foreground">
                  <span>{translate("system:databaseConnection")}</span>
                  <span className="inline-flex items-center gap-1.5">
                    <span aria-hidden="true" className={`h-2 w-2 shrink-0 rounded-full ${health.database_connected ? 'bg-emerald-500' : 'bg-rose-500'}`} />
                    <span className={health.database_connected ? 'text-emerald-700 dark:text-emerald-400' : 'text-rose-700 dark:text-rose-400'}>
                      {health.database_connected ? translate("system:connectionHealthy") : translate("system:unhealthy")}
                    </span>
                  </span>
                </div>
                <span className="text-sm text-muted-foreground tabular-nums">
                  {translate("system:totalRecords")}<span className="ml-1 font-mono font-semibold text-foreground">{health.total_records.toLocaleString()}</span>
                </span>
              </div>

              {health.issues.length > 0 && (
                <div className="border-l-2 border-rose-500/60 bg-rose-500/5 px-4 py-3">
                  <p className="font-semibold text-rose-700 dark:text-rose-400 uppercase text-xs mb-2 flex items-center gap-2">
                    <AlertCircle className="w-4 h-4" />
                    {translate("system:issuesFound")}
                  </p>
                  <ul className="list-disc list-inside space-y-1 text-sm text-rose-700 dark:text-rose-300/90">
                    {health.issues.map((issue, index) => (
                      <li key={index}>{issue}</li>
                    ))}
                  </ul>
                </div>
              )}

              {health.warnings.length > 0 && (
                <div className="border-l-2 border-amber-500/60 bg-amber-500/5 px-4 py-3">
                  <p className="font-semibold text-amber-700 dark:text-amber-400 uppercase text-xs mb-2 flex items-center gap-2">
                    <AlertTriangle className="w-4 h-4" />
                    {translate("system:warnings")}
                  </p>
                  <ul className="list-disc list-inside space-y-1 text-sm text-amber-800 dark:text-amber-300/90">
                    {health.warnings.map((warning, index) => (
                      <li key={index}>{warning}</li>
                    ))}
                  </ul>
                </div>
              )}
            </div>
          ) : (
            <div className="border-l-2 border-sky-500/60 bg-sky-500/5 px-4 py-3 flex items-start gap-3">
              <Info className="h-4 w-4 text-sky-700 dark:text-sky-400 mt-0.5 shrink-0" />
              <p className="text-sm text-sky-700 dark:text-sky-300/90">{translate("system:couldNotLoadHealthStatus")}</p>
            </div>
          )}
        </div>
      </section>

      {/* Detailed Stats */}
      <section className="py-6 space-y-4">
        <div className="flex flex-wrap items-center gap-2.5">
          <Database className="w-4 h-4 text-violet-700 dark:text-violet-400" />
          <h3 className="text-sm font-semibold uppercase tracking-wider text-foreground">{translate("system:databaseStatistics")}</h3>
          <div className="ml-auto">
            <Button
              variant="outline"
              size="sm"
              onClick={loadStats}
              disabled={statsLoading}
              className="cyber-btn-ghost h-8"
            >
              <RefreshCw className={`h-3 w-3 mr-2 ${statsLoading ? 'animate-spin' : ''}`} />
              {translate("common:refresh")}
            </Button>
          </div>
        </div>
        <div>
          {statsLoading ? (
            <div className="flex items-center justify-center py-8">
              <div className="loading-spinner" />
            </div>
          ) : stats ? (
            <div className="grid grid-cols-2 md:grid-cols-4 gap-y-5 md:gap-y-0 md:divide-x md:divide-border/60">
              <div className="pr-4 md:px-6 md:first:pl-0 md:last:pr-0">
                <p className="stat-label">{translate("common:project")}</p>
                <p className="stat-value text-primary">{stats.total_projects}</p>
                <p className="text-xs text-emerald-700 dark:text-emerald-400 mt-1">{translate("common:active")} {stats.active_projects}</p>
              </div>
              <div className="pr-4 md:px-6 md:first:pl-0 md:last:pr-0">
                <p className="stat-label">{translate("system:taskRecords")}</p>
                <p className="stat-value text-emerald-700 dark:text-emerald-400">{stats.total_tasks}</p>
                <p className="text-xs text-muted-foreground mt-1">{translate("system:completed")} {stats.completed_tasks} {translate("system:inProgress")} {stats.running_tasks}</p>
              </div>
              <div className="pr-4 md:px-6 md:first:pl-0 md:last:pr-0">
                <p className="stat-label">{translate("common:issues")}</p>
                <p className="stat-value text-amber-700 dark:text-amber-400">{stats.total_issues}</p>
                <p className="text-xs text-muted-foreground mt-1">{translate("system:open")} {stats.open_issues} {translate("system:resolved")} {stats.resolved_issues}</p>
              </div>
              <div className="pr-4 md:px-6 md:first:pl-0 md:last:pr-0">
                <p className="stat-label">{translate("system:analysisRecords")}</p>
                <p className="stat-value text-violet-700 dark:text-violet-400">{stats.total_analyses}</p>
                <p className="text-xs text-muted-foreground mt-1">{translate("common:instantAnalysis")}</p>
              </div>
            </div>
          ) : (
            <div className="border-l-2 border-sky-500/60 bg-sky-500/5 px-4 py-3 flex items-start gap-3">
              <Info className="h-4 w-4 text-sky-700 dark:text-sky-400 mt-0.5 shrink-0" />
              <p className="text-sm text-sky-700 dark:text-sky-300/90">{translate("system:couldNotLoadStatistics")}</p>
            </div>
          )}
        </div>
      </section>

      {/* Data Operations */}
      <section className={`${isAdmin ? "py-6" : "pt-6"} space-y-6`}>
        <div className="flex items-center gap-2.5">
          <Database className="w-4 h-4 text-primary" />
          <h3 className="text-sm font-semibold uppercase tracking-wider text-foreground">{translate("system:dataManagement")}</h3>
        </div>
        <div className="space-y-6">
          {message && (
            <div className={`px-4 py-3 flex items-start gap-3 border-l-2 ${
              message.type === 'success'
                ? 'border-emerald-500/60 bg-emerald-500/5'
                : 'border-rose-500/60 bg-rose-500/5'
            }`}>
              {message.type === 'success' ? (
                <CheckCircle2 className="h-4 w-4 text-emerald-700 dark:text-emerald-400 mt-0.5 shrink-0" />
              ) : (
                <AlertCircle className="h-4 w-4 text-rose-700 dark:text-rose-400 mt-0.5 shrink-0" />
              )}
              <p className={`text-sm font-mono ${message.type === 'success' ? 'text-emerald-700 dark:text-emerald-300/90' : 'text-rose-700 dark:text-rose-300/90'}`}>
                {message.text}
              </p>
            </div>
          )}

          <div className="grid gap-6 md:grid-cols-3 md:gap-0 md:divide-x md:divide-border/60">
            <div className="flex flex-col gap-3 md:px-6 md:first:pl-0 md:last:pr-0">
              <h4 className="text-sm font-semibold uppercase text-foreground flex items-center gap-2">
                <Download className="h-4 w-4 text-sky-700 dark:text-sky-400" />
                {translate("system:exportData")}
              </h4>
              <p className="text-xs text-muted-foreground">{translate("system:databaseBackupScope")}</p>
              <Button
                variant="outline"
                onClick={handleExport}
                disabled={loading}
                className="w-full cyber-btn-outline h-10 mt-auto"
              >
                <Download className="mr-2 h-4 w-4" />
                {translate("system:exportData")}
              </Button>
            </div>

            <div className="flex flex-col gap-3 md:px-6 md:first:pl-0 md:last:pr-0">
              <h4 className="text-sm font-semibold uppercase text-foreground flex items-center gap-2">
                <Upload className="h-4 w-4 text-emerald-700 dark:text-emerald-400" />
                {translate("system:importData")}
              </h4>
              <p className="text-xs text-muted-foreground">{translate("system:restoreDataFromAJsonFileUpTo50")}</p>
              <Button
                variant="outline"
                onClick={() => document.getElementById('import-file')?.click()}
                disabled={loading}
                className="w-full cyber-btn-outline h-10 mt-auto"
              >
                <Upload className="mr-2 h-4 w-4" />
                {translate("system:importData")}
              </Button>
              <input
                id="import-file"
                type="file"
                accept=".json"
                onChange={handleImport}
                className="hidden"
              />
            </div>

            <div className="flex flex-col gap-3 md:px-6 md:first:pl-0 md:last:pr-0">
              <h4 className="text-sm font-semibold uppercase text-rose-700 dark:text-rose-400 flex items-center gap-2">
                <Trash2 className="h-4 w-4" />
                {translate("system:clearData")}
              </h4>
              <p className="text-xs text-muted-foreground">{translate("system:permanentlyDeleteAllData")}</p>
              <Button
                variant="outline"
                onClick={handleClear}
                disabled={loading}
                className="w-full bg-rose-500/20 hover:bg-rose-500/30 text-rose-700 dark:text-rose-400 border border-rose-500/30 h-10 mt-auto"
              >
                <Trash2 className="mr-2 h-4 w-4" />
                {translate("system:clearData")}
              </Button>
            </div>
          </div>

          <div className="pt-4 border-t border-border/60 flex items-start gap-2.5 text-sm text-muted-foreground">
            <Info className="h-4 w-4 text-sky-700 dark:text-sky-400 mt-0.5 shrink-0" />
            <p>
              <strong className="uppercase text-sky-700 dark:text-sky-400">{translate("system:tip")}</strong>
              {translate("system:dataIsStoredInPostgresqlAndSyncsAcrossUsers")}
            </p>
          </div>
        </div>
      </section>

      {/* Data Retention (Admin only) */}
      {isAdmin && (
        <section className="pt-6 space-y-5">
          <div className="space-y-1">
            <div className="flex items-center gap-2.5">
              <Clock className="w-4 h-4 text-amber-700 dark:text-amber-400" />
              <h3 className="text-sm font-semibold uppercase tracking-wider text-foreground">
                {translate("system:dataRetentionTitle")}
              </h3>
            </div>
            <p className="text-xs text-muted-foreground">
              {translate("system:dataRetentionDescription")}
            </p>
          </div>

          <div className="grid grid-cols-1 gap-4 sm:grid-cols-3">
            <div className="space-y-1.5">
              <Label htmlFor="retention-task-days" className="text-xs font-medium text-muted-foreground">
                {translate("system:retentionTaskDays")}
              </Label>
              <Input
                id="retention-task-days"
                type="number"
                min={7}
                max={3650}
                step={1}
                value={taskDays}
                onChange={(e) => handleRetentionInputChange(setTaskDays)(e.target.value)}
                placeholder={translate("system:retentionLeaveBlankToSkip")}
                className="cyber-input font-mono tabular-nums"
              />
              <p className="text-xs text-muted-foreground">{translate("system:retentionTaskDaysHelp")}</p>
            </div>
            <div className="space-y-1.5">
              <Label htmlFor="retention-recycle-days" className="text-xs font-medium text-muted-foreground">
                {translate("system:retentionRecycleBinDays")}
              </Label>
              <Input
                id="retention-recycle-days"
                type="number"
                min={1}
                max={3650}
                step={1}
                value={recycleBinDays}
                onChange={(e) => handleRetentionInputChange(setRecycleBinDays)(e.target.value)}
                placeholder={translate("system:retentionLeaveBlankToSkip")}
                className="cyber-input font-mono tabular-nums"
              />
              <p className="text-xs text-muted-foreground">{translate("system:retentionRecycleBinDaysHelp")}</p>
            </div>
            <div className="space-y-1.5">
              <Label htmlFor="retention-audit-days" className="text-xs font-medium text-muted-foreground">
                {translate("system:retentionAuditLogDays")}
              </Label>
              <Input
                id="retention-audit-days"
                type="number"
                min={7}
                max={3650}
                step={1}
                value={auditLogDays}
                onChange={(e) => handleRetentionInputChange(setAuditLogDays)(e.target.value)}
                placeholder={translate("system:retentionLeaveBlankToSkip")}
                className="cyber-input font-mono tabular-nums"
              />
              <p className="text-xs text-muted-foreground">{translate("system:retentionAuditLogDaysHelp")}</p>
            </div>
          </div>

          {retentionError && (
            <p role="alert" className="text-xs text-destructive">
              {retentionError}
            </p>
          )}

          <div className="flex flex-wrap items-center gap-3">
            <Button
              type="button"
              variant="outline"
              onClick={handlePreviewRetention}
              disabled={retentionBusy !== null}
              className="cyber-btn-outline h-9"
            >
              <Eye className="mr-2 h-4 w-4" />
              {retentionBusy === "preview"
                ? translate("system:retentionPreviewing")
                : translate("system:retentionPreview")}
            </Button>
            <Button
              type="button"
              variant="outline"
              onClick={handleOpenRetentionConfirm}
              disabled={retentionBusy !== null}
              className="h-9 border border-rose-500/30 bg-rose-500/15 text-rose-700 hover:bg-rose-500/25 dark:text-rose-400"
            >
              <Trash2 className="mr-2 h-4 w-4" />
              {retentionBusy === "execute"
                ? translate("system:retentionRunning")
                : translate("system:retentionRun")}
            </Button>
          </div>

          {retentionPreview && (
            <div className="space-y-3 border-b border-t border-border/60 py-4">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <span className="text-xs font-semibold uppercase tracking-wider text-muted-foreground">
                  {translate("system:retentionPreviewHeading")}
                </span>
                <span className="font-mono text-sm font-semibold tabular-nums text-foreground">
                  {translate("system:retentionTotalCandidates")}: {retentionPreview.total.toLocaleString()}
                </span>
              </div>
              {retentionPreview.total === 0 ? (
                <p className="text-xs text-muted-foreground">{translate("system:retentionNothingToClean")}</p>
              ) : (
                <div className="grid grid-cols-2 gap-y-4 sm:grid-cols-4 sm:gap-y-0 sm:divide-x sm:divide-border/60">
                  {[
                    { label: translate("system:retentionAuditTasks"), count: retentionPreview.audit_tasks },
                    { label: translate("system:retentionAgentTasks"), count: retentionPreview.agent_tasks },
                    { label: translate("system:retentionRecycleBinProjects"), count: retentionPreview.recycle_bin_projects },
                    { label: translate("system:retentionAuditLogs"), count: retentionPreview.audit_logs },
                  ].map((entry) => (
                    <div key={entry.label} className="pr-4 sm:px-5 sm:first:pl-0 sm:last:pr-0">
                      <p className="text-xs text-muted-foreground">{entry.label}</p>
                      <p className="font-mono text-xl font-semibold tabular-nums text-foreground">
                        {entry.count.toLocaleString()}
                      </p>
                    </div>
                  ))}
                </div>
              )}
            </div>
          )}

          {retentionResult && (
            <div
              className={`flex items-start gap-3 border-l-2 px-4 py-3 ${
                retentionResult.type === 'success'
                  ? 'border-emerald-500/60 bg-emerald-500/5'
                  : 'border-rose-500/60 bg-rose-500/5'
              }`}
            >
              {retentionResult.type === 'success' ? (
                <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0 text-emerald-700 dark:text-emerald-400" />
              ) : (
                <AlertCircle className="mt-0.5 h-4 w-4 shrink-0 text-rose-700 dark:text-rose-400" />
              )}
              <p
                className={`font-mono text-sm ${
                  retentionResult.type === 'success'
                    ? 'text-emerald-700 dark:text-emerald-300/90'
                    : 'text-rose-700 dark:text-rose-300/90'
                }`}
              >
                {retentionResult.text}
              </p>
            </div>
          )}
        </section>
      )}

      <AlertDialog open={retentionConfirmOpen} onOpenChange={setRetentionConfirmOpen}>
        <AlertDialogContent className="cyber-dialog motion-reduce:animate-none">
          <AlertDialogHeader>
            <AlertDialogTitle>{translate("system:retentionConfirmTitle")}</AlertDialogTitle>
            <AlertDialogDescription>
              {translate("system:retentionConfirmDescription")}
              {retentionPreview ? ` (${translate("system:retentionTotalCandidates")}: ${retentionPreview.total.toLocaleString()})` : ""}
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel className="cyber-btn-outline" disabled={retentionBusy === "execute"}>
              {translate("common:cancel")}
            </AlertDialogCancel>
            <AlertDialogAction
              disabled={retentionBusy === "execute"}
              onClick={(e) => {
                e.preventDefault();
                void handleExecuteRetention();
              }}
              className="border border-rose-500/40 bg-rose-500/15 font-semibold text-rose-700 hover:bg-rose-500/25 dark:border-rose-500/30 dark:text-rose-400"
            >
              {retentionBusy === "execute"
                ? translate("system:retentionRunning")
                : translate("system:retentionConfirmAction")}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </div>
  );
}
