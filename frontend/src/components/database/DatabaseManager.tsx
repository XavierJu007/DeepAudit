/**
 * Database Manager Component
 * Cyberpunk Terminal Aesthetic
 */

import { useTranslation } from "react-i18next";
import { useState, useEffect } from 'react';
import { Button } from '@/components/ui/button';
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
  Info
} from 'lucide-react';
import { api } from '@/shared/api/database';
import { toast } from 'sonner';

export function DatabaseManager() {
  const { t: translate } = useTranslation();
  const [loading, setLoading] = useState(false);
  const [healthLoading, setHealthLoading] = useState(false);
  const [statsLoading, setStatsLoading] = useState(false);
  const [message, setMessage] = useState<{ type: 'success' | 'error'; text: string } | null>(null);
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
      <section className="pt-6 space-y-6">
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
    </div>
  );
}
