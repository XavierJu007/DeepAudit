/**
 * Database Manager Component
 * Cyberpunk Terminal Aesthetic
 */

import { useAuth } from "@/shared/context/AuthContext";
import { DatabaseHealthSection } from "./database-manager/DatabaseHealthSection";
import { DatabaseOperationsSection } from "./database-manager/DatabaseOperationsSection";
import { DatabaseStatsSection } from "./database-manager/DatabaseStatsSection";
import { DataRetentionSection } from "./database-manager/DataRetentionSection";
import { useDatabaseManager } from "./database-manager/useDatabaseManager";

export function DatabaseManager() {
  const { isAdmin } = useAuth();
  const {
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
  } = useDatabaseManager();

  return (
    <div className="divide-y divide-border/60">
      <DatabaseHealthSection
        health={health}
        healthLoading={healthLoading}
        onRefresh={() => void loadHealth()}
      />

      <DatabaseStatsSection
        stats={stats}
        statsLoading={statsLoading}
        onRefresh={() => void loadStats()}
      />

      <DatabaseOperationsSection
        isAdmin={isAdmin}
        loading={loading}
        message={message}
        onExport={() => void handleExport()}
        onImport={(event) => void handleImport(event)}
        onClear={() => void handleClear()}
      />

      <DataRetentionSection
        isAdmin={isAdmin}
        taskDays={taskDays}
        recycleBinDays={recycleBinDays}
        auditLogDays={auditLogDays}
        retentionError={retentionError}
        retentionPreview={retentionPreview}
        retentionBusy={retentionBusy}
        retentionConfirmOpen={retentionConfirmOpen}
        retentionResult={retentionResult}
        onTaskDaysChange={handleTaskDaysChange}
        onRecycleBinDaysChange={handleRecycleBinDaysChange}
        onAuditLogDaysChange={handleAuditLogDaysChange}
        onPreview={() => void handlePreviewRetention()}
        onOpenConfirm={handleOpenRetentionConfirm}
        onConfirmOpenChange={setRetentionConfirmOpen}
        onExecute={() => void handleExecuteRetention()}
      />
    </div>
  );
}
