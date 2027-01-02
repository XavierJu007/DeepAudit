import type { TFunction } from "i18next";
import type { api } from "@/shared/api/database";

export type DatabaseHealth = Awaited<ReturnType<typeof api.checkDatabaseHealth>>;
export type DatabaseStats = Awaited<ReturnType<typeof api.getDatabaseStats>>;

export interface DatabaseBannerMessage {
  type: "success" | "error";
  text: string;
}

export interface DatabaseMutationCounts {
  projects: number;
  tasks: number;
  issues: number;
  analyses: number;
  config: number;
}

export type RetentionBusyState = "preview" | "execute" | null;

export const MAX_IMPORT_FILE_SIZE_BYTES = 50 * 1024 * 1024;

export function parseRetentionField(
  raw: string,
  min: number,
  max: number,
): { valid: true; value: number | null } | { valid: false } {
  const trimmed = raw.trim();
  if (!trimmed) return { valid: true, value: null };
  if (!/^\d+$/.test(trimmed)) return { valid: false };
  const parsed = Number(trimmed);
  if (!Number.isSafeInteger(parsed) || parsed < min || parsed > max) return { valid: false };
  return { valid: true, value: parsed };
}

export function extractDatabaseErrorMessage(error: unknown, fallback: string): string {
  if (error && typeof error === "object") {
    const record = error as {
      response?: { data?: { detail?: unknown } };
      message?: unknown;
    };
    const detail = record.response?.data?.detail;
    if (typeof detail === "string" && detail.trim().length > 0) {
      return detail;
    }
    if (typeof record.message === "string" && record.message.trim().length > 0) {
      return record.message;
    }
  }
  return fallback;
}

export function formatDatabaseSummary(counts: DatabaseMutationCounts, translate: TFunction): string {
  return [
    counts.projects > 0 && translate("system:projects", { projects: counts.projects }),
    counts.tasks > 0 && translate("system:tasks", { tasks: counts.tasks }),
    counts.issues > 0 && translate("system:issues", { issues: counts.issues }),
    counts.analyses > 0 && translate("system:analyses", { analyses: counts.analyses }),
    counts.config > 0 && translate("system:userSettings"),
  ]
    .filter(Boolean)
    .join("、");
}

export function triggerJsonBackupDownload(exportData: {
  export_date: string;
  data: unknown;
}): void {
  const fullData = {
    version: "1.0.0",
    export_date: exportData.export_date,
    data: exportData.data,
  };
  const blob = new Blob([JSON.stringify(fullData, null, 2)], { type: "application/json" });
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement("a");
  anchor.href = url;
  anchor.download = `shadowlens-backup-${new Date().toISOString().split("T")[0]}.json`;
  document.body.appendChild(anchor);
  anchor.click();
  document.body.removeChild(anchor);
  URL.revokeObjectURL(url);
}
