import type {
  CliToolStatus,
  DockerHealthStatus,
  OverallRuntimeStatus,
  SandboxProfileStatus,
} from "@/shared/api/systemHealth";

export type AnyStatus =
  | OverallRuntimeStatus
  | DockerHealthStatus
  | SandboxProfileStatus
  | CliToolStatus
  | "UNAVAILABLE";

export const STATUS_STYLES: Record<AnyStatus, { dot: string; text: string; labelKey: string }> = {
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

export const METRIC_GRID_CLASS =
  "grid grid-cols-2 gap-y-4 sm:grid-cols-4 sm:gap-y-0 sm:divide-x sm:divide-border/60";

export const METRIC_CELL_CLASS = "pr-4 sm:px-5 sm:first:pl-0 sm:last:pr-0";

export function isKnownStatus(status: string): status is AnyStatus {
  return Object.prototype.hasOwnProperty.call(STATUS_STYLES, status);
}

export function pickCount(primary?: number, fallback?: number): number | undefined {
  if (typeof primary === "number") return primary;
  if (typeof fallback === "number") return fallback;
  return undefined;
}

export function formatMb(bytes: number | null): string {
  if (bytes === null) return "—";
  return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
}

export function formatCacheSize(bytes: number | null): string {
  if (bytes === null) return "—";
  if (bytes < 1024 * 1024 * 0.1) {
    return `${(bytes / 1024).toFixed(1)} KB`;
  }
  return formatMb(bytes);
}

export function formatHitRate(rate: number): string {
  return `${(rate * 100).toFixed(1)}%`;
}

export function formatGb(bytes: number | null): string {
  if (bytes === null) return "—";
  return `${(bytes / (1024 * 1024 * 1024)).toFixed(1)} GB`;
}

export function formatTimestamp(iso: string): string {
  const parsed = new Date(iso);
  if (Number.isNaN(parsed.getTime())) return iso;
  return parsed.toLocaleString();
}

export function extractErrorMessage(error: unknown, fallback: string): string {
  if (error && typeof error === "object" && "response" in error) {
    const detail = (error as { response?: { data?: { detail?: unknown } } }).response?.data?.detail;
    if (typeof detail === "string" && detail.trim()) return detail;
  }
  if (error instanceof Error && error.message.trim()) return error.message;
  return fallback;
}
