export const DEFAULT_ENDPOINTS = {
  stream_ndjson: "/api/v1/stream",
  stream_grpc: "/shadowlens.v1.StreamService/LiveStream",
  mcp_http: "/api/v1/mcp",
};

export interface NornelleEndpointItem {
  key: string;
  labelKey: string;
  url: string;
}

export function resolveEndpointUrl(origin: string, path: string): string {
  if (/^https?:\/\//i.test(path)) return path;
  return `${origin}${path.startsWith("/") ? path : `/${path}`}`;
}

export function formatTimestamp(iso: string): string {
  const parsed = new Date(iso);
  if (Number.isNaN(parsed.getTime())) return iso;
  return parsed.toLocaleString();
}

export function formatLatencyMs(ms: number): string {
  return `${Number.isFinite(ms) ? ms.toFixed(1) : "0.0"} ms`;
}

export function formatHitRate(rate: number): string {
  return `${(Number.isFinite(rate) ? rate * 100 : 0).toFixed(1)}%`;
}

export function extractErrorMessage(error: unknown, fallback: string): string {
  if (error && typeof error === "object" && "response" in error) {
    const detail = (error as { response?: { data?: { detail?: unknown } } }).response?.data?.detail;
    if (typeof detail === "string" && detail.trim()) return detail;
  }
  if (error instanceof Error && error.message.trim()) return error.message;
  return fallback;
}

export function getCheckTone(status: string): { dot: string; text: string; labelKey: string } {
  const normalized = status.trim().toLowerCase();
  if (normalized === "pass" || normalized === "ok" || normalized === "ready") {
    return {
      dot: "bg-emerald-500",
      text: "text-emerald-700 dark:text-emerald-400",
      labelKey: "system:nornelleCheckPass",
    };
  }
  if (normalized === "warn" || normalized === "warning" || normalized === "degraded") {
    return {
      dot: "bg-amber-500",
      text: "text-amber-700 dark:text-amber-400",
      labelKey: "system:nornelleCheckWarn",
    };
  }
  return {
    dot: "bg-rose-500",
    text: "text-rose-700 dark:text-rose-400",
    labelKey: "system:nornelleCheckFail",
  };
}
