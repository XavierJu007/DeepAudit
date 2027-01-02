import { uiLocale } from "@/i18n";

/** Format a duration in milliseconds into a compact human-readable label. */
export function formatDurationMs(durationMs: number): string {
  if (durationMs >= 60_000) {
    const minutes = Math.floor(durationMs / 60_000);
    const seconds = Math.round((durationMs % 60_000) / 1000);
    return `${minutes}m ${seconds}s`;
  }
  if (durationMs >= 1000) return `${(durationMs / 1000).toFixed(1)}s`;
  return `${durationMs}ms`;
}

/** Format an ISO timestamp using the active UI locale. */
export function formatTaskDate(dateString: string): string {
  return new Date(dateString).toLocaleDateString(uiLocale(), {
    year: "numeric",
    month: "short",
    day: "numeric",
    hour: "2-digit",
    minute: "2-digit",
  });
}

/** Parse a JSON-encoded string array, returning an empty array on malformed input. */
export function parseStringListJson(raw?: string | null): string[] {
  if (!raw) return [];
  try {
    const parsed: unknown = JSON.parse(raw);
    if (Array.isArray(parsed)) {
      return parsed.filter((item): item is string => typeof item === "string");
    }
  } catch {
    // Malformed task or project JSON metadata falls back to an empty list.
  }
  return [];
}

/** Pretty-print a JSON scan config string, or fall back to the raw text if invalid. */
export function formatScanConfigJson(raw: string): string {
  try {
    return JSON.stringify(JSON.parse(raw), null, 2);
  } catch {
    return raw;
  }
}
