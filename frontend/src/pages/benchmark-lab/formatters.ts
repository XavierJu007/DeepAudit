import axios from "axios";

export const PREFERRED_LANG_ORDER = ["go", "java", "php", "python", "typescript"];

export function sortLanguagesByPreference<T>(
  perLanguage: Record<string, T> | null | undefined,
): Array<[string, T]> {
  if (!perLanguage) return [];
  return Object.entries(perLanguage).sort(([a], [b]) => {
    const ia = PREFERRED_LANG_ORDER.indexOf(a.toLowerCase());
    const ib = PREFERRED_LANG_ORDER.indexOf(b.toLowerCase());
    if (ia !== -1 && ib !== -1) return ia - ib;
    if (ia !== -1) return -1;
    if (ib !== -1) return 1;
    return a.localeCompare(b);
  });
}

export function formatPct(value: number | null | undefined): string {
  if (typeof value !== "number" || !Number.isFinite(value)) return "—";
  const pct = value <= 1 && value >= 0 ? value * 100 : value;
  return `${Math.max(0, Math.min(100, pct)).toFixed(1)}%`;
}

export function formatDeltaPct(delta: number | null | undefined): string {
  if (typeof delta !== "number" || !Number.isFinite(delta)) return "—";
  const pct = delta * 100;
  return `${pct > 0 ? "+" : ""}${pct.toFixed(1)}%`;
}

export function deltaToneClass(delta: number | null | undefined): string {
  if (typeof delta !== "number" || !Number.isFinite(delta) || delta === 0) {
    return "text-muted-foreground";
  }
  return delta > 0 ? "text-success" : "text-severity-critical";
}

export function ratioToWidth(value: number | null | undefined): number {
  if (typeof value !== "number" || !Number.isFinite(value)) return 0;
  const pct = value <= 1 && value >= 0 ? value * 100 : value;
  return Math.max(0, Math.min(100, Math.round(pct)));
}

export function formatCompactTokens(value: number | null | undefined): string {
  if (typeof value !== "number" || !Number.isFinite(value) || value < 0) return "—";
  if (value >= 1_000_000) return `${(value / 1_000_000).toFixed(2)}M`;
  if (value >= 10_000) return `${(value / 1_000).toFixed(1)}k`;
  return Math.round(value).toLocaleString();
}

export function formatDurationMs(ms: number | null | undefined): string {
  if (typeof ms !== "number" || !Number.isFinite(ms) || ms < 0) return "—";
  if (ms < 1000) return `${Math.round(ms)}ms`;
  const sec = ms / 1000;
  if (sec < 60) return `${sec.toFixed(1)}s`;
  const totalSec = Math.floor(sec);
  const min = Math.floor(totalSec / 60);
  return `${min}m ${totalSec % 60}s`;
}

export function formatTimestamp(iso: string | null | undefined): string {
  if (!iso) return "—";
  const parsed = new Date(iso);
  if (Number.isNaN(parsed.getTime())) return iso;
  return parsed.toLocaleString();
}

export function displayLanguageName(lang: string): string {
  const norm = lang.trim().toLowerCase();
  switch (norm) {
    case "go":
      return "Go";
    case "java":
      return "Java";
    case "php":
      return "PHP";
    case "python":
      return "Python";
    case "typescript":
    case "ts":
    case "node":
      return "TypeScript";
    default:
      return lang;
  }
}

export function extractApiError(error: unknown, fallback: string): string {
  if (axios.isAxiosError(error)) {
    const detail = error.response?.data?.detail;
    if (typeof detail === "string" && detail.trim()) return detail.trim();
  }
  if (error instanceof Error && error.message.trim()) return error.message.trim();
  return fallback;
}
