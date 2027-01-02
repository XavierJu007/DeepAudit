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

export function formatPercent(ratio: number | null | undefined): string {
  if (typeof ratio !== "number" || !Number.isFinite(ratio)) return "—";
  const normalized = ratio <= 1 && ratio >= 0 ? ratio * 100 : ratio;
  return `${Math.max(0, Math.min(100, normalized)).toFixed(1)}%`;
}

export function priorityTone(priority: string): string {
  switch ((priority || "").toUpperCase()) {
    case "P0":
      return "text-severity-critical";
    case "P1":
      return "text-severity-high";
    case "P2":
      return "text-severity-medium";
    default:
      return "text-muted-foreground";
  }
}
