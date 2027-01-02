import type { DriftBaselineCandidate } from "./types";

export const HTTP_METHOD_PREFIX_RE = /^(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS|ANY)\s+(\S.*)$/i;

export const PROTECTED_GUARD_STATUSES = new Set([
  "explicit_authz",
  "authenticated_only",
  "router_inherited",
  "protected",
  "verified",
]);

export const UNPROTECTED_GUARD_STATUSES = new Set([
  "missing_guard",
  "unauthenticated",
  "public",
  "none",
  "unprotected",
  "open",
]);

export const SEVERITY_DOT_CLASS: Record<string, string> = {
  critical: "bg-severity-critical",
  high: "bg-severity-high",
  medium: "bg-severity-medium",
  low: "bg-severity-low",
  info: "bg-severity-info",
};

export const SEVERITY_TEXT_CLASS: Record<string, string> = {
  critical: "text-severity-critical",
  high: "text-severity-high",
  medium: "text-severity-medium",
  low: "text-severity-low",
  info: "text-severity-info",
};

export function asRecord(value: unknown): Record<string, unknown> | null {
  if (!value || typeof value !== "object" || Array.isArray(value)) return null;
  return value as Record<string, unknown>;
}

export function asStringArray(value: unknown): string[] {
  if (!Array.isArray(value)) return [];
  return value
    .filter((item): item is string => typeof item === "string" && item.trim().length > 0)
    .map((item) => item.trim());
}

export function asPositiveLine(value: unknown): number | null {
  return typeof value === "number" && Number.isFinite(value) && value > 0
    ? Math.floor(value)
    : null;
}

export function formatLoc(filePath?: string | null, line?: number | null): string {
  if (!filePath) return "";
  return line && line > 0 ? `${filePath}:${line}` : filePath;
}

export function formatShortTimestamp(raw?: string | null): string {
  if (!raw) return "";
  const parsed = Date.parse(raw);
  if (!Number.isFinite(parsed)) return "";
  const dt = new Date(parsed);
  const mm = String(dt.getMonth() + 1).padStart(2, "0");
  const dd = String(dt.getDate()).padStart(2, "0");
  const hh = String(dt.getHours()).padStart(2, "0");
  const min = String(dt.getMinutes()).padStart(2, "0");
  return `${mm}-${dd} ${hh}:${min}`;
}

export function candidateDisplayLabel(candidate: DriftBaselineCandidate): string {
  const base = (candidate.label || candidate.name || "").trim() || candidate.id.slice(0, 8);
  const ts = formatShortTimestamp(candidate.created_at ?? candidate.createdAt);
  return ts && !base.includes(ts) ? `${base} (${ts})` : base;
}
