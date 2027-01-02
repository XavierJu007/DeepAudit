export function asPlainRecord(value: unknown): Record<string, unknown> | null {
  return value && typeof value === "object" && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : null;
}

export function asNonEmptyString(value: unknown): string | null {
  return typeof value === "string" && value.trim().length > 0 ? value.trim() : null;
}

export function stringifyProbeValue(value: unknown): string | null {
  if (typeof value === "string") return value.trim() || null;
  if (typeof value === "number" || typeof value === "boolean") return String(value);
  return null;
}

export function formatImageDigestShort(rawDigest: string): string {
  const trimmed = rawDigest.trim();
  if (!trimmed) return "";
  const atIdx = trimmed.lastIndexOf("@");
  const digestPart = atIdx >= 0 ? trimmed.slice(atIdx + 1) : trimmed;
  const colonIdx = digestPart.indexOf(":");
  if (colonIdx > 0) {
    return `@${digestPart.slice(0, colonIdx)}:${digestPart.slice(colonIdx + 1, colonIdx + 13)}`;
  }
  return `@${digestPart.slice(0, 12)}`;
}
