import { isAxiosError } from "axios";
import type { RoleCredentialSlot, RoleCredentialsMap } from "@/shared/api/agentTasks";

export type BlindReproMode = "managed_stack" | "external_staging";

export interface CredEntry {
  id: string;
  key: string;
  value: string;
}

export const ROLE_SLOTS: readonly RoleCredentialSlot[] = ["admin", "user_a", "user_b"];

export type RoleCredentialInputs = Record<
  RoleCredentialSlot,
  { username: string; password: string }
>;

export function emptyRoleCredentialInputs(): RoleCredentialInputs {
  return {
    admin: { username: "", password: "" },
    user_a: { username: "", password: "" },
    user_b: { username: "", password: "" },
  };
}

export function buildRoleCredentialsPayload(
  inputs: RoleCredentialInputs,
): { payload?: RoleCredentialsMap; incompleteRole?: RoleCredentialSlot } {
  const result: RoleCredentialsMap = {};
  for (const role of ROLE_SLOTS) {
    const username = inputs[role].username.trim();
    const password = inputs[role].password;
    if (!username && !password) continue;
    if (!username || !password) return { incompleteRole: role };
    result[role] = { username, password };
  }
  return Object.keys(result).length > 0 ? { payload: result } : {};
}

export function normalizeConfiguredRoles(raw: unknown): string[] {
  if (!Array.isArray(raw)) return [];
  const seen = new Set<string>();
  const out: string[] = [];
  for (const item of raw) {
    if (typeof item !== "string") continue;
    const trimmed = item.trim();
    if (!trimmed || seen.has(trimmed)) continue;
    seen.add(trimmed);
    out.push(trimmed);
  }
  return out;
}

export function isValidHttpUrl(raw: string): boolean {
  const trimmed = raw.trim();
  if (!trimmed || /\s/.test(trimmed)) return false;
  try {
    const parsed = new URL(trimmed);
    return (parsed.protocol === "http:" || parsed.protocol === "https:") && Boolean(parsed.hostname);
  } catch {
    return false;
  }
}

export function extractApiErrorDetail(error: unknown, fallback: string): string {
  if (isAxiosError(error)) {
    const detail = (error.response?.data as { detail?: unknown } | undefined)?.detail;
    if (typeof detail === "string" && detail.trim()) return detail.trim();
  }
  if (error instanceof Error && error.message.trim()) return error.message.trim();
  return fallback;
}

export function verdictText(
  verdict: string | undefined,
  translate: (key: string) => string,
): { label: string; toneClass: string; dotClass: string } {
  switch (verdict) {
    case "live_reproduced":
      return {
        label: translate("agent:blindReproVerdictLiveReproduced"),
        toneClass: "text-success",
        dotClass: "bg-success",
      };
    case "unreproducible_likely_fp":
      return {
        label: translate("agent:blindReproVerdictUnreproducible"),
        toneClass: "text-severity-critical",
        dotClass: "bg-severity-critical",
      };
    case "report_incomplete":
      return {
        label: translate("agent:blindReproVerdictReportIncomplete"),
        toneClass: "text-warning",
        dotClass: "bg-warning",
      };
    case "env_error":
      return {
        label: translate("agent:blindReproVerdictEnvError"),
        toneClass: "text-severity-critical",
        dotClass: "bg-severity-critical",
      };
    default:
      return {
        label: translate("agent:blindReproVerdictSkipped"),
        toneClass: "text-muted-foreground",
        dotClass: "bg-muted-foreground/60",
      };
  }
}

export function statusTone(
  statusCode: number | undefined,
  error: string | null | undefined,
): string {
  if (error || !statusCode) return "text-severity-critical";
  if (statusCode >= 200 && statusCode < 300) return "text-success";
  if (statusCode >= 300 && statusCode < 400) return "text-primary";
  if (statusCode >= 400 && statusCode < 500) return "text-warning";
  return "text-severity-critical";
}

export function formatCompactRecord(rec: Record<string, unknown> | undefined): string {
  if (!rec || typeof rec !== "object") return "";
  const entries = Object.entries(rec).filter(([, v]) => v !== undefined && v !== null && v !== "");
  if (entries.length === 0) return "";
  return entries
    .map(([k, v]) => `${k}: ${typeof v === "object" ? JSON.stringify(v) : String(v)}`)
    .join("\n");
}

export function formatRequestBody(body: unknown): string {
  if (body === undefined || body === null || body === "") return "";
  return typeof body === "string" ? body : JSON.stringify(body, null, 2);
}
