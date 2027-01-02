import { uiLocale } from "@/i18n";
import type { AuditDomain } from "@/shared/api/agentTasks";
import type { WebhookProvider } from "@/shared/api/automation";

export const CRON_PRESETS = {
  daily: "0 2 * * *",
  weekly: "0 3 * * 1",
  every6h: "0 */6 * * *",
} as const;

export type CronPresetValue = (typeof CRON_PRESETS)[keyof typeof CRON_PRESETS] | "custom";

export interface SelectOption {
  value: string;
  label: string;
}

export function extractErrorMessage(error: unknown, fallback: string): string {
  if (error && typeof error === "object" && "response" in error) {
    const detail = (error as { response?: { data?: { detail?: unknown } } }).response?.data?.detail;
    if (typeof detail === "string" && detail.trim()) return detail;
  }
  if (error instanceof Error && error.message.trim()) return error.message;
  return fallback;
}

export function formatTimestamp(value: string | null | undefined): string {
  if (!value) return "";
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return value;
  return date.toLocaleString(uiLocale(), {
    year: "numeric",
    month: "short",
    day: "numeric",
    hour: "2-digit",
    minute: "2-digit",
  });
}

export function isValidCronExpression(expr: string): boolean {
  const parts = expr.trim().split(/\s+/).filter(Boolean);
  return parts.length === 5;
}

export function statusDotClass(status: string | null | undefined, enabled: boolean): string {
  if (!enabled) return "bg-muted-foreground/45";
  const normalized = String(status || "").toLowerCase();
  if (normalized === "failed" || normalized === "error") return "bg-rose-500";
  if (normalized === "running" || normalized === "queued" || normalized === "pending") {
    return "bg-sky-500";
  }
  if (normalized === "completed" || normalized === "success" || normalized === "ok") {
    return "bg-emerald-500";
  }
  return "bg-emerald-500";
}

export function providerLabel(
  provider: WebhookProvider,
  translate: (key: string) => string,
): string {
  return provider === "gitlab"
    ? translate("projects:automationWebhookProviderGitlab")
    : translate("projects:automationWebhookProviderGithub");
}

export function formatAuditDomain(
  domain: AuditDomain | undefined,
  translate: (key: string) => string,
): string {
  switch (domain) {
    case "quality":
      return translate("projects:automationDomainQuality");
    case "performance":
      return translate("projects:automationDomainPerformance");
    case "all":
      return translate("projects:automationDomainAll");
    default:
      return translate("projects:automationDomainSecurity");
  }
}

export function buildDepthOptions(translate: (key: string) => string): SelectOption[] {
  return [
    { value: "quick", label: translate("projects:automationWebhookDepthQuick") },
    { value: "standard", label: translate("projects:automationWebhookDepthStandard") },
    { value: "deep", label: translate("projects:automationWebhookDepthDeep") },
  ];
}

export function buildDomainOptions(translate: (key: string) => string): SelectOption[] {
  return [
    { value: "security", label: translate("projects:automationDomainSecurity") },
    { value: "quality", label: translate("projects:automationDomainQuality") },
    { value: "performance", label: translate("projects:automationDomainPerformance") },
    { value: "all", label: translate("projects:automationDomainAll") },
  ];
}

export function buildProviderOptions(translate: (key: string) => string): SelectOption[] {
  return [
    { value: "github", label: translate("projects:automationWebhookProviderGithub") },
    { value: "gitlab", label: translate("projects:automationWebhookProviderGitlab") },
  ];
}

export function buildPresetOptions(translate: (key: string) => string): SelectOption[] {
  return [
    { value: CRON_PRESETS.daily, label: translate("projects:automationSchedulePresetDaily") },
    { value: CRON_PRESETS.weekly, label: translate("projects:automationSchedulePresetWeekly") },
    { value: CRON_PRESETS.every6h, label: translate("projects:automationSchedulePresetEvery6h") },
    { value: "custom", label: translate("projects:automationSchedulePresetCustom") },
  ];
}
