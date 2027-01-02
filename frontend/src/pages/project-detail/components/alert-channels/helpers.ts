import type { AuditDomain } from "@/shared/api/agentTasks";
import type {
  AlertChannel,
  AlertEvent,
  AlertProvider,
  AlertSeverity,
} from "@/shared/api/automation";

export interface AlertChannelFormState {
  editingId: string | null;
  name: string;
  provider: AlertProvider;
  url: string;
  secret: string;
  clearSecret: boolean;
  minSeverity: AlertSeverity;
  events: AlertEvent[];
  domains: AuditDomain[];
  onlyNew: boolean;
}

export interface SelectOption<T extends string = string> {
  value: T;
  label: string;
}

export const ALL_PROVIDERS: readonly AlertProvider[] = [
  "feishu",
  "dingtalk",
  "slack",
  "wecom",
  "generic",
];

export const ALL_EVENTS: readonly AlertEvent[] = [
  "audit_completed",
  "audit_failed",
  "new_critical_high",
  "pr_review_posted",
];

export const ALL_DOMAINS: readonly AuditDomain[] = [
  "all",
  "security",
  "quality",
  "performance",
];

export const SEVERITY_OPTIONS: readonly SelectOption<AlertSeverity>[] = [
  { value: "critical", label: "critical" },
  { value: "high", label: "high" },
  { value: "medium", label: "medium" },
  { value: "low", label: "low" },
  { value: "info", label: "info" },
];

const PROVIDER_KEY_MAP: Record<AlertProvider, string> = {
  feishu: "projects:automationAlertChannelProviderFeishu",
  dingtalk: "projects:automationAlertChannelProviderDingtalk",
  slack: "projects:automationAlertChannelProviderSlack",
  wecom: "projects:automationAlertChannelProviderWecom",
  generic: "projects:automationAlertChannelProviderGeneric",
};

const EVENT_KEY_MAP: Record<AlertEvent, string> = {
  audit_completed: "projects:automationAlertChannelEventCompleted",
  audit_failed: "projects:automationAlertChannelEventFailed",
  new_critical_high: "projects:automationAlertChannelEventCritHigh",
  pr_review_posted: "projects:automationAlertChannelEventPrReview",
};

const DOMAIN_KEY_MAP: Record<AuditDomain, string> = {
  all: "projects:automationDomainAll",
  security: "projects:automationDomainSecurity",
  quality: "projects:automationDomainQuality",
  performance: "projects:automationDomainPerformance",
};

/** Returns a fresh initial draft for creating an alert channel. */
export function createInitialAlertChannelFormState(): AlertChannelFormState {
  return {
    editingId: null,
    name: "",
    provider: "feishu",
    url: "",
    secret: "",
    clearSecret: false,
    minSeverity: "high",
    events: ["audit_completed"],
    domains: ["all"],
    onlyNew: false,
  };
}

/** Builds an edit draft from an existing alert channel without exposing masked secrets. */
export function formStateFromChannel(channel: AlertChannel): AlertChannelFormState {
  return {
    editingId: channel.id,
    name: channel.name,
    provider: channel.provider,
    url: "",
    secret: "",
    clearSecret: false,
    minSeverity: channel.min_severity,
    events: channel.events.length > 0 ? [...channel.events] : ["audit_completed"],
    domains: channel.domains.length > 0 ? [...channel.domains] : ["all"],
    onlyNew: channel.only_if_new_findings,
  };
}

/** Toggles an item in a non-empty multi-select array, preserving at least one item. */
export function toggleMultiSelection<T>(prev: readonly T[], item: T): T[] {
  if (prev.includes(item)) {
    return prev.length > 1 ? prev.filter((existing) => existing !== item) : [...prev];
  }
  return [...prev, item];
}

/** Extracts a readable error detail string from Axios-style errors or Error instances. */
export function extractAlertChannelError(error: unknown, fallback: string): string {
  if (error && typeof error === "object" && "response" in error) {
    const detail = (error as { response?: { data?: { detail?: unknown } } }).response?.data?.detail;
    if (typeof detail === "string" && detail.trim()) return detail;
  }
  if (error instanceof Error && error.message.trim()) return error.message;
  return fallback;
}

/** Formats the display label for an alert provider. */
export function providerLabel(
  provider: AlertProvider,
  translate: (key: string) => string,
): string {
  return translate(PROVIDER_KEY_MAP[provider] ?? PROVIDER_KEY_MAP.generic);
}

/** Formats the display label for an alert trigger event. */
export function eventLabel(event: AlertEvent, translate: (key: string) => string): string {
  return translate(EVENT_KEY_MAP[event]);
}

/** Formats the display label for an audit domain filter. */
export function domainLabel(domain: AuditDomain, translate: (key: string) => string): string {
  return translate(DOMAIN_KEY_MAP[domain] ?? DOMAIN_KEY_MAP.all);
}

/** Builds translated select options for alert channel providers. */
export function buildProviderOptions(
  translate: (key: string) => string,
): SelectOption<AlertProvider>[] {
  return ALL_PROVIDERS.map((provider) => ({
    value: provider,
    label: providerLabel(provider, translate),
  }));
}
