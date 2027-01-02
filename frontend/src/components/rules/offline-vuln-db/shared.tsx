import { useTranslation } from "react-i18next";
import { cn } from "@/shared/utils/utils";

export type SubTab = "patterns" | "cves" | "bundles";

export const SEVERITY_OPTIONS = ["critical", "high", "medium", "low"] as const;

export const SEVERITY_META: Record<string, { dot: string; text: string; key: string }> = {
  critical: { dot: "bg-rose-500", text: "text-rose-700 dark:text-rose-400", key: "rulesPrompts:vulnDbSeverityCritical" },
  high: { dot: "bg-orange-500", text: "text-orange-700 dark:text-orange-400", key: "rulesPrompts:vulnDbSeverityHigh" },
  medium: { dot: "bg-amber-500", text: "text-amber-700 dark:text-amber-400", key: "rulesPrompts:vulnDbSeverityMedium" },
  low: { dot: "bg-sky-500", text: "text-sky-700 dark:text-sky-400", key: "rulesPrompts:vulnDbSeverityLow" },
};

export function SeverityIndicator({ severity }: { severity: string }) {
  const { t: translate } = useTranslation();
  const normalized = severity.toLowerCase();
  const meta = SEVERITY_META[normalized] ?? SEVERITY_META.medium;
  return (
    <span className={cn("inline-flex items-center gap-1.5 whitespace-nowrap text-xs font-medium", meta.text)}>
      <span aria-hidden="true" className={cn("h-1.5 w-1.5 shrink-0 rounded-full", meta.dot)} />
      {translate(meta.key)}
    </span>
  );
}

export function isSafeHttpUrl(url: string): boolean {
  try {
    const parsed = new URL(url);
    return parsed.protocol === "https:" || parsed.protocol === "http:";
  } catch {
    return false;
  }
}
