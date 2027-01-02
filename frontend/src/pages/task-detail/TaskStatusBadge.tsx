import { useTranslation } from "react-i18next";

const TASK_STATUS_STYLES: Record<string, { dotClass: string; textClass: string; labelKey: string }> = {
  completed: {
    dotClass: "bg-emerald-500",
    textClass: "text-emerald-700 dark:text-emerald-400",
    labelKey: "common:complete",
  },
  partial: {
    dotClass: "bg-amber-500",
    textClass: "text-amber-700 dark:text-amber-400",
    labelKey: "common:partial",
  },
  running: {
    dotClass: "bg-sky-500 animate-pulse",
    textClass: "text-sky-700 dark:text-sky-400",
    labelKey: "common:running",
  },
  failed: {
    dotClass: "bg-rose-500",
    textClass: "text-rose-700 dark:text-rose-400",
    labelKey: "common:failed",
  },
  cancelled: {
    dotClass: "bg-muted-foreground/60",
    textClass: "text-muted-foreground",
    labelKey: "common:cancelled",
  },
};

/** Render the task lifecycle status pill with dot indicator. */
export function TaskStatusBadge({ status }: { status: string }) {
  const { t: translate } = useTranslation();
  const style = TASK_STATUS_STYLES[status] ?? {
    dotClass: "bg-muted-foreground/60",
    textClass: "text-muted-foreground",
    labelKey: "common:waiting",
  };

  return (
    <span className={`inline-flex items-center gap-1.5 text-xs font-medium ${style.textClass}`}>
      <span aria-hidden="true" className={`h-1.5 w-1.5 rounded-full ${style.dotClass}`} />
      {translate(style.labelKey)}
    </span>
  );
}

const GROUNDING_STYLES: Record<
  string,
  { dotClass: string; textClass: string; labelKey: string; defaultValue: string }
> = {
  grounded: {
    dotClass: "bg-emerald-500",
    textClass: "text-emerald-700 dark:text-emerald-300",
    labelKey: "audit:diskAnchored",
    defaultValue: "Disk Anchored",
  },
  reanchored: {
    dotClass: "bg-amber-500",
    textClass: "text-amber-700 dark:text-amber-300",
    labelKey: "audit:reanchored",
    defaultValue: "Re-anchored",
  },
  ungrounded: {
    dotClass: "bg-slate-400",
    textClass: "text-slate-600 dark:text-slate-300",
    labelKey: "audit:needsVerification",
    defaultValue: "Needs Verification",
  },
};

/** Render the disk-anchoring verification indicator when no code block is shown. */
export function AuditGroundingPill({ status }: { status?: string | null }) {
  const { t: translate } = useTranslation();
  const normalized = status?.toLowerCase();
  const style = normalized ? GROUNDING_STYLES[normalized] : undefined;
  if (!style) return null;

  return (
    <span className={`inline-flex items-center gap-1.5 text-xs font-medium ${style.textClass}`}>
      <span aria-hidden="true" className={`h-1.5 w-1.5 rounded-full ${style.dotClass}`} />
      {translate(style.labelKey, { defaultValue: style.defaultValue })}
    </span>
  );
}
