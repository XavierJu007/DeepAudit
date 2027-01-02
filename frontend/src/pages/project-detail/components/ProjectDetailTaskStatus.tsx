import type { ReactNode } from "react";
import type { TFunction } from "i18next";
import { Activity, AlertTriangle, CheckCircle, Clock, XCircle } from "lucide-react";

const STATUS_BADGE_MAP: Record<string, { text: string; dot: string; labelKey: string }> = {
  completed: {
    text: "text-emerald-700 dark:text-emerald-400",
    dot: "bg-emerald-500",
    labelKey: "common:complete",
  },
  partial: {
    text: "text-amber-700 dark:text-amber-400",
    dot: "bg-amber-500",
    labelKey: "common:partial",
  },
  running: {
    text: "text-sky-700 dark:text-sky-400",
    dot: "bg-sky-500",
    labelKey: "common:running",
  },
  failed: {
    text: "text-rose-700 dark:text-rose-400",
    dot: "bg-rose-500",
    labelKey: "common:failed",
  },
  cancelled: {
    text: "text-muted-foreground",
    dot: "bg-muted-foreground/60",
    labelKey: "common:cancelled",
  },
};

const DEFAULT_STATUS_BADGE = {
  text: "text-muted-foreground",
  dot: "bg-muted-foreground/60",
  labelKey: "common:waiting",
};

export function renderTaskStatusBadge(status: string, translate: TFunction): ReactNode {
  const config = STATUS_BADGE_MAP[status] ?? DEFAULT_STATUS_BADGE;
  return (
    <span className={`inline-flex items-center gap-1.5 text-xs font-medium whitespace-nowrap ${config.text}`}>
      <span aria-hidden="true" className={`h-1.5 w-1.5 shrink-0 rounded-full ${config.dot}`} />
      {translate(config.labelKey)}
    </span>
  );
}

export function renderTaskStatusIcon(status: string): ReactNode {
  switch (status) {
    case "completed":
      return <CheckCircle className="w-4 h-4 text-emerald-700 dark:text-emerald-400" />;
    case "partial":
      return <AlertTriangle className="w-4 h-4 text-amber-600 dark:text-amber-400" />;
    case "running":
      return <Activity className="w-4 h-4 text-sky-700 dark:text-sky-400" />;
    case "failed":
      return <AlertTriangle className="w-4 h-4 text-rose-600 dark:text-rose-400" />;
    case "cancelled":
      return <XCircle className="w-4 h-4 text-muted-foreground" />;
    default:
      return <Clock className="w-4 h-4 text-muted-foreground" />;
  }
}
