import { useTranslation } from "react-i18next";
import { statusLabels } from "../workbench";
/**
 * Status Badge Component
 * Theme-adaptive status indicator for AgentAudit tasks.
 */

import { memo } from "react";
import { CheckCircle2, XCircle, Clock, Loader2, Square, AlertCircle } from "lucide-react";

interface StatusBadgeProps {
  status: string;
  size?: "sm" | "default";
}

const STATUS_CONFIG: Record<string, {
  icon: React.ReactNode;
  iconSm: React.ReactNode;
  bg: string;
  text: string;
  label: string;
  animate?: boolean;
}> = {
  pending: {
    icon: <Clock className="w-3.5 h-3.5" />,
    iconSm: <Clock className="w-3 h-3" />,
    bg: "bg-surface-sunken border-border",
    text: "text-muted-foreground",
    label: "PENDING",
  },
  running: {
    icon: <Loader2 className="w-3.5 h-3.5 motion-safe:animate-spin" />,
    iconSm: <Loader2 className="w-3 h-3 motion-safe:animate-spin" />,
    bg: "bg-emerald-500/10 border-emerald-500/40",
    text: "text-emerald-700 dark:text-emerald-300",
    label: "RUNNING",
    animate: true,
  },
  completed: {
    icon: <CheckCircle2 className="w-3.5 h-3.5" />,
    iconSm: <CheckCircle2 className="w-3 h-3" />,
    bg: "bg-emerald-500/10 border-emerald-500/35",
    text: "text-emerald-700 dark:text-emerald-300",
    label: "COMPLETED",
  },
  partial: {
    icon: <AlertCircle className="w-3.5 h-3.5" />,
    iconSm: <AlertCircle className="w-3 h-3" />,
    bg: "bg-amber-500/10 border-amber-500/40",
    text: "text-amber-700 dark:text-amber-300",
    label: "PARTIAL",
  },
  failed: {
    icon: <XCircle className="w-3.5 h-3.5" />,
    iconSm: <XCircle className="w-3 h-3" />,
    bg: "bg-severity-critical/10 border-severity-critical/40",
    text: "text-severity-critical",
    label: "FAILED",
  },
  cancelled: {
    icon: <Square className="w-3.5 h-3.5" />,
    iconSm: <Square className="w-3 h-3" />,
    bg: "bg-severity-medium/10 border-severity-medium/40",
    text: "text-severity-medium",
    label: "CANCELLED",
  },
  error: {
    icon: <AlertCircle className="w-3.5 h-3.5" />,
    iconSm: <AlertCircle className="w-3 h-3" />,
    bg: "bg-severity-critical/10 border-severity-critical/40",
    text: "text-severity-critical",
    label: "ERROR",
  },
};

export const StatusBadge = memo(function StatusBadge({ status, size = "default" }: StatusBadgeProps) {
  const { t } = useTranslation();
  const label = statusLabels[status] ?? (status === "error" ? t("common:error") : status);
  const config = STATUS_CONFIG[status] || { ...STATUS_CONFIG.pending, label: status.toUpperCase() };
  const isSmall = size === "sm";

  return (
    <div
      title={label}
      aria-label={label}
      className={`
        inline-flex items-center gap-1.5 rounded border font-mono uppercase tracking-wider
        transition-colors duration-200
        ${config.bg}
        ${config.text}
        ${isSmall ? "shrink-0 px-1.5 py-0.5 text-[11px]" : "px-2.5 py-1.5 text-sm"}
      `}
    >
      {isSmall ? config.iconSm : config.icon}
      <span className="font-semibold">{config.label}</span>
    </div>
  );
});

export default StatusBadge;
