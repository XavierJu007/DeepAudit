import { AlertTriangle, ChevronDown } from "lucide-react";
import { useState } from "react";
import { useTranslation } from "react-i18next";
import type { AgentTask, AgentTreeNode } from "@/shared/api/agentTasks";
import { formatTitle } from "../utils";
import { extractInterruptionReasons, statusLabels } from "../workbench";
import { formatRoleLabel, LEGACY_PARTIAL_MSG } from "./helpers";

interface InterruptionAlertBannerProps {
  task: AgentTask;
  treeNodes: AgentTreeNode[];
  onSelectAgent: (agentId: string) => void;
}

export function InterruptionAlertBanner({
  task,
  treeNodes,
  onSelectAgent,
}: InterruptionAlertBannerProps) {
  const { t: translate } = useTranslation();
  const [showInterruptDetails, setShowInterruptDetails] = useState(false);

  const interruptionReasons = extractInterruptionReasons(task, treeNodes);
  const isLegacyPartial = task.error_message === LEGACY_PARTIAL_MSG;
  const primaryReason = interruptionReasons[0];
  const displayErrorMessage =
    isLegacyPartial && primaryReason
      ? `${task.error_message} ${translate("agent:interruptionReasonInline", {
          reason: primaryReason.agent_name
            ? `[${formatTitle(primaryReason.agent_name)}] ${primaryReason.reason}`
            : primaryReason.reason,
        })}`
      : task.error_message;

  if (!displayErrorMessage) return null;

  return (
    <div
      role="alert"
      className="shrink-0 border-b border-destructive/30 bg-destructive/5 px-4 py-1.5 text-xs text-destructive"
    >
      <div className="flex flex-wrap items-center gap-2">
        <AlertTriangle className="size-3.5 shrink-0" />
        <span className="max-h-20 min-w-0 flex-1 overflow-auto break-words">
          {displayErrorMessage}
        </span>
        {interruptionReasons.length > 0 && (
          <button
            type="button"
            aria-expanded={showInterruptDetails}
            onClick={() => setShowInterruptDetails((prev) => !prev)}
            className="inline-flex shrink-0 items-center gap-1 rounded border border-destructive/35 px-2 py-0.5 text-[11px] font-medium text-destructive transition-colors hover:bg-destructive/10"
          >
            <span>
              {showInterruptDetails
                ? translate("agent:hideInterruptionDetails")
                : translate("agent:interruptionDetails", {
                    count: interruptionReasons.length,
                  })}
            </span>
            <ChevronDown
              className={`size-3 transition-transform ${showInterruptDetails ? "rotate-180" : ""}`}
            />
          </button>
        )}
      </div>
      {showInterruptDetails && interruptionReasons.length > 0 && (
        <ul className="mt-2 space-y-1.5 border-t border-destructive/20 pt-2">
          {interruptionReasons.map((item, idx) => {
            const agentId = item.agent_id;
            return (
              <li
                key={`${agentId ?? "warn"}-${idx}`}
                className="flex flex-wrap items-start gap-x-2 gap-y-1 text-[11px]"
              >
                <span className="font-mono font-semibold text-destructive">
                  {item.role
                    ? `[${formatRoleLabel(item.role)}${item.agent_name ? ` · ${formatTitle(item.agent_name)}` : ""}]`
                    : item.agent_name
                      ? `[${formatTitle(item.agent_name)}]`
                      : "•"}
                </span>
                {item.status && (
                  <span className="font-mono text-destructive/80">
                    {statusLabels[item.status] ?? item.status}
                  </span>
                )}
                <span className="min-w-0 flex-1 break-words text-foreground/90">
                  {item.reason}
                </span>
                {agentId && (
                  <button
                    type="button"
                    onClick={() => onSelectAgent(agentId)}
                    className="shrink-0 rounded border border-destructive/30 px-1.5 py-0.5 font-mono text-[10px] text-destructive hover:bg-destructive/10"
                  >
                    {translate("agent:inspectFailedAgent")}
                  </button>
                )}
              </li>
            );
          })}
        </ul>
      )}
    </div>
  );
}
