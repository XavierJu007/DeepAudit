import type { ReactNode } from "react";
import { useTranslation } from "react-i18next";
import { cn } from "@/shared/utils/utils";
import { formatTitle } from "../../../utils";
import { statusLabels } from "../../../workbench";
import { Empty } from "../../WorkbenchUI";
import { formatDurationMs, priorityColor } from "../helpers";
import { resolveSliceTypeLabel, type SliceGroup } from "./huntingSelectors";

export interface SliceMatrixSectionProps {
  totalSlicesCount: number;
  sliceGroups: SliceGroup[];
  hasSkippedSlices: boolean;
  onSelectAgent?: (agentId: string) => void;
  children?: ReactNode;
}

/** Displays grouped audit slices and hosts optional skipped-slice expansion controls. */
export function SliceMatrixSection({
  totalSlicesCount,
  sliceGroups,
  hasSkippedSlices,
  onSelectAgent,
  children,
}: SliceMatrixSectionProps) {
  const { t: translate } = useTranslation();

  return (
    <section className="space-y-4">
      <div className="flex items-baseline justify-between gap-2">
        <h3 className="text-sm font-semibold text-foreground">
          {translate("agent:stageHuntingSliceMatrixTitle", {
            defaultValue: "审计切片矩阵",
          })}
        </h3>
        <span className="font-mono text-xs tabular-nums text-muted-foreground">
          {totalSlicesCount}
        </span>
      </div>

      {sliceGroups.length === 0 && !hasSkippedSlices ? (
        <Empty>
          {translate("agent:noAuditSlicesYet", { defaultValue: "尚无审计切片" })}
        </Empty>
      ) : (
        <div className="space-y-5">
          {sliceGroups.map((group) => (
            <div key={group.sliceType} className="space-y-1.5">
              <div className="flex flex-wrap items-baseline justify-between gap-2 border-b border-border/60 pb-1.5">
                <div className="flex items-baseline gap-2">
                  <h4 className="text-xs font-semibold text-foreground">
                    {resolveSliceTypeLabel(group.sliceType, translate)}
                  </h4>
                  <span className="font-mono text-[11px] text-muted-foreground">
                    {group.sliceType}
                  </span>
                </div>
                <div className="flex items-center gap-3 font-mono text-[11px] tabular-nums text-muted-foreground">
                  <span>
                    {group.completed}/{group.items.length}
                  </span>
                  {group.findingsTotal > 0 && (
                    <span className="text-severity-critical">
                      {group.findingsTotal}{" "}
                      {translate("agent:findings", { defaultValue: "发现" })}
                    </span>
                  )}
                </div>
              </div>

              <ul className="divide-y divide-border/40 text-xs">
                {group.items.map((slice) => {
                  const isRunningSlice =
                    slice.status === "running" || slice.status === "active";
                  const assignedAgentId = slice.assigned_agent_id;
                  return (
                    <li
                      key={slice.id}
                      className="flex flex-wrap items-center justify-between gap-x-4 gap-y-1 py-2.5 transition-colors hover:bg-surface-hover/40"
                    >
                      <div className="flex min-w-0 flex-1 items-baseline gap-2.5">
                        <span
                          className={cn(
                            "shrink-0 font-mono text-[11px] font-semibold",
                            priorityColor(slice.priority),
                          )}
                        >
                          {slice.priority}
                        </span>
                        <span className="min-w-0 truncate font-medium text-foreground">
                          {formatTitle(slice.title || slice.slice_key)}
                        </span>
                        {assignedAgentId && onSelectAgent && (
                          <button
                            type="button"
                            onClick={() => onSelectAgent(assignedAgentId)}
                            className="shrink-0 font-mono text-[11px] text-primary hover:underline"
                          >
                            {formatTitle(assignedAgentId)}
                          </button>
                        )}
                      </div>

                      <div className="flex shrink-0 flex-wrap items-center gap-3 font-mono text-[11px] tabular-nums text-muted-foreground">
                        <span>
                          {slice.target_files.length}{" "}
                          {translate("agent:files", {
                            defaultValue: "文件 /",
                          }).replace(/\s*\/\s*$/, "")}
                        </span>
                        {slice.findings_count > 0 && (
                          <span className="font-semibold text-severity-critical">
                            {slice.findings_count}{" "}
                            {translate("agent:findings", { defaultValue: "发现" })}
                          </span>
                        )}
                        <span
                          className={cn(
                            isRunningSlice && "text-success font-medium",
                          )}
                        >
                          {statusLabels[slice.status] ?? slice.status}
                        </span>
                        <span>{formatDurationMs(slice.duration_ms)}</span>
                      </div>
                    </li>
                  );
                })}
              </ul>
            </div>
          ))}

          {children}
        </div>
      )}
    </section>
  );
}
