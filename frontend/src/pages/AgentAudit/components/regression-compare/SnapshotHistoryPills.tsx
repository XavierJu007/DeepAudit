import { GitBranch, History } from "lucide-react";
import { useTranslation } from "react-i18next";
import type { RegressionSnapshotSummary } from "@/shared/api/agentTasks";
import { cn } from "@/shared/utils/utils";
import { formatSnapshotTime, shortTaskId } from "./helpers";

export interface SnapshotHistoryPillsProps {
  snapshots: RegressionSnapshotSummary[];
  selectedBaselineId: string;
  onSelectBaseline: (baselineId: string) => void;
}

/** Render a horizontal strip of recent project regression snapshot quick-select pills. */
export function SnapshotHistoryPills({
  snapshots,
  selectedBaselineId,
  onSelectBaseline,
}: SnapshotHistoryPillsProps) {
  const { t: translate } = useTranslation();

  if (snapshots.length === 0) return null;

  return (
    <div className="space-y-1.5">
      <div className="flex items-center gap-1.5 text-[11px] font-medium text-muted-foreground">
        <History className="size-3.5" />
        <span>
          {translate("agent:compareSnapshotsTitle", { defaultValue: "Recent Snapshots" })}
        </span>
      </div>
      <div className="custom-scrollbar flex items-center gap-1.5 overflow-x-auto pb-1">
        {snapshots.slice(0, 8).map((snap) => {
          const isSelected = snap.base_task_id === selectedBaselineId;
          return (
            <button
              key={snap.id}
              type="button"
              onClick={() => onSelectBaseline(snap.base_task_id)}
              title={`${snap.base_task_id} · ${formatSnapshotTime(snap.created_at)}`}
              className={cn(
                "inline-flex shrink-0 items-center gap-2 rounded border px-2 py-1 font-mono text-[11px] transition-colors",
                isSelected
                  ? "border-primary/60 bg-primary/10 text-foreground"
                  : "border-border/60 bg-background/60 text-muted-foreground hover:border-border-strong hover:text-foreground",
              )}
            >
              <GitBranch className="size-3 text-primary" />
              <span>{shortTaskId(snap.base_task_id)}</span>
              <span className="text-[10px] tabular-nums opacity-85">
                {translate("agent:compareSnapshotMeta", {
                  newCount: snap.new_count,
                  fixedCount: snap.fixed_count,
                  reopenedCount: snap.reopened_count,
                  defaultValue: "+{{newCount}} / -{{fixedCount}} / {{reopenedCount}} reopened",
                })}
              </span>
            </button>
          );
        })}
      </div>
    </div>
  );
}
