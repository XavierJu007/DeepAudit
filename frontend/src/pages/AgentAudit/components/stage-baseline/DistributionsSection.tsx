import { useState } from "react";
import { useTranslation } from "react-i18next";
import { ChevronDown } from "lucide-react";
import { cn } from "@/shared/utils/utils";
import {
  DEFAULT_BAR_ROWS,
  type ScanBreakdownDangerousOp,
  type ScanBreakdownEntryDir,
} from "./helpers";

interface BarEntry {
  key: string;
  label: string;
  badge?: string;
  count: number;
  monoLabel?: boolean;
}

function DistributionBarColumn({
  title,
  total,
  emptyText,
  entries,
  barColorClass,
}: {
  title: string;
  total: number;
  emptyText: string;
  entries: BarEntry[];
  barColorClass: string;
}) {
  const { t: translate } = useTranslation();
  const [expanded, setExpanded] = useState(false);

  const visibleEntries = expanded ? entries : entries.slice(0, DEFAULT_BAR_ROWS);
  const hiddenCount = Math.max(0, entries.length - visibleEntries.length);
  const maxCount = entries[0]?.count || 1;

  return (
    <section className="space-y-3">
      <div className="flex items-baseline justify-between gap-2 border-b border-border/60 pb-2">
        <h3 className="text-sm font-semibold text-foreground">{title}</h3>
        <span className="font-mono text-xs tabular-nums text-muted-foreground">{total}</span>
      </div>

      {entries.length === 0 ? (
        <p className="py-4 text-xs text-muted-foreground">{emptyText}</p>
      ) : (
        <>
          <ul className="space-y-2.5">
            {visibleEntries.map((item) => {
              const pct = Math.max(3, Math.round((item.count / maxCount) * 100));
              return (
                <li key={item.key} className="space-y-1">
                  <div className="flex items-baseline justify-between gap-3 text-xs">
                    {item.badge ? (
                      <div className="flex min-w-0 items-baseline gap-2">
                        <span className="truncate font-medium text-foreground" title={item.label}>
                          {item.label}
                        </span>
                        <span className="shrink-0 font-mono text-[10px] text-muted-foreground">
                          {item.badge}
                        </span>
                      </div>
                    ) : (
                      <span
                        className={cn(
                          "min-w-0 truncate text-foreground",
                          item.monoLabel ? "font-mono" : "font-medium",
                        )}
                        title={item.label}
                      >
                        {item.label}
                      </span>
                    )}
                    <span className="shrink-0 font-mono tabular-nums text-foreground">
                      {item.count}
                    </span>
                  </div>
                  <div className="h-1 w-full overflow-hidden bg-border/40">
                    <div className={cn("h-full", barColorClass)} style={{ width: `${pct}%` }} />
                  </div>
                </li>
              );
            })}
          </ul>
          {(hiddenCount > 0 || (expanded && entries.length > DEFAULT_BAR_ROWS)) && (
            <button
              type="button"
              onClick={() => setExpanded((prev) => !prev)}
              className="inline-flex items-center gap-1 pt-1 text-xs font-medium text-muted-foreground transition-colors hover:text-foreground"
            >
              <span>
                {expanded
                  ? translate("agent:stageCollapseList", { defaultValue: "收起" })
                  : translate("agent:stageExpandRemaining", {
                      count: hiddenCount,
                      defaultValue: "展开其余 {{count}} 项",
                    })}
              </span>
              <ChevronDown
                className={cn("size-3.5 transition-transform", expanded && "rotate-180")}
              />
            </button>
          )}
        </>
      )}
    </section>
  );
}

export function DistributionsSection({
  dangerousOps,
  dangerousOpsTotal,
  entrypointDirs,
  entrypointsTotal,
}: {
  dangerousOps: ScanBreakdownDangerousOp[];
  dangerousOpsTotal: number;
  entrypointDirs: ScanBreakdownEntryDir[];
  entrypointsTotal: number;
}) {
  const { t: translate } = useTranslation();

  const opEntries: BarEntry[] = dangerousOps.map((item) => ({
    key: `${item.category}-${item.name}`,
    label: item.name,
    badge: item.category || undefined,
    count: item.count,
  }));

  const dirEntries: BarEntry[] = entrypointDirs.map((item) => ({
    key: item.dir,
    label: item.dir,
    count: item.count,
    monoLabel: true,
  }));

  return (
    <div className="grid grid-cols-1 gap-8 pt-1 lg:grid-cols-2">
      <DistributionBarColumn
        title={translate("agent:stageBaselineDangerousOpsDist", { defaultValue: "危险操作分布" })}
        total={dangerousOpsTotal}
        emptyText={translate("agent:stageBaselineNoDangerousOps", {
          defaultValue: "未检测到危险操作命中。",
        })}
        entries={opEntries}
        barColorClass="bg-severity-high/80"
      />
      <DistributionBarColumn
        title={translate("agent:stageBaselineEntryDirsDist", { defaultValue: "入口目录分布" })}
        total={entrypointsTotal}
        emptyText={translate("agent:stageBaselineNoEntryDirs", {
          defaultValue: "未提取到入口目录分布。",
        })}
        entries={dirEntries}
        barColorClass="bg-primary/75"
      />
    </div>
  );
}
