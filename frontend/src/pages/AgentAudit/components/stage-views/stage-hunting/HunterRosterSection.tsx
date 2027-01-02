import { ArrowUpRight, ChevronDown } from "lucide-react";
import { useState } from "react";
import { useTranslation } from "react-i18next";
import type { AgentTreeNode, AuditSlice } from "@/shared/api/agentTasks";
import { cn } from "@/shared/utils/utils";
import { formatTitle } from "../../../utils";
import { statusLabels } from "../../../workbench";
import { formatDurationMs } from "../helpers";

export interface HunterRosterSectionProps {
  hunterNodes: AgentTreeNode[];
  slicesById: Map<string, AuditSlice>;
  onSelectAgent?: (agentId: string) => void;
}

const DEFAULT_VISIBLE_HUNTERS = 8;

/** Renders the active and recent hunter execution roster with expand/collapse toggle. */
export function HunterRosterSection({
  hunterNodes,
  slicesById,
  onSelectAgent,
}: HunterRosterSectionProps) {
  const { t: translate } = useTranslation();
  const [expandHunters, setExpandHunters] = useState(false);

  const visibleHunters = expandHunters
    ? hunterNodes
    : hunterNodes.slice(0, DEFAULT_VISIBLE_HUNTERS);
  const hiddenHuntersCount = Math.max(
    0,
    hunterNodes.length - visibleHunters.length,
  );

  return (
    <section className="space-y-2.5">
      <div className="flex items-baseline justify-between gap-2">
        <h3 className="text-sm font-semibold text-foreground">
          {translate("agent:stageHuntingHuntersTitle", {
            defaultValue: "狩猎员运行态",
          })}
        </h3>
        <span className="font-mono text-xs tabular-nums text-muted-foreground">
          {hunterNodes.length}
        </span>
      </div>

      {hunterNodes.length === 0 ? (
        <p className="border-y border-border/50 py-5 text-center text-xs text-muted-foreground">
          {translate("agent:stageHuntingNoHunters", {
            defaultValue: "暂无活跃或已完成的狩猎员记录。",
          })}
        </p>
      ) : (
        <>
          <ul className="divide-y divide-border/40 border-y border-border/60 text-xs">
            {visibleHunters.map((node) => {
              const running = node.status === "running";
              const failed =
                node.status === "failed" ||
                node.status === "timed_out" ||
                node.status === "max_iterations" ||
                node.status === "budget_exhausted";
              const linkedSlice = node.slice_id
                ? slicesById.get(node.slice_id)
                : undefined;
              const displayName = formatTitle(node.agent_name) || node.agent_id;

              return (
                <li
                  key={node.agent_id}
                  className="flex flex-wrap items-center justify-between gap-x-4 gap-y-1.5 py-2.5 transition-colors hover:bg-surface-hover/40"
                >
                  <div className="flex min-w-0 flex-1 items-center gap-2.5">
                    <span
                      aria-hidden="true"
                      className={cn(
                        "relative size-2 shrink-0 rounded-full",
                        running
                          ? "bg-success"
                          : node.status === "completed"
                            ? "bg-success/80"
                            : failed
                              ? "bg-severity-critical"
                              : "bg-muted-foreground/50",
                      )}
                    >
                      {running && (
                        <span className="absolute inset-0 rounded-full bg-success motion-safe:animate-ping" />
                      )}
                    </span>
                    {onSelectAgent ? (
                      <button
                        type="button"
                        onClick={() => onSelectAgent(node.agent_id)}
                        className="group inline-flex min-w-0 items-center gap-1 font-mono font-medium text-foreground hover:text-primary focus-visible:outline-none"
                      >
                        <span className="truncate">{displayName}</span>
                        <ArrowUpRight className="size-3 shrink-0 opacity-0 transition-opacity group-hover:opacity-100" />
                      </button>
                    ) : (
                      <span className="truncate font-mono font-medium text-foreground">
                        {displayName}
                      </span>
                    )}
                    {linkedSlice && (
                      <span className="hidden truncate text-muted-foreground sm:inline">
                        {formatTitle(linkedSlice.title || linkedSlice.slice_key)}
                      </span>
                    )}
                  </div>

                  <div className="flex shrink-0 flex-wrap items-center gap-3 font-mono text-[11px] tabular-nums text-muted-foreground">
                    <span>{statusLabels[node.status] ?? node.status}</span>
                    <span>
                      {translate("agent:rounds", {
                        value1: node.iterations ?? 0,
                        defaultValue: "{{value1}} 轮",
                      })}
                    </span>
                    <span>
                      {translate("agent:stageHuntingToolCalls", {
                        count: node.tool_calls ?? 0,
                        defaultValue: "{{count}} 次工具",
                      })}
                    </span>
                    {node.findings_count > 0 && (
                      <span className="font-semibold text-severity-critical">
                        {node.findings_count}{" "}
                        {translate("agent:findings", { defaultValue: "发现" })}
                      </span>
                    )}
                    <span>{formatDurationMs(node.duration_ms)}</span>
                  </div>
                </li>
              );
            })}
          </ul>

          {(hiddenHuntersCount > 0 ||
            (expandHunters && hunterNodes.length > DEFAULT_VISIBLE_HUNTERS)) && (
            <button
              type="button"
              onClick={() => setExpandHunters((prev) => !prev)}
              className="inline-flex items-center gap-1 text-xs font-medium text-muted-foreground transition-colors hover:text-foreground"
            >
              <span>
                {expandHunters
                  ? translate("agent:stageCollapseList", { defaultValue: "收起" })
                  : translate("agent:stageExpandRemaining", {
                      count: hiddenHuntersCount,
                      defaultValue: "展开其余 {{count}} 项",
                    })}
              </span>
              <ChevronDown
                className={cn(
                  "size-3.5 transition-transform",
                  expandHunters && "rotate-180",
                )}
              />
            </button>
          )}
        </>
      )}
    </section>
  );
}
