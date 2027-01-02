import { useMemo } from "react";
import { useTranslation } from "react-i18next";
import type {
  AgentTask,
  AgentTreeNode,
  AuditBlackboardNote,
  AuditSlice,
} from "@/shared/api/agentTasks";
import { AttackPathGraph } from "../AttackPathGraph";
import { DomainHotspotsSection } from "./DomainHotspotsSection";
import { asCallChains, asObject, flattenTree } from "./helpers";
import { EnsembleSummarySection } from "./stage-hunting/EnsembleSummarySection";
import { HunterRosterSection } from "./stage-hunting/HunterRosterSection";
import {
  deriveHunterNodes,
  partitionAndGroupSlices,
} from "./stage-hunting/huntingSelectors";
import { SkippedSlicesSection } from "./stage-hunting/SkippedSlicesSection";
import { SliceMatrixSection } from "./stage-hunting/SliceMatrixSection";
import { useSliceExpansion } from "./stage-hunting/useSliceExpansion";

// ============ 1. StageHuntingView ============

export interface StageHuntingViewProps {
  task: AgentTask;
  slices: AuditSlice[] | null;
  treeNodes: AgentTreeNode[];
  notes: AuditBlackboardNote[] | null;
  onSelectAgent?: (agentId: string) => void;
  onSelectFinding?: (id: string) => void;
  onSlicesExpanded?: () => void;
}

export function StageHuntingView({
  task,
  slices,
  treeNodes,
  notes,
  onSelectAgent,
  onSlicesExpanded,
}: StageHuntingViewProps) {
  const { t: translate } = useTranslation();

  const slicesById = useMemo(
    () => new Map((slices ?? []).map((slice) => [slice.id, slice])),
    [slices],
  );

  const hunterNodes = useMemo(
    () => deriveHunterNodes(flattenTree(treeNodes)),
    [treeNodes],
  );

  const activeHunterCount = useMemo(
    () => hunterNodes.filter((n) => n.status === "running").length,
    [hunterNodes],
  );

  const callChains = useMemo(
    () => asCallChains(task.repo_stats?.call_chains),
    [task.repo_stats],
  );
  const compositionalSummaries = useMemo(
    () => asObject(task.repo_stats?.compositional_summaries) ?? undefined,
    [task.repo_stats],
  );

  const {
    sliceGroups,
    skippedScopeSlices,
    skippedBudgetSlices,
    allSkippedSlices,
  } = useMemo(() => partitionAndGroupSlices(slices), [slices]);

  const {
    selectedSliceIds,
    validSelectedIds,
    allSkippedSelected,
    expandingSlices,
    toggleSliceSelection,
    toggleSelectAllSkipped,
    handleExpandSelectedSlices,
  } = useSliceExpansion(task.id, allSkippedSlices, onSlicesExpanded);

  return (
    <div className="space-y-6">
      {/* Hairline summary strip */}
      <dl className="grid grid-cols-2 border-b border-border/50 pb-4 sm:grid-cols-4 sm:divide-x sm:divide-border/50">
        <div className="py-1 sm:pr-4">
          <dt className="text-[11px] text-muted-foreground">
            {translate("agent:stageHuntingSlicesCompleted", {
              defaultValue: "切片进度",
            })}
          </dt>
          <dd className="mt-1 font-mono text-lg font-semibold tabular-nums text-foreground">
            {task.slices_completed} / {task.slices_total}
          </dd>
        </div>
        <div className="py-1 sm:px-4">
          <dt className="text-[11px] text-muted-foreground">
            {translate("agent:stageHuntingActiveHunters", {
              defaultValue: "活跃狩猎员",
            })}
          </dt>
          <dd className="mt-1 font-mono text-lg font-semibold tabular-nums text-foreground">
            {activeHunterCount}
            <span className="ml-1.5 text-xs font-normal text-muted-foreground">
              / {hunterNodes.length}
            </span>
          </dd>
        </div>
        <div className="py-1 sm:px-4">
          <dt className="text-[11px] text-muted-foreground">
            {translate("agent:callChainsTitle", { defaultValue: "多跳调用链" })}
          </dt>
          <dd className="mt-1 font-mono text-lg font-semibold tabular-nums text-foreground">
            {callChains.length}
          </dd>
        </div>
        <div className="py-1 sm:pl-4">
          <dt className="text-[11px] text-muted-foreground">
            {translate("agent:stageHuntingBlackboardNotes", {
              defaultValue: "黑板沉淀",
            })}
          </dt>
          <dd className="mt-1 font-mono text-lg font-semibold tabular-nums text-foreground">
            {notes?.length ?? 0}
          </dd>
        </div>
      </dl>

      <DomainHotspotsSection task={task} />

      {task.repo_stats?.ensemble_summary && (
        <EnsembleSummarySection summary={task.repo_stats.ensemble_summary} />
      )}

      <HunterRosterSection
        hunterNodes={hunterNodes}
        slicesById={slicesById}
        onSelectAgent={onSelectAgent}
      />

      <SliceMatrixSection
        totalSlicesCount={slices?.length ?? 0}
        sliceGroups={sliceGroups}
        hasSkippedSlices={allSkippedSlices.length > 0}
        onSelectAgent={onSelectAgent}
      >
        {allSkippedSlices.length > 0 && (
          <SkippedSlicesSection
            skippedScopeSlices={skippedScopeSlices}
            skippedBudgetSlices={skippedBudgetSlices}
            selectedSliceIds={selectedSliceIds}
            validSelectedCount={validSelectedIds.length}
            allSkippedSelected={allSkippedSelected}
            expandingSlices={expandingSlices}
            onToggleSlice={toggleSliceSelection}
            onToggleSelectAll={toggleSelectAllSkipped}
            onExpandSelected={handleExpandSelectedSlices}
          />
        )}
      </SliceMatrixSection>

      {/* Embedded Multi-Hop AttackPathGraph */}
      {callChains.length > 0 && (
        <section className="space-y-3 border-t border-border/50 pt-5">
          <div className="flex items-baseline justify-between gap-2">
            <h3 className="text-sm font-semibold text-foreground">
              {translate("agent:stageHuntingAttackGraphTitle", {
                defaultValue: "多跳调用链拓扑",
              })}
            </h3>
            <span className="font-mono text-xs tabular-nums text-muted-foreground">
              {callChains.length}
            </span>
          </div>
          <AttackPathGraph
            chains={callChains}
            compositionalSummaries={compositionalSummaries}
          />
        </section>
      )}
    </div>
  );
}
