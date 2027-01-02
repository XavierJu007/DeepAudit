import { useMemo, useState } from "react";
import { useTranslation } from "react-i18next";
import { toast } from "sonner";
import { type AuditSlice, expandAgentTaskSlices } from "@/shared/api/agentTasks";
import { extractExpandErrorDetail } from "./huntingSelectors";

export interface UseSliceExpansionResult {
  selectedSliceIds: Set<string>;
  validSelectedIds: string[];
  allSkippedSelected: boolean;
  expandingSlices: boolean;
  toggleSliceSelection: (sliceId: string) => void;
  toggleSelectAllSkipped: () => void;
  handleExpandSelectedSlices: () => Promise<void>;
}

/** Manages skipped-slice multi-selection and deep-dive expansion submission state. */
export function useSliceExpansion(
  taskId: string,
  allSkippedSlices: AuditSlice[],
  onSlicesExpanded?: () => void,
): UseSliceExpansionResult {
  const { t: translate } = useTranslation();
  const [selectedSliceIds, setSelectedSliceIds] = useState<Set<string>>(
    () => new Set(),
  );
  const [expandingSlices, setExpandingSlices] = useState(false);

  const skippedIdSet = useMemo(
    () => new Set(allSkippedSlices.map((s) => s.id)),
    [allSkippedSlices],
  );

  const validSelectedIds = useMemo(
    () => [...selectedSliceIds].filter((id) => skippedIdSet.has(id)),
    [selectedSliceIds, skippedIdSet],
  );

  const allSkippedSelected =
    allSkippedSlices.length > 0 &&
    validSelectedIds.length === allSkippedSlices.length;

  const toggleSliceSelection = (sliceId: string) => {
    setSelectedSliceIds((prev) => {
      const next = new Set(prev);
      if (next.has(sliceId)) next.delete(sliceId);
      else next.add(sliceId);
      return next;
    });
  };

  const toggleSelectAllSkipped = () => {
    if (allSkippedSelected) {
      setSelectedSliceIds(new Set());
    } else {
      setSelectedSliceIds(new Set(allSkippedSlices.map((s) => s.id)));
    }
  };

  const handleExpandSelectedSlices = async () => {
    if (expandingSlices || validSelectedIds.length === 0) return;
    setExpandingSlices(true);
    try {
      const res = await expandAgentTaskSlices(taskId, {
        slice_ids: validSelectedIds,
      });
      const count = res?.expanded_slice_ids?.length || validSelectedIds.length;
      toast.success(
        translate("agent:expandSlicesSuccess", {
          count,
          defaultValue: "已将 {{count}} 个切片加入追加深挖队列",
        }),
      );
      setSelectedSliceIds(new Set());
      onSlicesExpanded?.();
    } catch (error) {
      const detail = extractExpandErrorDetail(error);
      const baseMsg = translate("agent:expandSlicesFailed", {
        defaultValue: "追加深挖提交失败",
      });
      toast.error(detail ? `${baseMsg}: ${detail}` : baseMsg);
    } finally {
      setExpandingSlices(false);
    }
  };

  return {
    selectedSliceIds,
    validSelectedIds,
    allSkippedSelected,
    expandingSlices,
    toggleSliceSelection,
    toggleSelectAllSkipped,
    handleExpandSelectedSlices,
  };
}
