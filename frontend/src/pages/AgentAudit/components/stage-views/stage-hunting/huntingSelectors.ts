import { isAxiosError } from "axios";
import type { TFunction } from "i18next";
import type { AgentTreeNode, AuditSlice } from "@/shared/api/agentTasks";
import { asObject, NODE_STATUS_RANK, SLICE_STATUS_RANK } from "../helpers";

export interface SliceGroup {
  sliceType: string;
  items: AuditSlice[];
  completed: number;
  findingsTotal: number;
}

export interface SkippedSlicesPartition {
  sliceGroups: SliceGroup[];
  skippedScopeSlices: AuditSlice[];
  skippedBudgetSlices: AuditSlice[];
  allSkippedSlices: AuditSlice[];
}

const MANAGEMENT_ROLES = new Set([
  "orchestrator",
  "architect",
  "critic",
  "arbiter",
  "verifier",
]);

/** Flattens the agent tree to prioritized hunter worker nodes (falling back to all nodes). */
export function deriveHunterNodes(
  flatNodes: AgentTreeNode[],
): AgentTreeNode[] {
  const nonMgmt = flatNodes.filter((node) => {
    const role = (node.role || node.agent_type || "").toLowerCase();
    if (MANAGEMENT_ROLES.has(role)) return false;
    if (node.agent_id === "orchestrator") return false;
    return true;
  });
  const list = nonMgmt.length > 0 ? nonMgmt : flatNodes;
  return [...list].sort(
    (a, b) =>
      (NODE_STATUS_RANK[a.status] ?? 9) - (NODE_STATUS_RANK[b.status] ?? 9) ||
      b.findings_count - a.findings_count,
  );
}

/** Groups active slices by type and partitions skipped_scope vs skipped_budget slices. */
export function partitionAndGroupSlices(
  slices: AuditSlice[] | null,
): SkippedSlicesPartition {
  const active: AuditSlice[] = [];
  const skippedScope: AuditSlice[] = [];
  const skippedBudget: AuditSlice[] = [];

  for (const slice of slices ?? []) {
    if (slice.status === "skipped_scope") skippedScope.push(slice);
    else if (slice.status === "skipped_budget") skippedBudget.push(slice);
    else active.push(slice);
  }

  const map = new Map<string, AuditSlice[]>();
  for (const slice of active) {
    const key = slice.slice_type || "other";
    const bucket = map.get(key);
    if (bucket) bucket.push(slice);
    else map.set(key, [slice]);
  }

  const sliceGroups = Array.from(map.entries())
    .map(([sliceType, items]) => {
      const sorted = [...items].sort(
        (a, b) =>
          (SLICE_STATUS_RANK[a.status] ?? 9) - (SLICE_STATUS_RANK[b.status] ?? 9) ||
          a.priority.localeCompare(b.priority),
      );
      const completed = sorted.filter((s) => s.status === "completed").length;
      const findingsTotal = sorted.reduce(
        (sum, s) => sum + (s.findings_count ?? 0),
        0,
      );
      return { sliceType, items: sorted, completed, findingsTotal };
    })
    .sort((a, b) => {
      // Keep variant_expansion prominently visible right after primary modules
      if (a.sliceType === "variant_expansion" && b.sliceType !== "variant_expansion") {
        return 1;
      }
      if (b.sliceType === "variant_expansion" && a.sliceType !== "variant_expansion") {
        return -1;
      }
      return b.items.length - a.items.length;
    });

  skippedScope.sort((a, b) => a.priority.localeCompare(b.priority));
  skippedBudget.sort((a, b) => a.priority.localeCompare(b.priority));

  return {
    sliceGroups,
    skippedScopeSlices: skippedScope,
    skippedBudgetSlices: skippedBudget,
    allSkippedSlices: [...skippedScope, ...skippedBudget],
  };
}

/** Maps a raw slice_type identifier to its localized label. */
export function resolveSliceTypeLabel(
  rawType: string,
  translate: TFunction,
): string {
  const norm = (rawType || "").toLowerCase();
  if (norm === "variant_expansion" || norm.includes("variant")) {
    return translate("agent:stageSliceTypeVariant", { defaultValue: "变体扩扫" });
  }
  if (norm === "entrypoint_module" || norm.includes("entrypoint")) {
    return translate("agent:stageSliceTypeEntrypoint", { defaultValue: "入口模块" });
  }
  if (norm.includes("auth") || norm.includes("acl")) {
    return translate("agent:stageSliceTypeAuthz", { defaultValue: "鉴权边界" });
  }
  if (norm.includes("dataflow") || norm.includes("chain") || norm.includes("taint")) {
    return translate("agent:stageSliceTypeDataflow", { defaultValue: "污点链路" });
  }
  if (norm.includes("sink")) {
    return translate("agent:stageSliceTypeSink", { defaultValue: "危险汇点" });
  }
  if (norm.includes("quick") || norm.includes("file_scan") || norm === "file") {
    return translate("agent:stageSliceTypeQuick", { defaultValue: "逐文件通读" });
  }
  return rawType || translate("agent:stageSliceTypeOther", { defaultValue: "其他切片" });
}

/** Extracts an actionable error detail string from failed slice-expansion requests. */
export function extractExpandErrorDetail(error: unknown): string {
  if (isAxiosError(error)) {
    const data = asObject(error.response?.data);
    if (typeof data?.detail === "string") {
      return data.detail.trim();
    }
  }
  if (error instanceof Error && error.message.trim()) {
    return error.message.trim();
  }
  return "";
}
