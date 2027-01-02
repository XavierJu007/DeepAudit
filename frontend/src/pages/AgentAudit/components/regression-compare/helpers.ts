import type {
  AgentTask,
  RegressionSnapshotSummary,
  VerificationTier,
} from "@/shared/api/agentTasks";
import { formatTitle } from "../../utils";
import type { BaselineOption } from "./types";

const VERIFICATION_TIERS = new Set<string>([
  "tier_a_live_verified",
  "tier_a_poc",
  "tier_b_script",
  "tier_c_static",
  "legacy_verified",
  "unreproducible",
  "unverified",
]);

/** Narrow a raw API tier string to a known VerificationTier union member. */
export function isVerificationTier(value: string): value is VerificationTier {
  return VERIFICATION_TIERS.has(value);
}

/** Truncate long task identifiers for compact labels and badges. */
export function shortTaskId(id: string): string {
  return id.length > 10 ? `${id.slice(0, 8)}…` : id;
}

/** Format an ISO snapshot timestamp using the runtime locale, preserving invalid values. */
export function formatSnapshotTime(iso: string): string {
  const parsed = Date.parse(iso);
  if (Number.isNaN(parsed)) return iso;
  return new Date(parsed).toLocaleString();
}

/** Build a human-readable baseline selector label for a candidate task. */
export function buildBaselineLabel(task: AgentTask): string {
  const title = formatTitle(task.name || "") || shortTaskId(task.id);
  const sha = task.commit_sha ? ` (${task.commit_sha.slice(0, 7)})` : "";
  return `${title}${sha}`;
}

/** Pick the initial baseline task ID from project snapshots and fallback tasks. */
export function pickDefaultBaselineId(
  snapshots: RegressionSnapshotSummary[],
  tasks: AgentTask[],
  taskId: string,
  previousBaselineId: string,
): string {
  if (previousBaselineId && previousBaselineId !== taskId) return previousBaselineId;
  const matchingSnapshot = snapshots.find(
    (snap) => snap.target_task_id === taskId && snap.base_task_id !== taskId,
  );
  if (matchingSnapshot) return matchingSnapshot.base_task_id;
  const anySnapshot = snapshots.find((snap) => snap.base_task_id !== taskId);
  if (anySnapshot) return anySnapshot.base_task_id;
  return tasks[0]?.id ?? "";
}

/** Merge candidate tasks, snapshot baselines, and any manually entered ID into unique options. */
export function buildBaselineOptions(
  tasks: AgentTask[],
  snapshots: RegressionSnapshotSummary[],
  selectedBaselineId: string,
  taskId: string,
): BaselineOption[] {
  const byId = new Map<string, BaselineOption>();
  for (const item of tasks) {
    if (item.id === taskId) continue;
    byId.set(item.id, { id: item.id, label: buildBaselineLabel(item) });
  }
  for (const snap of snapshots) {
    if (snap.base_task_id !== taskId && !byId.has(snap.base_task_id)) {
      byId.set(snap.base_task_id, {
        id: snap.base_task_id,
        label: shortTaskId(snap.base_task_id),
      });
    }
  }
  if (selectedBaselineId && selectedBaselineId !== taskId && !byId.has(selectedBaselineId)) {
    byId.set(selectedBaselineId, {
      id: selectedBaselineId,
      label: shortTaskId(selectedBaselineId),
    });
  }
  return Array.from(byId.values());
}
