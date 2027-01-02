import type { AgentFinding, AgentTask } from "@/shared/api/agentTasks";
import {
  isLiveBlindVerifiedFinding,
  isSandboxExecutedFinding,
  isStaticVerificationTemplate,
  isUnreproducibleFinding,
} from "../../VerificationPacketCard";
import { asObject, asStageTelemetry } from "../helpers";

export type VerifyFilter =
  | "all"
  | "live"
  | "dynamic"
  | "static"
  | "unreproducible"
  | "unverified";

export interface VerificationBreakdown {
  tierALive: number;
  tierA: number;
  tierB: number;
  tierC: number;
  unreproducible: number;
  unverified: number;
  dualProof: number;
}

function resolveTierCount(
  telemetryValue: number | undefined,
  findings: AgentFinding[],
  predicate: (finding: AgentFinding) => boolean,
): number {
  return typeof telemetryValue === "number"
    ? telemetryValue
    : findings.filter(predicate).length;
}

/**
 * Derives verification tier counts from stage telemetry with a per-finding
 * fallback for historical tasks that lack `verification_breakdown`.
 */
export function computeVerificationBreakdown(
  task: AgentTask,
  activeFindings: AgentFinding[],
): VerificationBreakdown {
  const raw = asStageTelemetry(task.repo_stats)?.verification_breakdown;
  const dualProofSummary = asObject(task.repo_stats?.dual_proof_summary);
  const dualProof =
    typeof raw?.dual_proof_verified === "number"
      ? raw.dual_proof_verified
      : typeof dualProofSummary?.verified_fix === "number"
        ? dualProofSummary.verified_fix
        : typeof task.repo_stats?.dual_proof_verified === "number"
          ? task.repo_stats.dual_proof_verified
          : 0;

  return {
    tierALive: resolveTierCount(
      raw?.tier_a_live_verified,
      activeFindings,
      (f) => f.verification_tier === "tier_a_live_verified",
    ),
    tierA: resolveTierCount(
      raw?.tier_a_poc,
      activeFindings,
      (f) => f.verification_tier === "tier_a_poc",
    ),
    tierB: resolveTierCount(
      raw?.tier_b_script,
      activeFindings,
      (f) => f.verification_tier === "tier_b_script",
    ),
    tierC: resolveTierCount(
      raw?.tier_c_static,
      activeFindings,
      (f) => f.verification_tier === "tier_c_static",
    ),
    unreproducible: resolveTierCount(
      raw?.unreproducible,
      activeFindings,
      (f) => f.verification_tier === "unreproducible",
    ),
    unverified: resolveTierCount(
      raw?.unverified,
      activeFindings,
      (f) => !f.verification_tier || f.verification_tier === "unverified",
    ),
    dualProof,
  };
}

/**
 * Checks whether a localized finding belongs to the selected verification filter tab.
 */
export function matchesVerifyFilter(
  item: AgentFinding,
  filter: VerifyFilter,
): boolean {
  if (filter === "all") return true;
  if (filter === "live") return isLiveBlindVerifiedFinding(item);
  if (filter === "dynamic") return isSandboxExecutedFinding(item);
  if (filter === "static") return isStaticVerificationTemplate(item);
  if (filter === "unreproducible") return isUnreproducibleFinding(item);
  return (
    !isLiveBlindVerifiedFinding(item) &&
    !isSandboxExecutedFinding(item) &&
    !isStaticVerificationTemplate(item) &&
    !isUnreproducibleFinding(item)
  );
}

/**
 * Computes tab badge counts across all verification filter buckets.
 */
export function countVerifyFilters(
  activeFindings: AgentFinding[],
): Record<VerifyFilter, number> {
  return {
    all: activeFindings.length,
    live: activeFindings.filter((f) => isLiveBlindVerifiedFinding(f)).length,
    dynamic: activeFindings.filter((f) => isSandboxExecutedFinding(f)).length,
    static: activeFindings.filter((f) => isStaticVerificationTemplate(f)).length,
    unreproducible: activeFindings.filter((f) => isUnreproducibleFinding(f)).length,
    unverified: activeFindings.filter((f) => matchesVerifyFilter(f, "unverified")).length,
  };
}
