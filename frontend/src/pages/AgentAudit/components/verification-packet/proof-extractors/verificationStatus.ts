import type { AgentFinding } from "@/shared/api/agentTasks";

export type VerificationFindingLike = Partial<
  Pick<
    AgentFinding,
    | "verification_tier"
    | "verification_status"
    | "framework_caveat"
    | "blind_repro"
    | "verification_artifact"
    | "poc_code"
    | "poc_script"
    | "poc_steps"
    | "poc_output"
    | "expected_observation"
  >
>;

export function isLiveBlindVerifiedFinding(
  finding: Pick<VerificationFindingLike, "verification_tier" | "verification_status">,
): boolean {
  return (
    finding.verification_tier === "tier_a_live_verified" ||
    finding.verification_status === "live_confirmed"
  );
}

export function isUnreproducibleFinding(
  finding: Pick<VerificationFindingLike, "verification_tier" | "verification_status" | "blind_repro">,
): boolean {
  if (isLiveBlindVerifiedFinding(finding)) return false;
  return (
    finding.verification_tier === "unreproducible" ||
    finding.verification_status === "unreproducible" ||
    finding.blind_repro?.verdict === "unreproducible_likely_fp"
  );
}

export function isReportIncompleteFinding(
  finding: Pick<VerificationFindingLike, "verification_tier" | "verification_status" | "blind_repro">,
): boolean {
  if (isLiveBlindVerifiedFinding(finding) || isUnreproducibleFinding(finding)) return false;
  return (
    finding.verification_status === "report_incomplete" ||
    finding.blind_repro?.verdict === "report_incomplete"
  );
}

export function hasFrameworkCaveat(
  finding: Pick<
    VerificationFindingLike,
    "verification_tier" | "verification_status" | "framework_caveat" | "verification_artifact" | "blind_repro"
  >,
): boolean {
  if (isLiveBlindVerifiedFinding(finding) || isUnreproducibleFinding(finding)) return false;
  return (
    finding.framework_caveat === true ||
    finding.verification_artifact?.framework_caveat === true ||
    finding.verification_tier === "tier_b_script"
  );
}

export function isStaticVerificationTemplate(
  finding: Pick<VerificationFindingLike, "verification_tier" | "verification_status" | "verification_artifact">,
): boolean {
  if (
    isLiveBlindVerifiedFinding(finding) ||
    finding.verification_tier === "unreproducible"
  ) {
    return false;
  }
  return (
    finding.verification_tier === "tier_c_static" ||
    finding.verification_artifact?.kind === "static_request_template" ||
    finding.verification_artifact?.not_executed === true
  );
}

export function isSandboxExecutedFinding(
  finding: Pick<
    VerificationFindingLike,
    "verification_tier" | "verification_status" | "verification_artifact" | "blind_repro"
  >,
): boolean {
  if (isStaticVerificationTemplate(finding) || isUnreproducibleFinding(finding)) return false;
  return (
    isLiveBlindVerifiedFinding(finding) ||
    finding.verification_artifact?.kind === "sandbox_executed" ||
    finding.verification_tier === "tier_a_poc" ||
    finding.verification_tier === "tier_b_script"
  );
}

const CONFIRMED_PROOF_TIERS = new Set(["tier_a_live_verified", "tier_a_poc"]);

export function resolveConfirmationState(
  finding: Partial<
    Pick<
      AgentFinding,
      | "verification_tier"
      | "verification_status"
      | "critic_verdict"
      | "severity"
      | "finding_metadata"
      | "confirmation_state"
    >
  >,
): "confirmed" | "needs_review" | "rejected_fp" {
  const explicit = finding.finding_metadata?.confirmation_state ?? finding.confirmation_state;
  if (explicit === "rejected_fp" || finding.critic_verdict === "rejected_fp") {
    return "rejected_fp";
  }
  if (explicit === "needs_review") return "needs_review";
  const tier = String(finding.verification_tier ?? "unverified").trim().toLowerCase();
  const vStatus = String(finding.verification_status ?? "").trim().toLowerCase();
  if (
    tier === "unreproducible" ||
    vStatus === "unreproducible" ||
    vStatus === "report_incomplete" ||
    !CONFIRMED_PROOF_TIERS.has(tier)
  ) {
    return "needs_review";
  }
  if (explicit === "confirmed") return "confirmed";
  if (tier === "tier_a_live_verified") return "confirmed";
  return vStatus === "confirmed" || vStatus === "live_confirmed" || !vStatus
    ? "confirmed"
    : "needs_review";
}
