import type { AgentFinding, RoleCredentialSlot } from "@/shared/api/agentTasks";
import type { SourceLocationTarget } from "@/shared/api/interactiveWorkbench";

export interface VerificationPacketCardProps {
  finding: AgentFinding;
  taskId?: string;
  projectId?: string;
  legacy?: boolean;
  configuredRoles?: Array<RoleCredentialSlot | string> | null;
  hasRoleCredentials?: boolean;
  onOpenSource?: (loc: SourceLocationTarget) => void;
  onSlicesExpanded?: () => void;
  onFindingUpdated?: (updated: AgentFinding) => void;
}

export {
  extractBrowserLiveProof,
  extractExternalVerification,
  extractSanitizerProof,
  type ResolvedBrowserLiveProof,
  type ResolvedExternalVerification,
  type ResolvedSanitizerPayload,
  type ResolvedSanitizerProof,
} from "./proof-extractors/coreProofs";
export {
  extractPatchSummary,
  patchStatusMeta,
  type ResolvedPatchSummary,
} from "./proof-extractors/patchProofs";
export {
  asNonEmptyString,
  asPlainRecord,
  formatImageDigestShort,
  stringifyProbeValue,
} from "./proof-extractors/primitives";
export {
  extractNativeCrashProof,
  extractOastProof,
  extractRedosProof,
  extractSymbolicProof,
  type ResolvedNativeCrashProof,
  type ResolvedOastEvent,
  type ResolvedOastProof,
  type ResolvedRedosProof,
  type ResolvedSymbolicProof,
} from "./proof-extractors/specializedProofs";
export {
  type ExtractedVerificationTemplates,
  extractVerificationTemplates,
} from "./proof-extractors/templateExtractors";
export {
  hasFrameworkCaveat,
  isLiveBlindVerifiedFinding,
  isReportIncompleteFinding,
  isSandboxExecutedFinding,
  isStaticVerificationTemplate,
  isUnreproducibleFinding,
  resolveConfirmationState,
  type VerificationFindingLike,
} from "./proof-extractors/verificationStatus";
