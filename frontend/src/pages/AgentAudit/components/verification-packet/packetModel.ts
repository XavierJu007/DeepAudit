import type {
  AgentFinding,
  BlindReproResult,
  PatchVerificationOutcome,
  RoleCredentialSlot,
  VerificationArtifact,
} from "@/shared/api/agentTasks";
import { normalizeConfiguredRoles } from "./BlindReproduceDialog";
import { isUnifiedDiff } from "./diffViewer";
import {
  extractBrowserLiveProof,
  extractExternalVerification,
  extractNativeCrashProof,
  extractOastProof,
  extractPatchSummary,
  extractRedosProof,
  extractSanitizerProof,
  extractSymbolicProof,
  extractVerificationTemplates,
  formatImageDigestShort,
  hasFrameworkCaveat,
  isLiveBlindVerifiedFinding,
  isReportIncompleteFinding,
  isSandboxExecutedFinding,
  isStaticVerificationTemplate,
  isUnreproducibleFinding,
  resolveConfirmationState,
  type ResolvedBrowserLiveProof,
  type ResolvedExternalVerification,
  type ResolvedNativeCrashProof,
  type ResolvedOastProof,
  type ResolvedPatchSummary,
  type ResolvedRedosProof,
  type ResolvedSanitizerProof,
  type ResolvedSymbolicProof,
} from "./proofExtractors";
import {
  extractCoverageFuzzerProof,
  extractMicroserviceTopologyProof,
  type ResolvedCoverageFuzzerProof,
  type ResolvedMicroserviceTopologyProof,
} from "./V31ProofCards";

export interface ResolvedLiveHttpProof {
  method: string | null;
  url: string | null;
  statusCode: number | undefined;
  burpRequest: string | null;
  burpResponse: string | null;
}

export interface ProvenanceMetaItem {
  labelKey: string;
  value: string;
}

export interface VerificationPacketViewModel {
  confirmationState: "confirmed" | "needs_review" | "rejected_fp";
  patchInfo: ResolvedPatchSummary | null;
  isLiveVerified: boolean;
  isUnreproducible: boolean;
  isReportIncomplete: boolean;
  showFrameworkCaveat: boolean;
  isStatic: boolean;
  isSandbox: boolean;
  externalVerification: ResolvedExternalVerification | null;
  browserLiveProof: ResolvedBrowserLiveProof | null;
  sanitizerProof: ResolvedSanitizerProof | null;
  oastProof: ResolvedOastProof | null;
  symbolicProof: ResolvedSymbolicProof | null;
  nativeCrashProof: ResolvedNativeCrashProof | null;
  redosProof: ResolvedRedosProof | null;
  fuzzProof: ResolvedCoverageFuzzerProof | null;
  topologyProof: ResolvedMicroserviceTopologyProof | null;
  patchDiffRaw: string | null;
  frameworkCaveatReason: string | null;
  liveHttpProof: ResolvedLiveHttpProof | null;
  hasLiveProofBlock: boolean;
  blindRepro: BlindReproResult | null;
  effectiveConfiguredRoles: string[];
  effectiveHasRoleCredentials: boolean;
  showCardConfiguredRoles: boolean;
  provenanceMeta: ProvenanceMetaItem[];
  evidenceRefs: string[];
  curlCommand: string | null;
  httpRaw: string | null;
  rawScript: string | null;
  steps: string[];
  expectedObservation: string | null;
  visibleSandboxOutput: string | null;
  effectiveTaskId: string | undefined;
  canRunInteractiveActions: boolean;
  hasContent: boolean;
  hasHeaderStrip: boolean;
}

export function resolveEffectivePatchSummary(
  finding: AgentFinding,
  patchOutcomeOverride: PatchVerificationOutcome | null,
): ResolvedPatchSummary | null {
  if (patchOutcomeOverride && patchOutcomeOverride.finding_id === finding.id) {
    const rawOverride = patchOutcomeOverride as unknown as Record<string, unknown>;
    return {
      finding_id: patchOutcomeOverride.finding_id,
      patch_status: patchOutcomeOverride.patch_status,
      before_exploit_succeeded: patchOutcomeOverride.before_exploit_succeeded ?? null,
      after_exploit_blocked: patchOutcomeOverride.after_exploit_blocked ?? null,
      tests_passed: patchOutcomeOverride.tests_passed ?? null,
      duration_ms:
        typeof patchOutcomeOverride.duration_ms === "number" &&
        Number.isFinite(patchOutcomeOverride.duration_ms)
          ? patchOutcomeOverride.duration_ms
          : null,
      summary_excerpt: patchOutcomeOverride.summary_excerpt ?? "",
      language: patchOutcomeOverride.language ?? null,
      repaired: Boolean(rawOverride.repaired === true || rawOverride.patch_repaired === true),
    };
  }
  return extractPatchSummary(finding);
}

export function extractLiveHttpProof(
  artifact: VerificationArtifact | null,
  isLiveVerified: boolean,
): ResolvedLiveHttpProof | null {
  if (!isLiveVerified) return null;
  const artifactRecord =
    artifact && typeof artifact === "object"
      ? (artifact as unknown as Record<string, unknown>)
      : null;
  const rawSharedProof =
    artifactRecord?.shared_live_proof &&
    typeof artifactRecord.shared_live_proof === "object" &&
    !Array.isArray(artifactRecord.shared_live_proof)
      ? (artifactRecord.shared_live_proof as Record<string, unknown>)
      : null;
  const sharedProofExcerpt =
    typeof rawSharedProof?.response_excerpt === "string" && rawSharedProof.response_excerpt.trim()
      ? rawSharedProof.response_excerpt.trim()
      : null;
  const burpRequest =
    typeof artifactRecord?.burp_request === "string" && artifactRecord.burp_request.trim()
      ? artifactRecord.burp_request
      : null;
  const burpResponse =
    typeof artifactRecord?.burp_response === "string" && artifactRecord.burp_response.trim()
      ? artifactRecord.burp_response
      : sharedProofExcerpt;

  if (!rawSharedProof && !burpRequest && !burpResponse) return null;

  return {
    method:
      typeof rawSharedProof?.method === "string" && rawSharedProof.method.trim()
        ? rawSharedProof.method.trim().toUpperCase()
        : null,
    url:
      typeof rawSharedProof?.url === "string" && rawSharedProof.url.trim()
        ? rawSharedProof.url.trim()
        : null,
    statusCode:
      typeof rawSharedProof?.status_code === "number" && Number.isFinite(rawSharedProof.status_code)
        ? rawSharedProof.status_code
        : undefined,
    burpRequest,
    burpResponse,
  };
}

export function buildProvenanceMetaItems(
  isSandbox: boolean,
  provenance: VerificationArtifact["sandbox_provenance"] | null | undefined,
): ProvenanceMetaItem[] {
  const items: ProvenanceMetaItem[] = [];
  if (!isSandbox || !provenance) return items;

  if (provenance.image) {
    const digestShort = provenance.image_digest
      ? formatImageDigestShort(provenance.image_digest)
      : "";
    items.push({
      labelKey: "agent:verificationProvenanceImage",
      value: `${provenance.image}${digestShort}`,
    });
  }
  if (typeof provenance.exit_code === "number") {
    items.push({
      labelKey: "agent:verificationProvenanceExitCode",
      value: String(provenance.exit_code),
    });
  }
  if (provenance.network_mode) {
    items.push({
      labelKey: "agent:verificationProvenanceNetwork",
      value: provenance.network_mode,
    });
  }
  if (Array.isArray(provenance.commands_run) && provenance.commands_run.length > 0) {
    items.push({
      labelKey: "agent:verificationProvenanceCommands",
      value: provenance.commands_run.join(" ; "),
    });
  }
  return items;
}

export function buildVerificationPacketViewModel({
  effectiveFinding,
  taskId,
  legacy,
  configuredRoles,
  hasRoleCredentials,
  patchOutcomeOverride,
}: {
  effectiveFinding: AgentFinding;
  taskId?: string;
  legacy: boolean;
  configuredRoles?: Array<RoleCredentialSlot | string> | null;
  hasRoleCredentials?: boolean;
  patchOutcomeOverride: PatchVerificationOutcome | null;
}): VerificationPacketViewModel {
  const confirmationState = resolveConfirmationState(effectiveFinding);
  const patchInfo = resolveEffectivePatchSummary(effectiveFinding, patchOutcomeOverride);

  const isLiveVerified = isLiveBlindVerifiedFinding(effectiveFinding);
  const isUnreproducible = isUnreproducibleFinding(effectiveFinding);
  const isReportIncomplete = isReportIncompleteFinding(effectiveFinding);
  const showFrameworkCaveat = hasFrameworkCaveat(effectiveFinding);
  const isStatic = isStaticVerificationTemplate(effectiveFinding);
  const isSandbox = isSandboxExecutedFinding(effectiveFinding);

  const externalVerification = extractExternalVerification(effectiveFinding);
  const browserLiveProof = extractBrowserLiveProof(effectiveFinding);
  const sanitizerProof = extractSanitizerProof(effectiveFinding);
  const oastProof = extractOastProof(effectiveFinding);
  const symbolicProof = extractSymbolicProof(effectiveFinding);
  const nativeCrashProof = extractNativeCrashProof(effectiveFinding);
  const redosProof = extractRedosProof(effectiveFinding);
  const fuzzProof = extractCoverageFuzzerProof(effectiveFinding);
  const topologyProof = extractMicroserviceTopologyProof(effectiveFinding);

  const patchDiffRaw =
    typeof effectiveFinding.fix_code === "string" && isUnifiedDiff(effectiveFinding.fix_code)
      ? effectiveFinding.fix_code.trim()
      : null;

  const artifact = effectiveFinding.verification_artifact ?? null;
  const liveHttpProof = extractLiveHttpProof(artifact, isLiveVerified);
  const hasLiveProofBlock = liveHttpProof !== null;

  const blindRepro = effectiveFinding.blind_repro ?? null;
  const effectiveConfiguredRoles = normalizeConfiguredRoles(
    configuredRoles ?? blindRepro?.configured_roles,
  );
  const effectiveHasRoleCredentials = Boolean(
    hasRoleCredentials ?? blindRepro?.has_role_credentials ?? effectiveConfiguredRoles.length > 0,
  );
  const showCardConfiguredRoles = Boolean(
    !blindRepro && (effectiveConfiguredRoles.length > 0 || effectiveHasRoleCredentials),
  );

  const provenanceMeta = buildProvenanceMetaItems(isSandbox, artifact?.sandbox_provenance);
  const evidenceRefs = Array.isArray(artifact?.evidence_refs)
    ? artifact.evidence_refs.filter(
        (ref): ref is string => typeof ref === "string" && ref.trim().length > 0,
      )
    : [];

  const { curlCommand, httpRaw, rawScript, steps, expectedObservation, sandboxOutput } =
    extractVerificationTemplates(effectiveFinding);

  const blindReproEvidenceText =
    typeof blindRepro?.evidence_summary === "string" ? blindRepro.evidence_summary.trim() : "";
  const visibleSandboxOutput =
    sandboxOutput && sandboxOutput !== blindReproEvidenceText ? sandboxOutput : null;

  const effectiveTaskId = legacy ? undefined : (taskId ?? effectiveFinding.task_id) || undefined;
  const canRunInteractiveActions = Boolean(effectiveTaskId && effectiveFinding.id);

  const hasContent = Boolean(
    curlCommand ||
      httpRaw ||
      rawScript ||
      steps.length > 0 ||
      expectedObservation ||
      visibleSandboxOutput ||
      artifact ||
      hasLiveProofBlock ||
      blindRepro ||
      patchInfo ||
      externalVerification ||
      browserLiveProof ||
      sanitizerProof ||
      oastProof ||
      symbolicProof ||
      nativeCrashProof ||
      redosProof ||
      fuzzProof ||
      topologyProof ||
      patchDiffRaw ||
      showCardConfiguredRoles ||
      (!legacy && confirmationState !== "rejected_fp") ||
      isLiveVerified ||
      isUnreproducible ||
      isReportIncomplete ||
      showFrameworkCaveat,
  );

  const hasHeaderStrip = Boolean(
    (!legacy && confirmationState !== "rejected_fp") ||
      isLiveVerified ||
      isUnreproducible ||
      isReportIncomplete ||
      isStatic ||
      isSandbox ||
      externalVerification ||
      browserLiveProof ||
      sanitizerProof ||
      provenanceMeta.length > 0 ||
      curlCommand ||
      httpRaw ||
      rawScript ||
      steps.length > 0,
  );

  return {
    confirmationState,
    patchInfo,
    isLiveVerified,
    isUnreproducible,
    isReportIncomplete,
    showFrameworkCaveat,
    isStatic,
    isSandbox,
    externalVerification,
    browserLiveProof,
    sanitizerProof,
    oastProof,
    symbolicProof,
    nativeCrashProof,
    redosProof,
    fuzzProof,
    topologyProof,
    patchDiffRaw,
    frameworkCaveatReason: artifact?.framework_caveat_reason ?? null,
    liveHttpProof,
    hasLiveProofBlock,
    blindRepro,
    effectiveConfiguredRoles,
    effectiveHasRoleCredentials,
    showCardConfiguredRoles,
    provenanceMeta,
    evidenceRefs,
    curlCommand,
    httpRaw,
    rawScript,
    steps,
    expectedObservation,
    visibleSandboxOutput,
    effectiveTaskId,
    canRunInteractiveActions,
    hasContent,
    hasHeaderStrip,
  };
}
