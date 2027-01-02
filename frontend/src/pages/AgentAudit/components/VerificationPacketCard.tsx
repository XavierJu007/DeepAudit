import { useState } from "react";
import { useTranslation } from "react-i18next";
import { Link } from "react-router-dom";
import {
  AlertTriangle,
  Check,
  Copy,
  Crosshair,
  ExternalLink,
  Globe,
  Info,
  Loader2,
  PackageCheck,
  Play,
  Radar,
  ShieldAlert,
  ShieldCheck,
  Terminal,
} from "lucide-react";
import { toast } from "sonner";
import { Button } from "@/components/ui/button";
import {
  verifyFindingPatch,
  type AgentFinding,
  type PatchVerificationOutcome,
} from "@/shared/api/agentTasks";
import { cn, copyToClipboard } from "@/shared/utils/utils";
import { EvidenceCode } from "./WorkbenchUI";
import { PocReplayWorkshop } from "./PocReplayWorkshop";
import { VariantSweepDialog } from "./VariantSweepDialog";
import {
  BlindReproduceDialog,
  BlindReproSummaryBlock,
  ConfiguredRolesLabel,
  extractApiErrorDetail,
  normalizeConfiguredRoles,
  statusTone,
} from "./verification-packet/BlindReproduceDialog";
import {
  isUnifiedDiff,
  VerifiedPatchDiffViewer,
} from "./verification-packet/diffViewer";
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
  patchStatusMeta,
  resolveConfirmationState,
  type ResolvedPatchSummary,
  type VerificationPacketCardProps,
} from "./verification-packet/proofExtractors";
import {
  CoverageFuzzerProofCard,
  extractCoverageFuzzerProof,
  extractMicroserviceTopologyProof,
  MicroserviceTopologyProofCard,
  NativeCrashProofCard,
  OastProofCard,
  RedosCurveProofCard,
  SymbolicProofCard,
} from "./verification-packet/V31ProofCards";

export {
  buildSplitDiffRows,
  isUnifiedDiff,
  parseUnifiedDiff,
  type DiffRowKind,
  type SplitDiffRow,
  type UnifiedDiffRow,
} from "./verification-packet/diffViewer";
export {
  extractBrowserLiveProof,
  extractExternalVerification,
  extractNativeCrashProof,
  extractOastProof,
  extractPatchSummary,
  extractRedosProof,
  extractSanitizerProof,
  extractSymbolicProof,
  extractVerificationTemplates,
  hasFrameworkCaveat,
  isLiveBlindVerifiedFinding,
  isReportIncompleteFinding,
  isSandboxExecutedFinding,
  isStaticVerificationTemplate,
  isUnreproducibleFinding,
  patchStatusMeta,
  resolveConfirmationState,
  type ExtractedVerificationTemplates,
  type ResolvedBrowserLiveProof,
  type ResolvedExternalVerification,
  type ResolvedNativeCrashProof,
  type ResolvedOastEvent,
  type ResolvedOastProof,
  type ResolvedPatchSummary,
  type ResolvedRedosProof,
  type ResolvedSanitizerPayload,
  type ResolvedSanitizerProof,
  type ResolvedSymbolicProof,
  type VerificationFindingLike,
  type VerificationPacketCardProps,
} from "./verification-packet/proofExtractors";

export function VerificationPacketCard({
  finding,
  taskId,
  projectId,
  legacy = false,
  configuredRoles,
  hasRoleCredentials,
  onOpenSource,
  onSlicesExpanded,
  onFindingUpdated,
}: VerificationPacketCardProps) {
  const { t: translate } = useTranslation();
  const [activeTab, setActiveTab] = useState<"curl" | "http_raw">("curl");
  const [copiedKey, setCopiedKey] = useState<string | null>(null);
  const [replayOpen, setReplayOpen] = useState(false);
  const [replayAutoPack, setReplayAutoPack] = useState(false);
  const [sweepOpen, setSweepOpen] = useState(false);
  const [blindReproOpen, setBlindReproOpen] = useState(false);
  const [liveOverride, setLiveOverride] = useState<AgentFinding | null>(null);
  const [verifyingPatch, setVerifyingPatch] = useState(false);
  const [patchOutcomeOverride, setPatchOutcomeOverride] = useState<PatchVerificationOutcome | null>(
    null,
  );
  const [patchError, setPatchError] = useState<string | null>(null);

  const effectiveFinding =
    liveOverride && liveOverride.id === finding.id ? liveOverride : finding;

  const confirmationState = resolveConfirmationState(effectiveFinding);
  const patchInfo: ResolvedPatchSummary | null =
    patchOutcomeOverride && patchOutcomeOverride.finding_id === effectiveFinding.id
      ? {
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
          repaired: Boolean(
            (patchOutcomeOverride as unknown as Record<string, unknown>).repaired === true ||
              (patchOutcomeOverride as unknown as Record<string, unknown>).patch_repaired === true,
          ),
        }
      : extractPatchSummary(effectiveFinding);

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
  const sharedProofMethod =
    typeof rawSharedProof?.method === "string" && rawSharedProof.method.trim()
      ? rawSharedProof.method.trim().toUpperCase()
      : null;
  const sharedProofUrl =
    typeof rawSharedProof?.url === "string" && rawSharedProof.url.trim()
      ? rawSharedProof.url.trim()
      : null;
  const sharedProofStatus =
    typeof rawSharedProof?.status_code === "number" && Number.isFinite(rawSharedProof.status_code)
      ? rawSharedProof.status_code
      : undefined;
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
  const hasLiveProofBlock = Boolean(
    isLiveVerified && (rawSharedProof || burpRequest || burpResponse),
  );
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
  const provenance = artifact?.sandbox_provenance ?? null;
  const evidenceRefs = Array.isArray(artifact?.evidence_refs)
    ? artifact.evidence_refs.filter((ref): ref is string => typeof ref === "string" && ref.trim().length > 0)
    : [];

  const {
    curlCommand,
    httpRaw,
    rawScript,
    steps,
    expectedObservation,
    sandboxOutput,
  } = extractVerificationTemplates(effectiveFinding);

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
  if (!hasContent && !canRunInteractiveActions) return null;

  const hasBothHttpFormats = Boolean(curlCommand && httpRaw);
  const resolvedTab: "curl" | "http_raw" =
    hasBothHttpFormats ? activeTab : curlCommand ? "curl" : "http_raw";
  const activeTemplateCode = resolvedTab === "curl" ? curlCommand : httpRaw;

  const provenanceMeta: Array<{ label: string; value: string }> = [];
  if (isSandbox && provenance) {
    if (provenance.image) {
      const digestShort = provenance.image_digest ? formatImageDigestShort(provenance.image_digest) : "";
      provenanceMeta.push({
        label: translate("agent:verificationProvenanceImage"),
        value: `${provenance.image}${digestShort}`,
      });
    }
    if (typeof provenance.exit_code === "number") {
      provenanceMeta.push({
        label: translate("agent:verificationProvenanceExitCode"),
        value: String(provenance.exit_code),
      });
    }
    if (provenance.network_mode) {
      provenanceMeta.push({
        label: translate("agent:verificationProvenanceNetwork"),
        value: provenance.network_mode,
      });
    }
    if (Array.isArray(provenance.commands_run) && provenance.commands_run.length > 0) {
      provenanceMeta.push({
        label: translate("agent:verificationProvenanceCommands"),
        value: provenance.commands_run.join(" ; "),
      });
    }
  }

  async function handleCopy(key: string, value: string, successKey: string) {
    try {
      await copyToClipboard(value);
      setCopiedKey(key);
      toast.success(translate(successKey));
      setTimeout(() => setCopiedKey((current) => (current === key ? null : current)), 1600);
    } catch {
      toast.error(translate("agent:copyFailed"));
    }
  }

  const formattedSteps = steps.map((step, idx) => `${idx + 1}. ${step}`).join("\n");

  async function handleVerifyPatch() {
    if (!effectiveTaskId || verifyingPatch) return;
    setVerifyingPatch(true);
    setPatchError(null);
    try {
      const outcome = await verifyFindingPatch(effectiveTaskId, effectiveFinding.id);
      setPatchOutcomeOverride(outcome);
      const merged: AgentFinding = {
        ...effectiveFinding,
        finding_metadata: {
          ...(effectiveFinding.finding_metadata ?? {}),
          patch_verification: outcome,
        },
      };
      setLiveOverride(merged);
      const meta = patchStatusMeta(outcome.patch_status, translate);
      toast.success(translate("agent:verifyPatchCompletedToast", { status: meta.label }));
      onFindingUpdated?.(merged);
    } catch (err) {
      const detail = extractApiErrorDetail(err, translate("agent:verifyPatchFailed"));
      setPatchError(detail);
      toast.error(detail);
    } finally {
      setVerifyingPatch(false);
    }
  }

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

  return (
    <div className="space-y-3 border-y border-border/70 py-3">
      {/* Crisp hairline provenance header strip */}
      {hasHeaderStrip && (
        <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex min-w-0 flex-wrap items-center gap-x-2.5 gap-y-1 text-xs">
          {!legacy && confirmationState !== "rejected_fp" && (
            <span
              data-confirmation-state={confirmationState}
              className={cn(
                "inline-flex items-center gap-1.5 font-medium",
                confirmationState === "confirmed" ? "text-success" : "text-warning",
              )}
            >
              <span
                aria-hidden="true"
                className={cn(
                  "size-1.5 rounded-full",
                  confirmationState === "confirmed" ? "bg-success" : "bg-warning",
                )}
              />
              {confirmationState === "confirmed"
                ? translate("agent:confirmationStateConfirmed")
                : translate("agent:confirmationStateNeedsReview")}
            </span>
          )}
          {isLiveVerified ? (
            <span
              data-verification-status="tier_a_live_verified"
              className="inline-flex items-center gap-1.5 border border-success/45 bg-success/10 px-2 py-0.5 font-medium text-success"
            >
              <span aria-hidden="true" className="h-1.5 w-1.5 rounded-full bg-success" />
              {translate("agent:verificationProvenanceLiveBlind")}
            </span>
          ) : isUnreproducible ? (
            <span
              data-verification-status="unreproducible"
              className="inline-flex items-center gap-1.5 border border-severity-critical/45 bg-severity-critical/5 px-2 py-0.5 font-medium text-severity-critical"
            >
              <span aria-hidden="true" className="h-1.5 w-1.5 rounded-full bg-severity-critical" />
              {translate("agent:verificationProvenanceUnreproducible")}
            </span>
          ) : isStatic ? (
            <span className="inline-flex items-center gap-1.5 border border-amber-500/40 bg-amber-500/5 px-2 py-0.5 font-medium text-amber-800 dark:text-amber-200">
              <span aria-hidden="true" className="h-1.5 w-1.5 rounded-full bg-amber-500" />
              {translate("agent:verificationProvenanceStatic")}
            </span>
          ) : isSandbox ? (
            <span className="inline-flex items-center gap-1.5 border border-emerald-500/40 bg-emerald-500/5 px-2 py-0.5 font-medium text-emerald-700 dark:text-emerald-300">
              <span aria-hidden="true" className="h-1.5 w-1.5 rounded-full bg-emerald-500" />
              {translate("agent:verificationProvenanceSandbox")}
            </span>
          ) : null}

          {isReportIncomplete && (
            <span
              data-verification-status="report_incomplete"
              className="inline-flex items-center gap-1.5 border border-warning/45 bg-warning/10 px-2 py-0.5 font-medium text-warning"
            >
              <span aria-hidden="true" className="h-1.5 w-1.5 rounded-full bg-warning" />
              {translate("agent:verificationProvenanceReportIncomplete")}
            </span>
          )}

          {externalVerification && (
            <span
              data-external-verification-source={externalVerification.source}
              className="inline-flex items-center gap-1.5 border border-primary/40 bg-primary/5 px-2 py-0.5 font-medium text-primary"
            >
              <ExternalLink aria-hidden="true" className="size-3" />
              <span>
                {externalVerification.isNornelle
                  ? translate("agent:nornelleVerifyPackLabel")
                  : translate("agent:externalVerifyPackLabel", {
                      source: externalVerification.source,
                    })}
              </span>
              {externalVerification.verifypackId && (
                <code className="font-mono text-[11px] text-foreground/85">
                  {externalVerification.verifypackId}
                </code>
              )}
            </span>
          )}

          {browserLiveProof && (
            <span
              data-browser-live-proof={browserLiveProof.mode ?? "browser"}
              className={cn(
                "inline-flex items-center gap-1.5 border px-2 py-0.5 font-medium",
                browserLiveProof.confirmed
                  ? "border-success/45 bg-success/10 text-success"
                  : "border-warning/45 bg-warning/10 text-warning",
              )}
            >
              <Globe aria-hidden="true" className="size-3" />
              <span>{translate("agent:browserLiveProofLabel")}</span>
              {browserLiveProof.mode && (
                <code className="font-mono text-[11px] opacity-90">{browserLiveProof.mode}</code>
              )}
            </span>
          )}

          {sanitizerProof && (
            <span
              data-sanitizer-proof={sanitizerProof.verdict}
              className={cn(
                "inline-flex items-center gap-1.5 border px-2 py-0.5 font-medium",
                sanitizerProof.verdict === "bypassable"
                  ? "border-rose-500/45 bg-rose-500/10 text-rose-700 dark:text-rose-300"
                  : "border-emerald-500/45 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300",
              )}
            >
              {sanitizerProof.verdict === "bypassable" ? (
                <ShieldAlert aria-hidden="true" className="size-3" />
              ) : (
                <ShieldCheck aria-hidden="true" className="size-3" />
              )}
              <span>
                {sanitizerProof.verdict === "bypassable"
                  ? translate("agent:sanitizerBypassProvenLabel")
                  : translate("agent:sanitizerSoundLabel")}
              </span>
            </span>
          )}

          {provenanceMeta.length > 0 && (
            <dl className="flex flex-wrap items-center gap-x-3 gap-y-1 font-mono text-[11px] tabular-nums text-muted-foreground">
              {provenanceMeta.map((item) => (
                <div key={item.label} className="inline-flex items-baseline gap-1">
                  <dt className="text-muted-foreground/80">{item.label}:</dt>
                  <dd className="break-all text-foreground/90">{item.value}</dd>
                </div>
              ))}
            </dl>
          )}
        </div>

        {/* One-click copy action toolbar */}
        <div className="flex flex-wrap items-center gap-1.5">
          {curlCommand && !hasLiveProofBlock && (
            <Button
              type="button"
              size="sm"
              variant="outline"
              className="h-7 gap-1.5 border-border/70 bg-transparent px-2 text-xs"
              onClick={() => void handleCopy("curl", curlCommand, "agent:copiedCurl")}
            >
              {copiedKey === "curl" ? (
                <Check className="size-3 text-emerald-600 dark:text-emerald-400" />
              ) : (
                <Copy className="size-3" />
              )}
              {translate("agent:copyCurl")}
            </Button>
          )}
          {httpRaw && (
            <Button
              type="button"
              size="sm"
              variant="outline"
              className="h-7 gap-1.5 border-border/70 bg-transparent px-2 text-xs"
              onClick={() => void handleCopy("http_raw", httpRaw, "agent:copiedBurpHttp")}
            >
              {copiedKey === "http_raw" ? (
                <Check className="size-3 text-emerald-600 dark:text-emerald-400" />
              ) : (
                <Copy className="size-3" />
              )}
              {translate("agent:copyBurpHttp")}
            </Button>
          )}
          {rawScript && (
            <Button
              type="button"
              size="sm"
              variant="outline"
              className="h-7 gap-1.5 border-border/70 bg-transparent px-2 text-xs"
              onClick={() => void handleCopy("script", rawScript, "agent:copiedScript")}
            >
              {copiedKey === "script" ? (
                <Check className="size-3 text-emerald-600 dark:text-emerald-400" />
              ) : (
                <Copy className="size-3" />
              )}
              {translate("agent:copyScript")}
            </Button>
          )}
          {steps.length > 0 && (
            <Button
              type="button"
              size="sm"
              variant="outline"
              className="h-7 gap-1.5 border-border/70 bg-transparent px-2 text-xs"
              onClick={() => void handleCopy("steps", formattedSteps, "agent:copiedSteps")}
            >
              {copiedKey === "steps" ? (
                <Check className="size-3 text-emerald-600 dark:text-emerald-400" />
              ) : (
                <Copy className="size-3" />
              )}
              {translate("agent:copySteps")}
            </Button>
          )}
        </div>
        </div>
      )}

      {/* tier_a_live_verified HTTP proof block with one-click curl copy & collapsible Burp Repeater */}
      {externalVerification && (
        <div
          data-external-verification-detail=""
          className="space-y-1 border-l-2 border-primary/60 bg-primary/5 px-3 py-2 text-xs"
        >
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex flex-wrap items-center gap-x-2.5 gap-y-0.5">
              <span className="font-semibold text-primary">
                {externalVerification.isNornelle
                  ? translate("agent:nornelleVerifyPackLabel")
                  : translate("agent:externalVerifyPackLabel", {
                      source: externalVerification.source,
                    })}
              </span>
              {externalVerification.verifypackId && (
                <code className="font-mono text-[11px] text-foreground">
                  {externalVerification.verifypackId}
                </code>
              )}
              {externalVerification.verdict && (
                <span className="font-mono text-[11px] text-muted-foreground">
                  {translate("agent:externalVerificationVerdict")}: {externalVerification.verdict}
                </span>
              )}
            </div>
            <Link
              to="/settings?tab=nornelle"
              className="inline-flex items-center gap-1 font-mono text-[11px] font-medium text-primary underline-offset-2 hover:underline"
            >
              {translate("agent:nornelleSettingsLink")}
              <ExternalLink aria-hidden="true" className="size-3" />
            </Link>
          </div>
          {externalVerification.summary && (
            <p className="whitespace-pre-wrap break-words [overflow-wrap:anywhere] text-xs leading-relaxed text-foreground/90">
              {externalVerification.summary}
            </p>
          )}
        </div>
      )}

      {browserLiveProof && (
        <div
          data-browser-live-proof-detail=""
          className={cn(
            "space-y-1 border-l-2 px-3 py-2 text-xs",
            browserLiveProof.confirmed
              ? "border-success/70 bg-success/5"
              : "border-warning/70 bg-warning/5",
          )}
        >
          <div className="flex flex-wrap items-center gap-x-2.5 gap-y-0.5">
            <span
              className={cn(
                "font-semibold",
                browserLiveProof.confirmed ? "text-success" : "text-warning",
              )}
            >
              {translate("agent:browserLiveProofLabel")}
            </span>
            {browserLiveProof.mode && (
              <code className="font-mono text-[11px] text-foreground">
                {browserLiveProof.mode}
              </code>
            )}
            <span className="font-mono text-[11px] text-muted-foreground">
              {browserLiveProof.confirmed
                ? translate("agent:browserLiveProofConfirmed")
                : translate("agent:browserLiveProofUnconfirmed")}
            </span>
            {browserLiveProof.durationMs !== null && (
              <span className="font-mono text-[11px] tabular-nums text-muted-foreground">
                {Math.round(browserLiveProof.durationMs)} ms
              </span>
            )}
          </div>
          {browserLiveProof.evidenceSummary && (
            <p className="whitespace-pre-wrap break-words [overflow-wrap:anywhere] text-xs leading-relaxed text-foreground/90">
              {browserLiveProof.evidenceSummary}
            </p>
          )}
          {browserLiveProof.probeDetails.length > 0 && (
            <dl className="flex flex-wrap items-center gap-x-4 gap-y-1 font-mono text-[11px]">
              {browserLiveProof.probeDetails.map((item) => (
                <div key={item.kind} className="inline-flex min-w-0 items-baseline gap-1.5">
                  <dt className="text-muted-foreground">
                    {translate(
                      item.kind === "canary"
                        ? "agent:browserLiveProofCanary"
                        : item.kind === "dialog"
                          ? "agent:browserLiveProofDialog"
                          : "agent:browserLiveProofDomMatch",
                    )}
                    :
                  </dt>
                  <dd className="break-all text-foreground">{item.value}</dd>
                </div>
              ))}
            </dl>
          )}
        </div>
      )}

      {sanitizerProof && (
        <div
          data-sanitizer-proof-detail={sanitizerProof.verdict}
          className={cn(
            "space-y-1.5 border-l-2 px-3 py-2 text-xs",
            sanitizerProof.verdict === "bypassable"
              ? "border-rose-500/70 bg-rose-500/5"
              : "border-emerald-500/70 bg-emerald-500/5",
          )}
        >
          <div className="flex flex-wrap items-center gap-x-2.5 gap-y-0.5">
            <span
              className={cn(
                "font-semibold",
                sanitizerProof.verdict === "bypassable"
                  ? "text-rose-700 dark:text-rose-300"
                  : "text-emerald-700 dark:text-emerald-300",
              )}
            >
              {sanitizerProof.verdict === "bypassable"
                ? translate("agent:sanitizerBypassProvenLabel")
                : translate("agent:sanitizerSoundLabel")}
            </span>
            {sanitizerProof.functionName && (
              <code className="font-mono text-[11px] text-foreground">
                {sanitizerProof.functionName}
              </code>
            )}
            {sanitizerProof.sinkKind && (
              <span className="font-mono text-[11px] text-muted-foreground">
                {sanitizerProof.sinkKind}
              </span>
            )}
            {sanitizerProof.testedPayloadsCount !== null && (
              <span className="font-mono text-[11px] tabular-nums text-muted-foreground">
                {translate("agent:sanitizerTestedPayloads", {
                  count: sanitizerProof.testedPayloadsCount,
                })}
              </span>
            )}
          </div>
          {sanitizerProof.reasoning && (
            <p className="whitespace-pre-wrap break-words [overflow-wrap:anywhere] text-xs leading-relaxed text-foreground/90">
              {sanitizerProof.reasoning}
            </p>
          )}
          {sanitizerProof.verdict === "bypassable" &&
            sanitizerProof.survivingPayloads.length > 0 && (
              <div className="space-y-1">
                <p className="text-[11px] font-medium text-amber-800 dark:text-amber-200">
                  {translate("agent:sanitizerSurvivingPayloads", {
                    count: sanitizerProof.survivingPayloads.length,
                  })}
                </p>
                <ul className="space-y-1">
                  {sanitizerProof.survivingPayloads.map((entry, idx) => (
                    <li
                      key={idx}
                      className="flex flex-wrap items-baseline gap-x-2 gap-y-0.5 text-[11px]"
                    >
                      <code className="break-all rounded bg-surface-sunken/80 px-1.5 py-0.5 font-mono text-rose-700 dark:text-rose-300">
                        {entry.payload}
                      </code>
                      {entry.reason && (
                        <span className="break-words text-muted-foreground">{entry.reason}</span>
                      )}
                    </li>
                  ))}
                </ul>
              </div>
            )}
        </div>
      )}

      {hasLiveProofBlock && (
        <div
          data-live-http-proof=""
          className="space-y-2 border-l-2 border-success/70 bg-success/5 px-3 py-2.5 text-xs"
        >
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex min-w-0 flex-wrap items-center gap-x-2.5 gap-y-1">
              <span className="font-semibold text-success">
                {translate("agent:liveHttpProofHeading")}
              </span>
              {sharedProofMethod && (
                <span className="font-mono text-[11px] font-semibold text-foreground">
                  {sharedProofMethod}
                </span>
              )}
              {sharedProofUrl && (
                <span className="min-w-0 break-all font-mono text-[11px] text-foreground/90">
                  {sharedProofUrl}
                </span>
              )}
              {sharedProofStatus !== undefined && (
                <span
                  data-live-proof-status={sharedProofStatus}
                  className={cn(
                    "font-mono text-[11px] font-semibold tabular-nums",
                    statusTone(sharedProofStatus, null),
                  )}
                >
                  HTTP {sharedProofStatus}
                </span>
              )}
            </div>
            {curlCommand && (
              <Button
                type="button"
                size="sm"
                variant="outline"
                className="h-7 gap-1.5 border-success/40 bg-background/60 px-2 text-xs hover:border-success/70"
                onClick={() => void handleCopy("curl", curlCommand, "agent:copiedCurl")}
              >
                {copiedKey === "curl" ? (
                  <Check className="size-3 text-emerald-600 dark:text-emerald-400" />
                ) : (
                  <Copy className="size-3" />
                )}
                {translate("agent:copyCurl")}
              </Button>
            )}
          </div>

          {(burpRequest || burpResponse) && (
            <details data-burp-repeater="" className="border-t border-success/25 pt-2">
              <summary className="w-fit cursor-pointer font-mono text-xs font-medium text-primary hover:underline">
                {translate("agent:burpRepeaterToggle")}
              </summary>
              <div className="mt-2 grid gap-2.5 md:grid-cols-2">
                {burpRequest && (
                  <div className="min-w-0 space-y-1">
                    <div className="flex items-center justify-between gap-2">
                      <span className="text-[11px] font-semibold uppercase tracking-wide text-muted-foreground">
                        {translate("agent:burpRepeaterRequestLabel")}
                      </span>
                      <Button
                        type="button"
                        size="sm"
                        variant="ghost"
                        className="h-6 gap-1 px-1.5 text-[11px]"
                        onClick={() =>
                          void handleCopy("burp_request", burpRequest, "agent:copiedBurpRequest")
                        }
                      >
                        {copiedKey === "burp_request" ? (
                          <Check className="size-3 text-emerald-600 dark:text-emerald-400" />
                        ) : (
                          <Copy className="size-3" />
                        )}
                        {translate("agent:burpRepeaterCopyRequest")}
                      </Button>
                    </div>
                    <pre className="max-h-56 overflow-auto whitespace-pre-wrap break-all rounded border border-border/70 bg-card p-2 font-mono text-[11px] text-foreground">
                      {burpRequest}
                    </pre>
                  </div>
                )}
                {burpResponse && (
                  <div className="min-w-0 space-y-1">
                    <div className="flex items-center justify-between gap-2">
                      <span className="text-[11px] font-semibold uppercase tracking-wide text-muted-foreground">
                        {translate("agent:burpRepeaterResponseLabel")}
                      </span>
                      <Button
                        type="button"
                        size="sm"
                        variant="ghost"
                        className="h-6 gap-1 px-1.5 text-[11px]"
                        onClick={() =>
                          void handleCopy("burp_response", burpResponse, "agent:copiedBurpResponse")
                        }
                      >
                        {copiedKey === "burp_response" ? (
                          <Check className="size-3 text-emerald-600 dark:text-emerald-400" />
                        ) : (
                          <Copy className="size-3" />
                        )}
                        {translate("agent:burpRepeaterCopyResponse")}
                      </Button>
                    </div>
                    <pre className="max-h-56 overflow-auto whitespace-pre-wrap break-all rounded border border-border/70 bg-card p-2 font-mono text-[11px] text-foreground">
                      {burpResponse}
                    </pre>
                  </div>
                )}
              </div>
            </details>
          )}
        </div>
      )}

      {/* Request template block with curl / Burp HTTP tab switcher */}
      {activeTemplateCode && !(hasLiveProofBlock && resolvedTab === "curl" && !httpRaw) && (
        <div className="space-y-1.5">
          {hasBothHttpFormats ? (
            <div
              role="tablist"
              aria-label={translate("agent:verificationScriptPoc")}
              className="flex items-center gap-4 border-b border-border/60 text-xs"
            >
              {(["curl", "http_raw"] as const).map((tabKey) => {
                const selected = resolvedTab === tabKey;
                return (
                  <button
                    key={tabKey}
                    type="button"
                    role="tab"
                    aria-selected={selected}
                    onClick={() => setActiveTab(tabKey)}
                    className={cn(
                      "-mb-px border-b-2 pb-1.5 font-mono text-xs transition-colors",
                      selected
                        ? "border-primary font-semibold text-foreground"
                        : "border-transparent text-muted-foreground hover:text-foreground",
                    )}
                  >
                    {translate(
                      tabKey === "curl" ? "agent:verificationTabCurl" : "agent:verificationTabBurp",
                    )}
                  </button>
                );
              })}
            </div>
          ) : (
            <h4 className="font-mono text-[11px] font-semibold uppercase tracking-wide text-muted-foreground">
              {translate(
                resolvedTab === "curl" ? "agent:verificationTabCurl" : "agent:verificationTabBurp",
              )}
            </h4>
          )}
          <EvidenceCode code={activeTemplateCode} />
        </div>
      )}

      {/* Non-HTTP executable or code-level PoC script */}
      {rawScript && (
        <div className="space-y-1.5">
          <h4 className="flex items-center gap-1.5 text-xs font-semibold text-muted-foreground">
            <Terminal className="size-3.5" />
            {translate("agent:verificationScriptPoc")}
          </h4>
          <EvidenceCode code={rawScript} />
        </div>
      )}

      {/* Reproduction / verification steps */}
      {steps.length > 0 && (
        <div className="space-y-1">
          <h4 className="text-xs font-semibold text-muted-foreground">
            {translate("agent:verificationSteps")}
          </h4>
          <ol className="list-decimal space-y-1 pl-5 text-sm">
            {steps.map((step, idx) => (
              <li key={idx} className="whitespace-pre-wrap">
                {step}
              </li>
            ))}
          </ol>
        </div>
      )}

      {/* Expected observation — explicitly distinguished from dynamic execution output */}
      {expectedObservation && (
        <div className="space-y-1 border-l-2 border-amber-500/60 bg-amber-500/5 px-3 py-2">
          <h4 className="text-xs font-semibold text-amber-800 dark:text-amber-200">
            {translate("agent:expectedObservationHeading")}
          </h4>
          <p className="whitespace-pre-wrap text-xs leading-relaxed text-foreground/90">
            {expectedObservation}
          </p>
        </div>
      )}

      {/* Honest framework caveat notice strip on isolated tier_b_script findings */}
      {showFrameworkCaveat && (
        <div
          data-framework-caveat=""
          role="note"
          className="flex items-start gap-2 border-l-2 border-warning/70 bg-warning/5 px-3 py-2 text-xs text-foreground/90"
        >
          <AlertTriangle className="mt-0.5 size-3.5 shrink-0 text-warning" />
          <div className="space-y-0.5 leading-relaxed">
            <p>{translate("agent:verificationFrameworkCaveatNotice")}</p>
            {artifact?.framework_caveat_reason && (
              <p className="text-[11px] text-muted-foreground">
                {artifact.framework_caveat_reason}
              </p>
            )}
          </div>
        </div>
      )}

      {/* Real sandbox execution output — ONLY when dynamically executed and non-empty */}
      {visibleSandboxOutput && (
        <div className="space-y-1.5 border-l-2 border-emerald-500/60 pl-3">
          <h4 className="text-xs font-semibold text-emerald-700 dark:text-emerald-300">
            {translate("agent:sandboxExecutedOutputHeading")}
          </h4>
          <pre className="max-h-60 overflow-auto whitespace-pre-wrap break-all rounded-md border border-border bg-card p-3 font-mono text-xs text-foreground">
            {visibleSandboxOutput}
          </pre>
        </div>
      )}

      {/* v31 Proof Cards (OAST, Z3 Symbolic, Native ASan/UBSan, ReDoS timing curve) */}
      {oastProof && <OastProofCard proof={oastProof} />}
      {symbolicProof && <SymbolicProofCard proof={symbolicProof} />}
      {nativeCrashProof && <NativeCrashProofCard proof={nativeCrashProof} />}
      {redosProof && <RedosCurveProofCard proof={redosProof} />}
      {fuzzProof && <CoverageFuzzerProofCard proof={fuzzProof} />}
      {topologyProof && <MicroserviceTopologyProofCard proof={topologyProof} />}

      {/* Live blind reproduction summary & collapsible sanitized HTTP transcript */}
      {blindRepro && <BlindReproSummaryBlock result={blindRepro} />}
      {showCardConfiguredRoles && (
        <ConfiguredRolesLabel
          configuredRoles={effectiveConfiguredRoles}
          hasRoleCredentials={effectiveHasRoleCredentials}
        />
      )}

      {/* v14/v28 Automated Sandbox Red+Blue Patch Verification strip */}
      {patchInfo && (() => {
        const meta = patchStatusMeta(patchInfo.patch_status, translate);
        const boolText = (val: boolean | null | undefined) =>
          val == null
            ? "—"
            : val
              ? translate("agent:patchYes")
              : translate("agent:patchNo");
        return (
          <div
            data-patch-status={patchInfo.patch_status}
            className="space-y-1 border-t border-border/60 pt-2.5 text-xs"
          >
            <div className="flex flex-wrap items-center justify-between gap-x-3 gap-y-1">
              <div className="flex flex-wrap items-center gap-2">
                <span
                  data-patch-badge={patchInfo.patch_status}
                  className={cn("inline-flex items-center gap-1.5 font-medium", meta.toneClass)}
                >
                  <span aria-hidden="true" className={cn("size-1.5 rounded-full", meta.dotClass)} />
                  {meta.label}
                </span>
                {patchInfo.repaired && (
                  <span
                    data-patch-repaired="true"
                    className="inline-flex items-center gap-1 border border-primary/40 bg-primary/10 px-1.5 py-0.5 font-mono text-[10px] font-medium text-primary"
                  >
                    {translate("agent:patchAutoRepaired")}
                  </span>
                )}
              </div>
              <div className="flex flex-wrap items-center gap-x-3 gap-y-1 font-mono text-[11px] tabular-nums text-muted-foreground">
                <span>
                  {translate("agent:patchBeforeExploit")}: {boolText(patchInfo.before_exploit_succeeded)}
                </span>
                <span>
                  {translate("agent:patchAfterBlocked")}: {boolText(patchInfo.after_exploit_blocked)}
                </span>
                <span>
                  {translate("agent:patchTestsPassed")}: {boolText(patchInfo.tests_passed)}
                </span>
                {patchInfo.language && <span>{patchInfo.language}</span>}
                {patchInfo.duration_ms !== null && <span>{patchInfo.duration_ms} ms</span>}
              </div>
            </div>
            {patchInfo.summary_excerpt && (
              <p className="break-words text-[11px] text-muted-foreground">
                {patchInfo.summary_excerpt}
              </p>
            )}
          </div>
        );
      })()}

      {patchDiffRaw && (
        <VerifiedPatchDiffViewer
          rawDiff={patchDiffRaw}
          findingId={effectiveFinding.id}
          filePath={effectiveFinding.file_path}
          patchVerified={patchInfo?.patch_status === "patch_verified"}
          copied={copiedKey === "patch_diff"}
          onCopy={() => void handleCopy("patch_diff", patchDiffRaw, "agent:patchDiffCopied")}
        />
      )}

      {patchError && (
        <p role="alert" className="text-[11px] text-severity-critical">
          {patchError}
        </p>
      )}

      {/* Grounded evidence references (compact single line) */}
      {evidenceRefs.length > 0 && (
        <p className="font-mono text-[11px] text-muted-foreground">
          <span className="mr-1.5 font-sans text-muted-foreground/80">
            {translate("agent:verificationEvidenceRefs")}:
          </span>
          <span className="break-all">{evidenceRefs.join(" · ")}</span>
        </p>
      )}

      {/* Static template Dual-Proof safety notice */}
      {isStatic && (
        <p className="flex items-start gap-1.5 text-[11px] text-muted-foreground">
          <Info className="mt-0.5 size-3.5 shrink-0 text-amber-600 dark:text-amber-400" />
          <span>{translate("agent:verificationStaticDualProofNote")}</span>
        </p>
      )}

      {/* Interactive Workbench hairline action bar */}
      {canRunInteractiveActions && effectiveTaskId && (
        <div className={cn("flex flex-wrap items-center gap-1.5", hasContent && "border-t border-border/60 pt-2.5")}>
          <Button
            type="button"
            size="sm"
            variant="outline"
            className="h-7 gap-1.5 border-border/70 bg-transparent px-2 text-xs text-foreground hover:border-primary/60 hover:text-primary"
            onClick={() => setBlindReproOpen(true)}
          >
            <Crosshair className="size-3" />
            {translate("agent:verificationActionBlindReproduce")}
          </Button>
          <Button
            type="button"
            size="sm"
            variant="outline"
            className="h-7 gap-1.5 border-border/70 bg-transparent px-2 text-xs text-foreground hover:border-primary/60 hover:text-primary"
            onClick={() => {
              setReplayAutoPack(false);
              setReplayOpen(true);
            }}
          >
            <Play className="size-3" />
            {translate("agent:verificationActionReplayWorkshop", { defaultValue: "重放验证工坊" })}
          </Button>
          <Button
            type="button"
            size="sm"
            variant="outline"
            className="h-7 gap-1.5 border-border/70 bg-transparent px-2 text-xs text-foreground hover:border-primary/60 hover:text-primary"
            onClick={() => setSweepOpen(true)}
          >
            <Radar className="size-3" />
            {translate("agent:verificationActionVariantSweep", { defaultValue: "全仓变体狩猎" })}
          </Button>
          <Button
            type="button"
            size="sm"
            variant="outline"
            className="h-7 gap-1.5 border-border/70 bg-transparent px-2 text-xs text-foreground hover:border-primary/60 hover:text-primary"
            onClick={() => {
              setReplayAutoPack(true);
              setReplayOpen(true);
            }}
          >
            <PackageCheck className="size-3" />
            {translate("agent:verificationActionRegressionPack", { defaultValue: "生成回归补丁包" })}
          </Button>
          <Button
            type="button"
            size="sm"
            variant="outline"
            disabled={verifyingPatch}
            className="h-7 gap-1.5 border-border/70 bg-transparent px-2 text-xs text-foreground hover:border-primary/60 hover:text-primary"
            onClick={() => void handleVerifyPatch()}
          >
            {verifyingPatch ? (
              <Loader2 className="size-3 motion-safe:animate-spin" />
            ) : (
              <ShieldCheck className="size-3" />
            )}
            {verifyingPatch
              ? translate("agent:verifyPatchRunning")
              : translate("agent:verifyPatchInSandboxBtn")}
          </Button>
        </div>
      )}

      {blindReproOpen && effectiveTaskId && (
        <BlindReproduceDialog
          open={blindReproOpen}
          onOpenChange={setBlindReproOpen}
          taskId={effectiveTaskId}
          finding={effectiveFinding}
          configuredRoles={effectiveConfiguredRoles}
          hasRoleCredentials={effectiveHasRoleCredentials}
          onCompleted={(updated) => {
            setLiveOverride(updated);
            onFindingUpdated?.(updated);
            onSlicesExpanded?.();
          }}
        />
      )}

      {replayOpen && effectiveTaskId && (
        <PocReplayWorkshop
          key={`${effectiveTaskId}:${effectiveFinding.id}`}
          open={replayOpen}
          onOpenChange={(next) => {
            setReplayOpen(next);
            if (!next) setReplayAutoPack(false);
          }}
          taskId={effectiveTaskId}
          finding={effectiveFinding}
          initialTab={isStatic && (curlCommand || httpRaw) ? "http_target" : "sandbox"}
          autoGenerateRegressionPack={replayAutoPack}
        />
      )}

      {sweepOpen && effectiveTaskId && (
        <VariantSweepDialog
          open={sweepOpen}
          onOpenChange={setSweepOpen}
          taskId={effectiveTaskId}
          projectId={projectId}
          finding={effectiveFinding}
          onOpenSource={onOpenSource}
          onSlicesExpanded={onSlicesExpanded}
        />
      )}
    </div>
  );
}

