import { useState } from "react";
import { useTranslation } from "react-i18next";
import { Info } from "lucide-react";
import { toast } from "sonner";
import {
  verifyFindingPatch,
  type AgentFinding,
  type PatchVerificationOutcome,
} from "@/shared/api/agentTasks";
import { copyToClipboard } from "@/shared/utils/utils";
import { PocReplayWorkshop } from "./PocReplayWorkshop";
import { VariantSweepDialog } from "./VariantSweepDialog";
import {
  BlindReproduceDialog,
  BlindReproSummaryBlock,
  ConfiguredRolesLabel,
  extractApiErrorDetail,
} from "./verification-packet/BlindReproduceDialog";
import { VerifiedPatchDiffViewer } from "./verification-packet/diffViewer";
import {
  PacketActionBar,
  PacketTemplateSections,
  PatchVerificationStrip,
} from "./verification-packet/PacketBodySections";
import { PacketHeaderStrip } from "./verification-packet/PacketHeaderStrip";
import { buildVerificationPacketViewModel } from "./verification-packet/packetModel";
import { PacketProofDetailBlocks } from "./verification-packet/ProofDetailBlocks";
import {
  patchStatusMeta,
  type VerificationPacketCardProps,
} from "./verification-packet/proofExtractors";
import {
  CoverageFuzzerProofCard,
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

  const model = buildVerificationPacketViewModel({
    effectiveFinding,
    taskId,
    legacy,
    configuredRoles,
    hasRoleCredentials,
    patchOutcomeOverride,
  });

  if (!model.hasContent && !model.canRunInteractiveActions) return null;

  const { effectiveTaskId, patchDiffRaw } = model;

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

  const triggerCopy = (key: string, value: string, successKey: string) => {
    void handleCopy(key, value, successKey);
  };

  return (
    <div className="space-y-3 border-y border-border/70 py-3">
      {model.hasHeaderStrip && (
        <PacketHeaderStrip
          legacy={legacy}
          confirmationState={model.confirmationState}
          isLiveVerified={model.isLiveVerified}
          isUnreproducible={model.isUnreproducible}
          isReportIncomplete={model.isReportIncomplete}
          isStatic={model.isStatic}
          isSandbox={model.isSandbox}
          externalVerification={model.externalVerification}
          browserLiveProof={model.browserLiveProof}
          sanitizerProof={model.sanitizerProof}
          provenanceMeta={model.provenanceMeta}
          hasLiveProofBlock={model.hasLiveProofBlock}
          curlCommand={model.curlCommand}
          httpRaw={model.httpRaw}
          rawScript={model.rawScript}
          steps={model.steps}
          copiedKey={copiedKey}
          onCopy={triggerCopy}
        />
      )}

      <PacketProofDetailBlocks
        externalVerification={model.externalVerification}
        browserLiveProof={model.browserLiveProof}
        sanitizerProof={model.sanitizerProof}
        liveHttpProof={model.liveHttpProof}
        curlCommand={model.curlCommand}
        copiedKey={copiedKey}
        onCopy={triggerCopy}
      />

      <PacketTemplateSections
        activeTab={activeTab}
        onActiveTabChange={setActiveTab}
        hasLiveProofBlock={model.hasLiveProofBlock}
        curlCommand={model.curlCommand}
        httpRaw={model.httpRaw}
        rawScript={model.rawScript}
        steps={model.steps}
        expectedObservation={model.expectedObservation}
        showFrameworkCaveat={model.showFrameworkCaveat}
        frameworkCaveatReason={model.frameworkCaveatReason}
        visibleSandboxOutput={model.visibleSandboxOutput}
      />

      {/* v31 Proof Cards (OAST, Z3 Symbolic, Native ASan/UBSan, ReDoS timing curve) */}
      {model.oastProof && <OastProofCard proof={model.oastProof} />}
      {model.symbolicProof && <SymbolicProofCard proof={model.symbolicProof} />}
      {model.nativeCrashProof && <NativeCrashProofCard proof={model.nativeCrashProof} />}
      {model.redosProof && <RedosCurveProofCard proof={model.redosProof} />}
      {model.fuzzProof && <CoverageFuzzerProofCard proof={model.fuzzProof} />}
      {model.topologyProof && <MicroserviceTopologyProofCard proof={model.topologyProof} />}

      {/* Live blind reproduction summary & collapsible sanitized HTTP transcript */}
      {model.blindRepro && <BlindReproSummaryBlock result={model.blindRepro} />}
      {model.showCardConfiguredRoles && (
        <ConfiguredRolesLabel
          configuredRoles={model.effectiveConfiguredRoles}
          hasRoleCredentials={model.effectiveHasRoleCredentials}
        />
      )}

      {/* v14/v28 Automated Sandbox Red+Blue Patch Verification strip */}
      {model.patchInfo && <PatchVerificationStrip patchInfo={model.patchInfo} />}

      {patchDiffRaw && (
        <VerifiedPatchDiffViewer
          rawDiff={patchDiffRaw}
          findingId={effectiveFinding.id}
          filePath={effectiveFinding.file_path}
          patchVerified={model.patchInfo?.patch_status === "patch_verified"}
          copied={copiedKey === "patch_diff"}
          onCopy={() => triggerCopy("patch_diff", patchDiffRaw, "agent:patchDiffCopied")}
        />
      )}

      {patchError && (
        <p role="alert" className="text-[11px] text-severity-critical">
          {patchError}
        </p>
      )}

      {/* Grounded evidence references (compact single line) */}
      {model.evidenceRefs.length > 0 && (
        <p className="font-mono text-[11px] text-muted-foreground">
          <span className="mr-1.5 font-sans text-muted-foreground/80">
            {translate("agent:verificationEvidenceRefs")}:
          </span>
          <span className="break-all">{model.evidenceRefs.join(" · ")}</span>
        </p>
      )}

      {/* Static template Dual-Proof safety notice */}
      {model.isStatic && (
        <p className="flex items-start gap-1.5 text-[11px] text-muted-foreground">
          <Info className="mt-0.5 size-3.5 shrink-0 text-amber-600 dark:text-amber-400" />
          <span>{translate("agent:verificationStaticDualProofNote")}</span>
        </p>
      )}

      {/* Interactive Workbench hairline action bar */}
      {model.canRunInteractiveActions && effectiveTaskId && (
        <PacketActionBar
          hasContent={model.hasContent}
          verifyingPatch={verifyingPatch}
          onOpenBlindRepro={() => setBlindReproOpen(true)}
          onOpenReplayWorkshop={() => {
            setReplayAutoPack(false);
            setReplayOpen(true);
          }}
          onOpenVariantSweep={() => setSweepOpen(true)}
          onOpenRegressionPack={() => {
            setReplayAutoPack(true);
            setReplayOpen(true);
          }}
          onVerifyPatch={() => void handleVerifyPatch()}
        />
      )}

      {blindReproOpen && effectiveTaskId && (
        <BlindReproduceDialog
          open={blindReproOpen}
          onOpenChange={setBlindReproOpen}
          taskId={effectiveTaskId}
          finding={effectiveFinding}
          configuredRoles={model.effectiveConfiguredRoles}
          hasRoleCredentials={model.effectiveHasRoleCredentials}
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
          initialTab={
            model.isStatic && (model.curlCommand || model.httpRaw) ? "http_target" : "sandbox"
          }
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
