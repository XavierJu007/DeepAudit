import { useTranslation } from "react-i18next";
import { Check, Copy, ExternalLink, Globe, ShieldAlert, ShieldCheck } from "lucide-react";
import { Button } from "@/components/ui/button";
import { cn } from "@/shared/utils/utils";
import type { ProvenanceMetaItem } from "./packetModel";
import type {
  ResolvedBrowserLiveProof,
  ResolvedExternalVerification,
  ResolvedSanitizerProof,
} from "./proofExtractors";

export interface PacketHeaderStripProps {
  legacy: boolean;
  confirmationState: "confirmed" | "needs_review" | "rejected_fp";
  isLiveVerified: boolean;
  isUnreproducible: boolean;
  isReportIncomplete: boolean;
  isStatic: boolean;
  isSandbox: boolean;
  externalVerification: ResolvedExternalVerification | null;
  browserLiveProof: ResolvedBrowserLiveProof | null;
  sanitizerProof: ResolvedSanitizerProof | null;
  provenanceMeta: ProvenanceMetaItem[];
  hasLiveProofBlock: boolean;
  curlCommand: string | null;
  httpRaw: string | null;
  rawScript: string | null;
  steps: string[];
  copiedKey: string | null;
  onCopy: (key: string, value: string, successKey: string) => void;
}

export function PacketHeaderStrip({
  legacy,
  confirmationState,
  isLiveVerified,
  isUnreproducible,
  isReportIncomplete,
  isStatic,
  isSandbox,
  externalVerification,
  browserLiveProof,
  sanitizerProof,
  provenanceMeta,
  hasLiveProofBlock,
  curlCommand,
  httpRaw,
  rawScript,
  steps,
  copiedKey,
  onCopy,
}: PacketHeaderStripProps) {
  const { t: translate } = useTranslation();
  const formattedSteps = steps.map((step, idx) => `${idx + 1}. ${step}`).join("\n");

  return (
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
            {provenanceMeta.map((item) => {
              const label = translate(item.labelKey);
              return (
                <div key={item.labelKey} className="inline-flex items-baseline gap-1">
                  <dt className="text-muted-foreground/80">{label}:</dt>
                  <dd className="break-all text-foreground/90">{item.value}</dd>
                </div>
              );
            })}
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
            onClick={() => onCopy("curl", curlCommand, "agent:copiedCurl")}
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
            onClick={() => onCopy("http_raw", httpRaw, "agent:copiedBurpHttp")}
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
            onClick={() => onCopy("script", rawScript, "agent:copiedScript")}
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
            onClick={() => onCopy("steps", formattedSteps, "agent:copiedSteps")}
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
  );
}
