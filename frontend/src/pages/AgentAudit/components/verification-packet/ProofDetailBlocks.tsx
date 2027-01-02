import { useTranslation } from "react-i18next";
import { Link } from "react-router-dom";
import { Check, Copy, ExternalLink } from "lucide-react";
import { Button } from "@/components/ui/button";
import { cn } from "@/shared/utils/utils";
import { statusTone } from "./BlindReproduceDialog";
import type { ResolvedLiveHttpProof } from "./packetModel";
import type {
  ResolvedBrowserLiveProof,
  ResolvedExternalVerification,
  ResolvedSanitizerProof,
} from "./proofExtractors";

export interface PacketProofDetailBlocksProps {
  externalVerification: ResolvedExternalVerification | null;
  browserLiveProof: ResolvedBrowserLiveProof | null;
  sanitizerProof: ResolvedSanitizerProof | null;
  liveHttpProof: ResolvedLiveHttpProof | null;
  curlCommand: string | null;
  copiedKey: string | null;
  onCopy: (key: string, value: string, successKey: string) => void;
}

export function PacketProofDetailBlocks({
  externalVerification,
  browserLiveProof,
  sanitizerProof,
  liveHttpProof,
  curlCommand,
  copiedKey,
  onCopy,
}: PacketProofDetailBlocksProps) {
  const { t: translate } = useTranslation();

  return (
    <>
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
              <code className="font-mono text-[11px] text-foreground">{browserLiveProof.mode}</code>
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

      {liveHttpProof && (
        <div
          data-live-http-proof=""
          className="space-y-2 border-l-2 border-success/70 bg-success/5 px-3 py-2.5 text-xs"
        >
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex min-w-0 flex-wrap items-center gap-x-2.5 gap-y-1">
              <span className="font-semibold text-success">
                {translate("agent:liveHttpProofHeading")}
              </span>
              {liveHttpProof.method && (
                <span className="font-mono text-[11px] font-semibold text-foreground">
                  {liveHttpProof.method}
                </span>
              )}
              {liveHttpProof.url && (
                <span className="min-w-0 break-all font-mono text-[11px] text-foreground/90">
                  {liveHttpProof.url}
                </span>
              )}
              {liveHttpProof.statusCode !== undefined && (
                <span
                  data-live-proof-status={liveHttpProof.statusCode}
                  className={cn(
                    "font-mono text-[11px] font-semibold tabular-nums",
                    statusTone(liveHttpProof.statusCode, null),
                  )}
                >
                  HTTP {liveHttpProof.statusCode}
                </span>
              )}
            </div>
            {curlCommand && (
              <Button
                type="button"
                size="sm"
                variant="outline"
                className="h-7 gap-1.5 border-success/40 bg-background/60 px-2 text-xs hover:border-success/70"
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
          </div>

          {(liveHttpProof.burpRequest || liveHttpProof.burpResponse) && (
            <details data-burp-repeater="" className="border-t border-success/25 pt-2">
              <summary className="w-fit cursor-pointer font-mono text-xs font-medium text-primary hover:underline">
                {translate("agent:burpRepeaterToggle")}
              </summary>
              <div className="mt-2 grid gap-2.5 md:grid-cols-2">
                {liveHttpProof.burpRequest && (() => {
                  const burpRequest = liveHttpProof.burpRequest;
                  return (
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
                            onCopy("burp_request", burpRequest, "agent:copiedBurpRequest")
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
                  );
                })()}
                {liveHttpProof.burpResponse && (() => {
                  const burpResponse = liveHttpProof.burpResponse;
                  return (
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
                            onCopy("burp_response", burpResponse, "agent:copiedBurpResponse")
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
                  );
                })()}
              </div>
            </details>
          )}
        </div>
      )}
    </>
  );
}
