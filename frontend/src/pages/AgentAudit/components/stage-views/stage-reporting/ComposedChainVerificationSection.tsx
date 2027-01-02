import { Loader2 } from "lucide-react";
import { useTranslation } from "react-i18next";
import type { ComposedAttackChain } from "@/shared/api/agentTasks";
import { cn } from "@/shared/utils/utils";
import { ComposedAttackChainsSection } from "../../AttackPathGraph";

export interface ComposedChainVerificationSectionProps {
  chains: ComposedAttackChain[];
  legacy: boolean;
  verifyingChainId: string | null;
  chainVerifyError: string | null;
  onSelectFinding: (id: string) => void;
  onVerifyChainLive: (chainId: string) => Promise<void> | void;
}

/** Renders composed attack chain graph cards paired with live verification controls. */
export function ComposedChainVerificationSection({
  chains,
  legacy,
  verifyingChainId,
  chainVerifyError,
  onSelectFinding,
  onVerifyChainLive,
}: ComposedChainVerificationSectionProps) {
  const { t: translate } = useTranslation();

  return (
    <div className="space-y-3">
      <ComposedAttackChainsSection
        chains={chains}
        onSelectFinding={onSelectFinding}
      />
      <section
        data-chain-verification-panel=""
        aria-label={translate("agent:chainVerificationTitle")}
        className="space-y-2 border-b border-border/60 pb-4 text-xs"
      >
        <h4 className="font-semibold text-foreground">
          {translate("agent:chainVerificationTitle")}
        </h4>
        {chainVerifyError && (
          <p role="alert" className="text-[11px] text-severity-critical">
            {chainVerifyError}
          </p>
        )}
        <ul className="divide-y divide-border/40 border-y border-border/50">
          {chains.map((chain, idx) => {
            const isLive =
              chain.live_verified === true ||
              chain.verification_status === "live_verified";
            const isVerifying = Boolean(
              chain.chain_id && verifyingChainId === chain.chain_id,
            );
            const evidenceText =
              typeof chain.live_chain_evidence === "string"
                ? chain.live_chain_evidence.trim()
                : chain.live_chain_evidence
                  ? JSON.stringify(chain.live_chain_evidence)
                  : "";

            return (
              <li
                key={chain.chain_id || `chain-verify-${idx}`}
                data-chain-verification-status={
                  isLive ? "live_verified" : "static_hypothesis"
                }
                className="flex flex-wrap items-center justify-between gap-x-3 gap-y-2 py-2.5"
              >
                <div className="min-w-0 flex-1 space-y-0.5">
                  <div className="flex flex-wrap items-center gap-x-2.5 gap-y-1">
                    <span
                      className={cn(
                        "inline-flex shrink-0 items-center gap-1.5 font-medium",
                        isLive ? "text-success" : "text-warning",
                      )}
                    >
                      <span
                        aria-hidden="true"
                        className={cn(
                          "size-1.5 rounded-full",
                          isLive ? "bg-success" : "bg-warning",
                        )}
                      />
                      {isLive
                        ? translate("agent:chainStatusLiveVerified")
                        : translate("agent:chainStatusStaticHypothesis")}
                    </span>
                    <span className="truncate font-medium text-foreground">
                      {chain.title}
                    </span>
                    {chain.confidence != null && (
                      <span className="font-mono text-[11px] tabular-nums text-muted-foreground">
                        {translate("agent:chainConfidenceLabel")}:{" "}
                        {String(chain.confidence)}
                      </span>
                    )}
                  </div>
                  {evidenceText && (
                    <p className="break-words font-mono text-[11px] text-muted-foreground">
                      {translate("agent:chainEvidenceLabel")}: {evidenceText}
                    </p>
                  )}
                </div>

                {!legacy && chain.chain_id && (
                  <button
                    type="button"
                    disabled={Boolean(verifyingChainId)}
                    onClick={() => void onVerifyChainLive(chain.chain_id)}
                    className="inline-flex h-7 shrink-0 items-center gap-1.5 border border-border/70 bg-transparent px-2.5 text-xs font-medium text-foreground transition-colors hover:border-primary/60 hover:text-primary disabled:cursor-not-allowed disabled:opacity-50"
                  >
                    {isVerifying && (
                      <Loader2 className="size-3 motion-safe:animate-spin" />
                    )}
                    <span>
                      {isVerifying
                        ? translate("agent:chainVerifyingLive")
                        : translate("agent:chainVerifyLiveBtn")}
                    </span>
                  </button>
                )}
              </li>
            );
          })}
        </ul>
      </section>
    </div>
  );
}
