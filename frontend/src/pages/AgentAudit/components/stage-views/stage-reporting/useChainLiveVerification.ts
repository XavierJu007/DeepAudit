import { isAxiosError } from "axios";
import { useMemo, useState } from "react";
import { useTranslation } from "react-i18next";
import { toast } from "sonner";
import {
  type AgentTask,
  type ComposedAttackChain,
  verifyChainLive,
} from "@/shared/api/agentTasks";
import { asComposedAttackChains } from "../helpers";

export interface UseChainLiveVerificationResult {
  mergedChains: ComposedAttackChain[];
  verifyingChainId: string | null;
  chainVerifyError: string | null;
  handleVerifyChainLive: (chainId: string) => Promise<void>;
}

/** Manages composed attack chain live-verification overrides and request lifecycle. */
export function useChainLiveVerification(
  task: AgentTask,
): UseChainLiveVerificationResult {
  const { t: translate } = useTranslation();

  const composedChains = useMemo(
    () => asComposedAttackChains(task.repo_stats?.composed_attack_chains),
    [task.repo_stats],
  );
  const [chainOverrides, setChainOverrides] = useState<
    Record<string, Partial<ComposedAttackChain>>
  >({});
  const [verifyingChainId, setVerifyingChainId] = useState<string | null>(null);
  const [chainVerifyError, setChainVerifyError] = useState<string | null>(null);

  const mergedChains = useMemo(
    () =>
      composedChains.map((chain) =>
        chain.chain_id && chainOverrides[chain.chain_id]
          ? { ...chain, ...chainOverrides[chain.chain_id] }
          : chain,
      ),
    [composedChains, chainOverrides],
  );

  async function handleVerifyChainLive(chainId: string) {
    if (!chainId || verifyingChainId) return;
    setVerifyingChainId(chainId);
    setChainVerifyError(null);
    try {
      const updated = await verifyChainLive(task.id, chainId);
      setChainOverrides((prev) => ({
        ...prev,
        [chainId]: {
          ...prev[chainId],
          verification_status: updated.verification_status ?? "static_hypothesis",
          live_verified: Boolean(updated.live_verified),
          confidence: updated.confidence ?? prev[chainId]?.confidence,
          live_chain_evidence:
            updated.live_chain_evidence ?? prev[chainId]?.live_chain_evidence,
        },
      }));
      const statusLabel =
        updated.live_verified || updated.verification_status === "live_verified"
          ? translate("agent:chainStatusLiveVerified")
          : translate("agent:chainStatusStaticHypothesis");
      toast.success(
        translate("agent:chainVerifyLiveSuccess", { status: statusLabel }),
      );
    } catch (error) {
      const detail =
        isAxiosError(error) && typeof error.response?.data?.detail === "string"
          ? error.response.data.detail.trim()
          : error instanceof Error
            ? error.message.trim()
            : "";
      const message = detail || translate("agent:chainVerifyLiveFailed");
      setChainVerifyError(message);
      toast.error(message);
    } finally {
      setVerifyingChainId(null);
    }
  }

  return {
    mergedChains,
    verifyingChainId,
    chainVerifyError,
    handleVerifyChainLive,
  };
}
