import { useState } from "react";
import { useTranslation } from "react-i18next";
import { AlertTriangle, ArrowUpRight, Check, Copy, Link2 } from "lucide-react";
import { toast } from "sonner";
import type { ComposedAttackChain } from "@/shared/api/agentTasks";
import { cn, copyToClipboard } from "@/shared/utils/utils";
import { locationLabel } from "../../workbench";
import { Severity, Tag } from "../WorkbenchUI";
import type { ComposedAttackChainsSectionProps } from "./types";

const CONFIDENCE_STYLE: Record<
  ComposedAttackChain["chain_confidence"],
  { border: string; dot: string; text: string; labelKey: string }
> = {
  confirmed: {
    border: "border-l-emerald-500",
    dot: "bg-emerald-500",
    text: "text-emerald-700 dark:text-emerald-300",
    labelKey: "agent:composedChainConfidenceConfirmed",
  },
  supported: {
    border: "border-l-sky-500",
    dot: "bg-sky-500",
    text: "text-sky-700 dark:text-sky-300",
    labelKey: "agent:composedChainConfidenceSupported",
  },
  candidate: {
    border: "border-l-amber-500",
    dot: "bg-amber-500",
    text: "text-amber-700 dark:text-amber-300",
    labelKey: "agent:composedChainConfidenceCandidate",
  },
};

export function ComposedAttackChainsSection({
  chains,
  onSelectFinding,
  className,
}: ComposedAttackChainsSectionProps) {
  const { t: translate } = useTranslation();
  const [copiedId, setCopiedId] = useState<string | null>(null);

  if (chains.length === 0) return null;

  async function handleCopyFindingId(findingId: string) {
    try {
      await copyToClipboard(findingId);
      setCopiedId(findingId);
      toast.success(translate("agent:copied"));
      setTimeout(() => setCopiedId((curr) => (curr === findingId ? null : curr)), 1500);
    } catch {
      toast.error(translate("agent:copyFailed"));
    }
  }

  return (
    <section
      aria-label={translate("agent:composedChainsTitle")}
      className={cn("space-y-3 border-b border-border/70 pb-5", className)}
    >
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h3 className="flex items-center gap-2 text-sm font-semibold text-foreground">
          <Link2 className="size-4 text-primary" />
          {translate("agent:composedChainsTitle")}
          <Tag>{chains.length}</Tag>
        </h3>
      </div>

      <div className="space-y-3">
        {chains.map((chain, chainIdx) => {
          const conf = CONFIDENCE_STYLE[chain.chain_confidence] ?? CONFIDENCE_STYLE.candidate;
          const steps = Array.isArray(chain.steps)
            ? [...chain.steps].sort((a, b) => a.step - b.step)
            : [];
          const sharedAssets = Array.isArray(chain.shared_assets)
            ? chain.shared_assets.filter((item) => typeof item === "string" && item.trim().length > 0)
            : [];
          const assumptions = Array.isArray(chain.unproven_assumptions)
            ? chain.unproven_assumptions.filter((item) => typeof item === "string" && item.trim().length > 0)
            : [];
          const primitives = Array.isArray(chain.primitives)
            ? chain.primitives.filter((item) => typeof item === "string" && item.trim().length > 0)
            : [];

          return (
            <article
              key={chain.chain_id || `composed-${chainIdx}`}
              data-chain-confidence={chain.chain_confidence}
              className={cn(
                "space-y-3 border border-border/70 border-l-2 bg-card/60 p-3.5 text-xs",
                conf.border,
              )}
            >
              <div className="flex flex-wrap items-baseline justify-between gap-2">
                <div className="flex min-w-0 flex-1 flex-wrap items-center gap-x-2.5 gap-y-1">
                  <Severity value={(chain.composite_severity || "high").toLowerCase()} />
                  <span className={cn("inline-flex items-center gap-1.5 font-medium", conf.text)}>
                    <span aria-hidden="true" className={cn("h-1.5 w-1.5 rounded-full", conf.dot)} />
                    {translate(conf.labelKey)}
                  </span>
                  <h4 className="break-words text-sm font-semibold text-foreground">
                    {chain.title}
                  </h4>
                </div>
                {chain.chain_id && (
                  <span className="font-mono text-[11px] text-muted-foreground">
                    {chain.chain_id}
                  </span>
                )}
              </div>

              {primitives.length > 0 && (
                <p className="font-mono text-[11px] text-muted-foreground">
                  {primitives.join(" → ")}
                </p>
              )}

              {chain.narrative && (
                <p className="whitespace-pre-wrap leading-relaxed text-foreground/90">
                  {chain.narrative}
                </p>
              )}

              {steps.length > 0 && (
                <div className="space-y-1.5">
                  <h5 className="text-[11px] font-semibold uppercase tracking-wide text-muted-foreground">
                    {translate("agent:composedChainSteps")}
                  </h5>
                  <ol className="divide-y divide-border/50 border-y border-border/60">
                    {steps.map((step, stepIdx) => {
                      const loc = locationLabel(step.file_path ?? null, step.line_start ?? null);
                      const isCopied = copiedId === step.finding_id;
                      return (
                        <li
                          key={`${step.finding_id || "step"}-${step.step}-${stepIdx}`}
                          className="flex flex-wrap items-center justify-between gap-2 py-2"
                        >
                          <div className="flex min-w-0 flex-1 flex-wrap items-center gap-x-2 gap-y-1">
                            <span className="font-mono tabular-nums text-muted-foreground">
                              {step.step}.
                            </span>
                            <Severity value={(step.severity || "medium").toLowerCase()} />
                            {step.primitive && (
                              <span className="font-mono text-[11px] text-primary">
                                {step.primitive}
                              </span>
                            )}
                            <span className="break-words font-medium text-foreground">
                              {step.title}
                            </span>
                          </div>
                          <div className="flex flex-wrap items-center gap-2 font-mono text-[11px] text-muted-foreground">
                            {loc && <span className="break-all">{loc}</span>}
                            {step.finding_id &&
                              (onSelectFinding ? (
                                <button
                                  type="button"
                                  onClick={() => onSelectFinding(step.finding_id)}
                                  className="inline-flex items-center gap-1 border border-border/70 px-1.5 py-0.5 text-[11px] text-primary transition-colors hover:bg-surface-hover"
                                  aria-label={`${translate("agent:composedChainFocusFinding")} ${step.finding_id}`}
                                >
                                  <span>{step.finding_id}</span>
                                  <ArrowUpRight className="size-3" />
                                </button>
                              ) : (
                                <button
                                  type="button"
                                  onClick={() => void handleCopyFindingId(step.finding_id)}
                                  className="inline-flex items-center gap-1 border border-border/70 px-1.5 py-0.5 text-[11px] text-muted-foreground transition-colors hover:text-foreground"
                                  aria-label={`${translate("agent:composedChainCopyFindingId")} ${step.finding_id}`}
                                >
                                  <span>{step.finding_id}</span>
                                  {isCopied ? (
                                    <Check className="size-3 text-emerald-600 dark:text-emerald-400" />
                                  ) : (
                                    <Copy className="size-3" />
                                  )}
                                </button>
                              ))}
                          </div>
                        </li>
                      );
                    })}
                  </ol>
                </div>
              )}

              {sharedAssets.length > 0 && (
                <div className="flex flex-wrap items-baseline gap-x-2 gap-y-1 text-xs">
                  <span className="font-semibold text-muted-foreground">
                    {translate("agent:composedChainSharedAssets")}:
                  </span>
                  <span className="break-all font-mono text-[11px] text-foreground">
                    {sharedAssets.join(" · ")}
                  </span>
                </div>
              )}

              {assumptions.length > 0 && (
                <div
                  className={cn(
                    "space-y-1 border-l-2 px-3 py-2",
                    chain.chain_confidence === "candidate"
                      ? "border-amber-500/75 bg-amber-500/5 text-amber-800 dark:text-amber-200"
                      : "border-border bg-surface-sunken text-muted-foreground",
                  )}
                >
                  <h5 className="flex items-center gap-1.5 text-[11px] font-semibold">
                    <AlertTriangle className="size-3.5 shrink-0 text-amber-600 dark:text-amber-400" />
                    {translate("agent:composedChainUnprovenAssumptions")}
                  </h5>
                  <ul className="list-disc space-y-0.5 pl-4">
                    {assumptions.map((item, idx) => (
                      <li key={idx} className="whitespace-pre-wrap">
                        {item}
                      </li>
                    ))}
                  </ul>
                </div>
              )}
            </article>
          );
        })}
      </div>
    </section>
  );
}
