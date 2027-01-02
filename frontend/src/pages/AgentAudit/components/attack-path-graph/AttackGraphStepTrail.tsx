import { useTranslation } from "react-i18next";
import { cn } from "@/shared/utils/utils";
import type { TaintStepLocation } from "./types";

export interface AttackGraphStepTrailProps {
  taintSteps: TaintStepLocation[];
  stepNodeIds: string[];
  selectedNodeId: string | null;
  onSelectStep: (step: TaintStepLocation, stepIndex: number, nodeId: string) => void;
}

export function AttackGraphStepTrail({
  taintSteps,
  stepNodeIds,
  selectedNodeId,
  onSelectStep,
}: AttackGraphStepTrailProps) {
  const { t: translate } = useTranslation();

  return (
    <ol
      aria-label={translate("agent:attackGraphStepTrail", { defaultValue: "Call-chain steps" })}
      data-testid="attack-graph-step-trail"
      className="flex flex-wrap items-center gap-1.5 border-t border-border/50 pt-2 text-[11px]"
    >
      {taintSteps.map((step, idx) => {
        const nodeId = stepNodeIds[idx];
        const isActive = selectedNodeId === nodeId;
        return (
          <li key={`${nodeId}-${idx}`} className="inline-flex items-center gap-1.5">
            {idx > 0 && <span aria-hidden="true" className="text-muted-foreground">→</span>}
            <button
              type="button"
              data-step-index={idx}
              data-step-role={step.role}
              aria-pressed={isActive}
              onClick={() => onSelectStep(step, idx, nodeId)}
              className={cn(
                "inline-flex items-center gap-1.5 rounded border px-2 py-0.5 font-mono transition-colors",
                isActive
                  ? "border-primary bg-primary/10 text-foreground"
                  : "border-border/70 text-muted-foreground hover:border-primary/50 hover:text-foreground",
              )}
            >
              <span className="tabular-nums">{idx + 1}.</span>
              <span className="break-all">{step.symbol || step.file}</span>
              <span className="tabular-nums text-muted-foreground">:{step.line}</span>
            </button>
          </li>
        );
      })}
    </ol>
  );
}
