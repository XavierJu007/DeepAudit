import { useTranslation } from "react-i18next";
import { ChevronLeft, ChevronRight } from "lucide-react";
import { Button } from "@/components/ui/button";
import { cn } from "@/shared/utils/utils";
import {
  basename,
  formatDispatchKindLabel,
  formatRoleLabel,
  getRoleStyle,
} from "./helpers";
import type { TaintStepLocation } from "./types";

export interface TaintStepperBarProps {
  steps: TaintStepLocation[];
  activeStep: TaintStepLocation;
  resolvedStepIndex: number;
  onSelectStep: (index: number) => void;
}

export function TaintStepperBar({
  steps,
  activeStep,
  resolvedStepIndex,
  onSelectStep,
}: TaintStepperBarProps) {
  const { t: translate } = useTranslation();
  const activeRoleLabel = formatRoleLabel(activeStep.role, translate);
  const activeDispatchLabel = formatDispatchKindLabel(activeStep.dispatch_kind, translate);
  const activeRoleStyle = getRoleStyle(activeStep.role);

  return (
    <div
      role="region"
      aria-label={translate("agent:sourceDrawerTaintStepperLabel", { defaultValue: "污点路径步进" })}
      className="shrink-0 space-y-2 border-b border-border/60 bg-surface-raised/60 px-4 py-2.5"
    >
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex min-w-0 flex-wrap items-center gap-1.5 text-[11px]">
          <span className="font-mono font-semibold tabular-nums text-foreground">
            {translate("agent:sourceDrawerStepProgress", {
              current: resolvedStepIndex + 1,
              total: steps.length,
              defaultValue: "步骤 {{current}}/{{total}}",
            })}
          </span>
          <span
            className={cn(
              "inline-flex items-center gap-1 rounded-sm border px-1.5 py-0.5 text-[11px] font-medium",
              activeRoleStyle.pill,
            )}
          >
            <span aria-hidden="true" className={cn("size-1.5 rounded-full", activeRoleStyle.dot)} />
            {activeRoleLabel}
          </span>
          {activeDispatchLabel && (
            <span className="inline-flex items-center rounded-sm border border-brand-secondary/40 bg-brand-secondary/10 px-1.5 py-0.5 font-mono text-[10px] font-medium text-brand-secondary">
              {activeDispatchLabel}
            </span>
          )}
          {activeStep.access_path && (
            <span
              title={`${translate("agent:sourceDrawerAccessPath", { defaultValue: "访问路径" })}: ${activeStep.access_path}`}
              className="max-w-xs truncate rounded-sm border border-border/70 bg-surface-sunken px-1.5 py-0.5 font-mono text-[10px] text-foreground/90"
            >
              {activeStep.access_path}
            </span>
          )}
          {activeStep.symbol && (
            <span className="max-w-[12rem] truncate font-mono text-[11px] text-muted-foreground" title={activeStep.symbol}>
              {activeStep.symbol}
            </span>
          )}
        </div>
        <div className="flex shrink-0 items-center gap-1">
          <Button
            type="button"
            size="sm"
            variant="outline"
            disabled={resolvedStepIndex <= 0}
            onClick={() => onSelectStep(resolvedStepIndex - 1)}
            className="h-6 gap-0.5 border-border/70 bg-transparent px-2 text-[11px] shadow-none hover:bg-surface-hover"
          >
            <ChevronLeft className="size-3" />
            <span>{translate("agent:sourceDrawerPrevStep", { defaultValue: "上一步" })}</span>
          </Button>
          <Button
            type="button"
            size="sm"
            variant="outline"
            disabled={resolvedStepIndex >= steps.length - 1}
            onClick={() => onSelectStep(resolvedStepIndex + 1)}
            className="h-6 gap-0.5 border-border/70 bg-transparent px-2 text-[11px] shadow-none hover:bg-surface-hover"
          >
            <span>{translate("agent:sourceDrawerNextStep", { defaultValue: "下一步" })}</span>
            <ChevronRight className="size-3" />
          </Button>
        </div>
      </div>

      <div className="custom-scrollbar flex items-center gap-1.5 overflow-x-auto pb-0.5">
        {steps.map((step, index) => {
          const isActive = index === resolvedStepIndex;
          const chipRole = getRoleStyle(step.role);
          const chipLocation = `${basename(step.file)}:${step.line}`;
          return (
            <button
              key={`${step.file}:${step.line}:${index}`}
              type="button"
              aria-current={isActive ? "step" : undefined}
              aria-label={translate("agent:sourceDrawerGoToStep", {
                index: index + 1,
                location: chipLocation,
                defaultValue: "跳转到步骤 {{index}}：{{location}}",
              })}
              onClick={() => onSelectStep(index)}
              className={cn(
                "inline-flex shrink-0 items-center gap-1.5 rounded-sm border px-2 py-0.5 font-mono text-[11px] transition-colors",
                isActive
                  ? cn(chipRole.pill, "font-semibold")
                  : "border-border/60 bg-background/50 text-muted-foreground hover:bg-surface-hover hover:text-foreground",
              )}
            >
              <span aria-hidden="true" className={cn("size-1.5 rounded-full", chipRole.dot)} />
              <span className="tabular-nums">{index + 1}</span>
              <span className="max-w-[11rem] truncate">{step.symbol || chipLocation}</span>
            </button>
          );
        })}
      </div>
    </div>
  );
}
