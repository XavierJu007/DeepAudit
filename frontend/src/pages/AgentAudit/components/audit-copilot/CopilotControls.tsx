import { FileCode2, X } from "lucide-react";
import { useTranslation } from "react-i18next";
import { Switch } from "@/components/ui/switch";
import { PRESET_PROMPTS } from "./helpers";

export interface CopilotControlsProps {
  allowSandbox: boolean;
  onAllowSandboxChange: (checked: boolean) => void;
  promoteFindings: boolean;
  onPromoteFindingsChange: (checked: boolean) => void;
  contextLabel: string;
  hasContext: boolean;
  onClearContext?: () => void;
  asking: boolean;
  onSelectPreset: (label: string) => void;
}

export function CopilotControls({
  allowSandbox,
  onAllowSandboxChange,
  promoteFindings,
  onPromoteFindingsChange,
  contextLabel,
  hasContext,
  onClearContext,
  asking,
  onSelectPreset,
}: CopilotControlsProps) {
  const { t: translate } = useTranslation();

  return (
    <>
      {/* Hairline control bar: allow_sandbox & promote_findings toggles */}
      <div className="flex shrink-0 flex-wrap items-center gap-x-5 gap-y-2 border-b border-border/50 bg-background/40 px-4 py-2 text-xs">
        <label className="inline-flex cursor-pointer items-center gap-2 text-foreground/90">
          <Switch
            aria-label={translate("agent:copilotAllowSandbox", { defaultValue: "允许沙箱验证" })}
            checked={allowSandbox}
            onCheckedChange={onAllowSandboxChange}
            className="h-5 w-9 [&_[data-slot=switch-thumb]]:size-3.5 [&_[data-slot=switch-thumb]]:data-[state=checked]:translate-x-4"
          />
          <span>{translate("agent:copilotAllowSandbox", { defaultValue: "允许沙箱验证" })}</span>
        </label>
        <label className="inline-flex cursor-pointer items-center gap-2 text-foreground/90">
          <Switch
            aria-label={translate("agent:copilotPromoteFindings", {
              defaultValue: "自动晋升验证发现",
            })}
            checked={promoteFindings}
            onCheckedChange={onPromoteFindingsChange}
            className="h-5 w-9 [&_[data-slot=switch-thumb]]:size-3.5 [&_[data-slot=switch-thumb]]:data-[state=checked]:translate-x-4"
          />
          <span>
            {translate("agent:copilotPromoteFindings", { defaultValue: "自动晋升验证发现" })}
          </span>
        </label>
      </div>

      {/* Attached source context strip */}
      {hasContext && contextLabel && (
        <div className="flex shrink-0 items-center justify-between gap-2 border-b border-border/50 bg-primary/5 px-4 py-1.5 text-xs">
          <div className="flex min-w-0 items-center gap-1.5">
            <FileCode2 className="size-3.5 shrink-0 text-primary" />
            <span className="truncate font-mono text-[11px] text-foreground" title={contextLabel}>
              {translate("agent:copilotContextBadge", {
                context: contextLabel,
                defaultValue: "上下文：{{context}}",
              })}
            </span>
          </div>
          {onClearContext && (
            <button
              type="button"
              aria-label={translate("agent:copilotClearContext", { defaultValue: "清除上下文" })}
              onClick={onClearContext}
              className="shrink-0 rounded p-0.5 text-muted-foreground hover:bg-surface-hover hover:text-foreground"
            >
              <X className="size-3.5" />
            </button>
          )}
        </div>
      )}

      {/* Preset quick prompts */}
      <div
        aria-label={translate("agent:copilotQuickPromptsLabel", { defaultValue: "快捷追问" })}
        className="flex shrink-0 flex-wrap items-center gap-1.5 border-b border-border/50 px-4 py-2"
      >
        {PRESET_PROMPTS.map((preset) => {
          const label = translate(preset.labelKey, { defaultValue: preset.defaultLabel });
          return (
            <button
              key={preset.id}
              type="button"
              disabled={asking}
              onClick={() => onSelectPreset(label)}
              className="inline-flex h-7 items-center border border-border/70 bg-transparent px-2.5 text-xs text-muted-foreground transition-colors hover:border-primary/60 hover:bg-surface-hover hover:text-foreground disabled:opacity-50"
            >
              {label}
            </button>
          );
        })}
      </div>
    </>
  );
}
