import { useTranslation } from "react-i18next";
import { ChoiceIndicator } from "@/components/ui/ChoiceIndicator";
import type { AuditProfile } from "@/shared/api/agentTasks";
import { cn } from "@/shared/utils/utils";

interface AuditDepthSelectorProps {
  value: AuditProfile;
  onChange: (value: AuditProfile) => void;
  disabled?: boolean;
}

export default function AuditDepthSelector({
  value,
  onChange,
  disabled = false,
}: AuditDepthSelectorProps) {
  const { t: translate } = useTranslation();

  const options: {
    id: AuditProfile;
    title: string;
    description: string;
    recommended?: boolean;
  }[] = [
    {
      id: "quick",
      title: translate("agent:auditDepthQuickTitle"),
      description: translate("agent:auditDepthQuickDesc"),
    },
    {
      id: "standard",
      title: translate("agent:auditDepthStandardTitle"),
      description: translate("agent:auditDepthStandardDesc"),
      recommended: true,
    },
    {
      id: "deep",
      title: translate("agent:auditDepthDeepTitle"),
      description: translate("agent:auditDepthDeepDesc"),
    },
    {
      id: "ensemble",
      title: translate("agent:auditDepthEnsembleTitle"),
      description: translate("agent:auditDepthEnsembleDesc"),
    },
  ];

  return (
    <fieldset disabled={disabled} className="space-y-2">
      <legend className="mb-1 text-xs font-mono font-bold uppercase text-muted-foreground">
        {translate("agent:auditDepth")}
      </legend>
      <div className="divide-y divide-border/60 border-y border-border/70">
        {options.map((option) => {
          const selected = value === option.id;
          return (
            <label
              key={option.id}
              className={cn(
                "flex cursor-pointer items-start gap-3 px-2 py-2.5 transition-colors hover:bg-muted/40 focus-within:bg-muted/40",
                selected && "bg-primary/[0.07]",
                disabled && "cursor-not-allowed opacity-60"
              )}
            >
              <ChoiceIndicator
                type="radio"
                name="audit_profile"
                value={option.id}
                checked={selected}
                onChange={() => onChange(option.id)}
                disabled={disabled}
                className="mt-0.5"
              />
              <span className="min-w-0 flex-1">
                <span className="flex flex-wrap items-center gap-2 font-mono text-sm font-medium text-foreground">
                  <span>{option.title}</span>
                  {option.recommended && (
                    <span className="inline-flex items-center gap-1 text-[11px] font-normal text-primary">
                      <span aria-hidden="true" className="h-1.5 w-1.5 rounded-full bg-primary" />
                      {translate("agent:auditDepthRecommended")}
                    </span>
                  )}
                </span>
                <span className="mt-0.5 block text-xs leading-relaxed text-muted-foreground">
                  {option.description}
                </span>
              </span>
            </label>
          );
        })}
      </div>
      <p className="border-l-2 border-primary/50 pl-2.5 text-xs leading-relaxed text-muted-foreground">
        {translate("agent:auditDepthReconNote")}
      </p>
    </fieldset>
  );
}
