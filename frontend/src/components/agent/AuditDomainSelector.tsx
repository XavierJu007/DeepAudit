import { useTranslation } from "react-i18next";
import { ChoiceIndicator } from "@/components/ui/ChoiceIndicator";
import type { AuditDomain } from "@/shared/api/agentTasks";
import { cn } from "@/shared/utils/utils";

export function inferAuditDomainFromTemplate(
  name?: string | null,
  description?: string | null,
): AuditDomain | null {
  const combined = `${name ?? ""}\n${description ?? ""}`.trim();
  if (!combined) return null;
  if (/代码质量|code\s*quality/i.test(combined) && !/涵盖安全|安全、性能、代码质量|security,\s*performance/i.test(combined)) {
    return "quality";
  }
  if (/性能优化|运行效率|performance\s*(optimization|audit)/i.test(combined) && !/涵盖安全|安全、性能、代码质量|security,\s*performance/i.test(combined)) {
    return "performance";
  }
  if (/安全专项|security\s*audit/i.test(combined) && !/涵盖安全.*代码质量/i.test(combined)) {
    return "security";
  }
  if (/默认代码审计|综合全维度|default\s*code\s*audit|comprehensive/i.test(combined)) {
    return "all";
  }
  return null;
}

interface AuditDomainSelectorProps {
  value: AuditDomain;
  onChange: (value: AuditDomain) => void;
  disabled?: boolean;
}

export default function AuditDomainSelector({
  value,
  onChange,
  disabled = false,
}: AuditDomainSelectorProps) {
  const { t: translate } = useTranslation();

  const options: {
    id: AuditDomain;
    title: string;
    description: string;
  }[] = [
    {
      id: "security",
      title: translate("agent:auditDomainSecurityTitle"),
      description: translate("agent:auditDomainSecurityDesc"),
    },
    {
      id: "quality",
      title: translate("agent:auditDomainQualityTitle"),
      description: translate("agent:auditDomainQualityDesc"),
    },
    {
      id: "performance",
      title: translate("agent:auditDomainPerformanceTitle"),
      description: translate("agent:auditDomainPerformanceDesc"),
    },
    {
      id: "all",
      title: translate("agent:auditDomainAllTitle"),
      description: translate("agent:auditDomainAllDesc"),
    },
  ];

  return (
    <fieldset disabled={disabled} className="space-y-2 border-t border-border/60 pt-3">
      <legend className="mb-1 text-xs font-mono font-bold uppercase text-muted-foreground">
        {translate("agent:auditDomainLabel")}
      </legend>
      <div className="grid grid-cols-1 divide-y divide-border/60 border-y border-border/70 sm:grid-cols-2 sm:divide-y-0">
        {options.map((option, idx) => {
          const selected = value === option.id;
          return (
            <label
              key={option.id}
              data-audit-domain-option={option.id}
              className={cn(
                "flex cursor-pointer items-start gap-2.5 px-2.5 py-2 transition-colors hover:bg-muted/40 focus-within:bg-muted/40",
                idx >= 2 && "sm:border-t sm:border-border/60",
                idx % 2 === 1 && "sm:border-l sm:border-border/60",
                selected && "bg-primary/[0.07]",
                disabled && "cursor-not-allowed opacity-60",
              )}
            >
              <ChoiceIndicator
                type="radio"
                name="audit_domain"
                value={option.id}
                checked={selected}
                onChange={() => onChange(option.id)}
                disabled={disabled}
                className="mt-0.5"
              />
              <span className="min-w-0 flex-1">
                <span className="block font-mono text-xs font-medium text-foreground">
                  {option.title}
                </span>
                <span className="mt-0.5 block text-[11px] leading-snug text-muted-foreground">
                  {option.description}
                </span>
              </span>
            </label>
          );
        })}
      </div>
    </fieldset>
  );
}
