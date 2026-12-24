import { useTranslation } from "react-i18next";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import type { PromptTemplate } from "@/shared/api/prompts";

export const BUILTIN_PROMPT_TEMPLATE_VALUE = "__builtin__";

export interface PromptTemplateSelectorProps {
  templates: PromptTemplate[];
  value: string;
  onChange: (value: string) => void;
  disabled?: boolean;
  allowBuiltinDefault?: boolean;
  id?: string;
}

export function PromptTemplateSelector({
  templates,
  value,
  onChange,
  disabled = false,
  allowBuiltinDefault = true,
  id = "agent-prompt-template-select",
}: PromptTemplateSelectorProps) {
  const { t: translate } = useTranslation();
  const effectiveValue =
    value || (allowBuiltinDefault ? BUILTIN_PROMPT_TEMPLATE_VALUE : templates[0]?.id || "");
  const selected =
    effectiveValue !== BUILTIN_PROMPT_TEMPLATE_VALUE
      ? templates.find(pt => pt.id === effectiveValue)
      : undefined;

  return (
    <div className="space-y-1.5 border-t border-border/60 pt-3">
      <Label
        htmlFor={id}
        className="block font-mono text-xs font-bold uppercase text-muted-foreground"
      >
        {translate("agent:promptTemplateLabel")}
      </Label>
      <Select value={effectiveValue} onValueChange={onChange} disabled={disabled}>
        <SelectTrigger
          id={id}
          aria-label={translate("agent:promptTemplateLabel")}
          className="h-9 cyber-input font-mono text-xs"
        >
          <SelectValue placeholder={translate("audit:selectPromptTemplate")} />
        </SelectTrigger>
        <SelectContent className="cyber-dialog border-border max-h-72">
          {allowBuiltinDefault && (
            <SelectItem value={BUILTIN_PROMPT_TEMPLATE_VALUE} className="font-mono text-xs">
              {translate("agent:promptTemplateBuiltin")}
            </SelectItem>
          )}
          {templates.map(pt => (
            <SelectItem key={pt.id} value={pt.id} className="font-mono text-xs">
              {pt.name} {pt.is_default ? translate("audit:default") : ""}
            </SelectItem>
          ))}
        </SelectContent>
      </Select>
      <p className="text-[11px] leading-relaxed text-muted-foreground">
        {effectiveValue === BUILTIN_PROMPT_TEMPLATE_VALUE
          ? translate("agent:promptTemplateBuiltinHint")
          : selected?.description || translate("agent:promptTemplateHint")}
      </p>
    </div>
  );
}

export default PromptTemplateSelector;
