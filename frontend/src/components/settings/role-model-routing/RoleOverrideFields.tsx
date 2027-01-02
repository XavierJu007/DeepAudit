import { Eye, EyeOff } from "lucide-react";
import { useTranslation } from "react-i18next";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import type { LLMProvider, ModelRoutingRole } from "@/shared/api/llmConfig";
import { INHERIT_PROVIDER_VALUE } from "./helpers";
import type { RoleDraft } from "./types";

interface RoleOverrideFieldsProps {
  role: ModelRoutingRole;
  roleLabel: string;
  entry: RoleDraft;
  providers: LLMProvider[];
  showKey: boolean;
  disabled: boolean;
  onFieldChange: (role: ModelRoutingRole, field: keyof RoleDraft, value: string) => void;
  onToggleKeyRevealed: (role: ModelRoutingRole) => void;
}

/**
 * Editable provider, model, baseUrl, and masked apiKey inputs for one routing role.
 */
export function RoleOverrideFields({
  role,
  roleLabel,
  entry,
  providers,
  showKey,
  disabled,
  onFieldChange,
  onToggleKeyRevealed,
}: RoleOverrideFieldsProps) {
  const { t: translate } = useTranslation();
  const hasCustomProvider =
    Boolean(entry.provider) && !providers.some(provider => provider.id === entry.provider);

  return (
    <div
      id={`role-routing-panel-${role}`}
      className="mt-3 grid grid-cols-1 gap-3 border-l-2 border-primary/45 pl-3.5 sm:grid-cols-2"
    >
      <div className="space-y-1">
        <Label
          htmlFor={`role-routing-provider-${role}`}
          className="text-[11px] font-mono uppercase text-muted-foreground"
        >
          {translate("agent:roleRoutingProviderLabel")}
        </Label>
        <Select
          value={entry.provider || INHERIT_PROVIDER_VALUE}
          disabled={disabled}
          onValueChange={value =>
            onFieldChange(
              role,
              "provider",
              value === INHERIT_PROVIDER_VALUE ? "" : value,
            )
          }
        >
          <SelectTrigger
            id={`role-routing-provider-${role}`}
            aria-label={`${roleLabel} ${translate("agent:roleRoutingProviderLabel")}`}
            className="h-9 cyber-input font-mono text-xs"
          >
            <SelectValue />
          </SelectTrigger>
          <SelectContent className="cyber-dialog border-border max-h-72">
            <SelectItem value={INHERIT_PROVIDER_VALUE} className="font-mono text-xs py-1.5">
              {translate("agent:roleRoutingProviderInherit")}
            </SelectItem>
            {hasCustomProvider && (
              <SelectItem value={entry.provider} className="font-mono text-xs py-1.5">
                {entry.provider}
              </SelectItem>
            )}
            {providers.map(provider => (
              <SelectItem
                key={provider.id}
                value={provider.id}
                className="font-mono text-xs py-1.5"
              >
                {provider.name} ({provider.id})
              </SelectItem>
            ))}
          </SelectContent>
        </Select>
      </div>

      <div className="space-y-1">
        <Label
          htmlFor={`role-routing-model-${role}`}
          className="text-[11px] font-mono uppercase text-muted-foreground"
        >
          {translate("agent:roleRoutingModelLabel")}
        </Label>
        <Input
          id={`role-routing-model-${role}`}
          aria-label={`${roleLabel} ${translate("agent:roleRoutingModelLabel")}`}
          value={entry.model}
          disabled={disabled}
          onChange={e => onFieldChange(role, "model", e.target.value)}
          placeholder={translate("agent:roleRoutingModelPlaceholder")}
          className="h-9 cyber-input font-mono text-xs"
        />
      </div>

      <div className="space-y-1">
        <Label
          htmlFor={`role-routing-baseurl-${role}`}
          className="text-[11px] font-mono uppercase text-muted-foreground"
        >
          {translate("agent:roleRoutingBaseUrlLabel")}
        </Label>
        <Input
          id={`role-routing-baseurl-${role}`}
          aria-label={`${roleLabel} ${translate("agent:roleRoutingBaseUrlLabel")}`}
          value={entry.baseUrl}
          disabled={disabled}
          onChange={e => onFieldChange(role, "baseUrl", e.target.value)}
          placeholder={translate("agent:roleRoutingBaseUrlPlaceholder")}
          className="h-9 cyber-input font-mono text-xs"
        />
      </div>

      <div className="space-y-1">
        <Label
          htmlFor={`role-routing-apikey-${role}`}
          className="text-[11px] font-mono uppercase text-muted-foreground"
        >
          {translate("agent:roleRoutingApiKeyLabel")}
        </Label>
        <div className="flex gap-1.5">
          <Input
            id={`role-routing-apikey-${role}`}
            type={showKey ? "text" : "password"}
            autoComplete="new-password"
            aria-label={`${roleLabel} ${translate("agent:roleRoutingApiKeyLabel")}`}
            value={entry.apiKey}
            disabled={disabled}
            onChange={e => onFieldChange(role, "apiKey", e.target.value)}
            placeholder={translate("agent:roleRoutingApiKeyPlaceholder")}
            className="h-9 cyber-input font-mono text-xs flex-1 min-w-0"
          />
          <Button
            type="button"
            variant="outline"
            size="icon"
            disabled={disabled}
            aria-label={translate(
              showKey ? "agent:roleRoutingHideApiKey" : "agent:roleRoutingShowApiKey",
              { role: roleLabel },
            )}
            onClick={() => onToggleKeyRevealed(role)}
            className="h-9 w-9 shrink-0 cyber-btn-ghost"
          >
            {showKey ? <EyeOff className="size-3.5" /> : <Eye className="size-3.5" />}
          </Button>
        </div>
      </div>
    </div>
  );
}
