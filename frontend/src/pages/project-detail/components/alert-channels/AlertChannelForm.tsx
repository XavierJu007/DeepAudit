import { Loader2, Plus } from "lucide-react";
import type { FormEvent } from "react";
import { useTranslation } from "react-i18next";

import { Button } from "@/components/ui/button";
import { ChoiceIndicator } from "@/components/ui/ChoiceIndicator";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { ThemedSelect } from "@/components/ui/ThemedSelect";
import type { AuditDomain } from "@/shared/api/agentTasks";
import type { AlertEvent, AlertProvider, AlertSeverity } from "@/shared/api/automation";
import {
  ALL_DOMAINS,
  ALL_EVENTS,
  type AlertChannelFormState,
  buildProviderOptions,
  domainLabel,
  eventLabel,
  SEVERITY_OPTIONS,
} from "./helpers";

export interface AlertChannelFormProps {
  form: AlertChannelFormState;
  canManage: boolean;
  saving: boolean;
  onFieldChange: <K extends keyof AlertChannelFormState>(
    field: K,
    value: AlertChannelFormState[K],
  ) => void;
  onToggleEvent: (event: AlertEvent) => void;
  onToggleDomain: (domain: AuditDomain) => void;
  onCancelEdit: () => void;
  onSubmit: (event: FormEvent) => void;
}

/** Renders the create/edit form for outbound alert channels. */
export function AlertChannelForm({
  form,
  canManage,
  saving,
  onFieldChange,
  onToggleEvent,
  onToggleDomain,
  onCancelEdit,
  onSubmit,
}: AlertChannelFormProps) {
  const { t: translate } = useTranslation();
  const {
    editingId,
    name,
    provider,
    url,
    secret,
    clearSecret,
    minSeverity,
    events,
    domains,
    onlyNew,
  } = form;

  const providerOptions = buildProviderOptions(translate);

  return (
    <form onSubmit={onSubmit} className="space-y-4 pt-2">
      <h5 className="font-mono text-xs font-semibold uppercase tracking-wider text-muted-foreground">
        {editingId
          ? translate("projects:automationAlertChannelEditTitle")
          : translate("projects:automationAlertChannelAddTitle")}
      </h5>

      <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-4">
        <div className="space-y-1">
          <Label htmlFor="alert-channel-name" className="text-xs text-muted-foreground">
            {translate("projects:automationAlertChannelNameLabel")}
          </Label>
          <Input
            id="alert-channel-name"
            value={name}
            onChange={(e) => onFieldChange("name", e.target.value)}
            placeholder={translate("projects:automationAlertChannelNamePlaceholder")}
            disabled={!canManage || saving}
            className="cyber-input h-8 font-mono text-xs"
          />
        </div>
        <div className="space-y-1">
          <Label htmlFor="alert-channel-provider" className="text-xs text-muted-foreground">
            {translate("projects:automationAlertChannelProviderLabel")}
          </Label>
          <ThemedSelect
            id="alert-channel-provider"
            ariaLabel={translate("projects:automationAlertChannelProviderLabel")}
            value={provider}
            onValueChange={(val) => onFieldChange("provider", val as AlertProvider)}
            disabled={!canManage || saving}
            triggerClassName="h-8 w-full px-2.5 text-xs font-mono"
            options={providerOptions}
          />
        </div>
        <div className="space-y-1">
          <Label htmlFor="alert-channel-severity" className="text-xs text-muted-foreground">
            {translate("projects:automationAlertChannelMinSeverityLabel")}
          </Label>
          <ThemedSelect
            id="alert-channel-severity"
            ariaLabel={translate("projects:automationAlertChannelMinSeverityLabel")}
            value={minSeverity}
            onValueChange={(val) => onFieldChange("minSeverity", val as AlertSeverity)}
            disabled={!canManage || saving}
            triggerClassName="h-8 w-full px-2.5 text-xs font-mono"
            options={[...SEVERITY_OPTIONS]}
          />
        </div>
        <div className="space-y-1">
          <Label htmlFor="alert-channel-secret" className="text-xs text-muted-foreground">
            {translate("projects:automationAlertChannelSecretLabel")}
          </Label>
          <Input
            id="alert-channel-secret"
            type="password"
            autoComplete="new-password"
            value={secret}
            onChange={(e) => onFieldChange("secret", e.target.value)}
            placeholder={translate("projects:automationAlertChannelSecretPlaceholder")}
            disabled={!canManage || saving || clearSecret}
            className="cyber-input h-8 font-mono text-xs"
          />
        </div>
      </div>

      <div className="space-y-1">
        <Label htmlFor="alert-channel-url" className="text-xs text-muted-foreground">
          {translate("projects:automationAlertChannelUrlLabel")}
        </Label>
        <Input
          id="alert-channel-url"
          type="url"
          value={url}
          onChange={(e) => onFieldChange("url", e.target.value)}
          placeholder={translate("projects:automationAlertChannelUrlPlaceholder")}
          disabled={!canManage || saving}
          className="cyber-input h-8 font-mono text-xs"
        />
      </div>

      <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 text-xs">
        <div className="space-y-1.5">
          <span className="text-muted-foreground">
            {translate("projects:automationAlertChannelEventsLabel")}
          </span>
          <div className="flex flex-wrap gap-x-4 gap-y-1.5">
            {ALL_EVENTS.map((ev) => (
              <label key={ev} className="inline-flex cursor-pointer items-center gap-1.5 text-foreground">
                <ChoiceIndicator
                  type="checkbox"
                  checked={events.includes(ev)}
                  onChange={() => onToggleEvent(ev)}
                  disabled={!canManage || saving}
                />
                <span>{eventLabel(ev, translate)}</span>
              </label>
            ))}
          </div>
        </div>

        <div className="space-y-1.5">
          <span className="text-muted-foreground">
            {translate("projects:automationAlertChannelDomainsLabel")}
          </span>
          <div className="flex flex-wrap gap-x-4 gap-y-1.5">
            {ALL_DOMAINS.map((dom) => (
              <label key={dom} className="inline-flex cursor-pointer items-center gap-1.5 text-foreground">
                <ChoiceIndicator
                  type="checkbox"
                  checked={domains.includes(dom)}
                  onChange={() => onToggleDomain(dom)}
                  disabled={!canManage || saving}
                />
                <span>{domainLabel(dom, translate)}</span>
              </label>
            ))}
          </div>
        </div>
      </div>

      <div className="flex flex-wrap items-center gap-6 text-xs">
        <label className="inline-flex cursor-pointer items-center gap-2 text-foreground">
          <ChoiceIndicator
            type="checkbox"
            checked={onlyNew}
            onChange={(e) => onFieldChange("onlyNew", e.target.checked)}
            disabled={!canManage || saving}
          />
          <span>{translate("projects:automationAlertChannelOnlyNew")}</span>
        </label>
        {editingId && (
          <label className="inline-flex cursor-pointer items-center gap-2 text-foreground">
            <ChoiceIndicator
              type="checkbox"
              checked={clearSecret}
              onChange={(e) => onFieldChange("clearSecret", e.target.checked)}
              disabled={!canManage || saving}
            />
            <span>{translate("projects:automationAlertChannelClearSecret")}</span>
          </label>
        )}
      </div>

      <div className="flex justify-end gap-2">
        {editingId && (
          <Button type="button" variant="ghost" size="sm" onClick={onCancelEdit} className="h-8 text-xs">
            {translate("projects:automationAlertChannelCancelEdit")}
          </Button>
        )}
        <Button
          type="submit"
          size="sm"
          variant="outline"
          disabled={!canManage || saving}
          className="cyber-btn-ghost h-8 gap-1.5 text-xs"
        >
          {saving ? (
            <Loader2 className="h-3.5 w-3.5 motion-safe:animate-spin" />
          ) : (
            <Plus className="h-3.5 w-3.5" />
          )}
          {editingId
            ? translate("projects:automationAlertChannelSaveSubmit")
            : translate("projects:automationAlertChannelAddSubmit")}
        </Button>
      </div>
    </form>
  );
}
