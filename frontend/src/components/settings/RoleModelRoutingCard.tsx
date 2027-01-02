import { useEffect, useMemo, useState } from "react";
import { useTranslation } from "react-i18next";
import { ChevronDown, Eye, EyeOff, RotateCcw, Save } from "lucide-react";
import { toast } from "sonner";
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
import { Switch } from "@/components/ui/switch";
import { fallbackProviders } from "@/components/system/providerCatalog";
import { api } from "@/shared/api/database";
import {
  MODEL_ROUTING_ROLES,
  type LLMProvider,
  type ModelRoutingRole,
  type RoleModelEndpointOverride,
} from "@/shared/api/llmConfig";
import { cn } from "@/shared/utils/utils";

const INHERIT_PROVIDER_VALUE = "__inherit__";

type RoleDraft = Required<RoleModelEndpointOverride>;
type RoleDraftMap = Record<ModelRoutingRole, RoleDraft>;

const EMPTY_ROLE_DRAFT: RoleDraft = {
  provider: "",
  model: "",
  baseUrl: "",
  apiKey: "",
};

const ROLE_META: Record<ModelRoutingRole, { labelKey: string; descKey: string }> = {
  architect: {
    labelKey: "agent:roleRoutingRoleArchitect",
    descKey: "agent:roleRoutingRoleArchitectDesc",
  },
  hunter: {
    labelKey: "agent:roleRoutingRoleHunter",
    descKey: "agent:roleRoutingRoleHunterDesc",
  },
  critic: {
    labelKey: "agent:roleRoutingRoleCritic",
    descKey: "agent:roleRoutingRoleCriticDesc",
  },
  critic_secondary: {
    labelKey: "agent:roleRoutingRoleCriticSecondary",
    descKey: "agent:roleRoutingRoleCriticSecondaryDesc",
  },
  verifier: {
    labelKey: "agent:roleRoutingRoleVerifier",
    descKey: "agent:roleRoutingRoleVerifierDesc",
  },
  copilot: {
    labelKey: "agent:roleRoutingRoleCopilot",
    descKey: "agent:roleRoutingRoleCopilotDesc",
  },
};

function normalizeRoleModels(
  raw?: Record<string, RoleModelEndpointOverride> | null,
): RoleDraftMap {
  const result = {} as RoleDraftMap;
  for (const role of MODEL_ROUTING_ROLES) {
    const entry = raw?.[role];
    result[role] = {
      provider: typeof entry?.provider === "string" ? entry.provider : "",
      model: typeof entry?.model === "string" ? entry.model : "",
      baseUrl: typeof entry?.baseUrl === "string" ? entry.baseUrl : "",
      apiKey: typeof entry?.apiKey === "string" ? entry.apiKey : "",
    };
  }
  return result;
}

function hasRoleOverride(entry: RoleDraft): boolean {
  return Boolean(
    entry.provider.trim() ||
      entry.model.trim() ||
      entry.baseUrl.trim() ||
      entry.apiKey.trim(),
  );
}

export function compactRoleModels(
  draft: RoleDraftMap,
): Record<string, RoleModelEndpointOverride> {
  const out: Record<string, RoleModelEndpointOverride> = {};
  for (const role of MODEL_ROUTING_ROLES) {
    const entry = draft[role];
    const provider = entry.provider.trim();
    const model = entry.model.trim();
    const baseUrl = entry.baseUrl.trim();
    const apiKey = entry.apiKey.trim();
    if (!provider && !model && !baseUrl && !apiKey) continue;
    out[role] = {
      ...(provider ? { provider } : {}),
      ...(model ? { model } : {}),
      ...(baseUrl ? { baseUrl } : {}),
      ...(apiKey ? { apiKey } : {}),
    };
  }
  return out;
}

export interface RoleModelRoutingPayload {
  roleModels: Record<string, RoleModelEndpointOverride>;
  dualCriticHighSeverity: boolean;
  enableProjectSecurityMemory: boolean;
}

export interface RoleModelRoutingCardProps {
  roleModels?: Record<string, RoleModelEndpointOverride> | null;
  dualCriticHighSeverity?: boolean;
  enableProjectSecurityMemory?: boolean;
  primaryProvider?: string;
  primaryModel?: string;
  providers?: LLMProvider[];
  disabled?: boolean;
  refreshKey?: number;
  onChange?: (next: RoleModelRoutingPayload) => void;
  onSave?: (payload: RoleModelRoutingPayload) => Promise<void> | void;
}

export function RoleModelRoutingCard({
  roleModels: roleModelsProp,
  dualCriticHighSeverity: dualCriticProp,
  enableProjectSecurityMemory: memoryProp,
  primaryProvider: primaryProviderProp,
  primaryModel: primaryModelProp,
  providers: providersProp,
  disabled = false,
  refreshKey = 0,
  onChange,
  onSave,
}: RoleModelRoutingCardProps) {
  const { t: translate } = useTranslation();
  const isExternallyManaged =
    roleModelsProp !== undefined ||
    dualCriticProp !== undefined ||
    memoryProp !== undefined ||
    onChange !== undefined ||
    onSave !== undefined;

  const [draft, setDraft] = useState<RoleDraftMap>(() => normalizeRoleModels(roleModelsProp));
  const [dualCriticHighSeverity, setDualCriticHighSeverity] = useState<boolean>(
    dualCriticProp ?? true,
  );
  const [enableProjectSecurityMemory, setEnableProjectSecurityMemory] = useState<boolean>(
    memoryProp ?? true,
  );
  const [savedSnapshot, setSavedSnapshot] = useState<string>(() =>
    JSON.stringify({
      roleModels: compactRoleModels(normalizeRoleModels(roleModelsProp)),
      dualCriticHighSeverity: dualCriticProp ?? true,
      enableProjectSecurityMemory: memoryProp ?? true,
    }),
  );
  const [primaryProvider, setPrimaryProvider] = useState(primaryProviderProp ?? "");
  const [primaryModel, setPrimaryModel] = useState(primaryModelProp ?? "");
  const [providers, setProviders] = useState<LLMProvider[]>(providersProp ?? fallbackProviders);
  const [loading, setLoading] = useState(!isExternallyManaged);
  const [saving, setSaving] = useState(false);
  const [expandedRoles, setExpandedRoles] = useState<Record<ModelRoutingRole, boolean>>(() => {
    const initial = normalizeRoleModels(roleModelsProp);
    return {
      architect: hasRoleOverride(initial.architect),
      hunter: hasRoleOverride(initial.hunter),
      critic: hasRoleOverride(initial.critic),
      critic_secondary: hasRoleOverride(initial.critic_secondary),
      verifier: hasRoleOverride(initial.verifier),
      copilot: hasRoleOverride(initial.copilot),
    };
  });
  const [revealedKeys, setRevealedKeys] = useState<Partial<Record<ModelRoutingRole, boolean>>>({});

  useEffect(() => {
    if (!isExternallyManaged) return;
    if (roleModelsProp !== undefined) {
      const normalized = normalizeRoleModels(roleModelsProp);
      setDraft(normalized);
      setExpandedRoles(prev => {
        const next = { ...prev };
        for (const role of MODEL_ROUTING_ROLES) {
          if (hasRoleOverride(normalized[role])) next[role] = true;
        }
        return next;
      });
    }
    if (dualCriticProp !== undefined) setDualCriticHighSeverity(dualCriticProp);
    if (memoryProp !== undefined) setEnableProjectSecurityMemory(memoryProp);
    if (primaryProviderProp !== undefined) setPrimaryProvider(primaryProviderProp);
    if (primaryModelProp !== undefined) setPrimaryModel(primaryModelProp);
    if (providersProp !== undefined) setProviders(providersProp);
  }, [
    isExternallyManaged,
    roleModelsProp,
    dualCriticProp,
    memoryProp,
    primaryProviderProp,
    primaryModelProp,
    providersProp,
  ]);

  useEffect(() => {
    if (isExternallyManaged) return;
    let active = true;
    setLoading(true);
    api
      .getLLMProviders()
      .then(({ providers: remote }) => {
        if (active && remote.length > 0) setProviders(remote);
      })
      .catch(() => {
        /* Keep offline catalog. */
      });

    api
      .getUserConfig()
      .then(data => {
        if (!active) return;
        const llmCfg = data?.llmConfig;
        const normalized = normalizeRoleModels(llmCfg?.roleModels);
        const dualCritic = llmCfg?.dualCriticHighSeverity ?? true;
        const memory = llmCfg?.enableProjectSecurityMemory ?? true;
        setDraft(normalized);
        setDualCriticHighSeverity(dualCritic);
        setEnableProjectSecurityMemory(memory);
        setPrimaryProvider(llmCfg?.llmProvider ?? "");
        setPrimaryModel(llmCfg?.llmModel ?? "");
        setExpandedRoles({
          architect: hasRoleOverride(normalized.architect),
          hunter: hasRoleOverride(normalized.hunter),
          critic: hasRoleOverride(normalized.critic),
          critic_secondary: hasRoleOverride(normalized.critic_secondary),
          verifier: hasRoleOverride(normalized.verifier),
          copilot: hasRoleOverride(normalized.copilot),
        });
        setSavedSnapshot(
          JSON.stringify({
            roleModels: compactRoleModels(normalized),
            dualCriticHighSeverity: dualCritic,
            enableProjectSecurityMemory: memory,
          }),
        );
      })
      .catch(() => {
        if (active) toast.error(translate("agent:roleRoutingLoadFailed"));
      })
      .finally(() => {
        if (active) setLoading(false);
      });

    return () => {
      active = false;
    };
  }, [isExternallyManaged, refreshKey, translate]);

  const currentPayload = useMemo<RoleModelRoutingPayload>(
    () => ({
      roleModels: compactRoleModels(draft),
      dualCriticHighSeverity,
      enableProjectSecurityMemory,
    }),
    [draft, dualCriticHighSeverity, enableProjectSecurityMemory],
  );

  const isDirty = useMemo(
    () => JSON.stringify(currentPayload) !== savedSnapshot,
    [currentPayload, savedSnapshot],
  );

  const overriddenCount = useMemo(
    () => MODEL_ROUTING_ROLES.filter(role => hasRoleOverride(draft[role])).length,
    [draft],
  );

  const primaryHint = useMemo(() => {
    const parts = [primaryProvider, primaryModel].map(v => v.trim()).filter(Boolean);
    return parts.join(" / ");
  }, [primaryProvider, primaryModel]);

  const emitChange = (
    nextDraft: RoleDraftMap,
    nextDualCritic: boolean,
    nextMemory: boolean,
  ) => {
    onChange?.({
      roleModels: compactRoleModels(nextDraft),
      dualCriticHighSeverity: nextDualCritic,
      enableProjectSecurityMemory: nextMemory,
    });
  };

  const updateRoleField = (
    role: ModelRoutingRole,
    field: keyof RoleDraft,
    value: string,
  ) => {
    const nextDraft: RoleDraftMap = {
      ...draft,
      [role]: {
        ...draft[role],
        [field]: value,
      },
    };
    setDraft(nextDraft);
    emitChange(nextDraft, dualCriticHighSeverity, enableProjectSecurityMemory);
  };

  const resetRole = (role: ModelRoutingRole) => {
    const nextDraft: RoleDraftMap = {
      ...draft,
      [role]: { ...EMPTY_ROLE_DRAFT },
    };
    setDraft(nextDraft);
    setRevealedKeys(prev => ({ ...prev, [role]: false }));
    emitChange(nextDraft, dualCriticHighSeverity, enableProjectSecurityMemory);
  };

  const resetAllRoles = () => {
    const empty = normalizeRoleModels(null);
    setDraft(empty);
    setRevealedKeys({});
    emitChange(empty, dualCriticHighSeverity, enableProjectSecurityMemory);
  };

  const handleDualCriticChange = (checked: boolean) => {
    setDualCriticHighSeverity(checked);
    emitChange(draft, checked, enableProjectSecurityMemory);
  };

  const handleMemoryChange = (checked: boolean) => {
    setEnableProjectSecurityMemory(checked);
    emitChange(draft, dualCriticHighSeverity, checked);
  };

  const handleSave = async () => {
    if (disabled || loading || saving) return;
    setSaving(true);
    try {
      if (onSave) {
        await onSave(currentPayload);
      } else {
        const updated = await api.updateUserConfig({
          llmConfig: {
            roleModels: currentPayload.roleModels,
            dualCriticHighSeverity: currentPayload.dualCriticHighSeverity,
            enableProjectSecurityMemory: currentPayload.enableProjectSecurityMemory,
          },
        });
        const nextNormalized = normalizeRoleModels(updated?.llmConfig?.roleModels);
        const nextDualCritic =
          updated?.llmConfig?.dualCriticHighSeverity ?? currentPayload.dualCriticHighSeverity;
        const nextMemory =
          updated?.llmConfig?.enableProjectSecurityMemory ??
          currentPayload.enableProjectSecurityMemory;
        setDraft(nextNormalized);
        setDualCriticHighSeverity(nextDualCritic);
        setEnableProjectSecurityMemory(nextMemory);
        setSavedSnapshot(
          JSON.stringify({
            roleModels: compactRoleModels(nextNormalized),
            dualCriticHighSeverity: nextDualCritic,
            enableProjectSecurityMemory: nextMemory,
          }),
        );
        toast.success(translate("agent:roleRoutingSaved"));
        return;
      }
      setSavedSnapshot(JSON.stringify(currentPayload));
      toast.success(translate("agent:roleRoutingSaved"));
    } catch {
      toast.error(translate("agent:roleRoutingSaveFailed"));
    } finally {
      setSaving(false);
    }
  };

  const controlsDisabled = disabled || loading || saving;

  return (
    <section
      aria-labelledby="role-model-routing-heading"
      className="border-t border-border/60 pt-6 space-y-5"
    >
      {/* Hairline section header */}
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div className="space-y-1 min-w-0 flex-1">
          <h2
            id="role-model-routing-heading"
            className="text-sm font-semibold tracking-tight text-foreground"
          >
            {translate("agent:roleRoutingCardTitle")}
          </h2>
          <p className="text-xs leading-relaxed text-muted-foreground">
            {translate("agent:roleRoutingCardDescription")}
          </p>
        </div>

        <div className="flex items-center gap-2 shrink-0">
          {overriddenCount > 0 && (
            <Button
              type="button"
              variant="ghost"
              size="sm"
              disabled={controlsDisabled}
              onClick={resetAllRoles}
              className="h-8 px-2.5 text-xs text-muted-foreground hover:text-foreground"
            >
              <RotateCcw className="size-3.5 mr-1.5" />
              {translate("agent:roleRoutingResetAll")}
            </Button>
          )}
          <Button
            type="button"
            size="sm"
            disabled={controlsDisabled || (!isDirty && !onSave)}
            onClick={handleSave}
            className="cyber-btn-primary h-8 text-xs"
          >
            <Save className="size-3.5 mr-1.5" />
            {saving
              ? translate("agent:roleRoutingSaving")
              : translate("agent:roleRoutingSave")}
          </Button>
        </div>
      </div>

      {/* Dual-Critic & Project Security Memory toggles */}
      <div className="divide-y divide-border/40 border-y border-border/60">
        <div className="flex items-center justify-between gap-4 py-3">
          <div className="space-y-0.5 min-w-0">
            <Label
              htmlFor="role-routing-dual-critic"
              className="block text-xs font-medium text-foreground cursor-pointer"
            >
              {translate("agent:roleRoutingDualCriticTitle")}
            </Label>
            <p className="text-xs leading-relaxed text-muted-foreground">
              {translate("agent:roleRoutingDualCriticDesc")}
            </p>
          </div>
          <Switch
            id="role-routing-dual-critic"
            aria-label={translate("agent:roleRoutingDualCriticTitle")}
            checked={dualCriticHighSeverity}
            onCheckedChange={handleDualCriticChange}
            disabled={controlsDisabled}
          />
        </div>

        <div className="flex items-center justify-between gap-4 py-3">
          <div className="space-y-0.5 min-w-0">
            <Label
              htmlFor="role-routing-security-memory"
              className="block text-xs font-medium text-foreground cursor-pointer"
            >
              {translate("agent:roleRoutingMemoryTitle")}
            </Label>
            <p className="text-xs leading-relaxed text-muted-foreground">
              {translate("agent:roleRoutingMemoryDesc")}
            </p>
          </div>
          <Switch
            id="role-routing-security-memory"
            aria-label={translate("agent:roleRoutingMemoryTitle")}
            checked={enableProjectSecurityMemory}
            onCheckedChange={handleMemoryChange}
            disabled={controlsDisabled}
          />
        </div>
      </div>

      {/* 6-Role hairline override rows */}
      <div className="space-y-2">
        <div className="flex items-baseline justify-between gap-2">
          <h3 className="text-xs font-mono font-semibold uppercase tracking-wide text-muted-foreground">
            {translate("agent:roleRoutingRolesHeading")}
          </h3>
          <span className="font-mono text-[11px] tabular-nums text-muted-foreground">
            {overriddenCount} / {MODEL_ROUTING_ROLES.length}
          </span>
        </div>

        <ul className="divide-y divide-border/40 border-y border-border/60">
          {MODEL_ROUTING_ROLES.map(role => {
            const meta = ROLE_META[role];
            const roleLabel = translate(meta.labelKey);
            const entry = draft[role];
            const overridden = hasRoleOverride(entry);
            const expanded = Boolean(expandedRoles[role]);
            const showKey = Boolean(revealedKeys[role]);
            const hasCustomProvider =
              Boolean(entry.provider) &&
              !providers.some(provider => provider.id === entry.provider);

            const overrideSummary = [entry.provider, entry.model]
              .map(part => part.trim())
              .filter(Boolean)
              .join(" / ");

            return (
              <li
                key={role}
                data-role={role}
                data-overridden={overridden ? "true" : "false"}
                className="py-3 transition-colors"
              >
                <div className="flex flex-wrap items-center justify-between gap-x-4 gap-y-2">
                  <div className="min-w-0 flex-1 space-y-0.5">
                    <div className="flex flex-wrap items-baseline gap-2">
                      <span className="text-xs font-semibold text-foreground">
                        {roleLabel}
                      </span>
                      <span className="font-mono text-[11px] text-muted-foreground">
                        {role}
                      </span>
                    </div>
                    <p className="text-xs text-muted-foreground">
                      {translate(meta.descKey)}
                    </p>
                  </div>

                  <div className="flex shrink-0 flex-wrap items-center gap-3">
                    {overridden ? (
                      <span className="font-mono text-[11px] font-medium text-primary">
                        {translate("agent:roleRoutingOverrideActive")}
                        {overrideSummary ? ` · ${overrideSummary}` : ""}
                      </span>
                    ) : (
                      <span className="font-mono text-[11px] text-muted-foreground">
                        {translate("agent:roleRoutingInheritPrimary")}
                        {primaryHint ? ` (${primaryHint})` : ""}
                      </span>
                    )}

                    {overridden && (
                      <button
                        type="button"
                        disabled={controlsDisabled}
                        onClick={() => resetRole(role)}
                        className="text-xs text-muted-foreground underline-offset-2 transition-colors hover:text-foreground hover:underline disabled:opacity-50"
                      >
                        {translate("agent:roleRoutingResetRole")}
                      </button>
                    )}

                    <button
                      type="button"
                      aria-expanded={expanded}
                      aria-controls={`role-routing-panel-${role}`}
                      disabled={controlsDisabled}
                      onClick={() =>
                        setExpandedRoles(prev => ({ ...prev, [role]: !prev[role] }))
                      }
                      className="inline-flex items-center gap-1 text-xs font-medium text-muted-foreground transition-colors hover:text-foreground disabled:opacity-50"
                    >
                      <span>
                        {expanded
                          ? translate("agent:roleRoutingCollapse")
                          : translate("agent:roleRoutingConfigure")}
                      </span>
                      <ChevronDown
                        className={cn(
                          "size-3.5 transition-transform",
                          expanded && "rotate-180",
                        )}
                      />
                    </button>
                  </div>
                </div>

                {expanded && (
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
                        disabled={controlsDisabled}
                        onValueChange={value =>
                          updateRoleField(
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
                          <SelectItem
                            value={INHERIT_PROVIDER_VALUE}
                            className="font-mono text-xs py-1.5"
                          >
                            {translate("agent:roleRoutingProviderInherit")}
                          </SelectItem>
                          {hasCustomProvider && (
                            <SelectItem
                              value={entry.provider}
                              className="font-mono text-xs py-1.5"
                            >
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
                        disabled={controlsDisabled}
                        onChange={e => updateRoleField(role, "model", e.target.value)}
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
                        disabled={controlsDisabled}
                        onChange={e => updateRoleField(role, "baseUrl", e.target.value)}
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
                          disabled={controlsDisabled}
                          onChange={e => updateRoleField(role, "apiKey", e.target.value)}
                          placeholder={translate("agent:roleRoutingApiKeyPlaceholder")}
                          className="h-9 cyber-input font-mono text-xs flex-1 min-w-0"
                        />
                        <Button
                          type="button"
                          variant="outline"
                          size="icon"
                          disabled={controlsDisabled}
                          aria-label={translate(
                            showKey
                              ? "agent:roleRoutingHideApiKey"
                              : "agent:roleRoutingShowApiKey",
                            { role: roleLabel },
                          )}
                          onClick={() =>
                            setRevealedKeys(prev => ({ ...prev, [role]: !prev[role] }))
                          }
                          className="h-9 w-9 shrink-0 cyber-btn-ghost"
                        >
                          {showKey ? (
                            <EyeOff className="size-3.5" />
                          ) : (
                            <Eye className="size-3.5" />
                          )}
                        </Button>
                      </div>
                    </div>
                  </div>
                )}
              </li>
            );
          })}
        </ul>
      </div>
    </section>
  );
}
