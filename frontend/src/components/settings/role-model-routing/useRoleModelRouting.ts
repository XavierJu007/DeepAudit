import { useEffect, useMemo, useState } from "react";
import { useTranslation } from "react-i18next";
import { toast } from "sonner";
import { fallbackProviders } from "@/components/system/providerCatalog";
import { api } from "@/shared/api/database";
import {
  type LLMProvider,
  MODEL_ROUTING_ROLES,
  type ModelRoutingRole,
} from "@/shared/api/llmConfig";
import {
  buildExpandedRoles,
  compactRoleModels,
  EMPTY_ROLE_DRAFT,
  formatProviderModelSummary,
  hasRoleOverride,
  normalizeRoleModels,
  serializeRoutingSnapshot,
} from "./helpers";
import type {
  RoleDraft,
  RoleDraftMap,
  RoleModelRoutingCardProps,
  RoleModelRoutingPayload,
} from "./types";

/**
 * Manages draft state, standalone API sync, external prop sync, and persistence
 * for RoleModelRoutingCard.
 */
export function useRoleModelRouting({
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
    serializeRoutingSnapshot(
      normalizeRoleModels(roleModelsProp),
      dualCriticProp ?? true,
      memoryProp ?? true,
    ),
  );
  const [primaryProvider, setPrimaryProvider] = useState(primaryProviderProp ?? "");
  const [primaryModel, setPrimaryModel] = useState(primaryModelProp ?? "");
  const [providers, setProviders] = useState<LLMProvider[]>(providersProp ?? fallbackProviders);
  const [loading, setLoading] = useState(!isExternallyManaged);
  const [saving, setSaving] = useState(false);
  const [expandedRoles, setExpandedRoles] = useState<Record<ModelRoutingRole, boolean>>(() =>
    buildExpandedRoles(normalizeRoleModels(roleModelsProp)),
  );
  const [revealedKeys, setRevealedKeys] = useState<Partial<Record<ModelRoutingRole, boolean>>>({});

  useEffect(() => {
    if (!isExternallyManaged) return;
    if (roleModelsProp !== undefined) {
      const normalized = normalizeRoleModels(roleModelsProp);
      setDraft(normalized);
      setExpandedRoles(prev => buildExpandedRoles(normalized, prev));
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
        setExpandedRoles(buildExpandedRoles(normalized));
        setSavedSnapshot(serializeRoutingSnapshot(normalized, dualCritic, memory));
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

  const primaryHint = useMemo(
    () => formatProviderModelSummary(primaryProvider, primaryModel),
    [primaryProvider, primaryModel],
  );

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

  const toggleRoleExpanded = (role: ModelRoutingRole) => {
    setExpandedRoles(prev => ({ ...prev, [role]: !prev[role] }));
  };

  const toggleRoleKeyRevealed = (role: ModelRoutingRole) => {
    setRevealedKeys(prev => ({ ...prev, [role]: !prev[role] }));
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
          serializeRoutingSnapshot(nextNormalized, nextDualCritic, nextMemory),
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

  return {
    draft,
    dualCriticHighSeverity,
    enableProjectSecurityMemory,
    providers,
    saving,
    expandedRoles,
    revealedKeys,
    isDirty,
    overriddenCount,
    primaryHint,
    controlsDisabled,
    updateRoleField,
    resetRole,
    resetAllRoles,
    handleDualCriticChange,
    handleMemoryChange,
    toggleRoleExpanded,
    toggleRoleKeyRevealed,
    handleSave,
  };
}
