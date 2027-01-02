import {
  MODEL_ROUTING_ROLES,
  type ModelRoutingRole,
  type RoleModelEndpointOverride,
} from "@/shared/api/llmConfig";
import type { RoleDraft, RoleDraftMap, RoleMeta } from "./types";

export const INHERIT_PROVIDER_VALUE = "__inherit__";

export const EMPTY_ROLE_DRAFT: RoleDraft = {
  provider: "",
  model: "",
  baseUrl: "",
  apiKey: "",
};

export const ROLE_META: Record<ModelRoutingRole, RoleMeta> = {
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

export function normalizeRoleModels(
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

export function hasRoleOverride(entry: RoleDraft): boolean {
  return Boolean(
    entry.provider.trim() ||
      entry.model.trim() ||
      entry.baseUrl.trim() ||
      entry.apiKey.trim(),
  );
}

/**
 * Strip empty role entries and whitespace so only active overrides are persisted.
 */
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

export function buildExpandedRoles(
  draft: RoleDraftMap,
  prev?: Record<ModelRoutingRole, boolean>,
): Record<ModelRoutingRole, boolean> {
  const next = prev ? { ...prev } : ({} as Record<ModelRoutingRole, boolean>);
  for (const role of MODEL_ROUTING_ROLES) {
    if (prev) {
      if (hasRoleOverride(draft[role])) next[role] = true;
    } else {
      next[role] = hasRoleOverride(draft[role]);
    }
  }
  return next;
}

export function serializeRoutingSnapshot(
  draft: RoleDraftMap,
  dualCriticHighSeverity: boolean,
  enableProjectSecurityMemory: boolean,
): string {
  return JSON.stringify({
    roleModels: compactRoleModels(draft),
    dualCriticHighSeverity,
    enableProjectSecurityMemory,
  });
}

export function formatProviderModelSummary(provider: string, model: string): string {
  return [provider, model]
    .map(part => part.trim())
    .filter(Boolean)
    .join(" / ");
}
