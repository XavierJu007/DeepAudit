import type {
  LiveVerificationConfig,
  LiveVerificationMode,
  RoleCredentialSlot,
  RoleCredentialsMap,
} from "@/shared/api/agentTasks";

export const DEFAULT_EXCLUDES = ["node_modules/**", ".git/**", "dist/**", "build/**", "*.log"];

export const parseLines = (text: string): string[] => [
  ...new Set(text.split(/\r?\n/).map(value => value.trim()).filter(Boolean)),
];

export interface CredentialRow {
  id: string;
  key: string;
  value: string;
}

export interface EnsembleSlot {
  provider: string;
  model: string;
  baseUrl: string;
  apiKey: string;
}

export const ROLE_SLOTS: readonly RoleCredentialSlot[] = ["admin", "user_a", "user_b"];

export type RoleCredentialInputs = Record<RoleCredentialSlot, { username: string; password: string }>;

export function emptyRoleCredentialInputs(): RoleCredentialInputs {
  return {
    admin: { username: "", password: "" },
    user_a: { username: "", password: "" },
    user_b: { username: "", password: "" },
  };
}

export function createEmptyEnsembleSlots(): EnsembleSlot[] {
  return Array.from({ length: 5 }, () => ({ provider: "", model: "", baseUrl: "", apiKey: "" }));
}

export function buildRoleCredentialsPayload(
  inputs: RoleCredentialInputs,
): { payload?: RoleCredentialsMap; incompleteRole?: RoleCredentialSlot } {
  const result: RoleCredentialsMap = {};
  for (const role of ROLE_SLOTS) {
    const username = inputs[role].username.trim();
    const password = inputs[role].password;
    if (!username && !password) continue;
    if (!username || !password) return { incompleteRole: role };
    result[role] = { username, password };
  }
  return Object.keys(result).length > 0 ? { payload: result } : {};
}

export function isValidHttpBaseUrl(raw: string): boolean {
  const trimmed = raw.trim();
  if (!trimmed || /\s/.test(trimmed)) return false;
  try {
    const parsed = new URL(trimmed);
    return (parsed.protocol === "http:" || parsed.protocol === "https:") && Boolean(parsed.hostname);
  } catch {
    return false;
  }
}

export function buildStagingCredentialsMap(rows: CredentialRow[]): Record<string, string> {
  const cleanedCreds: Record<string, string> = {};
  for (const row of rows) {
    const k = row.key.trim();
    if (k) cleanedCreds[k] = row.value;
  }
  return cleanedCreds;
}

export function buildEnsembleModelsPayload(slots: EnsembleSlot[], passCount: number): Record<string, string>[] {
  return slots
    .slice(0, passCount)
    .map(slot => {
      const entry: Record<string, string> = {};
      if (slot.provider.trim()) entry.provider = slot.provider.trim();
      if (slot.model.trim()) entry.model = slot.model.trim();
      if (slot.baseUrl.trim()) entry.baseUrl = slot.baseUrl.trim();
      if (slot.apiKey.trim()) entry.apiKey = slot.apiKey.trim();
      return entry;
    })
    .filter(entry => Object.keys(entry).length > 0);
}

export type LiveVerificationResolution = {
  payload?: LiveVerificationConfig;
  error?: { field: "roleCreds"; role: RoleCredentialSlot } | { field: "stagingUrl" };
};

export function resolveLiveVerificationConfig(params: {
  isStaticOnlyDomain: boolean;
  liveMode: LiveVerificationMode;
  liveTriggerScope: "critical_high" | "all_active";
  roleCreds: RoleCredentialInputs;
  stagingUrl: string;
  allowPrivateStaging: boolean;
  allowDependencyCache: boolean;
  credentialRows: CredentialRow[];
}): LiveVerificationResolution {
  if (params.isStaticOnlyDomain || params.liveMode === "disabled") {
    return {};
  }
  const triggerSeverities: LiveVerificationConfig["trigger_severities"] =
    params.liveTriggerScope === "all_active"
      ? ["critical", "high", "medium", "low"]
      : ["critical", "high"];
  const builtRoles = buildRoleCredentialsPayload(params.roleCreds);
  if (builtRoles.incompleteRole) {
    return { error: { field: "roleCreds", role: builtRoles.incompleteRole } };
  }
  if (params.liveMode === "external_staging") {
    const trimmedUrl = params.stagingUrl.trim();
    if (!isValidHttpBaseUrl(trimmedUrl)) {
      return { error: { field: "stagingUrl" } };
    }
    const cleanedCreds = buildStagingCredentialsMap(params.credentialRows);
    return {
      payload: {
        mode: "external_staging",
        staging_url: trimmedUrl,
        allow_private_staging: params.allowPrivateStaging,
        trigger_severities: triggerSeverities,
        ...(Object.keys(cleanedCreds).length > 0 ? { staging_credentials: cleanedCreds } : {}),
        ...(builtRoles.payload ? { role_credentials: builtRoles.payload } : {}),
      },
    };
  }
  return {
    payload: {
      mode: "managed_stack",
      trigger_severities: triggerSeverities,
      allow_dependency_cache: params.allowDependencyCache,
      ...(builtRoles.payload ? { role_credentials: builtRoles.payload } : {}),
    },
  };
}
