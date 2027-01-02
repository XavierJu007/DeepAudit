import type {
  LLMProvider,
  ModelRoutingRole,
  RoleModelEndpointOverride,
} from "@/shared/api/llmConfig";

export type RoleDraft = Required<RoleModelEndpointOverride>;
export type RoleDraftMap = Record<ModelRoutingRole, RoleDraft>;

export interface RoleMeta {
  labelKey: string;
  descKey: string;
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
