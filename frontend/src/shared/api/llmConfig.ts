export type ProviderCategory = "international" | "aggregator" | "china" | "local" | "custom";
export type ReasoningEffort = "" | "none" | "low" | "medium" | "high" | "xhigh" | "max";

export const ROLE_KEYS = ["architect", "hunter", "critic", "verifier"] as const;
export type RoleKey = (typeof ROLE_KEYS)[number];

export const MODEL_ROUTING_ROLES = [
  "architect",
  "hunter",
  "critic",
  "critic_secondary",
  "verifier",
  "copilot",
] as const;
export type ModelRoutingRole = (typeof MODEL_ROUTING_ROLES)[number];

export interface RoleModelEndpointOverride {
  provider?: string;
  model?: string;
  baseUrl?: string;
  apiKey?: string;
}

export interface RoleModelOverride {
  model: string;
  reasoningEffort: ReasoningEffort;
}

export type RoleRoutingConfig = Record<RoleKey, RoleModelOverride>;

export const DEFAULT_ROLE_ROUTING: RoleRoutingConfig = {
  architect: { model: "", reasoningEffort: "" },
  hunter: { model: "", reasoningEffort: "" },
  critic: { model: "", reasoningEffort: "" },
  verifier: { model: "", reasoningEffort: "" },
};

const VALID_REASONING_EFFORTS = new Set<ReasoningEffort>([
  "",
  "none",
  "low",
  "medium",
  "high",
  "xhigh",
  "max",
]);

export function normalizeRoleRouting(
  raw?: Partial<Record<RoleKey, Partial<RoleModelOverride>>> | null
): RoleRoutingConfig {
  const normalizeEntry = (entry?: Partial<RoleModelOverride>): RoleModelOverride => ({
    model: typeof entry?.model === "string" ? entry.model : "",
    reasoningEffort:
      entry?.reasoningEffort && VALID_REASONING_EFFORTS.has(entry.reasoningEffort)
        ? entry.reasoningEffort
        : "",
  });
  return {
    architect: normalizeEntry(raw?.architect),
    hunter: normalizeEntry(raw?.hunter),
    critic: normalizeEntry(raw?.critic),
    verifier: normalizeEntry(raw?.verifier),
  };
}

export interface LLMProvider {
  id: string;
  name: string;
  category: ProviderCategory;
  adapter: "litellm" | "native";
  defaultModel: string;
  models: string[];
  defaultBaseUrl: string;
  requiresApiKey: boolean;
  requiresBaseUrl: boolean;
  supportsReasoningEffort: boolean;
}

export interface LLMSettings {
  llmProvider: string;
  llmApiKey: string;
  llmModel: string;
  llmBaseUrl: string;
  llmTimeout: number;
  llmTemperature: number;
  llmTopP?: number | null;
  llmMaxTokens: number;
  llmContextWindow?: number | null;
  llmReasoningEffort: ReasoningEffort;
  llmCustomHeaders: string;
  ollamaBaseUrl: string;
  subAgentTimeout: number;
  toolTimeout: number;
  agentTimeout: number;
  llmFirstTokenTimeout: number;
  llmStreamTimeout: number;
  roleRouting?: RoleRoutingConfig;
  roleModels?: Record<string, RoleModelEndpointOverride> | null;
  dualCriticHighSeverity?: boolean;
  enableProjectSecurityMemory?: boolean;
  maxCostUsd?: number | null;
  maxRetries?: number;
}

export type LLMConfig = LLMSettings;

export interface MaskingCategories {
  credentials: boolean;
  privateKeys: boolean;
  authorization: boolean;
  webhooks: boolean;
  email: boolean;
  phone: boolean;
  idCard: boolean;
  bankCard: boolean;
  privateIp: boolean;
}

export interface ExtraMaskPattern {
  kind: string;
  pattern: string;
}

export interface MaskingConfig {
  enabled: boolean;
  secrets: boolean;
  personal: boolean;
  shape: boolean;
  categories: MaskingCategories;
  words: string[];
  wordsAnyCase: boolean;
  wordsWhole: boolean;
  allow: string[];
  extraPatterns: ExtraMaskPattern[];
  skipTrustedLocal: boolean;
}

export interface MaskingEnforcement {
  mode: "default" | "force" | "disabled";
  locked: boolean;
  forcePii: boolean;
  allowLocalBypass: boolean;
  allowCustomRegex: boolean;
}

export interface MaskingPreviewHit {
  kind: string;
  by: string;
  placeholder: string;
  head: string;
  length: number;
}

export interface MaskingPreviewRequest {
  text: string;
  maskingConfig?: MaskingConfig;
}

export interface MaskingPreviewResponse {
  masked: string;
  count: number;
  hits: MaskingPreviewHit[];
  roundtripOk: boolean;
  elapsedMs: number;
  enforcement: MaskingEnforcement;
}

export const DEFAULT_MASKING_CONFIG: MaskingConfig = {
  enabled: true,
  secrets: true,
  personal: false,
  shape: false,
  categories: {
    credentials: true,
    privateKeys: true,
    authorization: true,
    webhooks: true,
    email: true,
    phone: true,
    idCard: true,
    bankCard: true,
    privateIp: false,
  },
  words: [],
  wordsAnyCase: false,
  wordsWhole: false,
  allow: [],
  extraPatterns: [],
  skipTrustedLocal: false,
};

export function normalizeMaskingConfig(raw?: Partial<MaskingConfig> | null): MaskingConfig {
  const defaults = DEFAULT_MASKING_CONFIG;
  const rawCats = raw?.categories;
  return {
    enabled: raw?.enabled ?? defaults.enabled,
    secrets: raw?.secrets ?? defaults.secrets,
    personal: raw?.personal ?? defaults.personal,
    shape: raw?.shape ?? defaults.shape,
    categories: {
      credentials: rawCats?.credentials ?? defaults.categories.credentials,
      privateKeys: rawCats?.privateKeys ?? defaults.categories.privateKeys,
      authorization: rawCats?.authorization ?? defaults.categories.authorization,
      webhooks: rawCats?.webhooks ?? defaults.categories.webhooks,
      email: rawCats?.email ?? defaults.categories.email,
      phone: rawCats?.phone ?? defaults.categories.phone,
      idCard: rawCats?.idCard ?? defaults.categories.idCard,
      bankCard: rawCats?.bankCard ?? defaults.categories.bankCard,
      privateIp: rawCats?.privateIp ?? defaults.categories.privateIp,
    },
    words: Array.isArray(raw?.words) ? [...raw.words] : [],
    wordsAnyCase: raw?.wordsAnyCase ?? defaults.wordsAnyCase,
    wordsWhole: raw?.wordsWhole ?? defaults.wordsWhole,
    allow: Array.isArray(raw?.allow) ? [...raw.allow] : [],
    extraPatterns: Array.isArray(raw?.extraPatterns)
      ? raw.extraPatterns.map(item => ({ kind: item.kind, pattern: item.pattern }))
      : [],
    skipTrustedLocal: raw?.skipTrustedLocal ?? defaults.skipTrustedLocal,
  };
}

export interface OtherSettings {
  githubToken: string;
  gitlabToken: string;
  giteaToken: string;
  bitbucketToken: string;
  gitblitToken: string;
  maxAnalyzeFiles: number;
  llmConcurrency: number;
  llmGapMs: number;
  outputLanguage: string;
  maskingConfig?: MaskingConfig;
}

export interface UserConfigUpdate {
  llmConfig?: Partial<LLMSettings>;
  otherConfig?: Partial<OtherSettings>;
}

export interface UserConfigResponse {
  llmConfig: Partial<LLMSettings>;
  otherConfig: Partial<OtherSettings>;
  id: string;
  user_id: string;
  created_at: string;
  updated_at?: string;
  hasEnvApiKey?: boolean;
  envProvider?: string;
  allowCustomEndpoints?: boolean;
  allowedEndpoints?: string[];
  envAllowedEndpoints?: string[];
  maskingEnforcement?: MaskingEnforcement;
}

export interface FetchModelsRequest {
  provider: string;
  apiKey?: string;
  baseUrl?: string;
  customHeaders?: string;
}

export interface ModelMetadata {
  context_window?: number;
  max_output_tokens?: number;
  reasoning?: boolean;
  reasoning_levels?: string[];
}

export interface FetchModelsResponse {
  success: boolean;
  models: string[];
  model_metadata?: Record<string, ModelMetadata>;
  source: "remote" | "catalog";
  message: string;
  endpoint?: string | null;
}

export interface EndpointAllowlistResponse {
  endpoints: string[];
  envEndpoints: string[];
  allowCustomEndpoints: boolean;
  canManage: boolean;
}
