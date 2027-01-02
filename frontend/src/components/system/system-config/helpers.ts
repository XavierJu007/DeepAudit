import {
  DEFAULT_MASKING_CONFIG,
  DEFAULT_ROLE_ROUTING,
  type LLMSettings,
  type ModelMetadata,
  type OtherSettings,
  type UserConfigResponse,
} from "@/shared/api/llmConfig";

export type CombinedConfig = LLMSettings & OtherSettings;

export type UpdateConfigFn = <K extends keyof CombinedConfig>(
  key: K,
  value: CombinedConfig[K],
) => void;

export type SystemConfigMetadata = Pick<
  UserConfigResponse,
  | "hasEnvApiKey"
  | "envProvider"
  | "allowCustomEndpoints"
  | "allowedEndpoints"
  | "envAllowedEndpoints"
  | "maskingEnforcement"
>;

export interface LlmTestResult {
  success: boolean;
  message: string;
  debug?: Record<string, unknown>;
}

export interface FetchedModelsState {
  key: string;
  models: string[];
  modelMetadata: Record<string, ModelMetadata>;
  source: "remote" | "catalog";
  message: string;
}

export interface SshKeyState {
  has_key: boolean;
  public_key?: string;
  fingerprint?: string;
}

export const defaultLlm: LLMSettings = {
  llmProvider: "openai",
  llmApiKey: "",
  llmModel: "",
  llmBaseUrl: "",
  ollamaBaseUrl: "",
  llmReasoningEffort: "",
  llmCustomHeaders: "",
  llmTimeout: 150000,
  llmTemperature: 0.1,
  llmTopP: null,
  llmMaxTokens: 4096,
  llmContextWindow: null,
  llmFirstTokenTimeout: 30,
  llmStreamTimeout: 60,
  subAgentTimeout: 0,
  toolTimeout: 60,
  agentTimeout: 0,
  roleRouting: DEFAULT_ROLE_ROUTING,
  maxCostUsd: null,
  maxRetries: 1,
};

export const defaultOther: OtherSettings = {
  githubToken: "",
  gitlabToken: "",
  giteaToken: "",
  bitbucketToken: "",
  gitblitToken: "",
  maxAnalyzeFiles: 0,
  llmConcurrency: 3,
  llmGapMs: 2000,
  outputLanguage: "zh-CN",
  maskingConfig: DEFAULT_MASKING_CONFIG,
};

export const MAX_TOKEN_PRESETS = [
  { label: "16k", value: 16384 },
  { label: "32k", value: 32768 },
  { label: "64k", value: 65536 },
  { label: "128k", value: 131072 },
  { label: "256k", value: 262144 },
] as const;

export const PROVIDER_CATEGORIES = ["international", "aggregator", "china", "local", "custom"] as const;

export const REASONING_EFFORT_OPTIONS = ["default", "none", "low", "medium", "high", "xhigh", "max"] as const;

export const providerFields = {
  llmModel: "",
  llmBaseUrl: "",
  llmApiKey: "",
  llmCustomHeaders: "",
  llmReasoningEffort: "" as LLMSettings["llmReasoningEffort"],
};

export type ProviderDraftFields = typeof providerFields;

export function computeEffectiveOutputLimit(
  provider: string,
  rawMaxTokens: number,
  effort: LLMSettings["llmReasoningEffort"],
): number {
  const base = Number.isFinite(rawMaxTokens) && rawMaxTokens > 0 ? Math.trunc(rawMaxTokens) : 0;
  if (effort && effort !== "none") return Math.max(base, 65536);
  if (provider === "ollama") return Math.max(base, 8192);
  if (provider === "deepseek") return Math.max(base, 16384);
  if (provider === "openai_compatible") return Math.max(base, 65536);
  return Math.max(base, 32768);
}

export function readSection<T extends object>(defaults: T, data?: Partial<T>): T {
  const section = { ...defaults };
  for (const key of Object.keys(defaults) as (keyof T)[]) {
    section[key] = data?.[key] ?? defaults[key];
  }
  return section;
}

export function headersValid(value: string) {
  if (!value.trim()) return true;
  try {
    const headers = JSON.parse(value);
    return (
      headers !== null &&
      typeof headers === "object" &&
      !Array.isArray(headers) &&
      Object.values(headers).every(header => typeof header === "string")
    );
  } catch {
    return false;
  }
}

export const endpoint = (url?: string) => (url ?? "").trim().replace(/\/+$/, "");

export function extractApiErrorMessage(error: unknown, fallback: string): string {
  if (error && typeof error === "object") {
    const detail = (error as { response?: { data?: { detail?: unknown } } }).response?.data?.detail;
    if (typeof detail === "string" && detail.trim()) {
      return detail.trim().replace(/^Value error,\s*/i, "");
    }
    if (Array.isArray(detail) && detail.length > 0) {
      const parts = detail
        .map(item =>
          item && typeof item === "object" && typeof (item as { msg?: unknown }).msg === "string"
            ? (item as { msg: string }).msg.replace(/^Value error,\s*/i, "")
            : "",
        )
        .filter(Boolean);
      if (parts.length > 0) return parts.join("; ");
    }
    if (error instanceof Error && error.message.trim()) {
      return error.message.trim();
    }
  }
  return fallback;
}

export function normalizeAllowlistInput(raw: string): string | null {
  const cleaned = raw.trim();
  if (!cleaned || cleaned.length > 512 || /[\s\\?#*]/.test(cleaned)) return null;
  try {
    const parsed = new URL(cleaned);
    if (
      (parsed.protocol !== "http:" && parsed.protocol !== "https:") ||
      !parsed.hostname ||
      parsed.username ||
      parsed.password ||
      parsed.port === "0"
    ) {
      return null;
    }
    return cleaned.replace(/\/+$/, "");
  } catch {
    return null;
  }
}
