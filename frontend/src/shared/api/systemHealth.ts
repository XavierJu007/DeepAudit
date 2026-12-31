import { apiClient } from "./serverClient";

export type OverallRuntimeStatus = "READY" | "DEGRADED";
export type DockerHealthStatus = "READY" | "DEGRADED" | "NOT_AVAILABLE";
export type SandboxProfileStatus = "READY" | "NOT_BUILT" | "DOCKER_UNAVAILABLE";
export type CliToolStatus = "READY" | "MISSING";

export interface DockerRuntimeHealth {
  available: boolean;
  status: DockerHealthStatus;
  server_version: string | null;
  os_type: string | null;
  architecture: string | null;
  mem_total_bytes: number | null;
  cpus: number | null;
  error: string | null;
  managed_containers?: number;
  managed_volumes?: number;
  managed_networks?: number;
}

export interface SandboxProfileHealth {
  profile: string;
  image: string;
  published_image: string | null;
  status: SandboxProfileStatus;
  local_tag_present: boolean;
  published_tag_present: boolean;
  size_bytes: number | null;
  build_command: string;
  features: string;
}

export interface CliToolHealth {
  name: string;
  status: CliToolStatus;
  version: string | null;
  source: "host" | "missing";
}

export interface ExtensionPackHealth {
  loaded: boolean;
  enabled: boolean;
  pack_id: string | null;
  version: string | null;
  compatible?: boolean;
  core_version?: string | null;
  prompt_count?: number;
  rule_count?: number;
  warnings?: string[];
}

export interface EngineCacheUsage {
  entries: number;
  bytes: number;
}

export interface AnalysisCacheHealth {
  root_configured: boolean;
  total_entries: number;
  ready_entries: number;
  corrupt_entries: number;
  total_bytes: number;
  ttl_days: number;
  by_engine: Record<string, EngineCacheUsage>;
}

export interface SemanticCacheHealth {
  status: string;
  entries: number;
  size_bytes: number;
  hits: number;
  misses: number;
  hit_rate: number;
  db_path?: string;
}

export type SandboxWebRuntimesStatus = "ready" | "degraded" | "unavailable";

export interface SandboxWebRuntimesHealth {
  image: string;
  status: SandboxWebRuntimesStatus | string;
  image_present: boolean;
  runtimes: Record<string, boolean>;
  missing: string[];
  error: string | null;
}

export interface LlmProviderSummaryHealth {
  provider: string;
  model: string | null;
  model_configured: boolean;
  api_key_configured: boolean;
  custom_endpoint_configured: boolean;
  allow_custom_endpoints: boolean;
  endpoint_allowlist_configured: boolean;
  ollama_endpoint_configured: boolean;
  configured_provider_keys: string[];
}

export interface RuntimeHealthReport {
  checked_at: string;
  overall_status: OverallRuntimeStatus;
  docker: DockerRuntimeHealth;
  managed_containers?: number;
  managed_volumes?: number;
  managed_networks?: number;
  sandbox_profiles: SandboxProfileHealth[];
  sandbox_web_runtimes?: SandboxWebRuntimesHealth;
  llm_provider_summary?: LlmProviderSummaryHealth;
  cli_tools: CliToolHealth[];
  extension_pack: ExtensionPackHealth;
  analysis_cache: AnalysisCacheHealth;
  semantic_cache?: SemanticCacheHealth;
  recommendations: string[];
}

export interface ClearAnalysisCacheResult {
  deleted_entries: number;
  freed_bytes: number;
  scope: string;
}

export interface ManagedSandboxCleanupResponse {
  containers_removed: number;
  volumes_removed: number;
  networks_removed?: number;
  temp_dirs_removed: number;
  errors: string[];
}

export const systemHealthApi = {
  async getRuntimeHealth(): Promise<RuntimeHealthReport> {
    const res = await apiClient.get<RuntimeHealthReport>("/system/runtime-health");
    return res.data;
  },

  async exportRuntimeHealthDiagnostics(): Promise<Blob> {
    const res = await apiClient.get<Blob>("/system/runtime-health/export", {
      responseType: "blob",
    });
    return res.data;
  },

  async clearAnalysisCache(projectId?: string): Promise<ClearAnalysisCacheResult> {
    const res = await apiClient.delete<ClearAnalysisCacheResult>("/system/analysis-cache", {
      params: projectId ? { project_id: projectId } : undefined,
    });
    return res.data;
  },
};
