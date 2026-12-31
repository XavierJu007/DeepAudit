import { apiClient } from "./serverClient";

export interface NornelleEndpoints {
  stream_ndjson: string;
  stream_grpc: string;
  mcp_http: string;
  reverse_slice: string;
  diff_cone: string;
  call_graph: string;
}

export interface NornelleStreamSession {
  session_id: string;
  user_id: string;
  transport: string;
  connected_at: string;
  frames_in: number;
  frames_out: number;
  heartbeats_in: number;
  heartbeats_out: number;
}

export interface NornelleRecentEvent {
  event_type: string;
  project_id: string;
  timestamp: string;
  summary: string;
}

export interface NornelleStreamTelemetry {
  active_connections: number;
  sessions: NornelleStreamSession[];
  frames_in: number;
  frames_out: number;
  heartbeats_in: number;
  heartbeats_out: number;
  reverse_slice_count: number;
  reverse_slice_avg_ms: number;
  reverse_slice_cache_hits: number;
  diff_cone_count: number;
  verifypack_writebacks: number;
  recent_events: NornelleRecentEvent[];
}

export interface NornelleCacheStats {
  entries: number;
  max_entries: number;
  ttl_seconds: number;
  hits: number;
  misses: number;
  hit_rate: number;
  evictions: number;
}

export interface NornelleIntegrationStatus {
  protocol_version: string;
  endpoints: NornelleEndpoints;
  capabilities: string[];
  stream: NornelleStreamTelemetry;
  cache: NornelleCacheStats;
}

export interface NornelleSelfCheckItem {
  name: string;
  status: string;
  detail: string;
}

export interface NornelleSelfCheckResult {
  ok: boolean;
  checked_at: string;
  checks: NornelleSelfCheckItem[];
}

export interface NornelleClearCacheResult {
  cleared: number;
  cache: NornelleCacheStats;
}

export const nornelleIntegrationApi = {
  async getStatus(): Promise<NornelleIntegrationStatus> {
    const res = await apiClient.get<NornelleIntegrationStatus>("/integrations/nornelle/status");
    return res.data;
  },

  async runSelfCheck(): Promise<NornelleSelfCheckResult> {
    const res = await apiClient.post<NornelleSelfCheckResult>("/integrations/nornelle/self-check");
    return res.data;
  },

  async clearCache(projectId?: string): Promise<NornelleClearCacheResult> {
    const payload = projectId ? { project_id: projectId } : {};
    const res = await apiClient.post<NornelleClearCacheResult>(
      "/integrations/nornelle/cache/clear",
      payload,
    );
    return res.data;
  },
};
