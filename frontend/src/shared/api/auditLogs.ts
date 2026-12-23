import { apiClient } from "./serverClient";

export interface SecurityAuditLogItem {
  id: string;
  actor_id: string | null;
  actor_email: string | null;
  action: string;
  resource_type: string;
  resource_id: string | null;
  status: string;
  ip_address: string | null;
  summary: string;
  details: Record<string, unknown> | null;
  created_at: string;
}

export interface AuditLogFilters {
  skip?: number;
  limit?: number;
  action?: string;
  status?: string;
  search?: string;
  days?: number;
}

export interface AuditLogPage {
  items: SecurityAuditLogItem[];
  total: number;
  skip: number;
  limit: number;
}

export async function getAuditLogs(params: AuditLogFilters = {}): Promise<AuditLogPage> {
  return (await apiClient.get<AuditLogPage>("/audit-logs/", { params })).data;
}
