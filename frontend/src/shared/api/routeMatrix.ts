import { apiClient } from "./serverClient";

export type RouteGuardStatus =
  | "explicit_authz"
  | "authenticated_only"
  | "public_declared"
  | "missing_guard"
  | "router_inherited"
  | "unknown";

export interface RouteMatrixEntry {
  method: string;
  path: string;
  file_path: string;
  line: number;
  handler: string;
  framework: string;
  guard_status: RouteGuardStatus;
  guards: string[];
  has_input_validation: boolean;
  risk_score: number;
  anomaly: boolean;
  anomaly_reason: string | null;
  recommended_action: string;
}

export interface RouteMatrixSummary {
  total_routes: number;
  explicit_authz: number;
  authenticated_only: number;
  public_declared: number;
  missing_guard: number;
  router_inherited: number;
  unknown: number;
  anomalies: number;
}

export interface RouteMatrixResponse {
  project_id: string;
  source_type: string;
  files_scanned: number;
  frameworks: string[];
  routes: RouteMatrixEntry[];
  summary: RouteMatrixSummary;
}

export async function getProjectRouteMatrix(projectId: string): Promise<RouteMatrixResponse> {
  const res = await apiClient.get<RouteMatrixResponse>(
    `/projects/${encodeURIComponent(projectId)}/route-matrix`,
  );
  return res.data;
}
