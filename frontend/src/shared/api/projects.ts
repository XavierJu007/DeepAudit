import { apiClient } from "./serverClient";

export interface ProjectCodeStatsLanguage {
  language: string;
  files: number;
  lines: number;
  non_empty_lines: number;
  frontend_lines: number;
  backend_lines: number;
  other_lines: number;
  percentage: number;
}

export interface ProjectCodeStats {
  available: boolean;
  reason?: string;
  total_lines?: number;
  non_empty_lines?: number;
  total_files?: number;
  frontend_lines?: number;
  frontend_files?: number;
  backend_lines?: number;
  backend_files?: number;
  other_lines?: number;
  other_files?: number;
  by_language?: ProjectCodeStatsLanguage[];
}

export async function getProjectCodeStats(projectId: string): Promise<ProjectCodeStats> {
  const res = await apiClient.get<ProjectCodeStats>(
    `/projects/${encodeURIComponent(projectId)}/code-stats`,
  );
  return res.data;
}
