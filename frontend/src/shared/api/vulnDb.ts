/**
 * Offline Vulnerability Library API
 * 离线漏洞知识库与 CVE 情报 API
 */

import { apiClient } from "./serverClient";

export type VulnSeverity = "critical" | "high" | "medium" | "low";

export interface VulnDbBundle {
  id: string;
  filename: string;
  sha256: string;
  entry_count: number;
  imported_at: string;
}

export interface VulnDbStats {
  total_patterns: number;
  builtin_patterns: number;
  pack_patterns: number;
  total_cves: number;
  builtin_cves: number;
  imported_cves: number;
  languages: string[];
  ecosystems: string[];
  categories: string[];
  bundles: VulnDbBundle[];
}

export interface CodePatternEntry {
  id: string;
  title: string;
  title_zh: string;
  cwe_id: string;
  owasp: string;
  severity: string;
  languages: string[];
  frameworks: string[];
  category: string;
  sinks: string[];
  sources: string[];
  bypass_techniques: string[];
  effective_defenses: string[];
  remediation: string;
  fix_example: string;
  references: string[];
  source: string;
}

export interface CodePatternListResponse {
  total: number;
  items: CodePatternEntry[];
}

export interface CveAffectedRange {
  introduced?: string;
  fixed?: string;
  [key: string]: unknown;
}

export interface CveAdvisoryEntry {
  id: string;
  aliases: string[];
  ecosystem: string;
  package: string;
  affected_ranges: CveAffectedRange[];
  fixed_version: string;
  severity: string;
  cvss: number | null;
  cwe_ids: string[];
  summary: string;
  remediation: string;
  source: string;
}

export interface CveListResponse {
  total: number;
  items: CveAdvisoryEntry[];
}

export interface VulnDbImportResponse {
  bundle: VulnDbBundle;
  imported_count: number;
  skipped_count: number;
}

export interface VulnDbDeleteResponse {
  deleted: boolean;
  id: string;
}

export interface PatternQueryParams {
  q?: string;
  language?: string;
  cwe?: string;
  severity?: string;
  category?: string;
  limit?: number;
  offset?: number;
}

export interface CveQueryParams {
  q?: string;
  ecosystem?: string;
  package?: string;
  severity?: string;
  limit?: number;
  offset?: number;
}

function compactParams<T extends object>(params?: T): Record<string, string | number> | undefined {
  if (!params) return undefined;
  const out: Record<string, string | number> = {};
  for (const [key, value] of Object.entries(params)) {
    if (value === undefined || value === null || value === "") continue;
    out[key] = value as string | number;
  }
  return Object.keys(out).length > 0 ? out : undefined;
}

export async function getVulnDbStats(): Promise<VulnDbStats> {
  const response = await apiClient.get<VulnDbStats>("/vuln-db/stats");
  return response.data;
}

export async function getVulnDbPatterns(params?: PatternQueryParams): Promise<CodePatternListResponse> {
  const response = await apiClient.get<CodePatternListResponse>("/vuln-db/patterns", {
    params: compactParams(params),
  });
  return response.data;
}

export async function getVulnDbCves(params?: CveQueryParams): Promise<CveListResponse> {
  const response = await apiClient.get<CveListResponse>("/vuln-db/cves", {
    params: compactParams(params),
  });
  return response.data;
}

export async function importVulnDbBundle(file: File): Promise<VulnDbImportResponse> {
  const formData = new FormData();
  formData.append("file", file);
  const response = await apiClient.post<VulnDbImportResponse>("/vuln-db/import", formData, {
    headers: { "Content-Type": "multipart/form-data" },
  });
  return response.data;
}

export async function deleteVulnDbBundle(bundleId: string): Promise<VulnDbDeleteResponse> {
  const response = await apiClient.delete<VulnDbDeleteResponse>(
    `/vuln-db/bundles/${encodeURIComponent(bundleId)}`
  );
  return response.data;
}
