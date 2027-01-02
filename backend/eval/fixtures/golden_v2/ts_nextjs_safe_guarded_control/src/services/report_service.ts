import { fetchPartnerMetadata, type PartnerMetadata } from "../clients/partner_client";
import { listTenantReports, type ReportRecord } from "../repositories/report_repo";

const ALLOWED_STATUSES = new Set(["draft", "published", "archived"]);

export interface SyncReportResult {
  metadata: PartnerMetadata;
  reports: ReportRecord[];
}

export function normalizeReportStatus(rawStatus: string | null | undefined): string {
  const candidate = String(rawStatus ?? "published").trim();
  return ALLOWED_STATUSES.has(candidate) ? candidate : "published";
}

export async function syncTenantPartnerReports(
  tenantId: string,
  rawStatus: string | null | undefined,
  partnerUrl: string,
): Promise<SyncReportResult> {
  const status = normalizeReportStatus(rawStatus);
  const metadata = await fetchPartnerMetadata(partnerUrl);
  const reports = await listTenantReports(tenantId, status);
  return { metadata, reports };
}
