import { NextRequest, NextResponse } from "next/server";
import { getServerSession } from "next-auth";
import { withAuth } from "../../../src/lib/auth_guard";
import { listTenantReports } from "../../../src/repositories/report_repo";
import {
  normalizeReportStatus,
  syncTenantPartnerReports,
} from "../../../src/services/report_service";

export async function GET(req: NextRequest): Promise<NextResponse> {
  const session = await getServerSession();
  if (!session?.user?.tenantId) {
    return NextResponse.json({ error: "Unauthorized" }, { status: 401 });
  }
  const status = normalizeReportStatus(req.nextUrl.searchParams.get("status"));
  const reports = await listTenantReports(session.user.tenantId, status);
  return NextResponse.json({ reports });
}

async function createReportSyncHandler(
  req: NextRequest,
  tenantId: string,
): Promise<NextResponse> {
  const payload = (await req.json()) as { status?: string; partnerUrl?: string };
  const result = await syncTenantPartnerReports(
    tenantId,
    payload.status,
    String(payload.partnerUrl ?? ""),
  );
  return NextResponse.json(result);
}

export const POST = withAuth(createReportSyncHandler);
