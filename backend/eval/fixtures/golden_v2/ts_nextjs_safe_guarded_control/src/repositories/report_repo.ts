export interface ReportRecord {
  id: string;
  title: string;
  status: string;
}

interface SqlPoolLike {
  query<T>(text: string, values: readonly unknown[]): Promise<{ rows: T[] }>;
}

declare const pool: SqlPoolLike;

export async function listTenantReports(
  tenantId: string,
  status: string,
): Promise<ReportRecord[]> {
  const result = await pool.query<ReportRecord>(
    "SELECT id, title, status FROM reports WHERE tenant_id = $1 AND status = $2 ORDER BY created_at DESC",
    [tenantId, status],
  );
  return result.rows;
}
