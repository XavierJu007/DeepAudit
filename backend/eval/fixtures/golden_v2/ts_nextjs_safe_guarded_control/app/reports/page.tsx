import { getServerSession } from "next-auth";
import { listTenantReports } from "../../src/repositories/report_repo";

export async function PartnerReportsPage() {
  const session = await getServerSession();
  if (!session?.user?.tenantId) {
    return (
      <main>
        <h1>Sign in required</h1>
      </main>
    );
  }
  const reports = await listTenantReports(session.user.tenantId, "published");
  return (
    <main>
      <h1>Partner Reports ({reports.length})</h1>
      <ul>
        {reports.map((report) => (
          <li key={report.id}>{report.title}</li>
        ))}
      </ul>
    </main>
  );
}
