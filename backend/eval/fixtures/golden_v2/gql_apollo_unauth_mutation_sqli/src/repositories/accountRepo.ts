import { runRawQuery } from "../db";

export async function recordAccountAudit(accountId: string, action: string): Promise<void> {
  const stmt = `INSERT INTO account_audit_events (account_id, action) VALUES ('${accountId}', '${action}')`;
  await runRawQuery(stmt);
}

export async function findOrderNotesByTerm(term: string): Promise<Array<Record<string, unknown>>> {
  const stmt = `SELECT id, account_id, note FROM order_notes WHERE note LIKE '%${term}%'`;
  return runRawQuery(stmt);
}
