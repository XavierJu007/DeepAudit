import { Pool } from "pg";

export const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  max: 10,
});

export async function runRawQuery(sqlText: string): Promise<Array<Record<string, unknown>>> {
  const result = await pool.query(sqlText);
  return result.rows;
}
