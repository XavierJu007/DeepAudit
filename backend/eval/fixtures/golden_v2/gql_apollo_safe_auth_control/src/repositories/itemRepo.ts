import { Pool } from "pg";

const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  max: 10,
});

export interface ItemRecord {
  id: string;
  name: string;
}

export async function getItemById(id: string): Promise<ItemRecord | null> {
  const result = await pool.query<ItemRecord>("SELECT id, name FROM items WHERE id = $1", [id]);
  return result.rows[0] ?? null;
}

export async function updateItemName(id: string, name: string): Promise<ItemRecord | null> {
  const result = await pool.query<ItemRecord>(
    "UPDATE items SET name = $1 WHERE id = $2 RETURNING id, name",
    [name, id],
  );
  return result.rows[0] ?? null;
}
