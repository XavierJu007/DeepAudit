import { PrismaClient } from "@prisma/client";

export interface OrderRow {
  id: string;
  customer_name: string;
  total_cents: number;
  status: string;
}

const prisma = new PrismaClient();

export async function queryOrdersByDepartment(department: string): Promise<OrderRow[]> {
  const sql = `SELECT id, customer_name, total_cents, status FROM orders WHERE department = '${department}' ORDER BY created_at DESC`;
  return prisma.$queryRawUnsafe(sql) as Promise<OrderRow[]>;
}
