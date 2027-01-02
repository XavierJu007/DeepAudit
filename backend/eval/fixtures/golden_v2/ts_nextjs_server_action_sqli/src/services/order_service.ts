import { queryOrdersByDepartment, type OrderRow } from "../repositories/order_repo";

export type OrderSummary = OrderRow;

export async function findOrdersByDepartment(rawDepartment: string): Promise<OrderSummary[]> {
  const department = rawDepartment.trim();
  if (!department) {
    return [];
  }
  return queryOrdersByDepartment(department);
}
