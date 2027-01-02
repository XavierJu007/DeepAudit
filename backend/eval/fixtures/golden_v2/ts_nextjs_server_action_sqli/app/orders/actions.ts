"use server";

import { getServerSession } from "next-auth";
import { findOrdersByDepartment, type OrderSummary } from "../../src/services/order_service";

export async function searchCustomerOrders(formData: FormData): Promise<OrderSummary[]> {
  const session = await getServerSession();
  if (!session?.user) {
    throw new Error("Unauthorized");
  }
  const department = String(formData.get("department") ?? "");
  return findOrdersByDepartment(department);
}
