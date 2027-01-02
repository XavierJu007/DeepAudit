import { NextRequest, NextResponse } from "next/server";
import { getServerSession } from "next-auth";
import { findOrdersByDepartment } from "../../../src/services/order_service";

export async function GET(req: NextRequest): Promise<NextResponse> {
  const session = await getServerSession();
  if (!session?.user) {
    return NextResponse.json({ error: "Unauthorized" }, { status: 401 });
  }
  const department = req.nextUrl.searchParams.get("department") ?? "sales";
  const orders = await findOrdersByDepartment(department);
  return NextResponse.json({ orders });
}
