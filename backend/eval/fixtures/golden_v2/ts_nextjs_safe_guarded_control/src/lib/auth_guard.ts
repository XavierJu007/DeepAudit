import { NextRequest, NextResponse } from "next/server";
import { getServerSession } from "next-auth";

export type AuthenticatedRouteHandler = (
  req: NextRequest,
  tenantId: string,
) => Promise<NextResponse>;

export function withAuth(handler: AuthenticatedRouteHandler) {
  return async function guardedRoute(req: NextRequest): Promise<NextResponse> {
    const session = await getServerSession();
    if (!session?.user?.tenantId) {
      return NextResponse.json({ error: "Unauthorized" }, { status: 401 });
    }
    return handler(req, session.user.tenantId);
  };
}
