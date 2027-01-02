import { initTRPC, TRPCError } from "@trpc/server";

export interface RequestContext {
  userId: string | null;
}

const t = initTRPC.context<RequestContext>().create();

export function isAuthed(opts: {
  ctx: RequestContext;
  next: (args: { ctx: RequestContext }) => unknown;
}) {
  if (!opts.ctx.userId) {
    throw new TRPCError({ code: "UNAUTHORIZED" });
  }
  return opts.next({ ctx: opts.ctx });
}

export const createTRPCRouter = t.router;
export const publicProcedure = t.procedure;
export const protectedProcedure = t.procedure.use(isAuthed);
