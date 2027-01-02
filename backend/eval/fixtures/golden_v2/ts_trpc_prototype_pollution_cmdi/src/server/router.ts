import { z } from "zod";
import { createTRPCRouter, protectedProcedure } from "./trpc";
import { prepareExportJob, type ExportJobResult } from "../services/export_service";

const ExportRequestSchema = z.object({
  format: z.string(),
  outputName: z.string(),
  overrides: z.record(z.string(), z.unknown()),
});

export type ExportRequest = z.infer<typeof ExportRequestSchema>;

export async function runExportJob(input: ExportRequest): Promise<ExportJobResult> {
  return prepareExportJob(input);
}

export function buildAppRouter() {
  return createTRPCRouter({
    exports: {
      run: protectedProcedure
        .input(ExportRequestSchema)
        .mutation(({ input }) => runExportJob(input)),
    },
  });
}

export const appRouter = buildAppRouter();
