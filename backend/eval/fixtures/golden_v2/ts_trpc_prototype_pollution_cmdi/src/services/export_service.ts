import { mergeRuntimeOptions } from "../lib/deep_merge";
import { executeExportCommand } from "../lib/command_runner";
import type { ExportRequest } from "../server/router";

export interface ExportJobResult {
  format: string;
  outputName: string;
  stdout: string;
}

export async function prepareExportJob(input: ExportRequest): Promise<ExportJobResult> {
  const defaults: Record<string, unknown> = {
    format: input.format,
    outputName: input.outputName,
    orientation: "portrait",
  };
  const merged = mergeRuntimeOptions(defaults, input.overrides);
  const format = String(merged.format ?? "pdf");
  const outputName = String(merged.outputName ?? "report.pdf");
  const stdout = await executeExportCommand(format, outputName);
  return { format, outputName, stdout };
}
