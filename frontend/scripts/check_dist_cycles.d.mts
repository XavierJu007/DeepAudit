export function checkHtmlNoExternalFonts(html: string): { ok: boolean; violations: string[] };
export function extractStaticImports(code: string): string[];
export function findChunkCycles(graph: Record<string, readonly string[]>): string[][];
