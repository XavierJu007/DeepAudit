import type { CopilotCitedLocation } from "@/shared/api/interactiveWorkbench";
import type { PresetPrompt } from "./types";

export const PRESET_PROMPTS: readonly PresetPrompt[] = [
  {
    id: "priv_esc",
    labelKey: "agent:copilotPresetPrivEsc",
    defaultLabel: "分析能否组合提权",
  },
  {
    id: "sibling_idor",
    labelKey: "agent:copilotPresetSiblingIdor",
    defaultLabel: "检查同 Controller 其他越权点",
  },
  {
    id: "sandbox_repro",
    labelKey: "agent:copilotPresetSandboxRepro",
    defaultLabel: "在沙箱里写脚本复现验证",
  },
] as const;

const INLINE_REF_RE = /\b([A-Za-z0-9_./-]+\.[A-Za-z0-9]{1,8}):(\d+)(?:-(\d+))?\b/g;

/** Derive clickable source citations from inline file:line refs when the API returns none. */
export function extractFallbackLocations(
  text: string,
  cited?: CopilotCitedLocation[],
): CopilotCitedLocation[] {
  if (cited && cited.length > 0) return cited;
  const found: CopilotCitedLocation[] = [];
  const seen = new Set<string>();
  for (const match of text.matchAll(INLINE_REF_RE)) {
    const filePath = match[1];
    const lineStart = Number.parseInt(match[2], 10);
    const lineEnd = match[3] ? Number.parseInt(match[3], 10) : lineStart;
    const key = `${filePath}:${lineStart}-${lineEnd}`;
    if (!seen.has(key)) {
      seen.add(key);
      found.push({ file_path: filePath, line_start: lineStart, line_end: lineEnd });
    }
  }
  return found;
}
