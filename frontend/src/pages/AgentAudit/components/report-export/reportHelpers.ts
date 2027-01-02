import type { AgentFinding, AgentTask } from "@/shared/api/agentTasks";

export function formatBytes(bytes: number): string {
  if (bytes === 0) return "0 B";
  const k = 1024;
  const sizes = ["B", "KB", "MB"];
  const i = Math.floor(Math.log(bytes) / Math.log(k));
  return `${parseFloat((bytes / Math.pow(k, i)).toFixed(1))} ${sizes[i]}`;
}

const ENRICHABLE_FINDING_FIELDS = [
  "verification_status",
  "verification_artifact",
  "poc_code",
  "poc_script",
  "poc_steps",
  "poc_output",
  "expected_observation",
  "suppressed",
  "suppression_rule",
] as const;

export function enrichJsonReport(
  rawData: unknown,
  task: AgentTask | null,
  findings: AgentFinding[],
): unknown {
  const report = typeof rawData === "string" ? JSON.parse(rawData) : rawData;
  if (!report || typeof report !== "object" || Array.isArray(report)) return rawData;
  const record = report as Record<string, unknown>;
  const byId = new Map<string, AgentFinding>();
  for (const item of findings) {
    if (item?.id) byId.set(item.id, item);
  }
  const nextFindings = Array.isArray(record.findings)
    ? record.findings.map((entry) => {
        if (!entry || typeof entry !== "object" || Array.isArray(entry)) return entry;
        const findingObj = entry as Record<string, unknown>;
        const match = typeof findingObj.id === "string" ? byId.get(findingObj.id) : undefined;
        if (!match) return entry;
        let patched: Record<string, unknown> | null = null;
        for (const key of ENRICHABLE_FINDING_FIELDS) {
          if (findingObj[key] == null && match[key] != null) {
            if (!patched) patched = { ...findingObj };
            patched[key] = match[key];
          }
        }
        return patched ?? entry;
      })
    : record.findings;

  const hasSuppressedArray =
    Array.isArray(record.suppressed_findings) && record.suppressed_findings.length > 0;
  const hasInlineSuppressed =
    Array.isArray(nextFindings) &&
    nextFindings.some(
      (item) =>
        item && typeof item === "object" && (item as Record<string, unknown>).suppressed === true,
    );
  const localSuppressed =
    !hasSuppressedArray && !hasInlineSuppressed
      ? findings.filter((item) => item.suppressed === true)
      : null;

  const repoStats = record.repo_stats as Record<string, unknown> | null | undefined;
  const hasChains =
    (Array.isArray(record.composed_attack_chains) && record.composed_attack_chains.length > 0) ||
    (repoStats &&
      typeof repoStats === "object" &&
      Array.isArray(repoStats.composed_attack_chains) &&
      repoStats.composed_attack_chains.length > 0);
  const taskChains = task?.repo_stats?.composed_attack_chains;
  const fallbackChains =
    !hasChains && Array.isArray(taskChains) && taskChains.length > 0 ? taskChains : null;

  if (nextFindings === record.findings && !localSuppressed?.length && !fallbackChains) {
    return report;
  }
  return {
    ...record,
    findings: nextFindings,
    ...(localSuppressed && localSuppressed.length > 0
      ? { suppressed_findings: localSuppressed }
      : {}),
    ...(fallbackChains ? { composed_attack_chains: fallbackChains } : {}),
  };
}

export function isEditableElement(target: EventTarget | null): boolean {
  if (!(target instanceof HTMLElement)) return false;
  const tag = target.tagName;
  return tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT" || target.isContentEditable;
}
