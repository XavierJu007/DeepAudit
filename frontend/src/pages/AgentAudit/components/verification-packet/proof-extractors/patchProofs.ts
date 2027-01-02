import type { AgentFinding } from "@/shared/api/agentTasks";

export interface ResolvedPatchSummary {
  finding_id: string;
  patch_status: string;
  before_exploit_succeeded: boolean | null;
  after_exploit_blocked: boolean | null;
  tests_passed: boolean | null;
  duration_ms: number | null;
  summary_excerpt: string;
  language: string | null;
  repaired: boolean;
}

export function extractPatchSummary(
  finding: Partial<Pick<AgentFinding, "id" | "finding_metadata">>,
): ResolvedPatchSummary | null {
  const meta =
    finding.finding_metadata && typeof finding.finding_metadata === "object"
      ? (finding.finding_metadata as Record<string, unknown>)
      : null;
  if (!meta) return null;

  const rawPv =
    meta.patch_verification && typeof meta.patch_verification === "object"
      ? (meta.patch_verification as Record<string, unknown>)
      : null;

  const statusRaw = rawPv?.patch_status ?? meta.patch_status;
  const patchStatus = typeof statusRaw === "string" ? statusRaw.trim() : "";
  if (!patchStatus) return null;

  const toBoolOrNull = (val: unknown): boolean | null =>
    typeof val === "boolean" ? val : null;
  const durationRaw = rawPv?.duration_ms ?? meta.patch_duration_ms;
  const durationMs =
    typeof durationRaw === "number" && Number.isFinite(durationRaw) ? durationRaw : null;
  const summaryRaw = rawPv?.summary_excerpt ?? meta.patch_summary ?? meta.summary_excerpt;
  const summaryExcerpt = typeof summaryRaw === "string" ? summaryRaw.trim() : "";
  const langRaw = rawPv?.language ?? meta.patch_language;
  const language = typeof langRaw === "string" && langRaw.trim() ? langRaw.trim() : null;
  const repaired = Boolean(
    rawPv?.repaired === true ||
      rawPv?.patch_repaired === true ||
      meta.patch_repaired === true ||
      meta.repaired === true,
  );
  const fidRaw = rawPv?.finding_id ?? finding.id;

  return {
    finding_id: typeof fidRaw === "string" ? fidRaw : "",
    patch_status: patchStatus,
    before_exploit_succeeded: toBoolOrNull(
      rawPv?.before_exploit_succeeded ?? meta.before_exploit_succeeded,
    ),
    after_exploit_blocked: toBoolOrNull(
      rawPv?.after_exploit_blocked ?? meta.after_exploit_blocked,
    ),
    tests_passed: toBoolOrNull(rawPv?.tests_passed ?? meta.tests_passed),
    duration_ms: durationMs,
    summary_excerpt: summaryExcerpt,
    language,
    repaired,
  };
}

export function patchStatusMeta(
  status: string,
  translate: (key: string) => string,
): { label: string; toneClass: string; dotClass: string } {
  switch (status) {
    case "patch_verified":
      return {
        label: translate("agent:patchStatusVerified"),
        toneClass: "text-success",
        dotClass: "bg-success",
      };
    case "still_vulnerable":
      return {
        label: translate("agent:patchStatusStillVulnerable"),
        toneClass: "text-severity-critical",
        dotClass: "bg-severity-critical",
      };
    case "patch_apply_error":
      return {
        label: translate("agent:patchStatusApplyError"),
        toneClass: "text-severity-critical",
        dotClass: "bg-severity-critical",
      };
    case "tests_failed":
      return {
        label: translate("agent:patchStatusTestsFailed"),
        toneClass: "text-warning",
        dotClass: "bg-warning",
      };
    case "patch_failed":
      return {
        label: translate("agent:patchStatusFailed"),
        toneClass: "text-severity-critical",
        dotClass: "bg-severity-critical",
      };
    default:
      return {
        label: translate("agent:patchStatusSkipped"),
        toneClass: "text-muted-foreground",
        dotClass: "bg-muted-foreground/60",
      };
  }
}
