import type { AgentFinding } from "@/shared/api/agentTasks";
import { asNonEmptyString, asPlainRecord, stringifyProbeValue } from "./primitives";

export interface ResolvedExternalVerification {
  source: string;
  isNornelle: boolean;
  verifypackId: string | null;
  summary: string | null;
  verdict: string | null;
}

export interface ResolvedBrowserLiveProof {
  confirmed: boolean;
  mode: string | null;
  evidenceSummary: string | null;
  durationMs: number | null;
  probeDetails: Array<{ kind: "canary" | "dialog" | "dom"; value: string }>;
}

export interface ResolvedSanitizerPayload {
  payload: string;
  reason: string | null;
}

export interface ResolvedSanitizerProof {
  verdict: "bypassable" | "sound";
  functionName: string | null;
  sinkKind: string | null;
  reasoning: string | null;
  testedPayloadsCount: number | null;
  survivingPayloads: ResolvedSanitizerPayload[];
}

export function extractExternalVerification(
  finding: Partial<Pick<AgentFinding, "finding_metadata">>,
): ResolvedExternalVerification | null {
  const meta = asPlainRecord(finding.finding_metadata);
  const ext = asPlainRecord(meta?.external_verification);
  if (!ext) return null;
  const source = asNonEmptyString(ext.source);
  if (!source) return null;
  return {
    source,
    isNornelle: source.toLowerCase() === "nornelle",
    verifypackId: asNonEmptyString(ext.verifypack_id),
    summary: asNonEmptyString(ext.summary),
    verdict: asNonEmptyString(ext.verdict),
  };
}

export function extractBrowserLiveProof(
  finding: Partial<Pick<AgentFinding, "verification_artifact">>,
): ResolvedBrowserLiveProof | null {
  const artifact = asPlainRecord(finding.verification_artifact);
  if (!artifact) return null;
  const raw = asPlainRecord(artifact.browser_live_proof);
  const isMode = artifact.verification_mode === "browser_live_proof";
  if (!isMode && !raw) return null;

  const probe = asPlainRecord(raw?.probe_output);
  const probeDetails: ResolvedBrowserLiveProof["probeDetails"] = [];
  if (probe) {
    const canary = stringifyProbeValue(probe.canary ?? probe.canary_token ?? probe.marker);
    if (canary) probeDetails.push({ kind: "canary", value: canary });
    const dialog = stringifyProbeValue(probe.dialog ?? probe.dialog_message ?? probe.alert_text);
    if (dialog) probeDetails.push({ kind: "dialog", value: dialog });
    const domMatch = stringifyProbeValue(
      probe.dom_match ?? probe.matched_selector ?? probe.sink_match,
    );
    if (domMatch) probeDetails.push({ kind: "dom", value: domMatch });
  }

  const durationRaw = raw?.duration_ms;
  const durationMs =
    typeof durationRaw === "number" && Number.isFinite(durationRaw) && durationRaw >= 0
      ? durationRaw
      : null;

  return {
    confirmed: typeof raw?.confirmed === "boolean" ? raw.confirmed : isMode,
    mode: asNonEmptyString(raw?.mode),
    evidenceSummary:
      asNonEmptyString(raw?.evidence_summary) ??
      (isMode ? asNonEmptyString(artifact.evidence_summary) : null),
    durationMs,
    probeDetails,
  };
}

export function extractSanitizerProof(
  finding: Partial<Pick<AgentFinding, "verification_artifact" | "finding_metadata">>,
): ResolvedSanitizerProof | null {
  const artifact = asPlainRecord(finding.verification_artifact);
  const meta = asPlainRecord(finding.finding_metadata);
  const raw = asPlainRecord(artifact?.sanitizer_proof ?? meta?.sanitizer_proof);
  if (!raw) return null;

  const verdict = (asNonEmptyString(raw.verdict) ?? "").toLowerCase();
  if (verdict !== "bypassable" && verdict !== "sound") return null;

  const survivingPayloads: ResolvedSanitizerPayload[] = [];
  if (Array.isArray(raw.surviving_payloads)) {
    for (const item of raw.surviving_payloads) {
      if (typeof item === "string" && item.trim()) {
        survivingPayloads.push({ payload: item.trim(), reason: null });
        continue;
      }
      const rec = asPlainRecord(item);
      if (!rec) continue;
      const payload = asNonEmptyString(rec.payload ?? rec.input ?? rec.witness ?? rec.value);
      if (!payload) continue;
      survivingPayloads.push({
        payload,
        reason: asNonEmptyString(rec.reason ?? rec.note ?? rec.sink_effect),
      });
    }
  }

  const countRaw = raw.tested_payloads_count;
  const testedPayloadsCount =
    typeof countRaw === "number" && Number.isFinite(countRaw) && countRaw >= 0 ? countRaw : null;

  return {
    verdict,
    functionName: asNonEmptyString(raw.function_name),
    sinkKind: asNonEmptyString(raw.sink_kind),
    reasoning: asNonEmptyString(raw.reasoning ?? raw.summary),
    testedPayloadsCount,
    survivingPayloads,
  };
}
