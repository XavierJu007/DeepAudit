import type { AgentFinding } from "@/shared/api/agentTasks";
import { asNonEmptyString, asPlainRecord } from "../proofExtractors";

export interface ResolvedCoverageFuzzerProof {
  verified: boolean | null;
  tier: string | null;
  engine: string | null;
  sanitizer: string | null;
  errorType: string | null;
  crashInputPreview: string | null;
  crashInputHex: string | null;
  minimizedLen: number | null;
  executions: number | null;
  coverageEdges: number | null;
  crashFrames: string[];
}

export interface ResolvedTopologyEvidenceEntry {
  key: string;
  value: string;
}

export interface ResolvedMicroserviceTopologyProof {
  verified: boolean | null;
  tier: string | null;
  scenario: string | null;
  servicesStarted: string[];
  networkIsolated: boolean | null;
  evidence: ResolvedTopologyEvidenceEntry[];
  observations: string[];
}

function asNonNegInt(value: unknown): number | null {
  return typeof value === "number" && Number.isFinite(value) && value >= 0
    ? Math.floor(value)
    : null;
}

function formatEvidenceValue(value: unknown): string | null {
  if (typeof value === "string") {
    const trimmed = value.trim();
    return trimmed.length > 0 ? trimmed : null;
  }
  if (typeof value === "number") {
    return Number.isFinite(value) ? value.toLocaleString() : null;
  }
  if (typeof value === "boolean") {
    return value ? "true" : "false";
  }
  if (Array.isArray(value)) {
    const parts = value
      .map((item) =>
        typeof item === "string" || typeof item === "number" || typeof item === "boolean"
          ? String(item).trim()
          : "",
      )
      .filter((s) => s.length > 0);
    return parts.length > 0 ? parts.slice(0, 8).join(", ") : null;
  }
  const obj = asPlainRecord(value);
  if (obj) {
    const pairs = Object.entries(obj)
      .filter(
        ([, v]) =>
          typeof v === "string" ||
          (typeof v === "number" && Number.isFinite(v)) ||
          typeof v === "boolean",
      )
      .slice(0, 8)
      .map(([k, v]) => `${k}: ${String(v)}`);
    return pairs.length > 0 ? pairs.join(", ") : null;
  }
  return null;
}

export function extractCoverageFuzzerProof(
  finding: Partial<Pick<AgentFinding, "verification_artifact" | "finding_metadata" | "verification_tier">>,
): ResolvedCoverageFuzzerProof | null {
  const artifact = asPlainRecord(finding.verification_artifact);
  const meta = asPlainRecord(finding.finding_metadata);
  const raw = asPlainRecord(artifact?.fuzz_proof ?? meta?.fuzz_proof);
  if (!raw) return null;

  const verified =
    typeof raw.verified === "boolean"
      ? raw.verified
      : typeof raw.triggered === "boolean"
        ? raw.triggered
        : null;
  const engine = asNonEmptyString(raw.engine);
  const sanitizer = asNonEmptyString(raw.sanitizer);
  const errorType = asNonEmptyString(raw.error_type);
  const crashInputPreview = asNonEmptyString(raw.crash_input_preview);
  const crashInputHex = asNonEmptyString(raw.crash_input_hex);
  const minimizedLen = asNonNegInt(raw.minimized_len);
  const executions = asNonNegInt(raw.executions);
  const coverageEdges = asNonNegInt(raw.coverage_edges);

  const crashFrames: string[] = [];
  const rawFrames = Array.isArray(raw.crash_frames)
    ? raw.crash_frames
    : Array.isArray(raw.frames)
      ? raw.frames
      : [];
  for (const frame of rawFrames) {
    const s = asNonEmptyString(frame);
    if (s) crashFrames.push(s);
  }

  if (
    verified === null &&
    !engine &&
    !sanitizer &&
    !errorType &&
    !crashInputPreview &&
    !crashInputHex &&
    minimizedLen === null &&
    executions === null &&
    coverageEdges === null &&
    crashFrames.length === 0
  ) {
    return null;
  }

  return {
    verified,
    tier: asNonEmptyString(raw.tier ?? raw.verification_tier) ?? asNonEmptyString(finding.verification_tier),
    engine,
    sanitizer,
    errorType,
    crashInputPreview,
    crashInputHex,
    minimizedLen,
    executions,
    coverageEdges,
    crashFrames,
  };
}

export function extractMicroserviceTopologyProof(
  finding: Partial<Pick<AgentFinding, "verification_artifact" | "finding_metadata" | "verification_tier">>,
): ResolvedMicroserviceTopologyProof | null {
  const artifact = asPlainRecord(finding.verification_artifact);
  const meta = asPlainRecord(finding.finding_metadata);
  const raw = asPlainRecord(artifact?.topology_proof ?? meta?.topology_proof);
  if (!raw) return null;

  const verified = typeof raw.verified === "boolean" ? raw.verified : null;
  const scenario = asNonEmptyString(raw.scenario);
  const networkIsolated =
    typeof raw.network_isolated === "boolean" ? raw.network_isolated : null;

  const servicesStarted: string[] = [];
  if (Array.isArray(raw.services_started)) {
    for (const svc of raw.services_started) {
      const s = asNonEmptyString(svc);
      if (s) servicesStarted.push(s);
    }
  }

  const evidence: ResolvedTopologyEvidenceEntry[] = [];
  const rawEvidence = asPlainRecord(raw.evidence);
  if (rawEvidence) {
    for (const [key, val] of Object.entries(rawEvidence)) {
      if (evidence.length >= 12) break;
      const formatted = formatEvidenceValue(val);
      if (formatted) evidence.push({ key, value: formatted });
    }
  }

  const observations: string[] = [];
  if (Array.isArray(raw.observations)) {
    for (const obs of raw.observations) {
      const s = asNonEmptyString(obs);
      if (s) observations.push(s);
    }
  }

  if (
    verified === null &&
    !scenario &&
    networkIsolated === null &&
    servicesStarted.length === 0 &&
    evidence.length === 0 &&
    observations.length === 0
  ) {
    return null;
  }

  return {
    verified,
    tier: asNonEmptyString(raw.tier ?? raw.verification_tier) ?? asNonEmptyString(finding.verification_tier),
    scenario,
    servicesStarted,
    networkIsolated,
    evidence,
    observations,
  };
}
