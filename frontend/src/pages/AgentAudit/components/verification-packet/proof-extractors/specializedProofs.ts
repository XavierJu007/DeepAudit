import type { AgentFinding } from "@/shared/api/agentTasks";
import { asNonEmptyString, asPlainRecord } from "./primitives";

export interface ResolvedOastEvent {
  protocol: string | null;
  peer: string | null;
  timestamp: string | null;
}

export interface ResolvedOastProof {
  protocol: string | null;
  protocols: string[];
  token: string | null;
  peer: string | null;
  hitCount: number;
  tier: string | null;
  verified: boolean | null;
  events: ResolvedOastEvent[];
}

export interface ResolvedSymbolicProof {
  status: "sat_bypass_proven" | "unsat_guarded" | "unknown";
  solver: string | null;
  witnessInput: string | null;
  unsatCore: string[];
}

export interface ResolvedNativeCrashProof {
  sanitizer: string | null;
  errorType: string | null;
  frames: string[];
}

export interface ResolvedRedosProof {
  lengths: number[];
  timingsMs: Array<number | null>;
  growthRatio: number | null;
  timedOutAt: number | null;
  catastrophic: boolean | null;
}

export function extractOastProof(
  finding: Partial<Pick<AgentFinding, "verification_artifact" | "finding_metadata" | "verification_tier">>,
): ResolvedOastProof | null {
  const artifact = asPlainRecord(finding.verification_artifact);
  const meta = asPlainRecord(finding.finding_metadata);
  const raw = asPlainRecord(artifact?.oast_proof ?? meta?.oast_proof);
  if (!raw) return null;

  const events: ResolvedOastEvent[] = [];
  if (Array.isArray(raw.events)) {
    for (const item of raw.events) {
      const rec = asPlainRecord(item);
      if (!rec) continue;
      events.push({
        protocol: asNonEmptyString(rec.protocol),
        peer: asNonEmptyString(rec.peer ?? rec.remote_addr ?? rec.source_ip),
        timestamp: asNonEmptyString(rec.timestamp ?? rec.at ?? rec.received_at),
      });
    }
  }

  const protocolSet = new Set<string>();
  const singleProto = asNonEmptyString(raw.protocol);
  if (singleProto) protocolSet.add(singleProto.toUpperCase());
  if (Array.isArray(raw.protocols)) {
    for (const p of raw.protocols) {
      const sp = asNonEmptyString(p);
      if (sp) protocolSet.add(sp.toUpperCase());
    }
  }
  for (const evt of events) {
    if (evt.protocol) protocolSet.add(evt.protocol.toUpperCase());
  }

  const hitRaw = raw.hit_count ?? raw.hits;
  const hitCount =
    typeof hitRaw === "number" && Number.isFinite(hitRaw) && hitRaw >= 0
      ? Math.floor(hitRaw)
      : events.length;

  return {
    protocol: singleProto ? singleProto.toUpperCase() : [...protocolSet][0] ?? null,
    protocols: [...protocolSet],
    token: asNonEmptyString(raw.token ?? raw.canary),
    peer: asNonEmptyString(raw.peer ?? raw.remote_addr ?? raw.source_ip) ?? events[0]?.peer ?? null,
    hitCount,
    tier: asNonEmptyString(raw.tier ?? raw.verification_tier) ?? asNonEmptyString(finding.verification_tier),
    verified: typeof raw.verified === "boolean" ? raw.verified : null,
    events,
  };
}

export function extractSymbolicProof(
  finding: Partial<Pick<AgentFinding, "verification_artifact" | "finding_metadata">>,
): ResolvedSymbolicProof | null {
  const artifact = asPlainRecord(finding.verification_artifact);
  const meta = asPlainRecord(finding.finding_metadata);
  const raw = asPlainRecord(artifact?.symbolic_proof ?? meta?.symbolic_proof);
  if (!raw) return null;

  const statusRaw = (asNonEmptyString(raw.status) ?? "unknown").toLowerCase();
  const status: ResolvedSymbolicProof["status"] =
    statusRaw === "sat_bypass_proven" || statusRaw === "unsat_guarded"
      ? statusRaw
      : "unknown";

  const unsatCore: string[] = [];
  if (Array.isArray(raw.unsat_core)) {
    for (const item of raw.unsat_core) {
      const s = asNonEmptyString(item);
      if (s) unsatCore.push(s);
    }
  }

  let witnessInput: string | null = null;
  if (typeof raw.witness_input === "string") {
    witnessInput = raw.witness_input.trim() || null;
  } else if (raw.witness_input !== undefined && raw.witness_input !== null) {
    try {
      witnessInput = JSON.stringify(raw.witness_input);
    } catch {
      witnessInput = null;
    }
  }

  return {
    status,
    solver: asNonEmptyString(raw.solver)?.toLowerCase() ?? null,
    witnessInput,
    unsatCore,
  };
}

export function extractNativeCrashProof(
  finding: Partial<Pick<AgentFinding, "verification_artifact" | "finding_metadata">>,
): ResolvedNativeCrashProof | null {
  const artifact = asPlainRecord(finding.verification_artifact);
  const meta = asPlainRecord(finding.finding_metadata);
  const raw = asPlainRecord(artifact?.native_crash_proof ?? meta?.native_crash_proof);
  if (!raw) return null;

  const frames: string[] = [];
  const rawFrames = Array.isArray(raw.frames) ? raw.frames : Array.isArray(raw.crash_frames) ? raw.crash_frames : [];
  for (const frame of rawFrames) {
    const s = asNonEmptyString(frame);
    if (s) frames.push(s);
  }

  return {
    sanitizer: asNonEmptyString(raw.sanitizer),
    errorType: asNonEmptyString(raw.error_type),
    frames,
  };
}

export function extractRedosProof(
  finding: Partial<Pick<AgentFinding, "verification_artifact" | "finding_metadata">>,
): ResolvedRedosProof | null {
  const artifact = asPlainRecord(finding.verification_artifact);
  const meta = asPlainRecord(finding.finding_metadata);
  const container = asPlainRecord(artifact?.redos_proof ?? meta?.redos_proof);
  if (!container) return null;
  const raw = asPlainRecord(container.timing_curve) ?? container;

  const lengths: number[] = Array.isArray(raw.lengths)
    ? raw.lengths.filter((n): n is number => typeof n === "number" && Number.isFinite(n))
    : [];
  const timingsMs: Array<number | null> = Array.isArray(raw.timings_ms)
    ? raw.timings_ms.map((v) =>
        typeof v === "number" && Number.isFinite(v) && v >= 0 ? v : null,
      )
    : [];

  const ratioRaw = raw.growth_ratio;
  const growthRatio =
    typeof ratioRaw === "number" && Number.isFinite(ratioRaw) ? ratioRaw : null;
  const timeoutRaw = raw.timed_out_at;
  const timedOutAt =
    typeof timeoutRaw === "number" && Number.isFinite(timeoutRaw) ? timeoutRaw : null;
  const catastrophic =
    typeof raw.catastrophic === "boolean" ? raw.catastrophic : null;

  if (lengths.length === 0 && timingsMs.length === 0 && growthRatio === null && timedOutAt === null) {
    return null;
  }

  return {
    lengths,
    timingsMs,
    growthRatio,
    timedOutAt,
    catastrophic,
  };
}
