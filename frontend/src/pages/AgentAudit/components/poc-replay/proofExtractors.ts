import type { AgentFinding } from "@/shared/api/agentTasks";

export interface OastPreviewEvent {
  protocol: string | null;
  peer: string | null;
  timestamp: string | null;
  detail: string | null;
}

export interface OastPreviewProof {
  verified: boolean | null;
  tier: string | null;
  vulnKind: string | null;
  token: string | null;
  protocols: string[];
  hitCount: number;
  elapsedMs: number | null;
  networkIsolated: boolean | null;
  events: OastPreviewEvent[];
  error: string | null;
}

export interface FuzzPreviewProof {
  triggered: boolean | null;
  engine: string | null;
  sanitizer: string | null;
  errorType: string | null;
  crashInputHex: string | null;
  crashInputPreview: string | null;
  minimizedLen: number | null;
  executions: number | null;
  coverageEdges: number | null;
  elapsedMs: number | null;
  frames: string[];
  error: string | null;
}

export interface TopologyPreviewProof {
  verified: boolean | null;
  tier: string | null;
  scenario: string | null;
  servicesStarted: string[];
  statusCounts: Array<{ label: string; value: string }>;
  evidenceEntries: Array<{ label: string; value: string }>;
  observations: string[];
  networkIsolated: boolean | null;
  elapsedMs: number | null;
  error: string | null;
}

function asRecord(value: unknown): Record<string, unknown> | null {
  return value && typeof value === "object" && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : null;
}

function asText(value: unknown): string | null {
  if (typeof value !== "string") return null;
  const trimmed = value.trim();
  return trimmed.length > 0 ? trimmed : null;
}

function asNumber(value: unknown): number | null {
  return typeof value === "number" && Number.isFinite(value) ? value : null;
}

function extractProofRecord(finding: AgentFinding, key: string): Record<string, unknown> | null {
  const artifact = asRecord(finding.verification_artifact);
  const metadata = asRecord(finding.finding_metadata);
  return asRecord(artifact?.[key]) ?? asRecord(metadata?.[key]);
}

export function extractOastPreview(finding: AgentFinding): OastPreviewProof | null {
  const raw = extractProofRecord(finding, "oast_proof");
  if (!raw) return null;

  const events: OastPreviewEvent[] = [];
  if (Array.isArray(raw.events)) {
    for (const item of raw.events) {
      const rec = asRecord(item);
      if (!rec) continue;
      events.push({
        protocol: asText(rec.protocol)?.toUpperCase() ?? null,
        peer: asText(rec.peer ?? rec.remote_addr ?? rec.source_ip),
        timestamp: asText(rec.timestamp ?? rec.at ?? rec.received_at),
        detail: asText(rec.path ?? rec.query ?? rec.qname ?? rec.detail),
      });
    }
  }

  const protocolSet = new Set<string>();
  const singleProto = asText(raw.protocol);
  if (singleProto) protocolSet.add(singleProto.toUpperCase());
  for (const listCandidate of [raw.protocols_observed, raw.protocols]) {
    if (!Array.isArray(listCandidate)) continue;
    for (const proto of listCandidate) {
      const text = asText(proto);
      if (text) protocolSet.add(text.toUpperCase());
    }
  }
  for (const evt of events) {
    if (evt.protocol) protocolSet.add(evt.protocol);
  }

  const rawHits = asNumber(raw.hit_count ?? raw.hits);
  const hitCount = rawHits !== null && rawHits >= 0 ? Math.floor(rawHits) : events.length;

  return {
    verified: typeof raw.verified === "boolean" ? raw.verified : null,
    tier: asText(raw.tier ?? raw.verification_tier) ?? asText(finding.verification_tier),
    vulnKind: asText(raw.vuln_kind),
    token: asText(raw.token ?? raw.canary),
    protocols: [...protocolSet],
    hitCount,
    elapsedMs: asNumber(raw.elapsed_ms),
    networkIsolated: typeof raw.network_isolated === "boolean" ? raw.network_isolated : null,
    events,
    error: asText(raw.error),
  };
}

export function extractFuzzPreview(finding: AgentFinding): FuzzPreviewProof | null {
  const fuzz = extractProofRecord(finding, "fuzz_proof");
  const native = extractProofRecord(finding, "native_crash_proof");
  if (!fuzz && !native) return null;

  const frames: string[] = [];
  const seenFrames = new Set<string>();
  for (const source of [fuzz, native]) {
    if (!source) continue;
    const rawFrames = Array.isArray(source.crash_frames)
      ? source.crash_frames
      : Array.isArray(source.frames)
        ? source.frames
        : [];
    for (const item of rawFrames) {
      const text = asText(item);
      if (text && !seenFrames.has(text)) {
        seenFrames.add(text);
        frames.push(text);
      }
    }
  }

  const triggered =
    typeof fuzz?.triggered === "boolean"
      ? fuzz.triggered
      : typeof fuzz?.verified === "boolean"
        ? fuzz.verified
        : typeof native?.verified === "boolean"
          ? native.verified
          : typeof native?.triggered === "boolean"
            ? native.triggered
            : null;

  return {
    triggered,
    engine: asText(fuzz?.engine ?? native?.engine),
    sanitizer: asText(fuzz?.sanitizer ?? native?.sanitizer),
    errorType: asText(fuzz?.error_type ?? native?.error_type),
    crashInputHex: asText(fuzz?.crash_input_hex ?? native?.crash_input_hex),
    crashInputPreview: asText(fuzz?.crash_input_preview ?? native?.crash_input_preview),
    minimizedLen: asNumber(fuzz?.minimized_len ?? native?.minimized_len),
    executions: asNumber(fuzz?.executions ?? native?.executions),
    coverageEdges: asNumber(fuzz?.coverage_edges ?? native?.coverage_edges),
    elapsedMs: asNumber(fuzz?.elapsed_ms ?? native?.elapsed_ms),
    frames,
    error: asText(fuzz?.error ?? native?.error),
  };
}

export function extractTopologyPreview(finding: AgentFinding): TopologyPreviewProof | null {
  const raw = extractProofRecord(finding, "topology_proof");
  if (!raw) return null;

  const servicesStarted = Array.isArray(raw.services_started)
    ? raw.services_started.map(asText).filter((s): s is string => s !== null)
    : [];
  const observations = Array.isArray(raw.observations)
    ? raw.observations.map(asText).filter((s): s is string => s !== null)
    : [];

  const statusCounts: Array<{ label: string; value: string }> = [];
  const evidenceEntries: Array<{ label: string; value: string }> = [];
  const evidence = asRecord(raw.evidence);
  if (evidence) {
    const countsObj = asRecord(evidence.status_counts ?? evidence.concurrent_status_counts);
    if (countsObj) {
      for (const [k, v] of Object.entries(countsObj)) {
        if (typeof v === "number" || typeof v === "string") {
          statusCounts.push({ label: k, value: String(v) });
        }
      }
    }
    for (const [k, v] of Object.entries(evidence)) {
      if (k === "status_counts" || k === "concurrent_status_counts") continue;
      if (typeof v === "string" || typeof v === "number" || typeof v === "boolean") {
        const text = String(v).trim();
        if (text) evidenceEntries.push({ label: k, value: text });
      }
    }
  }

  return {
    verified: typeof raw.verified === "boolean" ? raw.verified : null,
    tier: asText(raw.tier),
    scenario: asText(raw.scenario),
    servicesStarted,
    statusCounts,
    evidenceEntries,
    observations,
    networkIsolated: typeof raw.network_isolated === "boolean" ? raw.network_isolated : null,
    elapsedMs: asNumber(raw.elapsed_ms),
    error: asText(raw.error),
  };
}
