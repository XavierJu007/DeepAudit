import type { AgentFinding, RoleCredentialSlot } from "@/shared/api/agentTasks";
import type { SourceLocationTarget } from "@/shared/api/interactiveWorkbench";

export interface VerificationPacketCardProps {
  finding: AgentFinding;
  taskId?: string;
  projectId?: string;
  legacy?: boolean;
  configuredRoles?: Array<RoleCredentialSlot | string> | null;
  hasRoleCredentials?: boolean;
  onOpenSource?: (loc: SourceLocationTarget) => void;
  onSlicesExpanded?: () => void;
  onFindingUpdated?: (updated: AgentFinding) => void;
}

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

export function asPlainRecord(value: unknown): Record<string, unknown> | null {
  return value && typeof value === "object" && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : null;
}

export function asNonEmptyString(value: unknown): string | null {
  return typeof value === "string" && value.trim().length > 0 ? value.trim() : null;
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

export function stringifyProbeValue(value: unknown): string | null {
  if (typeof value === "string") return value.trim() || null;
  if (typeof value === "number" || typeof value === "boolean") return String(value);
  return null;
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

export type VerificationFindingLike = Partial<
  Pick<
    AgentFinding,
    | "verification_tier"
    | "verification_status"
    | "framework_caveat"
    | "blind_repro"
    | "verification_artifact"
    | "poc_code"
    | "poc_script"
    | "poc_steps"
    | "poc_output"
    | "expected_observation"
  >
>;

export function isLiveBlindVerifiedFinding(
  finding: Pick<VerificationFindingLike, "verification_tier" | "verification_status">,
): boolean {
  return (
    finding.verification_tier === "tier_a_live_verified" ||
    finding.verification_status === "live_confirmed"
  );
}

export function isUnreproducibleFinding(
  finding: Pick<VerificationFindingLike, "verification_tier" | "verification_status" | "blind_repro">,
): boolean {
  if (isLiveBlindVerifiedFinding(finding)) return false;
  return (
    finding.verification_tier === "unreproducible" ||
    finding.verification_status === "unreproducible" ||
    finding.blind_repro?.verdict === "unreproducible_likely_fp"
  );
}

export function isReportIncompleteFinding(
  finding: Pick<VerificationFindingLike, "verification_tier" | "verification_status" | "blind_repro">,
): boolean {
  if (isLiveBlindVerifiedFinding(finding) || isUnreproducibleFinding(finding)) return false;
  return (
    finding.verification_status === "report_incomplete" ||
    finding.blind_repro?.verdict === "report_incomplete"
  );
}

export function hasFrameworkCaveat(
  finding: Pick<
    VerificationFindingLike,
    "verification_tier" | "verification_status" | "framework_caveat" | "verification_artifact" | "blind_repro"
  >,
): boolean {
  if (isLiveBlindVerifiedFinding(finding) || isUnreproducibleFinding(finding)) return false;
  return (
    finding.framework_caveat === true ||
    finding.verification_artifact?.framework_caveat === true ||
    finding.verification_tier === "tier_b_script"
  );
}

export function isStaticVerificationTemplate(
  finding: Pick<VerificationFindingLike, "verification_tier" | "verification_status" | "verification_artifact">,
): boolean {
  if (
    isLiveBlindVerifiedFinding(finding) ||
    finding.verification_tier === "unreproducible"
  ) {
    return false;
  }
  return (
    finding.verification_tier === "tier_c_static" ||
    finding.verification_artifact?.kind === "static_request_template" ||
    finding.verification_artifact?.not_executed === true
  );
}

export function isSandboxExecutedFinding(
  finding: Pick<
    VerificationFindingLike,
    "verification_tier" | "verification_status" | "verification_artifact" | "blind_repro"
  >,
): boolean {
  if (isStaticVerificationTemplate(finding) || isUnreproducibleFinding(finding)) return false;
  return (
    isLiveBlindVerifiedFinding(finding) ||
    finding.verification_artifact?.kind === "sandbox_executed" ||
    finding.verification_tier === "tier_a_poc" ||
    finding.verification_tier === "tier_b_script"
  );
}

const CONFIRMED_PROOF_TIERS = new Set(["tier_a_live_verified", "tier_a_poc"]);

export function resolveConfirmationState(
  finding: Partial<
    Pick<
      AgentFinding,
      | "verification_tier"
      | "verification_status"
      | "critic_verdict"
      | "severity"
      | "finding_metadata"
      | "confirmation_state"
    >
  >,
): "confirmed" | "needs_review" | "rejected_fp" {
  const explicit = finding.finding_metadata?.confirmation_state ?? finding.confirmation_state;
  if (explicit === "rejected_fp" || finding.critic_verdict === "rejected_fp") {
    return "rejected_fp";
  }
  if (explicit === "needs_review") return "needs_review";
  const tier = String(finding.verification_tier ?? "unverified").trim().toLowerCase();
  const vStatus = String(finding.verification_status ?? "").trim().toLowerCase();
  if (
    tier === "unreproducible" ||
    vStatus === "unreproducible" ||
    vStatus === "report_incomplete" ||
    !CONFIRMED_PROOF_TIERS.has(tier)
  ) {
    return "needs_review";
  }
  if (explicit === "confirmed") return "confirmed";
  if (tier === "tier_a_live_verified") return "confirmed";
  return vStatus === "confirmed" || vStatus === "live_confirmed" || !vStatus
    ? "confirmed"
    : "needs_review";
}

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

const HTTP_REQUEST_LINE_RE = /^(GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS)\s+\S+\s+HTTP\/1\.[01]\b/i;

function extractCurlFromText(text: string): string | null {
  const lines = text.split(/\r?\n/);
  for (let i = 0; i < lines.length; i += 1) {
    const trimmed = lines[i].trimStart();
    if (!/^curl\b/i.test(trimmed)) continue;
    const collected = [trimmed];
    while (i + 1 < lines.length && lines[i].trimEnd().endsWith("\\")) {
      i += 1;
      collected.push(lines[i]);
    }
    return collected.join("\n").trim();
  }
  return null;
}

function extractHttpRawFromText(text: string): string | null {
  const lines = text.split(/\r?\n/);
  for (let i = 0; i < lines.length; i += 1) {
    if (!HTTP_REQUEST_LINE_RE.test(lines[i].trim())) continue;
    const collected: string[] = [lines[i].trimEnd()];
    let sawBlank = false;
    for (let j = i + 1; j < lines.length; j += 1) {
      const line = lines[j];
      const trimmed = line.trim();
      if (trimmed.startsWith("```") || /^curl\b/i.test(trimmed) || /^#\s/.test(trimmed)) break;
      if (trimmed === "") {
        if (sawBlank) break;
        sawBlank = true;
        collected.push("");
        continue;
      }
      if (!sawBlank && !/^[A-Za-z0-9-]+:\s*/.test(line)) break;
      collected.push(line);
    }
    return collected.join("\n").trim();
  }
  return null;
}

export interface ExtractedVerificationTemplates {
  curlCommand: string | null;
  httpRaw: string | null;
  rawScript: string | null;
  steps: string[];
  expectedObservation: string | null;
  sandboxOutput: string | null;
}

export function extractVerificationTemplates(
  finding: VerificationFindingLike,
): ExtractedVerificationTemplates {
  const artifact = finding.verification_artifact ?? null;
  const rawPoc = (finding.poc_code ?? finding.poc_script ?? "").trim();
  const curlCommand =
    artifact?.curl_command?.trim() || (rawPoc ? extractCurlFromText(rawPoc) : null);
  const httpRaw =
    artifact?.http_raw?.trim() || (rawPoc ? extractHttpRawFromText(rawPoc) : null);
  const rawScript = !curlCommand && !httpRaw && rawPoc ? rawPoc : null;
  const steps = (finding.poc_steps ?? [])
    .filter((step): step is string => typeof step === "string" && step.trim().length > 0)
    .map((step) => step.trim());
  const expectedObservation =
    artifact?.expected_observation?.trim() || finding.expected_observation?.trim() || null;
  const isStatic = isStaticVerificationTemplate(finding);
  const sandboxOutput = !isStatic && finding.poc_output?.trim() ? finding.poc_output.trim() : null;

  return {
    curlCommand,
    httpRaw,
    rawScript,
    steps,
    expectedObservation,
    sandboxOutput,
  };
}

export function formatImageDigestShort(rawDigest: string): string {
  const trimmed = rawDigest.trim();
  if (!trimmed) return "";
  const atIdx = trimmed.lastIndexOf("@");
  const digestPart = atIdx >= 0 ? trimmed.slice(atIdx + 1) : trimmed;
  const colonIdx = digestPart.indexOf(":");
  if (colonIdx > 0) {
    return `@${digestPart.slice(0, colonIdx)}:${digestPart.slice(colonIdx + 1, colonIdx + 13)}`;
  }
  return `@${digestPart.slice(0, 12)}`;
}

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

