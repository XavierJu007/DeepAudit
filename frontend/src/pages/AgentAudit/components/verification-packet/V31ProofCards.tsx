import { useTranslation } from "react-i18next";
import { Activity, Binary, Bug, Lock, Network, Radio, ShieldAlert, ShieldCheck, Timer } from "lucide-react";
import type { AgentFinding } from "@/shared/api/agentTasks";
import { cn } from "@/shared/utils/utils";
import {
  asNonEmptyString,
  asPlainRecord,
  type ResolvedNativeCrashProof,
  type ResolvedOastProof,
  type ResolvedRedosProof,
  type ResolvedSymbolicProof,
} from "./proofExtractors";

export function OastProofCard({ proof }: { proof: ResolvedOastProof }) {
  const { t } = useTranslation();
  const protocols = proof.protocols.length > 0 ? proof.protocols : proof.protocol ? [proof.protocol] : [];
  const isLiveVerified =
    proof.verified === true ||
    (proof.verified !== false && proof.tier === "tier_a_live_verified");

  return (
    <section
      data-v31-oast-proof={proof.protocol ?? "oast"}
      aria-label={t("agent:v31OastProofTitle", "OAST Multi-Protocol Callback")}
      className="space-y-2 rounded-md border border-border bg-card/60 p-3 text-xs"
    >
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex flex-wrap items-center gap-2">
          <Radio aria-hidden="true" className="size-3.5 text-primary" />
          <h4 className="font-semibold text-foreground">
            {t("agent:v31OastProofTitle", "OAST Multi-Protocol Callback")}
          </h4>
          {isLiveVerified && (
            <span
              data-v31-oast-tier="tier_a_live_verified"
              className="inline-flex items-center gap-1 rounded border border-emerald-500/40 bg-emerald-500/10 px-1.5 py-0.5 font-mono text-[10px] font-medium text-emerald-700 dark:text-emerald-300"
            >
              <ShieldCheck aria-hidden="true" className="size-3" />
              {t("agent:v31OastTierVerified", "tier_a_live_verified")}
            </span>
          )}
        </div>
        <span className="font-mono text-[11px] tabular-nums text-muted-foreground">
          {t("agent:v31OastHitsLabel", "Hits")}:{" "}
          <span className="font-semibold text-foreground">{proof.hitCount}</span>
        </span>
      </div>

      {protocols.length > 0 && (
        <div className="flex flex-wrap items-center gap-1.5">
          <span className="text-[11px] text-muted-foreground">
            {t("agent:v31OastProtocolLabel", "Protocol")}:
          </span>
          {protocols.map((proto) => (
            <span
              key={proto}
              data-v31-oast-protocol={proto}
              className="rounded border border-primary/35 bg-primary/10 px-1.5 py-0.5 font-mono text-[10px] font-medium uppercase text-primary"
            >
              {proto}
            </span>
          ))}
        </div>
      )}

      <dl className="grid grid-cols-1 gap-x-4 gap-y-1 font-mono text-[11px] sm:grid-cols-2">
        {proof.token && (
          <div className="flex min-w-0 items-baseline gap-1.5">
            <dt className="shrink-0 font-sans text-muted-foreground">
              {t("agent:v31OastTokenLabel", "Token")}:
            </dt>
            <dd className="truncate text-foreground" title={proof.token}>
              {proof.token}
            </dd>
          </div>
        )}
        {proof.peer && (
          <div className="flex min-w-0 items-baseline gap-1.5">
            <dt className="shrink-0 font-sans text-muted-foreground">
              {t("agent:v31OastPeerLabel", "Peer")}:
            </dt>
            <dd className="truncate text-foreground" title={proof.peer}>
              {proof.peer}
            </dd>
          </div>
        )}
      </dl>

      {proof.events.length > 0 && (
        <ol className="space-y-1 border-t border-border/50 pt-2 font-mono text-[11px]">
          {proof.events.slice(0, 6).map((evt, idx) => (
            <li
              key={`${evt.protocol ?? "evt"}-${evt.timestamp ?? idx}-${idx}`}
              className="flex flex-wrap items-center gap-x-2 gap-y-0.5 text-muted-foreground"
            >
              <span aria-hidden="true" className="size-1.5 shrink-0 rounded-full bg-primary" />
              {evt.protocol && (
                <span className="font-semibold uppercase text-foreground">{evt.protocol}</span>
              )}
              {evt.peer && <span className="break-all">{evt.peer}</span>}
              {evt.timestamp && <span className="ml-auto tabular-nums">{evt.timestamp}</span>}
            </li>
          ))}
        </ol>
      )}
    </section>
  );
}

export function SymbolicProofCard({ proof }: { proof: ResolvedSymbolicProof }) {
  const { t } = useTranslation();
  const isBypass = proof.status === "sat_bypass_proven";
  const isGuarded = proof.status === "unsat_guarded";

  const statusLabel = isBypass
    ? t("agent:v31SymbolicStatusSat", "sat_bypass_proven")
    : isGuarded
      ? t("agent:v31SymbolicStatusUnsat", "unsat_guarded")
      : t("agent:v31SymbolicStatusUnknown", "unknown");

  const solverLabel =
    proof.solver === "z3"
      ? t("agent:v31SymbolicSolverZ3", "Z3")
      : proof.solver === "python_fallback"
        ? t("agent:v31SymbolicSolverFallback", "Python Fallback")
        : proof.solver;

  return (
    <section
      data-v31-symbolic-proof={proof.status}
      aria-label={t("agent:v31SymbolicProofTitle", "Symbolic Guard Proof")}
      className="space-y-2 rounded-md border border-border bg-card/60 p-3 text-xs"
    >
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex flex-wrap items-center gap-2">
          <Binary aria-hidden="true" className="size-3.5 text-primary" />
          <h4 className="font-semibold text-foreground">
            {t("agent:v31SymbolicProofTitle", "Symbolic Guard Proof")}
          </h4>
          <span
            data-v31-symbolic-status={proof.status}
            className={cn(
              "inline-flex items-center gap-1 rounded border px-1.5 py-0.5 font-mono text-[10px] font-medium",
              isBypass
                ? "border-rose-500/45 bg-rose-500/10 text-rose-700 dark:text-rose-300"
                : isGuarded
                  ? "border-emerald-500/45 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300"
                  : "border-border bg-muted/60 text-muted-foreground",
            )}
          >
            {isBypass ? (
              <ShieldAlert aria-hidden="true" className="size-3" />
            ) : isGuarded ? (
              <ShieldCheck aria-hidden="true" className="size-3" />
            ) : (
              <Activity aria-hidden="true" className="size-3" />
            )}
            {statusLabel}
          </span>
        </div>
        {solverLabel && (
          <span
            data-v31-symbolic-solver={proof.solver ?? "unknown"}
            className="font-mono text-[11px] text-muted-foreground"
          >
            {t("agent:v31SymbolicSolverLabel", "Solver")}:{" "}
            <span className="text-foreground">{solverLabel}</span>
          </span>
        )}
      </div>

      {proof.witnessInput && (
        <div className="space-y-1">
          <p className="text-[11px] text-muted-foreground">
            {t("agent:v31SymbolicWitnessLabel", "Witness Input")}
          </p>
          <pre className="max-h-28 overflow-auto whitespace-pre-wrap break-all rounded border border-border/70 bg-surface-sunken px-2.5 py-1.5 font-mono text-[11px] text-foreground">
            {proof.witnessInput}
          </pre>
        </div>
      )}

      {proof.unsatCore.length > 0 && (
        <div className="space-y-1">
          <p className="text-[11px] text-muted-foreground">
            {t("agent:v31SymbolicUnsatCoreLabel", "Unsat Core")}
          </p>
          <ul className="space-y-0.5 rounded border border-border/70 bg-surface-sunken px-2.5 py-1.5 font-mono text-[11px] text-foreground">
            {proof.unsatCore.slice(0, 8).map((constraint, idx) => (
              <li key={`${constraint}-${idx}`} className="break-all">
                {constraint}
              </li>
            ))}
          </ul>
        </div>
      )}
    </section>
  );
}

export function NativeCrashProofCard({ proof }: { proof: ResolvedNativeCrashProof }) {
  const { t } = useTranslation();

  return (
    <section
      data-v31-native-crash-proof={proof.sanitizer ?? "native"}
      aria-label={t("agent:v31NativeCrashTitle", "Native Sanitizer Crash Proof")}
      className="space-y-2 rounded-md border border-border bg-card/60 p-3 text-xs"
    >
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex flex-wrap items-center gap-2">
          <Bug aria-hidden="true" className="size-3.5 text-rose-600 dark:text-rose-400" />
          <h4 className="font-semibold text-foreground">
            {t("agent:v31NativeCrashTitle", "Native Sanitizer Crash Proof")}
          </h4>
          {proof.sanitizer && (
            <span className="rounded border border-rose-500/40 bg-rose-500/10 px-1.5 py-0.5 font-mono text-[10px] font-medium uppercase text-rose-700 dark:text-rose-300">
              {proof.sanitizer}
            </span>
          )}
        </div>
        {proof.errorType && (
          <span className="break-all font-mono text-[11px] text-muted-foreground">
            {t("agent:v31NativeErrorTypeLabel", "Error Type")}:{" "}
            <span className="text-foreground">{proof.errorType}</span>
          </span>
        )}
      </div>

      {proof.frames.length > 0 && (
        <div className="space-y-1">
          <p className="text-[11px] text-muted-foreground">
            {t("agent:v31NativeFramesLabel", "Crash Frames")}
          </p>
          <ol className="max-h-36 space-y-0.5 overflow-auto rounded border border-border/70 bg-surface-sunken px-2.5 py-1.5 font-mono text-[11px] text-foreground">
            {proof.frames.slice(0, 12).map((frame, idx) => (
              <li key={`${frame}-${idx}`} className="break-all">
                <span className="mr-2 select-none text-muted-foreground">#{idx}</span>
                {frame}
              </li>
            ))}
          </ol>
        </div>
      )}
    </section>
  );
}

export function RedosCurveProofCard({ proof }: { proof: ResolvedRedosProof }) {
  const { t } = useTranslation();
  const numericTimings = proof.timingsMs.filter(
    (v): v is number => typeof v === "number" && Number.isFinite(v) && v >= 0,
  );
  const maxTiming = numericTimings.length > 0 ? Math.max(...numericTimings, 1) : 1;
  const barCount = Math.max(proof.lengths.length, proof.timingsMs.length);

  return (
    <section
      data-v31-redos-proof={proof.catastrophic ? "catastrophic" : "bounded"}
      aria-label={t("agent:v31RedosTitle", "ReDoS Backtracking Curve")}
      className="space-y-2 rounded-md border border-border bg-card/60 p-3 text-xs"
    >
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex flex-wrap items-center gap-2">
          <Timer aria-hidden="true" className="size-3.5 text-amber-600 dark:text-amber-400" />
          <h4 className="font-semibold text-foreground">
            {t("agent:v31RedosTitle", "ReDoS Backtracking Curve")}
          </h4>
        </div>
        <div className="flex flex-wrap items-center gap-x-3 gap-y-0.5 font-mono text-[11px] tabular-nums text-muted-foreground">
          {proof.growthRatio !== null && (
            <span>
              {t("agent:v31RedosGrowthLabel", "Growth Ratio")}:{" "}
              <span
                className={cn(
                  "font-semibold",
                  proof.growthRatio >= 4 ? "text-rose-600 dark:text-rose-400" : "text-foreground",
                )}
              >
                {proof.growthRatio.toFixed(2)}×
              </span>
            </span>
          )}
          {proof.timedOutAt !== null && (
            <span className="text-rose-600 dark:text-rose-400">
              {t("agent:v31RedosTimedOutLabel", "Timed Out At")}:{" "}
              <span className="font-semibold">{proof.timedOutAt}</span>
            </span>
          )}
        </div>
      </div>

      {barCount > 0 && (
        <div
          role="img"
          aria-label={t("agent:v31RedosTitle", "ReDoS Backtracking Curve")}
          className="flex h-16 items-end gap-2 rounded border border-border/70 bg-surface-sunken px-3 pb-1.5 pt-2"
        >
          {Array.from({ length: barCount }, (_, idx) => {
            const len = proof.lengths[idx];
            const ms = proof.timingsMs[idx];
            const timedOut = ms === null || ms === undefined;
            const heightPct = timedOut
              ? 100
              : Math.max(8, Math.round((ms / maxTiming) * 100));
            return (
              <div key={`${len ?? idx}-${idx}`} className="flex min-w-0 flex-1 flex-col items-center gap-1 h-full justify-end">
                <span className="truncate font-mono text-[9px] tabular-nums text-muted-foreground">
                  {timedOut ? t("agent:v31RedosTimeoutShort", "timeout") : `${ms.toFixed(ms < 1 ? 2 : 1)}ms`}
                </span>
                <div
                  className={cn(
                    "w-full max-w-[2.5rem] rounded-t-sm",
                    timedOut
                      ? "bg-rose-500/80"
                      : heightPct >= 65
                        ? "bg-amber-500/80"
                        : "bg-primary/65",
                  )}
                  style={{ height: `${heightPct}%` }}
                />
                <span className="font-mono text-[9px] tabular-nums text-muted-foreground">
                  {len !== undefined ? `${t("agent:v31RedosLenPrefix", "len=")}${len}` : idx + 1}
                </span>
              </div>
            );
          })}
        </div>
      )}
    </section>
  );
}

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

export function CoverageFuzzerProofCard({ proof }: { proof: ResolvedCoverageFuzzerProof }) {
  const { t } = useTranslation();
  const isLiveTier = proof.tier === "tier_a_live_verified";
  const isVerified = proof.verified === true || (proof.verified !== false && isLiveTier);
  const hasMetrics =
    proof.minimizedLen !== null || proof.executions !== null || proof.coverageEdges !== null;

  return (
    <section
      data-v32-fuzz-proof={proof.sanitizer ?? proof.engine ?? "fuzz"}
      aria-label={t("agent:v32FuzzProofTitle", "Coverage-Guided Fuzzing Proof")}
      className="space-y-2 rounded-md border border-border bg-card/60 p-3 text-xs"
    >
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex flex-wrap items-center gap-2">
          <Bug
            aria-hidden="true"
            className={cn(
              "size-3.5",
              isVerified ? "text-rose-600 dark:text-rose-400" : "text-primary",
            )}
          />
          <h4 className="font-semibold text-foreground">
            {t("agent:v32FuzzProofTitle", "Coverage-Guided Fuzzing Proof")}
          </h4>
          {(isVerified || proof.verified === false) && (
            <span
              data-v32-fuzz-verified={isVerified ? "true" : "false"}
              className={cn(
                "inline-flex items-center gap-1 rounded border px-1.5 py-0.5 font-mono text-[10px] font-medium",
                isVerified
                  ? "border-emerald-500/40 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300"
                  : "border-border bg-muted/60 text-muted-foreground",
              )}
            >
              {isVerified && <ShieldCheck aria-hidden="true" className="size-3" />}
              {isVerified && isLiveTier
                ? t("agent:v31OastTierVerified", "tier_a_live_verified")
                : isVerified
                  ? t("agent:replayProofVerified", "Verified")
                  : t("agent:replayProofNotVerified", "Not verified")}
            </span>
          )}
          {proof.engine && (
            <span
              data-v32-fuzz-engine={proof.engine}
              className="rounded border border-primary/35 bg-primary/10 px-1.5 py-0.5 font-mono text-[10px] font-medium text-primary"
            >
              {proof.engine}
            </span>
          )}
          {proof.sanitizer && (
            <span
              data-v32-fuzz-sanitizer={proof.sanitizer}
              className="rounded border border-rose-500/40 bg-rose-500/10 px-1.5 py-0.5 font-mono text-[10px] font-medium uppercase text-rose-700 dark:text-rose-300"
            >
              {proof.sanitizer}
            </span>
          )}
        </div>
        {proof.errorType && (
          <span className="break-all font-mono text-[11px] text-muted-foreground">
            {t("agent:v31NativeErrorTypeLabel", "Error Type")}:{" "}
            <span className="text-foreground">{proof.errorType}</span>
          </span>
        )}
      </div>

      {hasMetrics && (
        <dl className="grid grid-cols-1 gap-x-4 gap-y-1 font-mono text-[11px] tabular-nums sm:grid-cols-3">
          {proof.minimizedLen !== null && (
            <div className="flex min-w-0 items-baseline gap-1.5">
              <dt className="shrink-0 font-sans text-muted-foreground">
                {t("agent:replayFuzzMinimizedLen", "Minimized length")}:
              </dt>
              <dd className="text-foreground">{proof.minimizedLen} B</dd>
            </div>
          )}
          {proof.executions !== null && (
            <div className="flex min-w-0 items-baseline gap-1.5">
              <dt className="shrink-0 font-sans text-muted-foreground">
                {t("agent:replayFuzzExecutions", "Executions")}:
              </dt>
              <dd className="text-foreground">{proof.executions.toLocaleString()}</dd>
            </div>
          )}
          {proof.coverageEdges !== null && (
            <div className="flex min-w-0 items-baseline gap-1.5">
              <dt className="shrink-0 font-sans text-muted-foreground">
                {t("agent:replayFuzzCoverageEdges", "Coverage edges")}:
              </dt>
              <dd className="text-foreground">{proof.coverageEdges.toLocaleString()}</dd>
            </div>
          )}
        </dl>
      )}

      {proof.crashInputPreview && (
        <div className="space-y-1">
          <p className="text-[11px] text-muted-foreground">
            {t("agent:replayFuzzCrashInputPreview", "Crash input preview")}
          </p>
          <pre className="max-h-28 overflow-auto whitespace-pre-wrap break-all rounded border border-border/70 bg-surface-sunken px-2.5 py-1.5 font-mono text-[11px] text-foreground">
            {proof.crashInputPreview}
          </pre>
        </div>
      )}

      {proof.crashInputHex && (
        <div className="space-y-1">
          <p className="text-[11px] text-muted-foreground">
            {t("agent:replayFuzzCrashInputHex", "Crash input (hex)")}
          </p>
          <pre className="max-h-24 overflow-auto whitespace-pre-wrap break-all rounded border border-border/70 bg-surface-sunken px-2.5 py-1.5 font-mono text-[11px] text-muted-foreground">
            {proof.crashInputHex}
          </pre>
        </div>
      )}

      {proof.crashFrames.length > 0 && (
        <div className="space-y-1">
          <p className="text-[11px] text-muted-foreground">
            {t("agent:replayFuzzCrashFrames", "Crash frames")}
          </p>
          <ol className="max-h-36 space-y-0.5 overflow-auto rounded border border-border/70 bg-surface-sunken px-2.5 py-1.5 font-mono text-[11px] text-foreground">
            {proof.crashFrames.slice(0, 12).map((frame, idx) => (
              <li key={`${frame}-${idx}`} className="break-all">
                <span className="mr-2 select-none text-muted-foreground">#{idx}</span>
                {frame}
              </li>
            ))}
          </ol>
        </div>
      )}
    </section>
  );
}

export function MicroserviceTopologyProofCard({
  proof,
}: {
  proof: ResolvedMicroserviceTopologyProof;
}) {
  const { t } = useTranslation();
  const isLiveTier = proof.tier === "tier_a_live_verified";
  const isVerified = proof.verified === true || (proof.verified !== false && isLiveTier);

  return (
    <section
      data-v32-topology-proof={proof.scenario ?? "topology"}
      aria-label={t("agent:v32TopologyProofTitle", "Microservice Topology Proof")}
      className="space-y-2 rounded-md border border-border bg-card/60 p-3 text-xs"
    >
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex flex-wrap items-center gap-2">
          <Network aria-hidden="true" className="size-3.5 text-primary" />
          <h4 className="font-semibold text-foreground">
            {t("agent:v32TopologyProofTitle", "Microservice Topology Proof")}
          </h4>
          {(isVerified || proof.verified === false) && (
            <span
              data-v32-topology-verified={isVerified ? "true" : "false"}
              className={cn(
                "inline-flex items-center gap-1 rounded border px-1.5 py-0.5 font-mono text-[10px] font-medium",
                isVerified
                  ? "border-emerald-500/40 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300"
                  : "border-border bg-muted/60 text-muted-foreground",
              )}
            >
              {isVerified && <ShieldCheck aria-hidden="true" className="size-3" />}
              {isVerified && isLiveTier
                ? t("agent:v31OastTierVerified", "tier_a_live_verified")
                : isVerified
                  ? t("agent:replayProofVerified", "Verified")
                  : t("agent:replayProofNotVerified", "Not verified")}
            </span>
          )}
          {proof.networkIsolated === true && (
            <span
              data-v32-topology-isolated="true"
              className="inline-flex items-center gap-1 rounded border border-sky-500/40 bg-sky-500/10 px-1.5 py-0.5 font-mono text-[10px] font-medium text-sky-700 dark:text-sky-300"
            >
              <Lock aria-hidden="true" className="size-3" />
              {t("agent:replayNetworkIsolated", "Network isolated")}
            </span>
          )}
        </div>
        {proof.scenario && (
          <span className="break-all font-mono text-[11px] text-muted-foreground">
            {t("agent:replayTopologyScenario", "Scenario")}:{" "}
            <span className="text-foreground">{proof.scenario}</span>
          </span>
        )}
      </div>

      {proof.servicesStarted.length > 0 && (
        <div className="flex flex-wrap items-center gap-1.5">
          <span className="text-[11px] text-muted-foreground">
            {t("agent:replayTopologyServices", "Services started")}:
          </span>
          {proof.servicesStarted.map((svc) => (
            <span
              key={svc}
              data-v32-topology-service={svc}
              className="rounded border border-border/70 bg-surface-sunken px-1.5 py-0.5 font-mono text-[10px] font-medium text-foreground"
            >
              {svc}
            </span>
          ))}
        </div>
      )}

      {proof.evidence.length > 0 && (
        <div className="space-y-1">
          <p className="text-[11px] text-muted-foreground">
            {t("agent:v32TopologyEvidenceLabel", "Evidence")}
          </p>
          <dl className="grid grid-cols-1 gap-x-4 gap-y-1 rounded border border-border/70 bg-surface-sunken px-2.5 py-1.5 font-mono text-[11px] sm:grid-cols-2">
            {proof.evidence.map((entry) => (
              <div key={entry.key} className="flex min-w-0 items-baseline gap-1.5">
                <dt className="shrink-0 text-muted-foreground">{entry.key}:</dt>
                <dd className="break-all tabular-nums text-foreground">{entry.value}</dd>
              </div>
            ))}
          </dl>
        </div>
      )}

      {proof.observations.length > 0 && (
        <div className="space-y-1 border-t border-border/50 pt-2">
          <p className="text-[11px] text-muted-foreground">
            {t("agent:replayTopologyObservations", "Observations")}
          </p>
          <ul className="space-y-1 font-mono text-[11px]">
            {proof.observations.slice(0, 8).map((obs, idx) => (
              <li
                key={`${obs}-${idx}`}
                className="flex items-baseline gap-2 break-all text-foreground"
              >
                <span aria-hidden="true" className="size-1.5 shrink-0 rounded-full bg-primary" />
                <span>{obs}</span>
              </li>
            ))}
          </ul>
        </div>
      )}
    </section>
  );
}
