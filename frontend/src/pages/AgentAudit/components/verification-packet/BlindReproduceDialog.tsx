import { useState, type FormEvent } from "react";
import { useTranslation } from "react-i18next";
import { isAxiosError } from "axios";
import {
  Crosshair,
  Info,
  Loader2,
  Plus,
  Trash2,
} from "lucide-react";
import { toast } from "sonner";
import { Button } from "@/components/ui/button";
import { ChoiceIndicator } from "@/components/ui/ChoiceIndicator";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import {
  blindReproduceAgentFinding,
  type AgentFinding,
  type BlindReproHttpStep,
  type BlindReproResult,
  type BlindReproduceRequest,
  type RoleCredentialsMap,
  type RoleCredentialSlot,
} from "@/shared/api/agentTasks";
import { cn } from "@/shared/utils/utils";
import { tierLabel } from "../../workbench";

interface CredEntry {
  id: string;
  key: string;
  value: string;
}

const ROLE_SLOTS: readonly RoleCredentialSlot[] = ["admin", "user_a", "user_b"];

type RoleCredentialInputs = Record<RoleCredentialSlot, { username: string; password: string }>;

function emptyRoleCredentialInputs(): RoleCredentialInputs {
  return {
    admin: { username: "", password: "" },
    user_a: { username: "", password: "" },
    user_b: { username: "", password: "" },
  };
}

function buildRoleCredentialsPayload(
  inputs: RoleCredentialInputs,
): { payload?: RoleCredentialsMap; incompleteRole?: RoleCredentialSlot } {
  const result: RoleCredentialsMap = {};
  for (const role of ROLE_SLOTS) {
    const username = inputs[role].username.trim();
    const password = inputs[role].password;
    if (!username && !password) continue;
    if (!username || !password) return { incompleteRole: role };
    result[role] = { username, password };
  }
  return Object.keys(result).length > 0 ? { payload: result } : {};
}

export function normalizeConfiguredRoles(raw: unknown): string[] {
  if (!Array.isArray(raw)) return [];
  const seen = new Set<string>();
  const out: string[] = [];
  for (const item of raw) {
    if (typeof item !== "string") continue;
    const trimmed = item.trim();
    if (!trimmed || seen.has(trimmed)) continue;
    seen.add(trimmed);
    out.push(trimmed);
  }
  return out;
}

export function ConfiguredRolesLabel({
  configuredRoles,
  hasRoleCredentials,
}: {
  configuredRoles?: unknown;
  hasRoleCredentials?: boolean;
}) {
  const { t: translate } = useTranslation();
  const roles = normalizeConfiguredRoles(configuredRoles);
  if (roles.length === 0 && !hasRoleCredentials) return null;
  return (
    <p
      data-configured-roles=""
      className="font-mono text-[11px] text-muted-foreground"
    >
      {roles.length > 0
        ? translate("agent:liveVerifyRoleCredsConfigured", { roles: roles.join(", ") })
        : translate("agent:liveVerifyRoleCredsConfiguredHidden")}
    </p>
  );
}

function isValidHttpUrl(raw: string): boolean {
  const trimmed = raw.trim();
  if (!trimmed || /\s/.test(trimmed)) return false;
  try {
    const parsed = new URL(trimmed);
    return (parsed.protocol === "http:" || parsed.protocol === "https:") && Boolean(parsed.hostname);
  } catch {
    return false;
  }
}

export function extractApiErrorDetail(error: unknown, fallback: string): string {
  if (isAxiosError(error)) {
    const detail = (error.response?.data as { detail?: unknown } | undefined)?.detail;
    if (typeof detail === "string" && detail.trim()) return detail.trim();
  }
  if (error instanceof Error && error.message.trim()) return error.message.trim();
  return fallback;
}

function verdictText(
  verdict: string | undefined,
  translate: (key: string) => string,
): { label: string; toneClass: string; dotClass: string } {
  switch (verdict) {
    case "live_reproduced":
      return {
        label: translate("agent:blindReproVerdictLiveReproduced"),
        toneClass: "text-success",
        dotClass: "bg-success",
      };
    case "unreproducible_likely_fp":
      return {
        label: translate("agent:blindReproVerdictUnreproducible"),
        toneClass: "text-severity-critical",
        dotClass: "bg-severity-critical",
      };
    case "report_incomplete":
      return {
        label: translate("agent:blindReproVerdictReportIncomplete"),
        toneClass: "text-warning",
        dotClass: "bg-warning",
      };
    case "env_error":
      return {
        label: translate("agent:blindReproVerdictEnvError"),
        toneClass: "text-severity-critical",
        dotClass: "bg-severity-critical",
      };
    default:
      return {
        label: translate("agent:blindReproVerdictSkipped"),
        toneClass: "text-muted-foreground",
        dotClass: "bg-muted-foreground/60",
      };
  }
}

export function statusTone(statusCode: number | undefined, error: string | null | undefined): string {
  if (error || !statusCode) return "text-severity-critical";
  if (statusCode >= 200 && statusCode < 300) return "text-success";
  if (statusCode >= 300 && statusCode < 400) return "text-primary";
  if (statusCode >= 400 && statusCode < 500) return "text-warning";
  return "text-severity-critical";
}

function formatCompactRecord(rec: Record<string, unknown> | undefined): string {
  if (!rec || typeof rec !== "object") return "";
  const entries = Object.entries(rec).filter(([, v]) => v !== undefined && v !== null && v !== "");
  if (entries.length === 0) return "";
  return entries
    .map(([k, v]) => `${k}: ${typeof v === "object" ? JSON.stringify(v) : String(v)}`)
    .join("\n");
}

function formatRequestBody(body: unknown): string {
  if (body === undefined || body === null || body === "") return "";
  return typeof body === "string" ? body : JSON.stringify(body, null, 2);
}

export function BlindReproSummaryBlock({ result }: { result: BlindReproResult }) {
  const { t: translate } = useTranslation();
  const verdict = verdictText(result.verdict, translate);
  const attempts =
    typeof result.attempts === "number"
      ? result.attempts
      : typeof result.attempt_count === "number"
        ? result.attempt_count
        : undefined;
  const enriched = Boolean(result.enrichment_used || result.enriched);
  const missingList = [
    ...(Array.isArray(result.missing_info) ? result.missing_info : []),
    ...(Array.isArray(result.missing_preconditions) ? result.missing_preconditions : []),
  ].filter((item): item is string => typeof item === "string" && item.trim().length > 0);
  const dedupedMissing = [...new Set(missingList)];
  const transcript: BlindReproHttpStep[] = Array.isArray(result.http_transcript)
    ? result.http_transcript.filter((s): s is BlindReproHttpStep => Boolean(s && typeof s === "object"))
    : [];
  const evidenceSummary = typeof result.evidence_summary === "string" ? result.evidence_summary.trim() : "";
  const oracleNotes = [result.downgrade_reason, result.root_cause_notes]
    .filter((item): item is string => typeof item === "string" && item.trim().length > 0)
    .join(" · ");
  const errorText = typeof result.error === "string" ? result.error.trim() : "";
  const durationMs =
    typeof result.duration_ms === "number" && Number.isFinite(result.duration_ms)
      ? result.duration_ms
      : undefined;

  return (
    <div data-blind-repro-panel="" className="space-y-2.5 border-t border-border/60 pt-2.5 text-xs">
      <div className="flex flex-wrap items-center justify-between gap-x-3 gap-y-1">
        <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
          <span className="font-semibold text-foreground">
            {translate("agent:blindReproResultHeading")}
          </span>
          <span className={cn("inline-flex items-center gap-1.5 font-medium", verdict.toneClass)}>
            <span aria-hidden="true" className={cn("size-1.5 rounded-full", verdict.dotClass)} />
            {verdict.label}
          </span>
          {result.mode && result.mode !== "disabled" && (
            <span className="font-mono text-[11px] text-muted-foreground">{result.mode}</span>
          )}
          {result.target_origin && (
            <span className="break-all font-mono text-[11px] text-muted-foreground">
              {result.target_origin}
            </span>
          )}
        </div>

        <div className="flex flex-wrap items-center gap-x-3 gap-y-1 font-mono text-[11px] tabular-nums text-muted-foreground">
          {attempts !== undefined && attempts > 0 && (
            <span>{translate("agent:blindReproAttemptsMeta", { count: attempts })}</span>
          )}
          {durationMs !== undefined && durationMs >= 0 && (
            <span>{translate("agent:blindReproDurationMeta", { ms: durationMs })}</span>
          )}
          {result.model && <span className="break-all">{result.model}</span>}
        </div>
      </div>

      {enriched && (
        <p
          data-enrichment-retried=""
          className="flex items-start gap-1.5 border-l-2 border-primary/60 bg-primary/5 px-2.5 py-1.5 text-[11px] text-foreground/90"
        >
          <Info className="mt-0.5 size-3.5 shrink-0 text-primary" />
          <span>{translate("agent:blindReproEnrichmentRetriedNote")}</span>
        </p>
      )}

      {evidenceSummary && (
        <div
          className={cn(
            "space-y-1 border-l-2 px-3 py-1.5",
            result.verdict === "live_reproduced"
              ? "border-success/70 bg-success/5"
              : result.verdict === "unreproducible_likely_fp"
                ? "border-severity-critical/60 bg-severity-critical/5"
                : "border-warning/60 bg-warning/5",
          )}
        >
          <h5 className="text-[11px] font-semibold text-muted-foreground">
            {translate("agent:blindReproEvidenceSummaryHeading")}
          </h5>
          <p className="whitespace-pre-wrap break-words [overflow-wrap:anywhere] text-xs leading-relaxed text-foreground">
            {evidenceSummary}
          </p>
        </div>
      )}

      {oracleNotes && (
        <p className="break-words [overflow-wrap:anywhere] text-[11px] text-muted-foreground">
          <span className="font-semibold text-foreground/85">
            {translate("agent:blindReproRootCauseHeading")}:{" "}
          </span>
          {oracleNotes}
        </p>
      )}

      <ConfiguredRolesLabel
        configuredRoles={result.configured_roles}
        hasRoleCredentials={result.has_role_credentials}
      />

      {errorText && (
        <p role="alert" className="break-words [overflow-wrap:anywhere] font-mono text-[11px] text-severity-critical">
          {errorText}
        </p>
      )}

      {dedupedMissing.length > 0 && (
        <div data-missing-preconditions="" className="space-y-1 border-l-2 border-warning/70 pl-3">
          <h5 className="text-[11px] font-semibold text-warning">
            {translate("agent:blindReproMissingPreconditionsHeading")}
          </h5>
          <ul className="list-disc space-y-0.5 pl-4 text-xs text-foreground/90">
            {dedupedMissing.map((item, idx) => (
              <li key={idx} className="break-words [overflow-wrap:anywhere]">
                {item}
              </li>
            ))}
          </ul>
        </div>
      )}

      {transcript.length > 0 && (
        <details data-http-transcript="" className="border-t border-border/50 pt-2">
          <summary className="flex w-fit cursor-pointer flex-wrap items-center gap-x-2 gap-y-0.5 font-mono text-xs font-medium text-primary hover:underline">
            <span>{translate("agent:blindReproTranscriptSummary", { count: transcript.length })}</span>
            <span className="font-sans text-[11px] font-normal text-muted-foreground">
              · {translate("agent:blindReproTranscriptRedactedHint")}
            </span>
          </summary>

          <ol className="mt-2 divide-y divide-border/50 border-y border-border/60 font-mono text-[11px]">
            {transcript.map((step, idx) => {
              const stepNum = step.step ?? idx + 1;
              const method = (step.request?.method ?? step.method ?? "GET").toUpperCase();
              const path = step.request?.path ?? step.path ?? "/";
              const statusCode = typeof step.status_code === "number" ? step.status_code : undefined;
              const stepDuration =
                typeof step.duration_ms === "number" && Number.isFinite(step.duration_ms)
                  ? step.duration_ms
                  : undefined;
              const reqHeadersText = formatCompactRecord(step.request?.headers);
              const reqBodyText = formatRequestBody(step.request?.body);
              const respHeadersText = formatCompactRecord(step.headers);
              const respBodyText = typeof step.body_preview === "string" ? step.body_preview.trim() : "";
              const hasStepPayload = Boolean(
                reqHeadersText || reqBodyText || respHeadersText || respBodyText || step.error,
              );

              return (
                <li key={`${stepNum}-${idx}`} data-transcript-step={stepNum} className="space-y-1.5 py-2">
                  <div className="flex flex-wrap items-baseline justify-between gap-x-3 gap-y-1">
                    <div className="flex min-w-0 flex-1 flex-wrap items-baseline gap-x-2 gap-y-0.5">
                      <span className="shrink-0 text-muted-foreground">
                        {translate("agent:blindReproTranscriptStep", { step: stepNum })}
                      </span>
                      <span className="shrink-0 font-semibold text-foreground">{method}</span>
                      <span className="min-w-0 break-all text-foreground/90">{path}</span>
                    </div>
                    <div className="flex shrink-0 items-baseline gap-3 tabular-nums">
                      <span className={cn("font-semibold", statusTone(statusCode, step.error))}>
                        {statusCode && statusCode > 0 ? `HTTP ${statusCode}` : "ERR"}
                      </span>
                      {stepDuration !== undefined && (
                        <span className="text-muted-foreground">{stepDuration} ms</span>
                      )}
                    </div>
                  </div>

                  {step.error && (
                    <p className="break-words [overflow-wrap:anywhere] text-severity-critical">
                      {translate("agent:blindReproTranscriptError")}: {step.error}
                    </p>
                  )}

                  {hasStepPayload && (reqHeadersText || reqBodyText || respHeadersText || respBodyText) && (
                    <div className="grid gap-2 pt-1 md:grid-cols-2">
                      {(reqHeadersText || reqBodyText) && (
                        <div className="min-w-0 space-y-1 border-l border-border/70 pl-2.5">
                          <div className="text-[10px] font-semibold uppercase tracking-wider text-muted-foreground">
                            {translate("agent:blindReproTranscriptRequest")}
                          </div>
                          {reqHeadersText && (
                            <pre className="max-h-28 overflow-auto whitespace-pre-wrap break-all bg-surface-sunken/70 p-2 text-[11px] text-foreground/85">
                              {reqHeadersText}
                            </pre>
                          )}
                          {reqBodyText && (
                            <pre className="max-h-32 overflow-auto whitespace-pre-wrap break-all bg-surface-sunken/70 p-2 text-[11px] text-foreground/90">
                              {reqBodyText}
                            </pre>
                          )}
                        </div>
                      )}
                      {(respHeadersText || respBodyText) && (
                        <div className="min-w-0 space-y-1 border-l border-border/70 pl-2.5">
                          <div className="text-[10px] font-semibold uppercase tracking-wider text-muted-foreground">
                            {translate("agent:blindReproTranscriptResponse")}
                          </div>
                          {respHeadersText && (
                            <pre className="max-h-28 overflow-auto whitespace-pre-wrap break-all bg-surface-sunken/70 p-2 text-[11px] text-foreground/85">
                              {respHeadersText}
                            </pre>
                          )}
                          {respBodyText && (
                            <pre className="max-h-36 overflow-auto whitespace-pre-wrap break-all bg-surface-sunken/70 p-2 text-[11px] text-foreground/90">
                              {respBodyText}
                            </pre>
                          )}
                        </div>
                      )}
                    </div>
                  )}
                </li>
              );
            })}
          </ol>
        </details>
      )}
    </div>
  );
}

export function BlindReproduceDialog({
  open,
  onOpenChange,
  taskId,
  finding,
  configuredRoles,
  hasRoleCredentials,
  onCompleted,
}: {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  taskId: string;
  finding: AgentFinding;
  configuredRoles?: Array<RoleCredentialSlot | string> | null;
  hasRoleCredentials?: boolean;
  onCompleted: (updated: AgentFinding) => void;
}) {
  const { t: translate } = useTranslation();
  const [mode, setMode] = useState<"managed_stack" | "external_staging">("managed_stack");
  const [stagingUrl, setStagingUrl] = useState("");
  const [allowPrivate, setAllowPrivate] = useState(false);
  const [allowDepCache, setAllowDepCache] = useState(false);
  const [enableEnrichment, setEnableEnrichment] = useState(true);
  const [credRows, setCredRows] = useState<CredEntry[]>([]);
  const [roleCreds, setRoleCreds] = useState<RoleCredentialInputs>(emptyRoleCredentialInputs);
  const [credSeq, setCredSeq] = useState(0);
  const [running, setRunning] = useState(false);
  const [error, setError] = useState("");
  const [latestResult, setLatestResult] = useState<{
    tier: string;
    blindRepro: BlindReproResult;
  } | null>(null);

  function handleOpenChange(next: boolean) {
    if (!next) {
      setCredRows([]);
      setRoleCreds(emptyRoleCredentialInputs());
      setError("");
    }
    onOpenChange(next);
  }

  async function handleRun(event: FormEvent) {
    event.preventDefault();
    if (running) return;
    setError("");

    const builtRoles = buildRoleCredentialsPayload(roleCreds);
    if (builtRoles.incompleteRole) {
      setError(
        translate("agent:liveVerifyRoleCredsIncomplete", { role: builtRoles.incompleteRole }),
      );
      return;
    }

    const payload: BlindReproduceRequest = {
      mode,
      enable_enrichment_retry: enableEnrichment,
      ...(builtRoles.payload ? { role_credentials: builtRoles.payload } : {}),
    };

    if (mode === "external_staging") {
      const trimmed = stagingUrl.trim();
      if (!isValidHttpUrl(trimmed)) {
        setError(translate("agent:liveVerifyStagingUrlRequired"));
        return;
      }
      payload.staging_url = trimmed;
      payload.allow_private_staging = allowPrivate;
      const cleanedCreds: Record<string, string> = {};
      for (const row of credRows) {
        const k = row.key.trim();
        if (k) cleanedCreds[k] = row.value;
      }
      if (Object.keys(cleanedCreds).length > 0) {
        payload.staging_credentials = cleanedCreds;
      }
    } else {
      payload.allow_dependency_cache = allowDepCache;
    }

    setRoleCreds(emptyRoleCredentialInputs());
    setRunning(true);
    try {
      const res = await blindReproduceAgentFinding(taskId, finding.id, payload);
      setCredRows([]);
      const mergedFinding: AgentFinding = {
        ...finding,
        ...res.finding,
        verification_tier: (res.finding?.verification_tier ?? res.verification_tier) as AgentFinding["verification_tier"],
        status: res.finding?.status ?? res.status,
        is_verified: res.finding?.is_verified ?? res.is_verified,
        framework_caveat: res.finding?.framework_caveat ?? res.framework_caveat,
        blind_repro: res.finding?.blind_repro ?? res.blind_repro,
      };
      setLatestResult({
        tier: mergedFinding.verification_tier,
        blindRepro: mergedFinding.blind_repro ?? res.blind_repro,
      });
      const vLabel = verdictText(res.verdict, translate).label;
      toast.success(translate("agent:blindReproCompletedToast", { verdict: vLabel }));
      onCompleted(mergedFinding);
    } catch (err) {
      const detail = extractApiErrorDetail(err, translate("agent:blindReproFailed"));
      setError(detail);
      toast.error(detail);
    } finally {
      setRunning(false);
    }
  }

  return (
    <Dialog open={open} onOpenChange={handleOpenChange}>
      <DialogContent className="cyber-dialog flex max-h-[88dvh] w-[min(94vw,36rem)] max-w-none flex-col gap-0 overflow-hidden p-0">
        <DialogHeader className="cyber-dialog-header flex-shrink-0 px-5 py-4">
          <DialogTitle className="flex items-center gap-2 font-mono text-sm font-bold text-foreground">
            <Crosshair className="size-4 text-primary" />
            {translate("agent:blindReproDialogTitle")}
          </DialogTitle>
          <DialogDescription className="text-xs text-muted-foreground">
            {translate("agent:blindReproDialogSubtitle")}
          </DialogDescription>
        </DialogHeader>

        <form onSubmit={handleRun} className="flex min-h-0 flex-1 flex-col">
          <div className="min-h-0 flex-1 space-y-4 overflow-y-auto px-5 py-4 text-xs">
            <div className="space-y-1.5">
              <span className="block font-mono text-xs font-medium text-muted-foreground">
                {translate("agent:liveVerifyModeLabel")}
              </span>
              <div
                role="radiogroup"
                aria-label={translate("agent:liveVerifyModeLabel")}
                className="flex flex-wrap gap-4"
              >
                <label className="flex cursor-pointer items-center gap-2 text-xs text-foreground">
                  <ChoiceIndicator
                    type="radio"
                    name="blind-repro-mode"
                    checked={mode === "managed_stack"}
                    disabled={running}
                    onChange={() => {
                      setMode("managed_stack");
                      setError("");
                    }}
                  />
                  <span>{translate("agent:liveVerifyModeManagedStack")}</span>
                </label>
                <label className="flex cursor-pointer items-center gap-2 text-xs text-foreground">
                  <ChoiceIndicator
                    type="radio"
                    name="blind-repro-mode"
                    checked={mode === "external_staging"}
                    disabled={running}
                    onChange={() => {
                      setMode("external_staging");
                      setError("");
                    }}
                  />
                  <span>{translate("agent:liveVerifyModeExternalStaging")}</span>
                </label>
              </div>
            </div>

            {mode === "managed_stack" ? (
              <div className="space-y-2.5 border-l-2 border-primary/50 pl-3">
                <p className="leading-relaxed text-muted-foreground">
                  {translate("agent:liveVerifyManagedStackNote")}
                </p>
                <label className="flex cursor-pointer items-start gap-2.5 text-xs text-muted-foreground">
                  <ChoiceIndicator
                    type="checkbox"
                    checked={allowDepCache}
                    disabled={running}
                    onChange={(e) => setAllowDepCache(e.target.checked)}
                    className="mt-0.5"
                  />
                  <span className="font-medium text-foreground">
                    {translate("agent:liveVerifyAllowDepCacheLabel")}
                  </span>
                </label>
              </div>
            ) : (
              <div className="space-y-3 border-l-2 border-primary/50 pl-3">
                <div className="space-y-1">
                  <Label
                    htmlFor="blind-repro-staging-url"
                    className="block font-mono text-xs text-muted-foreground"
                  >
                    {translate("agent:liveVerifyStagingUrlLabel")}
                  </Label>
                  <Input
                    id="blind-repro-staging-url"
                    type="url"
                    value={stagingUrl}
                    disabled={running}
                    placeholder={translate("agent:liveVerifyStagingUrlPlaceholder")}
                    onChange={(e) => {
                      setStagingUrl(e.target.value);
                      if (error) setError("");
                    }}
                    className="h-9 cyber-input font-mono text-xs"
                  />
                </div>

                <label className="flex cursor-pointer items-start gap-2.5 text-xs text-muted-foreground">
                  <ChoiceIndicator
                    type="checkbox"
                    checked={allowPrivate}
                    disabled={running}
                    onChange={(e) => setAllowPrivate(e.target.checked)}
                    className="mt-0.5"
                  />
                  <span className="space-y-0.5">
                    <span className="block font-medium text-foreground">
                      {translate("agent:liveVerifyAllowPrivateLabel")}
                    </span>
                    <span className="block leading-relaxed">
                      {translate("agent:liveVerifyAllowPrivateHint")}
                    </span>
                  </span>
                </label>

                <div className="space-y-2 border-t border-border/50 pt-2.5">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <span className="font-mono text-xs text-muted-foreground">
                      {translate("agent:liveVerifyCredentialsLabel")}
                    </span>
                    <Button
                      type="button"
                      size="sm"
                      variant="outline"
                      disabled={running}
                      onClick={() => {
                        const next = credSeq + 1;
                        setCredSeq(next);
                        setCredRows((prev) => [...prev, { id: `br-cred-${next}`, key: "", value: "" }]);
                      }}
                      className="h-7 gap-1 border-border/70 bg-transparent px-2 text-xs"
                    >
                      <Plus className="size-3" />
                      {translate("agent:liveVerifyAddCredential")}
                    </Button>
                  </div>
                  <p className="text-[11px] leading-relaxed text-muted-foreground">
                    {translate("agent:liveVerifyCredentialsNotice")}
                  </p>
                  {credRows.length > 0 && (
                    <div className="space-y-1.5">
                      {credRows.map((row, idx) => (
                        <div key={row.id} className="flex items-center gap-1.5">
                          <Input
                            type="text"
                            value={row.key}
                            disabled={running}
                            autoComplete="off"
                            aria-label={`${translate("agent:liveVerifyCredentialKeyPlaceholder")} ${idx + 1}`}
                            placeholder={translate("agent:liveVerifyCredentialKeyPlaceholder")}
                            onChange={(e) =>
                              setCredRows((prev) =>
                                prev.map((item) =>
                                  item.id === row.id ? { ...item, key: e.target.value } : item,
                                ),
                              )
                            }
                            className="h-8 flex-1 cyber-input font-mono text-xs"
                          />
                          <Input
                            type="password"
                            value={row.value}
                            disabled={running}
                            autoComplete="new-password"
                            aria-label={`${translate("agent:liveVerifyCredentialValuePlaceholder")} ${idx + 1}`}
                            placeholder={translate("agent:liveVerifyCredentialValuePlaceholder")}
                            onChange={(e) =>
                              setCredRows((prev) =>
                                prev.map((item) =>
                                  item.id === row.id ? { ...item, value: e.target.value } : item,
                                ),
                              )
                            }
                            className="h-8 flex-1 cyber-input font-mono text-xs"
                          />
                          <Button
                            type="button"
                            size="sm"
                            variant="ghost"
                            disabled={running}
                            aria-label={translate("agent:liveVerifyRemoveCredential")}
                            onClick={() => setCredRows((prev) => prev.filter((item) => item.id !== row.id))}
                            className="h-8 w-8 shrink-0 p-0 text-muted-foreground hover:text-severity-critical"
                          >
                            <Trash2 className="size-3.5" />
                          </Button>
                        </div>
                      ))}
                    </div>
                  )}
                </div>
              </div>
            )}

            <details
              data-role-credentials-section=""
              className="border-t border-border/50 pt-2.5"
            >
              <summary className="flex cursor-pointer items-center justify-between gap-2 font-mono text-xs text-muted-foreground hover:text-foreground">
                <span>{translate("agent:liveVerifyRoleCredsTitle")}</span>
                {(() => {
                  const filledCount = ROLE_SLOTS.filter(
                    (role) => roleCreds[role].username.trim() || roleCreds[role].password,
                  ).length;
                  return filledCount > 0 ? (
                    <span className="font-normal tabular-nums text-muted-foreground">
                      {translate("agent:liveVerifyRoleCredsCount", { count: filledCount })}
                    </span>
                  ) : null;
                })()}
              </summary>
              <div className="mt-2.5 space-y-2">
                <ConfiguredRolesLabel
                  configuredRoles={configuredRoles}
                  hasRoleCredentials={hasRoleCredentials}
                />
                <p className="text-[11px] leading-relaxed text-muted-foreground">
                  {translate("agent:liveVerifyRoleCredsHint")}
                </p>
                <div className="divide-y divide-border/50 border-y border-border/50">
                  {ROLE_SLOTS.map((role) => (
                    <div
                      key={role}
                      className="grid grid-cols-1 items-center gap-2 py-2 sm:grid-cols-[4.5rem_1fr_1fr]"
                    >
                      <span className="font-mono text-xs text-foreground">{role}</span>
                      <Input
                        type="text"
                        value={roleCreds[role].username}
                        disabled={running}
                        autoComplete="off"
                        aria-label={translate("agent:liveVerifyRoleCredsUsernameAria", { role })}
                        placeholder={translate("agent:liveVerifyRoleCredsUsernamePlaceholder")}
                        onChange={(e) => {
                          const value = e.target.value;
                          setRoleCreds((prev) => ({
                            ...prev,
                            [role]: { ...prev[role], username: value },
                          }));
                          if (error) setError("");
                        }}
                        className="h-8 cyber-input font-mono text-xs"
                      />
                      <Input
                        type="password"
                        value={roleCreds[role].password}
                        disabled={running}
                        autoComplete="off"
                        aria-label={translate("agent:liveVerifyRoleCredsPasswordAria", { role })}
                        placeholder={translate("agent:liveVerifyRoleCredsPasswordPlaceholder")}
                        onChange={(e) => {
                          const value = e.target.value;
                          setRoleCreds((prev) => ({
                            ...prev,
                            [role]: { ...prev[role], password: value },
                          }));
                          if (error) setError("");
                        }}
                        className="h-8 cyber-input font-mono text-xs"
                      />
                    </div>
                  ))}
                </div>
              </div>
            </details>

            <label className="flex cursor-pointer items-start gap-2.5 border-t border-border/50 pt-3 text-xs text-muted-foreground">
              <ChoiceIndicator
                type="checkbox"
                checked={enableEnrichment}
                disabled={running}
                onChange={(e) => setEnableEnrichment(e.target.checked)}
                className="mt-0.5"
              />
              <span className="font-medium text-foreground">
                {translate("agent:blindReproEnableEnrichmentLabel")}
              </span>
            </label>

            {error && (
              <div
                role="alert"
                className="border-l-2 border-severity-critical/70 bg-severity-critical/5 px-3 py-2 text-xs text-severity-critical"
              >
                {error}
              </div>
            )}

            {latestResult && (
              <div className="space-y-2">
                <div className="flex items-center justify-between gap-2 font-mono text-[11px] text-muted-foreground">
                  <span>{translate("agent:verification")}</span>
                  <span className="font-semibold text-foreground">
                    {tierLabel(latestResult.tier as AgentFinding["verification_tier"])}
                  </span>
                </div>
                <BlindReproSummaryBlock result={latestResult.blindRepro} />
              </div>
            )}
          </div>

          <DialogFooter className="cyber-dialog-footer items-center bg-muted px-5 py-3">
            <Button
              type="button"
              size="sm"
              variant="ghost"
              disabled={running}
              onClick={() => handleOpenChange(false)}
              className="font-mono text-muted-foreground hover:text-foreground"
            >
              {translate("common:close")}
            </Button>
            <Button
              type="submit"
              size="sm"
              disabled={running}
              className="cyber-btn-primary gap-1.5 font-mono font-bold"
            >
              {running ? (
                <Loader2 className="size-3.5 motion-safe:animate-spin" />
              ) : (
                <Crosshair className="size-3.5" />
              )}
              {running
                ? translate("agent:blindReproRunning")
                : translate("agent:blindReproRunButton")}
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  );
}
