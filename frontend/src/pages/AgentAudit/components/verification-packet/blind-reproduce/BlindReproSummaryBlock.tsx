import { Info } from "lucide-react";
import { useTranslation } from "react-i18next";
import type { BlindReproHttpStep, BlindReproResult } from "@/shared/api/agentTasks";
import { cn } from "@/shared/utils/utils";
import {
  formatCompactRecord,
  formatRequestBody,
  normalizeConfiguredRoles,
  statusTone,
  verdictText,
} from "./blindReproHelpers";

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
