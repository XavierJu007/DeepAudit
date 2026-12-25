import { useState } from "react";
import { useTranslation } from "react-i18next";
import { Check, Copy, Info, PackageCheck, Play, Radar, Terminal } from "lucide-react";
import { toast } from "sonner";
import { Button } from "@/components/ui/button";
import type { AgentFinding } from "@/shared/api/agentTasks";
import type { SourceLocationTarget } from "@/shared/api/interactiveWorkbench";
import { cn, copyToClipboard } from "@/shared/utils/utils";
import { EvidenceCode } from "./WorkbenchUI";
import { PocReplayWorkshop } from "./PocReplayWorkshop";
import { VariantSweepDialog } from "./VariantSweepDialog";

export type VerificationFindingLike = Partial<
  Pick<
    AgentFinding,
    | "verification_tier"
    | "verification_artifact"
    | "poc_code"
    | "poc_script"
    | "poc_steps"
    | "poc_output"
    | "expected_observation"
  >
>;

export function isStaticVerificationTemplate(
  finding: Pick<VerificationFindingLike, "verification_tier" | "verification_artifact">,
): boolean {
  return (
    finding.verification_tier === "tier_c_static" ||
    finding.verification_artifact?.kind === "static_request_template" ||
    finding.verification_artifact?.not_executed === true
  );
}

export function isSandboxExecutedFinding(
  finding: Pick<VerificationFindingLike, "verification_tier" | "verification_artifact">,
): boolean {
  if (isStaticVerificationTemplate(finding)) return false;
  return (
    finding.verification_artifact?.kind === "sandbox_executed" ||
    finding.verification_tier === "tier_a_poc" ||
    finding.verification_tier === "tier_b_script"
  );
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

function formatImageDigestShort(rawDigest: string): string {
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

export interface VerificationPacketCardProps {
  finding: AgentFinding;
  taskId?: string;
  legacy?: boolean;
  onOpenSource?: (loc: SourceLocationTarget) => void;
  onSlicesExpanded?: () => void;
}

export function VerificationPacketCard({
  finding,
  taskId,
  legacy = false,
  onOpenSource,
  onSlicesExpanded,
}: VerificationPacketCardProps) {
  const { t: translate } = useTranslation();
  const [activeTab, setActiveTab] = useState<"curl" | "http_raw">("curl");
  const [copiedKey, setCopiedKey] = useState<string | null>(null);
  const [replayOpen, setReplayOpen] = useState(false);
  const [replayAutoPack, setReplayAutoPack] = useState(false);
  const [sweepOpen, setSweepOpen] = useState(false);

  const isStatic = isStaticVerificationTemplate(finding);
  const isSandbox = isSandboxExecutedFinding(finding);
  const artifact = finding.verification_artifact ?? null;
  const provenance = artifact?.sandbox_provenance ?? null;
  const evidenceRefs = Array.isArray(artifact?.evidence_refs)
    ? artifact.evidence_refs.filter((ref): ref is string => typeof ref === "string" && ref.trim().length > 0)
    : [];

  const {
    curlCommand,
    httpRaw,
    rawScript,
    steps,
    expectedObservation,
    sandboxOutput,
  } = extractVerificationTemplates(finding);

  const effectiveTaskId = legacy ? undefined : (taskId ?? finding.task_id) || undefined;
  const canRunInteractiveActions = Boolean(effectiveTaskId && finding.id);

  const hasContent = Boolean(
    curlCommand ||
      httpRaw ||
      rawScript ||
      steps.length > 0 ||
      expectedObservation ||
      sandboxOutput ||
      artifact,
  );
  if (!hasContent && !canRunInteractiveActions) return null;

  const hasBothHttpFormats = Boolean(curlCommand && httpRaw);
  const resolvedTab: "curl" | "http_raw" =
    hasBothHttpFormats ? activeTab : curlCommand ? "curl" : "http_raw";
  const activeTemplateCode = resolvedTab === "curl" ? curlCommand : httpRaw;

  const provenanceMeta: Array<{ label: string; value: string }> = [];
  if (isSandbox && provenance) {
    if (provenance.image) {
      const digestShort = provenance.image_digest ? formatImageDigestShort(provenance.image_digest) : "";
      provenanceMeta.push({
        label: translate("agent:verificationProvenanceImage"),
        value: `${provenance.image}${digestShort}`,
      });
    }
    if (typeof provenance.exit_code === "number") {
      provenanceMeta.push({
        label: translate("agent:verificationProvenanceExitCode"),
        value: String(provenance.exit_code),
      });
    }
    if (provenance.network_mode) {
      provenanceMeta.push({
        label: translate("agent:verificationProvenanceNetwork"),
        value: provenance.network_mode,
      });
    }
    if (Array.isArray(provenance.commands_run) && provenance.commands_run.length > 0) {
      provenanceMeta.push({
        label: translate("agent:verificationProvenanceCommands"),
        value: provenance.commands_run.join(" ; "),
      });
    }
  }

  async function handleCopy(key: string, value: string, successKey: string) {
    try {
      await copyToClipboard(value);
      setCopiedKey(key);
      toast.success(translate(successKey));
      setTimeout(() => setCopiedKey((current) => (current === key ? null : current)), 1600);
    } catch {
      toast.error(translate("agent:copyFailed"));
    }
  }

  const formattedSteps = steps.map((step, idx) => `${idx + 1}. ${step}`).join("\n");

  const hasHeaderStrip = Boolean(
    isStatic ||
      isSandbox ||
      provenanceMeta.length > 0 ||
      curlCommand ||
      httpRaw ||
      rawScript ||
      steps.length > 0,
  );

  return (
    <div className="space-y-3 border-y border-border/70 py-3">
      {/* Crisp hairline provenance header strip */}
      {hasHeaderStrip && (
        <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex min-w-0 flex-wrap items-center gap-x-2.5 gap-y-1 text-xs">
          {isStatic ? (
            <span className="inline-flex items-center gap-1.5 border border-amber-500/40 bg-amber-500/5 px-2 py-0.5 font-medium text-amber-800 dark:text-amber-200">
              <span aria-hidden="true" className="h-1.5 w-1.5 rounded-full bg-amber-500" />
              {translate("agent:verificationProvenanceStatic")}
            </span>
          ) : isSandbox ? (
            <span className="inline-flex items-center gap-1.5 border border-emerald-500/40 bg-emerald-500/5 px-2 py-0.5 font-medium text-emerald-700 dark:text-emerald-300">
              <span aria-hidden="true" className="h-1.5 w-1.5 rounded-full bg-emerald-500" />
              {translate("agent:verificationProvenanceSandbox")}
            </span>
          ) : null}

          {provenanceMeta.length > 0 && (
            <dl className="flex flex-wrap items-center gap-x-3 gap-y-1 font-mono text-[11px] tabular-nums text-muted-foreground">
              {provenanceMeta.map((item) => (
                <div key={item.label} className="inline-flex items-baseline gap-1">
                  <dt className="text-muted-foreground/80">{item.label}:</dt>
                  <dd className="break-all text-foreground/90">{item.value}</dd>
                </div>
              ))}
            </dl>
          )}
        </div>

        {/* One-click copy action toolbar */}
        <div className="flex flex-wrap items-center gap-1.5">
          {curlCommand && (
            <Button
              type="button"
              size="sm"
              variant="outline"
              className="h-7 gap-1.5 border-border/70 bg-transparent px-2 text-xs"
              onClick={() => void handleCopy("curl", curlCommand, "agent:copiedCurl")}
            >
              {copiedKey === "curl" ? (
                <Check className="size-3 text-emerald-600 dark:text-emerald-400" />
              ) : (
                <Copy className="size-3" />
              )}
              {translate("agent:copyCurl")}
            </Button>
          )}
          {httpRaw && (
            <Button
              type="button"
              size="sm"
              variant="outline"
              className="h-7 gap-1.5 border-border/70 bg-transparent px-2 text-xs"
              onClick={() => void handleCopy("http_raw", httpRaw, "agent:copiedBurpHttp")}
            >
              {copiedKey === "http_raw" ? (
                <Check className="size-3 text-emerald-600 dark:text-emerald-400" />
              ) : (
                <Copy className="size-3" />
              )}
              {translate("agent:copyBurpHttp")}
            </Button>
          )}
          {rawScript && (
            <Button
              type="button"
              size="sm"
              variant="outline"
              className="h-7 gap-1.5 border-border/70 bg-transparent px-2 text-xs"
              onClick={() => void handleCopy("script", rawScript, "agent:copiedScript")}
            >
              {copiedKey === "script" ? (
                <Check className="size-3 text-emerald-600 dark:text-emerald-400" />
              ) : (
                <Copy className="size-3" />
              )}
              {translate("agent:copyScript")}
            </Button>
          )}
          {steps.length > 0 && (
            <Button
              type="button"
              size="sm"
              variant="outline"
              className="h-7 gap-1.5 border-border/70 bg-transparent px-2 text-xs"
              onClick={() => void handleCopy("steps", formattedSteps, "agent:copiedSteps")}
            >
              {copiedKey === "steps" ? (
                <Check className="size-3 text-emerald-600 dark:text-emerald-400" />
              ) : (
                <Copy className="size-3" />
              )}
              {translate("agent:copySteps")}
            </Button>
          )}
        </div>
        </div>
      )}

      {/* Request template block with curl / Burp HTTP tab switcher */}
      {activeTemplateCode && (
        <div className="space-y-1.5">
          {hasBothHttpFormats ? (
            <div
              role="tablist"
              aria-label={translate("agent:verificationScriptPoc")}
              className="flex items-center gap-4 border-b border-border/60 text-xs"
            >
              {(["curl", "http_raw"] as const).map((tabKey) => {
                const selected = resolvedTab === tabKey;
                return (
                  <button
                    key={tabKey}
                    type="button"
                    role="tab"
                    aria-selected={selected}
                    onClick={() => setActiveTab(tabKey)}
                    className={cn(
                      "-mb-px border-b-2 pb-1.5 font-mono text-xs transition-colors",
                      selected
                        ? "border-primary font-semibold text-foreground"
                        : "border-transparent text-muted-foreground hover:text-foreground",
                    )}
                  >
                    {translate(
                      tabKey === "curl" ? "agent:verificationTabCurl" : "agent:verificationTabBurp",
                    )}
                  </button>
                );
              })}
            </div>
          ) : (
            <h4 className="font-mono text-[11px] font-semibold uppercase tracking-wide text-muted-foreground">
              {translate(
                resolvedTab === "curl" ? "agent:verificationTabCurl" : "agent:verificationTabBurp",
              )}
            </h4>
          )}
          <EvidenceCode code={activeTemplateCode} />
        </div>
      )}

      {/* Non-HTTP executable or code-level PoC script */}
      {rawScript && (
        <div className="space-y-1.5">
          <h4 className="flex items-center gap-1.5 text-xs font-semibold text-muted-foreground">
            <Terminal className="size-3.5" />
            {translate("agent:verificationScriptPoc")}
          </h4>
          <EvidenceCode code={rawScript} />
        </div>
      )}

      {/* Reproduction / verification steps */}
      {steps.length > 0 && (
        <div className="space-y-1">
          <h4 className="text-xs font-semibold text-muted-foreground">
            {translate("agent:verificationSteps")}
          </h4>
          <ol className="list-decimal space-y-1 pl-5 text-sm">
            {steps.map((step, idx) => (
              <li key={idx} className="whitespace-pre-wrap">
                {step}
              </li>
            ))}
          </ol>
        </div>
      )}

      {/* Expected observation — explicitly distinguished from dynamic execution output */}
      {expectedObservation && (
        <div className="space-y-1 border-l-2 border-amber-500/60 bg-amber-500/5 px-3 py-2">
          <h4 className="text-xs font-semibold text-amber-800 dark:text-amber-200">
            {translate("agent:expectedObservationHeading")}
          </h4>
          <p className="whitespace-pre-wrap text-xs leading-relaxed text-foreground/90">
            {expectedObservation}
          </p>
        </div>
      )}

      {/* Real sandbox execution output — ONLY when dynamically executed and non-empty */}
      {sandboxOutput && (
        <div className="space-y-1.5 border-l-2 border-emerald-500/60 pl-3">
          <h4 className="text-xs font-semibold text-emerald-700 dark:text-emerald-300">
            {translate("agent:sandboxExecutedOutputHeading")}
          </h4>
          <pre className="max-h-60 overflow-auto whitespace-pre-wrap break-all rounded-md border border-border bg-card p-3 font-mono text-xs text-foreground">
            {sandboxOutput}
          </pre>
        </div>
      )}

      {/* Grounded evidence references (compact single line) */}
      {evidenceRefs.length > 0 && (
        <p className="font-mono text-[11px] text-muted-foreground">
          <span className="mr-1.5 font-sans text-muted-foreground/80">
            {translate("agent:verificationEvidenceRefs")}:
          </span>
          <span className="break-all">{evidenceRefs.join(" · ")}</span>
        </p>
      )}

      {/* Static template Dual-Proof safety notice */}
      {isStatic && (
        <p className="flex items-start gap-1.5 text-[11px] text-muted-foreground">
          <Info className="mt-0.5 size-3.5 shrink-0 text-amber-600 dark:text-amber-400" />
          <span>{translate("agent:verificationStaticDualProofNote")}</span>
        </p>
      )}

      {/* Interactive Workbench v11B hairline action bar */}
      {canRunInteractiveActions && effectiveTaskId && (
        <div className={cn("flex flex-wrap items-center gap-1.5", hasContent && "border-t border-border/60 pt-2.5")}>
          <Button
            type="button"
            size="sm"
            variant="outline"
            className="h-7 gap-1.5 border-border/70 bg-transparent px-2 text-xs text-foreground hover:border-primary/60 hover:text-primary"
            onClick={() => {
              setReplayAutoPack(false);
              setReplayOpen(true);
            }}
          >
            <Play className="size-3" />
            {translate("agent:verificationActionReplayWorkshop", { defaultValue: "重放验证工坊" })}
          </Button>
          <Button
            type="button"
            size="sm"
            variant="outline"
            className="h-7 gap-1.5 border-border/70 bg-transparent px-2 text-xs text-foreground hover:border-primary/60 hover:text-primary"
            onClick={() => setSweepOpen(true)}
          >
            <Radar className="size-3" />
            {translate("agent:verificationActionVariantSweep", { defaultValue: "全仓变体狩猎" })}
          </Button>
          <Button
            type="button"
            size="sm"
            variant="outline"
            className="h-7 gap-1.5 border-border/70 bg-transparent px-2 text-xs text-foreground hover:border-primary/60 hover:text-primary"
            onClick={() => {
              setReplayAutoPack(true);
              setReplayOpen(true);
            }}
          >
            <PackageCheck className="size-3" />
            {translate("agent:verificationActionRegressionPack", { defaultValue: "生成回归补丁包" })}
          </Button>
        </div>
      )}

      {replayOpen && effectiveTaskId && (
        <PocReplayWorkshop
          open={replayOpen}
          onOpenChange={(next) => {
            setReplayOpen(next);
            if (!next) setReplayAutoPack(false);
          }}
          taskId={effectiveTaskId}
          finding={finding}
          initialTab={isStatic && (curlCommand || httpRaw) ? "http_target" : "sandbox"}
          autoGenerateRegressionPack={replayAutoPack}
        />
      )}

      {sweepOpen && effectiveTaskId && (
        <VariantSweepDialog
          open={sweepOpen}
          onOpenChange={setSweepOpen}
          taskId={effectiveTaskId}
          finding={finding}
          onOpenSource={onOpenSource}
          onSlicesExpanded={onSlicesExpanded}
        />
      )}
    </div>
  );
}
