import { useTranslation } from "react-i18next";
import {
  AlertTriangle,
  Crosshair,
  Loader2,
  PackageCheck,
  Play,
  Radar,
  ShieldCheck,
  Terminal,
} from "lucide-react";
import { Button } from "@/components/ui/button";
import { cn } from "@/shared/utils/utils";
import { EvidenceCode } from "../WorkbenchUI";
import { patchStatusMeta, type ResolvedPatchSummary } from "./proofExtractors";

export interface PacketTemplateSectionsProps {
  activeTab: "curl" | "http_raw";
  onActiveTabChange: (tab: "curl" | "http_raw") => void;
  hasLiveProofBlock: boolean;
  curlCommand: string | null;
  httpRaw: string | null;
  rawScript: string | null;
  steps: string[];
  expectedObservation: string | null;
  showFrameworkCaveat: boolean;
  frameworkCaveatReason: string | null;
  visibleSandboxOutput: string | null;
}

export function PacketTemplateSections({
  activeTab,
  onActiveTabChange,
  hasLiveProofBlock,
  curlCommand,
  httpRaw,
  rawScript,
  steps,
  expectedObservation,
  showFrameworkCaveat,
  frameworkCaveatReason,
  visibleSandboxOutput,
}: PacketTemplateSectionsProps) {
  const { t: translate } = useTranslation();
  const hasBothHttpFormats = Boolean(curlCommand && httpRaw);
  const resolvedTab: "curl" | "http_raw" = hasBothHttpFormats
    ? activeTab
    : curlCommand
      ? "curl"
      : "http_raw";
  const activeTemplateCode = resolvedTab === "curl" ? curlCommand : httpRaw;

  return (
    <>
      {/* Request template block with curl / Burp HTTP tab switcher */}
      {activeTemplateCode && !(hasLiveProofBlock && resolvedTab === "curl" && !httpRaw) && (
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
                    onClick={() => onActiveTabChange(tabKey)}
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

      {/* Honest framework caveat notice strip on isolated tier_b_script findings */}
      {showFrameworkCaveat && (
        <div
          data-framework-caveat=""
          role="note"
          className="flex items-start gap-2 border-l-2 border-warning/70 bg-warning/5 px-3 py-2 text-xs text-foreground/90"
        >
          <AlertTriangle className="mt-0.5 size-3.5 shrink-0 text-warning" />
          <div className="space-y-0.5 leading-relaxed">
            <p>{translate("agent:verificationFrameworkCaveatNotice")}</p>
            {frameworkCaveatReason && (
              <p className="text-[11px] text-muted-foreground">{frameworkCaveatReason}</p>
            )}
          </div>
        </div>
      )}

      {/* Real sandbox execution output — ONLY when dynamically executed and non-empty */}
      {visibleSandboxOutput && (
        <div className="space-y-1.5 border-l-2 border-emerald-500/60 pl-3">
          <h4 className="text-xs font-semibold text-emerald-700 dark:text-emerald-300">
            {translate("agent:sandboxExecutedOutputHeading")}
          </h4>
          <pre className="max-h-60 overflow-auto whitespace-pre-wrap break-all rounded-md border border-border bg-card p-3 font-mono text-xs text-foreground">
            {visibleSandboxOutput}
          </pre>
        </div>
      )}
    </>
  );
}

export function PatchVerificationStrip({ patchInfo }: { patchInfo: ResolvedPatchSummary }) {
  const { t: translate } = useTranslation();
  const meta = patchStatusMeta(patchInfo.patch_status, translate);
  const boolText = (val: boolean | null | undefined) =>
    val == null ? "—" : val ? translate("agent:patchYes") : translate("agent:patchNo");

  return (
    <div
      data-patch-status={patchInfo.patch_status}
      className="space-y-1 border-t border-border/60 pt-2.5 text-xs"
    >
      <div className="flex flex-wrap items-center justify-between gap-x-3 gap-y-1">
        <div className="flex flex-wrap items-center gap-2">
          <span
            data-patch-badge={patchInfo.patch_status}
            className={cn("inline-flex items-center gap-1.5 font-medium", meta.toneClass)}
          >
            <span aria-hidden="true" className={cn("size-1.5 rounded-full", meta.dotClass)} />
            {meta.label}
          </span>
          {patchInfo.repaired && (
            <span
              data-patch-repaired="true"
              className="inline-flex items-center gap-1 border border-primary/40 bg-primary/10 px-1.5 py-0.5 font-mono text-[10px] font-medium text-primary"
            >
              {translate("agent:patchAutoRepaired")}
            </span>
          )}
        </div>
        <div className="flex flex-wrap items-center gap-x-3 gap-y-1 font-mono text-[11px] tabular-nums text-muted-foreground">
          <span>
            {translate("agent:patchBeforeExploit")}: {boolText(patchInfo.before_exploit_succeeded)}
          </span>
          <span>
            {translate("agent:patchAfterBlocked")}: {boolText(patchInfo.after_exploit_blocked)}
          </span>
          <span>
            {translate("agent:patchTestsPassed")}: {boolText(patchInfo.tests_passed)}
          </span>
          {patchInfo.language && <span>{patchInfo.language}</span>}
          {patchInfo.duration_ms !== null && <span>{patchInfo.duration_ms} ms</span>}
        </div>
      </div>
      {patchInfo.summary_excerpt && (
        <p className="break-words text-[11px] text-muted-foreground">{patchInfo.summary_excerpt}</p>
      )}
    </div>
  );
}

export interface PacketActionBarProps {
  hasContent: boolean;
  verifyingPatch: boolean;
  onOpenBlindRepro: () => void;
  onOpenReplayWorkshop: () => void;
  onOpenVariantSweep: () => void;
  onOpenRegressionPack: () => void;
  onVerifyPatch: () => void;
}

export function PacketActionBar({
  hasContent,
  verifyingPatch,
  onOpenBlindRepro,
  onOpenReplayWorkshop,
  onOpenVariantSweep,
  onOpenRegressionPack,
  onVerifyPatch,
}: PacketActionBarProps) {
  const { t: translate } = useTranslation();

  return (
    <div
      className={cn(
        "flex flex-wrap items-center gap-1.5",
        hasContent && "border-t border-border/60 pt-2.5",
      )}
    >
      <Button
        type="button"
        size="sm"
        variant="outline"
        className="h-7 gap-1.5 border-border/70 bg-transparent px-2 text-xs text-foreground hover:border-primary/60 hover:text-primary"
        onClick={onOpenBlindRepro}
      >
        <Crosshair className="size-3" />
        {translate("agent:verificationActionBlindReproduce")}
      </Button>
      <Button
        type="button"
        size="sm"
        variant="outline"
        className="h-7 gap-1.5 border-border/70 bg-transparent px-2 text-xs text-foreground hover:border-primary/60 hover:text-primary"
        onClick={onOpenReplayWorkshop}
      >
        <Play className="size-3" />
        {translate("agent:verificationActionReplayWorkshop", { defaultValue: "重放验证工坊" })}
      </Button>
      <Button
        type="button"
        size="sm"
        variant="outline"
        className="h-7 gap-1.5 border-border/70 bg-transparent px-2 text-xs text-foreground hover:border-primary/60 hover:text-primary"
        onClick={onOpenVariantSweep}
      >
        <Radar className="size-3" />
        {translate("agent:verificationActionVariantSweep", { defaultValue: "全仓变体狩猎" })}
      </Button>
      <Button
        type="button"
        size="sm"
        variant="outline"
        className="h-7 gap-1.5 border-border/70 bg-transparent px-2 text-xs text-foreground hover:border-primary/60 hover:text-primary"
        onClick={onOpenRegressionPack}
      >
        <PackageCheck className="size-3" />
        {translate("agent:verificationActionRegressionPack", { defaultValue: "生成回归补丁包" })}
      </Button>
      <Button
        type="button"
        size="sm"
        variant="outline"
        disabled={verifyingPatch}
        className="h-7 gap-1.5 border-border/70 bg-transparent px-2 text-xs text-foreground hover:border-primary/60 hover:text-primary"
        onClick={onVerifyPatch}
      >
        {verifyingPatch ? (
          <Loader2 className="size-3 motion-safe:animate-spin" />
        ) : (
          <ShieldCheck className="size-3" />
        )}
        {verifyingPatch
          ? translate("agent:verifyPatchRunning")
          : translate("agent:verifyPatchInSandboxBtn")}
      </Button>
    </div>
  );
}
