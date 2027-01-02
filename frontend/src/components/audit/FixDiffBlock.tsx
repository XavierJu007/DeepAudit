import {
  Check,
  ChevronDown,
  ChevronRight,
  Copy,
  Download,
  FlaskConical,
  Loader2,
  ShieldCheck,
  Wrench,
} from "lucide-react";
import { useState } from "react";
import { useTranslation } from "react-i18next";
import { toast } from "sonner";
import { Button } from "@/components/ui/button";
import {
  type PatchVerificationRun,
  verifyDualProof,
  verifyProjectPatch,
} from "@/shared/api/researchWorkbench";
import { cn, downloadBlob } from "@/shared/utils/utils";
import type { FixDiffBlockProps, VerificationMode } from "./fix-diff/types";
import { VerificationResultPanel } from "./fix-diff/VerificationResultPanel";

export type { FixDiffBlockProps } from "./fix-diff/types";

function diffLineClass(line: string): string {
  if (line.startsWith("---") || line.startsWith("+++")) {
    return "border-l-2 border-transparent bg-muted/40 font-semibold text-muted-foreground";
  }
  if (line.startsWith("@@")) {
    return "border-l-2 border-primary/50 bg-primary/10 font-medium text-primary";
  }
  if (line.startsWith("+")) {
    return "border-l-2 border-[hsl(var(--diff-add))] bg-[hsl(var(--diff-add-bg))] text-emerald-700 dark:text-emerald-300";
  }
  if (line.startsWith("-")) {
    return "border-l-2 border-[hsl(var(--diff-remove))] bg-[hsl(var(--diff-remove-bg))] text-rose-700 dark:text-rose-300";
  }
  return "border-l-2 border-transparent text-foreground/85";
}

export function FixDiffBlock({
  remediation,
  fixDiff,
  filePath,
  defaultExpanded = true,
  projectId,
  findingKind,
  findingId,
  taskId,
  canVerify = false,
  pocScript,
  pocLanguage,
  onDownloadPatch,
}: FixDiffBlockProps) {
  const { t } = useTranslation();
  const [expanded, setExpanded] = useState(defaultExpanded);
  const [copied, setCopied] = useState(false);
  const [verifyingMode, setVerifyingMode] = useState<VerificationMode | null>(null);
  const [verifyError, setVerifyError] = useState<string | null>(null);
  const [verificationRun, setVerificationRun] = useState<PatchVerificationRun | null>(null);
  const [logsOpen, setLogsOpen] = useState(false);

  const cleanRemediation = remediation?.trim() || "";
  const cleanDiff = fixDiff?.trim() || "";
  const cleanPoc = pocScript?.trim() || "";
  if (!cleanRemediation && !cleanDiff) return null;

  const verifying = verifyingMode !== null;
  const showVerifyButton = Boolean(projectId && cleanDiff && canVerify);
  const showDualProofButton = Boolean(projectId && cleanDiff && cleanPoc && canVerify);

  async function handleCopyPatch() {
    if (!cleanDiff) return;
    try {
      await navigator.clipboard.writeText(cleanDiff);
      setCopied(true);
      toast.success(t("audit:patchCopied", { defaultValue: "Patch copied" }));
      setTimeout(() => setCopied(false), 1500);
    } catch {
      toast.error(t("common:copyFailed", { defaultValue: "Failed to copy" }));
    }
  }

  function handleDownloadPatch() {
    if (!cleanDiff) return;
    if (onDownloadPatch) {
      onDownloadPatch();
      return;
    }
    const base =
      (findingId || filePath?.split(/[\\/]/).pop() || "fix")
        .replace(/[^a-zA-Z0-9._-]/g, "_")
        .slice(0, 64) || "fix";
    const content = cleanDiff.endsWith("\n") ? cleanDiff : `${cleanDiff}\n`;
    downloadBlob(new Blob([content], { type: "text/x-patch;charset=utf-8" }), `shadowlens-${base}.patch`);
  }

  async function handleVerifyPatch() {
    if (!projectId || !cleanDiff || verifying) return;
    setVerifyingMode("tests");
    setVerifyError(null);
    setLogsOpen(false);
    try {
      const result = await verifyProjectPatch(projectId, {
        patch: cleanDiff,
        ...(findingKind ? { finding_kind: findingKind } : {}),
        ...(findingId ? { finding_id: findingId } : {}),
        ...(taskId ? { task_id: taskId } : {}),
      });
      setVerificationRun(result);
    } catch (error) {
      const message = error instanceof Error ? error.message : t("audit:verifyPatchFailed", { defaultValue: "Could not verify patch" });
      setVerifyError(message);
    } finally {
      setVerifyingMode(null);
    }
  }

  async function handleVerifyDualProof() {
    if (!projectId || !cleanDiff || !cleanPoc || verifying) return;
    setVerifyingMode("dual_proof");
    setVerifyError(null);
    setLogsOpen(false);
    try {
      const result = await verifyDualProof(projectId, {
        patch: cleanDiff,
        poc_script: cleanPoc,
        poc_language: pocLanguage?.trim() || "python",
        ...(findingKind ? { finding_kind: findingKind } : {}),
        ...(findingId ? { finding_id: findingId } : {}),
        ...(taskId ? { task_id: taskId } : {}),
      });
      setVerificationRun(result);
    } catch (error) {
      const message = error instanceof Error ? error.message : t("audit:verifyPatchFailed", { defaultValue: "Could not verify patch" });
      setVerifyError(message);
    } finally {
      setVerifyingMode(null);
    }
  }

  return (
    <div className="overflow-hidden border-y border-border/70">
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-border/60 py-1.5">
        <button
          type="button"
          aria-expanded={expanded}
          onClick={() => setExpanded(prev => !prev)}
          className="flex min-w-0 items-center gap-1.5 text-left text-xs font-semibold text-foreground hover:text-primary"
        >
          {expanded ? <ChevronDown className="size-3.5 shrink-0" /> : <ChevronRight className="size-3.5 shrink-0" />}
          <Wrench className="size-3.5 shrink-0 text-primary" />
          <span>{t("audit:remediationAndPatch", { defaultValue: "Remediation & Patch" })}</span>
          {filePath && (
            <span className="break-all font-mono text-[11px] font-normal text-muted-foreground">
              {filePath}
            </span>
          )}
        </button>
        {cleanDiff && (
          <div className="flex flex-wrap items-center gap-1.5">
            {showDualProofButton && (
              <Button
                type="button"
                size="sm"
                variant="outline"
                disabled={verifying}
                className="h-6 gap-1 px-2 text-xs"
                onClick={() => void handleVerifyDualProof()}
              >
                {verifyingMode === "dual_proof" ? (
                  <Loader2 className="size-3 motion-safe:animate-spin" />
                ) : (
                  <FlaskConical className="size-3" />
                )}
                {verifyingMode === "dual_proof"
                  ? t("audit:verifyingDualProof", { defaultValue: "Running Dual-Proof…" })
                  : t("audit:verifyDualProof", { defaultValue: "Dual-Proof PoC Verify" })}
              </Button>
            )}
            {showVerifyButton && (
              <Button
                type="button"
                size="sm"
                variant="outline"
                disabled={verifying}
                className="h-6 gap-1 px-2 text-xs"
                onClick={() => void handleVerifyPatch()}
              >
                {verifyingMode === "tests" ? <Loader2 className="size-3 motion-safe:animate-spin" /> : <ShieldCheck className="size-3" />}
                {verifyingMode === "tests"
                  ? t("audit:verifyingPatch", { defaultValue: "Verifying…" })
                  : t("audit:verifyPatch", { defaultValue: "Verify Patch" })}
              </Button>
            )}
            <Button
              type="button"
              size="sm"
              variant="outline"
              className="h-6 gap-1 px-2 text-xs"
              onClick={handleDownloadPatch}
            >
              <Download className="size-3" />
              {t("audit:downloadPatch", { defaultValue: "Download .patch" })}
            </Button>
            <Button type="button" size="sm" variant="outline" className="h-6 gap-1 px-2 text-xs" onClick={() => void handleCopyPatch()}>
              {copied ? <Check className="size-3 text-emerald-600 dark:text-emerald-400" /> : <Copy className="size-3" />}
              {copied
                ? t("audit:patchCopied", { defaultValue: "Patch copied" })
                : t("audit:copyPatch", { defaultValue: "Copy Patch" })}
            </Button>
          </div>
        )}
      </div>
      {verifyError && (
        <p role="alert" className="border-b border-destructive/30 px-1 py-2 text-xs text-destructive">
          {verifyError}
        </p>
      )}
      {verificationRun && (
        <VerificationResultPanel
          verificationRun={verificationRun}
          logsOpen={logsOpen}
          onToggleLogs={() => setLogsOpen(prev => !prev)}
        />
      )}
      {expanded && (
        <div className="space-y-3 py-3">
          {cleanRemediation && (
            <p className="whitespace-pre-wrap text-sm leading-relaxed text-foreground">{cleanRemediation}</p>
          )}
          {cleanDiff && (
            <pre className="custom-scrollbar max-h-80 overflow-auto rounded-md border border-border/70 bg-surface-sunken py-2 font-mono text-xs leading-6" tabIndex={0}>
              <code>
                {cleanDiff.split(/\r?\n/).map((line, index) => (
                  <span key={index} className={cn("block min-w-max whitespace-pre px-3", diffLineClass(line))}>
                    {line}
                  </span>
                ))}
              </code>
            </pre>
          )}
        </div>
      )}
    </div>
  );
}
