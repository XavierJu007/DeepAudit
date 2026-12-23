import { useState } from "react";
import { useTranslation } from "react-i18next";
import { Check, ChevronDown, ChevronRight, Copy, Wrench } from "lucide-react";
import { toast } from "sonner";
import { Button } from "@/components/ui/button";
import { cn } from "@/shared/utils/utils";

export interface FixDiffBlockProps {
  remediation?: string | null;
  fixDiff?: string | null;
  filePath?: string | null;
  defaultExpanded?: boolean;
}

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
}: FixDiffBlockProps) {
  const { t } = useTranslation();
  const [expanded, setExpanded] = useState(defaultExpanded);
  const [copied, setCopied] = useState(false);

  const cleanRemediation = remediation?.trim() || "";
  const cleanDiff = fixDiff?.trim() || "";
  if (!cleanRemediation && !cleanDiff) return null;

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

  return (
    <div className="overflow-hidden rounded-lg border border-border bg-card">
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-border bg-muted/40 px-3 py-1.5">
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
            <span className="break-all rounded border border-border bg-surface-sunken px-1.5 py-0.5 font-mono text-[11px] font-normal text-muted-foreground">
              {filePath}
            </span>
          )}
        </button>
        {cleanDiff && (
          <Button type="button" size="sm" variant="outline" className="h-6 gap-1 px-2 text-xs" onClick={() => void handleCopyPatch()}>
            {copied ? <Check className="size-3 text-emerald-600 dark:text-emerald-400" /> : <Copy className="size-3" />}
            {copied
              ? t("audit:patchCopied", { defaultValue: "Patch copied" })
              : t("audit:copyPatch", { defaultValue: "Copy Patch" })}
          </Button>
        )}
      </div>
      {expanded && (
        <div className="space-y-3 p-3">
          {cleanRemediation && (
            <p className="whitespace-pre-wrap text-sm leading-relaxed text-foreground">{cleanRemediation}</p>
          )}
          {cleanDiff && (
            <pre className="custom-scrollbar max-h-80 overflow-auto rounded-md border border-border bg-surface-sunken py-2 font-mono text-xs leading-6" tabIndex={0}>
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
