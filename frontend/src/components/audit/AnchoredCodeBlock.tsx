import { useMemo, useState } from "react";
import { useTranslation } from "react-i18next";
import { Check, ChevronDown, ChevronRight, Copy, FileCode2 } from "lucide-react";
import { toast } from "sonner";
import { Button } from "@/components/ui/button";
import { cn } from "@/shared/utils/utils";

interface ContextLine {
  line: number;
  text: string;
  highlighted?: boolean;
}

export interface AnchoredCodeBlockProps {
  filePath?: string | null;
  lineStart?: number | null;
  lineEnd?: number | null;
  codeSnippet?: string | null;
  codeContext?: string | null;
  groundingStatus?: string | null;
  defaultExpanded?: boolean;
  namespace?: "audit" | "agent";
}

function parseCodeContext(raw: string | null | undefined): ContextLine[] | null {
  if (!raw) return null;
  try {
    const parsed = JSON.parse(raw) as { lines?: unknown };
    if (!parsed || typeof parsed !== "object" || !Array.isArray(parsed.lines)) return null;
    const valid = parsed.lines.filter(
      (item): item is ContextLine =>
        Boolean(item) &&
        typeof item === "object" &&
        typeof (item as ContextLine).line === "number" &&
        typeof (item as ContextLine).text === "string",
    );
    return valid.length > 0 ? valid : null;
  } catch {
    return null;
  }
}

function formatLocation(filePath?: string | null, lineStart?: number | null, lineEnd?: number | null): string {
  const path = filePath?.trim() || "";
  if (!lineStart || lineStart <= 0) return path;
  const range = lineEnd && lineEnd > lineStart ? `${lineStart}-${lineEnd}` : `${lineStart}`;
  return path ? `${path}:${range}` : `L${range}`;
}

export function AnchoredCodeBlock({
  filePath,
  lineStart,
  lineEnd,
  codeSnippet,
  codeContext,
  groundingStatus,
  defaultExpanded = true,
  namespace = "audit",
}: AnchoredCodeBlockProps) {
  const { t } = useTranslation();
  const [expanded, setExpanded] = useState(defaultExpanded);
  const [copied, setCopied] = useState(false);

  const lines = useMemo<ContextLine[]>(() => {
    const parsed = parseCodeContext(codeContext);
    if (parsed) return parsed;
    if (!codeSnippet) return [];
    const start = lineStart && lineStart > 0 ? lineStart : 1;
    return codeSnippet.split(/\r?\n/).map((text, index) => ({
      line: start + index,
      text,
      highlighted: true,
    }));
  }, [codeContext, codeSnippet, lineStart]);

  if (lines.length === 0) return null;

  const location = formatLocation(filePath, lineStart, lineEnd);
  const normalizedGrounding = groundingStatus?.toLowerCase();
  const groundingBadge =
    normalizedGrounding === "grounded"
      ? {
          label: t(`${namespace}:diskAnchored`, { defaultValue: "Disk Anchored" }),
          textClass: "text-emerald-700 dark:text-emerald-300",
          dotClass: "bg-emerald-500",
        }
      : normalizedGrounding === "reanchored"
        ? {
            label: t(`${namespace}:reanchored`, { defaultValue: "Re-anchored" }),
            textClass: "text-amber-700 dark:text-amber-300",
            dotClass: "bg-amber-500",
          }
        : normalizedGrounding === "ungrounded"
          ? {
              label: t(`${namespace}:needsVerification`, { defaultValue: "Needs Verification" }),
              textClass: "text-slate-600 dark:text-slate-300",
              dotClass: "bg-slate-400",
            }
          : null;

  async function handleCopy() {
    const text = lines.map(item => item.text).join("\n");
    try {
      await navigator.clipboard.writeText(text);
      setCopied(true);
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
          className="flex min-w-0 items-center gap-1.5 text-left font-mono text-xs text-foreground hover:text-primary"
        >
          {expanded ? <ChevronDown className="size-3.5 shrink-0" /> : <ChevronRight className="size-3.5 shrink-0" />}
          <FileCode2 className="size-3.5 shrink-0 text-primary" />
          <span className="break-all">{location || "snippet"}</span>
        </button>
        <div className="flex items-center gap-2">
          {groundingBadge && (
            <span className={cn("inline-flex items-center gap-1.5 text-[11px] font-medium", groundingBadge.textClass)}>
              <span aria-hidden="true" className={cn("h-1.5 w-1.5 rounded-full", groundingBadge.dotClass)} />
              {groundingBadge.label}
            </span>
          )}
          <Button type="button" size="sm" variant="ghost" className="h-6 gap-1 px-2 text-xs" onClick={() => void handleCopy()}>
            {copied ? <Check className="size-3 text-emerald-600 dark:text-emerald-400" /> : <Copy className="size-3" />}
            {copied ? t("common:copied", { defaultValue: "Copied" }) : t("common:copy", { defaultValue: "Copy" })}
          </Button>
        </div>
      </div>
      {expanded && (
        <pre className="custom-scrollbar max-h-80 overflow-auto bg-surface-sunken py-2 font-mono text-xs leading-6" tabIndex={0}>
          <code>
            {lines.map(entry => (
              <span
                key={entry.line}
                className={cn(
                  "flex min-w-max border-l-2 pr-4",
                  entry.highlighted
                    ? "border-rose-500 bg-rose-500/15 text-foreground"
                    : "border-transparent text-foreground/85",
                )}
              >
                <span
                  aria-hidden="true"
                  className={cn(
                    "mr-3 inline-block w-12 shrink-0 select-none border-r border-border pr-2 text-right tabular-nums",
                    entry.highlighted ? "font-semibold text-rose-700 dark:text-rose-300" : "text-muted-foreground",
                  )}
                >
                  {entry.line}
                </span>
                <span className="whitespace-pre">{entry.text}</span>
              </span>
            ))}
          </code>
        </pre>
      )}
    </div>
  );
}
