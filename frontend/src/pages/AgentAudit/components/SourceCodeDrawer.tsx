import { useEffect, useMemo, useRef, useState } from "react";
import { useTranslation } from "react-i18next";
import {
  AlertCircle,
  Check,
  Copy,
  FileCode2,
  Loader2,
  MessageSquarePlus,
  ShieldAlert,
  X,
} from "lucide-react";
import { toast } from "sonner";
import { Button } from "@/components/ui/button";
import {
  fetchTaskSourceFile,
  type SourceFileLine,
  type SourceFileResponse,
  type SourceLocationTarget,
} from "@/shared/api/interactiveWorkbench";
import { cn } from "@/shared/utils/utils";
import { locationLabel } from "../workbench";
import { Severity } from "./WorkbenchUI";

export interface SourceCodeCopilotContext {
  filePath: string;
  lineStart?: number;
  lineEnd?: number;
  snippet?: string;
}

export interface SourceCodeDrawerProps {
  taskId: string;
  target: SourceLocationTarget | null;
  onClose: () => void;
  onAskCopilot?: (context: SourceCodeCopilotContext) => void;
  onSelectFinding?: (findingId: string) => void;
}

const CONTEXT_BEFORE = 25;
const CONTEXT_AFTER = 35;
const DEFAULT_WINDOW_LINES = 200;

function computeLineWindow(lineStart?: number, lineEnd?: number): { start: number; end: number } {
  if (lineStart != null && lineStart > 0) {
    const start = Math.max(1, lineStart - CONTEXT_BEFORE);
    const anchorEnd = lineEnd != null && lineEnd >= lineStart ? lineEnd : lineStart;
    const end = Math.max(anchorEnd + CONTEXT_AFTER, start + 120);
    return { start, end };
  }
  return { start: 1, end: DEFAULT_WINDOW_LINES };
}

export function SourceCodeDrawer({
  taskId,
  target,
  onClose,
  onAskCopilot,
  onSelectFinding,
}: SourceCodeDrawerProps) {
  const { t: translate } = useTranslation();
  const [data, setData] = useState<SourceFileResponse | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [copied, setCopied] = useState(false);
  const firstHighlightedRef = useRef<HTMLDivElement | null>(null);

  const filePath = target?.filePath ?? "";
  const lineStart = target?.lineStart;
  const lineEnd = target?.lineEnd;
  const open = Boolean(target && filePath);

  useEffect(() => {
    if (!open) return;
    function onKeyDown(event: KeyboardEvent) {
      if (event.key === "Escape") {
        event.preventDefault();
        onClose();
      }
    }
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [open, onClose]);

  useEffect(() => {
    if (!open) {
      setData(null);
      setError(null);
      setLoading(false);
      return;
    }

    const controller = new AbortController();
    const { start, end } = computeLineWindow(lineStart, lineEnd);
    setLoading(true);
    setError(null);
    setCopied(false);

    fetchTaskSourceFile(taskId, filePath, start, end, controller.signal)
      .then((res) => {
        if (controller.signal.aborted) return;
        setData(res);
      })
      .catch((err: unknown) => {
        if (controller.signal.aborted) return;
        const message =
          err instanceof Error && err.message.trim()
            ? err.message
            : translate("agent:sourceDrawerLoadFailed", { defaultValue: "加载源码失败" });
        setError(message);
        setData(null);
      })
      .finally(() => {
        if (!controller.signal.aborted) {
          setLoading(false);
        }
      });

    return () => controller.abort();
  }, [open, taskId, filePath, lineStart, lineEnd, translate]);

  const highlightedLines = useMemo<Set<number>>(() => {
    const set = new Set<number>();
    if (data?.lines) {
      for (const line of data.lines) {
        if (line.highlighted) set.add(line.line_no);
      }
    }
    if (lineStart != null && lineStart > 0) {
      const end = lineEnd != null && lineEnd >= lineStart ? lineEnd : lineStart;
      for (let ln = lineStart; ln <= end; ln += 1) {
        set.add(ln);
      }
    }
    return set;
  }, [data?.lines, lineStart, lineEnd]);

  const firstHighlightNo = useMemo(() => {
    if (!data?.lines?.length) return null;
    const found = data.lines.find((line) => highlightedLines.has(line.line_no));
    return found?.line_no ?? null;
  }, [data?.lines, highlightedLines]);

  useEffect(() => {
    if (firstHighlightNo != null) {
      firstHighlightedRef.current?.scrollIntoView?.({ block: "center" });
    }
  }, [firstHighlightNo, data?.file_path]);

  const snippetToExtract = useMemo(() => {
    const lines: SourceFileLine[] = data?.lines ?? [];
    if (lines.length === 0) return "";
    const selected = lines.filter((line) => highlightedLines.has(line.line_no));
    const source = selected.length > 0 ? selected : lines;
    return source.map((line) => line.text).join("\n");
  }, [data?.lines, highlightedLines]);

  if (!open) return null;

  const displayPath = data?.file_path || filePath;
  const headerLocation = locationLabel(displayPath, lineStart ?? null, lineEnd ?? null) || displayPath;

  async function handleCopySnippet() {
    if (!snippetToExtract) return;
    try {
      await navigator.clipboard.writeText(snippetToExtract);
      setCopied(true);
      setTimeout(() => setCopied(false), 1600);
    } catch {
      toast.error(translate("agent:copyFailed", { defaultValue: "复制失败" }));
    }
  }

  function handleAskCopilot() {
    if (!onAskCopilot) return;
    onAskCopilot({
      filePath: displayPath,
      lineStart,
      lineEnd: lineEnd ?? lineStart,
      snippet: snippetToExtract || undefined,
    });
  }

  return (
    <div className="fixed inset-0 z-50 flex justify-end">
      <div
        aria-hidden="true"
        onClick={onClose}
        className="fixed inset-0 bg-background/50 backdrop-blur-[1px]"
      />
      <aside
        role="dialog"
        aria-modal="true"
        aria-label={translate("agent:sourceDrawerTitle", { defaultValue: "源码预览" })}
        className="relative z-10 flex h-full w-full max-w-2xl flex-col border-l border-border bg-card text-foreground shadow-xl"
      >
        {/* Header */}
        <div className="flex shrink-0 items-start justify-between gap-3 border-b border-border/60 px-4 py-3">
          <div className="min-w-0 flex-1 space-y-1">
            <div className="flex items-center gap-1.5 text-[11px] font-medium uppercase tracking-wider text-muted-foreground">
              <FileCode2 className="size-3.5 shrink-0 text-primary" />
              <span>{translate("agent:sourceDrawerTitle", { defaultValue: "源码预览" })}</span>
              {data?.language && (
                <>
                  <span aria-hidden="true" className="text-border-strong">·</span>
                  <span className="font-mono lowercase text-foreground/80">{data.language}</span>
                </>
              )}
            </div>
            <h2
              className="break-all font-mono text-xs font-semibold text-foreground"
              title={headerLocation}
            >
              {headerLocation}
            </h2>
            {data && (
              <p className="font-mono text-[11px] tabular-nums text-muted-foreground">
                {translate("agent:sourceDrawerLinesRange", {
                  start: data.start_line,
                  end: data.end_line,
                  total: data.total_lines,
                  defaultValue: "第 {{start}}-{{end}} 行 / 共 {{total}} 行",
                })}
              </p>
            )}
          </div>
          <Button
            type="button"
            size="sm"
            variant="ghost"
            aria-label={translate("agent:sourceDrawerClose", { defaultValue: "关闭源码抽屉" })}
            onClick={onClose}
            className="size-7 shrink-0 p-0 text-muted-foreground hover:bg-surface-hover hover:text-foreground"
          >
            <X className="size-4" />
          </Button>
        </div>

        {/* Hairline action toolbar */}
        <div className="flex shrink-0 flex-wrap items-center justify-between gap-2 border-b border-border/50 bg-background/40 px-4 py-2">
          <div className="flex flex-wrap items-center gap-2">
            <Button
              type="button"
              size="sm"
              variant="outline"
              disabled={!snippetToExtract || loading}
              onClick={() => void handleCopySnippet()}
              className="h-7 gap-1.5 border-border/70 bg-transparent px-2.5 text-xs font-medium text-foreground shadow-none hover:bg-surface-hover"
            >
              {copied ? <Check className="size-3.5 text-success" /> : <Copy className="size-3.5 text-muted-foreground" />}
              <span>
                {copied
                  ? translate("agent:sourceDrawerCopied", { defaultValue: "已复制" })
                  : translate("agent:sourceDrawerCopySnippet", { defaultValue: "复制代码片段" })}
              </span>
            </Button>
            {onAskCopilot && (
              <Button
                type="button"
                size="sm"
                variant="outline"
                disabled={loading}
                onClick={handleAskCopilot}
                className="h-7 gap-1.5 border-primary/50 bg-primary/5 px-2.5 text-xs font-medium text-primary shadow-none hover:bg-primary/15"
              >
                <MessageSquarePlus className="size-3.5" />
                <span>
                  {translate("agent:sourceDrawerAskCopilot", {
                    defaultValue: "向 Copilot 追问这段代码",
                  })}
                </span>
              </Button>
            )}
          </div>
        </div>

        {/* Related findings bar (if any) */}
        {data && data.finding_refs.length > 0 && (
          <div className="shrink-0 border-b border-border/50 bg-surface-sunken/50 px-4 py-2">
            <div className="mb-1.5 flex items-center gap-1.5 text-[11px] font-medium text-muted-foreground">
              <ShieldAlert className="size-3.5 text-severity-high" />
              <span>
                {translate("agent:sourceDrawerRelatedFindings", {
                  count: data.finding_refs.length,
                  defaultValue: "关联漏洞 ({{count}})",
                })}
              </span>
            </div>
            <ul className="divide-y divide-border/40 text-xs">
              {data.finding_refs.map((ref) => {
                const range = locationLabel(null, ref.line_start, ref.line_end ?? null);
                return (
                  <li
                    key={ref.finding_id}
                    className="flex items-center justify-between gap-2 py-1"
                  >
                    <div className="flex min-w-0 items-center gap-2">
                      <Severity value={ref.severity} />
                      {onSelectFinding ? (
                        <button
                          type="button"
                          onClick={() => onSelectFinding(ref.finding_id)}
                          className="truncate text-left font-medium text-foreground underline-offset-2 hover:text-primary hover:underline"
                        >
                          {ref.title}
                        </button>
                      ) : (
                        <span className="truncate font-medium text-foreground">{ref.title}</span>
                      )}
                    </div>
                    {range && (
                      <span className="shrink-0 font-mono text-[11px] tabular-nums text-muted-foreground">
                        {range}
                      </span>
                    )}
                  </li>
                );
              })}
            </ul>
          </div>
        )}

        {/* Source body */}
        <div className="custom-scrollbar min-h-0 flex-1 overflow-auto bg-surface-sunken">
          {loading ? (
            <div
              role="status"
              className="flex items-center gap-2 px-4 py-8 text-xs text-muted-foreground"
            >
              <Loader2 className="size-4 motion-safe:animate-spin text-primary" />
              <span>{translate("agent:sourceDrawerLoading", { defaultValue: "正在加载源码…" })}</span>
            </div>
          ) : error ? (
            <div
              role="alert"
              className="m-4 flex items-start gap-2 border-l-2 border-destructive bg-destructive/5 px-3 py-2.5 text-xs text-destructive"
            >
              <AlertCircle className="mt-0.5 size-4 shrink-0" />
              <span className="break-words">{error}</span>
            </div>
          ) : !data || data.lines.length === 0 ? (
            <p className="px-4 py-8 text-center text-xs text-muted-foreground">
              {translate("agent:sourceDrawerEmpty", { defaultValue: "该范围无源码内容" })}
            </p>
          ) : (
            <div className="py-2 font-mono text-xs leading-6" tabIndex={0}>
              {data.lines.map((entry) => {
                const isHighlighted = highlightedLines.has(entry.line_no);
                const isFirstHighlight = entry.line_no === firstHighlightNo;
                return (
                  <div
                    key={entry.line_no}
                    ref={isFirstHighlight ? firstHighlightedRef : undefined}
                    data-line={entry.line_no}
                    data-highlighted={isHighlighted ? "true" : "false"}
                    className={cn(
                      "flex min-w-max border-l-2 pr-4 transition-colors",
                      isHighlighted
                        ? "border-primary bg-primary/12 text-foreground"
                        : "border-transparent text-foreground/85 hover:bg-surface-hover/40",
                    )}
                  >
                    <span
                      aria-hidden="true"
                      className={cn(
                        "mr-3 inline-block w-14 shrink-0 select-none border-r border-border/60 pr-2.5 text-right tabular-nums",
                        isHighlighted ? "font-semibold text-primary" : "text-muted-foreground",
                      )}
                    >
                      {entry.line_no}
                    </span>
                    <span className="whitespace-pre">{entry.text}</span>
                  </div>
                );
              })}
            </div>
          )}
        </div>
      </aside>
    </div>
  );
}
