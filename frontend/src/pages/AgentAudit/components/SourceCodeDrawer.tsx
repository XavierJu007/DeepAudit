import { useEffect, useMemo, useRef, useState, type RefObject } from "react";
import { useTranslation } from "react-i18next";
import {
  AlertCircle,
  Check,
  ChevronLeft,
  ChevronRight,
  Columns2,
  Copy,
  FileCode2,
  Loader2,
  MessageSquarePlus,
  ShieldAlert,
  Square,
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
import { CodeSyntaxLine, resolveCodeLanguage } from "./CodeSyntaxLine";
import { Severity } from "./WorkbenchUI";

export interface TaintStepLocation {
  file: string;
  line: number;
  symbol?: string;
  role: "source" | "propagator" | "guard" | "sink" | string;
  access_path?: string | null;
  dispatch_kind?: string | null;
  snippet?: string | null;
}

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
  taintSteps?: TaintStepLocation[];
  activeStepIndex?: number;
  onActiveStepChange?: (index: number) => void;
}

const CONTEXT_BEFORE = 25;
const CONTEXT_AFTER = 35;
const DEFAULT_WINDOW_LINES = 200;

interface RoleStyle {
  border: string;
  rowBg: string;
  lineNo: string;
  pill: string;
  dot: string;
}

const ROLE_STYLES: Record<string, RoleStyle> = {
  source: {
    border: "border-severity-low",
    rowBg: "bg-severity-low/12",
    lineNo: "text-severity-low",
    pill: "border-severity-low/40 bg-severity-low/10 text-severity-low",
    dot: "bg-severity-low",
  },
  propagator: {
    border: "border-severity-medium",
    rowBg: "bg-severity-medium/12",
    lineNo: "text-severity-medium",
    pill: "border-severity-medium/40 bg-severity-medium/10 text-severity-medium",
    dot: "bg-severity-medium",
  },
  guard: {
    border: "border-diff-add",
    rowBg: "bg-diff-add/12",
    lineNo: "text-diff-add",
    pill: "border-diff-add/40 bg-diff-add/10 text-diff-add",
    dot: "bg-diff-add",
  },
  sink: {
    border: "border-severity-critical",
    rowBg: "bg-severity-critical/12",
    lineNo: "text-severity-critical",
    pill: "border-severity-critical/40 bg-severity-critical/10 text-severity-critical",
    dot: "bg-severity-critical",
  },
};

const DEFAULT_ROLE_STYLE: RoleStyle = {
  border: "border-primary",
  rowBg: "bg-primary/12",
  lineNo: "text-primary",
  pill: "border-primary/40 bg-primary/10 text-primary",
  dot: "bg-primary",
};

function getRoleStyle(role?: string | null): RoleStyle {
  if (!role) return DEFAULT_ROLE_STYLE;
  return ROLE_STYLES[role.toLowerCase()] ?? DEFAULT_ROLE_STYLE;
}

function clampStepIndex(index: number, count: number): number {
  if (count <= 0) return 0;
  return Math.min(Math.max(index, 0), count - 1);
}

function basename(filePath: string): string {
  const parts = filePath.split("/");
  return parts[parts.length - 1] || filePath;
}

function computeLineWindow(lineStart?: number, lineEnd?: number): { start: number; end: number } {
  if (lineStart != null && lineStart > 0) {
    const start = Math.max(1, lineStart - CONTEXT_BEFORE);
    const anchorEnd = lineEnd != null && lineEnd >= lineStart ? lineEnd : lineStart;
    const end = Math.max(anchorEnd + CONTEXT_AFTER, start + 120);
    return { start, end };
  }
  return { start: 1, end: DEFAULT_WINDOW_LINES };
}

interface SourceCodePaneProps {
  label?: string;
  filePath: string;
  role?: string | null;
  data: SourceFileResponse | null;
  loading: boolean;
  error: string | null;
  highlightedLines: Set<number>;
  firstHighlightNo: number | null;
  lineRoleMap?: Map<number, string>;
  firstHighlightedRef?: RefObject<HTMLDivElement | null>;
  loadingText: string;
  emptyText: string;
}

function SourceCodePane({
  label,
  filePath,
  role,
  data,
  loading,
  error,
  highlightedLines,
  firstHighlightNo,
  lineRoleMap,
  firstHighlightedRef,
  loadingText,
  emptyText,
}: SourceCodePaneProps) {
  const resolvedLang = resolveCodeLanguage(data?.language, data?.file_path || filePath);
  const activeRoleStyle = getRoleStyle(role);

  return (
    <div className="flex min-h-0 min-w-0 flex-1 flex-col">
      {label && (
        <div className="flex shrink-0 items-center justify-between gap-2 border-b border-border/50 bg-background/50 px-3 py-1.5 text-[11px]">
          <div className="flex min-w-0 items-center gap-1.5">
            <span aria-hidden="true" className={cn("size-1.5 shrink-0 rounded-full", activeRoleStyle.dot)} />
            <span className="shrink-0 font-medium text-muted-foreground">{label}</span>
            <span className="truncate font-mono text-foreground" title={data?.file_path || filePath}>
              {data?.file_path || filePath}
            </span>
          </div>
          {data?.language && (
            <span className="shrink-0 font-mono lowercase text-muted-foreground">{data.language}</span>
          )}
        </div>
      )}
      <div className="custom-scrollbar min-h-0 flex-1 overflow-auto bg-surface-sunken">
        {loading ? (
          <div role="status" className="flex items-center gap-2 px-4 py-8 text-xs text-muted-foreground">
            <Loader2 className="size-4 motion-safe:animate-spin text-primary" />
            <span>{loadingText}</span>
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
          <p className="px-4 py-8 text-center text-xs text-muted-foreground">{emptyText}</p>
        ) : (
          <div className="py-2 font-mono text-xs leading-6" tabIndex={0}>
            {data.lines.map((entry) => {
              const isHighlighted = highlightedLines.has(entry.line_no);
              const isFirstHighlight = entry.line_no === firstHighlightNo;
              const hopRole = lineRoleMap?.get(entry.line_no);
              const rowStyle = isHighlighted
                ? getRoleStyle(hopRole ?? role)
                : hopRole
                  ? getRoleStyle(hopRole)
                  : null;
              return (
                <div
                  key={entry.line_no}
                  ref={isFirstHighlight ? firstHighlightedRef : undefined}
                  data-line={entry.line_no}
                  data-highlighted={isHighlighted ? "true" : "false"}
                  data-hop-role={hopRole ?? undefined}
                  className={cn(
                    "flex min-w-max border-l-2 pr-4 transition-colors",
                    isHighlighted
                      ? cn(rowStyle?.border, rowStyle?.rowBg, "text-foreground")
                      : hopRole
                        ? cn(rowStyle?.border, "bg-surface-hover/25 text-foreground/90 hover:bg-surface-hover/40")
                        : "border-transparent text-foreground/85 hover:bg-surface-hover/40",
                  )}
                >
                  <span
                    aria-hidden="true"
                    className={cn(
                      "mr-3 inline-block w-14 shrink-0 select-none border-r border-border/60 pr-2.5 text-right tabular-nums",
                      isHighlighted
                        ? cn("font-semibold", rowStyle?.lineNo)
                        : hopRole
                          ? cn("font-medium", rowStyle?.lineNo)
                          : "text-muted-foreground",
                    )}
                  >
                    {entry.line_no}
                  </span>
                  <CodeSyntaxLine text={entry.text} language={resolvedLang} />
                </div>
              );
            })}
          </div>
        )}
      </div>
    </div>
  );
}

export function SourceCodeDrawer({
  taskId,
  target,
  onClose,
  onAskCopilot,
  onSelectFinding,
  taintSteps,
  activeStepIndex,
  onActiveStepChange,
}: SourceCodeDrawerProps) {
  const { t: translate } = useTranslation();
  const [data, setData] = useState<SourceFileResponse | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [peerData, setPeerData] = useState<SourceFileResponse | null>(null);
  const [peerLoading, setPeerLoading] = useState(false);
  const [peerError, setPeerError] = useState<string | null>(null);
  const [copied, setCopied] = useState(false);
  const [internalStepIndex, setInternalStepIndex] = useState(0);
  const [splitCompare, setSplitCompare] = useState(false);
  const firstHighlightedRef = useRef<HTMLDivElement | null>(null);

  const steps = taintSteps ?? [];
  const hasSteps = steps.length > 0;
  const isControlledStep = activeStepIndex !== undefined;
  const resolvedStepIndex = hasSteps
    ? clampStepIndex(isControlledStep ? activeStepIndex : internalStepIndex, steps.length)
    : 0;
  const activeStep = hasSteps ? steps[resolvedStepIndex] : null;

  // Keep uncontrolled step index within bounds if the steps list shrinks.
  useEffect(() => {
    if (!isControlledStep && hasSteps && internalStepIndex >= steps.length) {
      setInternalStepIndex(0);
    }
  }, [isControlledStep, hasSteps, internalStepIndex, steps.length]);

  const distinctFiles = useMemo(() => {
    const seen = new Set<string>();
    for (const step of steps) {
      if (step.file) seen.add(step.file);
    }
    return Array.from(seen);
  }, [steps]);

  const canSplitCompare = steps.length >= 2 && distinctFiles.length >= 2;

  useEffect(() => {
    if (!canSplitCompare && splitCompare) {
      setSplitCompare(false);
    }
  }, [canSplitCompare, splitCompare]);

  const filePath = activeStep?.file || target?.filePath || "";
  const lineStart = activeStep?.file ? activeStep.line : target?.lineStart;
  const lineEnd = activeStep?.file ? activeStep.line : target?.lineEnd;
  const open = Boolean(target && target.filePath && filePath);

  // Pair Source/Caller with Sink/Callee (or current hop when inspecting another file).
  const splitPair = useMemo(() => {
    if (!canSplitCompare) return null;
    const sourceStep = steps.find((s) => s.role.toLowerCase() === "source" && s.file) ?? steps[0];
    const sinkStep =
      [...steps].reverse().find((s) => s.role.toLowerCase() === "sink" && s.file && s.file !== sourceStep.file) ??
      [...steps].reverse().find((s) => s.file && s.file !== sourceStep.file) ??
      null;
    if (!sourceStep || !sinkStep) return null;
    const rightStep =
      activeStep && activeStep.file && activeStep.file !== sourceStep.file ? activeStep : sinkStep;
    const activeIsLeft = Boolean(activeStep && activeStep.file === sourceStep.file);
    return {
      leftStep: sourceStep,
      rightStep,
      peerStep: activeIsLeft ? rightStep : sourceStep,
      activeIsLeft,
    };
  }, [canSplitCompare, steps, activeStep]);

  const isSplitActive = splitCompare && splitPair !== null;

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

  const peerFilePath = isSplitActive ? splitPair.peerStep.file : "";
  const peerLine = isSplitActive ? splitPair.peerStep.line : undefined;

  useEffect(() => {
    if (!open || !isSplitActive || !peerFilePath) {
      setPeerData(null);
      setPeerError(null);
      setPeerLoading(false);
      return;
    }

    const controller = new AbortController();
    const { start, end } = computeLineWindow(peerLine, peerLine);
    setPeerLoading(true);
    setPeerError(null);

    fetchTaskSourceFile(taskId, peerFilePath, start, end, controller.signal)
      .then((res) => {
        if (controller.signal.aborted) return;
        setPeerData(res);
      })
      .catch((err: unknown) => {
        if (controller.signal.aborted) return;
        const message =
          err instanceof Error && err.message.trim()
            ? err.message
            : translate("agent:sourceDrawerLoadFailed", { defaultValue: "加载源码失败" });
        setPeerError(message);
        setPeerData(null);
      })
      .finally(() => {
        if (!controller.signal.aborted) {
          setPeerLoading(false);
        }
      });

    return () => controller.abort();
  }, [open, isSplitActive, taskId, peerFilePath, peerLine, translate]);

  const lineRoleMapByFile = useMemo(() => {
    const map = new Map<string, Map<number, string>>();
    for (const step of steps) {
      if (!step.file || !step.line) continue;
      let fileMap = map.get(step.file);
      if (!fileMap) {
        fileMap = new Map<number, string>();
        map.set(step.file, fileMap);
      }
      fileMap.set(step.line, step.role);
    }
    return map;
  }, [steps]);

  const highlightedLines = useMemo<Set<number>>(() => {
    const set = new Set<number>();
    if (!hasSteps && data?.lines) {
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
  }, [hasSteps, data?.lines, lineStart, lineEnd]);

  const peerHighlightedLines = useMemo<Set<number>>(() => {
    const set = new Set<number>();
    if (peerLine != null && peerLine > 0) {
      set.add(peerLine);
    }
    return set;
  }, [peerLine]);

  const firstHighlightNo = useMemo(() => {
    if (!data?.lines?.length) return null;
    const found = data.lines.find((line) => highlightedLines.has(line.line_no));
    return found?.line_no ?? null;
  }, [data?.lines, highlightedLines]);

  const peerFirstHighlightNo = useMemo(() => {
    if (!peerData?.lines?.length) return null;
    const found = peerData.lines.find((line) => peerHighlightedLines.has(line.line_no));
    return found?.line_no ?? null;
  }, [peerData?.lines, peerHighlightedLines]);

  useEffect(() => {
    if (firstHighlightNo != null) {
      firstHighlightedRef.current?.scrollIntoView?.({ block: "center" });
    }
  }, [firstHighlightNo, data?.file_path, resolvedStepIndex]);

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
  const activeRoleLabel = formatRoleLabel(activeStep?.role, translate);
  const activeDispatchLabel = formatDispatchKindLabel(activeStep?.dispatch_kind, translate);
  const loadingText = translate("agent:sourceDrawerLoading", { defaultValue: "正在加载源码…" });
  const emptyText = translate("agent:sourceDrawerEmpty", { defaultValue: "该范围无源码内容" });

  function selectStep(nextIndex: number) {
    if (!hasSteps) return;
    const clamped = clampStepIndex(nextIndex, steps.length);
    if (!isControlledStep) {
      setInternalStepIndex(clamped);
    }
    onActiveStepChange?.(clamped);
  }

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

  function paneLabel(step: TaintStepLocation, side: "left" | "right"): string {
    const roleLower = step.role.toLowerCase();
    if (side === "left" || roleLower === "source") {
      return translate("agent:sourceDrawerPaneSource", { defaultValue: "源头 / 调用方" });
    }
    if (roleLower === "sink") {
      return translate("agent:sourceDrawerPaneSink", { defaultValue: "汇点 / 被调方" });
    }
    return translate("agent:sourceDrawerPaneCurrent", { defaultValue: "当前跳转" });
  }

  const activeLineRoleMap = lineRoleMapByFile.get(filePath);
  const peerLineRoleMap = peerFilePath ? lineRoleMapByFile.get(peerFilePath) : undefined;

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
        className={cn(
          "relative z-10 flex h-full w-full flex-col border-l border-border bg-card text-foreground shadow-xl transition-[max-width] duration-150",
          isSplitActive ? "max-w-5xl xl:max-w-6xl" : "max-w-2xl",
        )}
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
          {canSplitCompare && (
            <Button
              type="button"
              size="sm"
              variant="outline"
              aria-pressed={isSplitActive}
              onClick={() => setSplitCompare((prev) => !prev)}
              className={cn(
                "h-7 gap-1.5 border-border/70 bg-transparent px-2.5 text-xs font-medium shadow-none hover:bg-surface-hover",
                isSplitActive ? "border-primary/50 bg-primary/10 text-primary" : "text-foreground",
              )}
            >
              {isSplitActive ? <Square className="size-3.5" /> : <Columns2 className="size-3.5" />}
              <span>
                {isSplitActive
                  ? translate("agent:sourceDrawerSingleView", { defaultValue: "单栏视图" })
                  : translate("agent:sourceDrawerSplitCompare", { defaultValue: "双栏对比" })}
              </span>
            </Button>
          )}
        </div>

        {/* Taint-Hop Stepper Bar */}
        {hasSteps && activeStep && (
          <div
            role="region"
            aria-label={translate("agent:sourceDrawerTaintStepperLabel", { defaultValue: "污点路径步进" })}
            className="shrink-0 space-y-2 border-b border-border/60 bg-surface-raised/60 px-4 py-2.5"
          >
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex min-w-0 flex-wrap items-center gap-1.5 text-[11px]">
                <span className="font-mono font-semibold tabular-nums text-foreground">
                  {translate("agent:sourceDrawerStepProgress", {
                    current: resolvedStepIndex + 1,
                    total: steps.length,
                    defaultValue: "步骤 {{current}}/{{total}}",
                  })}
                </span>
                <span
                  className={cn(
                    "inline-flex items-center gap-1 rounded-sm border px-1.5 py-0.5 text-[11px] font-medium",
                    getRoleStyle(activeStep.role).pill,
                  )}
                >
                  <span
                    aria-hidden="true"
                    className={cn("size-1.5 rounded-full", getRoleStyle(activeStep.role).dot)}
                  />
                  {activeRoleLabel}
                </span>
                {activeDispatchLabel && (
                  <span className="inline-flex items-center rounded-sm border border-brand-secondary/40 bg-brand-secondary/10 px-1.5 py-0.5 font-mono text-[10px] font-medium text-brand-secondary">
                    {activeDispatchLabel}
                  </span>
                )}
                {activeStep.access_path && (
                  <span
                    title={`${translate("agent:sourceDrawerAccessPath", { defaultValue: "访问路径" })}: ${activeStep.access_path}`}
                    className="max-w-xs truncate rounded-sm border border-border/70 bg-surface-sunken px-1.5 py-0.5 font-mono text-[10px] text-foreground/90"
                  >
                    {activeStep.access_path}
                  </span>
                )}
                {activeStep.symbol && (
                  <span className="max-w-[12rem] truncate font-mono text-[11px] text-muted-foreground" title={activeStep.symbol}>
                    {activeStep.symbol}
                  </span>
                )}
              </div>
              <div className="flex shrink-0 items-center gap-1">
                <Button
                  type="button"
                  size="sm"
                  variant="outline"
                  disabled={resolvedStepIndex <= 0}
                  onClick={() => selectStep(resolvedStepIndex - 1)}
                  className="h-6 gap-0.5 border-border/70 bg-transparent px-2 text-[11px] shadow-none hover:bg-surface-hover"
                >
                  <ChevronLeft className="size-3" />
                  <span>{translate("agent:sourceDrawerPrevStep", { defaultValue: "上一步" })}</span>
                </Button>
                <Button
                  type="button"
                  size="sm"
                  variant="outline"
                  disabled={resolvedStepIndex >= steps.length - 1}
                  onClick={() => selectStep(resolvedStepIndex + 1)}
                  className="h-6 gap-0.5 border-border/70 bg-transparent px-2 text-[11px] shadow-none hover:bg-surface-hover"
                >
                  <span>{translate("agent:sourceDrawerNextStep", { defaultValue: "下一步" })}</span>
                  <ChevronRight className="size-3" />
                </Button>
              </div>
            </div>

            <div className="custom-scrollbar flex items-center gap-1.5 overflow-x-auto pb-0.5">
              {steps.map((step, index) => {
                const isActive = index === resolvedStepIndex;
                const chipRole = getRoleStyle(step.role);
                const chipLocation = `${basename(step.file)}:${step.line}`;
                return (
                  <button
                    key={`${step.file}:${step.line}:${index}`}
                    type="button"
                    aria-current={isActive ? "step" : undefined}
                    aria-label={translate("agent:sourceDrawerGoToStep", {
                      index: index + 1,
                      location: chipLocation,
                      defaultValue: "跳转到步骤 {{index}}：{{location}}",
                    })}
                    onClick={() => selectStep(index)}
                    className={cn(
                      "inline-flex shrink-0 items-center gap-1.5 rounded-sm border px-2 py-0.5 font-mono text-[11px] transition-colors",
                      isActive
                        ? cn(chipRole.pill, "font-semibold")
                        : "border-border/60 bg-background/50 text-muted-foreground hover:bg-surface-hover hover:text-foreground",
                    )}
                  >
                    <span aria-hidden="true" className={cn("size-1.5 rounded-full", chipRole.dot)} />
                    <span className="tabular-nums">{index + 1}</span>
                    <span className="max-w-[11rem] truncate">{step.symbol || chipLocation}</span>
                  </button>
                );
              })}
            </div>
          </div>
        )}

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

        {/* Source body (single or split dual-file compare) */}
        {isSplitActive && splitPair ? (
          <div className="grid min-h-0 flex-1 grid-cols-1 divide-y divide-border/60 md:grid-cols-2 md:divide-x md:divide-y-0">
            <SourceCodePane
              label={paneLabel(splitPair.leftStep, "left")}
              filePath={splitPair.activeIsLeft ? filePath : splitPair.leftStep.file}
              role={splitPair.leftStep.role}
              data={splitPair.activeIsLeft ? data : peerData}
              loading={splitPair.activeIsLeft ? loading : peerLoading}
              error={splitPair.activeIsLeft ? error : peerError}
              highlightedLines={splitPair.activeIsLeft ? highlightedLines : peerHighlightedLines}
              firstHighlightNo={splitPair.activeIsLeft ? firstHighlightNo : peerFirstHighlightNo}
              lineRoleMap={splitPair.activeIsLeft ? activeLineRoleMap : peerLineRoleMap}
              firstHighlightedRef={splitPair.activeIsLeft ? firstHighlightedRef : undefined}
              loadingText={loadingText}
              emptyText={emptyText}
            />
            <SourceCodePane
              label={paneLabel(splitPair.rightStep, "right")}
              filePath={splitPair.activeIsLeft ? splitPair.rightStep.file : filePath}
              role={splitPair.rightStep.role}
              data={splitPair.activeIsLeft ? peerData : data}
              loading={splitPair.activeIsLeft ? peerLoading : loading}
              error={splitPair.activeIsLeft ? peerError : error}
              highlightedLines={splitPair.activeIsLeft ? peerHighlightedLines : highlightedLines}
              firstHighlightNo={splitPair.activeIsLeft ? peerFirstHighlightNo : firstHighlightNo}
              lineRoleMap={splitPair.activeIsLeft ? peerLineRoleMap : activeLineRoleMap}
              firstHighlightedRef={splitPair.activeIsLeft ? undefined : firstHighlightedRef}
              loadingText={loadingText}
              emptyText={emptyText}
            />
          </div>
        ) : (
          <SourceCodePane
            filePath={filePath}
            role={activeStep?.role}
            data={data}
            loading={loading}
            error={error}
            highlightedLines={highlightedLines}
            firstHighlightNo={firstHighlightNo}
            lineRoleMap={activeLineRoleMap}
            firstHighlightedRef={firstHighlightedRef}
            loadingText={loadingText}
            emptyText={emptyText}
          />
        )}
      </aside>
    </div>
  );
}

function formatRoleLabel(
  role: string | undefined,
  translate: ReturnType<typeof useTranslation>["t"],
): string {
  switch ((role ?? "").toLowerCase()) {
    case "source":
      return translate("agent:sourceDrawerRoleSource", { defaultValue: "源头" });
    case "propagator":
      return translate("agent:sourceDrawerRolePropagator", { defaultValue: "传播" });
    case "guard":
      return translate("agent:sourceDrawerRoleGuard", { defaultValue: "防御" });
    case "sink":
      return translate("agent:sourceDrawerRoleSink", { defaultValue: "汇点" });
    default:
      return role || "";
  }
}

function formatDispatchKindLabel(
  dispatchKind: string | null | undefined,
  translate: ReturnType<typeof useTranslation>["t"],
): string | null {
  if (!dispatchKind) return null;
  switch (dispatchKind.toLowerCase()) {
    case "virtual_dispatch":
      return translate("agent:sourceDrawerDispatchVirtual", { defaultValue: "虚分派" });
    case "di_injection":
      return translate("agent:sourceDrawerDispatchDi", { defaultValue: "依赖注入" });
    case "closure_capture":
      return translate("agent:sourceDrawerDispatchClosure", { defaultValue: "闭包捕获" });
    default:
      return dispatchKind;
  }
}
