import { useEffect, useMemo, useState } from "react";
import { useTranslation } from "react-i18next";
import {
  Check,
  Columns2,
  Copy,
  FileCode2,
  MessageSquarePlus,
  Square,
  X,
} from "lucide-react";
import { toast } from "sonner";
import { Button } from "@/components/ui/button";
import { cn } from "@/shared/utils/utils";
import { locationLabel } from "../workbench";
import { clampStepIndex, formatPaneLabel } from "./source-code-drawer/helpers";
import { RelatedFindingsBar } from "./source-code-drawer/RelatedFindingsBar";
import { SourceCodePane } from "./source-code-drawer/SourceCodePane";
import { TaintStepperBar } from "./source-code-drawer/TaintStepperBar";
import type {
  SourceCodeCopilotContext,
  SourceCodeDrawerProps,
  TaintStepLocation,
} from "./source-code-drawer/types";
import { useSourceCodeData } from "./source-code-drawer/useSourceCodeData";

export type { SourceCodeCopilotContext, SourceCodeDrawerProps, TaintStepLocation };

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
  const [copied, setCopied] = useState(false);
  const [internalStepIndex, setInternalStepIndex] = useState(0);
  const [splitCompare, setSplitCompare] = useState(false);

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
    if (open) {
      setCopied(false);
    }
  }, [open, taskId, filePath, lineStart, lineEnd]);

  const {
    data,
    loading,
    error,
    peerData,
    peerLoading,
    peerError,
    splitPair,
    isSplitActive,
    highlightedLines,
    peerHighlightedLines,
    firstHighlightNo,
    peerFirstHighlightNo,
    firstHighlightedRef,
    activeLineRoleMap,
    peerLineRoleMap,
    snippetToExtract,
  } = useSourceCodeData({
    open,
    taskId,
    filePath,
    lineStart,
    lineEnd,
    steps,
    hasSteps,
    activeStep,
    resolvedStepIndex,
    canSplitCompare,
    splitCompare,
    translate,
  });

  if (!open) return null;

  const displayPath = data?.file_path || filePath;
  const headerLocation = locationLabel(displayPath, lineStart ?? null, lineEnd ?? null) || displayPath;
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
          <TaintStepperBar
            steps={steps}
            activeStep={activeStep}
            resolvedStepIndex={resolvedStepIndex}
            onSelectStep={selectStep}
          />
        )}

        {/* Related findings bar (if any) */}
        {data && data.finding_refs.length > 0 && (
          <RelatedFindingsBar
            findingRefs={data.finding_refs}
            onSelectFinding={onSelectFinding}
          />
        )}

        {/* Source body (single or split dual-file compare) */}
        {isSplitActive && splitPair ? (
          <div className="grid min-h-0 flex-1 grid-cols-1 divide-y divide-border/60 md:grid-cols-2 md:divide-x md:divide-y-0">
            <SourceCodePane
              label={formatPaneLabel(splitPair.leftStep, "left", translate)}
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
              label={formatPaneLabel(splitPair.rightStep, "right", translate)}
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
