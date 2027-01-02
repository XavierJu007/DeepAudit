import { useEffect, useMemo, useRef, useState } from "react";
import type { useTranslation } from "react-i18next";
import {
  fetchTaskSourceFile,
  type SourceFileLine,
  type SourceFileResponse,
} from "@/shared/api/interactiveWorkbench";
import {
  buildLineRoleMapByFile,
  computeLineWindow,
  resolveSplitPair,
} from "./helpers";
import type { TaintStepLocation } from "./types";

type TranslateFn = ReturnType<typeof useTranslation>["t"];

interface SourceFileFetchState {
  data: SourceFileResponse | null;
  loading: boolean;
  error: string | null;
}

function useSourceFileFetch(
  enabled: boolean,
  taskId: string,
  filePath: string,
  lineStart: number | undefined,
  lineEnd: number | undefined,
  translate: TranslateFn,
): SourceFileFetchState {
  const [data, setData] = useState<SourceFileResponse | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (!enabled || !filePath) {
      setData(null);
      setError(null);
      setLoading(false);
      return;
    }

    const controller = new AbortController();
    const { start, end } = computeLineWindow(lineStart, lineEnd);
    setLoading(true);
    setError(null);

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
  }, [enabled, taskId, filePath, lineStart, lineEnd, translate]);

  return { data, loading, error };
}

interface UseSourceCodeDataOptions {
  open: boolean;
  taskId: string;
  filePath: string;
  lineStart: number | undefined;
  lineEnd: number | undefined;
  steps: TaintStepLocation[];
  hasSteps: boolean;
  activeStep: TaintStepLocation | null;
  resolvedStepIndex: number;
  canSplitCompare: boolean;
  splitCompare: boolean;
  translate: TranslateFn;
}

export function useSourceCodeData({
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
}: UseSourceCodeDataOptions) {
  const firstHighlightedRef = useRef<HTMLDivElement | null>(null);

  const splitPair = useMemo(
    () => resolveSplitPair(steps, activeStep, canSplitCompare),
    [canSplitCompare, steps, activeStep],
  );
  const isSplitActive = splitCompare && splitPair !== null;
  const peerFilePath = isSplitActive ? splitPair.peerStep.file : "";
  const peerLine = isSplitActive ? splitPair.peerStep.line : undefined;

  const primary = useSourceFileFetch(open, taskId, filePath, lineStart, lineEnd, translate);
  const peer = useSourceFileFetch(open && isSplitActive, taskId, peerFilePath, peerLine, peerLine, translate);

  const lineRoleMapByFile = useMemo(() => buildLineRoleMapByFile(steps), [steps]);

  const highlightedLines = useMemo<Set<number>>(() => {
    const set = new Set<number>();
    if (!hasSteps && primary.data?.lines) {
      for (const line of primary.data.lines) {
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
  }, [hasSteps, primary.data?.lines, lineStart, lineEnd]);

  const peerHighlightedLines = useMemo<Set<number>>(() => {
    const set = new Set<number>();
    if (peerLine != null && peerLine > 0) {
      set.add(peerLine);
    }
    return set;
  }, [peerLine]);

  const firstHighlightNo = useMemo(() => {
    if (!primary.data?.lines?.length) return null;
    const found = primary.data.lines.find((line) => highlightedLines.has(line.line_no));
    return found?.line_no ?? null;
  }, [primary.data?.lines, highlightedLines]);

  const peerFirstHighlightNo = useMemo(() => {
    if (!peer.data?.lines?.length) return null;
    const found = peer.data.lines.find((line) => peerHighlightedLines.has(line.line_no));
    return found?.line_no ?? null;
  }, [peer.data?.lines, peerHighlightedLines]);

  useEffect(() => {
    if (firstHighlightNo != null) {
      firstHighlightedRef.current?.scrollIntoView?.({ block: "center" });
    }
  }, [firstHighlightNo, primary.data?.file_path, resolvedStepIndex]);

  const snippetToExtract = useMemo(() => {
    const lines: SourceFileLine[] = primary.data?.lines ?? [];
    if (lines.length === 0) return "";
    const selected = lines.filter((line) => highlightedLines.has(line.line_no));
    const source = selected.length > 0 ? selected : lines;
    return source.map((line) => line.text).join("\n");
  }, [primary.data?.lines, highlightedLines]);

  return {
    data: primary.data,
    loading: primary.loading,
    error: primary.error,
    peerData: peer.data,
    peerLoading: peer.loading,
    peerError: peer.error,
    splitPair,
    isSplitActive,
    peerFilePath,
    highlightedLines,
    peerHighlightedLines,
    firstHighlightNo,
    peerFirstHighlightNo,
    firstHighlightedRef,
    activeLineRoleMap: lineRoleMapByFile.get(filePath),
    peerLineRoleMap: peerFilePath ? lineRoleMapByFile.get(peerFilePath) : undefined,
    snippetToExtract,
  };
}
