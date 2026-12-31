import { useCallback, useEffect, useMemo, useRef, useState, type RefObject } from "react";

export interface UseVirtualListOptions {
  count: number;
  estimateSize: number;
  overscan?: number;
  fallbackCount?: number;
}

export interface VirtualListItem {
  index: number;
  start: number;
  size: number;
  end: number;
}

export interface UseVirtualListResult<T extends HTMLElement = HTMLDivElement> {
  containerRef: RefObject<T | null>;
  virtualItems: VirtualListItem[];
  totalSize: number;
  paddingTop: number;
  paddingBottom: number;
  scrollToIndex: (index: number, align?: "start" | "center" | "end" | "auto") => void;
}

/**
 * Zero-dependency fixed-estimate vertical virtual list hook.
 * Falls back cleanly to rendering [0, min(count, fallbackCount)) when
 * container clientHeight === 0 (e.g. jsdom / Vitest without layout geometry).
 */
export function useVirtualList<T extends HTMLElement = HTMLDivElement>({
  count,
  estimateSize,
  overscan = 6,
  fallbackCount = 50,
}: UseVirtualListOptions): UseVirtualListResult<T> {
  const containerRef = useRef<T>(null);
  const [scrollTop, setScrollTop] = useState(0);
  const [viewportHeight, setViewportHeight] = useState(0);

  const safeCount = Math.max(0, Math.floor(count));
  const safeEstimate = Math.max(1, Number.isFinite(estimateSize) ? estimateSize : 1);
  const safeOverscan = Math.max(0, Math.floor(overscan));
  const safeFallback = Math.max(0, Math.floor(fallbackCount));

  useEffect(() => {
    const el = containerRef.current;
    if (!el) {
      setViewportHeight(0);
      setScrollTop(0);
      return;
    }

    const syncMetrics = () => {
      setViewportHeight(el.clientHeight);
      setScrollTop(el.scrollTop);
    };

    const handleScroll = () => {
      setScrollTop(el.scrollTop);
    };

    syncMetrics();
    el.addEventListener("scroll", handleScroll, { passive: true });

    let observer: ResizeObserver | undefined;
    if (typeof ResizeObserver !== "undefined") {
      observer = new ResizeObserver(() => {
        setViewportHeight(el.clientHeight);
      });
      observer.observe(el);
    }

    return () => {
      el.removeEventListener("scroll", handleScroll);
      observer?.disconnect();
    };
  }, [safeCount]);

  const layout = useMemo(() => {
    const totalSize = safeCount * safeEstimate;
    if (safeCount === 0) {
      return {
        virtualItems: [] as VirtualListItem[],
        totalSize: 0,
        paddingTop: 0,
        paddingBottom: 0,
      };
    }

    if (viewportHeight <= 0) {
      const endExclusive = Math.min(safeCount, safeFallback);
      const virtualItems: VirtualListItem[] = [];
      for (let i = 0; i < endExclusive; i += 1) {
        const start = i * safeEstimate;
        virtualItems.push({ index: i, start, size: safeEstimate, end: start + safeEstimate });
      }
      return {
        virtualItems,
        totalSize,
        paddingTop: 0,
        paddingBottom: 0,
      };
    }

    const maxIndex = safeCount - 1;
    const rawStart = Math.floor(Math.max(0, scrollTop) / safeEstimate) - safeOverscan;
    const rawEnd =
      Math.ceil((Math.max(0, scrollTop) + viewportHeight) / safeEstimate) - 1 + safeOverscan;
    const startIndex = Math.min(maxIndex, Math.max(0, rawStart));
    const endIndex = Math.min(maxIndex, Math.max(startIndex, rawEnd));

    const virtualItems: VirtualListItem[] = [];
    for (let i = startIndex; i <= endIndex; i += 1) {
      const start = i * safeEstimate;
      virtualItems.push({ index: i, start, size: safeEstimate, end: start + safeEstimate });
    }

    return {
      virtualItems,
      totalSize,
      paddingTop: startIndex * safeEstimate,
      paddingBottom: Math.max(0, (safeCount - (endIndex + 1)) * safeEstimate),
    };
  }, [safeCount, safeEstimate, safeOverscan, safeFallback, scrollTop, viewportHeight]);

  const scrollToIndex = useCallback(
    (index: number, align: "start" | "center" | "end" | "auto" = "auto") => {
      const el = containerRef.current;
      if (!el || safeCount === 0) return;

      const clamped = Math.min(safeCount - 1, Math.max(0, Math.floor(index)));
      const itemTop = clamped * safeEstimate;
      const itemBottom = itemTop + safeEstimate;
      const currentHeight = el.clientHeight;
      let nextTop = el.scrollTop;

      if (align === "start") {
        nextTop = itemTop;
      } else if (align === "center") {
        nextTop = itemTop - Math.max(0, (currentHeight - safeEstimate) / 2);
      } else if (align === "end") {
        nextTop = itemBottom - currentHeight;
      } else {
        if (itemTop < el.scrollTop) {
          nextTop = itemTop;
        } else if (currentHeight > 0 && itemBottom > el.scrollTop + currentHeight) {
          nextTop = itemBottom - currentHeight;
        }
      }

      const maxScroll = Math.max(0, safeCount * safeEstimate - currentHeight);
      const boundedTop = currentHeight > 0 ? Math.min(maxScroll, Math.max(0, nextTop)) : Math.max(0, nextTop);
      el.scrollTop = boundedTop;
      setScrollTop(boundedTop);
    },
    [safeCount, safeEstimate],
  );

  return {
    containerRef,
    virtualItems: layout.virtualItems,
    totalSize: layout.totalSize,
    paddingTop: layout.paddingTop,
    paddingBottom: layout.paddingBottom,
    scrollToIndex,
  };
}
