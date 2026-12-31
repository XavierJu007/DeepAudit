import { act, fireEvent, render, screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { useVirtualList } from "../useVirtualList";

function VirtualHarness({
  count,
  estimateSize = 50,
  overscan = 2,
  fallbackCount = 50,
}: {
  count: number;
  estimateSize?: number;
  overscan?: number;
  fallbackCount?: number;
}) {
  const { containerRef, virtualItems, totalSize, paddingTop, paddingBottom, scrollToIndex } =
    useVirtualList<HTMLDivElement>({
      count,
      estimateSize,
      overscan,
      fallbackCount,
    });

  return (
    <div>
      <button type="button" onClick={() => scrollToIndex(40, "start")}>
        jump-40
      </button>
      <div
        ref={containerRef}
        data-testid="viewport"
        data-total-size={totalSize}
        data-padding-top={paddingTop}
        data-padding-bottom={paddingBottom}
      >
        {virtualItems.map((item) => (
          <div key={item.index} data-testid={`row-${item.index}`}>
            row-{item.index}
          </div>
        ))}
      </div>
    </div>
  );
}

describe("useVirtualList", () => {
  it("falls back to [0, min(count, fallbackCount)) when clientHeight === 0 in jsdom", () => {
    render(<VirtualHarness count={120} fallbackCount={50} />);

    expect(screen.getByTestId("row-0")).toBeInTheDocument();
    expect(screen.getByTestId("row-49")).toBeInTheDocument();
    expect(screen.queryByTestId("row-50")).not.toBeInTheDocument();
    expect(screen.getByTestId("viewport")).toHaveAttribute("data-padding-top", "0");
    expect(screen.getByTestId("viewport")).toHaveAttribute("data-padding-bottom", "0");
    expect(screen.getByTestId("viewport")).toHaveAttribute("data-total-size", "6000");
  });

  it("virtualizes rows and updates padding when clientHeight > 0", () => {
    const origResizeObserver = globalThis.ResizeObserver;
    let triggerResize: (() => void) | undefined;
    class MockResizeObserver {
      constructor(cb: () => void) {
        triggerResize = cb;
      }
      observe() {}
      disconnect() {}
    }
    globalThis.ResizeObserver = MockResizeObserver as unknown as typeof ResizeObserver;

    try {
      render(<VirtualHarness count={100} estimateSize={50} overscan={2} />);
      const viewport = screen.getByTestId("viewport");
      Object.defineProperty(viewport, "clientHeight", { configurable: true, value: 200 });

      act(() => {
        triggerResize?.();
      });

      // visible 0..3 + overscan 2 => 0..5
      expect(screen.getByTestId("row-0")).toBeInTheDocument();
      expect(screen.getByTestId("row-5")).toBeInTheDocument();
      expect(screen.queryByTestId("row-6")).not.toBeInTheDocument();
      expect(viewport).toHaveAttribute("data-padding-top", "0");
      expect(viewport).toHaveAttribute("data-padding-bottom", String((100 - 6) * 50));

      fireEvent.click(screen.getByRole("button", { name: "jump-40" }));
      // scrollTop=2000 => visible 40..43, overscan 2 => 38..45
      expect(screen.queryByTestId("row-0")).not.toBeInTheDocument();
      expect(screen.getByTestId("row-38")).toBeInTheDocument();
      expect(screen.getByTestId("row-45")).toBeInTheDocument();
      expect(viewport).toHaveAttribute("data-padding-top", String(38 * 50));
      expect(viewport).toHaveAttribute("data-padding-bottom", String((100 - 46) * 50));
    } finally {
      globalThis.ResizeObserver = origResizeObserver;
    }
  });
});
