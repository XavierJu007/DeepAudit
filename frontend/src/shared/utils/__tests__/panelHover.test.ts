import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { installPanelHover } from "../panelHover";

interface MockMediaQueryList {
  matches: boolean;
  media: string;
  addEventListener: ReturnType<typeof vi.fn>;
  removeEventListener: ReturnType<typeof vi.fn>;
  triggerChange: (nextMatches: boolean) => void;
}

function createMockMatchMedia(initialMatches: boolean) {
  let changeHandler: ((event: MediaQueryListEvent) => void) | null = null;
  const mql: MockMediaQueryList = {
    matches: initialMatches,
    media: "(hover: hover) and (pointer: fine) and (prefers-reduced-motion: no-preference)",
    addEventListener: vi.fn((type: string, listener: (event: MediaQueryListEvent) => void) => {
      if (type === "change") {
        changeHandler = listener;
      }
    }),
    removeEventListener: vi.fn((type: string) => {
      if (type === "change") {
        changeHandler = null;
      }
    }),
    triggerChange(nextMatches: boolean) {
      mql.matches = nextMatches;
      changeHandler?.({ matches: nextMatches, media: mql.media } as MediaQueryListEvent);
    },
  };
  const fn = vi.fn(() => mql);
  return { fn, mql };
}

function createTrackedPanel(rect = { left: 10, top: 20, width: 200, height: 100 }) {
  const panel = document.createElement("div");
  panel.setAttribute("data-sl-track", "");
  const fx = document.createElement("span");
  fx.className = "sl-hover-fx";
  fx.getBoundingClientRect = vi.fn(() => ({
    ...rect,
    right: rect.left + rect.width,
    bottom: rect.top + rect.height,
    x: rect.left,
    y: rect.top,
    toJSON: () => ({}),
  }));
  const child = document.createElement("button");
  panel.appendChild(fx);
  panel.appendChild(child);
  document.body.appendChild(panel);
  return { panel, fx, child };
}

function dispatchPointerMove(
  target: EventTarget,
  coords: { clientX: number; clientY: number; pointerType?: string },
) {
  const event = new Event("pointermove", { bubbles: true, cancelable: true });
  Object.defineProperty(event, "clientX", { value: coords.clientX });
  Object.defineProperty(event, "clientY", { value: coords.clientY });
  Object.defineProperty(event, "pointerType", { value: coords.pointerType ?? "mouse" });
  target.dispatchEvent(event);
}

describe("installPanelHover", () => {
  const originalMatchMedia = window.matchMedia;
  const originalRaf = window.requestAnimationFrame;
  const originalCancelRaf = window.cancelAnimationFrame;

  let rafQueue: Array<{ id: number; cb: FrameRequestCallback }>;
  let nextRafId: number;
  let rafSpy: ReturnType<typeof vi.fn>;
  let cancelRafSpy: ReturnType<typeof vi.fn>;

  function flushRaf() {
    const batch = rafQueue.splice(0, rafQueue.length);
    for (let i = 0; i < batch.length; i += 1) {
      batch[i].cb(16);
    }
  }

  beforeEach(() => {
    rafQueue = [];
    nextRafId = 1;
    rafSpy = vi.fn((cb: FrameRequestCallback) => {
      const id = nextRafId;
      nextRafId += 1;
      rafQueue.push({ id, cb });
      return id;
    });
    cancelRafSpy = vi.fn((id: number) => {
      rafQueue = rafQueue.filter((item) => item.id !== id);
    });
    window.requestAnimationFrame = rafSpy as unknown as typeof window.requestAnimationFrame;
    window.cancelAnimationFrame = cancelRafSpy as unknown as typeof window.cancelAnimationFrame;
    document.documentElement.dataset.theme = "nixie";
    document.body.innerHTML = "";
  });

  afterEach(() => {
    document.body.innerHTML = "";
    delete document.documentElement.dataset.theme;
    Object.defineProperty(window, "matchMedia", {
      writable: true,
      configurable: true,
      value: originalMatchMedia,
    });
    window.requestAnimationFrame = originalRaf;
    window.cancelAnimationFrame = originalCancelRaf;
    vi.restoreAllMocks();
  });

  it("returns a no-op cleanup cleanly when window.matchMedia is absent", () => {
    Object.defineProperty(window, "matchMedia", {
      writable: true,
      configurable: true,
      value: undefined,
    });

    const cleanup = installPanelHover();
    expect(() => cleanup()).not.toThrow();
    expect(rafSpy).not.toHaveBeenCalled();
  });

  it.each(["nixie", "tactical"] as const)(
    "batches pointermove via rAF and updates --mx/--my and data-active for %s",
    (theme) => {
      document.documentElement.dataset.theme = theme;
      const { fn } = createMockMatchMedia(true);
      Object.defineProperty(window, "matchMedia", {
        writable: true,
        configurable: true,
        value: fn,
      });

      const first = createTrackedPanel({ left: 10, top: 20, width: 200, height: 100 });
      const second = createTrackedPanel({ left: 50, top: 60, width: 200, height: 100 });
      const cleanup = installPanelHover();

      dispatchPointerMove(first.child, { clientX: 40, clientY: 60 });
      dispatchPointerMove(first.child, { clientX: 85, clientY: 95 });
      expect(rafSpy).toHaveBeenCalledTimes(1);
      expect(first.fx.hasAttribute("data-active")).toBe(false);

      flushRaf();
      expect(first.fx.style.getPropertyValue("--mx")).toBe("75px");
      expect(first.fx.style.getPropertyValue("--my")).toBe("75px");
      expect(first.fx.hasAttribute("data-active")).toBe(true);

      // Moving to another tracked panel clears the previous panel and activates the new one
      dispatchPointerMove(second.child, { clientX: 120, clientY: 100 });
      flushRaf();
      expect(first.fx.hasAttribute("data-active")).toBe(false);
      expect(second.fx.hasAttribute("data-active")).toBe(true);
      expect(second.fx.style.getPropertyValue("--mx")).toBe("70px");
      expect(second.fx.style.getPropertyValue("--my")).toBe("40px");

      // Moving outside any [data-sl-track] panel clears the active attribute
      dispatchPointerMove(document.body, { clientX: 0, clientY: 0 });
      expect(second.fx.hasAttribute("data-active")).toBe(false);

      cleanup();
    },
  );

  it.each(["arcade", "daylight"] as const)(
    "does not track and clears active state for %s theme",
    (theme) => {
      const { fn } = createMockMatchMedia(true);
      Object.defineProperty(window, "matchMedia", {
        writable: true,
        configurable: true,
        value: fn,
      });

      const { fx, child } = createTrackedPanel();
      const cleanup = installPanelHover();

      // Activate under nixie first
      dispatchPointerMove(child, { clientX: 30, clientY: 40 });
      flushRaf();
      expect(fx.hasAttribute("data-active")).toBe(true);

      // Switch to non-trackable theme and verify it clears and stops scheduling rAF
      document.documentElement.dataset.theme = theme;
      rafSpy.mockClear();
      dispatchPointerMove(child, { clientX: 40, clientY: 50 });
      expect(fx.hasAttribute("data-active")).toBe(false);
      expect(rafSpy).not.toHaveBeenCalled();

      cleanup();
    },
  );

  it("clears active state on touch pointer, scroll, pointerleave, blur, and media query change", () => {
    const { fn, mql } = createMockMatchMedia(true);
    Object.defineProperty(window, "matchMedia", {
      writable: true,
      configurable: true,
      value: fn,
    });

    const { fx, child } = createTrackedPanel();
    const cleanup = installPanelHover();

    const activate = () => {
      dispatchPointerMove(child, { clientX: 50, clientY: 70 });
      flushRaf();
      expect(fx.hasAttribute("data-active")).toBe(true);
    };

    // Touch pointer clears and does not schedule rAF
    activate();
    rafSpy.mockClear();
    dispatchPointerMove(child, { clientX: 60, clientY: 80, pointerType: "touch" });
    expect(fx.hasAttribute("data-active")).toBe(false);
    expect(rafSpy).not.toHaveBeenCalled();

    // Capture-phase scroll event clears active state
    activate();
    const scroller = document.createElement("div");
    document.body.appendChild(scroller);
    scroller.dispatchEvent(new Event("scroll", { bubbles: false }));
    expect(fx.hasAttribute("data-active")).toBe(false);

    // Document pointerleave clears active state
    activate();
    document.documentElement.dispatchEvent(new Event("pointerleave"));
    expect(fx.hasAttribute("data-active")).toBe(false);

    // Window blur clears active state
    activate();
    window.dispatchEvent(new Event("blur"));
    expect(fx.hasAttribute("data-active")).toBe(false);

    // Media query change to non-matching clears active state
    activate();
    mql.triggerChange(false);
    expect(fx.hasAttribute("data-active")).toBe(false);

    cleanup();
  });

  it("unsubscribes all listeners and cancels pending rAF on cleanup", () => {
    const { fn, mql } = createMockMatchMedia(true);
    Object.defineProperty(window, "matchMedia", {
      writable: true,
      configurable: true,
      value: fn,
    });

    const docRemoveSpy = vi.spyOn(document, "removeEventListener");
    const rootRemoveSpy = vi.spyOn(document.documentElement, "removeEventListener");
    const winRemoveSpy = vi.spyOn(window, "removeEventListener");

    const { fx, child } = createTrackedPanel();
    const cleanup = installPanelHover();

    // Queue a pending rAF before calling cleanup
    dispatchPointerMove(child, { clientX: 50, clientY: 70 });
    expect(rafSpy).toHaveBeenCalledTimes(1);

    cleanup();
    expect(cancelRafSpy).toHaveBeenCalledWith(1);
    expect(fx.hasAttribute("data-active")).toBe(false);
    expect(docRemoveSpy).toHaveBeenCalledWith("pointermove", expect.any(Function));
    expect(docRemoveSpy).toHaveBeenCalledWith("scroll", expect.any(Function), { capture: true });
    expect(rootRemoveSpy).toHaveBeenCalledWith("pointerleave", expect.any(Function));
    expect(winRemoveSpy).toHaveBeenCalledWith("blur", expect.any(Function));
    expect(mql.removeEventListener).toHaveBeenCalledWith("change", expect.any(Function));

    // Flushing or dispatching after cleanup should do nothing
    rafSpy.mockClear();
    dispatchPointerMove(child, { clientX: 90, clientY: 90 });
    flushRaf();
    expect(rafSpy).not.toHaveBeenCalled();
    expect(fx.hasAttribute("data-active")).toBe(false);
  });
});
