import { Profiler } from "react";
import { act, cleanup, fireEvent, render, screen } from "@testing-library/react";
import { afterAll, beforeAll, afterEach, describe, expect, it, vi } from "vitest";
import i18n from "@/i18n";
import * as themeSfx from "@/shared/audio/themeSfx";
import { THEMES, type ThemeName } from "@/shared/config/themes";
import { ArcadePixelBattle } from "../ArcadePixelBattle";
import { AuthThemeStage } from "../AuthThemeStage";

let mockTheme: ThemeName = "arcade";
const originalMatchMedia = window.matchMedia;
const originalGetContext = HTMLCanvasElement.prototype.getContext;
let previousLang = "zh";

vi.mock("next-themes", () => ({
  useTheme: () => ({
    theme: mockTheme,
    forcedTheme: undefined,
    setTheme: (next: ThemeName) => {
      mockTheme = next;
    },
  }),
}));

beforeAll(async () => {
  previousLang = i18n.language;
  await i18n.changeLanguage("en");
});

afterAll(async () => {
  await i18n.changeLanguage(previousLang);
});

function stubMatchMedia(reducedMotion: boolean) {
  Object.defineProperty(window, "matchMedia", {
    writable: true,
    configurable: true,
    value: vi.fn((query: string) => ({
      matches: reducedMotion && query === "(prefers-reduced-motion: reduce)",
      media: query,
      onchange: null,
      addListener: vi.fn(),
      removeListener: vi.fn(),
      addEventListener: vi.fn(),
      removeEventListener: vi.fn(),
      dispatchEvent: vi.fn(),
    })),
  });
}

afterEach(() => {
  cleanup();
  vi.useRealTimers();
  delete document.documentElement.dataset.theme;
  mockTheme = "arcade";
  vi.restoreAllMocks();
  Object.defineProperty(window, "matchMedia", {
    writable: true,
    configurable: true,
    value: originalMatchMedia,
  });
  HTMLCanvasElement.prototype.getContext = originalGetContext;
});

function dispatchPointerEvent(
  target: Element,
  type: "pointerdown" | "pointermove",
  init?: { clientX?: number; clientY?: number; button?: number; pointerType?: string },
) {
  const event = new Event(type, { bubbles: true, cancelable: true });
  Object.defineProperty(event, "clientX", { value: init?.clientX ?? 0 });
  Object.defineProperty(event, "clientY", { value: init?.clientY ?? 0 });
  Object.defineProperty(event, "button", { value: init?.button ?? 0 });
  Object.defineProperty(event, "pointerType", { value: init?.pointerType ?? "mouse" });
  target.dispatchEvent(event);
}

describe("ArcadePixelBattle", () => {
  it("renders cleanly when canvas getContext('2d') returns null", () => {
    stubMatchMedia(false);
    HTMLCanvasElement.prototype.getContext = vi.fn(() => null) as unknown as typeof HTMLCanvasElement.prototype.getContext;

    const { container } = render(<ArcadePixelBattle />);
    expect(screen.getByTestId("arcade-pixel-battle")).toBeInTheDocument();
    expect(screen.getByText("STAGE 1-1 · CODE DUNGEON")).toBeInTheDocument();
    expect(screen.getByText("00000")).toHaveClass("sr-only");
    expect(screen.getByText("PATCHED")).toBeInTheDocument();
    expect(screen.getByText("00")).toBeInTheDocument();

    const canvas = container.querySelector("canvas");
    expect(canvas).not.toBeNull();
    expect(canvas).toHaveAttribute("width", "240");
    expect(canvas).toHaveAttribute("height", "140");
    expect(canvas).toHaveStyle({ imageRendering: "pixelated" });
    expect(canvas).toHaveAttribute("data-sfx", "none");
  });

  it("plays arcade confirm SFX once when clicking FIRE PATCH button or canvas", () => {
    stubMatchMedia(false);
    HTMLCanvasElement.prototype.getContext = vi.fn(() => null) as unknown as typeof HTMLCanvasElement.prototype.getContext;
    const sfxSpy = vi.spyOn(themeSfx, "playThemeSfx").mockImplementation(() => {});

    const { container } = render(<ArcadePixelBattle />);
    const button = screen.getByRole("button", { name: "FIRE PATCH" });
    expect(button).toHaveAttribute("data-sfx", "none");

    fireEvent.click(button);
    expect(sfxSpy).toHaveBeenCalledTimes(1);
    expect(sfxSpy).toHaveBeenLastCalledWith("arcade", "confirm");

    const canvas = container.querySelector("canvas");
    expect(canvas).not.toBeNull();
    fireEvent.click(canvas as HTMLCanvasElement);
    expect(sfxSpy).toHaveBeenCalledTimes(2);
    expect(sfxSpy).toHaveBeenLastCalledWith("arcade", "confirm");
  });

  it("cancels requestAnimationFrame on unmount during live mode", () => {
    stubMatchMedia(false);
    HTMLCanvasElement.prototype.getContext = vi.fn(() => null) as unknown as typeof HTMLCanvasElement.prototype.getContext;
    const rafSpy = vi.spyOn(window, "requestAnimationFrame").mockReturnValue(42);
    const cancelSpy = vi.spyOn(window, "cancelAnimationFrame").mockImplementation(() => {});

    const { unmount } = render(<ArcadePixelBattle />);
    expect(rafSpy).toHaveBeenCalledTimes(1);

    unmount();
    expect(cancelSpy).toHaveBeenCalledWith(42);
  });

  it("renders a static mid-battle frame with zero rAF loop under prefers-reduced-motion and still reacts to hits", () => {
    stubMatchMedia(true);
    const fillRect = vi.fn();
    const save = vi.fn();
    const restore = vi.fn();
    const translate = vi.fn();
    HTMLCanvasElement.prototype.getContext = vi.fn(() => ({
      fillStyle: "",
      imageSmoothingEnabled: true,
      fillRect,
      save,
      restore,
      translate,
    })) as unknown as typeof HTMLCanvasElement.prototype.getContext;
    const rafSpy = vi.spyOn(window, "requestAnimationFrame");
    const sfxSpy = vi.spyOn(themeSfx, "playThemeSfx").mockImplementation(() => {});

    const { container } = render(<ArcadePixelBattle />);
    expect(rafSpy).not.toHaveBeenCalled();
    expect(fillRect).toHaveBeenCalled();
    expect(screen.getByText("00100")).toHaveClass("sr-only");
    expect(screen.getByText("01")).toBeInTheDocument();

    const canvas = container.querySelector("canvas");
    expect(canvas).toHaveAttribute("data-active-bug", "CWE-89");

    // Defeating SQLi Slime (remaining HP = 2) with one supercharged bolt awards +100, plays coin SFX, and rotates bug
    fireEvent.click(screen.getByRole("button", { name: "FIRE PATCH" }));
    expect(rafSpy).not.toHaveBeenCalled();
    expect(sfxSpy).toHaveBeenCalledWith("arcade", "confirm");
    expect(sfxSpy).toHaveBeenCalledWith("arcade", "coin");
    expect(screen.getByText("00200")).toHaveClass("sr-only");
    expect(screen.getByText("02")).toBeInTheDocument();
    expect(canvas).toHaveAttribute("data-active-bug", "CWE-79");
  });

  it("handles canvas pointermove/pointerleave aim reticle without throwing, re-rendering, or playing SFX", () => {
    stubMatchMedia(true);
    const fillRect = vi.fn();
    HTMLCanvasElement.prototype.getContext = vi.fn(() => ({
      fillStyle: "",
      globalAlpha: 1,
      imageSmoothingEnabled: true,
      fillRect,
      save: vi.fn(),
      restore: vi.fn(),
      translate: vi.fn(),
    })) as unknown as typeof HTMLCanvasElement.prototype.getContext;
    const sfxSpy = vi.spyOn(themeSfx, "playThemeSfx").mockImplementation(() => {});
    const onRender = vi.fn();

    const { container } = render(
      <Profiler id="arcade-battle" onRender={onRender}>
        <ArcadePixelBattle />
      </Profiler>,
    );
    const canvas = container.querySelector("canvas") as HTMLCanvasElement;
    canvas.getBoundingClientRect = vi.fn(() => ({
      left: 0,
      top: 0,
      width: 240,
      height: 140,
      right: 240,
      bottom: 140,
      x: 0,
      y: 0,
      toJSON: () => ({}),
    }));

    const baselineFills = fillRect.mock.calls.length;
    onRender.mockClear();

    // Mouse pointermove draws aim reticle directly on canvas with zero React commit
    fillRect.mockClear();
    expect(() =>
      dispatchPointerEvent(canvas, "pointermove", {
        clientX: 180,
        clientY: 70,
        pointerType: "mouse",
      }),
    ).not.toThrow();
    const withReticleFills = fillRect.mock.calls.length;
    expect(withReticleFills).toBeGreaterThan(baselineFills);
    expect(onRender).not.toHaveBeenCalled();
    expect(sfxSpy).not.toHaveBeenCalled();

    // Pointerleave clears aim reticle back to baseline fill count without React commit
    fillRect.mockClear();
    expect(() => fireEvent.pointerLeave(canvas)).not.toThrow();
    expect(fillRect.mock.calls.length).toBe(baselineFills);
    expect(onRender).not.toHaveBeenCalled();
    expect(sfxSpy).not.toHaveBeenCalled();

    // Touch pointermove is ignored cleanly
    fillRect.mockClear();
    dispatchPointerEvent(canvas, "pointermove", {
      clientX: 120,
      clientY: 60,
      pointerType: "touch",
    });
    expect(fillRect).not.toHaveBeenCalled();
    expect(onRender).not.toHaveBeenCalled();
    expect(sfxSpy).not.toHaveBeenCalled();
  });
});

describe("AuthThemeStage", () => {
  it.each(THEMES)("renders dedicated stage surface for %s theme", (theme) => {
    stubMatchMedia(true);
    HTMLCanvasElement.prototype.getContext = vi.fn(() => null) as unknown as typeof HTMLCanvasElement.prototype.getContext;
    mockTheme = theme;

    const { container } = render(<AuthThemeStage theme={theme} />);
    const stage = container.querySelector(`[data-auth-stage="${theme}"]`);
    expect(stage).not.toBeNull();
  });

  it("renders Eastward pixel battle dialog frame, HP/EXP bars, and feature strip", () => {
    stubMatchMedia(true);
    HTMLCanvasElement.prototype.getContext = vi.fn(() => null) as unknown as typeof HTMLCanvasElement.prototype.getContext;
    mockTheme = "arcade";

    const { container } = render(<AuthThemeStage theme="arcade" />);
    expect(screen.getByTestId("arcade-pixel-battle")).toBeInTheDocument();
    expect(container.querySelector(".sl-arcade-blink")).not.toBeNull();
    expect(screen.getByText("LV.06")).toBeInTheDocument();
    expect(screen.getByRole("progressbar", { name: "HP" })).toHaveAttribute("aria-valuenow", "96");
    expect(screen.getByRole("progressbar", { name: "EXP" })).toHaveAttribute("aria-valuenow", "84");
    expect(screen.getByText("AST SCAN")).toBeInTheDocument();
    expect(screen.getByText("6-PHASE AI")).toBeInTheDocument();
    expect(screen.getByText("SANDBOX POC")).toBeInTheDocument();
  });

  it("renders Obsidian optical prism refraction centerpiece with triage dock and zero capsule text pills", () => {
    stubMatchMedia(false);
    mockTheme = "tactical";

    const { container } = render(<AuthThemeStage theme="tactical" />);
    const stage = container.querySelector('[data-auth-stage="tactical"]') as HTMLElement;
    expect(stage).not.toBeNull();
    expect(screen.getByText("OPTICS 04 // OBSIDIAN ENGINE")).toBeInTheDocument();
    expect(
      screen.getByRole("heading", { name: "Inspect every line through an optical prism." }),
    ).toBeInTheDocument();
    expect(screen.getByText("ShadowLens · Audit Triage")).toBeInTheDocument();
    expect(screen.getByText("⌘K")).toBeInTheDocument();
    expect(screen.getByText("0.3s")).toBeInTheDocument();
    expect(screen.getByText("06")).toBeInTheDocument();
    expect(screen.getByText("20+")).toBeInTheDocument();
    expect(screen.getByText("f/1.4 · 0.3s · 0% FP")).toBeInTheDocument();
    expect(screen.queryByRole("img")).toBeNull();
    expect(screen.queryByRole("button", { name: /PING RADAR/i })).toBeNull();

    const prismSvg = stage.querySelector('svg[data-optical-prism="true"]');
    expect(prismSvg).not.toBeNull();
    expect(prismSvg?.querySelector('[data-prism-beam="0"]')).toHaveAttribute("data-active", "true");
    expect(prismSvg?.querySelector('[data-prism-beam="1"]')).toHaveAttribute("data-active", "false");
    expect(prismSvg?.querySelector('[data-prism-beam="2"]')).toHaveAttribute("data-active", "false");

    expect(screen.getByRole("listbox", { name: "Audit triage preview" })).toBeInTheDocument();
    const options = screen.getAllByRole("option");
    expect(options).toHaveLength(3);
    expect(options[0]).toHaveAttribute("aria-selected", "true");
    expect(options[0]).toHaveAttribute("data-highlighted", "true");
    expect(screen.getByText("Grounded")).toBeInTheDocument();
    expect(screen.getByText(/cursor\.execute\(f"SELECT \* FROM users/)).toBeInTheDocument();

    const capsuleTextPills = Array.from(stage.querySelectorAll('[class*="rounded-full"]')).filter(
      (el) => (el.textContent ?? "").trim().length > 0,
    );
    expect(capsuleTextPills).toHaveLength(0);
  });

  it("updates highlighted row, active prism spectral beam, and diff preview when interacting with Obsidian findings", () => {
    stubMatchMedia(false);
    mockTheme = "tactical";

    const { container } = render(<AuthThemeStage theme="tactical" />);
    const row0 = container.querySelector('[data-finding-index="0"]') as HTMLElement;
    const row1 = container.querySelector('[data-finding-index="1"]') as HTMLElement;
    const row2 = container.querySelector('[data-finding-index="2"]') as HTMLElement;

    expect(row0).toHaveAttribute("data-highlighted", "true");
    expect(row2).toHaveAttribute("data-highlighted", "false");
    expect(row2).toHaveAttribute("aria-selected", "false");
    expect(container.querySelector('[data-prism-beam="0"]')).toHaveAttribute("data-active", "true");

    fireEvent.mouseEnter(row2);
    expect(row2).toHaveAttribute("data-highlighted", "true");
    expect(row2).toHaveAttribute("aria-selected", "true");
    expect(row0).toHaveAttribute("data-highlighted", "false");
    expect(container.querySelector('[data-prism-beam="2"]')).toHaveAttribute("data-active", "true");
    expect(container.querySelector('[data-prism-beam="0"]')).toHaveAttribute("data-active", "false");
    expect(screen.getByText("CH 03 // PROOF")).toBeInTheDocument();
    expect(screen.getByText("Needs review")).toBeInTheDocument();
    expect(screen.getByText(/resolve_within\(EXPORT_DIR, req\.filename\)/)).toBeInTheDocument();

    fireEvent.click(row1);
    expect(row1).toHaveAttribute("data-highlighted", "true");
    expect(row1).toHaveAttribute("aria-selected", "true");
    expect(row2).toHaveAttribute("data-highlighted", "false");
    expect(container.querySelector('[data-prism-beam="1"]')).toHaveAttribute("data-active", "true");
    expect(screen.getByText("CH 02 // TAINT")).toBeInTheDocument();
    expect(screen.getByText("Re-anchored")).toBeInTheDocument();
    expect(screen.getByText(/verify_allowed_host\(payload\.callback_url\)/)).toBeInTheDocument();
  });

  it("renders nixie stage in clock mode by default, toggles to worldline demo, and rolls with exact SFX", () => {
    vi.useFakeTimers();
    stubMatchMedia(false);
    mockTheme = "nixie";
    document.documentElement.dataset.theme = "nixie";
    vi.spyOn(Math, "random").mockReturnValue(0.5);
    const sfxSpy = vi.spyOn(themeSfx, "playThemeSfx").mockImplementation(() => {});

    const { container } = render(
      <>
        <themeSfx.ThemeSfxListener />
        <AuthThemeStage theme="nixie" />
      </>,
    );

    expect(container.querySelector('[data-auth-stage="nixie"]')).not.toBeNull();
    expect(screen.getByText("SL-IN18 // REV 04")).toBeInTheDocument();
    expect(container.querySelector("[data-nixie-clock]")).not.toBeNull();
    expect(screen.getByRole("button", { name: "[CLOCK]" })).toHaveAttribute(
      "aria-pressed",
      "true",
    );
    expect(screen.getByRole("button", { name: "[WORLDLINE DEMO]" })).toHaveAttribute(
      "aria-pressed",
      "false",
    );

    for (const phase of ["Baseline", "Architect", "Hunt", "Critic", "Verify", "Report"]) {
      expect(screen.getByText(phase)).toBeInTheDocument();
    }

    // Toggle to worldline demo -> displays initial value 1.048596
    fireEvent.click(screen.getByRole("button", { name: "[WORLDLINE DEMO]" }));
    expect(container.querySelector('[data-nixie-number="1.048596"]')).not.toBeNull();
    expect(container.querySelector("[data-nixie-clock]")).toBeNull();

    const shiftBtn = screen.getByRole("button", { name: "[SHIFT WORLDLINE]" });
    expect(shiftBtn).toHaveAttribute("data-sfx", "none");
    expect(shiftBtn).toHaveAttribute("data-rolling", "false");

    // Dispatch pointerdown + click to prove ThemeSfxListener does not double-fire SFX
    dispatchPointerEvent(shiftBtn, "pointerdown");
    fireEvent.click(shiftBtn);
    expect(sfxSpy).toHaveBeenCalledTimes(1);
    expect(sfxSpy).toHaveBeenLastCalledWith("nixie", "confirm");
    expect(shiftBtn).toHaveAttribute("data-rolling", "true");
    expect(container.querySelector('[data-nixie-number="5.555555"]')).not.toBeNull();

    // Still rolling prior to tick 9 (9 * 84ms = 756ms)
    act(() => {
      vi.advanceTimersByTime(84 * 4);
    });
    expect(shiftBtn).toHaveAttribute("data-rolling", "true");
    expect(sfxSpy).toHaveBeenCalledTimes(1);

    // Final lock-in plays click SFX once and settles to deterministic target 0.500000
    act(() => {
      vi.advanceTimersByTime(84 * 5);
    });
    expect(shiftBtn).toHaveAttribute("data-rolling", "false");
    expect(container.querySelector('[data-nixie-number="0.500000"]')).not.toBeNull();
    expect(sfxSpy).toHaveBeenCalledTimes(2);
    expect(sfxSpy).toHaveBeenLastCalledWith("nixie", "click");
  });

  it("settles nixie worldline immediately without rolling interval under prefers-reduced-motion", () => {
    vi.useFakeTimers();
    stubMatchMedia(true);
    mockTheme = "nixie";
    vi.spyOn(Math, "random").mockReturnValue(0.5);
    const intervalSpy = vi.spyOn(window, "setInterval");
    const sfxSpy = vi.spyOn(themeSfx, "playThemeSfx").mockImplementation(() => {});

    const { container } = render(<AuthThemeStage theme="nixie" />);
    const shiftBtn = screen.getByRole("button", { name: "[SHIFT WORLDLINE]" });

    fireEvent.click(shiftBtn);
    expect(intervalSpy).not.toHaveBeenCalled();
    expect(shiftBtn).toHaveAttribute("data-rolling", "false");
    expect(container.querySelector('[data-nixie-number="0.500000"]')).not.toBeNull();
    expect(sfxSpy).toHaveBeenCalledTimes(2);
    expect(sfxSpy).toHaveBeenNthCalledWith(1, "nixie", "confirm");
    expect(sfxSpy).toHaveBeenNthCalledWith(2, "nixie", "click");

    act(() => {
      vi.advanceTimersByTime(1000);
    });
    expect(sfxSpy).toHaveBeenCalledTimes(2);
  });

  it("renders daylight Swiss architectural folio with engraved optical SVG, interactive strata index, and zero capsule text pills", () => {
    stubMatchMedia(false);
    mockTheme = "daylight";

    const { container } = render(<AuthThemeStage theme="daylight" />);
    const stage = container.querySelector('[data-auth-stage="daylight"]') as HTMLElement;
    expect(stage).not.toBeNull();
    expect(screen.getByText("FOLIO 01 — OPTICAL ARCHITECTURE")).toBeInTheDocument();
    expect(screen.getByText("SHADOWLENS")).toBeInTheDocument();
    expect(screen.getByText("REV 04")).toBeInTheDocument();
    expect(
      screen.getByRole("heading", { name: "Every finding, grounded to exact source." }),
    ).toBeInTheDocument();
    expect(screen.getByText("auth/session.py:88")).toBeInTheDocument();
    expect(screen.getByText("Verified on disk")).toBeInTheDocument();
    expect(screen.queryByRole("progressbar", { name: "6-PHASE ENGINE" })).toBeNull();
    for (const phase of ["Baseline", "Architect", "Hunt", "Critic", "Verify", "Report"]) {
      expect(screen.getByText(phase)).toBeInTheDocument();
    }

    const engravedSvg = stage.querySelector('svg[data-engraved-optics="true"]');
    expect(engravedSvg).not.toBeNull();

    const legendBtn = container.querySelector('[data-callout-legend="1"]') as HTMLElement;
    const otherBtn = container.querySelector('[data-callout-legend="0"]') as HTMLElement;
    const band1 = container.querySelector('[data-strata-band="1"]') as Element;
    const band0 = container.querySelector('[data-strata-band="0"]') as Element;

    expect(legendBtn).toHaveAttribute("data-highlighted", "false");
    expect(otherBtn).toHaveAttribute("data-highlighted", "false");
    expect(band1).toHaveAttribute("data-highlighted", "false");

    fireEvent.mouseEnter(legendBtn);
    expect(legendBtn).toHaveAttribute("data-highlighted", "true");
    expect(otherBtn).toHaveAttribute("data-highlighted", "false");
    expect(band1).toHaveAttribute("data-highlighted", "true");
    expect(band0).toHaveAttribute("data-highlighted", "false");
    expect(screen.getByText("api/orders.py:134")).toBeInTheDocument();

    fireEvent.mouseLeave(legendBtn);
    expect(legendBtn).toHaveAttribute("data-highlighted", "false");
    expect(otherBtn).toHaveAttribute("data-highlighted", "false");
    expect(band1).toHaveAttribute("data-highlighted", "false");
    expect(screen.getByText("auth/session.py:88")).toBeInTheDocument();

    fireEvent.click(legendBtn);
    expect(legendBtn).toHaveAttribute("data-highlighted", "true");
    expect(band1).toHaveAttribute("data-highlighted", "true");

    const capsuleTextPills = Array.from(stage.querySelectorAll('[class*="rounded-full"]')).filter(
      (el) => (el.textContent ?? "").trim().length > 0,
    );
    expect(capsuleTextPills).toHaveLength(0);
  });

  it("contains zero rounded-full capsule text pills across nixie and arcade stages too", () => {
    stubMatchMedia(true);
    HTMLCanvasElement.prototype.getContext = vi.fn(() => null) as unknown as typeof HTMLCanvasElement.prototype.getContext;
    for (const theme of ["nixie", "arcade"] as const) {
      mockTheme = theme;
      const { container, unmount } = render(<AuthThemeStage theme={theme} />);
      const stage = container.querySelector(`[data-auth-stage="${theme}"]`) as HTMLElement;
      const capsuleTextPills = Array.from(stage.querySelectorAll('[class*="rounded-full"]')).filter(
        (el) => (el.textContent ?? "").trim().length > 0,
      );
      expect(capsuleTextPills).toHaveLength(0);
      unmount();
    }
  });

  it("renders localized Chinese stage copy when ui language is zh", async () => {
    stubMatchMedia(true);
    HTMLCanvasElement.prototype.getContext = vi.fn(() => null) as unknown as typeof HTMLCanvasElement.prototype.getContext;
    await i18n.changeLanguage("zh");
    mockTheme = "arcade";
    const { rerender, unmount } = render(<AuthThemeStage theme="arcade" />);
    try {
      expect(screen.getByText("STAGE 1-1 · 代码地牢")).toBeInTheDocument();
      expect(screen.getByRole("button", { name: "发射补丁" })).toBeInTheDocument();

      mockTheme = "tactical";
      rerender(<AuthThemeStage theme="tactical" />);
      expect(screen.getByText("ShadowLens · 审计研判")).toBeInTheDocument();
      expect(screen.getByText("⌘K")).toBeInTheDocument();
      expect(screen.getByText("研判阶段")).toBeInTheDocument();

      mockTheme = "daylight";
      rerender(<AuthThemeStage theme="daylight" />);
      expect(screen.getByText("图 01 — 光学审计架构")).toBeInTheDocument();
      expect(
        screen.getByText("确定性索引、多智能体对抗复核与 AGPL-3.0 双层架构隔离。"),
      ).toBeInTheDocument();
    } finally {
      unmount();
      await i18n.changeLanguage("en");
    }
  });
});
