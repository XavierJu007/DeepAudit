import { cleanup, act, render, screen } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import {
  DEFAULT_THEME,
  THEMES,
  isValidTheme,
  normalizeTheme,
  type ThemeName,
} from "@/shared/config/themes";
import { ThemeAtmosphere } from "../ThemeAtmosphere";
import { DotMatrixBar, DotMatrixNumber } from "../DotMatrixDisplay";
import { NixieTubeClock, NixieTubeNumber } from "../NixieTubeDisplay";
import { TacticalRadarScope } from "../TacticalRadarScope";
import {
  PixelAccount,
  PixelActivity,
  PixelAlert,
  PixelBot,
  PixelCode,
  PixelCoin,
  PixelDashboard,
  PixelFolder,
  PixelList,
  PixelLock,
  PixelMessage,
  PixelRadar,
  PixelSettings,
  PixelShield,
  PixelSoundOff,
  PixelSoundOn,
  PixelSpark,
  PixelTarget,
  PixelTrash,
  PixelTrophy,
  PixelUsers,
  PixelZap,
  ThemeIcon,
  type PixelIconName,
} from "../PixelIcons";

let mockTheme: ThemeName = "nixie";
let mockForcedTheme: ThemeName | undefined;

vi.mock("next-themes", () => ({
  useTheme: () => ({
    theme: mockTheme,
    forcedTheme: mockForcedTheme,
    setTheme: (next: ThemeName) => {
      mockTheme = next;
    },
  }),
}));

afterEach(() => {
  cleanup();
  vi.useRealTimers();
  vi.restoreAllMocks();
  mockTheme = "nixie";
  mockForcedTheme = undefined;
  Object.defineProperty(document, "hidden", {
    configurable: true,
    value: false,
  });
});

describe("theme config normalization", () => {
  it("normalizes legacy obsidian theme to nixie and preserves valid themes", () => {
    expect(DEFAULT_THEME).toBe("nixie");
    expect(isValidTheme("obsidian")).toBe(false);
    expect(isValidTheme("nixie")).toBe(true);
    expect(normalizeTheme("obsidian")).toBe("nixie");
    expect(normalizeTheme("tactical")).toBe("tactical");
    expect(normalizeTheme("bogus")).toBe("nixie");
  });
});

describe("ThemeAtmosphere", () => {
  it.each(THEMES)("renders fixed non-interactive world atmosphere for %s", (theme) => {
    mockTheme = theme;
    const { container } = render(<ThemeAtmosphere />);
    const root = container.querySelector(`[data-theme-atmosphere="${theme}"]`);
    expect(root).not.toBeNull();
    expect(root).toHaveAttribute("aria-hidden", "true");
    expect(root).toHaveClass("fixed", "inset-0", "pointer-events-none", "select-none", "z-0");
  });

  it("renders quiet Obsidian hairline framing without legacy tactical scan sweep in tactical theme", () => {
    mockTheme = "tactical";
    const { container, rerender } = render(<ThemeAtmosphere />);
    expect(container.querySelector('[data-theme-atmosphere="tactical"]')).not.toBeNull();
    expect(container.querySelector(".sl-tactical-scan")).toBeNull();
    expect(container.textContent).not.toContain("000°");
    expect(container.querySelectorAll(".h-px").length).toBeGreaterThanOrEqual(1);
    expect(container.querySelectorAll(".w-px").length).toBeGreaterThanOrEqual(2);

    mockTheme = "nixie";
    rerender(<ThemeAtmosphere />);
    expect(container.querySelector('[data-theme-atmosphere="nixie"]')).not.toBeNull();
    expect(container.querySelector('[data-theme-atmosphere="tactical"]')).toBeNull();
    expect(container.querySelector(".sl-tactical-scan")).toBeNull();
  });

  it("respects forcedTheme override", () => {
    mockTheme = "nixie";
    mockForcedTheme = "daylight";
    const { container } = render(<ThemeAtmosphere />);
    expect(container.querySelector('[data-theme-atmosphere="daylight"]')).not.toBeNull();
  });

  it("renders crispEdges pixel sky and warm Eastward corner brackets in arcade theme", () => {
    mockTheme = "arcade";
    const { container } = render(<ThemeAtmosphere />);
    const crispSvgs = container.querySelectorAll('svg[shape-rendering="crispEdges"]');
    expect(crispSvgs.length).toBeGreaterThanOrEqual(4);
    expect(container.querySelector('rect[fill="#F2B84B"]')).not.toBeNull();
    expect(container.querySelector('rect[fill="#D8C297"]')).not.toBeNull();
  });
});

describe("DotMatrixNumber", () => {
  it("renders square crispEdges LED pixels with accessible sr-only text in arcade", () => {
    mockTheme = "arcade";
    const { container } = render(<DotMatrixNumber value="98.5%" tone="primary" />);

    expect(screen.getByText("98.5%")).toHaveClass("sr-only");
    const svg = container.querySelector("svg");
    expect(svg).not.toBeNull();
    expect(svg).toHaveAttribute("aria-hidden", "true");
    expect(svg).toHaveAttribute("shape-rendering", "crispEdges");
    expect(svg?.querySelectorAll("rect").length).toBeGreaterThan(0);
    expect(svg?.querySelectorAll("circle").length).toBe(0);
  });

  it("renders luminous circular phosphor LED dots in tactical", () => {
    mockTheme = "tactical";
    const { container } = render(<DotMatrixNumber value="12:34" tone="secondary" />);

    expect(screen.getByText("12:34")).toHaveClass("sr-only");
    const svg = container.querySelector("svg");
    expect(svg).not.toBeNull();
    expect(svg).toHaveAttribute("aria-hidden", "true");
    expect(svg?.querySelectorAll("circle").length).toBeGreaterThan(0);
    expect(svg?.querySelectorAll("rect").length).toBe(0);
  });

  it("renders plain mono numerals in nixie and daylight when mode=auto, and SVG when mode=matrix", () => {
    mockTheme = "nixie";
    const { container, rerender } = render(<DotMatrixNumber value="42/100" />);
    expect(container.querySelector('[data-dot-matrix="plain"]')).not.toBeNull();
    expect(container.querySelector("svg")).toBeNull();
    expect(screen.getByText("42/100")).toBeVisible();

    rerender(<DotMatrixNumber value="42/100" mode="matrix" />);
    expect(container.querySelector('[data-dot-matrix="svg"]')).not.toBeNull();
    expect(container.querySelector("svg")).not.toBeNull();
    expect(screen.getByText("42/100")).toHaveClass("sr-only");

    mockTheme = "daylight";
    rerender(<DotMatrixNumber value="+12-3 —" mode="auto" />);
    expect(container.querySelector('[data-dot-matrix="plain"]')).not.toBeNull();
    expect(container.querySelector("svg")).toBeNull();

    rerender(<DotMatrixNumber value="+12-3 —" mode="matrix" />);
    expect(container.querySelector('[data-dot-matrix="svg"]')).not.toBeNull();
    expect(container.querySelector("svg")?.querySelectorAll("circle").length).toBeGreaterThan(0);
  });

  it("falls back to readable plain text for unsupported glyphs instead of dropping characters", () => {
    mockTheme = "arcade";
    const { container } = render(<DotMatrixNumber value="N/A" mode="matrix" />);
    expect(container.querySelector('[data-dot-matrix="plain"]')).not.toBeNull();
    expect(container.querySelector("svg")).toBeNull();
    expect(screen.getByText("N/A")).toBeVisible();
  });

  it("honors mode=plain even in arcade", () => {
    mockTheme = "arcade";
    const { container } = render(<DotMatrixNumber value={256} mode="plain" />);
    expect(container.querySelector('[data-dot-matrix="plain"]')).not.toBeNull();
    expect(container.querySelector("svg")).toBeNull();
    expect(screen.getByText("256")).toBeVisible();
  });
});

describe("DotMatrixBar", () => {
  it.each(THEMES)("renders accessible progressbar segments for %s", (theme) => {
    mockTheme = theme;
    render(<DotMatrixBar value={50} max={100} segments={10} tone="primary" label="Shield" />);
    const bar = screen.getByRole("progressbar", { name: "Shield" });
    expect(bar).toHaveAttribute("aria-valuenow", "50");
    expect(bar).toHaveAttribute("aria-valuemin", "0");
    expect(bar).toHaveAttribute("aria-valuemax", "100");
    expect(bar).toHaveAttribute("data-dot-bar-theme", theme);
    expect(bar.children).toHaveLength(10);
  });

  it("clamps out-of-range values cleanly", () => {
    mockTheme = "tactical";
    const { rerender } = render(<DotMatrixBar value={180} max={100} segments={8} label="Load" />);
    expect(screen.getByRole("progressbar", { name: "Load" })).toHaveAttribute("aria-valuenow", "100");

    rerender(<DotMatrixBar value={-10} max={100} segments={8} label="Load" />);
    expect(screen.getByRole("progressbar", { name: "Load" })).toHaveAttribute("aria-valuenow", "0");
  });

  it("renders warm amber analog segmented bars in nixie mode", () => {
    mockTheme = "nixie";
    render(<DotMatrixBar value={50} max={100} segments={4} tone="primary" label="Filament" />);
    const bar = screen.getByRole("progressbar", { name: "Filament" });
    expect(bar).toHaveAttribute("data-dot-bar-theme", "nixie");

    const activeStyle = bar.children[0].getAttribute("style") ?? "";
    const inactiveStyle = bar.children[3].getAttribute("style") ?? "";
    expect(activeStyle).toContain("var(--nixie-glow)");
    expect(activeStyle).toContain("linear-gradient");
    expect(activeStyle).toContain("var(--nixie-core)");
    expect(inactiveStyle).toContain("var(--surface-sunken)");
    expect(inactiveStyle).toContain("var(--nixie-brass)");
  });
});

describe("NixieTubeNumber", () => {
  it("renders digits, punctuation, single sr-only label, and aria-hidden tubes", () => {
    const value = "0123456789.-+%";
    const { container } = render(<NixieTubeNumber value={value} size="md" />);

    const root = container.querySelector(`[data-nixie-number="${value}"]`);
    expect(root).not.toBeNull();
    expect(root).toHaveAttribute("data-nixie-size", "md");

    const srNodes = container.querySelectorAll(".sr-only");
    expect(srNodes).toHaveLength(1);
    expect(srNodes[0]).toHaveTextContent(value);

    const tubes = container.querySelectorAll(".sl-nixie-tube");
    expect(tubes).toHaveLength(value.length);
    for (let i = 0; i < tubes.length; i += 1) {
      expect(tubes[i]).toHaveAttribute("aria-hidden", "true");
      expect(tubes[i].querySelector("svg")).toHaveAttribute("aria-hidden", "true");
    }
  });

  it("uses unique SVG pattern, filter, clipPath, and radialGradient IDs across multiple tubes", () => {
    const { container } = render(
      <div>
        <NixieTubeNumber value="01:23" size="lg" />
        <NixieTubeNumber value="0.876420" size="lg" />
      </div>,
    );

    const defNodes = container.querySelectorAll(
      "defs pattern[id], defs filter[id], defs clipPath[id], defs radialGradient[id]",
    );
    const ids = Array.from(defNodes, (node) => node.getAttribute("id") ?? "");
    expect(ids.length).toBeGreaterThan(0);
    expect(ids.every((id) => id.length > 0 && !id.includes(":"))).toBe(true);
    expect(new Set(ids).size).toBe(ids.length);
  });

  it.each([
    { size: "xs", expectBlur: false, expectMesh: false },
    { size: "sm", expectBlur: false, expectMesh: true },
    { size: "md", expectBlur: true, expectMesh: true },
    { size: "lg", expectBlur: true, expectMesh: true },
  ] as const)("adapts blur and hex mesh by size=%s", ({ size, expectBlur, expectMesh }) => {
    const { container } = render(<NixieTubeNumber value="8." size={size} />);
    expect(container.querySelectorAll("feGaussianBlur").length > 0).toBe(expectBlur);
    expect(container.querySelectorAll("defs pattern").length > 0).toBe(expectMesh);
  });
});

describe("NixieTubeClock", () => {
  it("renders HH:MM:SS and HH:MM with fixedDate without scheduling timers", () => {
    vi.useFakeTimers();
    const timeoutSpy = vi.spyOn(window, "setTimeout");
    const fixedDate = new Date(2026, 0, 15, 9, 5, 7);

    const { container, rerender } = render(<NixieTubeClock fixedDate={fixedDate} />);
    expect(container.querySelector('[data-nixie-clock="09:05:07"]')).not.toBeNull();
    expect(screen.getByText("09:05:07")).toHaveClass("sr-only");
    expect(timeoutSpy).not.toHaveBeenCalled();

    rerender(<NixieTubeClock fixedDate={fixedDate} showSeconds={false} />);
    expect(container.querySelector('[data-nixie-clock="09:05"]')).not.toBeNull();
    expect(screen.getByText("09:05")).toHaveClass("sr-only");
    expect(timeoutSpy).not.toHaveBeenCalled();
  });

  it("aligns live timer to second boundary and cleans up on unmount", () => {
    vi.useFakeTimers();
    vi.setSystemTime(new Date(2026, 0, 15, 12, 34, 56, 250));
    const clearSpy = vi.spyOn(window, "clearTimeout");
    const removeListenerSpy = vi.spyOn(document, "removeEventListener");

    const { container, unmount } = render(<NixieTubeClock showSeconds />);
    expect(container.querySelector('[data-nixie-clock="12:34:56"]')).not.toBeNull();

    // Before the aligned 750ms boundary, clock stays on 12:34:56
    act(() => {
      vi.advanceTimersByTime(749);
    });
    expect(container.querySelector('[data-nixie-clock="12:34:56"]')).not.toBeNull();

    // Crossing the boundary ticks to 12:34:57
    act(() => {
      vi.advanceTimersByTime(1);
    });
    expect(container.querySelector('[data-nixie-clock="12:34:57"]')).not.toBeNull();

    unmount();
    expect(clearSpy).toHaveBeenCalled();
    expect(removeListenerSpy).toHaveBeenCalledWith("visibilitychange", expect.any(Function));
  });

  it("aligns live timer to minute boundary when showSeconds is false", () => {
    vi.useFakeTimers();
    vi.setSystemTime(new Date(2026, 0, 15, 12, 34, 20, 250));

    const { container } = render(<NixieTubeClock showSeconds={false} />);
    expect(container.querySelector('[data-nixie-clock="12:34"]')).not.toBeNull();

    act(() => {
      vi.advanceTimersByTime(39749);
    });
    expect(container.querySelector('[data-nixie-clock="12:34"]')).not.toBeNull();

    act(() => {
      vi.advanceTimersByTime(1);
    });
    expect(container.querySelector('[data-nixie-clock="12:35"]')).not.toBeNull();
  });

  it("pauses when document.hidden is true and resyncs on visibilitychange", () => {
    vi.useFakeTimers();
    vi.setSystemTime(new Date(2026, 0, 15, 12, 0, 0, 0));
    Object.defineProperty(document, "hidden", { configurable: true, value: false });

    const { container } = render(<NixieTubeClock showSeconds />);
    expect(container.querySelector('[data-nixie-clock="12:00:00"]')).not.toBeNull();

    // Hide document: timer clears and no ticks fire while hidden
    Object.defineProperty(document, "hidden", { configurable: true, value: true });
    act(() => {
      document.dispatchEvent(new Event("visibilitychange"));
    });
    expect(vi.getTimerCount()).toBe(0);

    act(() => {
      vi.advanceTimersByTime(10000);
    });
    expect(container.querySelector('[data-nixie-clock="12:00:00"]')).not.toBeNull();

    // Advance wall clock while hidden, then become visible again -> immediate resync
    vi.setSystemTime(new Date(2026, 0, 15, 12, 0, 25, 400));
    Object.defineProperty(document, "hidden", { configurable: true, value: false });
    act(() => {
      document.dispatchEvent(new Event("visibilitychange"));
    });
    expect(container.querySelector('[data-nixie-clock="12:00:25"]')).not.toBeNull();

    // Timer resumes aligned to next second (600ms)
    act(() => {
      vi.advanceTimersByTime(600);
    });
    expect(container.querySelector('[data-nixie-clock="12:00:26"]')).not.toBeNull();
  });
});

describe("TacticalRadarScope", () => {
  it("renders degree labels in full mode and omits them in compact mode", () => {
    const { container, rerender } = render(<TacticalRadarScope size={120} />);
    const scope = screen.getByRole("img", { name: "Optical radar scope" });
    expect(scope).toHaveAttribute("width", "120");
    expect(scope).toHaveAttribute("height", "120");
    expect(container.querySelector(".sl-radar-sweep")).not.toBeNull();
    expect(scope.textContent).toContain("000°");
    expect(scope.textContent).toContain("090°");
    expect(scope.textContent).toContain("180°");
    expect(scope.textContent).toContain("270°");

    rerender(<TacticalRadarScope size={28} compact />);
    expect(scope).toHaveAttribute("width", "28");
    expect(scope.textContent).not.toContain("000°");
  });

  it("renders target blips with severity markers, pulse class, and tooltips", () => {
    const { container } = render(
      <TacticalRadarScope
        blips={[
          { label: "auth-api", angle: 45, radius: 0.6, severity: "critical" },
          { label: "billing", angle: 190, radius: 0.35, severity: "warn" },
          { label: "worker", angle: 310, radius: 0.85, severity: "normal" },
        ]}
      />,
    );

    expect(screen.getByRole("img", { name: "Optical radar scope (3 targets)" })).toBeInTheDocument();
    const blips = screen.getAllByTestId("radar-blip");
    expect(blips).toHaveLength(3);
    expect(blips[0]).toHaveAttribute("data-severity", "critical");
    expect(blips[1]).toHaveAttribute("data-severity", "warn");
    expect(blips[2]).toHaveAttribute("data-severity", "normal");
    expect(container.querySelectorAll(".sl-blip-pulse")).toHaveLength(3);
    expect(container.textContent).toContain("auth-api");
    expect(container.textContent).toContain("billing");
    expect(container.textContent).toContain("worker");
  });

  it("highlights the matching blip when highlightedIndex is set", () => {
    render(
      <TacticalRadarScope
        blips={[
          { label: "auth-api", angle: 45, radius: 0.6, severity: "critical" },
          { label: "billing", angle: 190, radius: 0.35, severity: "warn" },
          { label: "worker", angle: 310, radius: 0.85, severity: "normal" },
        ]}
        highlightedIndex={1}
      />,
    );

    const blips = screen.getAllByTestId("radar-blip");
    expect(blips[0]).not.toHaveAttribute("data-highlighted");
    expect(blips[1]).toHaveAttribute("data-highlighted", "true");
    expect(blips[1].querySelector("polygon")).not.toBeNull();
    expect(blips[0].querySelector("polygon")).toBeNull();
    expect(blips[2]).not.toHaveAttribute("data-highlighted");
    expect(blips[2].querySelector("polygon")).toBeNull();
  });
});

describe("PixelIcons & ThemeIcon", () => {
  const ALL_PIXEL_ICONS: Array<[PixelIconName, typeof PixelBot]> = [
    ["bot", PixelBot],
    ["dashboard", PixelDashboard],
    ["folder", PixelFolder],
    ["zap", PixelZap],
    ["list", PixelList],
    ["shield", PixelShield],
    ["message", PixelMessage],
    ["settings", PixelSettings],
    ["users", PixelUsers],
    ["trash", PixelTrash],
    ["account", PixelAccount],
    ["code", PixelCode],
    ["activity", PixelActivity],
    ["alert", PixelAlert],
    ["target", PixelTarget],
    ["coin", PixelCoin],
    ["trophy", PixelTrophy],
    ["lock", PixelLock],
    ["soundOn", PixelSoundOn],
    ["soundOff", PixelSoundOff],
    ["radar", PixelRadar],
    ["spark", PixelSpark],
  ];

  it.each(ALL_PIXEL_ICONS)("exports crisp 16x16 pixel icon %s", (name, Icon) => {
    const { container } = render(<Icon className="h-4 w-4" />);
    const svg = container.querySelector("svg");
    expect(svg).not.toBeNull();
    expect(svg).toHaveAttribute("viewBox", "0 0 16 16");
    expect(svg).toHaveAttribute("shape-rendering", "crispEdges");
    expect(svg).toHaveAttribute("data-pixel-icon", name);
    expect(svg?.querySelectorAll("rect").length).toBeGreaterThan(0);
  });

  it("switches between pixel icon in arcade and fallback in other themes", () => {
    mockTheme = "arcade";
    const { container, rerender } = render(
      <ThemeIcon name="shield" fallback={<span data-testid="lucide-fallback">L</span>} />,
    );
    expect(container.querySelector('[data-pixel-icon="shield"]')).not.toBeNull();
    expect(screen.queryByTestId("lucide-fallback")).toBeNull();

    for (const nonArcade of ["nixie", "tactical", "daylight"] as const) {
      mockTheme = nonArcade;
      rerender(
        <ThemeIcon name="shield" fallback={<span data-testid="lucide-fallback">L</span>} />,
      );
      expect(container.querySelector('[data-pixel-icon="shield"]')).toBeNull();
      expect(screen.getByTestId("lucide-fallback")).toBeInTheDocument();
    }
  });
});
