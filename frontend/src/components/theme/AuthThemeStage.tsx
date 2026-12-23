import {
  useEffect,
  useId,
  useMemo,
  useRef,
  useState,
  type PointerEvent as ReactPointerEvent,
} from "react";
import { useTranslation } from "react-i18next";
import { ArcadePixelBattle } from "@/components/theme/ArcadePixelBattle";
import { DotMatrixBar, DotMatrixNumber } from "@/components/theme/DotMatrixDisplay";
import {
  NixieTubeClock,
  NixieTubeNumber,
} from "@/components/theme/NixieTubeDisplay";
import {
  PixelCoin,
  PixelRadar,
  PixelShield,
  PixelSpark,
} from "@/components/theme/PixelIcons";
import {
  TacticalRadarScope,
  type RadarBlip,
} from "@/components/theme/TacticalRadarScope";
import { playThemeSfx } from "@/shared/audio/themeSfx";
import type { ThemeName } from "@/shared/config/themes";
import { cn } from "@/shared/utils/utils";

const TACTICAL_AUTH_BLIPS: RadarBlip[] = [
  { label: "AST // CALL GRAPH", angle: 300, radius: 0.72, severity: "normal" },
  { label: "TAINT // SINK FLOW", angle: 232, radius: 0.54, severity: "warn" },
  { label: "HARDGATE // VERIFY", angle: 56, radius: 0.44, severity: "critical" },
  { label: "SANDBOX // POC", angle: 128, radius: 0.78, severity: "normal" },
];

const PIPELINE_PHASES = [
  { index: "01", name: "Baseline" },
  { index: "02", name: "Architect" },
  { index: "03", name: "Hunt" },
  { index: "04", name: "Critic" },
  { index: "05", name: "Verify" },
  { index: "06", name: "Report" },
] as const;

const NIXIE_CAPABILITIES = [
  {
    title: "Tree-sitter AST",
    detail: "Symbol & call-graph grounding",
  },
  {
    title: "SQLite FTS5",
    detail: "Deterministic hybrid code index",
  },
  {
    title: "HardGate",
    detail: "Adversarial finding validation",
  },
  {
    title: "AGPL-3.0 Isolation",
    detail: "Clean core & extension boundary",
  },
] as const;

const DAYLIGHT_CALLOUTS = [
  {
    index: "01",
    label: "AST INDEX",
    detail: "TREE-SITTER + FTS5",
    points: "162,62 126,62 114,50 40,50",
    dotX: 162,
    dotY: 62,
    textX: 40,
    titleY: 45,
    subY: 59,
    textAnchor: "start" as const,
    dotColor: "hsl(var(--primary))",
  },
  {
    index: "02",
    label: "ADVERSARIAL",
    detail: "CRITIC / VERIFIER",
    points: "162,130 126,130 114,142 40,142",
    dotX: 162,
    dotY: 130,
    textX: 40,
    titleY: 137,
    subY: 151,
    textAnchor: "start" as const,
    dotColor: "hsl(var(--foreground))",
  },
  {
    index: "03",
    label: "HARDGATE",
    detail: "POC EVIDENCE CHECK",
    points: "258,62 294,62 306,50 380,50",
    dotX: 258,
    dotY: 62,
    textX: 380,
    titleY: 45,
    subY: 59,
    textAnchor: "end" as const,
    dotColor: "hsl(var(--severity-critical))",
  },
  {
    index: "04",
    label: "AGPL-3.0",
    detail: "ISOLATED EXTENSION",
    points: "258,130 294,130 306,142 380,142",
    dotX: 258,
    dotY: 130,
    textX: 380,
    titleY: 137,
    subY: 151,
    textAnchor: "end" as const,
    dotColor: "hsl(var(--primary))",
  },
] as const;

const WORLDLINE_INITIAL = "0.876420";
const WORLDLINE_DIGIT_POSITIONS = [0, 2, 3, 4, 5, 6, 7] as const;
const WORLDLINE_ROLL_TICKS = 9;
const WORLDLINE_TICK_MS = 84;
const WORLDLINE_SETTLE_MS = 760;

function formatUtcOffsetLabel(): string {
  const totalMinutes = -new Date().getTimezoneOffset();
  const sign = totalMinutes >= 0 ? "+" : "-";
  const abs = Math.abs(totalMinutes);
  const hours = String(Math.floor(abs / 60)).padStart(2, "0");
  const minutes = String(abs % 60).padStart(2, "0");
  return `UTC${sign}${hours}:${minutes}`;
}

function generateWorldlineTarget(previous: string): string {
  let candidate = previous;
  let attempts = 0;
  while (candidate === previous && attempts < 6) {
    const integerPart = Math.random() < 0.28 ? "1" : "0";
    const frac = String(Math.floor(Math.random() * 1000000)).padStart(6, "0");
    candidate = `${integerPart}.${frac}`;
    attempts += 1;
  }
  return candidate;
}

function BrassScrew({ className }: { className?: string }) {
  return (
    <svg
      width={10}
      height={10}
      viewBox="0 0 10 10"
      aria-hidden="true"
      className={cn("pointer-events-none select-none", className)}
    >
      <circle
        cx={5}
        cy={5}
        r={4}
        fill="hsl(var(--nixie-brass) / 0.22)"
        stroke="hsl(var(--nixie-brass) / 0.72)"
        strokeWidth="0.9"
      />
      <line
        x1={2.4}
        y1={7.4}
        x2={7.6}
        y2={2.6}
        stroke="hsl(var(--nixie-brass) / 0.85)"
        strokeWidth="1"
        strokeLinecap="round"
      />
    </svg>
  );
}

function ArcadeAuthStage({ className }: { className?: string }) {
  const { t } = useTranslation();

  return (
    <section
      data-auth-stage="arcade"
      data-sl-track
      className={cn("sl-panel w-full p-4 sm:p-5", className)}
    >
      <span className="sl-hover-fx" aria-hidden="true" />
      {/* Blinking pixel cabinet marquee */}
      <div className="mb-3 flex flex-wrap items-center justify-between gap-2 border-b-2 border-border pb-2.5">
        <div className="inline-flex items-center gap-2 border-2 border-primary/55 bg-surface-sunken px-2.5 py-1 shadow-[2px_2px_0_rgb(7_4_17_/_0.88)]">
          <PixelCoin className="h-3.5 w-3.5 shrink-0 text-chart-3" />
          <span className="font-display text-[10px] sm:text-[11px] font-semibold uppercase tracking-wider text-brand-secondary">
            {t("common:authArcadeCabinetHeader", {
              defaultValue: "INSERT COIN · CODE AUDIT CABINET",
            })}
          </span>
          <PixelSpark className="h-3 w-3 shrink-0 text-primary" />
          <span
            aria-hidden="true"
            className="sl-arcade-blink inline-block h-2.5 w-1.5 bg-primary"
          />
        </div>
        <span className="font-mono text-[10px] uppercase tracking-[0.14em] text-muted-foreground">
          CREDIT 01
        </span>
      </div>

      {/* Interactive 16-bit dungeon battle arena */}
      <ArcadePixelBattle />

      {/* 3-item pixel feature strip */}
      <div className="mt-3.5 grid grid-cols-3 gap-2">
        <div className="flex items-center justify-center gap-1.5 border-2 border-border bg-surface-sunken/85 px-2 py-2 shadow-[2px_2px_0_rgb(7_4_17_/_0.72)]">
          <PixelShield className="h-3.5 w-3.5 shrink-0 text-brand-secondary" />
          <span className="truncate font-display text-[10px] font-semibold uppercase tracking-wide text-foreground">
            {t("common:authArcadeChipAst", { defaultValue: "AST SCAN" })}
          </span>
        </div>
        <div className="flex items-center justify-center gap-1.5 border-2 border-border bg-surface-sunken/85 px-2 py-2 shadow-[2px_2px_0_rgb(7_4_17_/_0.72)]">
          <PixelSpark className="h-3.5 w-3.5 shrink-0 text-primary" />
          <span className="truncate font-display text-[10px] font-semibold uppercase tracking-wide text-foreground">
            {t("common:authArcadeChipMultiAgent", { defaultValue: "6-PHASE AI" })}
          </span>
        </div>
        <div className="flex items-center justify-center gap-1.5 border-2 border-border bg-surface-sunken/85 px-2 py-2 shadow-[2px_2px_0_rgb(7_4_17_/_0.72)]">
          <PixelCoin className="h-3.5 w-3.5 shrink-0 text-chart-3" />
          <span className="truncate font-display text-[10px] font-semibold uppercase tracking-wide text-foreground">
            {t("common:authArcadeChipSandbox", { defaultValue: "SANDBOX POC" })}
          </span>
        </div>
      </div>
    </section>
  );
}

function TacticalAuthStage({ className }: { className?: string }) {
  const { t } = useTranslation();
  const [pingActive, setPingActive] = useState(false);
  const [pingCount, setPingCount] = useState(0);
  const [hoveredBlipIndex, setHoveredBlipIndex] = useState<number | null>(null);
  const pingTimerRef = useRef<number | null>(null);

  useEffect(() => {
    return () => {
      if (pingTimerRef.current !== null) {
        window.clearTimeout(pingTimerRef.current);
      }
    };
  }, []);

  const handlePingRadar = () => {
    playThemeSfx("tactical", "radar");
    setPingCount((count) => count + 1);
    setPingActive(true);
    if (pingTimerRef.current !== null) {
      window.clearTimeout(pingTimerRef.current);
    }
    pingTimerRef.current = window.setTimeout(() => {
      setPingActive(false);
      pingTimerRef.current = null;
    }, 900);
  };

  const leftCallouts = [
    {
      index: 0,
      label: "AST // CALL GRAPH",
      dotClass: "bg-brand-secondary",
      baseBorder: "border-primary/30",
      activeBorder: "border-brand-secondary bg-brand-secondary/10",
    },
    {
      index: 1,
      label: "TAINT // SINK FLOW",
      dotClass: "bg-warning",
      baseBorder: "border-warning/35",
      activeBorder: "border-warning bg-warning/10",
    },
  ] as const;

  const rightCallouts = [
    {
      index: 2,
      label: "HARDGATE // VERIFY",
      dotClass: "bg-severity-critical",
      baseBorder: "border-severity-critical/40",
      activeBorder: "border-severity-critical bg-severity-critical/10",
    },
    {
      index: 3,
      label: "SANDBOX // POC",
      dotClass: "bg-brand-secondary",
      baseBorder: "border-primary/30",
      activeBorder: "border-brand-secondary bg-brand-secondary/10",
    },
  ] as const;

  return (
    <section
      data-auth-stage="tactical"
      data-sl-track
      className={cn("sl-panel w-full p-4 sm:p-5", className)}
    >
      <span className="sl-hover-fx" aria-hidden="true" />
      {/* Intercept console header */}
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-primary/25 pb-3">
        <div className="flex min-w-0 items-center gap-2">
          <PixelRadar className="h-3.5 w-3.5 shrink-0 text-primary" />
          <span className="truncate font-mono text-[10px] sm:text-[11px] font-semibold uppercase tracking-[0.14em] text-primary">
            {t("common:authTacticalTitle", {
              defaultValue: "TACTICAL INTERCEPT // SHADOWLENS",
            })}
          </span>
        </div>

        <button
          type="button"
          data-sfx="none"
          data-ping-active={pingActive ? "true" : "false"}
          onClick={handlePingRadar}
          className={cn(
            "shrink-0 rounded-sm border px-2.5 py-1 font-mono text-[10px] font-semibold uppercase tracking-[0.14em] transition-colors",
            pingActive
              ? "border-brand-secondary bg-brand-secondary/15 text-brand-secondary"
              : "border-primary/45 bg-surface-sunken/90 text-primary hover:border-primary hover:bg-primary/10"
          )}
        >
          [{t("common:authTacticalPing", { defaultValue: "PING RADAR" })}]
        </button>
      </div>

      {/* Live radar scope bay with connected callout chips */}
      <div className="relative mt-4 rounded-sm border border-primary/20 bg-surface-sunken/65 px-3 py-5 sm:px-4 sm:py-6">
        <span
          aria-hidden="true"
          className="pointer-events-none absolute left-1.5 top-1.5 h-2.5 w-2.5 border-l border-t border-primary/50"
        />
        <span
          aria-hidden="true"
          className="pointer-events-none absolute right-1.5 top-1.5 h-2.5 w-2.5 border-r border-t border-primary/50"
        />
        <span
          aria-hidden="true"
          className="pointer-events-none absolute bottom-1.5 left-1.5 h-2.5 w-2.5 border-b border-l border-primary/50"
        />
        <span
          aria-hidden="true"
          className="pointer-events-none absolute bottom-1.5 right-1.5 h-2.5 w-2.5 border-b border-r border-primary/50"
        />

        <div className="grid grid-cols-1 items-center gap-4 sm:grid-cols-[minmax(0,1fr)_216px_minmax(0,1fr)] sm:gap-1">
          {/* Left callout pair */}
          <div className="order-2 grid grid-cols-2 gap-2 sm:order-1 sm:flex sm:flex-col sm:gap-10">
            {leftCallouts.map((chip) => {
              const active = hoveredBlipIndex === chip.index;
              return (
                <div key={chip.index} className="flex items-center sm:justify-end">
                  <button
                    type="button"
                    data-sfx="none"
                    data-blip-index={chip.index}
                    data-highlighted={active ? "true" : "false"}
                    onMouseEnter={() => setHoveredBlipIndex(chip.index)}
                    onMouseLeave={() => setHoveredBlipIndex(null)}
                    onFocus={() => setHoveredBlipIndex(chip.index)}
                    onBlur={() => setHoveredBlipIndex(null)}
                    className={cn(
                      "w-full whitespace-nowrap rounded-sm border bg-card/85 px-2 py-1.5 text-center font-mono text-[9px] sm:w-auto sm:text-right tracking-[0.04em] text-foreground transition-colors focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-primary",
                      active ? chip.activeBorder : chip.baseBorder
                    )}
                  >
                    <span
                      className={cn(
                        "mr-1.5 inline-block h-1.5 w-1.5 rounded-full align-middle",
                        chip.dotClass
                      )}
                    />
                    {chip.label}
                  </button>
                  <span
                    aria-hidden="true"
                    className={cn(
                      "hidden h-px w-2.5 shrink-0 transition-colors sm:block",
                      active ? "bg-primary" : "bg-primary/40"
                    )}
                  />
                </div>
              );
            })}
          </div>

          {/* Center live optical radar */}
          <div className="order-1 relative mx-auto flex h-[216px] w-[216px] items-center justify-center sm:order-2">
            {pingActive && (
              <span
                key={pingCount}
                aria-hidden="true"
                data-testid="radar-ping-ring"
                className="pointer-events-none absolute inset-4 rounded-full border-2 border-primary/80 animate-ping"
              />
            )}
            <TacticalRadarScope
              size={216}
              blips={TACTICAL_AUTH_BLIPS}
              highlightedIndex={hoveredBlipIndex}
            />
          </div>

          {/* Right callout pair */}
          <div className="order-3 grid grid-cols-2 gap-2 sm:flex sm:flex-col sm:gap-10">
            {rightCallouts.map((chip) => {
              const active = hoveredBlipIndex === chip.index;
              return (
                <div key={chip.index} className="flex items-center">
                  <span
                    aria-hidden="true"
                    className={cn(
                      "hidden h-px w-2.5 shrink-0 transition-colors sm:block",
                      active ? "bg-primary" : "bg-primary/40"
                    )}
                  />
                  <button
                    type="button"
                    data-sfx="none"
                    data-blip-index={chip.index}
                    data-highlighted={active ? "true" : "false"}
                    onMouseEnter={() => setHoveredBlipIndex(chip.index)}
                    onMouseLeave={() => setHoveredBlipIndex(null)}
                    onFocus={() => setHoveredBlipIndex(chip.index)}
                    onBlur={() => setHoveredBlipIndex(null)}
                    className={cn(
                      "w-full whitespace-nowrap rounded-sm border bg-card/85 px-2 py-1.5 text-center font-mono text-[9px] sm:w-auto sm:text-left tracking-[0.04em] text-foreground transition-colors focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-primary",
                      active ? chip.activeBorder : chip.baseBorder
                    )}
                  >
                    <span
                      className={cn(
                        "mr-1.5 inline-block h-1.5 w-1.5 rounded-full align-middle",
                        chip.dotClass
                      )}
                    />
                    {chip.label}
                  </button>
                </div>
              );
            })}
          </div>
        </div>
      </div>

      {/* Bottom dot-matrix telemetry strip */}
      <div className="mt-4 grid grid-cols-2 items-center gap-4 border-t border-primary/20 pt-3.5 sm:grid-cols-[auto_auto_minmax(0,1fr)]">
        <div className="flex flex-col gap-1.5">
          <DotMatrixNumber
            mode="matrix"
            tone="primary"
            value="06"
            dotSize={3}
            gap={1}
          />
          <span className="font-mono text-[10px] uppercase tracking-[0.14em] text-muted-foreground">
            {t("common:authTacticalPhases", { defaultValue: "PHASES" })}
          </span>
        </div>

        <div className="flex flex-col gap-1.5 border-l border-primary/20 pl-4">
          <DotMatrixNumber
            mode="matrix"
            tone="secondary"
            value="20+"
            dotSize={3}
            gap={1}
          />
          <span className="font-mono text-[10px] uppercase tracking-[0.14em] text-muted-foreground">
            {t("common:authTacticalProviders", { defaultValue: "LLM PROVIDERS" })}
          </span>
        </div>

        <div className="col-span-2 flex flex-col gap-2 sm:col-span-1 sm:border-l sm:border-primary/20 sm:pl-4">
          <div className="flex items-center justify-between gap-2 font-mono text-[10px] uppercase tracking-[0.14em]">
            <span className="text-muted-foreground">
              {t("common:authTacticalLockLabel", { defaultValue: "OPTICAL LOCK" })}
            </span>
            <span className="tabular-nums text-primary">100%</span>
          </div>
          <DotMatrixBar
            value={100}
            max={100}
            segments={10}
            tone="primary"
            label={t("common:authTacticalLockLabel", {
              defaultValue: "OPTICAL LOCK",
            })}
          />
        </div>
      </div>
    </section>
  );
}

function NixieAuthStage({ className }: { className?: string }) {
  const { t } = useTranslation();
  const [mode, setMode] = useState<"clock" | "worldline">("clock");
  const [worldlineDisplay, setWorldlineDisplay] = useState(WORLDLINE_INITIAL);
  const [isRolling, setIsRolling] = useState(false);

  const isRollingRef = useRef(false);
  const worldlineRef = useRef(WORLDLINE_INITIAL);
  const rollIntervalRef = useRef<number | null>(null);
  const rollTimeoutRef = useRef<number | null>(null);

  const utcOffsetLabel = useMemo(() => formatUtcOffsetLabel(), []);

  const clearRollTimers = () => {
    if (rollIntervalRef.current !== null) {
      window.clearInterval(rollIntervalRef.current);
      rollIntervalRef.current = null;
    }
    if (rollTimeoutRef.current !== null) {
      window.clearTimeout(rollTimeoutRef.current);
      rollTimeoutRef.current = null;
    }
  };

  useEffect(() => {
    return () => {
      clearRollTimers();
      isRollingRef.current = false;
    };
  }, []);

  const settleWorldline = (target: string) => {
    clearRollTimers();
    worldlineRef.current = target;
    setWorldlineDisplay(target);
    isRollingRef.current = false;
    setIsRolling(false);
    playThemeSfx("nixie", "click");
  };

  const triggerWorldlineShift = () => {
    if (isRollingRef.current) return;

    const target = generateWorldlineTarget(worldlineRef.current);
    setMode("worldline");
    clearRollTimers();
    playThemeSfx("nixie", "confirm");

    const reducedMotion =
      typeof window !== "undefined" &&
      typeof window.matchMedia === "function" &&
      window.matchMedia("(prefers-reduced-motion: reduce)").matches;

    if (reducedMotion) {
      settleWorldline(target);
      return;
    }

    isRollingRef.current = true;
    setIsRolling(true);

    let tick = 0;
    const renderRollFrame = (lockedCount: number) => {
      const chars = target.split("");
      for (let i = 0; i < WORLDLINE_DIGIT_POSITIONS.length; i += 1) {
        const pos = WORLDLINE_DIGIT_POSITIONS[i];
        if (i >= lockedCount) {
          chars[pos] = String(Math.floor(Math.random() * 10));
        }
      }
      setWorldlineDisplay(chars.join(""));
    };

    renderRollFrame(0);
    rollIntervalRef.current = window.setInterval(() => {
      tick += 1;
      const lockedCount = Math.floor(
        (tick / WORLDLINE_ROLL_TICKS) * WORLDLINE_DIGIT_POSITIONS.length
      );
      if (tick >= WORLDLINE_ROLL_TICKS) {
        settleWorldline(target);
        return;
      }
      renderRollFrame(lockedCount);
    }, WORLDLINE_TICK_MS);

    rollTimeoutRef.current = window.setTimeout(() => {
      if (isRollingRef.current) {
        settleWorldline(target);
      }
    }, WORLDLINE_SETTLE_MS);
  };

  const handleSelectClock = () => {
    clearRollTimers();
    isRollingRef.current = false;
    setIsRolling(false);
    setMode("clock");
  };

  const handleSelectWorldline = () => {
    setMode("worldline");
  };

  return (
    <section
      data-auth-stage="nixie"
      data-sl-track
      className={cn(
        "sl-panel sl-nixie-instrument relative w-full p-5 sm:p-6",
        className
      )}
    >
      <span className="sl-hover-fx" aria-hidden="true" />
      {/* Corner antique-brass slotted screws */}
      <BrassScrew className="absolute left-2.5 top-2.5" />
      <BrassScrew className="absolute right-2.5 top-2.5" />
      <BrassScrew className="absolute bottom-2.5 left-2.5" />
      <BrassScrew className="absolute bottom-2.5 right-2.5" />

      {/* Header nameplate */}
      <div className="flex flex-wrap items-start justify-between gap-2 border-b border-[hsl(var(--nixie-brass)/0.38)] pb-3">
        <div className="min-w-0 space-y-1">
          <div className="inline-flex items-center gap-2 font-mono text-[10px] sm:text-[11px] font-semibold uppercase tracking-[0.16em] text-[hsl(var(--nixie-hot))]">
            <span
              aria-hidden="true"
              className="h-1.5 w-1.5 shrink-0 rounded-full bg-[hsl(var(--nixie-glow))] shadow-[0_0_6px_hsl(var(--nixie-glow)/0.9)]"
            />
            <span className="truncate">
              {t("common:authNixieTitle", {
                defaultValue: "SHADOWLENS // SERIES NX-18",
              })}
            </span>
          </div>
          <p className="max-w-[46ch] text-xs leading-relaxed text-muted-foreground">
            {t("common:authNixieSubtitle", {
              defaultValue:
                "Analog Nixie chronometer and deterministic 6-phase adversarial code audit workbench.",
            })}
          </p>
        </div>
        <span className="shrink-0 rounded-sm border border-[hsl(var(--nixie-brass)/0.5)] bg-surface-sunken/90 px-2 py-0.5 font-mono text-[10px] font-medium tabular-nums tracking-[0.12em] text-[hsl(var(--nixie-brass))]">
          {utcOffsetLabel}
        </span>
      </div>

      {/* Fixed-height centered Nixie tube bay */}
      <div className="mt-4 rounded-md border border-[hsl(var(--nixie-brass)/0.32)] bg-surface-sunken/85 px-3 py-3 shadow-[inset_0_2px_10px_rgb(0_0_0_/_0.58)]">
        <div className="flex min-h-[126px] w-full flex-col items-center justify-center">
          <div className="w-full max-w-full overflow-x-auto py-1">
            <div className="mx-auto flex w-max items-center justify-center">
              {mode === "clock" ? (
                <NixieTubeClock size="lg" showSeconds className="shrink-0" />
              ) : (
                <button
                  type="button"
                  data-sfx="none"
                  data-rolling={isRolling ? "true" : "false"}
                  onClick={triggerWorldlineShift}
                  aria-label={t("common:authNixieShift", {
                    defaultValue: "SHIFT WORLDLINE",
                  })}
                  className="shrink-0 cursor-pointer rounded-sm focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[hsl(var(--nixie-brass))]"
                >
                  <NixieTubeNumber
                    value={worldlineDisplay}
                    size="lg"
                    ariaLabel={`${t("common:authNixieModeWorldline", {
                      defaultValue: "WORLDLINE DEMO",
                    })}: ${worldlineDisplay}`}
                  />
                </button>
              )}
            </div>
          </div>

          <div className="mt-1.5 flex h-4 items-center justify-center font-mono text-[9px] uppercase tracking-[0.18em]">
            {mode === "clock" ? (
              <span className="text-muted-foreground">
                {t("common:nixieClockLabel", { defaultValue: "LOCAL TIME" })}
              </span>
            ) : (
              <span className="text-[hsl(var(--nixie-brass))]">
                {t("common:authNixieWorldlineNote", {
                  defaultValue: "INTERACTIVE DIVERGENCE DEMO",
                })}
              </span>
            )}
          </div>
        </div>
      </div>

      {/* Brass rocker controls */}
      <div className="mt-3 flex flex-wrap items-center justify-between gap-2">
        <div className="inline-flex items-center gap-1.5">
          <button
            type="button"
            aria-pressed={mode === "clock"}
            onClick={handleSelectClock}
            className={cn(
              "rounded-sm border px-2.5 py-1 font-mono text-[10px] font-semibold uppercase tracking-[0.12em] transition-colors focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-[hsl(var(--nixie-brass))]",
              mode === "clock"
                ? "border-[hsl(var(--nixie-brass))] bg-[hsl(var(--nixie-brass)/0.18)] text-[hsl(var(--nixie-hot))] shadow-[inset_0_1px_0_rgb(255_235_195_/_0.22)]"
                : "border-border bg-surface-sunken/85 text-muted-foreground hover:border-[hsl(var(--nixie-brass)/0.65)] hover:text-foreground"
            )}
          >
            [
            {t("common:authNixieModeClock", {
              defaultValue: "CLOCK",
            })}
            ]
          </button>
          <button
            type="button"
            aria-pressed={mode === "worldline"}
            onClick={handleSelectWorldline}
            className={cn(
              "rounded-sm border px-2.5 py-1 font-mono text-[10px] font-semibold uppercase tracking-[0.12em] transition-colors focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-[hsl(var(--nixie-brass))]",
              mode === "worldline"
                ? "border-[hsl(var(--nixie-brass))] bg-[hsl(var(--nixie-brass)/0.18)] text-[hsl(var(--nixie-hot))] shadow-[inset_0_1px_0_rgb(255_235_195_/_0.22)]"
                : "border-border bg-surface-sunken/85 text-muted-foreground hover:border-[hsl(var(--nixie-brass)/0.65)] hover:text-foreground"
            )}
          >
            [
            {t("common:authNixieModeWorldline", {
              defaultValue: "WORLDLINE DEMO",
            })}
            ]
          </button>
        </div>

        <button
          type="button"
          data-sfx="none"
          data-rolling={isRolling ? "true" : "false"}
          onClick={triggerWorldlineShift}
          className="rounded-sm border border-[hsl(var(--nixie-brass)/0.8)] bg-[hsl(var(--nixie-glow)/0.12)] px-2.5 py-1 font-mono text-[10px] font-semibold uppercase tracking-[0.12em] text-[hsl(var(--nixie-core))] transition-colors hover:border-[hsl(var(--nixie-glow)/0.85)] hover:bg-[hsl(var(--nixie-glow)/0.2)] focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-[hsl(var(--nixie-glow))]"
        >
          [
          {t("common:authNixieShift", {
            defaultValue: "SHIFT WORLDLINE",
          })}
          ]
        </button>
      </div>

      {/* 6-Phase Adversarial Engine Rail */}
      <div className="mt-4 border-t border-[hsl(var(--nixie-brass)/0.3)] pt-3.5">
        <div className="mb-2.5 flex items-center justify-between gap-2 font-mono text-[10px] uppercase tracking-[0.16em] text-muted-foreground">
          <span>
            {t("common:authPipelineTitle", { defaultValue: "6-PHASE ENGINE" })}
          </span>
          <span className="tabular-nums text-[hsl(var(--nixie-brass))]">
            01 — 06
          </span>
        </div>

        <div className="relative">
          <div
            aria-hidden="true"
            className="pointer-events-none absolute left-4 right-4 top-[9px] h-[2px] rounded-full bg-[hsl(var(--nixie-brass)/0.45)]"
          />
          <ol className="relative grid grid-cols-6 gap-1">
            {PIPELINE_PHASES.map((phase) => (
              <li key={phase.index} className="flex flex-col items-center text-center">
                <span className="flex h-5 w-5 items-center justify-center rounded-full border border-[hsl(var(--nixie-brass)/0.75)] bg-card">
                  <span className="h-1.5 w-1.5 rounded-full bg-[hsl(var(--nixie-glow))] shadow-[0_0_5px_hsl(var(--nixie-glow)/0.85)]" />
                </span>
                <span className="mt-1.5 font-mono text-[10px] font-medium text-foreground">
                  {phase.name}
                </span>
              </li>
            ))}
          </ol>
        </div>
      </div>

      {/* Restrained 2×2 spec plate */}
      <div className="mt-4 grid grid-cols-2 gap-2.5">
        {NIXIE_CAPABILITIES.map((cap) => (
          <div
            key={cap.title}
            className="rounded-md border border-[hsl(var(--nixie-brass)/0.3)] bg-surface-sunken/65 px-3 py-2 shadow-[inset_0_1px_0_rgb(255_225_175_/_0.06)]"
          >
            <div className="font-mono text-[11px] font-medium text-foreground">
              {cap.title}
            </div>
            <div className="mt-0.5 text-[11px] leading-snug text-muted-foreground">
              {cap.detail}
            </div>
          </div>
        ))}
      </div>
    </section>
  );
}

function DaylightAuthStage({ className }: { className?: string }) {
  const { t } = useTranslation();
  const rawId = useId();
  const safeId = rawId.replace(/[^a-zA-Z0-9_-]/g, "");
  const dotGridId = `sl-blueprint-dots-${safeId}`;
  const [hoveredCallout, setHoveredCallout] = useState<number | null>(null);

  const svgRef = useRef<SVGSVGElement | null>(null);
  const crosshairGroupRef = useRef<SVGGElement | null>(null);
  const crossLineXRef = useRef<SVGLineElement | null>(null);
  const crossLineYRef = useRef<SVGLineElement | null>(null);
  const crossBadgeRef = useRef<SVGRectElement | null>(null);
  const crossTextRef = useRef<SVGTextElement | null>(null);

  const handleBlueprintPointerMove = (e: ReactPointerEvent<SVGSVGElement>) => {
    if (e.pointerType === "touch") return;
    const svg = svgRef.current;
    const group = crosshairGroupRef.current;
    const lineX = crossLineXRef.current;
    const lineY = crossLineYRef.current;
    const badge = crossBadgeRef.current;
    const label = crossTextRef.current;
    if (!svg || !group || !lineX || !lineY || !badge || !label) return;

    const rect = svg.getBoundingClientRect();
    if (rect.width <= 0 || rect.height <= 0) return;

    const x = Math.max(0, Math.min(420, ((e.clientX - rect.left) / rect.width) * 420));
    const y = Math.max(0, Math.min(192, ((e.clientY - rect.top) / rect.height) * 192));
    const rx = Math.round(x);
    const ry = Math.round(y);

    lineX.setAttribute("x1", String(x));
    lineX.setAttribute("x2", String(x));
    lineY.setAttribute("y1", String(y));
    lineY.setAttribute("y2", String(y));

    const badgeX = rx > 346 ? rx - 62 : rx + 6;
    const badgeY = ry < 22 ? ry + 6 : ry - 16;
    badge.setAttribute("x", String(badgeX));
    badge.setAttribute("y", String(badgeY));
    label.setAttribute("x", String(badgeX + 28));
    label.setAttribute("y", String(badgeY + 8.5));
    label.textContent = `${String(rx).padStart(3, "0")},${String(ry).padStart(3, "0")}`;
    group.style.opacity = "1";
  };

  const handleBlueprintPointerLeave = () => {
    if (crosshairGroupRef.current) {
      crosshairGroupRef.current.style.opacity = "0";
    }
  };

  return (
    <section
      data-auth-stage="daylight"
      data-sl-track
      className={cn("sl-panel w-full p-5 sm:p-6", className)}
    >
      <span className="sl-hover-fx" aria-hidden="true" />
      {/* Swiss architectural sheet header */}
      <div className="flex items-start justify-between gap-3 border-b border-border pb-3">
        <div className="min-w-0">
          <div className="inline-flex items-center gap-2 font-mono text-[10px] sm:text-[11px] font-semibold uppercase tracking-[0.16em] text-foreground">
            <span aria-hidden="true" className="h-2 w-4 shrink-0 bg-primary" />
            <span className="truncate">
              {t("common:authDaylightTitle", {
                defaultValue: "FIG. 01 — OPTICAL ARCHITECTURE",
              })}
            </span>
          </div>
          <p className="mt-1.5 max-w-[48ch] text-xs leading-relaxed text-muted-foreground">
            {t("common:authDaylightSubtitle", {
              defaultValue:
                "Deterministic index, multi-agent adversarial review, and AGPL-3.0 clean isolation.",
            })}
          </p>
        </div>
        <div className="flex shrink-0 items-center gap-1.5 pt-0.5 font-mono text-[10px] font-semibold uppercase tracking-[0.12em] text-muted-foreground">
          <span
            aria-hidden="true"
            className="h-2 w-2 rounded-full bg-severity-critical"
          />
          <span>REV 04</span>
        </div>
      </div>

      {/* Dotted blueprint technical drawing SVG */}
      <div className="mt-4 overflow-hidden rounded-[3px] border border-border-strong/35 bg-surface-sunken/50">
        <svg
          ref={svgRef}
          role="img"
          aria-label={t("common:authDaylightTitle", {
            defaultValue: "FIG. 01 — OPTICAL ARCHITECTURE",
          })}
          viewBox="0 0 420 192"
          onPointerMove={handleBlueprintPointerMove}
          onPointerLeave={handleBlueprintPointerLeave}
          className="block h-auto w-full cursor-crosshair select-none"
        >
          <defs>
            <pattern
              id={dotGridId}
              width="12"
              height="12"
              patternUnits="userSpaceOnUse"
            >
              <circle
                cx="6"
                cy="6"
                r="0.7"
                fill="hsl(var(--border-strong) / 0.42)"
              />
            </pattern>
          </defs>

          <rect x="0" y="0" width="420" height="192" fill={`url(#${dotGridId})`} />

          {/* Corner drafting crosshairs (+) */}
          {[
            [18, 18],
            [402, 18],
            [18, 174],
            [402, 174],
          ].map(([cx, cy]) => (
            <g
              key={`${cx}-${cy}`}
              stroke="hsl(var(--foreground) / 0.45)"
              strokeWidth="0.9"
            >
              <line x1={cx - 4.5} y1={cy} x2={cx + 4.5} y2={cy} />
              <line x1={cx} y1={cy - 4.5} x2={cx} y2={cy + 4.5} />
            </g>
          ))}

          {/* Optical axis datum line */}
          <line
            x1="34"
            y1="96"
            x2="386"
            y2="96"
            stroke="hsl(var(--border-strong) / 0.72)"
            strokeWidth="0.75"
            strokeDasharray="4 4"
          />
          <line
            x1="210"
            y1="16"
            x2="210"
            y2="176"
            stroke="hsl(var(--border-strong) / 0.6)"
            strokeWidth="0.75"
            strokeDasharray="3 4"
          />

          {/* Dimension line above outer lens */}
          <g stroke="hsl(var(--primary) / 0.65)" strokeWidth="0.8">
            <line x1="150" y1="22" x2="270" y2="22" />
            <line x1="150" y1="18" x2="150" y2="26" />
            <line x1="270" y1="18" x2="270" y2="26" />
            <line
              x1="150"
              y1="26"
              x2="150"
              y2="96"
              strokeDasharray="2 3"
              strokeOpacity="0.45"
            />
            <line
              x1="270"
              y1="26"
              x2="270"
              y2="96"
              strokeDasharray="2 3"
              strokeOpacity="0.45"
            />
          </g>
          <rect x="190" y="15" width="40" height="12" fill="hsl(var(--surface-sunken))" />
          <text
            x="210"
            y="24"
            textAnchor="middle"
            fontFamily="var(--font-code)"
            fontSize="7.5"
            fontWeight="600"
            fill="hsl(var(--primary))"
          >
            Ø 120mm
          </text>

          {/* Concentric optical drafting lens geometry */}
          <circle
            cx="210"
            cy="96"
            r="60"
            fill="hsl(var(--card) / 0.72)"
            stroke="hsl(var(--foreground) / 0.78)"
            strokeWidth="1.2"
          />
          <circle
            cx="210"
            cy="96"
            r="46"
            fill="none"
            stroke="hsl(var(--primary) / 0.62)"
            strokeWidth="1"
            strokeDasharray="3 2.5"
          />
          <circle
            cx="210"
            cy="96"
            r="30"
            fill="hsl(var(--primary) / 0.06)"
            stroke="hsl(var(--primary))"
            strokeWidth="1.1"
          />
          <polygon
            points="210,74 232,96 210,118 188,96"
            fill="none"
            stroke="hsl(var(--foreground) / 0.7)"
            strokeWidth="1"
          />
          {/* Cobalt & vermilion Dieter Rams focal registration marks */}
          <circle cx="210" cy="96" r="4.5" fill="hsl(var(--primary))" />
          <circle cx="270" cy="96" r="3" fill="hsl(var(--severity-critical))" />
          <rect x="148" y="94" width="4" height="4" fill="hsl(var(--primary))" />
          <rect x="208" y="34" width="4" height="4" fill="hsl(var(--foreground))" />

          {/* Orthogonal leader callouts */}
          <g
            fontFamily="var(--font-code)"
            fontSize="7.5"
            letterSpacing="0.06em"
            fill="hsl(var(--foreground))"
          >
            {DAYLIGHT_CALLOUTS.map((callout, idx) => {
              const active = hoveredCallout === idx;
              const dimmed = hoveredCallout !== null && !active;
              return (
                <g
                  key={callout.index}
                  data-callout-index={idx}
                  data-highlighted={active ? "true" : "false"}
                  onMouseEnter={() => setHoveredCallout(idx)}
                  onMouseLeave={() => setHoveredCallout(null)}
                  style={{ opacity: dimmed ? 0.42 : 1 }}
                >
                  <polyline
                    points={callout.points}
                    fill="none"
                    stroke={
                      active
                        ? "hsl(var(--primary))"
                        : "hsl(var(--foreground) / 0.45)"
                    }
                    strokeWidth={active ? "1.35" : "0.75"}
                  />
                  {active && (
                    <circle
                      cx={callout.dotX}
                      cy={callout.dotY}
                      r="5"
                      fill="none"
                      stroke="hsl(var(--primary))"
                      strokeWidth="0.9"
                    />
                  )}
                  <circle
                    cx={callout.dotX}
                    cy={callout.dotY}
                    r={active ? "2.8" : "2"}
                    fill={active ? "hsl(var(--primary))" : callout.dotColor}
                  />
                  <text
                    x={callout.textX}
                    y={callout.titleY}
                    textAnchor={callout.textAnchor}
                    fontWeight="600"
                    fill={
                      active
                        ? "hsl(var(--primary))"
                        : "hsl(var(--foreground))"
                    }
                  >
                    {callout.index} · {callout.label}
                  </text>
                  <text
                    x={callout.textX}
                    y={callout.subY}
                    textAnchor={callout.textAnchor}
                    fill="hsl(var(--muted-foreground))"
                    fontSize="6.5"
                  >
                    {callout.detail}
                  </text>
                </g>
              );
            })}
          </g>

          {/* Bottom title-block spec bar */}
          <text
            x="210"
            y="177"
            textAnchor="middle"
            fontFamily="var(--font-code)"
            fontSize="6.5"
            letterSpacing="0.14em"
            fill="hsl(var(--muted-foreground))"
          >
            SCALE 1:1 · OPTICAL AXIS A—A' · SHADOWLENS
          </text>

          {/* Zero-rerender drafting coordinate crosshair driven via refs */}
          <g
            ref={crosshairGroupRef}
            aria-hidden="true"
            pointerEvents="none"
            style={{ opacity: 0, transition: "opacity 120ms ease-out" }}
          >
            <line
              ref={crossLineXRef}
              x1="0"
              y1="0"
              x2="0"
              y2="192"
              stroke="hsl(var(--primary) / 0.42)"
              strokeWidth="0.65"
              strokeDasharray="2 3"
            />
            <line
              ref={crossLineYRef}
              x1="0"
              y1="0"
              x2="420"
              y2="0"
              stroke="hsl(var(--primary) / 0.42)"
              strokeWidth="0.65"
              strokeDasharray="2 3"
            />
            <rect
              ref={crossBadgeRef}
              x="0"
              y="0"
              width="56"
              height="12"
              rx="1.5"
              fill="hsl(var(--card) / 0.94)"
              stroke="hsl(var(--primary) / 0.55)"
              strokeWidth="0.6"
            />
            <text
              ref={crossTextRef}
              x="28"
              y="8.5"
              textAnchor="middle"
              fontFamily="var(--font-code)"
              fontSize="6.5"
              fontWeight="600"
              fill="hsl(var(--primary))"
            >
              000,000
            </text>
          </g>
        </svg>
      </div>

      {/* Interactive 4-item capability legend paired with blueprint callouts */}
      <div className="mt-3 grid grid-cols-2 gap-2 sm:grid-cols-4">
        {DAYLIGHT_CALLOUTS.map((callout, idx) => {
          const active = hoveredCallout === idx;
          return (
            <button
              key={callout.index}
              type="button"
              data-sfx="none"
              data-callout-legend={idx}
              data-highlighted={active ? "true" : "false"}
              onMouseEnter={() => setHoveredCallout(idx)}
              onMouseLeave={() => setHoveredCallout(null)}
              onFocus={() => setHoveredCallout(idx)}
              onBlur={() => setHoveredCallout(null)}
              className={cn(
                "flex flex-col items-start rounded-[2px] border px-2 py-1.5 text-left transition-colors focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-primary",
                active
                  ? "border-primary bg-primary/5"
                  : "border-border/80 bg-surface-sunken/35 hover:border-primary/55"
              )}
            >
              <span
                className={cn(
                  "font-mono text-[9px] font-semibold uppercase tracking-[0.06em]",
                  active ? "text-primary" : "text-foreground"
                )}
              >
                {callout.index} · {callout.label}
              </span>
              <span className="mt-0.5 truncate font-mono text-[8px] uppercase tracking-[0.04em] text-muted-foreground">
                {callout.detail}
              </span>
            </button>
          );
        })}
      </div>

      {/* Editorial 6-phase numbered index */}
      <ol className="mt-4 grid grid-cols-2 gap-x-4 gap-y-2 sm:grid-cols-3">
        {PIPELINE_PHASES.map((phase) => (
          <li
            key={phase.index}
            className="flex items-baseline gap-2 border-b border-border/85 pb-1.5"
          >
            <span className="font-mono text-[10px] font-semibold tabular-nums text-primary">
              {phase.index}
            </span>
            <span className="font-mono text-[11px] font-semibold uppercase tracking-[0.08em] text-foreground">
              {phase.name}
            </span>
          </li>
        ))}
      </ol>

      {/* Tactile circular dot-matrix calibration strip */}
      <div className="mt-4 flex flex-wrap items-center justify-between gap-3 pt-1">
        <div className="flex items-center gap-2 font-mono text-[10px] font-semibold uppercase tracking-[0.14em] text-muted-foreground">
          <span>
            {t("common:authPipelineTitle", { defaultValue: "6-PHASE ENGINE" })}
          </span>
          <span aria-hidden="true">·</span>
          <span className="tabular-nums text-foreground">100%</span>
        </div>
        <DotMatrixBar
          value={100}
          max={100}
          segments={12}
          tone="primary"
          label={t("common:authPipelineTitle", { defaultValue: "6-PHASE ENGINE" })}
          className="w-auto shrink-0"
        />
      </div>
    </section>
  );
}

export function AuthThemeStage({
  theme,
  className,
}: {
  theme: ThemeName;
  className?: string;
}) {
  switch (theme) {
    case "arcade":
      return <ArcadeAuthStage className={className} />;
    case "tactical":
      return <TacticalAuthStage className={className} />;
    case "daylight":
      return <DaylightAuthStage className={className} />;
    case "nixie":
    default:
      return <NixieAuthStage className={className} />;
  }
}
