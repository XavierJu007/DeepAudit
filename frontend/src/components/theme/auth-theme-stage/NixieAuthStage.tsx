import { useEffect, useMemo, useRef, useState } from "react";
import { useTranslation } from "react-i18next";
import {
  NixieTubeClock,
  NixieTubeNumber,
} from "@/components/theme/NixieTubeDisplay";
import { playThemeSfx } from "@/shared/audio/themeSfx";
import { cn } from "@/shared/utils/utils";
import { PIPELINE_PHASES } from "./constants";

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

const WORLDLINE_INITIAL = "1.048596";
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
        fill="hsl(var(--nixie-brass) / 0.2)"
        stroke="hsl(var(--nixie-brass) / 0.68)"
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

export function NixieAuthStage({ className }: { className?: string }) {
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
        (tick / WORLDLINE_ROLL_TICKS) * WORLDLINE_DIGIT_POSITIONS.length,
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
        className,
      )}
    >
      <span className="sl-hover-fx" aria-hidden="true" />
      <BrassScrew className="absolute left-2.5 top-2.5" />
      <BrassScrew className="absolute right-2.5 top-2.5" />
      <BrassScrew className="absolute bottom-2.5 left-2.5" />
      <BrassScrew className="absolute bottom-2.5 right-2.5" />

      {/* Header nameplate with subtle brushed-brass serial plate */}
      <div className="flex flex-wrap items-start justify-between gap-2 border-b border-[hsl(var(--nixie-brass)/0.36)] pb-3">
        <div className="min-w-0 space-y-1">
          <div className="inline-flex items-center gap-2 font-mono text-[10px] sm:text-[11px] font-semibold uppercase tracking-[0.16em] text-[hsl(var(--nixie-hot))]">
            <span
              aria-hidden="true"
              className="h-1.5 w-1.5 shrink-0 rounded-full bg-[hsl(var(--nixie-glow))] shadow-[0_0_8px_hsl(var(--nixie-glow)/0.9)]"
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
        <div className="flex shrink-0 flex-col items-end gap-1">
          <span className="font-mono text-[10px] font-medium tabular-nums tracking-[0.12em] text-[hsl(var(--nixie-brass))]">
            SL-IN18 // REV 04
          </span>
          <span className="font-mono text-[9px] tabular-nums tracking-[0.12em] text-muted-foreground">
            {utcOffsetLabel}
          </span>
        </div>
      </div>

      {/* Smoked-glass IN-18 Nixie tube housing bay */}
      <div className="mt-4 rounded-md border border-[hsl(var(--nixie-brass)/0.34)] bg-surface-sunken/95 px-3 py-3 shadow-[inset_0_2px_14px_rgb(0_0_0_/_0.72)]">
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
                ? "border-[hsl(var(--nixie-brass))] bg-[hsl(var(--nixie-brass)/0.18)] text-[hsl(var(--nixie-hot))] shadow-[inset_0_1px_0_rgb(255_235_195_/_0.2)]"
                : "border-border bg-surface-sunken/85 text-muted-foreground hover:border-[hsl(var(--nixie-brass)/0.65)] hover:text-foreground",
            )}
          >
            [{t("common:authNixieModeClock", { defaultValue: "CLOCK" })}]
          </button>
          <button
            type="button"
            aria-pressed={mode === "worldline"}
            onClick={handleSelectWorldline}
            className={cn(
              "rounded-sm border px-2.5 py-1 font-mono text-[10px] font-semibold uppercase tracking-[0.12em] transition-colors focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-[hsl(var(--nixie-brass))]",
              mode === "worldline"
                ? "border-[hsl(var(--nixie-brass))] bg-[hsl(var(--nixie-brass)/0.18)] text-[hsl(var(--nixie-hot))] shadow-[inset_0_1px_0_rgb(255_235_195_/_0.2)]"
                : "border-border bg-surface-sunken/85 text-muted-foreground hover:border-[hsl(var(--nixie-brass)/0.65)] hover:text-foreground",
            )}
          >
            [{t("common:authNixieModeWorldline", { defaultValue: "WORLDLINE DEMO" })}]
          </button>
        </div>

        <button
          type="button"
          data-sfx="none"
          data-rolling={isRolling ? "true" : "false"}
          onClick={triggerWorldlineShift}
          className="rounded-sm border border-[hsl(var(--nixie-brass)/0.8)] bg-[hsl(var(--nixie-glow)/0.14)] px-2.5 py-1 font-mono text-[10px] font-semibold uppercase tracking-[0.12em] text-[hsl(var(--nixie-core))] transition-colors hover:border-[hsl(var(--nixie-glow)/0.85)] hover:bg-[hsl(var(--nixie-glow)/0.22)] focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-[hsl(var(--nixie-glow))]"
        >
          [{t("common:authNixieShift", { defaultValue: "SHIFT WORLDLINE" })}]
        </button>
      </div>

      {/* 6-Phase brass conduit rail */}
      <div className="mt-4 border-t border-[hsl(var(--nixie-brass)/0.28)] pt-3.5">
        <div className="mb-2.5 flex items-center justify-between gap-2 font-mono text-[10px] uppercase tracking-[0.16em] text-muted-foreground">
          <span>{t("common:authPipelineTitle", { defaultValue: "6-PHASE ENGINE" })}</span>
          <span className="tabular-nums text-[hsl(var(--nixie-brass))]">01 — 06</span>
        </div>

        <div className="relative">
          <div
            aria-hidden="true"
            className="pointer-events-none absolute left-4 right-4 top-[9px] h-[2px] rounded-full bg-[hsl(var(--nixie-brass)/0.42)]"
          />
          <ol className="relative grid grid-cols-6 gap-1">
            {PIPELINE_PHASES.map((phase) => (
              <li key={phase.index} className="flex flex-col items-center text-center">
                <span className="flex h-5 w-5 items-center justify-center rounded-full border border-[hsl(var(--nixie-brass)/0.72)] bg-card">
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

      {/* Restrained 2×2 spec grid */}
      <div className="mt-4 border-t border-[hsl(var(--nixie-brass)/0.28)] pt-3.5 grid grid-cols-2 gap-x-6 gap-y-3">
        {NIXIE_CAPABILITIES.map((cap) => (
          <div key={cap.title} className="min-w-0">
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
