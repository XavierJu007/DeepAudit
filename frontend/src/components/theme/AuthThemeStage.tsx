import { useEffect, useMemo, useRef, useState } from "react";
import { useTranslation } from "react-i18next";
import { ArcadePixelBattle } from "@/components/theme/ArcadePixelBattle";
import { DotMatrixBar } from "@/components/theme/DotMatrixDisplay";
import {
  NixieTubeClock,
  NixieTubeNumber,
} from "@/components/theme/NixieTubeDisplay";
import {
  PixelCoin,
  PixelShield,
  PixelSpark,
} from "@/components/theme/PixelIcons";
import { playThemeSfx } from "@/shared/audio/themeSfx";
import type { ThemeName } from "@/shared/config/themes";
import { cn } from "@/shared/utils/utils";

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

const OBSIDIAN_FINDINGS = [
  {
    id: "sqli",
    title: "SQL Injection · parameterized query",
    location: "db/queries.py:42",
    severity: "Critical",
    severityClass: "bg-severity-critical",
    badgeClass: "border-severity-critical/30 bg-severity-critical/10 text-severity-critical",
    status: "Grounded",
    hunk: "@@ -40,3 +40,3 @@",
    removed: `-  cursor.execute(f"SELECT * FROM users WHERE id = {uid}")`,
    added: `+  cursor.execute("SELECT * FROM users WHERE id = %s", (uid,))`,
  },
  {
    id: "ssrf",
    title: "SSRF Redirect · outbound allowlist",
    location: "api/webhook.py:118",
    severity: "High",
    severityClass: "bg-severity-high",
    badgeClass: "border-severity-high/30 bg-severity-high/10 text-severity-high",
    status: "Re-anchored",
    hunk: "@@ -116,3 +116,3 @@",
    removed: `-  return httpx.get(payload.callback_url)`,
    added: `+  return httpx.get(verify_allowed_host(payload.callback_url))`,
  },
  {
    id: "path",
    title: "Path Traversal · canonical root check",
    location: "core/export.py:77",
    severity: "Medium",
    severityClass: "bg-warning",
    badgeClass: "border-warning/30 bg-warning/10 text-warning",
    status: "Needs review",
    hunk: "@@ -75,3 +75,3 @@",
    removed: `-  target = EXPORT_DIR / req.filename`,
    added: `+  target = resolve_within(EXPORT_DIR, req.filename)`,
  },
] as const;

const DAYLIGHT_INDEX_ITEMS = [
  {
    index: "01",
    label: "AST Index",
    detail: "Tree-sitter + FTS5",
  },
  {
    index: "02",
    label: "Adversarial",
    detail: "Critic / Verifier",
  },
  {
    index: "03",
    label: "HardGate",
    detail: "Disk-anchored proof",
  },
  {
    index: "04",
    label: "AGPL-3.0",
    detail: "Isolated extension",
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

function ArcadeAuthStage({ className }: { className?: string }) {
  const { t } = useTranslation();

  return (
    <section
      data-auth-stage="arcade"
      data-sl-track
      className={cn(
        "sl-panel relative w-full border-2 border-[#5B4F43] bg-[#1D1B26] p-4 sm:p-5 shadow-[inset_0_0_0_2px_#121118,inset_0_0_0_3px_hsl(40_45%_72%_/_0.45),4px_4px_0_#07060B]",
        className,
      )}
    >
      <span className="sl-hover-fx" aria-hidden="true" />
      {/* Gold pixel dialog rivets */}
      <span aria-hidden="true" className="pointer-events-none absolute left-2 top-2 h-1.5 w-1.5 bg-[#F2B84B]" />
      <span aria-hidden="true" className="pointer-events-none absolute right-2 top-2 h-1.5 w-1.5 bg-[#F2B84B]" />
      <span aria-hidden="true" className="pointer-events-none absolute bottom-2 left-2 h-1.5 w-1.5 bg-[#F2B84B]" />
      <span aria-hidden="true" className="pointer-events-none absolute bottom-2 right-2 h-1.5 w-1.5 bg-[#F2B84B]" />

      {/* Cozy Eastward RPG marquee header */}
      <div className="mb-3 flex flex-wrap items-center justify-between gap-2 border-b-2 border-[#5B4F43] pb-2.5">
        <div className="inline-flex items-center gap-2 border-2 border-[#D8C297]/55 bg-[#121118] px-2.5 py-1 shadow-[2px_2px_0_#07060B]">
          <PixelCoin className="h-3.5 w-3.5 shrink-0 text-[#F2B84B]" />
          <span className="font-display text-[10px] sm:text-[11px] font-semibold uppercase tracking-wider text-[#F6ECD9]">
            {t("common:authArcadeCabinetHeader", {
              defaultValue: "INSERT COIN · CODE AUDIT CABINET",
            })}
          </span>
          <PixelSpark className="h-3 w-3 shrink-0 text-[#52C78B]" />
          <span
            aria-hidden="true"
            className="sl-arcade-blink inline-block h-2.5 w-1.5 bg-[#F2B84B]"
          />
        </div>
        <span className="font-mono text-[10px] uppercase tracking-[0.14em] text-[#D8C297]">
          LV.06
        </span>
      </div>

      {/* Interactive Eastward 16-bit night-alley battle */}
      <ArcadePixelBattle />

      {/* RPG HP / EXP readout strip */}
      <div className="mt-3 grid grid-cols-2 gap-3 border-2 border-[#5B4F43] bg-[#121118]/90 px-3 py-2">
        <div className="space-y-1">
          <div className="flex items-center justify-between font-mono text-[10px] uppercase tracking-wider">
            <span className="font-semibold text-[#52C78B]">HP</span>
            <span className="tabular-nums text-[#F6ECD9]">96/100</span>
          </div>
          <DotMatrixBar value={96} max={100} segments={10} tone="secondary" label="HP" />
        </div>
        <div className="space-y-1">
          <div className="flex items-center justify-between font-mono text-[10px] uppercase tracking-wider">
            <span className="font-semibold text-[#F2B84B]">EXP</span>
            <span className="tabular-nums text-[#F6ECD9]">84%</span>
          </div>
          <DotMatrixBar value={84} max={100} segments={10} tone="primary" label="EXP" />
        </div>
      </div>

      {/* 3-item warm parchment-beveled RPG feature strip */}
      <div className="mt-3 grid grid-cols-3 gap-2">
        <div className="flex items-center justify-center gap-1.5 border-2 border-[#5B4F43] bg-[#121118]/85 px-2 py-2 shadow-[2px_2px_0_#07060B]">
          <PixelShield className="h-3.5 w-3.5 shrink-0 text-[#52C78B]" />
          <span className="truncate font-display text-[10px] font-semibold uppercase tracking-wide text-[#F6ECD9]">
            {t("common:authArcadeChipAst", { defaultValue: "AST SCAN" })}
          </span>
        </div>
        <div className="flex items-center justify-center gap-1.5 border-2 border-[#5B4F43] bg-[#121118]/85 px-2 py-2 shadow-[2px_2px_0_#07060B]">
          <PixelSpark className="h-3.5 w-3.5 shrink-0 text-[#F2B84B]" />
          <span className="truncate font-display text-[10px] font-semibold uppercase tracking-wide text-[#F6ECD9]">
            {t("common:authArcadeChipMultiAgent", { defaultValue: "6-PHASE AI" })}
          </span>
        </div>
        <div className="flex items-center justify-center gap-1.5 border-2 border-[#5B4F43] bg-[#121118]/85 px-2 py-2 shadow-[2px_2px_0_#07060B]">
          <PixelCoin className="h-3.5 w-3.5 shrink-0 text-[#F2B84B]" />
          <span className="truncate font-display text-[10px] font-semibold uppercase tracking-wide text-[#F6ECD9]">
            {t("common:authArcadeChipSandbox", { defaultValue: "SANDBOX POC" })}
          </span>
        </div>
      </div>
    </section>
  );
}

function ObsidianAuthStage({ className }: { className?: string }) {
  const { t } = useTranslation();
  const [selectedIndex, setSelectedIndex] = useState(0);
  const activeFinding = OBSIDIAN_FINDINGS[selectedIndex] ?? OBSIDIAN_FINDINGS[0];

  return (
    <section
      data-auth-stage="tactical"
      data-sl-track
      className={cn(
        "sl-panel w-full overflow-hidden rounded-[10px] border border-border bg-card shadow-[inset_0_1px_0_rgb(255_255_255_/_0.055),0_20px_48px_rgb(0_0_0_/_0.58)]",
        className,
      )}
    >
      <span className="sl-hover-fx" aria-hidden="true" />
      {/* Linear × Raycast command palette chrome header */}
      <div className="flex items-center justify-between gap-3 border-b border-border bg-surface-sunken/70 px-4 py-3">
        <div className="flex min-w-0 items-center gap-2.5">
          <div className="flex items-center gap-1.5" aria-hidden="true">
            <span className="h-2.5 w-2.5 rounded-full bg-border-strong/70" />
            <span className="h-2.5 w-2.5 rounded-full bg-border-strong/50" />
            <span className="h-2.5 w-2.5 rounded-full bg-border-strong/35" />
          </div>
          <span className="h-3.5 w-px bg-border" aria-hidden="true" />
          <span className="truncate font-sans text-xs font-medium tracking-[-0.01em] text-foreground">
            {t("common:authTacticalTitle", {
              defaultValue: "ShadowLens · Audit Triage",
            })}
          </span>
        </div>
        <kbd className="shrink-0 rounded border border-border bg-surface-raised px-1.5 py-0.5 font-mono text-[10px] font-medium text-muted-foreground shadow-[inset_0_-1px_0_rgb(0_0_0_/_0.35)]">
          ⌘K
        </kbd>
      </div>

      {/* Subtle command search line */}
      <div className="flex items-center justify-between gap-2 border-b border-border px-4 py-2.5 text-xs text-muted-foreground">
        <div className="flex min-w-0 items-center gap-2">
          <span className="h-1.5 w-1.5 shrink-0 rounded-full bg-primary" aria-hidden="true" />
          <span className="truncate">Filter verified findings by file, CWE, or grounding…</span>
        </div>
        <span className="shrink-0 font-mono text-[10px] tabular-nums text-muted-foreground/80">
          3 / 3
        </span>
      </div>

      {/* Crisp hairline command list */}
      <div role="listbox" aria-label="Audit triage preview" className="divide-y divide-border/70">
        {OBSIDIAN_FINDINGS.map((finding, idx) => {
          const isSelected = idx === selectedIndex;
          return (
            <button
              key={finding.id}
              type="button"
              role="option"
              aria-selected={isSelected}
              data-finding-index={idx}
              data-highlighted={isSelected ? "true" : "false"}
              onMouseEnter={() => setSelectedIndex(idx)}
              onFocus={() => setSelectedIndex(idx)}
              onClick={() => setSelectedIndex(idx)}
              className={cn(
                "flex w-full items-center justify-between gap-3 px-4 py-2.5 text-left transition-colors focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-inset focus-visible:ring-primary",
                isSelected ? "bg-surface-selected" : "hover:bg-surface-hover/60",
              )}
            >
              <div className="flex min-w-0 items-center gap-2.5">
                <span
                  aria-hidden="true"
                  className={cn(
                    "h-1.5 w-1.5 shrink-0 rounded-full transition-colors",
                    isSelected ? "bg-primary shadow-[0_0_8px_hsl(var(--primary)/0.65)]" : finding.severityClass,
                  )}
                />
                <span
                  className={cn(
                    "truncate text-xs font-medium tracking-[-0.01em]",
                    isSelected ? "text-foreground" : "text-muted-foreground",
                  )}
                >
                  {finding.title}
                </span>
              </div>
              <div className="flex shrink-0 items-center gap-2">
                <span className="hidden font-mono text-[10px] tabular-nums text-muted-foreground sm:inline">
                  {finding.location}
                </span>
                <span className={cn("rounded border px-1.5 py-0.5 text-[10px] font-medium", finding.badgeClass)}>
                  {finding.severity}
                </span>
              </div>
            </button>
          );
        })}
      </div>

      {/* Live grounded finding diff preview */}
      <div className="border-t border-border bg-surface-sunken/85 px-4 py-3.5">
        <div className="mb-2 flex items-center justify-between gap-2">
          <div className="flex min-w-0 items-center gap-2 font-mono text-[10px] text-muted-foreground">
            <span className="truncate text-foreground">{activeFinding.location}</span>
            <span aria-hidden="true" className="text-border-strong">·</span>
            <span className="tabular-nums">{activeFinding.hunk}</span>
          </div>
          <span className="shrink-0 rounded-full border border-primary/30 bg-primary/10 px-2 py-0.5 text-[10px] font-medium text-primary">
            {activeFinding.status}
          </span>
        </div>
        <div className="overflow-x-auto rounded-md border border-border bg-background/80 font-mono text-[11px] leading-relaxed">
          <div className="bg-diff-remove-bg px-3 py-1 text-diff-remove whitespace-pre">
            {activeFinding.removed}
          </div>
          <div className="bg-diff-add-bg px-3 py-1 text-diff-add whitespace-pre">
            {activeFinding.added}
          </div>
        </div>
      </div>

      {/* Quiet Linear telemetry footer */}
      <div className="flex flex-wrap items-center justify-between gap-3 border-t border-border px-4 py-2.5 text-[11px] text-muted-foreground">
        <div className="flex items-center gap-3 tabular-nums">
          <span>
            <strong className="font-medium text-foreground">06</strong>{" "}
            {t("common:authTacticalPhases", { defaultValue: "phases" })}
          </span>
          <span aria-hidden="true" className="h-3 w-px bg-border" />
          <span>
            <strong className="font-medium text-foreground">20+</strong>{" "}
            {t("common:authTacticalProviders", { defaultValue: "providers" })}
          </span>
          <span aria-hidden="true" className="hidden h-3 w-px bg-border sm:inline" />
          <span className="hidden sm:inline">Disk-anchored</span>
        </div>
        <span className="inline-flex items-center gap-1.5 rounded border border-border bg-surface-raised px-2 py-0.5 font-mono text-[10px] tabular-nums text-foreground">
          <span aria-hidden="true" className="h-1.5 w-1.5 rounded-full bg-primary" />
          0.3s
        </span>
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
          <span className="rounded-sm border border-[hsl(var(--nixie-brass)/0.5)] bg-surface-sunken/90 px-2 py-0.5 font-mono text-[10px] font-medium tabular-nums tracking-[0.12em] text-[hsl(var(--nixie-brass))]">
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

      {/* Restrained 2×2 spec plate */}
      <div className="mt-4 grid grid-cols-2 gap-2.5">
        {NIXIE_CAPABILITIES.map((cap) => (
          <div
            key={cap.title}
            className="rounded-md border border-[hsl(var(--nixie-brass)/0.28)] bg-surface-sunken/65 px-3 py-2 shadow-[inset_0_1px_0_rgb(255_225_175_/_0.05)]"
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
  const [hoveredIndex, setHoveredIndex] = useState<number | null>(null);

  return (
    <section
      data-auth-stage="daylight"
      data-sl-track
      className={cn(
        "sl-panel w-full rounded-[12px] border border-border bg-card p-6 sm:p-7 shadow-[0_1px_3px_rgb(20_20_19_/_0.04),0_18px_40px_rgb(20_20_19_/_0.04)]",
        className,
      )}
    >
      <span className="sl-hover-fx" aria-hidden="true" />
      {/* Serene Claude editorial header */}
      <div className="space-y-3 border-b border-border pb-5">
        <div className="flex items-center justify-between gap-2 text-[11px] font-medium text-muted-foreground">
          <span className="inline-flex items-center gap-2 tracking-[0.04em]">
            <span aria-hidden="true" className="h-[2px] w-7 bg-primary" />
            <span>
              {t("common:authDaylightTitle", {
                defaultValue: "FIG. 01 — OPTICAL ARCHITECTURE",
              })}
            </span>
          </span>
          <span className="font-mono text-[10px] uppercase tracking-[0.1em] text-muted-foreground">
            Rev 04
          </span>
        </div>

        <h2 className="font-display text-[26px] sm:text-[30px] font-medium leading-[1.16] tracking-[-0.025em] text-foreground">
          Every security finding grounded to exact source lines.
        </h2>

        <p className="max-w-[50ch] text-sm leading-relaxed text-muted-foreground">
          {t("common:authDaylightSubtitle", {
            defaultValue:
              "Deterministic index, multi-agent adversarial review, and AGPL-3.0 clean isolation.",
          })}
        </p>
      </div>

      {/* Minimalist warm cream code-finding specimen card */}
      <article className="mt-5 rounded-lg border border-border border-l-2 border-l-primary bg-surface-sunken/85 p-4">
        <div className="mb-2.5 flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2 font-mono text-[11px] text-foreground">
            <span className="font-medium">auth/session.py:88</span>
            <span aria-hidden="true" className="text-border-strong">·</span>
            <span className="text-muted-foreground">CWE-384</span>
          </div>
          <span className="inline-flex items-center gap-1.5 rounded-full border border-primary/25 bg-card px-2 py-0.5 text-[10px] font-medium text-primary">
            <span aria-hidden="true" className="h-1.5 w-1.5 rounded-full bg-primary" />
            Verified on disk
          </span>
        </div>
        <div className="overflow-x-auto rounded-md border border-border bg-card font-mono text-[11px] leading-relaxed">
          <div className="border-b border-border/60 bg-diff-remove-bg px-3 py-1.5 text-diff-remove whitespace-pre">
            -  session.bind(request.cookies.get("sid"))
          </div>
          <div className="bg-diff-add-bg px-3 py-1.5 text-diff-add whitespace-pre">
            +  session.rotate_and_bind(verify_csrf(request))
          </div>
        </div>
        <p className="mt-2.5 text-xs leading-relaxed text-muted-foreground">
          Session identifier is rotated immediately after credential verification, preventing fixation across privilege boundaries.
        </p>
      </article>

      {/* Quiet interactive 4-item capability strip */}
      <div className="mt-4 grid grid-cols-2 gap-2 sm:grid-cols-4">
        {DAYLIGHT_INDEX_ITEMS.map((item, idx) => {
          const active = hoveredIndex === idx;
          return (
            <button
              key={item.index}
              type="button"
              data-sfx="none"
              data-callout-legend={idx}
              data-highlighted={active ? "true" : "false"}
              onMouseEnter={() => setHoveredIndex(idx)}
              onMouseLeave={() => setHoveredIndex(null)}
              onFocus={() => setHoveredIndex(idx)}
              onBlur={() => setHoveredIndex(null)}
              className={cn(
                "flex flex-col items-start rounded-md border px-2.5 py-2 text-left transition-colors focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-primary",
                active
                  ? "border-primary/60 bg-surface-selected/70"
                  : "border-border bg-surface-sunken/40 hover:border-border-strong",
              )}
            >
              <span
                className={cn(
                  "text-[11px] font-medium",
                  active ? "text-primary" : "text-foreground",
                )}
              >
                <span className="mr-1 font-mono text-[10px] tabular-nums text-primary">
                  {item.index}
                </span>
                {item.label}
              </span>
              <span className="mt-0.5 truncate text-[10px] text-muted-foreground">
                {item.detail}
              </span>
            </button>
          );
        })}
      </div>

      {/* Editorial 6-phase numbered index */}
      <ol className="mt-5 grid grid-cols-2 gap-x-5 gap-y-2 sm:grid-cols-3">
        {PIPELINE_PHASES.map((phase) => (
          <li
            key={phase.index}
            className="flex items-baseline gap-2 border-b border-border/80 pb-1.5"
          >
            <span className="font-mono text-[10px] font-medium tabular-nums text-primary">
              {phase.index}
            </span>
            <span className="font-display text-sm font-medium text-foreground">
              {phase.name}
            </span>
          </li>
        ))}
      </ol>

      {/* Calm terracotta circular calibration strip */}
      <div className="mt-4 flex flex-wrap items-center justify-between gap-3 pt-1">
        <div className="flex items-center gap-2 text-[11px] font-medium text-muted-foreground">
          <span>{t("common:authPipelineTitle", { defaultValue: "6-PHASE ENGINE" })}</span>
          <span aria-hidden="true">·</span>
          <span className="font-mono tabular-nums text-foreground">100%</span>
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
      return <ObsidianAuthStage className={className} />;
    case "daylight":
      return <DaylightAuthStage className={className} />;
    case "nixie":
    default:
      return <NixieAuthStage className={className} />;
  }
}
