/**
 * Optical Launchpad (Splash Screen)
 * Instant, theme-adaptive entry point for the ShadowLens AgentAudit workbench.
 */

import { useState, useRef, useCallback, useEffect } from "react";
import { useTheme } from "next-themes";
import { useNavigate } from "react-router-dom";
import { useTranslation } from "react-i18next";
import { ArrowRight, ClipboardList, CornerDownLeft, Terminal, X } from "lucide-react";
import { ShadowLensLogo, ShadowLensWordmark } from "@/assets/brand/ShadowLensLogo";
import { NixieTubeClock } from "@/components/theme/NixieTubeDisplay";
import { TacticalRadarScope, type RadarBlip } from "@/components/theme/TacticalRadarScope";
import { PixelCoin, PixelSpark } from "@/components/theme/PixelIcons";
import { playThemeSfx } from "@/shared/audio/themeSfx";
import { normalizeTheme, type ThemeName } from "@/shared/config/themes";
import { Button } from "@/components/ui/button";
import { version } from "../../../../package.json";

interface SplashScreenProps {
  onComplete: () => void;
}

interface CommandRecord {
  id: number;
  input: string;
  output?: string;
  isError?: boolean;
}

const HELP_TEXT = [
  "Available commands:",
  "  audit, start, scan  - Start a new Agent security audit",
  "  tasks, recent       - View audit task history",
  "  help                - Show available commands",
  "  clear               - Clear command output",
].join("\n");

// Decorative optical calibration points for the Launchpad reticle (not live scan metrics).
const LAUNCHPAD_CALIBRATION_BLIPS: RadarBlip[] = [
  { angle: 38, radius: 0.72, severity: "normal" },
  { angle: 148, radius: 0.56, severity: "warn" },
  { angle: 266, radius: 0.78, severity: "normal" },
];

export function SplashScreen({ onComplete }: SplashScreenProps) {
  const { t } = useTranslation();
  const { theme, forcedTheme } = useTheme();
  const rawTheme = forcedTheme ?? theme;
  const activeTheme: ThemeName = normalizeTheme(rawTheme);
  const navigate = useNavigate();
  const [commandHistory, setCommandHistory] = useState<CommandRecord[]>([]);
  const [currentInput, setCurrentInput] = useState("");
  const nextIdRef = useRef(1);
  const inputRef = useRef<HTMLInputElement>(null);
  const outputRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    if (outputRef.current) {
      outputRef.current.scrollTop = outputRef.current.scrollHeight;
    }
  }, [commandHistory]);

  const handleStart = useCallback(() => {
    if (activeTheme === "arcade") {
      playThemeSfx("arcade", "coin");
    } else if (activeTheme === "tactical") {
      playThemeSfx("tactical", "radar");
    } else {
      playThemeSfx(activeTheme, "confirm");
    }
    onComplete();
  }, [activeTheme, onComplete]);

  const executeCommand = useCallback(
    (rawCommand: string) => {
      const trimmed = rawCommand.trim();
      if (!trimmed) return;
      const normalized = trimmed.toLowerCase();

      if (normalized === "clear") {
        setCommandHistory([]);
        return;
      }

      if (normalized === "audit" || normalized === "start" || normalized === "scan") {
        setCommandHistory((prev) => [
          ...prev,
          { id: nextIdRef.current++, input: trimmed, output: "Opening audit configuration..." },
        ]);
        handleStart();
        return;
      }

      if (normalized === "tasks" || normalized === "recent") {
        setCommandHistory((prev) => [
          ...prev,
          { id: nextIdRef.current++, input: trimmed, output: "Opening audit task history..." },
        ]);
        navigate("/audit-tasks");
        return;
      }

      if (normalized === "help") {
        setCommandHistory((prev) => [
          ...prev,
          { id: nextIdRef.current++, input: trimmed, output: HELP_TEXT },
        ]);
        return;
      }

      setCommandHistory((prev) => [
        ...prev,
        {
          id: nextIdRef.current++,
          input: trimmed,
          output: `Command not found: ${normalized}. Type 'help' for available commands.`,
          isError: true,
        },
      ]);
    },
    [handleStart, navigate],
  );

  const handleSubmit = (e: React.FormEvent<HTMLFormElement>) => {
    e.preventDefault();
    executeCommand(currentInput);
    setCurrentInput("");
  };

  const subtitle = t("common:launchpadSubtitle", {
    defaultValue:
      "Precision multi-agent code security auditing with deterministic code intelligence and sandboxed verification.",
  });
  const startLabel = t("common:launchpadStartAudit", {
    defaultValue: "Start Security Audit",
  });
  const historyLabel = t("common:launchpadViewTasks", {
    defaultValue: "Audit History",
  });
  const commandPlaceholder = t("common:launchpadQuickCommandPlaceholder", {
    defaultValue: "Quick command: audit, tasks, help...",
  });

  return (
    <div className="splash-launchpad brand-backdrop relative flex min-h-dvh w-full flex-col overflow-y-auto text-foreground">
      <main className="relative z-10 flex flex-1 items-center justify-center px-4 py-12 sm:px-6">
        <section
          data-sl-track
          aria-label="ShadowLens Optical Launchpad"
          className="splash-decoration sl-panel relative w-full max-w-[600px] px-6 py-10 text-center sm:px-10 sm:py-12"
        >
          <span className="sl-hover-fx" aria-hidden="true" />
          {/* Daylight Swiss corner registration crosshairs */}
          {activeTheme === "daylight" && (
            <>
              <span aria-hidden="true" className="pointer-events-none absolute left-3 top-2.5 font-mono text-[11px] leading-none text-muted-foreground/60">+</span>
              <span aria-hidden="true" className="pointer-events-none absolute right-3 top-2.5 font-mono text-[11px] leading-none text-muted-foreground/60">+</span>
              <span aria-hidden="true" className="pointer-events-none absolute bottom-2.5 left-3 font-mono text-[11px] leading-none text-muted-foreground/60">+</span>
              <span aria-hidden="true" className="pointer-events-none absolute bottom-2.5 right-3 font-mono text-[11px] leading-none text-muted-foreground/60">+</span>
            </>
          )}

          {/* Theme Signature Top Strip */}
          {activeTheme === "tactical" && (
            <div className="mb-6 flex items-center justify-center gap-2.5 font-mono text-[11px] uppercase tracking-[0.18em] text-primary">
              <span aria-hidden="true" className="h-1.5 w-1.5 rounded-full bg-primary sl-blip-pulse" />
              <span>{t("common:tacticalRadarOnline", { defaultValue: "OBSIDIAN // READY" })}</span>
              <span aria-hidden="true" className="text-border">|</span>
              <span className="text-muted-foreground">
                {t("common:tacticalSweepActive", { defaultValue: "PRECISION ENGINE ACTIVE" })}
              </span>
            </div>
          )}

          {activeTheme === "arcade" && (
            <div className="splash-arcade-marquee mb-6 inline-flex items-center gap-2 border-2 border-primary/50 bg-surface-sunken/90 px-3.5 py-1.5 font-display text-[11px] uppercase tracking-[0.16em] text-primary">
              <PixelCoin className="size-4 shrink-0 text-primary" />
              <span className="sl-arcade-blink">
                {t("common:arcadeInsertCoin", { defaultValue: "INSERT COIN · PLAYER 1" })}
              </span>
              <PixelSpark className="size-4 shrink-0 text-brand-secondary" />
            </div>
          )}

          {activeTheme === "nixie" && (
            <div
              className="mb-6 inline-flex items-center gap-2 rounded-[var(--radius-pill)] border bg-surface-sunken/80 px-3.5 py-1 font-mono text-[10px] font-semibold uppercase tracking-[0.2em] text-primary"
              style={{ borderColor: "hsl(var(--nixie-brass) / 0.55)" }}
            >
              <span
                aria-hidden="true"
                className="size-1.5 rounded-full"
                style={{
                  backgroundColor: "hsl(var(--nixie-glow))",
                  boxShadow: "0 0 6px hsl(var(--nixie-glow) / 0.72)",
                }}
              />
              <span>{t("common:nixieLabTitle", { defaultValue: "NIXIE LAB // NX-18" })}</span>
            </div>
          )}

          {activeTheme === "daylight" && (
            <div className="mb-6 flex items-center justify-center gap-3 font-mono text-[11px] uppercase tracking-[0.18em] text-primary">
              <span>{t("common:daylightEditorialIndex", { defaultValue: "01 // OVERVIEW" })}</span>
              <span aria-hidden="true" className="h-px w-8 bg-border" />
              <span className="text-muted-foreground">
                {t("common:daylightDraftingBrief", { defaultValue: "PRECISION INDEX" })}
              </span>
            </div>
          )}

          {/* Brand Focal Point */}
          <div className="flex flex-col items-center">
            {activeTheme === "tactical" ? (
              <div className="splash-tactical-reticle relative mb-5 flex h-[168px] w-[168px] items-center justify-center">
                <TacticalRadarScope
                  size={148}
                  blips={LAUNCHPAD_CALIBRATION_BLIPS}
                  className="pointer-events-none"
                />
                <div className="absolute inset-0 flex items-center justify-center">
                  <div className="rounded-xl border border-primary/40 bg-card/85 p-2.5 shadow-sm">
                    <ShadowLensLogo size={72} />
                  </div>
                </div>
              </div>
            ) : activeTheme === "arcade" ? (
              <div className="mb-5 inline-flex items-center gap-4">
                <PixelSpark className="size-5 shrink-0 text-brand-secondary" />
                <div className="inline-flex items-center justify-center border-2 border-primary/70 bg-surface-sunken/90 p-3.5 shadow-[4px_4px_0_rgb(7_4_17/0.88)]">
                  <ShadowLensLogo size={72} />
                </div>
                <PixelSpark className="size-5 shrink-0 text-primary" />
              </div>
            ) : activeTheme === "nixie" ? (
              <div className="splash-nixie-frame relative mb-5 inline-flex items-center justify-center p-4">
                <div className="relative z-10 inline-flex items-center justify-center rounded-xl border border-border/80 bg-surface-sunken/80 p-3.5 shadow-sm backdrop-blur-sm">
                  <ShadowLensLogo size={72} />
                </div>
              </div>
            ) : (
              <div className="mb-5 inline-flex items-center justify-center rounded-xl border border-border bg-surface-sunken/70 p-3.5 shadow-sm">
                <ShadowLensLogo size={72} />
              </div>
            )}

            <ShadowLensWordmark className="font-display text-3xl font-semibold tracking-tight text-foreground sm:text-4xl" />

            <p className="mt-3 max-w-[460px] text-sm leading-relaxed text-muted-foreground sm:text-[15px]">
              {subtitle}
            </p>

            {activeTheme === "daylight" ? (
              <div className="splash-daylight-rule mt-4 w-full max-w-[360px] pb-3 font-mono text-[11px] text-muted-foreground">
                <span>v{version}</span>
                <span aria-hidden="true" className="mx-2 text-border">·</span>
                <span>6-Phase Adversarial Engine</span>
              </div>
            ) : (
              <div className="mt-3 inline-flex items-center gap-2 rounded-[var(--radius-pill)] border border-border/80 bg-surface-sunken/80 px-3 py-1 font-mono text-[11px] text-muted-foreground">
                <span aria-hidden="true" className="size-1.5 rounded-full bg-brand-secondary" />
                <span>v{version}</span>
                <span aria-hidden="true" className="text-border">·</span>
                <span>6-Phase Adversarial Engine</span>
              </div>
            )}

            {activeTheme === "nixie" && (
              <div className="mt-4 flex flex-col items-center gap-1.5">
                <NixieTubeClock size="sm" showSeconds />
                <span className="font-mono text-[9px] uppercase tracking-[0.2em] text-muted-foreground/80">
                  {t("common:nixieClockLabel", { defaultValue: "LOCAL TIME" })}
                </span>
              </div>
            )}
          </div>

          {/* Arcade PRESS START blinking cue */}
          {activeTheme === "arcade" && (
            <p className="mt-6 font-display text-xs uppercase tracking-[0.22em] text-brand-secondary sl-arcade-blink">
              {t("common:arcadePressStart", { defaultValue: "PRESS START" })}
            </p>
          )}

          {/* Primary & Secondary Actions */}
          <div className={`${activeTheme === "arcade" ? "mt-3" : "mt-8"} flex flex-col items-center justify-center gap-3 sm:flex-row`}>
            <Button
              type="button"
              size="lg"
              data-sfx="none"
              onClick={handleStart}
              className={
                activeTheme === "arcade"
                  ? "w-full gap-2 border-2 border-primary bg-primary px-6 font-display text-xs uppercase tracking-wider text-primary-foreground shadow-[0_4px_0_hsl(var(--border-strong,var(--border)))] transition-transform active:translate-y-0.5 sm:w-auto"
                  : "w-full gap-2 px-6 font-medium shadow-sm sm:w-auto"
              }
            >
              {activeTheme === "arcade" && <PixelCoin className="size-4 shrink-0" />}
              <span>{startLabel}</span>
              <ArrowRight className="size-4" aria-hidden="true" />
            </Button>

            <Button
              type="button"
              size="lg"
              variant="outline"
              onClick={() => navigate("/audit-tasks")}
              className="w-full gap-2 border-border bg-card/70 px-5 text-foreground hover:bg-surface-hover sm:w-auto"
            >
              <ClipboardList className="size-4 text-muted-foreground" aria-hidden="true" />
              <span>{historyLabel}</span>
            </Button>
          </div>

          {/* Compact Quick-Command Bar */}
          <div className="mx-auto mt-8 w-full max-w-[440px] text-left">
            <form
              onSubmit={handleSubmit}
              className="flex items-center gap-2 rounded-lg border border-border bg-surface-sunken/90 px-3 py-2 font-mono text-xs transition-colors focus-within:border-primary/60 focus-within:ring-2 focus-within:ring-primary/20"
            >
              <Terminal className="size-3.5 shrink-0 text-primary" aria-hidden="true" />
              <input
                ref={inputRef}
                type="text"
                value={currentInput}
                onChange={(e) => setCurrentInput(e.target.value)}
                placeholder={commandPlaceholder}
                aria-label={commandPlaceholder}
                spellCheck={false}
                autoComplete="off"
                className="min-w-0 flex-1 bg-transparent font-mono text-xs text-foreground placeholder:text-muted-foreground focus:outline-none"
              />
              <button
                type="submit"
                aria-label="Run command"
                className="inline-flex size-6 shrink-0 items-center justify-center rounded border border-border/80 bg-card text-muted-foreground transition-colors hover:border-primary/40 hover:text-foreground"
              >
                <CornerDownLeft className="size-3" aria-hidden="true" />
              </button>
            </form>

            {commandHistory.length > 0 && (
              <div className="mt-2.5 overflow-hidden rounded-lg border border-border bg-surface-sunken/95 font-mono text-xs">
                <div className="flex items-center justify-between border-b border-border/80 bg-card/60 px-3 py-1.5 text-[11px] text-muted-foreground">
                  <span>Output</span>
                  <button
                    type="button"
                    onClick={() => setCommandHistory([])}
                    aria-label="Clear command output"
                    className="inline-flex items-center gap-1 rounded px-1.5 py-0.5 text-muted-foreground transition-colors hover:bg-surface-hover hover:text-foreground"
                  >
                    <X className="size-3" aria-hidden="true" />
                    <span>Clear</span>
                  </button>
                </div>
                <div
                  ref={outputRef}
                  role="log"
                  aria-live="polite"
                  className="custom-scrollbar max-h-44 space-y-2 overflow-y-auto p-3"
                >
                  {commandHistory.map((entry) => (
                    <div key={entry.id} className="space-y-1">
                      <div className="flex items-center gap-1.5 text-foreground">
                        <span className="text-primary" aria-hidden="true">$</span>
                        <span>{entry.input}</span>
                      </div>
                      {entry.output && (
                        <pre
                          className={`whitespace-pre-wrap pl-4 font-mono text-[11px] leading-relaxed ${
                            entry.isError ? "text-severity-critical" : "text-muted-foreground"
                          }`}
                        >
                          {entry.output}
                        </pre>
                      )}
                    </div>
                  ))}
                </div>
              </div>
            )}
          </div>

          {/* Nixie telemetry footer */}
          {activeTheme === "nixie" && (
            <div className="mt-7 flex items-center justify-center gap-2.5 border-t border-border/50 pt-4 font-mono text-[10px] uppercase tracking-[0.18em] text-muted-foreground/80">
              <span className="inline-flex items-center gap-1">
                <span
                  aria-hidden="true"
                  className="h-1 w-1 rounded-full"
                  style={{ backgroundColor: "hsl(var(--nixie-brass))" }}
                />
                <span>TUBES LOCKED</span>
              </span>
              <span aria-hidden="true" className="text-border">·</span>
              <span className="inline-flex items-center gap-1">
                <span
                  aria-hidden="true"
                  className="h-1 w-1 rounded-full"
                  style={{
                    backgroundColor: "hsl(var(--nixie-glow))",
                    boxShadow: "0 0 4px hsl(var(--nixie-glow) / 0.7)",
                  }}
                />
                <span>DETERMINISTIC</span>
              </span>
              <span aria-hidden="true" className="text-border">·</span>
              <span className="inline-flex items-center gap-1">
                <span
                  aria-hidden="true"
                  className="h-1 w-1 rounded-full"
                  style={{ backgroundColor: "hsl(var(--brand-secondary))" }}
                />
                <span>SANDBOXED</span>
              </span>
            </div>
          )}
        </section>
      </main>
    </div>
  );
}

export default SplashScreen;
