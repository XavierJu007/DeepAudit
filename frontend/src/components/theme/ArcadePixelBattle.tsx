import {
  useCallback,
  useEffect,
  useRef,
  useState,
  type PointerEvent as ReactPointerEvent,
} from "react";
import { useTranslation } from "react-i18next";
import { DotMatrixNumber } from "@/components/theme/DotMatrixDisplay";
import { playThemeSfx } from "@/shared/audio/themeSfx";
import { cn } from "@/shared/utils/utils";
import { CANVAS_H, CANVAS_W, MAX_DT, PALETTE } from "./arcade-pixel-battle/constants";
import {
  applyManualPatch,
  createInitialState,
  stepGameState,
} from "./arcade-pixel-battle/engine";
import { renderScene } from "./arcade-pixel-battle/renderer";
import { BUG_ROSTER } from "./arcade-pixel-battle/sprites";
import type { AimReticle, GameState, HudSnapshot } from "./arcade-pixel-battle/types";

function PixelHeart({ filled }: { filled: boolean }) {
  return (
    <svg
      width="12"
      height="10"
      viewBox="0 0 7 6"
      shapeRendering="crispEdges"
      aria-hidden="true"
      className="block shrink-0"
    >
      <path
        d="M1 0h2v1h1V0h2v1h1v2H6v1H5v1H4v1H3V5H2V4H1V3H0V1h1V0z"
        fill={filled ? PALETTE.crimson : "#3A2D33"}
      />
      {filled && <rect x="1" y="1" width="1" height="1" fill={PALETTE.crimsonBright} />}
    </svg>
  );
}

export function ArcadePixelBattle({ className }: { className?: string }) {
  const { t } = useTranslation();
  const canvasRef = useRef<HTMLCanvasElement | null>(null);
  const reducedMotionRef = useRef(false);
  const stateRef = useRef<GameState>(createInitialState(false));
  const aimRef = useRef<AimReticle>({ active: false, x: 0, y: 0 });
  const lastUiRef = useRef<HudSnapshot>({ score: 0, patchedCount: 0, bugIndex: 0 });

  const [hud, setHud] = useState<HudSnapshot>({ score: 0, patchedCount: 0, bugIndex: 0 });

  const syncHud = useCallback((state: GameState) => {
    const prev = lastUiRef.current;
    if (
      prev.score !== state.score ||
      prev.patchedCount !== state.patchedCount ||
      prev.bugIndex !== state.bugIndex
    ) {
      const next: HudSnapshot = {
        score: state.score,
        patchedCount: state.patchedCount,
        bugIndex: state.bugIndex,
      };
      lastUiRef.current = next;
      setHud(next);
    }
  }, []);

  const drawNow = useCallback(() => {
    const canvas = canvasRef.current;
    if (!canvas) return;
    const ctx = canvas.getContext("2d");
    if (!ctx) return;
    renderScene(ctx, stateRef.current, aimRef.current);
  }, []);

  const handleCanvasPointerMove = useCallback(
    (e: ReactPointerEvent<HTMLCanvasElement>) => {
      if (e.pointerType === "touch") return;
      const rect = e.currentTarget.getBoundingClientRect();
      if (rect.width <= 0 || rect.height <= 0) return;
      const x = Math.max(
        0,
        Math.min(CANVAS_W - 1, ((e.clientX - rect.left) / rect.width) * CANVAS_W),
      );
      const y = Math.max(
        0,
        Math.min(CANVAS_H - 1, ((e.clientY - rect.top) / rect.height) * CANVAS_H),
      );
      aimRef.current.active = true;
      aimRef.current.x = x;
      aimRef.current.y = y;
      if (reducedMotionRef.current) {
        drawNow();
      }
    },
    [drawNow],
  );

  const handleCanvasPointerLeave = useCallback(() => {
    aimRef.current.active = false;
    if (reducedMotionRef.current) {
      drawNow();
    }
  }, [drawNow]);

  const fireManualPatch = useCallback(() => {
    playThemeSfx("arcade", "confirm");

    const state = stateRef.current;
    const reduced = reducedMotionRef.current;
    const { playCoinSfx } = applyManualPatch(state, reduced);

    if (playCoinSfx) {
      playThemeSfx("arcade", "coin");
    }

    if (reduced) {
      syncHud(state);
      drawNow();
    }
  }, [drawNow, syncHud]);

  useEffect(() => {
    const reduced =
      typeof window !== "undefined" &&
      typeof window.matchMedia === "function" &&
      window.matchMedia("(prefers-reduced-motion: reduce)").matches;
    reducedMotionRef.current = reduced;

    const initial = createInitialState(reduced);
    stateRef.current = initial;
    lastUiRef.current = {
      score: initial.score,
      patchedCount: initial.patchedCount,
      bugIndex: initial.bugIndex,
    };
    setHud(lastUiRef.current);
    drawNow();

    if (reduced) {
      return undefined;
    }

    let rafId = 0;
    let lastTs = 0;

    const step = (ts: number) => {
      if (lastTs === 0) {
        lastTs = ts;
      }
      const dt = Math.min(MAX_DT, Math.max(0.001, (ts - lastTs) / 1000));
      lastTs = ts;

      const state = stateRef.current;
      const { playCoinSfx } = stepGameState(state, dt);
      if (playCoinSfx) {
        playThemeSfx("arcade", "coin");
      }

      syncHud(state);
      drawNow();
      rafId = window.requestAnimationFrame(step);
    };

    rafId = window.requestAnimationFrame(step);

    return () => {
      window.cancelAnimationFrame(rafId);
    };
  }, [drawNow, syncHud]);

  const activeBug = BUG_ROSTER[hud.bugIndex];

  return (
    <div
      data-testid="arcade-pixel-battle"
      className={cn(
        "border-2 border-[#5B4F43] bg-[#121118] shadow-[inset_0_0_0_2px_#121118,inset_0_0_0_3px_hsl(40_45%_72%_/_0.4),4px_4px_0_#07060B]",
        className,
      )}
    >
      {/* Top Eastward RPG Status Bar */}
      <div className="flex items-center justify-between gap-2 border-b-2 border-[#5B4F43] bg-[#1B1924] px-3 py-2">
        <div className="flex items-center gap-2">
          <span className="font-display text-[10px] font-semibold uppercase tracking-wider text-[#D8C297]">
            1P
          </span>
          <DotMatrixNumber
            mode="matrix"
            tone="primary"
            value={String(hud.score).padStart(5, "0")}
            dotSize={2}
            gap={1}
          />
        </div>

        <span className="hidden truncate font-display text-[10px] font-semibold uppercase tracking-wider text-[#52C78B] sm:inline">
          {t("common:authArcadeStageTitle", {
            defaultValue: "STAGE 1-1 · CODE DUNGEON",
          })}
        </span>

        <div className="flex items-center gap-2.5">
          <div className="flex items-center gap-1" aria-label="Lives: 3">
            <PixelHeart filled />
            <PixelHeart filled />
            <PixelHeart filled />
          </div>
          <div className="flex items-center gap-1 border border-[#5B4F43] bg-[#121118] px-1.5 py-0.5 font-mono text-[10px] tabular-nums text-[#F6ECD9]">
            <span className="text-[#B6A993]">
              {t("common:authArcadePatched", { defaultValue: "PATCHED" })}
            </span>
            <span className="font-semibold text-[#F2B84B]">
              {String(hud.patchedCount).padStart(2, "0")}
            </span>
          </div>
        </div>
      </div>

      {/* Crisp 16-bit Eastward Pixel Arena Canvas */}
      <div className="relative overflow-hidden bg-[#121118]">
        <canvas
          ref={canvasRef}
          width={CANVAS_W}
          height={CANVAS_H}
          onClick={fireManualPatch}
          onPointerMove={handleCanvasPointerMove}
          onPointerLeave={handleCanvasPointerLeave}
          aria-label={t("common:authArcadeHint", {
            defaultValue: "Click arena to fire optical patch",
          })}
          data-sfx="none"
          data-active-bug={activeBug.cwe}
          className="block h-auto w-full cursor-crosshair select-none"
          style={{ imageRendering: "pixelated" }}
        />
        {/* Ultra-gentle warm corner vignette (keeps pixel art razor-sharp) */}
        <div
          aria-hidden="true"
          className="pointer-events-none absolute inset-0"
          style={{
            background:
              "radial-gradient(ellipse at 50% 50%, transparent 62%, rgb(11 9 16 / 0.34) 100%)",
          }}
        />
      </div>

      {/* Bottom Interactive Bar */}
      <div className="flex flex-wrap items-center justify-between gap-2 border-t-2 border-[#5B4F43] bg-[#1B1924] px-3 py-2">
        <span className="font-mono text-[11px] text-[#B6A993]">
          {t("common:authArcadeHint", {
            defaultValue: "Click arena to fire optical patch",
          })}
        </span>
        <button
          type="button"
          data-sfx="none"
          onClick={fireManualPatch}
          className="cursor-pointer border-2 border-[#FFF0C2]/50 bg-primary px-3 py-1 font-display text-[11px] font-semibold uppercase tracking-wider text-primary-foreground shadow-[0_3px_0_#7A5117] transition-transform active:translate-y-[2px] active:shadow-[0_1px_0_#7A5117] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring focus-visible:ring-offset-1 focus-visible:ring-offset-background"
        >
          {t("common:authArcadeFirePatch", {
            defaultValue: "FIRE PATCH",
          })}
        </button>
      </div>
    </div>
  );
}
