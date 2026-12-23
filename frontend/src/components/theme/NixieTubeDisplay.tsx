import { memo, useEffect, useId, useRef, useState } from "react";
import { cn } from "@/shared/utils/utils";

export type NixieTubeSize = "xs" | "sm" | "md" | "lg";

export interface NixieTubeNumberProps {
  value: string;
  size?: NixieTubeSize;
  ariaLabel?: string;
  className?: string;
}

export interface NixieTubeClockProps {
  size?: NixieTubeSize;
  showSeconds?: boolean;
  fixedDate?: Date;
  className?: string;
}

/**
 * Hand-crafted single-stroke cathode wire paths for authentic IN-18 proportions
 * inside viewBox="0 0 56 96" (roughly x=16..40, y=22..72).
 */
const DIGIT_PATHS: Readonly<Record<string, string>> = {
  "0": "M 28 22 C 36.5 22 40 29 40 47 C 40 65 36.5 72 28 72 C 19.5 72 16 65 16 47 C 16 29 19.5 22 28 22 Z",
  "1": "M 21 31 L 29 22 L 29 72 M 23 72 L 35 72",
  "2": "M 17.5 34 C 17.5 25.5 22 22 28.5 22 C 35 22 39 26 39 32.5 C 39 41 29 51 17 72 L 39.5 72",
  "3": "M 18 28 C 20 23.5 24 22 28.5 22 C 35 22 39 26 39 33 C 39 40 34.5 45.5 27 45.5 L 25 45.5 M 27 45.5 C 35 45.5 40 50.5 40 58.5 C 40 67 35 72 28 72 C 22.5 72 18.5 69.5 16.5 64.5",
  "4": "M 19 22 L 16.5 53.5 L 40.5 53.5 M 33.5 22 L 33.5 72",
  "5": "M 37.5 22 L 20.5 22 L 18 45 C 21 41.5 24.5 40 28.5 40 C 35.5 40 40 46 40 56 C 40 66 35 72 27.5 72 C 21.5 72 18 69 16.5 64",
  "6": "M 36.5 25 C 34 22.5 31 22 28.5 22 C 20.5 22 16 32.5 16 49.5 C 16 64 20.5 72 28.5 72 C 35.5 72 40 66.5 40 57.5 C 40 48.5 35.5 43.5 28.5 43.5 C 22 43.5 17.5 48 16.3 54",
  "7": "M 17 22 L 39.5 22 C 34 36 28 53 25 72",
  "8": "M 28 44.5 C 22 44.5 18 40 18 33.5 C 18 26.5 22 22 28 22 C 34 22 38 26.5 38 33.5 C 38 40 34 44.5 28 44.5 Z M 28 44.5 C 20.5 44.5 16 50 16 58.5 C 16 67 21 72 28 72 C 35 72 40 67 40 58.5 C 40 50 35.5 44.5 28 44.5 Z",
  "9": "M 39.7 39.5 C 38.5 45.5 34 50 27.5 50 C 20.5 50 16 45 16 36 C 16 27 20.5 22 27.5 22 C 35.5 22 40 29.5 40 44 C 40 61.5 35.5 72 27 72 C 23.5 72 20.5 70.8 18.5 68.5",
  "-": "M 18 47 L 38 47",
  "+": "M 18 47 L 38 47 M 28 36 L 28 58",
  "%": "M 37.5 25 L 18.5 69 M 20.5 26 A 4.2 4.8 0 1 0 20.5 35.6 A 4.2 4.8 0 1 0 20.5 26 M 35.5 58.4 A 4.2 4.8 0 1 0 35.5 68 A 4.2 4.8 0 1 0 35.5 58.4",
  " ": "",
};

const DOME_PATH =
  "M 8 78 L 8 23 Q 8 7 22 6 L 25 6 Q 28 1 31 6 L 34 6 Q 48 7 48 23 L 48 78 Q 48 83 43 83 L 13 83 Q 8 83 8 78 Z";

const SEPARATOR_DOME_PATH =
  "M 5 78 L 5 26 Q 5 17 11 16 Q 17 17 17 26 L 17 78 Q 17 83 13.5 83 L 8.5 83 Q 5 83 5 78 Z";

const GHOST_POOL: readonly string[] = ["8", "0", "3", "6", "9", "2", "5"];

const GHOST_OFFSETS: readonly number[] = [-1.4, 1.3, -2.2, 2.1, -0.7, 2.9];

const SIZE_HEIGHT: Readonly<Record<NixieTubeSize, number>> = {
  xs: 30,
  sm: 44,
  md: 64,
  lg: 98,
};

const GHOST_COUNT: Readonly<Record<NixieTubeSize, number>> = {
  xs: 0,
  sm: 2,
  md: 4,
  lg: 6,
};

const PIN_X_POSITIONS: readonly number[] = [15, 21.5, 28, 34.5, 41];

const DIGIT_VIEWBOX_W = 56;
const DIGIT_VIEWBOX_H = 96;
const SEP_VIEWBOX_W = 22;
const SEP_VIEWBOX_H = 96;

const IGNITE_MS = 150;

function sanitizeId(raw: string): string {
  return raw.replace(/:/g, "").replace(/[^a-zA-Z0-9_-]/g, "");
}

function getGhostDigits(activeChar: string, count: number): string[] {
  if (count <= 0) {
    return [];
  }
  const result: string[] = [];
  for (let i = 0; i < GHOST_POOL.length && result.length < count; i += 1) {
    const candidate = GHOST_POOL[i];
    if (candidate !== activeChar) {
      result.push(candidate);
    }
  }
  return result;
}

function formatClock(date: Date, showSeconds: boolean): string {
  const hours = String(date.getHours()).padStart(2, "0");
  const minutes = String(date.getMinutes()).padStart(2, "0");
  if (!showSeconds) {
    return `${hours}:${minutes}`;
  }
  const seconds = String(date.getSeconds()).padStart(2, "0");
  return `${hours}:${minutes}:${seconds}`;
}

interface NixieDigitProps {
  char: string;
  size: NixieTubeSize;
}

const NixieDigit = memo(function NixieDigit({ char, size }: NixieDigitProps) {
  const safeId = sanitizeId(useId());
  const domeClipId = `sl-nixie-clip-${safeId}`;
  const glassGradId = `sl-nixie-glass-${safeId}`;
  const brassGradId = `sl-nixie-brass-${safeId}`;
  const glowGradId = `sl-nixie-glow-${safeId}`;
  const meshPatternId = `sl-nixie-mesh-${safeId}`;
  const blurFilterId = `sl-nixie-blur-${safeId}`;
  const wideBlurFilterId = `sl-nixie-wide-${safeId}`;

  const activePath = DIGIT_PATHS[char] ?? "";
  const hasLitFilament = activePath.length > 0;
  const useBlur = size === "md" || size === "lg";
  const showMesh = size !== "xs";
  const showStencil = size === "lg";
  const ghosts = getGhostDigits(char, GHOST_COUNT[size]);

  const height = SIZE_HEIGHT[size];
  const width = (DIGIT_VIEWBOX_W / DIGIT_VIEWBOX_H) * height;

  const prevCharRef = useRef<string>(char);
  const [igniteState, setIgniteState] = useState<{ active: boolean; seq: number }>({
    active: false,
    seq: 0,
  });

  useEffect(() => {
    if (prevCharRef.current === char) {
      return;
    }
    prevCharRef.current = char;
    if (!hasLitFilament) {
      setIgniteState((prev) => (prev.active ? { active: false, seq: prev.seq } : prev));
      return;
    }
    setIgniteState((prev) => ({ active: true, seq: prev.seq + 1 }));
    const timer = window.setTimeout(() => {
      setIgniteState((prev) => (prev.active ? { active: false, seq: prev.seq } : prev));
    }, IGNITE_MS);
    return () => {
      window.clearTimeout(timer);
    };
  }, [char, hasLitFilament]);

  const bloomStroke = size === "lg" ? 11 : 9.4;
  const outerStroke = size === "xs" ? 6.4 : size === "sm" ? 6.8 : 7.6;
  const midStroke = size === "xs" ? 3.8 : size === "sm" ? 4.0 : 4.1;
  const coreStroke = size === "xs" ? 1.9 : size === "sm" ? 1.85 : 1.75;

  return (
    <span className="sl-nixie-tube inline-flex shrink-0 items-center justify-center" aria-hidden="true">
      <svg
        width={width}
        height={height}
        viewBox={`0 0 ${DIGIT_VIEWBOX_W} ${DIGIT_VIEWBOX_H}`}
        fill="none"
        aria-hidden="true"
        className="block shrink-0 overflow-visible"
      >
        <defs>
          <clipPath id={domeClipId}>
            <path d={DOME_PATH} />
          </clipPath>
          {/* Deep smoked borosilicate cylindrical tube shading */}
          <linearGradient id={glassGradId} x1="0%" y1="0%" x2="100%" y2="0%">
            <stop offset="0%" stopColor="#070504" stopOpacity="0.96" />
            <stop offset="22%" stopColor="#140F0B" stopOpacity="0.88" />
            <stop offset="50%" stopColor="#17110C" stopOpacity="0.82" />
            <stop offset="80%" stopColor="#0E0A07" stopOpacity="0.90" />
            <stop offset="100%" stopColor="#050403" stopOpacity="0.98" />
          </linearGradient>
          {/* Brushed antique-brass collar metallic finish */}
          <linearGradient id={brassGradId} x1="0%" y1="0%" x2="100%" y2="0%">
            <stop offset="0%" stopColor="#3B2E1E" />
            <stop offset="26%" stopColor="#9B7A47" />
            <stop offset="48%" stopColor="#D4B06C" />
            <stop offset="76%" stopColor="#725732" />
            <stop offset="100%" stopColor="#2A1F14" />
          </linearGradient>
          <radialGradient id={glowGradId} cx="50%" cy="48%" r="54%" fx="50%" fy="46%">
            <stop offset="0%" stopColor="hsl(var(--nixie-glow))" stopOpacity="0.56" />
            <stop offset="42%" stopColor="hsl(var(--nixie-glow))" stopOpacity="0.24" />
            <stop offset="78%" stopColor="hsl(var(--nixie-glow))" stopOpacity="0.06" />
            <stop offset="100%" stopColor="hsl(var(--nixie-glow))" stopOpacity="0" />
          </radialGradient>
          {showMesh && (
            <pattern
              id={meshPatternId}
              width="7.2"
              height="12.48"
              patternUnits="userSpaceOnUse"
            >
              <path
                d="M 3.6 0 L 7.2 2.08 L 7.2 6.24 L 3.6 8.32 L 0 6.24 L 0 2.08 Z M 3.6 8.32 L 3.6 12.48"
                fill="none"
                stroke="hsl(var(--nixie-cathode))"
                strokeWidth="0.7"
              />
            </pattern>
          )}
          {useBlur && (
            <>
              <filter
                id={wideBlurFilterId}
                x="-45%"
                y="-35%"
                width="190%"
                height="170%"
                colorInterpolationFilters="sRGB"
              >
                <feGaussianBlur stdDeviation="4.0" />
              </filter>
              <filter
                id={blurFilterId}
                x="-35%"
                y="-25%"
                width="170%"
                height="150%"
                colorInterpolationFilters="sRGB"
              >
                <feGaussianBlur stdDeviation="1.9" />
              </filter>
            </>
          )}
        </defs>

        {/* Layer 1: Curved borosilicate dome with top exhaust nib */}
        <path
          d={DOME_PATH}
          fill="#090705"
          stroke="hsl(var(--nixie-glass) / 0.24)"
          strokeWidth="1.1"
        />

        {/* Layer 2: Smoked cavity shading, rear honeycomb cage, & ionization plasma */}
        <g clipPath={`url(#${domeClipId})`}>
          <rect x="8" y="0" width="40" height="84" fill={`url(#${glassGradId})`} />

          {/* Subtle dark cathode honeycomb mesh inside back wall */}
          {showMesh && (
            <rect
              x="9"
              y="8"
              width="38"
              height="72"
              fill={`url(#${meshPatternId})`}
              opacity="0.22"
            />
          )}

          {/* Subtle internal glass crown darkening & base reflection */}
          <rect x="8" y="1" width="40" height="12" fill="rgb(0 0 0 / 0.42)" />
          <rect x="8" y="70" width="40" height="12" fill="rgb(0 0 0 / 0.36)" />

          {hasLitFilament && (
            <ellipse
              cx="28"
              cy="47"
              rx="19"
              ry="29"
              fill={`url(#${glowGradId})`}
            />
          )}

          {/* Layer 3: Unlit stacked cathode ghost digits */}
          {ghosts.map((ghostChar, idx) => (
            <path
              key={`${ghostChar}-${idx}`}
              d={DIGIT_PATHS[ghostChar]}
              transform={`translate(0 ${GHOST_OFFSETS[idx] ?? 0})`}
              stroke="hsl(var(--nixie-cathode))"
              strokeWidth={size === "sm" ? 1.4 : 1.15}
              strokeLinecap="round"
              strokeLinejoin="round"
              strokeOpacity={0.18 + idx * 0.015}
            />
          ))}

          {/* Layer 4: Active incandescent cathode filament (4-layer realistic neon plasma) */}
          {hasLitFilament && (
            <g
              key={igniteState.seq}
              className={igniteState.active ? "sl-nixie-ignite" : undefined}
            >
              {useBlur && (
                <path
                  d={activePath}
                  stroke="hsl(var(--nixie-glow))"
                  strokeWidth={bloomStroke}
                  strokeLinecap="round"
                  strokeLinejoin="round"
                  strokeOpacity="0.42"
                  filter={`url(#${wideBlurFilterId})`}
                />
              )}
              <path
                d={activePath}
                stroke="hsl(var(--nixie-glow))"
                strokeWidth={outerStroke}
                strokeLinecap="round"
                strokeLinejoin="round"
                strokeOpacity={useBlur ? 0.68 : 0.34}
                filter={useBlur ? `url(#${blurFilterId})` : undefined}
              />
              <path
                d={activePath}
                stroke="hsl(var(--nixie-core))"
                strokeWidth={midStroke}
                strokeLinecap="round"
                strokeLinejoin="round"
                strokeOpacity="0.90"
              />
              <path
                d={activePath}
                stroke="#FFF2CC"
                strokeWidth={coreStroke}
                strokeLinecap="round"
                strokeLinejoin="round"
                strokeOpacity="0.98"
              />
            </g>
          )}

          {/* Layer 5: Very delicate front mesh shadow scrim */}
          {showMesh && (
            <rect
              x="9"
              y="8"
              width="38"
              height="72"
              fill={`url(#${meshPatternId})`}
              opacity="0.06"
            />
          )}

          {/* Layer 6: Curved left/right borosilicate glass specular reflections */}
          <path
            d="M 12.8 75 L 12.8 24 Q 12.8 13.5 18.8 10.2"
            stroke="#F4E9D6"
            strokeWidth="2.8"
            strokeLinecap="round"
            strokeOpacity="0.13"
          />
          <path
            d="M 15.8 70 L 15.8 24 Q 15.8 16.5 19.6 13.2"
            stroke="#FFF2CC"
            strokeWidth="0.7"
            strokeLinecap="round"
            strokeOpacity="0.16"
          />
          <path
            d="M 43.2 74 L 43.2 24 Q 43.2 14.8 38.6 11"
            stroke="#F4E9D6"
            strokeWidth="1.2"
            strokeLinecap="round"
            strokeOpacity="0.19"
          />
          <path
            d="M 22.5 8 Q 28 3.6 33.5 8"
            stroke="#FFF6E2"
            strokeWidth="0.9"
            strokeLinecap="round"
            strokeOpacity="0.14"
          />
        </g>

        {/* Outer borosilicate rim highlight */}
        <path
          d={DOME_PATH}
          fill="none"
          stroke="hsl(var(--nixie-glass) / 0.28)"
          strokeWidth="0.8"
        />

        {/* Layer 7: Smoked bakelite collar, brushed-brass band, 5 pins, IN-18 stencil */}
        <rect
          x="7.5"
          y="78.5"
          width="41"
          height="5.5"
          rx="1.6"
          fill="#14100C"
          stroke="hsl(var(--nixie-brass) / 0.56)"
          strokeWidth="0.8"
        />
        <rect
          x="8.6"
          y="76.7"
          width="38.8"
          height="2.2"
          rx="0.9"
          fill={`url(#${brassGradId})`}
        />
        {PIN_X_POSITIONS.map((pinX) => (
          <g key={pinX}>
            <line
              x1={pinX}
              y1="84"
              x2={pinX}
              y2="95"
              stroke="hsl(var(--nixie-brass) / 0.84)"
              strokeWidth="1.7"
              strokeLinecap="round"
            />
            <line
              x1={pinX - 0.35}
              y1="84.5"
              x2={pinX - 0.35}
              y2="93.5"
              stroke="#F3DFB0"
              strokeWidth="0.45"
              strokeOpacity="0.5"
              strokeLinecap="round"
            />
          </g>
        ))}
        {showStencil && (
          <text
            x="28"
            y="82.7"
            textAnchor="middle"
            fill="hsl(var(--nixie-brass) / 0.9)"
            fontFamily="var(--font-code)"
            fontSize="4.6"
            letterSpacing="0.6"
          >
            IN-18
          </text>
        )}
      </svg>
    </span>
  );
});

interface NixieSeparatorProps {
  char: ":" | ".";
  size: NixieTubeSize;
}

const NixieSeparator = memo(function NixieSeparator({ char, size }: NixieSeparatorProps) {
  const safeId = sanitizeId(useId());
  const glassGradId = `sl-nixie-sep-glass-${safeId}`;
  const brassGradId = `sl-nixie-sep-brass-${safeId}`;
  const glowGradId = `sl-nixie-sep-glow-${safeId}`;
  const blurFilterId = `sl-nixie-sep-blur-${safeId}`;

  const height = SIZE_HEIGHT[size];
  const width = (SEP_VIEWBOX_W / SEP_VIEWBOX_H) * height;
  const isColon = char === ":";
  const shouldPulse = isColon && (size === "md" || size === "lg");
  const useBlur = size === "md" || size === "lg";
  const bulbCyList = isColon ? [37, 58] : [66];

  return (
    <span className="sl-nixie-tube inline-flex shrink-0 items-center justify-center" aria-hidden="true">
      <svg
        width={width}
        height={height}
        viewBox={`0 0 ${SEP_VIEWBOX_W} ${SEP_VIEWBOX_H}`}
        fill="none"
        aria-hidden="true"
        className="block shrink-0 overflow-visible"
      >
        <defs>
          <linearGradient id={glassGradId} x1="0%" y1="0%" x2="100%" y2="0%">
            <stop offset="0%" stopColor="#070504" />
            <stop offset="50%" stopColor="#16100B" />
            <stop offset="100%" stopColor="#060403" />
          </linearGradient>
          <linearGradient id={brassGradId} x1="0%" y1="0%" x2="100%" y2="0%">
            <stop offset="0%" stopColor="#3B2E1E" />
            <stop offset="50%" stopColor="#D4B06C" />
            <stop offset="100%" stopColor="#2A1F14" />
          </linearGradient>
          <radialGradient id={glowGradId} cx="50%" cy="50%" r="50%">
            <stop offset="0%" stopColor="hsl(var(--nixie-glow))" stopOpacity="0.68" />
            <stop offset="100%" stopColor="hsl(var(--nixie-glow))" stopOpacity="0" />
          </radialGradient>
          {useBlur && (
            <filter id={blurFilterId} x="-80%" y="-80%" width="260%" height="260%">
              <feGaussianBlur stdDeviation="1.9" />
            </filter>
          )}
        </defs>

        {/* Smoked glass indicator column */}
        <path
          d={SEPARATOR_DOME_PATH}
          fill={`url(#${glassGradId})`}
          stroke="hsl(var(--nixie-glass) / 0.26)"
          strokeWidth="1"
        />

        <g className={shouldPulse ? "sl-nixie-colon" : undefined}>
          {bulbCyList.map((cy) => (
            <g key={cy}>
              <circle cx="11" cy={cy} r="6.6" fill={`url(#${glowGradId})`} />
              <circle
                cx="11"
                cy={cy}
                r={isColon ? 2.6 : 2.7}
                fill="hsl(var(--nixie-glow))"
                filter={useBlur ? `url(#${blurFilterId})` : undefined}
              />
              <circle
                cx="11"
                cy={cy}
                r={isColon ? 1.8 : 1.85}
                fill="hsl(var(--nixie-core))"
              />
              <circle cx="11" cy={cy} r="1.05" fill="#FFF2CC" />
            </g>
          ))}
        </g>

        {/* Vertical specular glass highlights */}
        <line
          x1="7.3"
          y1="27"
          x2="7.3"
          y2="75"
          stroke="#F4E9D6"
          strokeWidth="1.2"
          strokeOpacity="0.14"
          strokeLinecap="round"
        />
        <line
          x1="14.9"
          y1="28"
          x2="14.9"
          y2="74"
          stroke="#F4E9D6"
          strokeWidth="0.65"
          strokeOpacity="0.16"
          strokeLinecap="round"
        />

        {/* Collar, brushed-brass band, twin pins */}
        <rect
          x="4.5"
          y="78.5"
          width="13"
          height="5.5"
          rx="1.5"
          fill="#14100C"
          stroke="hsl(var(--nixie-brass) / 0.52)"
          strokeWidth="0.8"
        />
        <rect
          x="5.3"
          y="76.7"
          width="11.4"
          height="2"
          rx="0.8"
          fill={`url(#${brassGradId})`}
        />
        <line
          x1="8.5"
          y1="84"
          x2="8.5"
          y2="94"
          stroke="hsl(var(--nixie-brass) / 0.8)"
          strokeWidth="1.4"
          strokeLinecap="round"
        />
        <line
          x1="13.5"
          y1="84"
          x2="13.5"
          y2="94"
          stroke="hsl(var(--nixie-brass) / 0.8)"
          strokeWidth="1.4"
          strokeLinecap="round"
        />
      </svg>
    </span>
  );
});

const TUBE_GAP_CLASS: Readonly<Record<NixieTubeSize, string>> = {
  xs: "gap-[1.5px]",
  sm: "gap-[2px]",
  md: "gap-[3px]",
  lg: "gap-[4px]",
};

function renderNixieChars(text: string, size: NixieTubeSize) {
  const chars = Array.from(text);
  return chars.map((ch, index) => {
    if (ch === ":" || ch === ".") {
      return <NixieSeparator key={`sep-${index}`} char={ch} size={size} />;
    }
    return <NixieDigit key={`dig-${index}`} char={ch} size={size} />;
  });
}

export function NixieTubeNumber({
  value,
  size = "md",
  ariaLabel,
  className,
}: NixieTubeNumberProps) {
  const label = ariaLabel ?? value;

  return (
    <span
      data-nixie-number={value}
      data-nixie-size={size}
      className={cn(
        "inline-flex items-center align-middle leading-none select-none",
        TUBE_GAP_CLASS[size],
        className,
      )}
    >
      <span className="sr-only">{label}</span>
      {renderNixieChars(value, size)}
    </span>
  );
}

export function NixieTubeClock({
  size = "md",
  showSeconds = true,
  fixedDate,
  className,
}: NixieTubeClockProps) {
  const [liveDate, setLiveDate] = useState<Date>(() => new Date());

  useEffect(() => {
    if (fixedDate !== undefined) {
      return;
    }

    let timerId: number | null = null;
    let disposed = false;

    const clearTimer = (): void => {
      if (timerId !== null) {
        window.clearTimeout(timerId);
        timerId = null;
      }
    };

    const scheduleNext = (): void => {
      clearTimer();
      if (disposed || (typeof document !== "undefined" && document.hidden)) {
        return;
      }
      const now = new Date();
      const delay = showSeconds
        ? 1000 - now.getMilliseconds()
        : (60 - now.getSeconds()) * 1000 - now.getMilliseconds();
      timerId = window.setTimeout(() => {
        if (disposed || (typeof document !== "undefined" && document.hidden)) {
          return;
        }
        setLiveDate(new Date());
        scheduleNext();
      }, delay);
    };

    const handleVisibilityChange = (): void => {
      if (document.hidden) {
        clearTimer();
        return;
      }
      setLiveDate(new Date());
      scheduleNext();
    };

    scheduleNext();
    if (typeof document !== "undefined") {
      document.addEventListener("visibilitychange", handleVisibilityChange);
    }

    return () => {
      disposed = true;
      clearTimer();
      if (typeof document !== "undefined") {
        document.removeEventListener("visibilitychange", handleVisibilityChange);
      }
    };
  }, [fixedDate, showSeconds]);

  const timeText = formatClock(fixedDate ?? liveDate, showSeconds);

  return (
    <span
      data-nixie-clock={timeText}
      data-nixie-size={size}
      className={cn(
        "inline-flex items-center align-middle leading-none select-none",
        TUBE_GAP_CLASS[size],
        className,
      )}
    >
      <span className="sr-only">{timeText}</span>
      {renderNixieChars(timeText, size)}
    </span>
  );
}
