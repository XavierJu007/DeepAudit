import { memo, useEffect, useId, useRef, useState } from "react";
import {
  DIGIT_PATHS,
  DIGIT_VIEWBOX_H,
  DIGIT_VIEWBOX_W,
  DOME_PATH,
  GHOST_COUNT,
  GHOST_OFFSETS,
  getGhostDigits,
  IGNITE_MS,
  type NixieTubeSize,
  PIN_X_POSITIONS,
  SIZE_HEIGHT,
  sanitizeId,
} from "./constants";

interface NixieDigitProps {
  char: string;
  size: NixieTubeSize;
}

export const NixieDigit = memo(function NixieDigit({ char, size }: NixieDigitProps) {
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
