import { memo, useId } from "react";
import {
  type NixieTubeSize,
  SEP_VIEWBOX_H,
  SEP_VIEWBOX_W,
  SEPARATOR_DOME_PATH,
  SIZE_HEIGHT,
  sanitizeId,
} from "./constants";

interface NixieSeparatorProps {
  char: ":" | ".";
  size: NixieTubeSize;
}

export const NixieSeparator = memo(function NixieSeparator({ char, size }: NixieSeparatorProps) {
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
