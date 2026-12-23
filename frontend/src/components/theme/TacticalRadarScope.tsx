import { useId } from "react";
import { cn } from "@/shared/utils/utils";

export interface RadarBlip {
  label?: string;
  angle: number;
  radius: number;
  severity?: "normal" | "warn" | "critical";
}

export interface TacticalRadarScopeProps {
  size?: number;
  compact?: boolean;
  blips?: RadarBlip[];
  highlightedIndex?: number | null;
  className?: string;
}

const CENTER = 60;

const SEVERITY_COLOR: Record<NonNullable<RadarBlip["severity"]>, string> = {
  normal: "hsl(var(--brand-secondary))",
  warn: "hsl(var(--warning))",
  critical: "hsl(var(--severity-critical))",
};

function describeSweepSector(radius: number, sweepAngleDeg: number): string {
  const startRad = ((-90 - sweepAngleDeg) * Math.PI) / 180;
  const endRad = (-90 * Math.PI) / 180;
  const x1 = CENTER + radius * Math.cos(startRad);
  const y1 = CENTER + radius * Math.sin(startRad);
  const x2 = CENTER + radius * Math.cos(endRad);
  const y2 = CENTER + radius * Math.sin(endRad);
  return `M ${CENTER} ${CENTER} L ${x1.toFixed(2)} ${y1.toFixed(2)} A ${radius} ${radius} 0 0 1 ${x2.toFixed(2)} ${y2.toFixed(2)} Z`;
}

export function TacticalRadarScope({
  size = 96,
  compact = false,
  blips = [],
  highlightedIndex = null,
  className,
}: TacticalRadarScopeProps) {
  const rawId = useId();
  const safeId = rawId.replace(/[^a-zA-Z0-9_-]/g, "");
  const sweepGradientId = `sl-radar-sweep-${safeId}`;
  const scopeBgId = `sl-radar-bg-${safeId}`;

  const outerRadius = compact ? 52 : 44;
  const tickAngles = compact
    ? [0, 90, 180, 270]
    : Array.from({ length: 24 }, (_, idx) => idx * 15);
  const ariaLabel =
    blips.length > 0
      ? `Optical radar scope (${blips.length} ${blips.length === 1 ? "target" : "targets"})`
      : "Optical radar scope";

  return (
    <svg
      role="img"
      aria-label={ariaLabel}
      width={size}
      height={size}
      viewBox="0 0 120 120"
      className={cn("shrink-0 select-none overflow-visible", className)}
    >
      <defs>
        <radialGradient id={scopeBgId} cx="50%" cy="50%" r="50%">
          <stop offset="0%" stopColor="hsl(var(--primary) / 0.08)" />
          <stop offset="68%" stopColor="hsl(var(--surface-sunken) / 0.92)" />
          <stop offset="100%" stopColor="hsl(var(--surface-sunken) / 0.98)" />
        </radialGradient>
        <linearGradient id={sweepGradientId} x1="0%" y1="0%" x2="100%" y2="0%">
          <stop offset="0%" stopColor="hsl(var(--primary) / 0.01)" />
          <stop offset="100%" stopColor="hsl(var(--primary) / 0.22)" />
        </linearGradient>
      </defs>

      {/* Recessed monochrome obsidian bezel */}
      <circle
        cx={CENTER}
        cy={CENTER}
        r={outerRadius + 2}
        fill={`url(#${scopeBgId})`}
        stroke="hsl(var(--border-strong) / 0.72)"
        strokeWidth={compact ? "1.3" : "1"}
      />

      {/* Hairline concentric range rings */}
      {[0.34, 0.67, 1].map((scale, idx) => (
        <circle
          key={scale}
          cx={CENTER}
          cy={CENTER}
          r={outerRadius * scale}
          fill="none"
          stroke={idx === 2 ? "hsl(var(--border-strong) / 0.58)" : "hsl(var(--border-strong) / 0.34)"}
          strokeWidth={idx === 2 ? "0.9" : "0.7"}
          strokeDasharray={idx === 1 ? "2 3.5" : undefined}
        />
      ))}

      {/* Subtle reticle crosshairs */}
      <line
        x1={CENTER - outerRadius}
        y1={CENTER}
        x2={CENTER + outerRadius}
        y2={CENTER}
        stroke="hsl(var(--border-strong) / 0.32)"
        strokeWidth="0.7"
      />
      <line
        x1={CENTER}
        y1={CENTER - outerRadius}
        x2={CENTER}
        y2={CENTER + outerRadius}
        stroke="hsl(var(--border-strong) / 0.32)"
        strokeWidth="0.7"
      />

      {/* Precision hairline ticks */}
      {tickAngles.map((deg) => {
        const isMajor = deg % 90 === 0;
        const rad = ((deg - 90) * Math.PI) / 180;
        const rStart = outerRadius - (isMajor ? (compact ? 5 : 4.5) : 2.5);
        const rEnd = outerRadius;
        return (
          <line
            key={deg}
            x1={CENTER + rStart * Math.cos(rad)}
            y1={CENTER + rStart * Math.sin(rad)}
            x2={CENTER + rEnd * Math.cos(rad)}
            y2={CENTER + rEnd * Math.sin(rad)}
            stroke={isMajor ? "hsl(var(--muted-foreground) / 0.58)" : "hsl(var(--border-strong) / 0.45)"}
            strokeWidth={isMajor ? "0.95" : "0.65"}
          />
        );
      })}

      {/* Degree labels in full mode */}
      {!compact && (
        <g
          fill="hsl(var(--muted-foreground) / 0.78)"
          fontFamily="var(--font-code)"
          fontSize="6.5"
          textAnchor="middle"
          dominantBaseline="central"
        >
          <text x={CENTER} y={8}>
            000°
          </text>
          <text x={112} y={CENTER}>
            090°
          </text>
          <text x={CENTER} y={112}>
            180°
          </text>
          <text x={9} y={CENTER}>
            270°
          </text>
        </g>
      )}

      {/* Calm indigo sweep sector (invisible full circle keeps bbox centered at 60,60) */}
      <g
        className="sl-radar-sweep"
        style={{ transformOrigin: `${CENTER}px ${CENTER}px`, transformBox: "view-box" }}
      >
        <circle cx={CENTER} cy={CENTER} r={outerRadius} fill="none" />
        <path d={describeSweepSector(outerRadius, 52)} fill={`url(#${sweepGradientId})`} />
        <line
          x1={CENTER}
          y1={CENTER}
          x2={CENTER}
          y2={CENTER - outerRadius}
          stroke="hsl(var(--primary) / 0.85)"
          strokeWidth={compact ? "1.2" : "1"}
        />
      </g>

      {/* Target blips */}
      {blips.map((blip, index) => {
        const clampedRadius = Math.max(0, Math.min(1, blip.radius)) * outerRadius;
        const rad = ((blip.angle - 90) * Math.PI) / 180;
        const x = CENTER + clampedRadius * Math.cos(rad);
        const y = CENTER + clampedRadius * Math.sin(rad);
        const severity = blip.severity ?? "normal";
        const color = SEVERITY_COLOR[severity];
        const dotR = compact ? 2.8 : 2.5;
        const isHighlighted = highlightedIndex === index;
        const reticleR = dotR + 5.2;

        return (
          <g
            key={`${blip.label ?? "blip"}-${index}`}
            data-testid="radar-blip"
            data-severity={severity}
            data-highlighted={isHighlighted ? "true" : undefined}
          >
            {blip.label && <title>{blip.label}</title>}
            {isHighlighted && (
              <g aria-hidden="true">
                <circle
                  cx={x}
                  cy={y}
                  r={reticleR}
                  fill="none"
                  stroke="hsl(var(--primary) / 0.85)"
                  strokeWidth="1"
                />
                <polygon
                  points={`${x},${y - (reticleR + 2.2)} ${x + (reticleR + 2.2)},${y} ${x},${y + (reticleR + 2.2)} ${x - (reticleR + 2.2)},${y}`}
                  fill="none"
                  stroke={color}
                  strokeWidth="0.85"
                  strokeOpacity="0.8"
                />
                <line x1={x - (reticleR + 4)} y1={y} x2={x - (dotR + 2.2)} y2={y} stroke="hsl(var(--primary) / 0.78)" strokeWidth="0.85" />
                <line x1={x + (dotR + 2.2)} y1={y} x2={x + (reticleR + 4)} y2={y} stroke="hsl(var(--primary) / 0.78)" strokeWidth="0.85" />
                <line x1={x} y1={y - (reticleR + 4)} x2={x} y2={y - (dotR + 2.2)} stroke="hsl(var(--primary) / 0.78)" strokeWidth="0.85" />
                <line x1={x} y1={y + (dotR + 2.2)} x2={x} y2={y + (reticleR + 4)} stroke="hsl(var(--primary) / 0.78)" strokeWidth="0.85" />
              </g>
            )}
            <circle
              cx={x}
              cy={y}
              r={dotR + 1.6}
              fill="none"
              stroke={color}
              strokeWidth="0.9"
              opacity={isHighlighted ? "0.9" : "0.6"}
              className="sl-blip-pulse"
              style={{ transformOrigin: `${x}px ${y}px`, transformBox: "fill-box" }}
            />
            <circle
              cx={x}
              cy={y}
              r={isHighlighted ? dotR + 0.7 : dotR}
              fill={isHighlighted ? "hsl(var(--primary))" : color}
            />
          </g>
        );
      })}

      {/* Center obsidian-indigo hub dot */}
      <circle
        cx={CENTER}
        cy={CENTER}
        r={compact ? 3.8 : 3}
        fill="none"
        stroke="hsl(var(--border-strong) / 0.75)"
        strokeWidth="0.85"
      />
      <circle cx={CENTER} cy={CENTER} r={compact ? 2 : 1.7} fill="hsl(var(--primary))" />
    </svg>
  );
}
