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
    ? [0, 45, 90, 135, 180, 225, 270, 315]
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
          <stop offset="0%" stopColor="hsl(var(--primary) / 0.10)" />
          <stop offset="68%" stopColor="hsl(var(--surface-sunken) / 0.90)" />
          <stop offset="100%" stopColor="hsl(var(--surface-sunken) / 0.96)" />
        </radialGradient>
        <linearGradient id={sweepGradientId} x1="0%" y1="0%" x2="100%" y2="0%">
          <stop offset="0%" stopColor="hsl(var(--primary) / 0.02)" />
          <stop offset="100%" stopColor="hsl(var(--primary) / 0.36)" />
        </linearGradient>
      </defs>

      {/* Recessed optical scope background & outer bezel */}
      <circle
        cx={CENTER}
        cy={CENTER}
        r={outerRadius + 2}
        fill={`url(#${scopeBgId})`}
        stroke="hsl(var(--border-strong))"
        strokeWidth={compact ? "1.6" : "1.2"}
      />

      {/* Concentric range rings */}
      {[0.34, 0.67, 1].map((scale, idx) => (
        <circle
          key={scale}
          cx={CENTER}
          cy={CENTER}
          r={outerRadius * scale}
          fill="none"
          stroke={idx === 2 ? "hsl(var(--primary) / 0.45)" : "hsl(var(--primary) / 0.24)"}
          strokeWidth={idx === 2 ? "1" : "0.75"}
          strokeDasharray={idx === 1 ? "2.5 3" : undefined}
        />
      ))}

      {/* Reticle crosshairs */}
      <line
        x1={CENTER - outerRadius}
        y1={CENTER}
        x2={CENTER + outerRadius}
        y2={CENTER}
        stroke="hsl(var(--primary) / 0.22)"
        strokeWidth="0.75"
      />
      <line
        x1={CENTER}
        y1={CENTER - outerRadius}
        x2={CENTER}
        y2={CENTER + outerRadius}
        stroke="hsl(var(--primary) / 0.22)"
        strokeWidth="0.75"
      />

      {/* Degree scale ticks */}
      {tickAngles.map((deg) => {
        const isMajor = deg % 90 === 0;
        const rad = ((deg - 90) * Math.PI) / 180;
        const rStart = outerRadius - (isMajor ? (compact ? 6 : 5) : 3);
        const rEnd = outerRadius;
        return (
          <line
            key={deg}
            x1={CENTER + rStart * Math.cos(rad)}
            y1={CENTER + rStart * Math.sin(rad)}
            x2={CENTER + rEnd * Math.cos(rad)}
            y2={CENTER + rEnd * Math.sin(rad)}
            stroke={isMajor ? "hsl(var(--primary) / 0.72)" : "hsl(var(--primary) / 0.35)"}
            strokeWidth={isMajor ? "1.1" : "0.75"}
          />
        );
      })}

      {/* Degree labels in full mode */}
      {!compact && (
        <g
          fill="hsl(var(--muted-foreground))"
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

      {/* Rotating optical sweep sector (invisible full circle keeps bbox centered at 60,60) */}
      <g
        className="sl-radar-sweep"
        style={{ transformOrigin: `${CENTER}px ${CENTER}px`, transformBox: "view-box" }}
      >
        <circle cx={CENTER} cy={CENTER} r={outerRadius} fill="none" />
        <path d={describeSweepSector(outerRadius, 56)} fill={`url(#${sweepGradientId})`} />
        <line
          x1={CENTER}
          y1={CENTER}
          x2={CENTER}
          y2={CENTER - outerRadius}
          stroke="hsl(var(--primary))"
          strokeWidth={compact ? "1.5" : "1.2"}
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
        const dotR = compact ? 3 : 2.6;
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
                  stroke="hsl(var(--primary))"
                  strokeWidth="1.2"
                />
                <polygon
                  points={`${x},${y - (reticleR + 2.2)} ${x + (reticleR + 2.2)},${y} ${x},${y + (reticleR + 2.2)} ${x - (reticleR + 2.2)},${y}`}
                  fill="none"
                  stroke={color}
                  strokeWidth="0.9"
                  strokeOpacity="0.85"
                />
                <line x1={x - (reticleR + 4.2)} y1={y} x2={x - (dotR + 2.2)} y2={y} stroke="hsl(var(--primary))" strokeWidth="1" />
                <line x1={x + (dotR + 2.2)} y1={y} x2={x + (reticleR + 4.2)} y2={y} stroke="hsl(var(--primary))" strokeWidth="1" />
                <line x1={x} y1={y - (reticleR + 4.2)} x2={x} y2={y - (dotR + 2.2)} stroke="hsl(var(--primary))" strokeWidth="1" />
                <line x1={x} y1={y + (dotR + 2.2)} x2={x} y2={y + (reticleR + 4.2)} stroke="hsl(var(--primary))" strokeWidth="1" />
              </g>
            )}
            <circle
              cx={x}
              cy={y}
              r={dotR + 1.5}
              fill="none"
              stroke={color}
              strokeWidth="1"
              opacity={isHighlighted ? "0.95" : "0.7"}
              className="sl-blip-pulse"
              style={{ transformOrigin: `${x}px ${y}px`, transformBox: "fill-box" }}
            />
            <circle
              cx={x}
              cy={y}
              r={isHighlighted ? dotR + 0.8 : dotR}
              fill={isHighlighted ? "hsl(var(--primary))" : color}
            />
          </g>
        );
      })}

      {/* Center optical lock dot */}
      <circle
        cx={CENTER}
        cy={CENTER}
        r={compact ? 4 : 3.2}
        fill="none"
        stroke="hsl(var(--brand-secondary) / 0.55)"
        strokeWidth="0.9"
      />
      <circle cx={CENTER} cy={CENTER} r={compact ? 2.2 : 1.8} fill="hsl(var(--primary))" />
    </svg>
  );
}
