import { cn } from "@/shared/utils/utils";

export interface ShadowLensLogoProps {
  variant?: "standard" | "micro";
  size?: number;
  className?: string;
}

/**
 * ShadowLens Optical Aperture Mark (pure CSS theme morphing — zero hydration flash)
 * - `.sl-logo-standard`: crisp optical aperture SVG (nixie, tactical, daylight)
 * - `.sl-logo-tactical-ticks`: aerospace degree-tick ring (tactical only)
 * - `.sl-logo-pixel`: stepped 16×16 8-bit pixel-art aperture SVG (arcade only)
 */
export function ShadowLensLogo({
  variant = "standard",
  size = 32,
  className,
}: ShadowLensLogoProps) {
  return (
    <span
      className={cn(
        "sl-logo relative inline-flex shrink-0 items-center justify-center align-middle",
        className
      )}
      style={{ width: size, height: size }}
      aria-hidden="true"
    >
      {variant === "micro" ? (
        <svg
          viewBox="0 0 16 16"
          fill="none"
          xmlns="http://www.w3.org/2000/svg"
          className="sl-logo-standard h-full w-full text-primary"
          aria-hidden="true"
        >
          {/* Aerospace cardinal ticks — shown only in tactical theme */}
          <g className="sl-logo-tactical-ticks" stroke="currentColor" strokeWidth="0.7" opacity="0.75">
            <line x1="8" y1="0.2" x2="8" y2="1.3" />
            <line x1="8" y1="14.7" x2="8" y2="15.8" />
            <line x1="0.2" y1="8" x2="1.3" y2="8" />
            <line x1="14.7" y1="8" x2="15.8" y2="8" />
          </g>
          {/* Thicker outer aperture ring for razor-sharp small-size rendering */}
          <path
            d="M 2.25 12.34 A 7.2 7.2 0 0 1 12.34 2.25 L 10.76 3.83 A 5.0 5.0 0 0 0 3.83 10.76 Z"
            fill="currentColor"
          />
          <path
            d="M 13.75 3.66 A 7.2 7.2 0 0 1 3.66 13.75 L 5.24 12.17 A 5.0 5.0 0 0 0 12.17 5.24 Z"
            fill="currentColor"
          />
          {/* Bold 4-point optical focus star */}
          <path
            d="M 8 4.4 L 9.1 6.9 L 11.6 8 L 9.1 9.1 L 8 11.6 L 6.9 9.1 L 4.4 8 L 6.9 6.9 Z"
            fill="var(--logo-focus, hsl(var(--brand-secondary)))"
          />
        </svg>
      ) : (
        <svg
          viewBox="0 0 40 40"
          fill="none"
          xmlns="http://www.w3.org/2000/svg"
          className="sl-logo-standard h-full w-full text-primary"
          aria-hidden="true"
        >
          {/* Precision aerospace degree-tick ring — shown only in tactical theme */}
          <g className="sl-logo-tactical-ticks" stroke="currentColor" strokeLinecap="square">
            {/* Cardinal major ticks (000 / 090 / 180 / 270 deg) */}
            <line x1="20" y1="0.4" x2="20" y2="2.6" strokeWidth="1.2" opacity="0.95" />
            <line x1="20" y1="37.4" x2="20" y2="39.6" strokeWidth="1.2" opacity="0.95" />
            <line x1="0.4" y1="20" x2="2.6" y2="20" strokeWidth="1.2" opacity="0.95" />
            <line x1="37.4" y1="20" x2="39.6" y2="20" strokeWidth="1.2" opacity="0.95" />
            {/* 30-degree minor ticks */}
            <line x1="29.3" y1="3.9" x2="29.9" y2="2.8" strokeWidth="0.9" opacity="0.65" />
            <line x1="36.1" y1="10.7" x2="37.2" y2="10.1" strokeWidth="0.9" opacity="0.65" />
            <line x1="36.1" y1="29.3" x2="37.2" y2="29.9" strokeWidth="0.9" opacity="0.65" />
            <line x1="29.3" y1="36.1" x2="29.9" y2="37.2" strokeWidth="0.9" opacity="0.65" />
            <line x1="10.7" y1="36.1" x2="10.1" y2="37.2" strokeWidth="0.9" opacity="0.65" />
            <line x1="3.9" y1="29.3" x2="2.8" y2="29.9" strokeWidth="0.9" opacity="0.65" />
            <line x1="3.9" y1="10.7" x2="2.8" y2="10.1" strokeWidth="0.9" opacity="0.65" />
            <line x1="10.7" y1="3.9" x2="10.1" y2="2.8" strokeWidth="0.9" opacity="0.65" />
            {/* Subtle dashed outer calibration arc */}
            <circle
              cx="20"
              cy="20"
              r="18.9"
              strokeWidth="0.5"
              strokeDasharray="2 3"
              opacity="0.45"
            />
          </g>
          {/* Broken outer circular ring with opposing diagonal aperture notches */}
          <path
            d="M 6.71 30.60 A 17 17 0 0 1 30.60 6.71 L 28.04 9.28 A 13.4 13.4 0 0 0 9.28 28.04 Z"
            fill="currentColor"
          />
          <path
            d="M 33.29 9.40 A 17 17 0 0 1 9.40 33.29 L 11.96 30.72 A 13.4 13.4 0 0 0 30.72 11.96 Z"
            fill="currentColor"
          />
          {/* Inner offset refraction crescent arc */}
          <path
            d="M 20 10.2 A 9.8 9.8 0 1 0 29.8 20 A 8.95 8.95 0 1 1 20 10.2 Z"
            fill="currentColor"
            fillOpacity="0.65"
          />
          {/* Crisp 4-point center optical focus star */}
          <path
            d="M 20 14.2 Q 20.8 19.2 25.8 20 Q 20.8 20.8 20 25.8 Q 19.2 20.8 14.2 20 Q 19.2 19.2 20 14.2 Z"
            fill="var(--logo-focus, hsl(var(--brand-secondary)))"
          />
        </svg>
      )}

      {/* Authentic 16×16 8-bit pixel-art Optical Aperture — shown only in arcade theme */}
      <svg
        viewBox="0 0 16 16"
        shapeRendering="crispEdges"
        fill="none"
        xmlns="http://www.w3.org/2000/svg"
        className="sl-logo-pixel h-full w-full text-primary"
        aria-hidden="true"
      >
        {/* Top-left stepped pixel aperture arc */}
        <g fill="currentColor">
          <rect x="5" y="1" width="6" height="1" />
          <rect x="3" y="2" width="3" height="1" />
          <rect x="2" y="3" width="2" height="1" />
          <rect x="1" y="4" width="2" height="1" />
          <rect x="1" y="5" width="2" height="5" />
          <rect x="2" y="10" width="2" height="1" />
        </g>
        {/* Bottom-right stepped pixel aperture arc (180-degree symmetric) */}
        <g fill="currentColor">
          <rect x="12" y="5" width="2" height="1" />
          <rect x="13" y="6" width="2" height="5" />
          <rect x="13" y="11" width="2" height="1" />
          <rect x="12" y="12" width="2" height="1" />
          <rect x="10" y="13" width="3" height="1" />
          <rect x="5" y="14" width="6" height="1" />
        </g>
        {/* Cyan pixel diamond optical focus core */}
        <g fill="var(--logo-focus, hsl(var(--brand-secondary)))">
          <rect x="7" y="4" width="2" height="2" />
          <rect x="6" y="6" width="4" height="1" />
          <rect x="5" y="7" width="6" height="2" />
          <rect x="6" y="9" width="4" height="1" />
          <rect x="7" y="10" width="2" height="2" />
        </g>
        {/* Crisp single-pixel specular glint */}
        <rect x="7" y="6" width="1" height="1" fill="#FFFFFF" fillOpacity="0.82" />
      </svg>
    </span>
  );
}

export interface ShadowLensWordmarkProps {
  className?: string;
  showSubtitle?: boolean;
}

export function ShadowLensWordmark({
  className,
  showSubtitle = false,
}: ShadowLensWordmarkProps) {
  return (
    <span className={cn("sl-wordmark inline-flex flex-col leading-none select-none", className)}>
      <span className="sl-wordmark-text font-display tracking-tight text-foreground">
        <span className="sl-wordmark-shadow font-semibold">Shadow</span>
        <span className="sl-wordmark-lens font-normal text-primary">Lens</span>
      </span>
      {showSubtitle && (
        <span className="sl-wordmark-sub mt-1 font-sans text-[10px] font-medium uppercase tracking-[0.2em] text-muted-foreground">
          Code Security Intelligence
        </span>
      )}
    </span>
  );
}
