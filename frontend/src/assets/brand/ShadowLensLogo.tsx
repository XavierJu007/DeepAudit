import { cn } from "@/shared/utils/utils";

export interface ShadowLensLogoProps {
  variant?: "standard" | "micro";
  size?: number;
  className?: string;
}

/**
 * ShadowLens Optical Aperture Mark
 * - Outer broken circular ring with opposing 45-degree aperture notches
 * - Inner offset refraction crescent arc (standard variant)
 * - Crisp 4-point center diamond optical focus star
 */
export function ShadowLensLogo({
  variant = "standard",
  size = 32,
  className,
}: ShadowLensLogoProps) {
  if (variant === "micro") {
    return (
      <svg
        width={size}
        height={size}
        viewBox="0 0 16 16"
        fill="none"
        xmlns="http://www.w3.org/2000/svg"
        className={cn("shrink-0 text-primary", className)}
        aria-hidden="true"
      >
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
    );
  }

  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 40 40"
      fill="none"
      xmlns="http://www.w3.org/2000/svg"
      className={cn("shrink-0 text-primary", className)}
      aria-hidden="true"
    >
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
    <span className={cn("inline-flex flex-col leading-none select-none", className)}>
      <span className="font-display tracking-tight text-foreground">
        <span className="font-semibold">Shadow</span>
        <span className="font-normal text-primary">Lens</span>
      </span>
      {showSubtitle && (
        <span className="mt-1 font-sans text-[10px] font-medium uppercase tracking-[0.2em] text-muted-foreground">
          Code Security Intelligence
        </span>
      )}
    </span>
  );
}
