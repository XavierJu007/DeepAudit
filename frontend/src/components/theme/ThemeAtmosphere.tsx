import { useTheme } from "next-themes";
import { DEFAULT_THEME, isValidTheme, type ThemeName } from "@/shared/config/themes";

function useActiveTheme(): ThemeName {
  const { theme, forcedTheme } = useTheme();
  const candidate = forcedTheme ?? theme;
  return isValidTheme(candidate) ? candidate : DEFAULT_THEME;
}

function NixieCornerTicks({ className }: { className: string }) {
  return (
    <svg
      viewBox="0 0 40 40"
      fill="none"
      className={className}
    >
      <path
        d="M 1 18 L 1 1 L 18 1"
        stroke="hsl(var(--nixie-brass) / 0.42)"
        strokeWidth="1.2"
      />
      <line x1="7" y1="1" x2="7" y2="5" stroke="hsl(var(--nixie-brass) / 0.28)" strokeWidth="1" />
      <line x1="13" y1="1" x2="13" y2="4" stroke="hsl(var(--nixie-brass) / 0.22)" strokeWidth="1" />
      <line x1="1" y1="7" x2="5" y2="7" stroke="hsl(var(--nixie-brass) / 0.28)" strokeWidth="1" />
      <line x1="1" y1="13" x2="4" y2="13" stroke="hsl(var(--nixie-brass) / 0.22)" strokeWidth="1" />
      <circle cx="4.5" cy="4.5" r="1.1" fill="hsl(var(--nixie-glow) / 0.45)" />
    </svg>
  );
}

function NixieAtmosphere() {
  return (
    <>
      {/* Ultra-subtle warm tungsten vignette glow near outer margins */}
      <div
        className="absolute inset-0"
        style={{
          background: [
            "radial-gradient(ellipse at 50% 50%, transparent 50%, hsl(var(--surface-sunken) / 0.54) 100%)",
            "radial-gradient(circle at 6% 10%, hsl(var(--nixie-glow) / 0.085) 0%, transparent 34%)",
            "radial-gradient(circle at 94% 90%, hsl(var(--nixie-glow) / 0.075) 0%, transparent 36%)",
            "radial-gradient(circle at 92% 12%, hsl(var(--nixie-brass) / 0.065) 0%, transparent 32%)",
            "radial-gradient(circle at 8% 88%, hsl(var(--nixie-brass) / 0.055) 0%, transparent 30%)",
          ].join(", "),
        }}
      />
      {/* Fine antique-brass calibration corner ticks */}
      <NixieCornerTicks className="absolute left-3.5 top-3.5 h-10 w-10" />
      <NixieCornerTicks className="absolute right-3.5 top-3.5 h-10 w-10 scale-x-[-1]" />
      <NixieCornerTicks className="absolute bottom-3.5 left-3.5 h-10 w-10 scale-y-[-1]" />
      <NixieCornerTicks className="absolute bottom-3.5 right-3.5 h-10 w-10 scale-x-[-1] scale-y-[-1]" />
      {/* Delicate brass hairline margin frame */}
      <div
        className="pointer-events-none absolute inset-6 border"
        style={{
          borderColor: "hsl(var(--nixie-brass) / 0.12)",
          borderRadius: "4px",
        }}
      />
    </>
  );
}

function TacticalAtmosphere() {
  return (
    <>
      {/* Fine phosphor coordinate dot-matrix + major hairline grid */}
      <div
        className="absolute inset-0"
        style={{
          backgroundImage: [
            "radial-gradient(circle, hsl(var(--primary) / 0.15) 1px, transparent 1px)",
            "linear-gradient(to right, hsl(var(--primary) / 0.05) 1px, transparent 1px)",
            "linear-gradient(to bottom, hsl(var(--primary) / 0.05) 1px, transparent 1px)",
          ].join(", "),
          backgroundSize: "20px 20px, 100px 100px, 100px 100px",
        }}
      />
      {/* Subtle corner HUD radial ambient tint */}
      <div
        className="absolute inset-0"
        style={{
          background: [
            "radial-gradient(circle at 0% 0%, hsl(var(--primary) / 0.09) 0%, transparent 36%)",
            "radial-gradient(circle at 100% 100%, hsl(var(--brand-secondary) / 0.06) 0%, transparent 36%)",
          ].join(", "),
        }}
      />
      {/* Corner optical calibration L-ticks */}
      <div className="absolute left-4 top-4 h-7 w-7 border-l-2 border-t-2 border-primary/40" />
      <div className="absolute right-4 top-4 h-7 w-7 border-r-2 border-t-2 border-primary/40" />
      <div className="absolute bottom-4 left-4 h-7 w-7 border-b-2 border-l-2 border-primary/40" />
      <div className="absolute bottom-4 right-4 h-7 w-7 border-b-2 border-r-2 border-primary/40" />
      {/* Secondary micro scale marks at viewport edges */}
      <span
        className="absolute left-1/2 top-3 -translate-x-1/2 font-mono text-[9px] tracking-[0.25em] text-primary/35"
      >
        000°
      </span>
      <span
        className="absolute bottom-3 left-1/2 -translate-x-1/2 font-mono text-[9px] tracking-[0.25em] text-primary/35"
      >
        180°
      </span>
      {/* Subtle horizontal optical radar sweep bar */}
      <div
        className="sl-tactical-scan absolute inset-x-0 top-0 h-28"
        style={{
          background:
            "linear-gradient(180deg, transparent 0%, hsl(var(--primary) / 0.03) 55%, hsl(var(--primary) / 0.14) 98%, hsl(var(--primary) / 0.30) 100%)",
        }}
      />
    </>
  );
}

function ArcadeAtmosphere() {
  const verticalRays = [-4, -3, -2, -1, 0, 1, 2, 3, 4];
  const horizontalDepths = [18, 34, 54, 78, 106, 138, 174];

  return (
    <>
      {/* Subtle CRT outer scanline sheen keeping center ultra-crisp */}
      <div
        className="absolute inset-0 opacity-45"
        style={{
          backgroundImage:
            "repeating-linear-gradient(0deg, transparent 0px, transparent 3px, hsl(var(--surface-sunken) / 0.28) 4px)",
        }}
      />
      {/* Faint top ambient lavender glow + bottom horizon bloom */}
      <div
        className="absolute inset-0"
        style={{
          background: [
            "radial-gradient(ellipse at 50% 100%, hsl(var(--primary) / 0.16) 0%, transparent 55%)",
            "radial-gradient(ellipse at 50% 50%, transparent 48%, hsl(var(--surface-sunken) / 0.62) 100%)",
          ].join(", "),
        }}
      />
      {/* Perspective neon-lavender arcade floor grid along bottom margin */}
      <svg
        viewBox="0 0 1200 220"
        preserveAspectRatio="none"
        className="absolute inset-x-0 bottom-0 h-[210px] w-full opacity-55"
        aria-hidden="true"
      >
        {/* Horizon line */}
        <line
          x1="0"
          y1="16"
          x2="1200"
          y2="16"
          stroke="hsl(var(--brand-secondary) / 0.32)"
          strokeWidth="1.5"
        />
        {/* Depth perspective horizontal bars */}
        {horizontalDepths.map((y) => (
          <line
            key={y}
            x1="0"
            y1={y}
            x2="1200"
            y2={y}
            stroke="hsl(var(--primary) / 0.22)"
            strokeWidth="1"
          />
        ))}
        {/* Vanishing-point perspective rays */}
        {verticalRays.map((ray) => (
          <line
            key={ray}
            x1={600 + ray * 68}
            y1="16"
            x2={600 + ray * 210}
            y2="220"
            stroke={ray === 0 ? "hsl(var(--brand-secondary) / 0.28)" : "hsl(var(--primary) / 0.24)"}
            strokeWidth="1"
          />
        ))}
      </svg>
      {/* Crisp stepped CRT pixel corner cabinet brackets */}
      <svg
        viewBox="0 0 24 24"
        shapeRendering="crispEdges"
        className="absolute left-3 top-3 h-6 w-6 text-primary/50"
      >
        <rect x="0" y="0" width="16" height="3" fill="currentColor" />
        <rect x="0" y="0" width="3" height="16" fill="currentColor" />
        <rect x="4" y="4" width="3" height="3" fill="hsl(var(--brand-secondary) / 0.65)" />
      </svg>
      <svg
        viewBox="0 0 24 24"
        shapeRendering="crispEdges"
        className="absolute right-3 top-3 h-6 w-6 text-primary/50"
      >
        <rect x="8" y="0" width="16" height="3" fill="currentColor" />
        <rect x="21" y="0" width="3" height="16" fill="currentColor" />
        <rect x="17" y="4" width="3" height="3" fill="hsl(var(--brand-secondary) / 0.65)" />
      </svg>
      <svg
        viewBox="0 0 24 24"
        shapeRendering="crispEdges"
        className="absolute bottom-3 left-3 h-6 w-6 text-primary/50"
      >
        <rect x="0" y="21" width="16" height="3" fill="currentColor" />
        <rect x="0" y="8" width="3" height="16" fill="currentColor" />
        <rect x="4" y="17" width="3" height="3" fill="hsl(var(--brand-secondary) / 0.65)" />
      </svg>
      <svg
        viewBox="0 0 24 24"
        shapeRendering="crispEdges"
        className="absolute bottom-3 right-3 h-6 w-6 text-primary/50"
      >
        <rect x="8" y="21" width="16" height="3" fill="currentColor" />
        <rect x="21" y="8" width="3" height="16" fill="currentColor" />
        <rect x="17" y="17" width="3" height="3" fill="hsl(var(--brand-secondary) / 0.65)" />
      </svg>
      {/* Subtle outer pixel star specks */}
      <svg
        viewBox="0 0 1200 120"
        shapeRendering="crispEdges"
        className="absolute inset-x-0 top-0 h-[120px] w-full opacity-35"
      >
        <rect x="148" y="26" width="3" height="3" fill="hsl(var(--brand-secondary))" />
        <rect x="1032" y="38" width="4" height="4" fill="hsl(var(--primary))" />
        <rect x="920" y="18" width="2" height="2" fill="hsl(var(--brand-secondary))" />
        <rect x="284" y="64" width="2" height="2" fill="hsl(var(--primary))" />
      </svg>
    </>
  );
}

function RegistrationMark({ className }: { className: string }) {
  return (
    <svg
      viewBox="0 0 18 18"
      fill="none"
      className={className}
    >
      <line x1="9" y1="0" x2="9" y2="18" stroke="hsl(var(--foreground) / 0.30)" strokeWidth="1" />
      <line x1="0" y1="9" x2="18" y2="9" stroke="hsl(var(--foreground) / 0.30)" strokeWidth="1" />
      <circle cx="9" cy="9" r="1.5" fill="hsl(var(--primary) / 0.6)" />
    </svg>
  );
}

function DaylightAtmosphere() {
  return (
    <>
      {/* Authentic Swiss / Dieter Rams 16px dot-matrix drafting paper */}
      <div
        className="absolute inset-0"
        style={{
          backgroundImage:
            "radial-gradient(circle, hsl(var(--border-strong) / 0.56) 1px, transparent 1px)",
          backgroundSize: "16px 16px",
        }}
      />
      {/* Subtle drafting sheet margin frame */}
      <div
        className="pointer-events-none absolute inset-4 border border-border/70"
        style={{ borderRadius: "2px" }}
      />
      {/* Hairline editorial corner registration crosshairs (+) */}
      <RegistrationMark className="absolute left-2 top-2 h-[18px] w-[18px]" />
      <RegistrationMark className="absolute right-2 top-2 h-[18px] w-[18px]" />
      <RegistrationMark className="absolute bottom-2 left-2 h-[18px] w-[18px]" />
      <RegistrationMark className="absolute bottom-2 right-2 h-[18px] w-[18px]" />
    </>
  );
}

export function ThemeAtmosphere() {
  const activeTheme = useActiveTheme();

  return (
    <div
      aria-hidden="true"
      data-theme-atmosphere={activeTheme}
      className="pointer-events-none select-none fixed inset-0 overflow-hidden z-0"
    >
      {activeTheme === "nixie" && <NixieAtmosphere />}
      {activeTheme === "tactical" && <TacticalAtmosphere />}
      {activeTheme === "arcade" && <ArcadeAtmosphere />}
      {activeTheme === "daylight" && <DaylightAtmosphere />}
    </div>
  );
}
