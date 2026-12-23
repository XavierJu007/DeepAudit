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
        stroke="hsl(var(--nixie-brass) / 0.34)"
        strokeWidth="1"
      />
      <line x1="7" y1="1" x2="7" y2="4.5" stroke="hsl(var(--nixie-brass) / 0.24)" strokeWidth="0.9" />
      <line x1="13" y1="1" x2="13" y2="3.5" stroke="hsl(var(--nixie-brass) / 0.18)" strokeWidth="0.9" />
      <line x1="1" y1="7" x2="4.5" y2="7" stroke="hsl(var(--nixie-brass) / 0.24)" strokeWidth="0.9" />
      <line x1="1" y1="13" x2="3.5" y2="13" stroke="hsl(var(--nixie-brass) / 0.18)" strokeWidth="0.9" />
      <circle cx="4" cy="4" r="0.9" fill="hsl(var(--nixie-glow) / 0.42)" />
    </svg>
  );
}

function NixieAtmosphere() {
  return (
    <>
      {/* Smoked dark vignette with ultra-subtle outer incandescent amber halos */}
      <div
        className="absolute inset-0"
        style={{
          background: [
            "radial-gradient(ellipse at 50% 44%, transparent 46%, rgb(4 3 2 / 0.72) 100%)",
            "radial-gradient(circle at 4% 8%, hsl(var(--nixie-glow) / 0.065) 0%, transparent 32%)",
            "radial-gradient(circle at 96% 92%, hsl(var(--nixie-glow) / 0.055) 0%, transparent 34%)",
            "radial-gradient(circle at 92% 10%, hsl(var(--nixie-brass) / 0.045) 0%, transparent 28%)",
            "radial-gradient(circle at 8% 90%, hsl(var(--nixie-brass) / 0.04) 0%, transparent 28%)",
          ].join(", "),
        }}
      />
      {/* Minimalist antique-brass corner calibration ticks */}
      <NixieCornerTicks className="absolute left-3.5 top-3.5 h-10 w-10" />
      <NixieCornerTicks className="absolute right-3.5 top-3.5 h-10 w-10 scale-x-[-1]" />
      <NixieCornerTicks className="absolute bottom-3.5 left-3.5 h-10 w-10 scale-y-[-1]" />
      <NixieCornerTicks className="absolute bottom-3.5 right-3.5 h-10 w-10 scale-x-[-1] scale-y-[-1]" />
      {/* Whisper-fine smoked-brass hairline margin rule */}
      <div
        className="pointer-events-none absolute inset-6 border"
        style={{
          borderColor: "hsl(var(--nixie-brass) / 0.09)",
          borderRadius: "6px",
        }}
      />
    </>
  );
}

function ObsidianAtmosphere() {
  return (
    <>
      {/* Linear-style diffused top-edge slate-indigo ambient light cone */}
      <div
        className="absolute inset-0"
        style={{
          background: [
            "radial-gradient(ellipse 68% 38% at 50% -6%, hsl(var(--primary) / 0.11) 0%, hsl(var(--brand-secondary) / 0.04) 42%, transparent 74%)",
            "radial-gradient(ellipse 46% 30% at 82% 8%, hsl(var(--brand-secondary) / 0.045) 0%, transparent 66%)",
            "radial-gradient(ellipse at 50% 50%, transparent 56%, rgb(2 2 4 / 0.56) 100%)",
          ].join(", "),
        }}
      />
      {/* Single-axis top specular hairline highlight */}
      <div
        className="absolute inset-x-0 top-0 h-px"
        style={{
          background:
            "linear-gradient(90deg, transparent 6%, hsl(var(--border-strong) / 0.42) 26%, hsl(var(--primary) / 0.34) 50%, hsl(var(--border-strong) / 0.42) 74%, transparent 94%)",
        }}
      />
      {/* Quiet architectural left & right hairline margin rules */}
      <div
        className="absolute bottom-12 left-6 top-12 w-px"
        style={{
          background:
            "linear-gradient(180deg, transparent 0%, hsl(var(--border) / 0.42) 18%, hsl(var(--border) / 0.24) 82%, transparent 100%)",
        }}
      />
      <div
        className="absolute bottom-12 right-6 top-12 w-px"
        style={{
          background:
            "linear-gradient(180deg, transparent 0%, hsl(var(--border) / 0.42) 18%, hsl(var(--border) / 0.24) 82%, transparent 100%)",
        }}
      />
    </>
  );
}

const EASTWARD_STARS: ReadonlyArray<{ x: number; y: number; size: number; color: string; opacity: number }> = [
  { x: 64, y: 26, size: 2, color: "#F6ECD9", opacity: 0.72 },
  { x: 148, y: 42, size: 3, color: "#F2B84B", opacity: 0.65 },
  { x: 252, y: 18, size: 2, color: "#F6ECD9", opacity: 0.48 },
  { x: 344, y: 66, size: 2, color: "#F2B84B", opacity: 0.42 },
  { x: 468, y: 28, size: 2, color: "#F6ECD9", opacity: 0.54 },
  { x: 590, y: 48, size: 3, color: "#F6ECD9", opacity: 0.36 },
  { x: 716, y: 22, size: 2, color: "#F2B84B", opacity: 0.62 },
  { x: 838, y: 54, size: 2, color: "#F6ECD9", opacity: 0.46 },
  { x: 932, y: 19, size: 3, color: "#F2B84B", opacity: 0.7 },
  { x: 1034, y: 38, size: 2, color: "#F6ECD9", opacity: 0.6 },
  { x: 1126, y: 28, size: 2, color: "#F2B84B", opacity: 0.44 },
  { x: 108, y: 94, size: 2, color: "#F6ECD9", opacity: 0.3 },
  { x: 1096, y: 88, size: 2, color: "#F2B84B", opacity: 0.32 },
];

function EastwardCornerBracket({ className, flipX, flipY }: { className: string; flipX?: boolean; flipY?: boolean }) {
  const transform =
    flipX && flipY
      ? "scale(-1 -1) translate(-24 -24)"
      : flipX
        ? "scale(-1 1) translate(-24 0)"
        : flipY
          ? "scale(1 -1) translate(0 -24)"
          : undefined;
  return (
    <svg
      viewBox="0 0 24 24"
      shapeRendering="crispEdges"
      className={className}
    >
      <g transform={transform}>
        <rect x="0" y="0" width="16" height="3" fill="#5B4F43" />
        <rect x="0" y="0" width="3" height="16" fill="#5B4F43" />
        <rect x="1" y="1" width="13" height="1" fill="#D8C297" />
        <rect x="1" y="1" width="1" height="13" fill="#D8C297" />
        <rect x="4" y="4" width="3" height="3" fill="#F2B84B" />
        <rect x="5" y="5" width="1" height="1" fill="#FFF0C2" />
      </g>
    </svg>
  );
}

function ArcadeAtmosphere() {
  return (
    <>
      {/* Warm twilight sky vignette + distant amber harbor lantern horizon glow */}
      <div
        className="absolute inset-0"
        style={{
          background: [
            "radial-gradient(ellipse 75% 32% at 50% 104%, hsl(39 86% 62% / 0.12) 0%, hsl(26 70% 42% / 0.05) 44%, transparent 74%)",
            "radial-gradient(ellipse 34% 22% at 14% 96%, hsl(39 86% 62% / 0.075) 0%, transparent 70%)",
            "radial-gradient(ellipse 30% 20% at 86% 96%, hsl(39 86% 62% / 0.065) 0%, transparent 68%)",
            "radial-gradient(ellipse 26% 18% at 74% 92%, hsl(149 52% 55% / 0.045) 0%, transparent 72%)",
            "radial-gradient(ellipse at 50% 48%, transparent 50%, rgb(8 7 12 / 0.58) 100%)",
          ].join(", "),
        }}
      />
      {/* Warm starlit midnight-slate pixel sky */}
      <svg
        viewBox="0 0 1200 180"
        shapeRendering="crispEdges"
        className="absolute inset-x-0 top-0 h-[180px] w-full"
      >
        {EASTWARD_STARS.map((star) => (
          <g key={`${star.x}-${star.y}`} opacity={star.opacity}>
            <rect x={star.x} y={star.y} width={star.size} height={star.size} fill={star.color} />
            {star.size >= 3 && (
              <>
                <rect x={star.x - 2} y={star.y + 1} width="1" height="1" fill="#FFF0C2" />
                <rect x={star.x + 4} y={star.y + 1} width="1" height="1" fill="#FFF0C2" />
                <rect x={star.x + 1} y={star.y - 2} width="1" height="1" fill="#FFF0C2" />
                <rect x={star.x + 1} y={star.y + 4} width="1" height="1" fill="#FFF0C2" />
              </>
            )}
          </g>
        ))}
      </svg>
      {/* Distant pixel firefly embers along lower horizon margin */}
      <svg
        viewBox="0 0 1200 90"
        shapeRendering="crispEdges"
        className="absolute inset-x-0 bottom-0 h-[90px] w-full opacity-55"
      >
        <rect x="92" y="64" width="3" height="3" fill="#F2B84B" />
        <rect x="218" y="48" width="2" height="2" fill="#FFF0C2" />
        <rect x="364" y="72" width="2" height="2" fill="#52C78B" />
        <rect x="842" y="68" width="2" height="2" fill="#52C78B" />
        <rect x="988" y="52" width="3" height="3" fill="#F2B84B" />
        <rect x="1114" y="70" width="2" height="2" fill="#FFF0C2" />
      </svg>
      {/* Crisp Eastward gold-and-parchment pixel corner brackets */}
      <EastwardCornerBracket className="absolute left-3.5 top-3.5 h-6 w-6 opacity-80" />
      <EastwardCornerBracket className="absolute right-3.5 top-3.5 h-6 w-6 opacity-80" flipX />
      <EastwardCornerBracket className="absolute bottom-3.5 left-3.5 h-6 w-6 opacity-80" flipY />
      <EastwardCornerBracket className="absolute bottom-3.5 right-3.5 h-6 w-6 opacity-80" flipX flipY />
    </>
  );
}

function DaylightAtmosphere() {
  return (
    <>
      {/* Calm sunlit warm alabaster paper wash with organic corner warmth */}
      <div
        className="absolute inset-0"
        style={{
          background: [
            "linear-gradient(135deg, hsl(42 60% 99% / 0.72) 0%, transparent 46%, hsl(18 42% 93% / 0.28) 100%)",
            "radial-gradient(ellipse 52% 44% at 0% 0%, hsl(38 42% 90% / 0.36) 0%, transparent 70%)",
            "radial-gradient(ellipse 48% 42% at 100% 100%, hsl(15 52% 58% / 0.045) 0%, transparent 65%)",
          ].join(", "),
        }}
      />
      {/* Whisper-quiet editorial paper margin rule */}
      <div
        className="pointer-events-none absolute inset-5 border border-border/45"
        style={{ borderRadius: "4px" }}
      />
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
      {activeTheme === "tactical" && <ObsidianAtmosphere />}
      {activeTheme === "arcade" && <ArcadeAtmosphere />}
      {activeTheme === "daylight" && <DaylightAtmosphere />}
    </div>
  );
}
