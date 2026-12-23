import { useTheme } from "next-themes";
import { DEFAULT_THEME, isValidTheme, type ThemeName } from "@/shared/config/themes";
import { cn } from "@/shared/utils/utils";

export type DotMatrixTone =
  | "primary"
  | "secondary"
  | "success"
  | "warning"
  | "danger"
  | "foreground";

export interface DotMatrixNumberProps {
  value: string | number;
  className?: string;
  dotSize?: number;
  gap?: number;
  tone?: DotMatrixTone;
  mode?: "auto" | "matrix" | "plain";
}

export interface DotMatrixBarProps {
  value: number;
  max?: number;
  segments?: number;
  className?: string;
  tone?: Exclude<DotMatrixTone, "foreground">;
  label?: string;
}

const TONE_COLOR: Record<DotMatrixTone, string> = {
  primary: "hsl(var(--primary))",
  secondary: "hsl(var(--brand-secondary))",
  success: "hsl(var(--success))",
  warning: "hsl(var(--warning))",
  danger: "hsl(var(--severity-critical))",
  foreground: "hsl(var(--foreground))",
};

const TONE_GLOW: Record<DotMatrixTone, string> = {
  primary: "hsl(var(--primary) / 0.55)",
  secondary: "hsl(var(--brand-secondary) / 0.55)",
  success: "hsl(var(--success) / 0.55)",
  warning: "hsl(var(--warning) / 0.50)",
  danger: "hsl(var(--severity-critical) / 0.55)",
  foreground: "hsl(var(--foreground) / 0.35)",
};

/**
 * 5x7 LED dot-matrix bitmap font.
 * `#` = lit dot, `.` = unlit background matrix cell.
 * Narrower widths are used for punctuation (`.`, `:`, space) for crisp proportions.
 */
const FONT_5X7: Readonly<Record<string, readonly string[]>> = {
  "0": [
    ".###.",
    "#...#",
    "#..##",
    "#.#.#",
    "##..#",
    "#...#",
    ".###.",
  ],
  "1": [
    "..#..",
    ".##..",
    "..#..",
    "..#..",
    "..#..",
    "..#..",
    ".###.",
  ],
  "2": [
    ".###.",
    "#...#",
    "....#",
    "..##.",
    ".#...",
    "#....",
    "#####",
  ],
  "3": [
    "####.",
    "....#",
    "....#",
    ".###.",
    "....#",
    "....#",
    "####.",
  ],
  "4": [
    "...#.",
    "..##.",
    ".#.#.",
    "#..#.",
    "#####",
    "...#.",
    "...#.",
  ],
  "5": [
    "#####",
    "#....",
    "####.",
    "....#",
    "....#",
    "#...#",
    ".###.",
  ],
  "6": [
    "..###",
    ".#...",
    "#....",
    "####.",
    "#...#",
    "#...#",
    ".###.",
  ],
  "7": [
    "#####",
    "....#",
    "...#.",
    "..#..",
    ".#...",
    ".#...",
    ".#...",
  ],
  "8": [
    ".###.",
    "#...#",
    "#...#",
    ".###.",
    "#...#",
    "#...#",
    ".###.",
  ],
  "9": [
    ".###.",
    "#...#",
    "#...#",
    ".####",
    "....#",
    "...#.",
    ".##..",
  ],
  ".": [
    "..",
    "..",
    "..",
    "..",
    "..",
    "##",
    "##",
  ],
  ":": [
    "..",
    "##",
    "##",
    "..",
    "##",
    "##",
    "..",
  ],
  "%": [
    "##..#",
    "##.#.",
    "..#..",
    ".#...",
    "#..##",
    "#..##",
    ".....",
  ],
  "-": [
    ".....",
    ".....",
    ".....",
    ".###.",
    ".....",
    ".....",
    ".....",
  ],
  "—": [
    ".....",
    ".....",
    ".....",
    "#####",
    ".....",
    ".....",
    ".....",
  ],
  "+": [
    ".....",
    "..#..",
    "..#..",
    "#####",
    "..#..",
    "..#..",
    ".....",
  ],
  "/": [
    "....#",
    "...#.",
    "...#.",
    "..#..",
    ".#...",
    ".#...",
    "#....",
  ],
  " ": [
    "...",
    "...",
    "...",
    "...",
    "...",
    "...",
    "...",
  ],
};

function useActiveTheme(): ThemeName {
  const { theme, forcedTheme } = useTheme();
  const candidate = forcedTheme ?? theme;
  return isValidTheme(candidate) ? candidate : DEFAULT_THEME;
}

export function DotMatrixNumber({
  value,
  className,
  dotSize = 3,
  gap = 1,
  tone = "foreground",
  mode = "auto",
}: DotMatrixNumberProps) {
  const activeTheme = useActiveTheme();
  const text = String(value);
  const color = TONE_COLOR[tone];
  const glowColor = TONE_GLOW[tone];

  const chars = Array.from(text);
  const allSupported = chars.length > 0 && chars.every((ch) => ch in FONT_5X7);
  const shouldRenderMatrix =
    allSupported &&
    (mode === "matrix" || (mode === "auto" && (activeTheme === "arcade" || activeTheme === "tactical")));

  if (!shouldRenderMatrix) {
    return (
      <span
        data-dot-matrix="plain"
        data-theme-mode={activeTheme}
        className={cn(
          "inline-flex flex-col items-start font-mono tabular-nums tracking-tight leading-none",
          className,
        )}
        style={{ color }}
      >
        <span>{text}</span>
        {mode !== "plain" && (
          <span
            aria-hidden="true"
            className="mt-1 block h-[2px] w-full opacity-55"
            style={{
              backgroundImage: `radial-gradient(circle, ${color} 1px, transparent 1px)`,
              backgroundSize: "5px 2px",
            }}
          />
        )}
      </span>
    );
  }

  const pitch = dotSize + gap;
  const charGapCols = 1;
  const rows = 7;

  let totalCols = 0;
  const glyphOffsets: Array<{ glyph: readonly string[]; startCol: number; widthCols: number }> = [];
  for (let i = 0; i < chars.length; i += 1) {
    const glyph = FONT_5X7[chars[i]];
    const widthCols = glyph[0].length;
    glyphOffsets.push({ glyph, startCol: totalCols, widthCols });
    totalCols += widthCols + (i < chars.length - 1 ? charGapCols : 0);
  }

  const width = Math.max(dotSize, totalCols * pitch - gap);
  const height = rows * pitch - gap;
  const isArcade = activeTheme === "arcade";
  const isDaylight = activeTheme === "daylight";
  const unlitColor = isDaylight
    ? "hsl(var(--foreground) / 0.10)"
    : "hsl(var(--foreground) / 0.12)";
  const hasGlow = activeTheme === "arcade" || activeTheme === "tactical";

  return (
    <span
      data-dot-matrix="svg"
      data-theme-mode={activeTheme}
      className={cn("inline-flex items-center align-baseline", className)}
    >
      <span className="sr-only">{text}</span>
      <svg
        aria-hidden="true"
        width={width}
        height={height}
        viewBox={`0 0 ${width} ${height}`}
        shapeRendering={isArcade ? "crispEdges" : undefined}
        className={cn("inline-block shrink-0 overflow-visible", hasGlow && "sl-dot-text-glow")}
        style={
          hasGlow
            ? { filter: `drop-shadow(0 0 ${isArcade ? "3px" : "4px"} ${glowColor})` }
            : undefined
        }
      >
        {glyphOffsets.map(({ glyph, startCol }, charIndex) =>
          glyph.map((rowStr, rowIdx) =>
            Array.from(rowStr).map((cell, colIdx) => {
              const x = (startCol + colIdx) * pitch;
              const y = rowIdx * pitch;
              const isLit = cell === "#";
              const key = `${charIndex}-${rowIdx}-${colIdx}`;

              if (isArcade) {
                return (
                  <rect
                    key={key}
                    x={x}
                    y={y}
                    width={dotSize}
                    height={dotSize}
                    fill={isLit ? color : unlitColor}
                  />
                );
              }

              return (
                <circle
                  key={key}
                  cx={x + dotSize / 2}
                  cy={y + dotSize / 2}
                  r={dotSize / 2}
                  fill={isLit ? color : unlitColor}
                />
              );
            }),
          ),
        )}
      </svg>
    </span>
  );
}

export function DotMatrixBar({
  value,
  max = 100,
  segments = 12,
  className,
  tone = "primary",
  label,
}: DotMatrixBarProps) {
  const activeTheme = useActiveTheme();
  const safeMax = max > 0 ? max : 100;
  const clampedSegments = Math.max(1, Math.round(segments));
  const numericValue = Number.isFinite(value) ? value : 0;
  const ratio = Math.max(0, Math.min(1, numericValue / safeMax));
  const activeCount = Math.round(ratio * clampedSegments);
  const color = TONE_COLOR[tone];
  const glowColor = TONE_GLOW[tone];

  return (
    <div
      role="progressbar"
      aria-valuenow={Math.round(ratio * safeMax)}
      aria-valuemin={0}
      aria-valuemax={safeMax}
      aria-label={label}
      data-dot-bar-theme={activeTheme}
      className={cn(
        "flex w-full items-center",
        activeTheme === "arcade" && "gap-[3px]",
        activeTheme === "tactical" && "gap-[3px]",
        activeTheme === "nixie" && "gap-[4px]",
        activeTheme === "daylight" && "w-fit gap-1",
        className,
      )}
    >
      {Array.from({ length: clampedSegments }, (_, index) => {
        const isActive = index < activeCount;

        if (activeTheme === "arcade") {
          return (
            <span
              key={index}
              aria-hidden="true"
              className="relative h-3.5 flex-1 border border-background/80"
              style={{
                backgroundColor: isActive ? color : "hsl(var(--surface-sunken))",
                boxShadow: isActive
                  ? `0 2px 0 rgb(7 4 17 / 0.72), inset 0 2px 0 rgb(255 255 255 / 0.40)`
                  : "inset 1px 1px 0 rgb(7 4 17 / 0.65)",
              }}
            />
          );
        }

        if (activeTheme === "tactical") {
          return (
            <span
              key={index}
              aria-hidden="true"
              className="h-2.5 flex-1 rounded-[1px] border transition-colors"
              style={{
                backgroundColor: isActive ? color : "hsl(var(--surface-sunken) / 0.75)",
                borderColor: isActive ? color : "hsl(var(--border-strong) / 0.6)",
                boxShadow: isActive ? `0 0 8px ${glowColor}` : undefined,
              }}
            />
          );
        }

        if (activeTheme === "daylight") {
          return (
            <span
              key={index}
              aria-hidden="true"
              className="h-2.5 w-2.5 shrink-0 rounded-full border transition-colors"
              style={{
                backgroundColor: isActive ? color : "transparent",
                borderColor: isActive ? color : "hsl(var(--border-strong))",
              }}
            />
          );
        }

        // Nixie warm antique-brass / tungsten-amber analog segmented bar
        return (
          <span
            key={index}
            aria-hidden="true"
            className="h-2.5 flex-1 rounded-[2px] border transition-colors"
            style={{
              backgroundColor: isActive
                ? "hsl(var(--nixie-glow))"
                : "hsl(var(--surface-sunken) / 0.85)",
              backgroundImage: isActive
                ? "linear-gradient(180deg, hsl(var(--nixie-core) / 0.92), hsl(var(--nixie-glow) / 0.86))"
                : undefined,
              borderColor: isActive
                ? "hsl(var(--nixie-core) / 0.72)"
                : "hsl(var(--nixie-brass) / 0.28)",
              boxShadow: isActive
                ? "0 0 8px hsl(var(--nixie-glow) / 0.45), inset 0 1px 0 hsl(var(--nixie-hot) / 0.55)"
                : "inset 0 1px 2px rgb(0 0 0 / 0.55)",
            }}
          />
        );
      })}
    </div>
  );
}
