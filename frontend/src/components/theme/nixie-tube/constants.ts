export type NixieTubeSize = "xs" | "sm" | "md" | "lg";

/**
 * Hand-crafted single-stroke cathode wire paths for authentic IN-18 proportions
 * inside viewBox="0 0 56 96" (roughly x=16..40, y=22..72).
 */
export const DIGIT_PATHS: Readonly<Record<string, string>> = {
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

export const DOME_PATH =
  "M 8 78 L 8 23 Q 8 7 22 6 L 25 6 Q 28 1 31 6 L 34 6 Q 48 7 48 23 L 48 78 Q 48 83 43 83 L 13 83 Q 8 83 8 78 Z";

export const SEPARATOR_DOME_PATH =
  "M 5 78 L 5 26 Q 5 17 11 16 Q 17 17 17 26 L 17 78 Q 17 83 13.5 83 L 8.5 83 Q 5 83 5 78 Z";

export const GHOST_POOL: readonly string[] = ["8", "0", "3", "6", "9", "2", "5"];

export const GHOST_OFFSETS: readonly number[] = [-1.4, 1.3, -2.2, 2.1, -0.7, 2.9];

export const SIZE_HEIGHT: Readonly<Record<NixieTubeSize, number>> = {
  xs: 30,
  sm: 44,
  md: 64,
  lg: 98,
};

export const GHOST_COUNT: Readonly<Record<NixieTubeSize, number>> = {
  xs: 0,
  sm: 2,
  md: 4,
  lg: 6,
};

export const TUBE_GAP_CLASS: Readonly<Record<NixieTubeSize, string>> = {
  xs: "gap-[1.5px]",
  sm: "gap-[2px]",
  md: "gap-[3px]",
  lg: "gap-[4px]",
};

export const PIN_X_POSITIONS: readonly number[] = [15, 21.5, 28, 34.5, 41];

export const DIGIT_VIEWBOX_W = 56;
export const DIGIT_VIEWBOX_H = 96;
export const SEP_VIEWBOX_W = 22;
export const SEP_VIEWBOX_H = 96;

export const IGNITE_MS = 150;

export function sanitizeId(raw: string): string {
  return raw.replace(/:/g, "").replace(/[^a-zA-Z0-9_-]/g, "");
}

export function getGhostDigits(activeChar: string, count: number): string[] {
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

export function formatClock(date: Date, showSeconds: boolean): string {
  const hours = String(date.getHours()).padStart(2, "0");
  const minutes = String(date.getMinutes()).padStart(2, "0");
  if (!showSeconds) {
    return `${hours}:${minutes}`;
  }
  const seconds = String(date.getSeconds()).padStart(2, "0");
  return `${hours}:${minutes}:${seconds}`;
}
