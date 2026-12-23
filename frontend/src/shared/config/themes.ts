export const THEMES = ["obsidian", "tactical", "arcade", "daylight"] as const;

export type ThemeName = (typeof THEMES)[number];

export const DEFAULT_THEME: ThemeName = "obsidian";

export const THEME_STORAGE_KEY = "shadowlens-theme";

export interface ThemeMeta {
  id: ThemeName;
  labelKey: string;
  descKey: string;
  fallbackLabel: string;
  fallbackDesc: string;
  /** Preview color swatches: [background, primary, brand-secondary] */
  swatches: readonly [string, string, string];
  colorMode: "dark" | "light";
}

export const THEME_META: Record<ThemeName, ThemeMeta> = {
  obsidian: {
    id: "obsidian",
    labelKey: "common:themeObsidian",
    descKey: "common:themeObsidianDesc",
    fallbackLabel: "Obsidian",
    fallbackDesc: "Precision graphite & optical indigo",
    swatches: ["#0c0e13", "#99aaff", "#72d7ea"],
    colorMode: "dark",
  },
  tactical: {
    id: "tactical",
    labelKey: "common:themeTactical",
    descKey: "common:themeTacticalDesc",
    fallbackLabel: "Tactical",
    fallbackDesc: "Stealth midnight HUD & ice cyan",
    swatches: ["#070f17", "#5ce8d3", "#a2e88c"],
    colorMode: "dark",
  },
  arcade: {
    id: "arcade",
    labelKey: "common:themeArcade",
    descKey: "common:themeArcadeDesc",
    fallbackLabel: "Arcade",
    fallbackDesc: "Midnight arcade & pixel accents",
    swatches: ["#100d21", "#c4a8ff", "#6ce4f0"],
    colorMode: "dark",
  },
  daylight: {
    id: "daylight",
    labelKey: "common:themeDaylight",
    descKey: "common:themeDaylightDesc",
    fallbackLabel: "Daylight",
    fallbackDesc: "Clean editorial light canvas",
    swatches: ["#f5f6fa", "#4154c7", "#08758a"],
    colorMode: "light",
  },
};

export function isValidTheme(value: unknown): value is ThemeName {
  return typeof value === "string" && (THEMES as readonly string[]).includes(value);
}

export function getColorMode(theme?: string): "light" | "dark" {
  return theme === "daylight" ? "light" : "dark";
}
