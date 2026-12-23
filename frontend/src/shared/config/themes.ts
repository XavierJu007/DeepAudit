export const THEMES = ["nixie", "tactical", "arcade", "daylight"] as const;

export type ThemeName = (typeof THEMES)[number];

export const DEFAULT_THEME: ThemeName = "nixie";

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
  nixie: {
    id: "nixie",
    labelKey: "common:themeNixie",
    descKey: "common:themeNixieDesc",
    fallbackLabel: "Nixie",
    fallbackDesc: "Steins;Gate vacuum tubes & smoked brass",
    swatches: ["#0a0908", "#f8761f", "#c9a461"],
    colorMode: "dark",
  },
  tactical: {
    id: "tactical",
    labelKey: "common:themeTactical",
    descKey: "common:themeTacticalDesc",
    fallbackLabel: "Obsidian",
    fallbackDesc: "Linear obsidian craft & hairline precision",
    swatches: ["#08080a", "#5e6ad2", "#7a7fad"],
    colorMode: "dark",
  },
  arcade: {
    id: "arcade",
    labelKey: "common:themeArcade",
    descKey: "common:themeArcadeDesc",
    fallbackLabel: "Arcade RPG",
    fallbackDesc: "16-bit cozy RPG frames & warm lanterns",
    swatches: ["#121118", "#f2b84b", "#52c78b"],
    colorMode: "dark",
  },
  daylight: {
    id: "daylight",
    labelKey: "common:themeDaylight",
    descKey: "common:themeDaylightDesc",
    fallbackLabel: "Editorial",
    fallbackDesc: "Warm alabaster paper & terracotta calm",
    swatches: ["#faf9f5", "#cc785c", "#429483"],
    colorMode: "light",
  },
};

export function isValidTheme(value: unknown): value is ThemeName {
  return typeof value === "string" && (THEMES as readonly string[]).includes(value);
}

export function normalizeTheme(value: unknown): ThemeName {
  if (value === "obsidian") return "nixie";
  return isValidTheme(value) ? value : DEFAULT_THEME;
}

export function getColorMode(theme?: string): "light" | "dark" {
  return theme === "daylight" ? "light" : "dark";
}
