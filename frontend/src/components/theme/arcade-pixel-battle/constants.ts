import type { CodeShardDef, StarDef, TownhouseDef } from "./types";

export const CANVAS_W = 240;
export const CANVAS_H = 140;
export const FLOOR_Y = 106;
export const HERO_X = 36;
export const MONSTER_REST_X = 166;
export const MAX_DT = 0.05;
export const SPRITE_SCALE = 2;

// Eastward 16-bit Japanese cozy RPG night-alley palette
export const PALETTE = {
  skyTop: "#121118",
  skyMid: "#181622",
  skyHorizon: "#231E2C",
  horizonGlow: "#362724",
  ink: "#0B0910",
  cream: "#F6ECD9",
  parchment: "#D8C297",
  white: "#FFF6E3",
  emerald: "#52C78B",
  emeraldBright: "#8BE2B2",
  emeraldDeep: "#256647",
  emeraldMoss: "#347A56",
  amber: "#F2B84B",
  amberBright: "#FFF0C2",
  amberMid: "#D98A36",
  amberShade: "#945B24",
  lanternGlow: "#4C341F",
  lanternCore: "#FFE4A3",
  crimson: "#EB5B69",
  crimsonBright: "#F9A6AE",
  crimsonShade: "#9A2D39",
  tangerine: "#E88B4A",
  tangerineBright: "#F7C89E",
  tangerineShade: "#934D21",
  brass: "#D8B268",
  brassBright: "#F5E2B2",
  brassShade: "#856230",
  tunic: "#F6ECD9",
  tunicShade: "#C5B49A",
  boots: "#4A3224",
  blasterBody: "#6E5A4C",
  floorBase: "#241E1E",
  floorTile: "#342B28",
  floorTileLit: "#463932",
  floorMortar: "#171212",
  floorBevel: "#57473C",
  houseDark: "#1B1722",
  houseBrick: "#261F25",
  houseRoof: "#15121B",
  houseTrim: "#3C312D",
  archBody: "#2E2525",
  archEdge: "#4A3B34",
  woodPost: "#4C3626",
  glyphDim: "#3B3135",
} as const;

export const STARS: readonly StarDef[] = [
  { x: 14, y: 12, phase: 0.2, color: PALETTE.white, big: true },
  { x: 42, y: 20, phase: 1.4, color: PALETTE.amberBright },
  { x: 68, y: 9, phase: 2.1, color: PALETTE.cream },
  { x: 96, y: 24, phase: 0.9, color: PALETTE.amber },
  { x: 124, y: 14, phase: 3.3, color: PALETTE.white, big: true },
  { x: 152, y: 22, phase: 1.7, color: PALETTE.amberBright },
  { x: 184, y: 10, phase: 2.8, color: PALETTE.cream },
  { x: 214, y: 18, phase: 0.5, color: PALETTE.white },
  { x: 228, y: 31, phase: 2.4, color: PALETTE.amber },
  { x: 28, y: 33, phase: 1.9, color: PALETTE.cream },
  { x: 112, y: 34, phase: 3.8, color: PALETTE.amberBright },
  { x: 198, y: 32, phase: 0.1, color: PALETTE.amber },
];

// Cozy Eastward street townhouses & harbor roofs
export const TOWNHOUSES: readonly TownhouseDef[] = [
  { x: 4, w: 28, h: 46, windows: 2, ivy: true },
  { x: 38, w: 22, h: 34, windows: 1 },
  { x: 66, w: 34, h: 52, windows: 2, ivy: true },
  { x: 108, w: 26, h: 38, windows: 1 },
  { x: 140, w: 30, h: 48, windows: 2 },
  { x: 178, w: 24, h: 36, windows: 1, ivy: true },
  { x: 208, w: 36, h: 54, windows: 2 },
];

export const CODE_SHARDS: readonly CodeShardDef[] = [
  { text: "<>", baseX: 28, y: 40, speed: 5.5 },
  { text: "{}", baseX: 98, y: 28, speed: 4 },
  { text: "01", baseX: 164, y: 38, speed: 5 },
  { text: "=>", baseX: 218, y: 26, speed: 3.5 },
];
