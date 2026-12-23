import {
  useCallback,
  useEffect,
  useRef,
  useState,
  type PointerEvent as ReactPointerEvent,
} from "react";
import { useTranslation } from "react-i18next";
import { DotMatrixNumber } from "@/components/theme/DotMatrixDisplay";
import { playThemeSfx } from "@/shared/audio/themeSfx";
import { cn } from "@/shared/utils/utils";

const CANVAS_W = 240;
const CANVAS_H = 140;
const FLOOR_Y = 106;
const HERO_X = 36;
const MONSTER_REST_X = 166;
const MAX_DT = 0.05;
const SPRITE_SCALE = 2;

// Eastward 16-bit Japanese cozy RPG night-alley palette
const PALETTE = {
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

type ColorMap = Readonly<Record<string, string>>;

interface SpriteDef {
  rows: readonly string[];
  colors: ColorMap;
}

// Cozy RPG traveler: forest-emerald hooded cloak, amber-gold optical visor, cream tunic
const HERO_COLORS: ColorMap = {
  ".": "",
  o: PALETTE.ink,
  h: PALETTE.emeraldBright,
  c: PALETTE.emerald,
  d: PALETTE.emeraldDeep,
  v: PALETTE.amber,
  w: PALETTE.white,
  t: PALETTE.tunic,
  s: PALETTE.tunicShade,
  b: PALETTE.boots,
  g: PALETTE.blasterBody,
  y: PALETTE.amberBright,
};

// 16x18 Lens Ranger sprites
const HERO_WALK_0: SpriteDef = {
  colors: HERO_COLORS,
  rows: [
    "....ooooooo.....",
    "...ohhhhhhho....",
    "..ohcccccccho...",
    "..ocoooooooco...",
    "..ocovvvvvwoo...",
    "..ocovvvvvcoo...",
    "..ocoooooooco...",
    ".oddcottttooo...",
    "odddcotttgggyo..",
    "odddcotttsggvvo.",
    ".oddcottttoooo..",
    ".oddcotttto.....",
    "..oocobbbbo.....",
    "...obbo.obbo....",
    "...obbo..obbo...",
    "...obbo..obbo...",
    "..obbbo...obbo..",
    "..oooo....oooo..",
  ],
};

const HERO_WALK_1: SpriteDef = {
  colors: HERO_COLORS,
  rows: [
    "....ooooooo.....",
    "...ohhhhhhho....",
    "..ohcccccccho...",
    "..ocoooooooco...",
    "..ocovvvvvwoo...",
    "..ocovvvvvcoo...",
    "..ocoooooooco...",
    "odddcottttooo...",
    "odddcotttgggyo..",
    ".oddcotttsggvvo.",
    "..odcottttoooo..",
    "..oocotttto.....",
    "...ocobbbbo.....",
    "...obboobbo.....",
    "...obboobbo.....",
    "..obbo.obbo.....",
    "..obbo.obbbo....",
    "..oooo..oooo....",
  ],
};

const HERO_ATTACK: SpriteDef = {
  colors: HERO_COLORS,
  rows: [
    "....ooooooo.....",
    "...ohhhhhhho....",
    "..ohcccccccho...",
    "..ocoooooooco...",
    "..ocovvvvvwoo...",
    "..ocovvvvvcoo...",
    "..ocoooooooco...",
    ".oddcottttoooo..",
    "odddcotttgggywo.",
    "odddcotttsggvvwo",
    ".oddcottttoooo..",
    ".oddcotttto.....",
    "..oocobbbbo.....",
    "..obbo..obbo....",
    "..obbo...obbo...",
    ".obbo....obbo...",
    ".obbbo...obbbo..",
    ".oooo....oooo...",
  ],
};

interface BugDef {
  id: string;
  name: string;
  cwe: string;
  maxHp: number;
  accent: string;
  hoverY: number;
  frames: readonly [SpriteDef, SpriteDef];
}

const SLIME_COLORS: ColorMap = {
  ".": "",
  o: PALETTE.ink,
  a: PALETTE.crimson,
  b: PALETTE.crimsonShade,
  h: PALETTE.crimsonBright,
  w: PALETTE.white,
  e: PALETTE.ink,
};

const BAT_COLORS: ColorMap = {
  ".": "",
  o: PALETTE.ink,
  a: PALETTE.tangerine,
  b: PALETTE.tangerineShade,
  h: PALETTE.tangerineBright,
  g: PALETTE.crimson,
  y: PALETTE.amber,
  w: PALETTE.white,
};

const GOLEM_COLORS: ColorMap = {
  ".": "",
  o: PALETTE.ink,
  a: PALETTE.brass,
  b: PALETTE.brassShade,
  h: PALETTE.brassBright,
  c: PALETTE.emerald,
  r: PALETTE.crimson,
  w: PALETTE.white,
};

const BUG_ROSTER: readonly BugDef[] = [
  {
    id: "sqli",
    name: "SQLi Slime",
    cwe: "CWE-89",
    maxHp: 4,
    accent: PALETTE.crimson,
    hoverY: 0,
    frames: [
      {
        colors: SLIME_COLORS,
        rows: [
          ".....oooooo.....",
          "...oohhhhhhoo...",
          "..ohhhhaaaaaoo..",
          ".ohhaaaaaaaaaoo.",
          ".ohaaaeeaaeeaao.",
          ".oaaaewaaewaabo.",
          "oaaaaeaaaeeaaabo",
          "oaaaaaaaaaaaabbo",
          "oaaabbbbbaaaabbo",
          "oaaabbbbaaaabbbo",
          ".oabbbbbbbbbboo.",
          "..oooooooooooo..",
          "................",
        ],
      },
      {
        colors: SLIME_COLORS,
        rows: [
          "................",
          "....oooooooo....",
          "..oohhhhhhhhoo..",
          ".ohhaaaaaaaaaoo.",
          ".ohaaaeeaaeeaao.",
          ".oaaaewaaewaabo.",
          "oaaaaeaaaeeaaabo",
          "oaaaaaaaaaaaabbo",
          "oaaabbbbbbaaabbo",
          "oaabbbbbbbbbbbbo",
          "oabbbbbbbbbbbbbo",
          ".oooooooooooooo.",
          "................",
        ],
      },
    ],
  },
  {
    id: "xss",
    name: "XSS Bat",
    cwe: "CWE-79",
    maxHp: 3,
    accent: PALETTE.tangerine,
    hoverY: 10,
    frames: [
      {
        colors: BAT_COLORS,
        rows: [
          "oo..............oo",
          "ogo....oooo....ogo",
          "oaoo..ohhhho..ooao",
          ".oaaaooaaooaooaao.",
          "..oaaoaaooaooaao..",
          "..obbaaywawyabbo..",
          "...obbaaaaaabbo...",
          "....oobawwabooo...",
          ".....o.obbo.o.....",
          ".......oooo.......",
          "..................",
          "..................",
        ],
      },
      {
        colors: BAT_COLORS,
        rows: [
          "..................",
          ".......oooo.......",
          "......ohhhho......",
          ".....oaaooaao.....",
          "..oo.oaaooaao.oo..",
          ".oaoooaywawyoooao.",
          "ogoaaaoaaaaaoaaogo",
          "oabbboobawwabobbao",
          ".oo..o.obbo.o..oo.",
          ".......oooo.......",
          "..................",
          "..................",
        ],
      },
    ],
  },
  {
    id: "rce",
    name: "RCE Golem",
    cwe: "CWE-78",
    maxHp: 5,
    accent: PALETTE.amber,
    hoverY: 0,
    frames: [
      {
        colors: GOLEM_COLORS,
        rows: [
          "....oooooooo....",
          "...ohhhhhhhho...",
          "..ohaaooooaaho..",
          "..oharrrrrraho..",
          "..ohaooooooaao..",
          ".oooaaaaaaaaaoo.",
          "ohaaaoohhhhooaao",
          "oaaaaoocwwcoaaao",
          "obaaaooccccoaaao",
          "obbaaoohhhhoabbo",
          ".ooaaooooooaaoo.",
          "..obaaaaaaaaao..",
          "..obbbboobbboo..",
          "..obbbbo.obbbo..",
          "..obbbbo.obbbo..",
          "..obbboo.obbbo..",
          ".obbbbo...obbbbo",
          ".oooooo...oooooo",
        ],
      },
      {
        colors: GOLEM_COLORS,
        rows: [
          "....oooooooo....",
          "...ohhhhhhhho...",
          "..ohaaooooaaho..",
          "..oharrrrrraho..",
          "..ohaooooooaao..",
          "oooaaaaaaaaaaooo",
          "ohaaaoohhhhooaao",
          "oaaaaoocwwcoaaao",
          "obaaaooccccoaaao",
          ".obaaoohhhhoabbo",
          "..ooaooooooaaoo.",
          "..obaaaaaaaaao..",
          "..obbbboobbboo..",
          "...obbbo.obbbo..",
          "..obbbbo.obbbo..",
          "..obbboo.obbbo..",
          "..obbbbo.obbbo..",
          "..oooooo.ooooo..",
        ],
      },
    ],
  },
];

const COIN_FRAMES: readonly [SpriteDef, SpriteDef] = [
  {
    colors: {
      ".": "",
      o: PALETTE.ink,
      y: PALETTE.amber,
      h: PALETTE.amberBright,
      d: PALETTE.amberShade,
    },
    rows: [
      "..oooo..",
      ".ohyyyo.",
      "ohyddyyo",
      "ohydhyyo",
      "ohydhyyo",
      "ohyddyyo",
      ".oyddyo.",
      "..oooo..",
    ],
  },
  {
    colors: {
      ".": "",
      o: PALETTE.ink,
      y: PALETTE.amber,
      h: PALETTE.amberBright,
      d: PALETTE.amberShade,
    },
    rows: [
      "...oo...",
      "..ohyo..",
      "..ohyo..",
      "..ohyo..",
      "..oydo..",
      "..oydo..",
      "..oydo..",
      "...oo...",
    ],
  },
];

// Compact 3x5 pixel bitmap font for ultra-crisp labels inside canvas
const FONT_3X5: Readonly<Record<string, readonly string[]>> = {
  A: [".#.", "#.#", "###", "#.#", "#.#"],
  B: ["##.", "#.#", "##.", "#.#", "##."],
  C: [".##", "#..", "#..", "#..", ".##"],
  D: ["##.", "#.#", "#.#", "#.#", "##."],
  E: ["###", "#..", "##.", "#..", "###"],
  F: ["###", "#..", "##.", "#..", "#.."],
  G: [".##", "#..", "#.#", "#.#", ".##"],
  H: ["#.#", "#.#", "###", "#.#", "#.#"],
  I: ["###", ".#.", ".#.", ".#.", "###"],
  J: ["..#", "..#", "..#", "#.#", ".#."],
  K: ["#.#", "#.#", "##.", "#.#", "#.#"],
  L: ["#..", "#..", "#..", "#..", "###"],
  M: ["#.#", "###", "###", "#.#", "#.#"],
  N: ["###", "#.#", "#.#", "#.#", "#.#"],
  O: [".#.", "#.#", "#.#", "#.#", ".#."],
  P: ["##.", "#.#", "##.", "#..", "#.."],
  Q: [".#.", "#.#", "#.#", ".##", "..#"],
  R: ["##.", "#.#", "##.", "#.#", "#.#"],
  S: [".##", "#..", ".#.", "..#", "##."],
  T: ["###", ".#.", ".#.", ".#.", ".#."],
  U: ["#.#", "#.#", "#.#", "#.#", "###"],
  V: ["#.#", "#.#", "#.#", "#.#", ".#."],
  W: ["#.#", "#.#", "###", "###", "#.#"],
  X: ["#.#", "#.#", ".#.", "#.#", "#.#"],
  Y: ["#.#", "#.#", ".#.", ".#.", ".#."],
  Z: ["###", "..#", ".#.", "#..", "###"],
  "0": ["###", "#.#", "#.#", "#.#", "###"],
  "1": [".#.", "##.", ".#.", ".#.", "###"],
  "2": ["###", "..#", "###", "#..", "###"],
  "3": ["###", "..#", "###", "..#", "###"],
  "4": ["#.#", "#.#", "###", "..#", "..#"],
  "5": ["###", "#..", "###", "..#", "###"],
  "6": ["###", "#..", "###", "#.#", "###"],
  "7": ["###", "..#", "..#", ".#.", ".#."],
  "8": ["###", "#.#", "###", "#.#", "###"],
  "9": ["###", "#.#", "###", "..#", "###"],
  "-": ["...", "...", "###", "...", "..."],
  "+": ["...", ".#.", "###", ".#.", "..."],
  "!": [".#.", ".#.", ".#.", "...", ".#."],
  "<": ["..#", ".#.", "#..", ".#.", "..#"],
  ">": ["#..", ".#.", "..#", ".#.", "#.."],
  "{": [".##", ".#.", "#..", ".#.", ".##"],
  "}": ["##.", ".#.", "..#", ".#.", "##."],
  "/": ["..#", "..#", ".#.", "#..", "#.."],
  "*": ["#.#", ".#.", "###", ".#.", "#.#"],
  "=": ["...", "###", "...", "###", "..."],
  " ": ["...", "...", "...", "...", "..."],
};

const STARS: ReadonlyArray<{ x: number; y: number; phase: number; color: string; big?: boolean }> = [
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
const TOWNHOUSES: ReadonlyArray<{ x: number; w: number; h: number; windows: number; ivy?: boolean }> = [
  { x: 4, w: 28, h: 46, windows: 2, ivy: true },
  { x: 38, w: 22, h: 34, windows: 1 },
  { x: 66, w: 34, h: 52, windows: 2, ivy: true },
  { x: 108, w: 26, h: 38, windows: 1 },
  { x: 140, w: 30, h: 48, windows: 2 },
  { x: 178, w: 24, h: 36, windows: 1, ivy: true },
  { x: 208, w: 36, h: 54, windows: 2 },
];

const CODE_SHARDS: ReadonlyArray<{ text: string; baseX: number; y: number; speed: number }> = [
  { text: "<>", baseX: 28, y: 40, speed: 5.5 },
  { text: "{}", baseX: 98, y: 28, speed: 4 },
  { text: "01", baseX: 164, y: 38, speed: 5 },
  { text: "=>", baseX: 218, y: 26, speed: 3.5 },
];

interface Bolt {
  x: number;
  y: number;
  vx: number;
  damage: number;
  manual: boolean;
}

interface Particle {
  x: number;
  y: number;
  vx: number;
  vy: number;
  life: number;
  maxLife: number;
  color: string;
  size: number;
}

interface FloatingText {
  x: number;
  y: number;
  vy: number;
  text: string;
  color: string;
  life: number;
  maxLife: number;
}

interface Coin {
  x: number;
  y: number;
  vx: number;
  vy: number;
  active: boolean;
  bounces: number;
  collecting: boolean;
}

interface AimReticle {
  active: boolean;
  x: number;
  y: number;
}

interface GameState {
  time: number;
  scroll: number;
  phase: "patrol" | "lock" | "fight" | "coin";
  phaseTimer: number;
  bugIndex: number;
  bugX: number;
  bugHp: number;
  bugFlash: number;
  bugKnockback: number;
  heroHopTimer: number;
  heroAttackTimer: number;
  muzzleFlash: number;
  autoFireCooldown: number;
  shakeTimer: number;
  score: number;
  patchedCount: number;
  bolts: Bolt[];
  particles: Particle[];
  floatTexts: FloatingText[];
  coin: Coin | null;
}

function createInitialState(reducedMotion: boolean): GameState {
  if (reducedMotion) {
    // Cozy frozen showcase frame: Emerald Ranger mid-shot vs Crimson SQLi Slime
    return {
      time: 1.2,
      scroll: 26,
      phase: "fight",
      phaseTimer: 0,
      bugIndex: 0,
      bugX: MONSTER_REST_X,
      bugHp: 2,
      bugFlash: 0.08,
      bugKnockback: 2,
      heroHopTimer: 0.14,
      heroAttackTimer: 0.25,
      muzzleFlash: 0.1,
      autoFireCooldown: 0.8,
      shakeTimer: 0,
      score: 100,
      patchedCount: 1,
      bolts: [
        { x: 112, y: 89, vx: 155, damage: 2, manual: true },
      ],
      particles: [
        { x: 168, y: 86, vx: 14, vy: -22, life: 0.35, maxLife: 0.5, color: PALETTE.amber, size: 2 },
        { x: 174, y: 80, vx: 22, vy: -18, life: 0.3, maxLife: 0.5, color: PALETTE.white, size: 2 },
        { x: 162, y: 92, vx: -12, vy: -16, life: 0.32, maxLife: 0.5, color: PALETTE.emerald, size: 2 },
        { x: 182, y: 90, vx: 18, vy: -10, life: 0.28, maxLife: 0.5, color: PALETTE.amberBright, size: 2 },
        { x: 178, y: 74, vx: 6, vy: -24, life: 0.36, maxLife: 0.5, color: PALETTE.crimson, size: 2 },
      ],
      floatTexts: [
        { x: 152, y: 50, vy: 0, text: "PATCHED!", color: PALETTE.amberBright, life: 0.7, maxLife: 1 },
      ],
      coin: null,
    };
  }

  return {
    time: 0,
    scroll: 0,
    phase: "fight",
    phaseTimer: 0,
    bugIndex: 0,
    bugX: MONSTER_REST_X + 18,
    bugHp: BUG_ROSTER[0].maxHp,
    bugFlash: 0,
    bugKnockback: 0,
    heroHopTimer: 0,
    heroAttackTimer: 0,
    muzzleFlash: 0,
    autoFireCooldown: 0.55,
    shakeTimer: 0,
    score: 0,
    patchedCount: 0,
    bolts: [],
    particles: [],
    floatTexts: [],
    coin: null,
  };
}

function drawSprite(
  ctx: CanvasRenderingContext2D,
  sprite: SpriteDef,
  x: number,
  y: number,
  scale: number,
  flashWhite = false,
) {
  const sx = Math.round(x);
  const sy = Math.round(y);
  for (let row = 0; row < sprite.rows.length; row += 1) {
    const line = sprite.rows[row];
    for (let col = 0; col < line.length; col += 1) {
      const ch = line[col];
      if (ch === ".") continue;
      const color = flashWhite ? PALETTE.white : sprite.colors[ch];
      if (!color) continue;
      ctx.fillStyle = color;
      ctx.fillRect(sx + col * scale, sy + row * scale, scale, scale);
    }
  }
}

function drawPixelText(
  ctx: CanvasRenderingContext2D,
  text: string,
  x: number,
  y: number,
  color: string,
  scale = 1,
  shadowColor?: string,
) {
  const upper = text.toUpperCase();
  const baseX = Math.round(x);
  const baseY = Math.round(y);
  const stride = 4 * scale;

  for (let i = 0; i < upper.length; i += 1) {
    const glyph = FONT_3X5[upper[i]] ?? FONT_3X5[" "];
    const gx = baseX + i * stride;
    for (let r = 0; r < glyph.length; r += 1) {
      const row = glyph[r];
      for (let c = 0; c < row.length; c += 1) {
        if (row[c] !== "#") continue;
        if (shadowColor) {
          ctx.fillStyle = shadowColor;
          ctx.fillRect(gx + c * scale, baseY + r * scale + scale, scale, scale);
        }
        ctx.fillStyle = color;
        ctx.fillRect(gx + c * scale, baseY + r * scale, scale, scale);
      }
    }
  }
}

function measurePixelText(text: string, scale = 1): number {
  if (text.length === 0) return 0;
  return text.length * 4 * scale - scale;
}

function spawnBurst(state: GameState, cx: number, cy: number, accent: string, count: number) {
  const colors = [PALETTE.white, PALETTE.amber, PALETTE.emerald, accent, PALETTE.amberBright];
  for (let i = 0; i < count; i += 1) {
    const angle = (Math.PI * 2 * i) / count + (state.time % 0.7);
    const speed = 26 + ((i * 19) % 42);
    state.particles.push({
      x: cx,
      y: cy,
      vx: Math.cos(angle) * speed,
      vy: Math.sin(angle) * speed - 22,
      life: 0.42 + (i % 3) * 0.1,
      maxLife: 0.62,
      color: colors[i % colors.length],
      size: i % 3 === 0 ? 3 : 2,
    });
  }
}

function spawnDefeat(state: GameState, bug: BugDef) {
  const sprite = bug.frames[0];
  const bugW = sprite.rows[0].length * SPRITE_SCALE;
  const bugH = sprite.rows.length * SPRITE_SCALE;
  const bugY = FLOOR_Y - bugH - bug.hoverY;
  const cx = state.bugX + bugW / 2;
  const cy = bugY + bugH / 2;

  spawnBurst(state, cx, cy, bug.accent, 14);
  state.floatTexts.push({
    x: Math.max(8, Math.min(CANVAS_W - 44, cx - 16)),
    y: Math.max(18, bugY - 6),
    vy: -20,
    text: "+100",
    color: PALETTE.amberBright,
    life: 0.95,
    maxLife: 0.95,
  });
  state.floatTexts.push({
    x: Math.max(8, Math.min(CANVAS_W - 68, cx - 18)),
    y: Math.max(28, bugY + 4),
    vy: -14,
    text: "PATCHED!",
    color: PALETTE.emeraldBright,
    life: 0.85,
    maxLife: 0.85,
  });
  state.coin = {
    x: cx - 8,
    y: cy - 8,
    vx: -18,
    vy: -72,
    active: true,
    bounces: 0,
    collecting: false,
  };
  state.phase = "coin";
  state.phaseTimer = 0;
  state.shakeTimer = 0.14;
}

function renderScene(ctx: CanvasRenderingContext2D, state: GameState, aim: AimReticle) {
  ctx.imageSmoothingEnabled = false;
  ctx.save();

  if (state.shakeTimer > 0) {
    const sx = Math.round(Math.sin(state.time * 90) * 1.5);
    const sy = Math.round(Math.cos(state.time * 110) * 1);
    ctx.translate(sx, sy);
  }

  // Stepped starlit midnight-slate twilight sky fading into warm harbor horizon
  ctx.fillStyle = PALETTE.skyTop;
  ctx.fillRect(0, 0, CANVAS_W, 50);
  ctx.fillStyle = PALETTE.skyMid;
  ctx.fillRect(0, 50, CANVAS_W, 28);
  ctx.fillStyle = PALETTE.skyHorizon;
  ctx.fillRect(0, 78, CANVAS_W, 16);
  ctx.fillStyle = PALETTE.horizonGlow;
  ctx.fillRect(0, 94, CANVAS_W, FLOOR_Y - 94);

  // Twinkling warm cream & gold pixel stars
  for (let i = 0; i < STARS.length; i += 1) {
    const star = STARS[i];
    const twinkle = Math.sin(state.time * 2.4 + star.phase);
    if (twinkle < -0.55) continue;
    ctx.fillStyle = star.color;
    const sx = Math.round(star.x);
    const sy = Math.round(star.y);
    if (star.big && twinkle > 0.28) {
      ctx.fillRect(sx - 1, sy, 3, 1);
      ctx.fillRect(sx, sy - 1, 1, 3);
    } else {
      ctx.fillRect(sx, sy, 1, 1);
    }
  }

  // Subtle floating warm rune embers in distant sky
  for (let i = 0; i < CODE_SHARDS.length; i += 1) {
    const shard = CODE_SHARDS[i];
    const span = CANVAS_W + 30;
    const x = (((shard.baseX - state.scroll * 0.2 - state.time * shard.speed) % span) + span) % span - 14;
    const y = shard.y + Math.round(Math.sin(state.time * 1.3 + i * 1.7) * 2);
    drawPixelText(ctx, shard.text, x, y, PALETTE.glyphDim, 1);
  }

  // Far parallax cozy Eastward brick townhouses with warm glowing windows & emerald ivy
  const townSpan = 256;
  const townOffset = Math.floor(state.scroll * 0.22) % townSpan;
  for (let pass = 0; pass < 2; pass += 1) {
    for (let i = 0; i < TOWNHOUSES.length; i += 1) {
      const house = TOWNHOUSES[i];
      const hx = house.x + pass * townSpan - townOffset;
      if (hx + house.w < -6 || hx > CANVAS_W + 6) continue;
      const hy = FLOOR_Y - house.h;

      // Building body & shingled roof eaves
      ctx.fillStyle = i % 2 === 0 ? PALETTE.houseDark : PALETTE.houseBrick;
      ctx.fillRect(hx, hy, house.w, house.h);
      ctx.fillStyle = PALETTE.houseRoof;
      ctx.fillRect(hx - 2, hy, house.w + 4, 4);
      ctx.fillStyle = PALETTE.houseTrim;
      ctx.fillRect(hx - 1, hy + 4, house.w + 2, 1);

      // Hanging emerald rooftop ivy vines
      if (house.ivy) {
        ctx.fillStyle = PALETTE.emeraldDeep;
        ctx.fillRect(hx + 2, hy + 5, 4, 12);
        ctx.fillRect(hx + 6, hy + 5, 3, 7);
        ctx.fillStyle = PALETTE.emeraldMoss;
        ctx.fillRect(hx + 3, hy + 6, 2, 9);
        ctx.fillRect(hx + 6, hy + 6, 2, 4);
      }

      // Warm lit shuttered cottage windows
      for (let wIdx = 0; wIdx < house.windows; wIdx += 1) {
        const wy = hy + 10 + wIdx * 13;
        if (wy + 8 >= FLOOR_Y - 4) break;
        const wx = hx + Math.floor((house.w - 10) / 2);
        const flicker = (Math.floor(state.time * 1.5 + i + wIdx * 2) % 5) === 0;
        ctx.fillStyle = PALETTE.houseRoof;
        ctx.fillRect(wx - 1, wy - 1, 12, 9);
        ctx.fillStyle = flicker ? PALETTE.amberMid : PALETTE.amber;
        ctx.fillRect(wx, wy, 5, 7);
        ctx.fillRect(wx + 6, wy, 4, 7);
        ctx.fillStyle = PALETTE.lanternCore;
        ctx.fillRect(wx + 1, wy + 1, 3, 2);
        ctx.fillRect(wx + 7, wy + 1, 2, 2);
      }
    }
  }

  // Midground wooden lantern posts with warm amber paper lanterns & soft pixel halos
  const postSpacing = 82;
  const postOffset = Math.floor(state.scroll * 0.5) % postSpacing;
  for (let px = -postOffset; px < CANVAS_W + postSpacing; px += postSpacing) {
    // Timber post & hanging arm
    ctx.fillStyle = PALETTE.woodPost;
    ctx.fillRect(px, FLOOR_Y - 38, 3, 38);
    ctx.fillRect(px - 1, FLOOR_Y - 39, 12, 2);
    ctx.fillStyle = PALETTE.archEdge;
    ctx.fillRect(px, FLOOR_Y - 38, 1, 38);

    // Subtle pixel lantern sway
    const sway = Math.round(Math.sin(state.time * 1.8 + px * 0.04));
    const lx = px + 8 + sway;
    const ly = FLOOR_Y - 35;

    // Warm stepped halo behind hanging paper lantern
    ctx.fillStyle = PALETTE.lanternGlow;
    ctx.fillRect(lx - 4, ly - 1, 12, 11);
    ctx.fillRect(lx - 2, ly - 3, 8, 15);
    // Cord
    ctx.fillStyle = PALETTE.ink;
    ctx.fillRect(lx + 1, ly - 2, 1, 2);
    // Paper lantern body
    ctx.fillStyle = PALETTE.amberMid;
    ctx.fillRect(lx - 1, ly, 6, 8);
    ctx.fillStyle = PALETTE.amber;
    ctx.fillRect(lx, ly + 1, 4, 6);
    ctx.fillStyle = PALETTE.lanternCore;
    ctx.fillRect(lx + 1, ly + 2, 2, 3);
    // Dark top & bottom lantern caps
    ctx.fillStyle = PALETTE.ink;
    ctx.fillRect(lx, ly - 1, 4, 1);
    ctx.fillRect(lx, ly + 8, 4, 1);
  }

  // Warm lantern-lit cobblestone street / stone bridge
  ctx.fillStyle = PALETTE.floorBase;
  ctx.fillRect(0, FLOOR_Y, CANVAS_W, CANVAS_H - FLOOR_Y);

  // Warm parchment & lantern-reflected top kerb edge
  ctx.fillStyle = PALETTE.archEdge;
  ctx.fillRect(0, FLOOR_Y, CANVAS_W, 2);
  const trimOffset = Math.floor(state.scroll) % 18;
  for (let tx = -trimOffset; tx < CANVAS_W + 18; tx += 18) {
    ctx.fillStyle = PALETTE.parchment;
    ctx.fillRect(tx + 2, FLOOR_Y, 6, 1);
    if ((tx + trimOffset) % 36 === 0) {
      ctx.fillStyle = PALETTE.emeraldMoss;
      ctx.fillRect(tx + 12, FLOOR_Y - 1, 4, 2);
      ctx.fillStyle = PALETTE.emerald;
      ctx.fillRect(tx + 13, FLOOR_Y - 1, 2, 1);
    }
  }
  ctx.fillStyle = PALETTE.floorBevel;
  ctx.fillRect(0, FLOOR_Y + 2, CANVAS_W, 2);

  // Staggered weathered cobblestones with warm highlights & emerald moss tufts
  const tileW = 24;
  const tileH = 10;
  const tileOffset = Math.floor(state.scroll) % tileW;
  for (let row = 0; row < 3; row += 1) {
    const ty = FLOOR_Y + 4 + row * tileH;
    const rowShift = row % 2 === 1 ? tileW / 2 : 0;
    for (let tx = -tileOffset - rowShift; tx < CANVAS_W + tileW; tx += tileW) {
      ctx.fillStyle = row === 0 ? PALETTE.floorTileLit : PALETTE.floorTile;
      ctx.fillRect(tx + 1, ty + 1, tileW - 2, tileH - 2);
      ctx.fillStyle = PALETTE.floorMortar;
      ctx.fillRect(tx, ty, tileW, 1);
      ctx.fillRect(tx, ty, 1, tileH);

      // Subtle warm stone lip highlight
      ctx.fillStyle = row === 0 ? "#5D4B3E" : "#443731";
      ctx.fillRect(tx + 2, ty + 1, tileW - 5, 1);

      // Subtle mossy cobblestone accents on alternating lower stones
      const idx = Math.round((tx + tileOffset + rowShift) / tileW) + row;
      if (row === 1 && idx % 3 === 0) {
        ctx.fillStyle = PALETTE.emeraldDeep;
        ctx.fillRect(tx + 4, ty + 2, 5, 2);
        ctx.fillStyle = PALETTE.emeraldMoss;
        ctx.fillRect(tx + 5, ty + 2, 3, 1);
      }
    }
  }

  // Hero contact shadow & sprite
  const heroBounce =
    state.heroHopTimer > 0
      ? Math.round(Math.sin((state.heroHopTimer / 0.22) * Math.PI) * 5)
      : state.phase === "patrol"
        ? Math.abs(Math.round(Math.sin(state.time * 10) * 3))
        : 0;
  const heroSprite =
    state.heroAttackTimer > 0
      ? HERO_ATTACK
      : Math.floor(state.time * 6) % 2 === 0
        ? HERO_WALK_0
        : HERO_WALK_1;
  const heroH = heroSprite.rows.length * SPRITE_SCALE;
  const heroW = heroSprite.rows[0].length * SPRITE_SCALE;
  const heroY = FLOOR_Y - heroH - heroBounce;

  // Grounded pixel shadow under Hero
  ctx.fillStyle = PALETTE.ink;
  ctx.fillRect(HERO_X + 6, FLOOR_Y + 1, heroW - 12, 3);
  ctx.fillRect(HERO_X + 8, FLOOR_Y + 4, heroW - 16, 1);

  drawSprite(ctx, heroSprite, HERO_X, heroY, SPRITE_SCALE, false);

  // Warm amber-gold optical muzzle flash
  const blasterX = HERO_X + heroW;
  const blasterY = heroY + 18;
  if (state.muzzleFlash > 0) {
    ctx.fillStyle = PALETTE.amber;
    ctx.fillRect(blasterX - 1, blasterY - 3, 7, 7);
    ctx.fillStyle = PALETTE.white;
    ctx.fillRect(blasterX, blasterY - 1, 5, 3);
    ctx.fillRect(blasterX + 2, blasterY - 4, 1, 9);
  }

  // Active Bug Monster
  const bug = BUG_ROSTER[state.bugIndex];
  const bugFrame = Math.floor(state.time * (bug.id === "xss" ? 9 : 4.5)) % 2;
  const bugSprite = bug.frames[bugFrame];
  const bugW = bugSprite.rows[0].length * SPRITE_SCALE;
  const bugH = bugSprite.rows.length * SPRITE_SCALE;
  const hoverOffset =
    bug.id === "xss"
      ? bug.hoverY + Math.round(Math.sin(state.time * 5.2) * 4)
      : bug.id === "sqli"
        ? Math.max(0, Math.round(Math.sin(state.time * 5.5) * 4))
        : 0;
  const drawBugX = Math.round(state.bugX + state.bugKnockback);
  const drawBugY = FLOOR_Y - bugH - hoverOffset;

  if (state.phase !== "coin" && state.bugHp > 0) {
    // Contact shadow
    ctx.fillStyle = PALETTE.ink;
    ctx.fillRect(drawBugX + 4, FLOOR_Y + 1, bugW - 8, 3);

    // Warm gold target sight & corner brackets
    if (state.phase === "lock" || state.muzzleFlash > 0) {
      const targetX = drawBugX + Math.floor(bugW / 2);
      const targetY = drawBugY + Math.floor(bugH / 2);
      const steps = 12;
      ctx.fillStyle = PALETTE.amber;
      for (let s = 1; s < steps; s += 2) {
        const lx = Math.round(blasterX + ((targetX - blasterX) * s) / steps);
        const ly = Math.round(blasterY + ((targetY - blasterY) * s) / steps);
        ctx.fillRect(lx, ly, 3, 1);
      }
      const rx1 = drawBugX - 3;
      const ry1 = drawBugY - 3;
      const rx2 = drawBugX + bugW + 1;
      const ry2 = drawBugY + bugH + 1;
      ctx.fillStyle = PALETTE.amberBright;
      ctx.fillRect(rx1, ry1, 4, 1);
      ctx.fillRect(rx1, ry1, 1, 4);
      ctx.fillRect(rx2 - 2, ry1, 4, 1);
      ctx.fillRect(rx2 + 1, ry1, 1, 4);
      ctx.fillRect(rx1, ry2 + 1, 4, 1);
      ctx.fillRect(rx1, ry2 - 2, 1, 4);
      ctx.fillRect(rx2 - 2, ry2 + 1, 4, 1);
      ctx.fillRect(rx2 + 1, ry2 - 2, 1, 4);
    }

    drawSprite(ctx, bugSprite, drawBugX, drawBugY, SPRITE_SCALE, state.bugFlash > 0);

    // Warm parchment-rimmed RPG CWE badge + HP bar above active monster
    const badgeText = bug.cwe;
    const textW = measurePixelText(badgeText, 1);
    const badgeW = textW + 8;
    const hpBarW = Math.max(badgeW, bugW);
    const badgeX = Math.max(4, Math.min(CANVAS_W - badgeW - 4, drawBugX + Math.floor((bugW - badgeW) / 2)));
    const hpX = Math.max(4, Math.min(CANVAS_W - hpBarW - 4, drawBugX + Math.floor((bugW - hpBarW) / 2)));
    const badgeY = Math.max(4, drawBugY - 17);

    ctx.fillStyle = PALETTE.ink;
    ctx.fillRect(badgeX, badgeY, badgeW, 9);
    ctx.fillStyle = bug.accent;
    ctx.fillRect(badgeX, badgeY, badgeW, 1);
    ctx.fillRect(badgeX, badgeY + 8, badgeW, 1);
    ctx.fillRect(badgeX, badgeY, 1, 9);
    ctx.fillRect(badgeX + badgeW - 1, badgeY, 1, 9);
    drawPixelText(ctx, badgeText, badgeX + 4, badgeY + 2, PALETTE.cream, 1);

    const hpY = badgeY + 11;
    ctx.fillStyle = PALETTE.ink;
    ctx.fillRect(hpX, hpY, hpBarW, 4);
    const innerW = hpBarW - 2;
    const fillW = Math.max(0, Math.round((state.bugHp / bug.maxHp) * innerW));
    ctx.fillStyle = "#2E2424";
    ctx.fillRect(hpX + 1, hpY + 1, innerW, 2);
    if (fillW > 0) {
      ctx.fillStyle = state.bugFlash > 0 ? PALETTE.white : bug.accent;
      ctx.fillRect(hpX + 1, hpY + 1, fillW, 2);
    }
  }

  // Warm gold & emerald patch bolts
  for (let i = 0; i < state.bolts.length; i += 1) {
    const bolt = state.bolts[i];
    const bx = Math.round(bolt.x);
    const by = Math.round(bolt.y);
    if (bolt.manual) {
      ctx.fillStyle = PALETTE.emerald;
      ctx.fillRect(bx - 6, by - 3, 12, 7);
      ctx.fillStyle = PALETTE.amber;
      ctx.fillRect(bx - 3, by - 2, 11, 5);
      ctx.fillStyle = PALETTE.white;
      ctx.fillRect(bx - 1, by - 1, 8, 3);
      ctx.fillStyle = PALETTE.amberBright;
      ctx.fillRect(bx - 9, by, 3, 1);
      ctx.fillRect(bx - 8, by - 2, 2, 1);
      ctx.fillRect(bx - 8, by + 2, 2, 1);
    } else {
      ctx.fillStyle = PALETTE.emerald;
      ctx.fillRect(bx - 4, by - 1, 8, 3);
      ctx.fillStyle = PALETTE.amber;
      ctx.fillRect(bx - 2, by - 1, 7, 3);
      ctx.fillStyle = PALETTE.white;
      ctx.fillRect(bx, by, 4, 1);
    }
  }

  // Bouncing collectible gold pixel coin
  if (state.coin && state.coin.active) {
    const coinFrame = Math.floor(state.time * 9) % 2;
    drawSprite(ctx, COIN_FRAMES[coinFrame], state.coin.x, state.coin.y, SPRITE_SCALE, false);
  }

  // Warm golden spark particles
  for (let i = 0; i < state.particles.length; i += 1) {
    const p = state.particles[i];
    ctx.fillStyle = p.color;
    ctx.fillRect(Math.round(p.x), Math.round(p.y), p.size, p.size);
  }

  // Floating pixel combat text (+100 / PATCHED!)
  for (let i = 0; i < state.floatTexts.length; i += 1) {
    const ft = state.floatTexts[i];
    drawPixelText(ctx, ft.text, ft.x, ft.y, ft.color, 1, PALETTE.ink);
  }

  // Subtle top-left RPG enemy name tag
  const tagText = `${bug.name.toUpperCase()}`;
  const tagW = measurePixelText(tagText, 1) + 6;
  ctx.fillStyle = "rgba(18, 17, 24, 0.82)";
  ctx.fillRect(5, 5, tagW, 9);
  ctx.fillStyle = bug.accent;
  ctx.fillRect(5, 5, 2, 9);
  drawPixelText(ctx, tagText, 9, 7, PALETTE.cream, 1);

  // Mouse-hover warm amber crosshair reticle (zero React re-render)
  if (aim.active) {
    const ox = HERO_X + 20;
    const oy = FLOOR_Y - 22;
    const ax = Math.round(aim.x);
    const ay = Math.round(aim.y);
    const dx = ax - ox;
    const dy = ay - oy;
    const dist = Math.hypot(dx, dy);

    ctx.fillStyle = PALETTE.amber;
    if (dist > 14) {
      ctx.globalAlpha = 0.42;
      for (let d = 6; d < dist - 7; d += 6) {
        const lx = Math.round(ox + (dx * d) / dist);
        const ly = Math.round(oy + (dy * d) / dist);
        ctx.fillRect(lx, ly, 1, 1);
      }
      ctx.globalAlpha = 1;
    }

    ctx.fillRect(ax - 5, ay, 3, 1);
    ctx.fillRect(ax + 3, ay, 3, 1);
    ctx.fillRect(ax, ay - 5, 1, 3);
    ctx.fillRect(ax, ay + 3, 1, 3);

    ctx.fillRect(ax - 7, ay - 7, 3, 1);
    ctx.fillRect(ax - 7, ay - 7, 1, 3);
    ctx.fillRect(ax + 5, ay - 7, 3, 1);
    ctx.fillRect(ax + 7, ay - 7, 1, 3);
    ctx.fillRect(ax - 7, ay + 7, 3, 1);
    ctx.fillRect(ax - 7, ay + 5, 1, 3);
    ctx.fillRect(ax + 5, ay + 7, 3, 1);
    ctx.fillRect(ax + 7, ay + 5, 1, 3);
  }

  ctx.restore();
}

function PixelHeart({ filled }: { filled: boolean }) {
  return (
    <svg
      width="12"
      height="10"
      viewBox="0 0 7 6"
      shapeRendering="crispEdges"
      aria-hidden="true"
      className="block shrink-0"
    >
      <path
        d="M1 0h2v1h1V0h2v1h1v2H6v1H5v1H4v1H3V5H2V4H1V3H0V1h1V0z"
        fill={filled ? PALETTE.crimson : "#3A2D33"}
      />
      {filled && <rect x="1" y="1" width="1" height="1" fill={PALETTE.crimsonBright} />}
    </svg>
  );
}

export function ArcadePixelBattle({ className }: { className?: string }) {
  const { t } = useTranslation();
  const canvasRef = useRef<HTMLCanvasElement | null>(null);
  const reducedMotionRef = useRef(false);
  const stateRef = useRef<GameState>(createInitialState(false));
  const aimRef = useRef<AimReticle>({ active: false, x: 0, y: 0 });
  const lastUiRef = useRef({ score: 0, patchedCount: 0, bugIndex: 0 });

  const [hud, setHud] = useState({ score: 0, patchedCount: 0, bugIndex: 0 });

  const syncHud = useCallback((state: GameState) => {
    const prev = lastUiRef.current;
    if (
      prev.score !== state.score ||
      prev.patchedCount !== state.patchedCount ||
      prev.bugIndex !== state.bugIndex
    ) {
      const next = {
        score: state.score,
        patchedCount: state.patchedCount,
        bugIndex: state.bugIndex,
      };
      lastUiRef.current = next;
      setHud(next);
    }
  }, []);

  const drawNow = useCallback(() => {
    const canvas = canvasRef.current;
    if (!canvas) return;
    const ctx = canvas.getContext("2d");
    if (!ctx) return;
    renderScene(ctx, stateRef.current, aimRef.current);
  }, []);

  const handleCanvasPointerMove = useCallback(
    (e: ReactPointerEvent<HTMLCanvasElement>) => {
      if (e.pointerType === "touch") return;
      const rect = e.currentTarget.getBoundingClientRect();
      if (rect.width <= 0 || rect.height <= 0) return;
      const x = Math.max(
        0,
        Math.min(CANVAS_W - 1, ((e.clientX - rect.left) / rect.width) * CANVAS_W),
      );
      const y = Math.max(
        0,
        Math.min(CANVAS_H - 1, ((e.clientY - rect.top) / rect.height) * CANVAS_H),
      );
      aimRef.current.active = true;
      aimRef.current.x = x;
      aimRef.current.y = y;
      if (reducedMotionRef.current) {
        drawNow();
      }
    },
    [drawNow],
  );

  const handleCanvasPointerLeave = useCallback(() => {
    aimRef.current.active = false;
    if (reducedMotionRef.current) {
      drawNow();
    }
  }, [drawNow]);

  const fireManualPatch = useCallback(() => {
    playThemeSfx("arcade", "confirm");

    const state = stateRef.current;
    const bug = BUG_ROSTER[state.bugIndex];
    state.heroAttackTimer = 0.28;
    state.heroHopTimer = 0.22;
    state.muzzleFlash = 0.12;
    state.shakeTimer = 0.08;

    const heroH = HERO_ATTACK.rows.length * SPRITE_SCALE;
    const heroW = HERO_ATTACK.rows[0].length * SPRITE_SCALE;
    const muzzleX = HERO_X + heroW + 4;
    const muzzleY = FLOOR_Y - heroH + 17;

    if (reducedMotionRef.current) {
      if (state.bugHp > 0 && state.phase !== "coin") {
        state.bugHp = Math.max(0, state.bugHp - 2);
        state.bugFlash = 0.12;
        state.bugKnockback = 4;
        const sprite = bug.frames[0];
        spawnBurst(
          state,
          state.bugX + (sprite.rows[0].length * SPRITE_SCALE) / 2,
          FLOOR_Y - (sprite.rows.length * SPRITE_SCALE) / 2 - bug.hoverY,
          bug.accent,
          8,
        );
        if (state.bugHp === 0) {
          playThemeSfx("arcade", "coin");
          state.score += 100;
          state.patchedCount += 1;
          state.bugIndex = (state.bugIndex + 1) % BUG_ROSTER.length;
          state.bugHp = BUG_ROSTER[state.bugIndex].maxHp;
          state.bugX = MONSTER_REST_X;
          state.floatTexts = [
            { x: 146, y: 48, vy: 0, text: "+100 PATCHED!", color: PALETTE.amberBright, life: 1, maxLife: 1 },
          ];
        }
      }
      syncHud(state);
      drawNow();
      return;
    }

    state.bolts.push({
      x: muzzleX,
      y: muzzleY,
      vx: 205,
      damage: 2,
      manual: true,
    });
    state.particles.push({
      x: muzzleX,
      y: muzzleY,
      vx: 16,
      vy: -24,
      life: 0.25,
      maxLife: 0.25,
      color: PALETTE.amber,
      size: 2,
    });
  }, [drawNow, syncHud]);

  useEffect(() => {
    const reduced =
      typeof window !== "undefined" &&
      typeof window.matchMedia === "function" &&
      window.matchMedia("(prefers-reduced-motion: reduce)").matches;
    reducedMotionRef.current = reduced;

    const initial = createInitialState(reduced);
    stateRef.current = initial;
    lastUiRef.current = {
      score: initial.score,
      patchedCount: initial.patchedCount,
      bugIndex: initial.bugIndex,
    };
    setHud(lastUiRef.current);
    drawNow();

    if (reduced) {
      return undefined;
    }

    let rafId = 0;
    let lastTs = 0;

    const step = (ts: number) => {
      if (lastTs === 0) {
        lastTs = ts;
      }
      const dt = Math.min(MAX_DT, Math.max(0.001, (ts - lastTs) / 1000));
      lastTs = ts;

      const state = stateRef.current;
      const bug = BUG_ROSTER[state.bugIndex];
      const bugSprite = bug.frames[0];
      const bugW = bugSprite.rows[0].length * SPRITE_SCALE;
      const bugH = bugSprite.rows.length * SPRITE_SCALE;

      state.time += dt;
      state.heroHopTimer = Math.max(0, state.heroHopTimer - dt);
      state.heroAttackTimer = Math.max(0, state.heroAttackTimer - dt);
      state.muzzleFlash = Math.max(0, state.muzzleFlash - dt);
      state.bugFlash = Math.max(0, state.bugFlash - dt);
      state.bugKnockback = Math.max(0, state.bugKnockback - dt * 28);
      state.shakeTimer = Math.max(0, state.shakeTimer - dt);

      if (state.phase === "patrol") {
        state.scroll += 38 * dt;
        state.phaseTimer += dt;
        state.bugX -= 48 * dt;
        if (state.bugX <= MONSTER_REST_X) {
          state.bugX = MONSTER_REST_X;
          state.phase = "lock";
          state.phaseTimer = 0;
        }
      } else if (state.phase === "lock") {
        state.scroll += 12 * dt;
        state.phaseTimer += dt;
        if (state.phaseTimer >= 0.36) {
          state.phase = "fight";
          state.phaseTimer = 0;
          state.autoFireCooldown = 0.08;
        }
      } else if (state.phase === "fight") {
        state.scroll += 8 * dt;
        if (state.bugX > MONSTER_REST_X) {
          state.bugX = Math.max(MONSTER_REST_X, state.bugX - 36 * dt);
        }
        state.autoFireCooldown -= dt;
        if (state.autoFireCooldown <= 0 && state.bugHp > 0) {
          state.autoFireCooldown = 1.05;
          state.heroAttackTimer = 0.22;
          state.muzzleFlash = 0.09;
          const heroH = HERO_ATTACK.rows.length * SPRITE_SCALE;
          const heroW = HERO_ATTACK.rows[0].length * SPRITE_SCALE;
          state.bolts.push({
            x: HERO_X + heroW + 2,
            y: FLOOR_Y - heroH + 18,
            vx: 158,
            damage: 1,
            manual: false,
          });
        }
      } else if (state.phase === "coin") {
        state.scroll += 22 * dt;
        state.phaseTimer += dt;
        if (state.coin && state.coin.active) {
          const c = state.coin;
          if (!c.collecting) {
            c.vy += 210 * dt;
            c.x += c.vx * dt;
            c.y += c.vy * dt;
            const floorTop = FLOOR_Y - 16;
            if (c.y >= floorTop) {
              c.y = floorTop;
              c.vy = -Math.abs(c.vy) * 0.52;
              c.bounces += 1;
              if (c.bounces >= 2) {
                c.collecting = true;
              }
            }
          } else {
            const targetX = HERO_X + 12;
            const targetY = FLOOR_Y - 22;
            c.x += (targetX - c.x) * Math.min(1, dt * 8);
            c.y += (targetY - c.y) * Math.min(1, dt * 8);
            if (Math.abs(c.x - targetX) < 6) {
              c.active = false;
              state.score += 100;
              state.patchedCount += 1;
              spawnBurst(state, targetX, targetY, PALETTE.amber, 6);
            }
          }
        }
        if (state.phaseTimer >= 1.45) {
          if (state.coin && state.coin.active) {
            state.coin.active = false;
            state.score += 100;
            state.patchedCount += 1;
          }
          state.bugIndex = (state.bugIndex + 1) % BUG_ROSTER.length;
          const nextBug = BUG_ROSTER[state.bugIndex];
          state.bugHp = nextBug.maxHp;
          state.bugX = CANVAS_W + 12;
          state.bugFlash = 0;
          state.bugKnockback = 0;
          state.phase = "patrol";
          state.phaseTimer = 0;
        }
      }

      const remainingBolts: Bolt[] = [];
      for (let i = 0; i < state.bolts.length; i += 1) {
        const bolt = state.bolts[i];
        bolt.x += bolt.vx * dt;
        const bugTop = FLOOR_Y - bugH - bug.hoverY - 4;
        const hitBug =
          state.phase !== "coin" &&
          state.bugHp > 0 &&
          bolt.x >= state.bugX - 2 &&
          bolt.x <= state.bugX + bugW + 4 &&
          bolt.y >= bugTop - 8 &&
          bolt.y <= FLOOR_Y;

        if (hitBug) {
          state.bugHp = Math.max(0, state.bugHp - bolt.damage);
          state.bugFlash = 0.11;
          state.bugKnockback = bolt.manual ? 7 : 4;
          spawnBurst(
            state,
            state.bugX + 6,
            Math.max(24, bolt.y),
            bolt.manual ? PALETTE.amber : bug.accent,
            bolt.manual ? 9 : 5,
          );
          if (state.bugHp === 0) {
            if (bolt.manual) {
              playThemeSfx("arcade", "coin");
            }
            spawnDefeat(state, bug);
          }
        } else if (bolt.x < CANVAS_W + 16) {
          remainingBolts.push(bolt);
        }
      }
      state.bolts = remainingBolts;

      const remainingParticles: Particle[] = [];
      for (let i = 0; i < state.particles.length; i += 1) {
        const p = state.particles[i];
        p.life -= dt;
        if (p.life <= 0) continue;
        p.vy += 120 * dt;
        p.x += p.vx * dt;
        p.y += p.vy * dt;
        remainingParticles.push(p);
      }
      state.particles = remainingParticles;

      const remainingTexts: FloatingText[] = [];
      for (let i = 0; i < state.floatTexts.length; i += 1) {
        const ft = state.floatTexts[i];
        ft.life -= dt;
        if (ft.life <= 0) continue;
        ft.y += ft.vy * dt;
        remainingTexts.push(ft);
      }
      state.floatTexts = remainingTexts;

      syncHud(state);
      drawNow();
      rafId = window.requestAnimationFrame(step);
    };

    rafId = window.requestAnimationFrame(step);

    return () => {
      window.cancelAnimationFrame(rafId);
    };
  }, [drawNow, syncHud]);

  const activeBug = BUG_ROSTER[hud.bugIndex];

  return (
    <div
      data-testid="arcade-pixel-battle"
      className={cn(
        "border-2 border-[#5B4F43] bg-[#121118] shadow-[inset_0_0_0_2px_#121118,inset_0_0_0_3px_hsl(40_45%_72%_/_0.4),4px_4px_0_#07060B]",
        className,
      )}
    >
      {/* Top Eastward RPG Status Bar */}
      <div className="flex items-center justify-between gap-2 border-b-2 border-[#5B4F43] bg-[#1B1924] px-3 py-2">
        <div className="flex items-center gap-2">
          <span className="font-display text-[10px] font-semibold uppercase tracking-wider text-[#D8C297]">
            1P
          </span>
          <DotMatrixNumber
            mode="matrix"
            tone="primary"
            value={String(hud.score).padStart(5, "0")}
            dotSize={2}
            gap={1}
          />
        </div>

        <span className="hidden truncate font-display text-[10px] font-semibold uppercase tracking-wider text-[#52C78B] sm:inline">
          {t("common:authArcadeStageTitle", {
            defaultValue: "STAGE 1-1 · CODE DUNGEON",
          })}
        </span>

        <div className="flex items-center gap-2.5">
          <div className="flex items-center gap-1" aria-label="Lives: 3">
            <PixelHeart filled />
            <PixelHeart filled />
            <PixelHeart filled />
          </div>
          <div className="flex items-center gap-1 border border-[#5B4F43] bg-[#121118] px-1.5 py-0.5 font-mono text-[10px] tabular-nums text-[#F6ECD9]">
            <span className="text-[#B6A993]">
              {t("common:authArcadePatched", { defaultValue: "PATCHED" })}
            </span>
            <span className="font-semibold text-[#F2B84B]">
              {String(hud.patchedCount).padStart(2, "0")}
            </span>
          </div>
        </div>
      </div>

      {/* Crisp 16-bit Eastward Pixel Arena Canvas */}
      <div className="relative overflow-hidden bg-[#121118]">
        <canvas
          ref={canvasRef}
          width={CANVAS_W}
          height={CANVAS_H}
          onClick={fireManualPatch}
          onPointerMove={handleCanvasPointerMove}
          onPointerLeave={handleCanvasPointerLeave}
          aria-label={t("common:authArcadeHint", {
            defaultValue: "Click arena to fire optical patch",
          })}
          data-sfx="none"
          data-active-bug={activeBug.cwe}
          className="block h-auto w-full cursor-crosshair select-none"
          style={{ imageRendering: "pixelated" }}
        />
        {/* Ultra-gentle warm corner vignette (keeps pixel art razor-sharp) */}
        <div
          aria-hidden="true"
          className="pointer-events-none absolute inset-0"
          style={{
            background:
              "radial-gradient(ellipse at 50% 50%, transparent 62%, rgb(11 9 16 / 0.34) 100%)",
          }}
        />
      </div>

      {/* Bottom Interactive Bar */}
      <div className="flex flex-wrap items-center justify-between gap-2 border-t-2 border-[#5B4F43] bg-[#1B1924] px-3 py-2">
        <span className="font-mono text-[11px] text-[#B6A993]">
          {t("common:authArcadeHint", {
            defaultValue: "Click arena to fire optical patch",
          })}
        </span>
        <button
          type="button"
          data-sfx="none"
          onClick={fireManualPatch}
          className="cursor-pointer border-2 border-[#FFF0C2]/50 bg-primary px-3 py-1 font-display text-[11px] font-semibold uppercase tracking-wider text-primary-foreground shadow-[0_3px_0_#7A5117] transition-transform active:translate-y-[2px] active:shadow-[0_1px_0_#7A5117] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring focus-visible:ring-offset-1 focus-visible:ring-offset-background"
        >
          {t("common:authArcadeFirePatch", {
            defaultValue: "FIRE PATCH",
          })}
        </button>
      </div>
    </div>
  );
}
