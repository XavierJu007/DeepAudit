export type ColorMap = Readonly<Record<string, string>>;

export interface SpriteDef {
  rows: readonly string[];
  colors: ColorMap;
}

export interface BugDef {
  id: string;
  name: string;
  cwe: string;
  maxHp: number;
  accent: string;
  hoverY: number;
  frames: readonly [SpriteDef, SpriteDef];
}

export interface StarDef {
  x: number;
  y: number;
  phase: number;
  color: string;
  big?: boolean;
}

export interface TownhouseDef {
  x: number;
  w: number;
  h: number;
  windows: number;
  ivy?: boolean;
}

export interface CodeShardDef {
  text: string;
  baseX: number;
  y: number;
  speed: number;
}

export interface Bolt {
  x: number;
  y: number;
  vx: number;
  damage: number;
  manual: boolean;
}

export interface Particle {
  x: number;
  y: number;
  vx: number;
  vy: number;
  life: number;
  maxLife: number;
  color: string;
  size: number;
}

export interface FloatingText {
  x: number;
  y: number;
  vy: number;
  text: string;
  color: string;
  life: number;
  maxLife: number;
}

export interface Coin {
  x: number;
  y: number;
  vx: number;
  vy: number;
  active: boolean;
  bounces: number;
  collecting: boolean;
}

export interface AimReticle {
  active: boolean;
  x: number;
  y: number;
}

export type GamePhase = "patrol" | "lock" | "fight" | "coin";

export interface HudSnapshot {
  score: number;
  patchedCount: number;
  bugIndex: number;
}

export interface GameState {
  time: number;
  scroll: number;
  phase: GamePhase;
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
