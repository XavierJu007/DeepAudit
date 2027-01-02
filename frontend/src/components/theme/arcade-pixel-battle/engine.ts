import {
  CANVAS_W,
  FLOOR_Y,
  HERO_X,
  MONSTER_REST_X,
  PALETTE,
  SPRITE_SCALE,
} from "./constants";
import { BUG_ROSTER, HERO_ATTACK } from "./sprites";
import type { Bolt, BugDef, FloatingText, GameState, Particle } from "./types";

export function createInitialState(reducedMotion: boolean): GameState {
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
      bolts: [{ x: 112, y: 89, vx: 155, damage: 2, manual: true }],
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

export function spawnBurst(
  state: GameState,
  cx: number,
  cy: number,
  accent: string,
  count: number,
): void {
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

export function spawnDefeat(state: GameState, bug: BugDef): void {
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

export function applyManualPatch(
  state: GameState,
  reducedMotion: boolean,
): { playCoinSfx: boolean } {
  const bug = BUG_ROSTER[state.bugIndex];
  state.heroAttackTimer = 0.28;
  state.heroHopTimer = 0.22;
  state.muzzleFlash = 0.12;
  state.shakeTimer = 0.08;

  const heroH = HERO_ATTACK.rows.length * SPRITE_SCALE;
  const heroW = HERO_ATTACK.rows[0].length * SPRITE_SCALE;
  const muzzleX = HERO_X + heroW + 4;
  const muzzleY = FLOOR_Y - heroH + 17;

  if (reducedMotion) {
    let playCoinSfx = false;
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
        playCoinSfx = true;
        state.score += 100;
        state.patchedCount += 1;
        state.bugIndex = (state.bugIndex + 1) % BUG_ROSTER.length;
        state.bugHp = BUG_ROSTER[state.bugIndex].maxHp;
        state.bugX = MONSTER_REST_X;
        state.floatTexts = [
          {
            x: 146,
            y: 48,
            vy: 0,
            text: "+100 PATCHED!",
            color: PALETTE.amberBright,
            life: 1,
            maxLife: 1,
          },
        ];
      }
    }
    return { playCoinSfx };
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

  return { playCoinSfx: false };
}

export function stepGameState(state: GameState, dt: number): { playCoinSfx: boolean } {
  let playCoinSfx = false;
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
          playCoinSfx = true;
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

  return { playCoinSfx };
}
