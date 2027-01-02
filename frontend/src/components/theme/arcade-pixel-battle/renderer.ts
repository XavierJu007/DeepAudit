import {
  CANVAS_H,
  CANVAS_W,
  CODE_SHARDS,
  FLOOR_Y,
  HERO_X,
  PALETTE,
  SPRITE_SCALE,
  STARS,
  TOWNHOUSES,
} from "./constants";
import {
  BUG_ROSTER,
  COIN_FRAMES,
  FONT_3X5,
  HERO_ATTACK,
  HERO_WALK_0,
  HERO_WALK_1,
} from "./sprites";
import type { AimReticle, BugDef, GameState, SpriteDef } from "./types";

export function drawSprite(
  ctx: CanvasRenderingContext2D,
  sprite: SpriteDef,
  x: number,
  y: number,
  scale: number,
  flashWhite = false,
): void {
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

export function drawPixelText(
  ctx: CanvasRenderingContext2D,
  text: string,
  x: number,
  y: number,
  color: string,
  scale = 1,
  shadowColor?: string,
): void {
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

export function measurePixelText(text: string, scale = 1): number {
  if (text.length === 0) return 0;
  return text.length * 4 * scale - scale;
}

function renderSkyAndTown(ctx: CanvasRenderingContext2D, state: GameState): void {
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
    const x =
      ((((shard.baseX - state.scroll * 0.2 - state.time * shard.speed) % span) + span) % span) - 14;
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
        const flicker = Math.floor(state.time * 1.5 + i + wIdx * 2) % 5 === 0;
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
}

function renderLanternsAndStreet(ctx: CanvasRenderingContext2D, state: GameState): void {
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
}

function renderHeroAndMuzzle(
  ctx: CanvasRenderingContext2D,
  state: GameState,
): { blasterX: number; blasterY: number } {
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

  return { blasterX, blasterY };
}

function renderActiveBug(
  ctx: CanvasRenderingContext2D,
  state: GameState,
  bug: BugDef,
  blasterX: number,
  blasterY: number,
): void {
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

  if (state.phase === "coin" || state.bugHp <= 0) return;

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
  const badgeX = Math.max(
    4,
    Math.min(CANVAS_W - badgeW - 4, drawBugX + Math.floor((bugW - badgeW) / 2)),
  );
  const hpX = Math.max(
    4,
    Math.min(CANVAS_W - hpBarW - 4, drawBugX + Math.floor((bugW - hpBarW) / 2)),
  );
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

function renderProjectilesAndEffects(ctx: CanvasRenderingContext2D, state: GameState): void {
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
}

function renderAimReticle(ctx: CanvasRenderingContext2D, aim: AimReticle): void {
  if (!aim.active) return;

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

export function renderScene(
  ctx: CanvasRenderingContext2D,
  state: GameState,
  aim: AimReticle,
): void {
  ctx.imageSmoothingEnabled = false;
  ctx.save();

  if (state.shakeTimer > 0) {
    const sx = Math.round(Math.sin(state.time * 90) * 1.5);
    const sy = Math.round(Math.cos(state.time * 110) * 1);
    ctx.translate(sx, sy);
  }

  renderSkyAndTown(ctx, state);
  renderLanternsAndStreet(ctx, state);

  const { blasterX, blasterY } = renderHeroAndMuzzle(ctx, state);
  const bug = BUG_ROSTER[state.bugIndex];
  renderActiveBug(ctx, state, bug, blasterX, blasterY);
  renderProjectilesAndEffects(ctx, state);

  // Subtle top-left RPG enemy name tag
  const tagText = `${bug.name.toUpperCase()}`;
  const tagW = measurePixelText(tagText, 1) + 6;
  ctx.fillStyle = "rgba(18, 17, 24, 0.82)";
  ctx.fillRect(5, 5, tagW, 9);
  ctx.fillStyle = bug.accent;
  ctx.fillRect(5, 5, 2, 9);
  drawPixelText(ctx, tagText, 9, 7, PALETTE.cream, 1);

  // Mouse-hover warm amber crosshair reticle (zero React re-render)
  renderAimReticle(ctx, aim);

  ctx.restore();
}
