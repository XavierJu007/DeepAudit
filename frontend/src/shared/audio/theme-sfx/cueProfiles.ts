import type { ThemeName } from "@/shared/config/themes";
import { scheduleNoiseBurst, scheduleTone } from "./audioEngine";
import type { ThemeSfxCue } from "./types";

/** Theme-specific cue synthesis callback. */
export type CuePlayer = (
  ctx: AudioContext,
  now: number,
  cue: ThemeSfxCue,
) => void;

function playArcadeCue(ctx: AudioContext, now: number, cue: ThemeSfxCue): void {
  switch (cue) {
    case "coin":
    case "switch":
      // Classic 8-bit rising coin chime: B5 -> E6
      scheduleTone(ctx, now, {
        type: "square",
        startFreq: 987.77,
        duration: 0.075,
        gain: 0.045,
      });
      scheduleTone(ctx, now, {
        type: "triangle",
        startFreq: 493.88,
        duration: 0.075,
        gain: 0.028,
      });
      scheduleTone(ctx, now + 0.072, {
        type: "square",
        startFreq: 1318.51,
        duration: 0.26,
        gain: 0.048,
      });
      scheduleTone(ctx, now + 0.072, {
        type: "triangle",
        startFreq: 659.25,
        duration: 0.26,
        gain: 0.024,
      });
      break;
    case "click":
      scheduleTone(ctx, now, {
        type: "square",
        startFreq: 660,
        endFreq: 880,
        duration: 0.04,
        gain: 0.032,
      });
      break;
    case "confirm":
      // 3-note rising power-up: C5 -> E5 -> G5
      scheduleTone(ctx, now, {
        type: "square",
        startFreq: 523.25,
        duration: 0.065,
        gain: 0.04,
      });
      scheduleTone(ctx, now + 0.058, {
        type: "square",
        startFreq: 659.25,
        duration: 0.065,
        gain: 0.042,
      });
      scheduleTone(ctx, now + 0.116, {
        type: "square",
        startFreq: 783.99,
        duration: 0.15,
        gain: 0.048,
      });
      scheduleTone(ctx, now + 0.116, {
        type: "triangle",
        startFreq: 392.0,
        duration: 0.15,
        gain: 0.026,
      });
      break;
    case "cancel":
      // 2-note descending blip: A4 -> C4
      scheduleTone(ctx, now, {
        type: "square",
        startFreq: 440,
        duration: 0.06,
        gain: 0.038,
      });
      scheduleTone(ctx, now + 0.055, {
        type: "square",
        startFreq: 261.63,
        duration: 0.1,
        gain: 0.035,
      });
      break;
    case "radar":
      scheduleTone(ctx, now, {
        type: "square",
        startFreq: 520,
        endFreq: 1240,
        duration: 0.12,
        gain: 0.028,
      });
      scheduleTone(ctx, now + 0.09, {
        type: "triangle",
        startFreq: 1040,
        endFreq: 780,
        duration: 0.14,
        gain: 0.02,
      });
      break;
  }
}

function playTacticalCue(
  ctx: AudioContext,
  now: number,
  cue: ThemeSfxCue,
): void {
  switch (cue) {
    case "switch":
    case "radar":
      // Resonant cyan sonar ping + harmonic decay tail
      scheduleTone(ctx, now, {
        type: "sine",
        startFreq: 1320,
        duration: 0.28,
        gain: 0.045,
        attack: 0.004,
      });
      scheduleTone(ctx, now + 0.01, {
        type: "triangle",
        startFreq: 2640,
        duration: 0.18,
        gain: 0.014,
        attack: 0.003,
      });
      scheduleTone(ctx, now + 0.14, {
        type: "sine",
        startFreq: 1320,
        duration: 0.22,
        gain: 0.016,
        attack: 0.006,
      });
      break;
    case "click":
      scheduleTone(ctx, now, {
        type: "sine",
        startFreq: 1800,
        duration: 0.018,
        gain: 0.028,
        attack: 0.0015,
        filterFreq: 1800,
        filterQ: 2.5,
      });
      break;
    case "confirm":
      // Dual telemetry lock chirp: 880Hz -> 1175Hz
      scheduleTone(ctx, now, {
        type: "sine",
        startFreq: 880,
        duration: 0.055,
        gain: 0.036,
        attack: 0.002,
      });
      scheduleTone(ctx, now + 0.052, {
        type: "sine",
        startFreq: 1175,
        duration: 0.09,
        gain: 0.04,
        attack: 0.002,
      });
      break;
    case "cancel":
      scheduleTone(ctx, now, {
        type: "triangle",
        startFreq: 320,
        endFreq: 240,
        duration: 0.095,
        gain: 0.035,
        attack: 0.004,
        filterFreq: 480,
        filterQ: 1.0,
      });
      break;
    case "coin":
      scheduleTone(ctx, now, {
        type: "sine",
        startFreq: 987.77,
        duration: 0.06,
        gain: 0.03,
        attack: 0.002,
      });
      scheduleTone(ctx, now + 0.055, {
        type: "sine",
        startFreq: 1318.51,
        duration: 0.14,
        gain: 0.032,
        attack: 0.002,
      });
      break;
  }
}

function playNixieCue(ctx: AudioContext, now: number, cue: ThemeSfxCue): void {
  switch (cue) {
    case "click":
      // Crisp relay click + subtle mechanical thump
      scheduleNoiseBurst(ctx, now, 0.015, 2200, 3.2, 0.028);
      scheduleTone(ctx, now, {
        type: "sine",
        startFreq: 170,
        endFreq: 85,
        duration: 0.028,
        gain: 0.026,
        attack: 0.001,
      });
      break;
    case "switch":
    case "confirm":
      // Relay click + delayed metal bounce + warm neon cathode ignition chirp
      scheduleNoiseBurst(ctx, now, 0.015, 2200, 3.2, 0.03);
      scheduleTone(ctx, now, {
        type: "sine",
        startFreq: 170,
        endFreq: 85,
        duration: 0.028,
        gain: 0.024,
        attack: 0.001,
      });
      scheduleNoiseBurst(ctx, now + 0.022, 0.011, 2700, 3.6, 0.018);
      scheduleTone(ctx, now + 0.022, {
        type: "sine",
        startFreq: 1800,
        endFreq: 1300,
        duration: 0.045,
        gain: 0.018,
        attack: 0.002,
      });
      break;
    case "cancel":
      // Descending relay release
      scheduleNoiseBurst(ctx, now, 0.01, 1600, 2.4, 0.016);
      scheduleTone(ctx, now, {
        type: "sine",
        startFreq: 1100,
        endFreq: 620,
        duration: 0.026,
        gain: 0.018,
        attack: 0.0015,
      });
      break;
    case "coin":
    case "radar":
      // Relay snap + twin warm tube resonance chimes
      scheduleNoiseBurst(ctx, now, 0.014, 2400, 3.0, 0.026);
      scheduleTone(ctx, now + 0.02, {
        type: "sine",
        startFreq: 1174.66,
        duration: 0.09,
        gain: 0.02,
        attack: 0.003,
      });
      scheduleTone(ctx, now + 0.072, {
        type: "sine",
        startFreq: 1760,
        duration: 0.15,
        gain: 0.022,
        attack: 0.003,
      });
      break;
  }
}

function playDaylightCue(
  ctx: AudioContext,
  now: number,
  cue: ThemeSfxCue,
): void {
  switch (cue) {
    case "click":
      scheduleTone(ctx, now, {
        type: "triangle",
        startFreq: 900,
        endFreq: 400,
        duration: 0.015,
        gain: 0.018,
        attack: 0.001,
      });
      break;
    case "switch":
      scheduleTone(ctx, now, {
        type: "triangle",
        startFreq: 900,
        endFreq: 420,
        duration: 0.015,
        gain: 0.018,
        attack: 0.001,
      });
      scheduleTone(ctx, now + 0.032, {
        type: "triangle",
        startFreq: 1100,
        endFreq: 520,
        duration: 0.022,
        gain: 0.018,
        attack: 0.001,
      });
      break;
    case "confirm":
      scheduleTone(ctx, now, {
        type: "triangle",
        startFreq: 760,
        endFreq: 420,
        duration: 0.016,
        gain: 0.016,
        attack: 0.001,
      });
      scheduleTone(ctx, now + 0.03, {
        type: "triangle",
        startFreq: 1180,
        endFreq: 620,
        duration: 0.028,
        gain: 0.018,
        attack: 0.001,
      });
      break;
    case "cancel":
      scheduleTone(ctx, now, {
        type: "triangle",
        startFreq: 580,
        endFreq: 280,
        duration: 0.024,
        gain: 0.016,
        attack: 0.0015,
      });
      break;
    case "coin":
      scheduleTone(ctx, now, {
        type: "sine",
        startFreq: 987.77,
        duration: 0.03,
        gain: 0.016,
        attack: 0.0015,
      });
      scheduleTone(ctx, now + 0.038, {
        type: "sine",
        startFreq: 1318.51,
        duration: 0.07,
        gain: 0.016,
        attack: 0.0015,
      });
      break;
    case "radar":
      scheduleTone(ctx, now, {
        type: "sine",
        startFreq: 1046.5,
        duration: 0.1,
        gain: 0.015,
        attack: 0.003,
      });
      break;
  }
}

/** Acoustic synthesis dispatch table covering all supported UI themes. */
export const THEME_CUE_PLAYERS: Record<ThemeName, CuePlayer> = {
  arcade: playArcadeCue,
  tactical: playTacticalCue,
  nixie: playNixieCue,
  daylight: playDaylightCue,
};
