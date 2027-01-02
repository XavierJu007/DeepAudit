/** Supported UI sound effect cue identifiers. */
export type ThemeSfxCue =
  | "switch"
  | "click"
  | "confirm"
  | "cancel"
  | "coin"
  | "radar";

/** LocalStorage key storing the user's SFX on/off preference. */
export const SFX_STORAGE_KEY = "shadowlens-sfx";

export type AudioContextCtor = new () => AudioContext;

export interface WindowWithWebkitAudio extends Window {
  AudioContext?: AudioContextCtor;
  webkitAudioContext?: AudioContextCtor;
}

/** Synthesis parameters for a single Web Audio oscillator envelope. */
export interface ToneOptions {
  type: OscillatorType;
  startFreq: number;
  endFreq?: number;
  duration: number;
  gain: number;
  attack?: number;
  filterFreq?: number;
  filterQ?: number;
}
