import { useEffect, useSyncExternalStore } from "react";
import {
  DEFAULT_THEME,
  isValidTheme,
  type ThemeName,
} from "@/shared/config/themes";

export type ThemeSfxCue =
  | "switch"
  | "click"
  | "confirm"
  | "cancel"
  | "coin"
  | "radar";

export const SFX_STORAGE_KEY = "shadowlens-sfx";

const SFX_THROTTLE_MS = 45;

const VALID_CUES = new Set<ThemeSfxCue>([
  "switch",
  "click",
  "confirm",
  "cancel",
  "coin",
  "radar",
]);

const INTERACTIVE_SELECTOR =
  'button, input[type="submit"], a[href], [role="button"], [role="menuitem"], [role="tab"]';

const DIALOG_SELECTOR = '[role="dialog"], [role="alertdialog"]';

const CANCEL_ATTR_SELECTOR =
  "[data-dialog-cancel], [data-dialog-close], [data-radix-dialog-close]";

const CANCEL_LABEL_RE = /^(cancel|close|dismiss|取消|关闭)(\s|$)/i;

type AudioContextCtor = new () => AudioContext;

interface WindowWithWebkitAudio extends Window {
  AudioContext?: AudioContextCtor;
  webkitAudioContext?: AudioContextCtor;
}

interface ToneOptions {
  type: OscillatorType;
  startFreq: number;
  endFreq?: number;
  duration: number;
  gain: number;
  attack?: number;
  filterFreq?: number;
  filterQ?: number;
}

let fallbackEnabled = true;
const listeners = new Set<() => void>();
let storageListenerBound = false;

let sharedAudioContext: AudioContext | null = null;
let sharedAudioCtor: AudioContextCtor | null = null;

function notifySubscribers(): void {
  listeners.forEach((listener) => {
    listener();
  });
}

function handleStorageEvent(event: StorageEvent): void {
  if (event.key === null || event.key === SFX_STORAGE_KEY) {
    notifySubscribers();
  }
}

function subscribe(listener: () => void): () => void {
  listeners.add(listener);
  if (typeof window !== "undefined" && !storageListenerBound) {
    window.addEventListener("storage", handleStorageEvent);
    storageListenerBound = true;
  }

  return () => {
    listeners.delete(listener);
    if (
      listeners.size === 0 &&
      storageListenerBound &&
      typeof window !== "undefined"
    ) {
      window.removeEventListener("storage", handleStorageEvent);
      storageListenerBound = false;
    }
  };
}

export function isSfxEnabled(): boolean {
  if (typeof window === "undefined") {
    return fallbackEnabled;
  }
  try {
    const raw = window.localStorage.getItem(SFX_STORAGE_KEY);
    return raw !== "off";
  } catch {
    return fallbackEnabled;
  }
}

export function setSfxEnabled(enabled: boolean): void {
  fallbackEnabled = enabled;
  if (typeof window !== "undefined") {
    try {
      window.localStorage.setItem(SFX_STORAGE_KEY, enabled ? "on" : "off");
    } catch {
      // Ignore storage access errors (e.g., private browsing or quota limits)
    }
  }
  notifySubscribers();
}

export function useSfxEnabled(): readonly [boolean, (enabled: boolean) => void] {
  const enabled = useSyncExternalStore(subscribe, isSfxEnabled, () => true);
  return [enabled, setSfxEnabled] as const;
}

function getAudioContext(): AudioContext | null {
  if (typeof window === "undefined") {
    return null;
  }
  const win = window as WindowWithWebkitAudio;
  const Ctor = win.AudioContext ?? win.webkitAudioContext;
  if (typeof Ctor !== "function") {
    return null;
  }

  let ctx = sharedAudioContext;
  if (!ctx || sharedAudioCtor !== Ctor || ctx.state === "closed") {
    try {
      ctx = new Ctor();
      sharedAudioContext = ctx;
      sharedAudioCtor = Ctor;
    } catch {
      return null;
    }
  }

  if (ctx.state === "suspended") {
    try {
      const maybePromise = ctx.resume?.();
      if (maybePromise && typeof maybePromise.catch === "function") {
        void maybePromise.catch(() => {});
      }
    } catch {
      // Ignore autoplay restriction rejections
    }
  }

  return ctx;
}

function scheduleTone(
  ctx: AudioContext,
  startTime: number,
  options: ToneOptions
): void {
  const {
    type,
    startFreq,
    endFreq,
    duration,
    gain,
    attack = Math.min(0.003, duration * 0.35),
    filterFreq,
    filterQ,
  } = options;

  const osc = ctx.createOscillator();
  const env = ctx.createGain();

  osc.type = type;
  osc.frequency.setValueAtTime(startFreq, startTime);
  if (endFreq !== undefined && endFreq !== startFreq) {
    osc.frequency.exponentialRampToValueAtTime(
      Math.max(1, endFreq),
      startTime + duration
    );
  }

  env.gain.setValueAtTime(0.0001, startTime);
  env.gain.linearRampToValueAtTime(gain, startTime + attack);
  env.gain.exponentialRampToValueAtTime(0.0001, startTime + duration);

  if (
    filterFreq !== undefined &&
    typeof ctx.createBiquadFilter === "function"
  ) {
    const filter = ctx.createBiquadFilter();
    filter.type = "bandpass";
    filter.frequency.setValueAtTime(filterFreq, startTime);
    if (filterQ !== undefined) {
      filter.Q.setValueAtTime(filterQ, startTime);
    }
    osc.connect(filter);
    filter.connect(env);
  } else {
    osc.connect(env);
  }

  env.connect(ctx.destination);
  osc.start(startTime);
  osc.stop(startTime + duration + 0.01);
}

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
  cue: ThemeSfxCue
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

function scheduleNoiseBurst(
  ctx: AudioContext,
  startTime: number,
  duration: number,
  bandFreq: number,
  q: number,
  gain: number
): void {
  if (
    typeof ctx.createBuffer !== "function" ||
    typeof ctx.createBufferSource !== "function"
  ) {
    scheduleTone(ctx, startTime, {
      type: "triangle",
      startFreq: bandFreq,
      endFreq: Math.max(120, bandFreq * 0.45),
      duration,
      gain: gain * 0.5,
      attack: Math.min(0.001, duration * 0.25),
    });
    return;
  }

  const sampleRate = ctx.sampleRate > 0 ? ctx.sampleRate : 44100;
  const frameCount = Math.max(1, Math.floor(sampleRate * duration));
  const buffer = ctx.createBuffer(1, frameCount, sampleRate);
  const channel = buffer.getChannelData(0);
  for (let i = 0; i < frameCount; i += 1) {
    channel[i] = Math.random() * 2 - 1;
  }

  const source = ctx.createBufferSource();
  source.buffer = buffer;

  const env = ctx.createGain();
  const attack = Math.min(0.0012, duration * 0.25);
  env.gain.setValueAtTime(0.0001, startTime);
  env.gain.linearRampToValueAtTime(gain, startTime + attack);
  env.gain.exponentialRampToValueAtTime(0.0001, startTime + duration);

  if (typeof ctx.createBiquadFilter === "function") {
    const filter = ctx.createBiquadFilter();
    filter.type = "bandpass";
    filter.frequency.setValueAtTime(bandFreq, startTime);
    filter.Q.setValueAtTime(q, startTime);
    source.connect(filter);
    filter.connect(env);
  } else {
    source.connect(env);
  }

  env.connect(ctx.destination);
  source.start(startTime);
  source.stop(startTime + duration + 0.005);
}

function playNixieCue(
  ctx: AudioContext,
  now: number,
  cue: ThemeSfxCue
): void {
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
  cue: ThemeSfxCue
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

export function playThemeSfx(
  theme: ThemeName | string | undefined,
  cue: ThemeSfxCue
): void {
  if (!isSfxEnabled()) {
    return;
  }
  const ctx = getAudioContext();
  if (!ctx) {
    return;
  }

  const normalized: ThemeName = isValidTheme(theme) ? theme : DEFAULT_THEME;
  const now = ctx.currentTime;

  try {
    switch (normalized) {
      case "arcade":
        playArcadeCue(ctx, now, cue);
        break;
      case "tactical":
        playTacticalCue(ctx, now, cue);
        break;
      case "nixie":
        playNixieCue(ctx, now, cue);
        break;
      case "daylight":
        playDaylightCue(ctx, now, cue);
        break;
    }
  } catch {
    // Safely ignore Web Audio synthesis errors in restricted environments
  }
}

function isElementDisabled(el: Element): boolean {
  return (
    (el as HTMLButtonElement).disabled === true ||
    el.hasAttribute("disabled") ||
    el.getAttribute("aria-disabled") === "true" ||
    el.hasAttribute("data-disabled")
  );
}

function isCancelTrigger(el: Element): boolean {
  if (el.matches(CANCEL_ATTR_SELECTOR)) {
    return true;
  }
  if (!el.closest(DIALOG_SELECTOR)) {
    return false;
  }
  const ariaLabel = el.getAttribute("aria-label")?.trim() ?? "";
  const text = el.textContent?.trim() ?? "";
  return CANCEL_LABEL_RE.test(ariaLabel) || CANCEL_LABEL_RE.test(text);
}

function classifyCue(el: Element): ThemeSfxCue {
  const explicitCue = el.getAttribute("data-sfx");
  if (explicitCue && VALID_CUES.has(explicitCue as ThemeSfxCue)) {
    return explicitCue as ThemeSfxCue;
  }
  if (isCancelTrigger(el)) {
    return "cancel";
  }
  if (
    el.getAttribute("type")?.toLowerCase() === "submit" ||
    el.getAttribute("data-cta") === "primary" ||
    el.classList.contains("bg-primary")
  ) {
    return "confirm";
  }
  return "click";
}

export function ThemeSfxListener(): null {
  useEffect(() => {
    if (typeof document === "undefined") {
      return;
    }

    let lastTriggerAt = 0;

    const handlePointerDown = (event: PointerEvent): void => {
      if (event.pointerType === "mouse" && event.button !== 0) {
        return;
      }
      if (!isSfxEnabled()) {
        return;
      }

      const target = event.target instanceof Element ? event.target : null;
      if (!target || target.closest('[data-sfx="none"]')) {
        return;
      }

      const interactive = target.closest(INTERACTIVE_SELECTOR);
      if (!interactive || isElementDisabled(interactive)) {
        return;
      }

      const now = Date.now();
      if (now - lastTriggerAt < SFX_THROTTLE_MS) {
        return;
      }
      lastTriggerAt = now;

      const activeTheme = document.documentElement.dataset.theme || DEFAULT_THEME;
      playThemeSfx(activeTheme, classifyCue(interactive));
    };

    document.addEventListener("pointerdown", handlePointerDown, {
      passive: true,
      capture: true,
    });
    return () => {
      document.removeEventListener("pointerdown", handlePointerDown, true);
    };
  }, []);

  return null;
}
