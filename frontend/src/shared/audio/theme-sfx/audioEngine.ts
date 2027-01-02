import type {
  AudioContextCtor,
  ToneOptions,
  WindowWithWebkitAudio,
} from "./types";

let sharedAudioContext: AudioContext | null = null;
let sharedAudioCtor: AudioContextCtor | null = null;

/** Lazily create or reuse the singleton Web Audio context and resume it if suspended. */
export function getAudioContext(): AudioContext | null {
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

/** Schedule a single enveloped oscillator tone, optionally routed through a bandpass filter. */
export function scheduleTone(
  ctx: AudioContext,
  startTime: number,
  options: ToneOptions,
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
      startTime + duration,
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

/** Schedule a bandpass-filtered white-noise transient, falling back to a pitched triangle sweep. */
export function scheduleNoiseBurst(
  ctx: AudioContext,
  startTime: number,
  duration: number,
  bandFreq: number,
  q: number,
  gain: number,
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
