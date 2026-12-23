import { createElement as h } from "react";
import { act, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
  SFX_STORAGE_KEY,
  ThemeSfxListener,
  isSfxEnabled,
  playThemeSfx,
  setSfxEnabled,
  useSfxEnabled,
  type ThemeSfxCue,
} from "../themeSfx";
import { SfxToggle } from "@/components/ui/sfx-toggle";
import type { ThemeName } from "@/shared/config/themes";

interface RecordedOscillator {
  type: OscillatorType;
  startFreq: number;
  ramps: Array<{ value: number; endTime: number }>;
  startTime: number;
  stopTime: number;
  peakGain: number;
  gainRamps: Array<{ mode: "set" | "linear" | "exp"; value: number; time: number }>;
  filtered: boolean;
  filterFreq?: number;
  filterQ?: number;
}

interface RecordedNoiseBurst {
  frameCount: number;
  sampleRate: number;
  startTime: number;
  stopTime: number;
  peakGain: number;
  gainRamps: Array<{ mode: "set" | "linear" | "exp"; value: number; time: number }>;
  filtered: boolean;
  filterType?: BiquadFilterType;
  filterFreq?: number;
  filterQ?: number;
  bufferFilled: boolean;
}

type EnvelopeTarget = {
  peakGain: number;
  gainRamps: Array<{ mode: "set" | "linear" | "exp"; value: number; time: number }>;
  filtered: boolean;
  filterType?: BiquadFilterType;
  filterFreq?: number;
  filterQ?: number;
};

interface MockAudioBuffer {
  length: number;
  sampleRate: number;
  getChannelData: (channel: number) => Float32Array;
  __data: Float32Array;
}

function installMockAudioContext(options?: {
  state?: AudioContextState;
  withFilter?: boolean;
  withBuffer?: boolean;
  sampleRate?: number;
  rejectResume?: boolean;
}) {
  const oscillators: RecordedOscillator[] = [];
  const noiseBursts: RecordedNoiseBurst[] = [];
  let lastNodeRecord: EnvelopeTarget | undefined;
  const resumeSpy = vi.fn(() =>
    options?.rejectResume
      ? Promise.reject(new Error("autoplay blocked"))
      : Promise.resolve()
  );
  let constructorCalls = 0;
  const destination = { kind: "destination" };

  class MockAudioContext {
    state: AudioContextState = options?.state ?? "running";
    currentTime = 1.0;
    sampleRate = options?.sampleRate ?? 44100;
    destination = destination;
    resume = resumeSpy;

    constructor() {
      constructorCalls += 1;
    }

    createOscillator() {
      const record: RecordedOscillator = {
        type: "sine",
        startFreq: 0,
        ramps: [],
        startTime: 0,
        stopTime: 0,
        peakGain: 0,
        gainRamps: [],
        filtered: false,
      };
      oscillators.push(record);
      lastNodeRecord = record;

      return {
        get type() {
          return record.type;
        },
        set type(value: OscillatorType) {
          record.type = value;
        },
        frequency: {
          setValueAtTime(value: number) {
            record.startFreq = value;
          },
          exponentialRampToValueAtTime(value: number, endTime: number) {
            record.ramps.push({ value, endTime });
          },
        },
        connect(target: { __record?: EnvelopeTarget; __isFilter?: boolean }) {
          if (target.__isFilter && target.__record) {
            record.filtered = true;
            record.filterFreq = target.__record.filterFreq;
            record.filterQ = target.__record.filterQ;
          }
        },
        start(time: number) {
          record.startTime = time;
        },
        stop(time: number) {
          record.stopTime = time;
        },
      };
    }

    createBuffer =
      options?.withBuffer === true
        ? (_channels: number, length: number, sampleRate: number): MockAudioBuffer => {
            const data = new Float32Array(length);
            return {
              length,
              sampleRate,
              __data: data,
              getChannelData: () => data,
            };
          }
        : undefined;

    createBufferSource =
      options?.withBuffer === true
        ? () => {
            const record: RecordedNoiseBurst = {
              frameCount: 0,
              sampleRate: 0,
              startTime: 0,
              stopTime: 0,
              peakGain: 0,
              gainRamps: [],
              filtered: false,
              bufferFilled: false,
            };
            noiseBursts.push(record);
            lastNodeRecord = record;

            let attachedBuffer: MockAudioBuffer | null = null;
            return {
              get buffer() {
                return attachedBuffer;
              },
              set buffer(buf: MockAudioBuffer | null) {
                attachedBuffer = buf;
                if (buf) {
                  record.frameCount = buf.length;
                  record.sampleRate = buf.sampleRate;
                  record.bufferFilled = buf.__data.some((sample) => sample !== 0);
                }
              },
              connect(target: { __record?: EnvelopeTarget; __isFilter?: boolean }) {
                if (target.__isFilter && target.__record) {
                  record.filtered = true;
                  record.filterType = target.__record.filterType;
                  record.filterFreq = target.__record.filterFreq;
                  record.filterQ = target.__record.filterQ;
                }
              },
              start(time: number) {
                record.startTime = time;
              },
              stop(time: number) {
                record.stopTime = time;
              },
            };
          }
        : undefined;

    createGain() {
      const targetRecord = lastNodeRecord;
      return {
        __record: targetRecord,
        gain: {
          setValueAtTime(value: number, time: number) {
            targetRecord?.gainRamps.push({ mode: "set", value, time });
          },
          linearRampToValueAtTime(value: number, time: number) {
            if (targetRecord) {
              targetRecord.peakGain = Math.max(targetRecord.peakGain, value);
              targetRecord.gainRamps.push({ mode: "linear", value, time });
            }
          },
          exponentialRampToValueAtTime(value: number, time: number) {
            targetRecord?.gainRamps.push({ mode: "exp", value, time });
          },
        },
        connect() {
          // Connects to destination
        },
      };
    }

    createBiquadFilter =
      options?.withFilter === false
        ? undefined
        : () => {
            const targetRecord = lastNodeRecord;
            const filterNode = {
              __isFilter: true,
              __record: targetRecord,
              type: "lowpass" as BiquadFilterType,
              frequency: {
                setValueAtTime(value: number) {
                  if (targetRecord) {
                    targetRecord.filterType = filterNode.type;
                    targetRecord.filterFreq = value;
                    targetRecord.filtered = true;
                  }
                },
              },
              Q: {
                setValueAtTime(value: number) {
                  if (targetRecord) {
                    targetRecord.filterQ = value;
                  }
                },
              },
              connect() {
                // Connects to gain node
              },
            };
            return filterNode;
          };
  }

  Object.defineProperty(window, "AudioContext", {
    configurable: true,
    writable: true,
    value: MockAudioContext,
  });

  return {
    oscillators,
    noiseBursts,
    resumeSpy,
    getConstructorCalls: () => constructorCalls,
  };
}

function removeMockAudioContext() {
  Object.defineProperty(window, "AudioContext", {
    configurable: true,
    writable: true,
    value: undefined,
  });
  Object.defineProperty(window, "webkitAudioContext", {
    configurable: true,
    writable: true,
    value: undefined,
  });
}

function dispatchPointerDown(
  target: Element,
  init?: { button?: number; pointerType?: string }
) {
  const event = new Event("pointerdown", {
    bubbles: true,
    cancelable: true,
  });
  Object.defineProperty(event, "button", { value: init?.button ?? 0 });
  Object.defineProperty(event, "pointerType", {
    value: init?.pointerType ?? "mouse",
  });
  target.dispatchEvent(event);
}

const ALL_THEMES: ThemeName[] = ["nixie", "tactical", "arcade", "daylight"];
const ALL_CUES: ThemeSfxCue[] = [
  "switch",
  "click",
  "confirm",
  "cancel",
  "coin",
  "radar",
];

describe("themeSfx", () => {
  const originalAudioContextDescriptor = Object.getOwnPropertyDescriptor(
    window,
    "AudioContext"
  );
  const originalWebkitDescriptor = Object.getOwnPropertyDescriptor(
    window,
    "webkitAudioContext"
  );

  beforeEach(() => {
    window.localStorage.clear();
    delete document.documentElement.dataset.theme;
    setSfxEnabled(true);
    window.localStorage.clear();
    removeMockAudioContext();
  });

  afterEach(() => {
    vi.restoreAllMocks();
    vi.useRealTimers();
    if (originalAudioContextDescriptor) {
      Object.defineProperty(
        window,
        "AudioContext",
        originalAudioContextDescriptor
      );
    } else {
      removeMockAudioContext();
    }
    if (originalWebkitDescriptor) {
      Object.defineProperty(
        window,
        "webkitAudioContext",
        originalWebkitDescriptor
      );
    }
  });

  describe("persistence and hook sync", () => {
    it("defaults to enabled when unset and honors 'on'/'off' in localStorage", () => {
      expect(isSfxEnabled()).toBe(true);

      window.localStorage.setItem(SFX_STORAGE_KEY, "off");
      expect(isSfxEnabled()).toBe(false);

      window.localStorage.setItem(SFX_STORAGE_KEY, "on");
      expect(isSfxEnabled()).toBe(true);
    });

    it("persists changes via setSfxEnabled", () => {
      setSfxEnabled(false);
      expect(window.localStorage.getItem(SFX_STORAGE_KEY)).toBe("off");
      expect(isSfxEnabled()).toBe(false);

      setSfxEnabled(true);
      expect(window.localStorage.getItem(SFX_STORAGE_KEY)).toBe("on");
      expect(isSfxEnabled()).toBe(true);
    });

    it("safely degrades if localStorage throws", () => {
      vi.spyOn(Storage.prototype, "getItem").mockImplementation(() => {
        throw new Error("SecurityError");
      });
      vi.spyOn(Storage.prototype, "setItem").mockImplementation(() => {
        throw new Error("QuotaExceededError");
      });

      expect(isSfxEnabled()).toBe(true);
      expect(() => setSfxEnabled(false)).not.toThrow();
      expect(isSfxEnabled()).toBe(false);
      expect(() => setSfxEnabled(true)).not.toThrow();
      expect(isSfxEnabled()).toBe(true);
    });

    it("syncs useSfxEnabled across components and storage events", () => {
      function Reader({ id }: { id: string }) {
        const [enabled, setEnabled] = useSfxEnabled();
        return h(
          "button",
          {
            type: "button",
            "data-testid": id,
            onClick: () => setEnabled(!enabled),
          },
          enabled ? "on" : "off"
        );
      }

      render(h("div", null, h(Reader, { id: "a" }), h(Reader, { id: "b" })));

      expect(screen.getByTestId("a")).toHaveTextContent("on");
      expect(screen.getByTestId("b")).toHaveTextContent("on");

      fireEvent.click(screen.getByTestId("a"));
      expect(screen.getByTestId("a")).toHaveTextContent("off");
      expect(screen.getByTestId("b")).toHaveTextContent("off");

      // Cross-tab storage event for unrelated key should not flip state
      window.localStorage.setItem("unrelated-key", "on");
      act(() => {
        window.dispatchEvent(
          new StorageEvent("storage", { key: "unrelated-key", newValue: "on" })
        );
      });
      expect(screen.getByTestId("a")).toHaveTextContent("off");

      // Cross-tab storage event for SFX_STORAGE_KEY updates all subscribers
      window.localStorage.setItem(SFX_STORAGE_KEY, "on");
      act(() => {
        window.dispatchEvent(
          new StorageEvent("storage", { key: SFX_STORAGE_KEY, newValue: "on" })
        );
      });
      expect(screen.getByTestId("a")).toHaveTextContent("on");
      expect(screen.getByTestId("b")).toHaveTextContent("on");
    });
  });

  describe("Web Audio safety and mute gating", () => {
    it("no-ops safely in jsdom when AudioContext is unavailable", () => {
      for (const theme of ALL_THEMES) {
        for (const cue of ALL_CUES) {
          expect(() => playThemeSfx(theme, cue)).not.toThrow();
        }
      }
    });

    it("skips AudioContext creation and playback when muted", () => {
      const mock = installMockAudioContext();
      setSfxEnabled(false);

      playThemeSfx("arcade", "coin");
      expect(mock.getConstructorCalls()).toBe(0);
      expect(mock.oscillators).toHaveLength(0);
    });

    it("lazily creates one AudioContext and resumes safely when suspended", () => {
      const mock = installMockAudioContext({
        state: "suspended",
        rejectResume: true,
      });

      playThemeSfx("nixie", "click");
      playThemeSfx("daylight", "click");

      expect(mock.getConstructorCalls()).toBe(1);
      expect(mock.resumeSpy).toHaveBeenCalledTimes(2);
      // nixie click uses triangle fallback (2200Hz) + sine thump (170Hz); daylight uses 1 tone
      expect(mock.oscillators).toHaveLength(3);
    });

    it("falls back cleanly when createBiquadFilter is unavailable", () => {
      const mock = installMockAudioContext({ withFilter: false });
      expect(() => playThemeSfx("tactical", "click")).not.toThrow();
      expect(mock.oscillators).toHaveLength(1);
      expect(mock.oscillators[0].startFreq).toBe(1800);
    });
  });

  describe("acoustic profiles across all 4 themes × 6 cues", () => {
    it("synthesizes oscillators for every theme and cue combination", () => {
      for (const theme of ALL_THEMES) {
        for (const cue of ALL_CUES) {
          const mock = installMockAudioContext();
          playThemeSfx(theme, cue);
          expect(mock.oscillators.length).toBeGreaterThan(0);
          for (const osc of mock.oscillators) {
            expect(osc.startFreq).toBeGreaterThan(0);
            expect(osc.stopTime).toBeGreaterThan(osc.startTime);
            expect(osc.peakGain).toBeGreaterThan(0);
            expect(osc.peakGain).toBeLessThanOrEqual(0.06);
          }
        }
      }
    });

    it("plays authentic 8-bit arcade signatures", () => {
      let mock = installMockAudioContext();
      playThemeSfx("arcade", "coin");
      const squareCoinFreqs = mock.oscillators
        .filter((o) => o.type === "square")
        .map((o) => o.startFreq);
      expect(squareCoinFreqs).toEqual([987.77, 1318.51]);
      expect(mock.oscillators.some((o) => o.type === "triangle")).toBe(true);

      mock = installMockAudioContext();
      playThemeSfx("arcade", "switch");
      expect(
        mock.oscillators.filter((o) => o.type === "square").map((o) => o.startFreq)
      ).toEqual([987.77, 1318.51]);

      mock = installMockAudioContext();
      playThemeSfx("arcade", "click");
      expect(mock.oscillators).toHaveLength(1);
      expect(mock.oscillators[0].type).toBe("square");
      expect(mock.oscillators[0].startFreq).toBe(660);
      expect(mock.oscillators[0].ramps[0].value).toBe(880);

      mock = installMockAudioContext();
      playThemeSfx("arcade", "confirm");
      expect(
        mock.oscillators.filter((o) => o.type === "square").map((o) => o.startFreq)
      ).toEqual([523.25, 659.25, 783.99]);

      mock = installMockAudioContext();
      playThemeSfx("arcade", "cancel");
      expect(mock.oscillators.map((o) => o.startFreq)).toEqual([440, 261.63]);

      mock = installMockAudioContext();
      playThemeSfx("arcade", "radar");
      expect(mock.oscillators[0].type).toBe("square");
      expect(mock.oscillators[0].ramps[0].value).toBeGreaterThan(
        mock.oscillators[0].startFreq
      );
    });

    it("plays tactical sonar / HUD signatures", () => {
      let mock = installMockAudioContext();
      playThemeSfx("tactical", "switch");
      expect(mock.oscillators[0].type).toBe("sine");
      expect(mock.oscillators[0].startFreq).toBe(1320);
      expect(mock.oscillators.length).toBeGreaterThanOrEqual(2);

      mock = installMockAudioContext();
      playThemeSfx("tactical", "radar");
      expect(mock.oscillators[0].type).toBe("sine");
      expect(mock.oscillators[0].startFreq).toBe(1320);

      mock = installMockAudioContext();
      playThemeSfx("tactical", "click");
      expect(mock.oscillators[0].startFreq).toBe(1800);
      expect(mock.oscillators[0].filtered).toBe(true);

      mock = installMockAudioContext();
      playThemeSfx("tactical", "confirm");
      expect(mock.oscillators.map((o) => o.startFreq)).toEqual([880, 1175]);

      mock = installMockAudioContext();
      playThemeSfx("tactical", "cancel");
      expect(mock.oscillators[0].startFreq).toBe(320);
    });

    it("plays nixie relay/cathode profiles with fallback oscillators and buffered noise bursts, plus daylight keycap profiles", () => {
      // Fallback path when createBuffer / createBufferSource are absent
      let mock = installMockAudioContext({ withBuffer: false });
      playThemeSfx("nixie", "click");
      expect(mock.oscillators.map((o) => ({ type: o.type, freq: o.startFreq }))).toEqual([
        { type: "triangle", freq: 2200 },
        { type: "sine", freq: 170 },
      ]);
      expect(mock.oscillators.every((o) => o.peakGain <= 0.03)).toBe(true);

      mock = installMockAudioContext({ withBuffer: false });
      playThemeSfx("nixie", "switch");
      expect(mock.oscillators.map((o) => o.startFreq)).toEqual([2200, 170, 2700, 1800]);

      mock = installMockAudioContext({ withBuffer: false });
      playThemeSfx("nixie", "confirm");
      expect(mock.oscillators.map((o) => o.startFreq)).toEqual([2200, 170, 2700, 1800]);

      mock = installMockAudioContext({ withBuffer: false });
      playThemeSfx("nixie", "cancel");
      expect(mock.oscillators.map((o) => o.startFreq)).toEqual([1600, 1100]);

      mock = installMockAudioContext({ withBuffer: false });
      playThemeSfx("nixie", "coin");
      expect(mock.oscillators.map((o) => o.startFreq)).toEqual([2400, 1174.66, 1760]);

      mock = installMockAudioContext({ withBuffer: false });
      playThemeSfx("nixie", "radar");
      expect(mock.oscillators.map((o) => o.startFreq)).toEqual([2400, 1174.66, 1760]);

      // Buffered bandpass noise path when createBuffer / createBufferSource are available
      mock = installMockAudioContext({ withBuffer: true, sampleRate: 48000 });
      playThemeSfx("nixie", "click");
      expect(mock.noiseBursts).toHaveLength(1);
      expect(mock.noiseBursts[0].sampleRate).toBe(48000);
      expect(mock.noiseBursts[0].frameCount).toBe(Math.floor(48000 * 0.015));
      expect(mock.noiseBursts[0].bufferFilled).toBe(true);
      expect(mock.noiseBursts[0].filtered).toBe(true);
      expect(mock.noiseBursts[0].filterType).toBe("bandpass");
      expect(mock.noiseBursts[0].filterFreq).toBe(2200);
      expect(mock.noiseBursts[0].filterQ).toBe(3.2);
      expect(mock.noiseBursts[0].peakGain).toBe(0.028);
      expect(mock.oscillators).toHaveLength(1);
      expect(mock.oscillators[0].startFreq).toBe(170);

      mock = installMockAudioContext({ withBuffer: true });
      playThemeSfx("nixie", "confirm");
      expect(mock.noiseBursts.map((n) => n.filterFreq)).toEqual([2200, 2700]);
      expect(mock.oscillators.map((o) => o.startFreq)).toEqual([170, 1800]);

      mock = installMockAudioContext({ withBuffer: true });
      playThemeSfx("nixie", "switch");
      expect(mock.noiseBursts.map((n) => n.filterFreq)).toEqual([2200, 2700]);
      expect(mock.oscillators.map((o) => o.startFreq)).toEqual([170, 1800]);

      mock = installMockAudioContext({ withBuffer: true });
      playThemeSfx("nixie", "cancel");
      expect(mock.noiseBursts.map((n) => n.filterFreq)).toEqual([1600]);
      expect(mock.oscillators.map((o) => o.startFreq)).toEqual([1100]);

      mock = installMockAudioContext({ withBuffer: true });
      playThemeSfx("nixie", "coin");
      expect(mock.noiseBursts.map((n) => n.filterFreq)).toEqual([2400]);
      expect(mock.oscillators.map((o) => o.startFreq)).toEqual([1174.66, 1760]);

      mock = installMockAudioContext({ withBuffer: true, withFilter: false });
      playThemeSfx("nixie", "radar");
      expect(mock.noiseBursts).toHaveLength(1);
      expect(mock.noiseBursts[0].filtered).toBe(false);
      expect(mock.oscillators.map((o) => o.startFreq)).toEqual([1174.66, 1760]);

      mock = installMockAudioContext();
      playThemeSfx("daylight", "click");
      expect(mock.oscillators).toHaveLength(1);
      expect(mock.oscillators[0].startFreq).toBe(900);
      expect(mock.oscillators[0].ramps[0].value).toBe(400);
      expect(mock.oscillators[0].peakGain).toBeLessThanOrEqual(0.02);

      // Unknown theme (and legacy "obsidian") falls back cleanly to DEFAULT_THEME ("nixie")
      mock = installMockAudioContext({ withBuffer: false });
      playThemeSfx("unknown-theme", "click");
      expect(mock.oscillators.map((o) => o.startFreq)).toEqual([2200, 170]);

      mock = installMockAudioContext({ withBuffer: true });
      playThemeSfx("obsidian", "click");
      expect(mock.noiseBursts).toHaveLength(1);
      expect(mock.noiseBursts[0].filterFreq).toBe(2200);
      expect(mock.oscillators.map((o) => o.startFreq)).toEqual([170]);
    });
  });

  describe("ThemeSfxListener", () => {
    it("classifies click, confirm, cancel, and explicit data-sfx cues using document theme", () => {
      vi.useFakeTimers();
      vi.setSystemTime(1000);
      const mock = installMockAudioContext();
      document.documentElement.dataset.theme = "arcade";

      render(
        h(
          "div",
          null,
          h(ThemeSfxListener),
          h("button", { type: "button" }, "Regular"),
          h("button", { type: "submit" }, "Submit"),
          h("button", { type: "button", className: "bg-primary" }, "Primary CTA"),
          h(
            "div",
            { role: "dialog" },
            h("button", { type: "button" }, "Cancel"),
            h(
              "button",
              { type: "button", "aria-label": "Close" },
              h("span", null, "x")
            )
          ),
          h("a", { href: "/projects" }, "Projects"),
          h("div", { role: "menuitem" }, "Item"),
          h("button", { type: "button", role: "tab" }, "Tab"),
          h("button", { type: "button", "data-sfx": "radar" }, "Ping")
        )
      );

      // Regular click -> 660 -> 880
      dispatchPointerDown(screen.getByText("Regular"));
      expect(mock.oscillators[mock.oscillators.length - 1]?.startFreq).toBe(660);

      // Submit -> arcade confirm (C5, E5, G5 + undertone)
      vi.advanceTimersByTime(60);
      const beforeSubmit = mock.oscillators.length;
      dispatchPointerDown(screen.getByText("Submit"));
      expect(
        mock.oscillators
          .slice(beforeSubmit)
          .filter((o) => o.type === "square")
          .map((o) => o.startFreq)
      ).toEqual([523.25, 659.25, 783.99]);

      // Primary CTA -> confirm
      vi.advanceTimersByTime(60);
      const beforeCta = mock.oscillators.length;
      dispatchPointerDown(screen.getByText("Primary CTA"));
      expect(mock.oscillators.slice(beforeCta)[0]?.startFreq).toBe(523.25);

      // Dialog Cancel -> arcade cancel (440, 261.63)
      vi.advanceTimersByTime(60);
      const beforeCancel = mock.oscillators.length;
      dispatchPointerDown(screen.getByText("Cancel"));
      expect(mock.oscillators.slice(beforeCancel).map((o) => o.startFreq)).toEqual([
        440, 261.63,
      ]);

      // Dialog Close aria-label -> cancel
      vi.advanceTimersByTime(60);
      const beforeClose = mock.oscillators.length;
      dispatchPointerDown(screen.getByText("x"));
      expect(mock.oscillators.slice(beforeClose).map((o) => o.startFreq)).toEqual([
        440, 261.63,
      ]);

      // Link, menuitem, tab -> click
      for (const el of [
        screen.getByText("Projects"),
        screen.getByText("Item"),
        screen.getByText("Tab"),
      ]) {
        vi.advanceTimersByTime(60);
        const before = mock.oscillators.length;
        dispatchPointerDown(el);
        expect(mock.oscillators.slice(before)[0]?.startFreq).toBe(660);
      }

      // Explicit override -> radar
      vi.advanceTimersByTime(60);
      const beforeRadar = mock.oscillators.length;
      dispatchPointerDown(screen.getByText("Ping"));
      expect(mock.oscillators.slice(beforeRadar)[0]?.startFreq).toBe(520);
    });

    it("throttles rapid interactions (~45ms) and skips disabled, data-sfx='none', right-click, and non-interactive nodes", () => {
      vi.useFakeTimers();
      vi.setSystemTime(2000);
      const mock = installMockAudioContext();

      const { unmount } = render(
        h(
          "div",
          null,
          h(ThemeSfxListener),
          h("div", { "data-testid": "plain" }, "Plain text"),
          h("button", { type: "button", "data-sfx": "none" }, h("span", null, "Muted")),
          h("button", { type: "button", disabled: true }, "Disabled"),
          h("button", { type: "button", "aria-disabled": "true" }, "AriaDisabled"),
          h("button", { type: "button" }, "Active")
        )
      );

      dispatchPointerDown(screen.getByTestId("plain"));
      dispatchPointerDown(screen.getByText("Muted"));
      dispatchPointerDown(screen.getByText("Disabled"));
      dispatchPointerDown(screen.getByText("AriaDisabled"));
      dispatchPointerDown(screen.getByText("Active"), { button: 2 });
      expect(mock.oscillators).toHaveLength(0);

      // First valid click triggers nixie default (2200Hz fallback + 170Hz thump)
      dispatchPointerDown(screen.getByText("Active"));
      expect(mock.oscillators).toHaveLength(2);
      expect(mock.oscillators.map((o) => o.startFreq)).toEqual([2200, 170]);

      // Rapid click within 45ms is throttled
      vi.advanceTimersByTime(30);
      dispatchPointerDown(screen.getByText("Active"));
      expect(mock.oscillators).toHaveLength(2);

      // After 45ms elapsed it plays again
      vi.advanceTimersByTime(20);
      dispatchPointerDown(screen.getByText("Active"));
      expect(mock.oscillators).toHaveLength(4);

      // Muted state prevents listener playback
      setSfxEnabled(false);
      vi.advanceTimersByTime(60);
      dispatchPointerDown(screen.getByText("Active"));
      expect(mock.oscillators).toHaveLength(4);

      // Cleanup on unmount removes listener
      setSfxEnabled(true);
      unmount();
      vi.advanceTimersByTime(60);
      dispatchPointerDown(document.createElement("button"));
      expect(mock.oscillators).toHaveLength(4);
    });
  });

  describe("SfxToggle", () => {
    it("toggles aria-pressed, persists setting, and chimes only when enabling", () => {
      const mock = installMockAudioContext();
      document.documentElement.dataset.theme = "arcade";

      render(h(SfxToggle));
      const btn = screen.getByRole("button");
      expect(btn).toHaveAttribute("aria-pressed", "true");
      expect(btn).toHaveAttribute("data-sfx", "none");

      // Disabling should be silent
      fireEvent.click(btn);
      expect(btn).toHaveAttribute("aria-pressed", "false");
      expect(window.localStorage.getItem(SFX_STORAGE_KEY)).toBe("off");
      expect(mock.oscillators).toHaveLength(0);

      // Enabling plays feedback coin chime in arcade theme
      fireEvent.click(btn);
      expect(btn).toHaveAttribute("aria-pressed", "true");
      expect(window.localStorage.getItem(SFX_STORAGE_KEY)).toBe("on");
      expect(
        mock.oscillators.filter((o) => o.type === "square").map((o) => o.startFreq)
      ).toEqual([987.77, 1318.51]);
    });

    it("renders compact mode without visible label text", () => {
      render(h(SfxToggle, { compact: true }));
      const btn = screen.getByRole("button");
      expect(btn).toHaveAttribute("aria-label");
      expect(btn).toHaveAttribute("title");
      expect(btn.textContent).toBe("");
    });
  });
});
