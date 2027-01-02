import { useEffect } from "react";
import {
  DEFAULT_THEME,
  isValidTheme,
  type ThemeName,
} from "@/shared/config/themes";
import { getAudioContext } from "./theme-sfx/audioEngine";
import { THEME_CUE_PLAYERS } from "./theme-sfx/cueProfiles";
import {
  classifyCue,
  resolveInteractiveTarget,
} from "./theme-sfx/pointerClassifier";
import { isSfxEnabled } from "./theme-sfx/preferences";
import type { ThemeSfxCue } from "./theme-sfx/types";

export {
  isSfxEnabled,
  setSfxEnabled,
  useSfxEnabled,
} from "./theme-sfx/preferences";
export { SFX_STORAGE_KEY, type ThemeSfxCue } from "./theme-sfx/types";

const SFX_THROTTLE_MS = 45;

/** Synthesize and play a theme-matched sound cue if SFX is enabled and Web Audio is available. */
export function playThemeSfx(
  theme: ThemeName | string | undefined,
  cue: ThemeSfxCue,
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
    THEME_CUE_PLAYERS[normalized](ctx, now, cue);
  } catch {
    // Safely ignore Web Audio synthesis errors in restricted environments
  }
}

/** Global document pointerdown listener that plays theme-aware UI interaction cues. */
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

      const interactive = resolveInteractiveTarget(event.target);
      if (!interactive) {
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
