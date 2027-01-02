import { useSyncExternalStore } from "react";
import { SFX_STORAGE_KEY } from "./types";

let fallbackEnabled = true;
const listeners = new Set<() => void>();
let storageListenerBound = false;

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

/** Return whether sound effects are currently enabled. */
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

/** Persist the SFX enablement preference and notify subscribed components. */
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

/** Subscribe to the persisted SFX enablement state across components and tabs. */
export function useSfxEnabled(): readonly [boolean, (enabled: boolean) => void] {
  const enabled = useSyncExternalStore(subscribe, isSfxEnabled, () => true);
  return [enabled, setSfxEnabled] as const;
}
