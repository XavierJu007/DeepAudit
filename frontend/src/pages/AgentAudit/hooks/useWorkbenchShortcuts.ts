import { useEffect, useRef } from "react";

export interface WorkbenchShortcutsOptions {
  enabled?: boolean;
  onNextFinding?: () => void;
  onPrevFinding?: () => void;
  onNextHop?: () => void;
  onPrevHop?: () => void;
  onFocusSearch?: () => void;
  onToggleHelp?: () => void;
  onClose?: () => void;
}

export function isEditableTarget(target: EventTarget | null): boolean {
  if (!target || typeof target !== "object") return false;
  const el = target as Partial<HTMLElement>;
  const tag = typeof el.tagName === "string" ? el.tagName.toLowerCase() : "";
  if (tag === "input" || tag === "textarea" || tag === "select") {
    return true;
  }
  if (el.isContentEditable) {
    return true;
  }
  if (typeof el.getAttribute === "function") {
    const contentEditable = el.getAttribute("contenteditable");
    if (contentEditable === "true" || contentEditable === "") {
      return true;
    }
  }
  if (typeof el.closest === "function") {
    if (el.closest('[contenteditable="true"], [contenteditable=""]')) {
      return true;
    }
  }
  return false;
}

export function useWorkbenchShortcuts({
  enabled = true,
  onNextFinding,
  onPrevFinding,
  onNextHop,
  onPrevHop,
  onFocusSearch,
  onToggleHelp,
  onClose,
}: WorkbenchShortcutsOptions): void {
  const handlersRef = useRef({
    onNextFinding,
    onPrevFinding,
    onNextHop,
    onPrevHop,
    onFocusSearch,
    onToggleHelp,
    onClose,
  });

  useEffect(() => {
    handlersRef.current = {
      onNextFinding,
      onPrevFinding,
      onNextHop,
      onPrevHop,
      onFocusSearch,
      onToggleHelp,
      onClose,
    };
  }, [
    onNextFinding,
    onPrevFinding,
    onNextHop,
    onPrevHop,
    onFocusSearch,
    onToggleHelp,
    onClose,
  ]);

  useEffect(() => {
    if (!enabled) return;

    function handleKeyDown(event: KeyboardEvent) {
      if (event.isComposing) return;

      const handlers = handlersRef.current;

      if (event.key === "Escape") {
        if (handlers.onClose) {
          event.preventDefault();
          handlers.onClose();
        }
        return;
      }

      if (event.metaKey || event.ctrlKey || event.altKey) {
        return;
      }

      if (isEditableTarget(event.target)) {
        return;
      }

      switch (event.key) {
        case "j":
          if (handlers.onNextFinding) {
            event.preventDefault();
            handlers.onNextFinding();
          }
          break;
        case "k":
          if (handlers.onPrevFinding) {
            event.preventDefault();
            handlers.onPrevFinding();
          }
          break;
        case "n":
          if (handlers.onNextHop) {
            event.preventDefault();
            handlers.onNextHop();
          }
          break;
        case "p":
          if (handlers.onPrevHop) {
            event.preventDefault();
            handlers.onPrevHop();
          }
          break;
        case "/":
          if (handlers.onFocusSearch) {
            event.preventDefault();
            handlers.onFocusSearch();
          }
          break;
        case "?":
          if (handlers.onToggleHelp) {
            event.preventDefault();
            handlers.onToggleHelp();
          }
          break;
        default:
          break;
      }
    }

    window.addEventListener("keydown", handleKeyDown);
    return () => window.removeEventListener("keydown", handleKeyDown);
  }, [enabled]);
}
