import type { ThemeSfxCue } from "./types";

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

function isValidCue(value: string): value is ThemeSfxCue {
  return (VALID_CUES as ReadonlySet<string>).has(value);
}

function isElementDisabled(el: Element): boolean {
  return (
    ("disabled" in el && el.disabled === true) ||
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

/** Resolve an enabled interactive ancestor eligible for pointer-down SFX, or null if muted/inert. */
export function resolveInteractiveTarget(
  target: EventTarget | null,
): Element | null {
  if (!(target instanceof Element) || target.closest('[data-sfx="none"]')) {
    return null;
  }
  const interactive = target.closest(INTERACTIVE_SELECTOR);
  if (!interactive || isElementDisabled(interactive)) {
    return null;
  }
  return interactive;
}

/** Classify which SFX cue an interactive DOM element should trigger. */
export function classifyCue(el: Element): ThemeSfxCue {
  const explicitCue = el.getAttribute("data-sfx");
  if (explicitCue && isValidCue(explicitCue)) {
    return explicitCue;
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
