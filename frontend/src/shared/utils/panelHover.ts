const TRACKING_MEDIA_QUERY =
  "(hover: hover) and (pointer: fine) and (prefers-reduced-motion: no-preference)";

function isTrackableTheme(): boolean {
  const theme = document.documentElement.dataset.theme;
  return theme === "nixie" || theme === "tactical";
}

export function installPanelHover(): () => void {
  if (
    typeof window === "undefined" ||
    typeof document === "undefined" ||
    typeof window.matchMedia !== "function"
  ) {
    return () => {};
  }

  const mql = window.matchMedia(TRACKING_MEDIA_QUERY);
  let activeFx: HTMLElement | null = null;
  let pendingFx: HTMLElement | null = null;
  let pendingClientX = 0;
  let pendingClientY = 0;
  let rafId: number | null = null;

  const cancelFrame = () => {
    if (rafId !== null) {
      window.cancelAnimationFrame(rafId);
      rafId = null;
    }
    pendingFx = null;
  };

  const clearActive = () => {
    cancelFrame();
    if (activeFx) {
      activeFx.removeAttribute("data-active");
      activeFx = null;
    }
  };

  const flush = () => {
    rafId = null;
    const fx = pendingFx;
    pendingFx = null;

    if (!fx || !fx.isConnected || !mql.matches || !isTrackableTheme()) {
      clearActive();
      return;
    }

    if (activeFx && activeFx !== fx) {
      activeFx.removeAttribute("data-active");
    }

    const rect = fx.getBoundingClientRect();
    fx.style.setProperty("--mx", `${pendingClientX - rect.left}px`);
    fx.style.setProperty("--my", `${pendingClientY - rect.top}px`);
    fx.setAttribute("data-active", "");
    activeFx = fx;
  };

  const onPointerMove = (event: PointerEvent) => {
    if (event.pointerType === "touch" || !mql.matches || !isTrackableTheme()) {
      clearActive();
      return;
    }

    const panel =
      event.target instanceof Element
        ? event.target.closest<HTMLElement>("[data-sl-track]")
        : null;
    const fx = panel ? panel.querySelector<HTMLElement>(":scope > .sl-hover-fx") : null;

    if (!fx) {
      clearActive();
      return;
    }

    pendingFx = fx;
    pendingClientX = event.clientX;
    pendingClientY = event.clientY;
    if (rafId === null) {
      rafId = window.requestAnimationFrame(flush);
    }
  };

  const onMediaChange = () => {
    if (!mql.matches) {
      clearActive();
    }
  };

  document.addEventListener("pointermove", onPointerMove, { passive: true });
  document.documentElement.addEventListener("pointerleave", clearActive);
  document.addEventListener("scroll", clearActive, { capture: true, passive: true });
  window.addEventListener("blur", clearActive);
  mql.addEventListener("change", onMediaChange);

  return () => {
    cancelFrame();
    clearActive();
    document.removeEventListener("pointermove", onPointerMove);
    document.documentElement.removeEventListener("pointerleave", clearActive);
    document.removeEventListener("scroll", clearActive, { capture: true });
    window.removeEventListener("blur", clearActive);
    mql.removeEventListener("change", onMediaChange);
  };
}
