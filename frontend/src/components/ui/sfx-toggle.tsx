import { useTranslation } from "react-i18next";
import { useTheme } from "next-themes";
import { Volume2, VolumeX } from "lucide-react";
import { cn } from "@/shared/utils/utils";
import { DEFAULT_THEME, isValidTheme } from "@/shared/config/themes";
import { playThemeSfx, useSfxEnabled } from "@/shared/audio/themeSfx";

function PixelSpeakerIcon({ enabled }: { enabled: boolean }) {
  return (
    <svg
      width="14"
      height="14"
      viewBox="0 0 12 12"
      fill="currentColor"
      shapeRendering="crispEdges"
      aria-hidden="true"
      className="shrink-0"
    >
      <rect x="1" y="4" width="2" height="4" />
      <rect x="3" y="3" width="1" height="6" />
      <rect x="4" y="2" width="1" height="8" />
      <rect x="5" y="1" width="1" height="10" />
      {enabled ? (
        <>
          <rect x="7" y="4" width="1" height="4" />
          <rect x="9" y="2" width="1" height="2" />
          <rect x="10" y="4" width="1" height="4" />
          <rect x="9" y="8" width="1" height="2" />
        </>
      ) : (
        <>
          <rect x="7" y="4" width="1" height="1" />
          <rect x="8" y="5" width="1" height="2" />
          <rect x="9" y="4" width="1" height="1" />
          <rect x="7" y="7" width="1" height="1" />
          <rect x="9" y="7" width="1" height="1" />
        </>
      )}
    </svg>
  );
}

export function SfxToggle({
  compact = false,
  className,
}: {
  compact?: boolean;
  className?: string;
}) {
  const { t } = useTranslation();
  const { theme } = useTheme();
  const [enabled, setEnabled] = useSfxEnabled();

  const activeTheme = isValidTheme(theme)
    ? theme
    : typeof document !== "undefined" &&
        isValidTheme(document.documentElement.dataset.theme)
      ? document.documentElement.dataset.theme
      : DEFAULT_THEME;

  const isArcade = activeTheme === "arcade";
  const label = enabled
    ? t("common:soundOn", { defaultValue: "Sound On" })
    : t("common:soundOff", { defaultValue: "Sound Off" });

  const handleClick = () => {
    const next = !enabled;
    setEnabled(next);
    if (next) {
      playThemeSfx(activeTheme, isArcade ? "coin" : "switch");
    }
  };

  const icon = isArcade ? (
    <PixelSpeakerIcon enabled={enabled} />
  ) : enabled ? (
    <Volume2 aria-hidden="true" className="h-4 w-4 shrink-0" />
  ) : (
    <VolumeX aria-hidden="true" className="h-4 w-4 shrink-0" />
  );

  return (
    <button
      type="button"
      data-sfx="none"
      aria-pressed={enabled}
      aria-label={label}
      title={label}
      onClick={handleClick}
      className={cn(
        "inline-flex shrink-0 items-center justify-center whitespace-nowrap rounded-md border text-xs font-medium transition-colors duration-150 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-primary",
        compact
          ? "h-9 w-9 border-transparent bg-transparent hover:border-border/60 hover:bg-surface-hover/80"
          : "h-9 gap-1.5 px-2.5 border-border bg-card/85 hover:bg-surface-hover",
        enabled
          ? compact
            ? "text-foreground hover:text-primary"
            : "text-foreground hover:border-primary/40 hover:text-primary"
          : compact
            ? "text-muted-foreground hover:text-foreground"
            : "text-muted-foreground hover:border-border-strong hover:text-foreground",
        className
      )}
    >
      {icon}
      {!compact && <span className="font-mono">{label}</span>}
    </button>
  );
}
