/**
 * Theme Selector Component
 * Radix DropdownMenu 4-theme switcher for ShadowLens
 * (Nixie Analog / Stealth Tactical HUD / Midnight Arcade / Daylight Precision)
 */

import { useEffect, useState } from "react";
import { useTranslation } from "react-i18next";
import { useTheme } from "next-themes";
import { Check, ChevronDown, Palette } from "lucide-react";
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuLabel,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu";
import { cn } from "@/shared/utils/utils";
import {
  DEFAULT_THEME,
  THEME_META,
  THEMES,
  normalizeTheme,
  type ThemeName,
} from "@/shared/config/themes";
import { playThemeSfx } from "@/shared/audio/themeSfx";

const THEME_SIGNATURE_BADGES: Record<
  ThemeName,
  { key: string; fallback: string }
> = {
  nixie: { key: "common:themeBadgeNixie", fallback: "TUBE CLOCK" },
  tactical: { key: "common:themeBadgeTactical", fallback: "RADAR HUD" },
  arcade: { key: "common:themeBadgeArcade", fallback: "8-BIT SFX" },
  daylight: { key: "common:themeBadgeDaylight", fallback: "SWISS DOT" },
};

interface ThemeToggleProps {
  collapsed?: boolean;
  iconsOnly?: boolean;
  className?: string;
  align?: "start" | "center" | "end";
  side?: "top" | "right" | "bottom" | "left";
}

function ThemeSwatches({
  swatches,
  size = "md",
}: {
  swatches: readonly [string, string, string];
  size?: "sm" | "md";
}) {
  const dotClass = size === "sm" ? "h-2 w-2" : "h-2.5 w-2.5";
  return (
    <span className="inline-flex items-center gap-0.5 shrink-0" aria-hidden="true">
      {swatches.map((hex, index) => (
        <span
          key={index}
          className={cn(
            "rounded-full border border-border-strong/60",
            dotClass
          )}
          style={{ backgroundColor: hex }}
        />
      ))}
    </span>
  );
}

function ThemeDropdownMenuContent({
  activeTheme,
  onSelect,
  align = "start",
  side = "top",
}: {
  activeTheme: ThemeName;
  onSelect: (theme: ThemeName) => void;
  align?: "start" | "center" | "end";
  side?: "top" | "right" | "bottom" | "left";
}) {
  const { t: translate } = useTranslation();

  return (
    <DropdownMenuContent
      align={align}
      side={side}
      sideOffset={8}
      className="w-80 p-1.5 font-sans bg-popover border-border text-popover-foreground shadow-lg rounded-lg"
    >
      <DropdownMenuLabel className="px-2.5 py-1.5 text-xs font-medium text-muted-foreground">
        {translate("common:appearance", { defaultValue: "Appearance" })}
      </DropdownMenuLabel>
      <DropdownMenuSeparator className="my-1 bg-border" />
      <div className="space-y-0.5">
        {THEMES.map((themeId) => {
          const meta = THEME_META[themeId];
          const badge = THEME_SIGNATURE_BADGES[themeId];
          const isActive = activeTheme === themeId;
          const label = translate(meta.labelKey, {
            defaultValue: meta.fallbackLabel,
          });
          const desc = translate(meta.descKey, {
            defaultValue: meta.fallbackDesc,
          });
          const badgeLabel = translate(badge.key, {
            defaultValue: badge.fallback,
          });

          return (
            <DropdownMenuItem
              key={themeId}
              data-sfx="none"
              onSelect={() => onSelect(themeId)}
              className={cn(
                "flex items-center gap-3 rounded-md px-2.5 py-2 text-sm cursor-pointer transition-colors",
                "focus:bg-surface-hover hover:bg-surface-hover",
                isActive && "bg-surface-selected"
              )}
            >
              <ThemeSwatches swatches={meta.swatches} />
              <div className="min-w-0 flex-1">
                <div className="flex items-center gap-1.5 min-w-0">
                  <span className="truncate text-sm font-medium text-foreground leading-tight">
                    {label}
                  </span>
                  <span
                    className={cn(
                      "shrink-0 rounded border px-1.5 py-0.5 font-mono text-[9px] font-medium uppercase leading-none tracking-wider",
                      isActive
                        ? "border-primary/40 bg-primary/10 text-primary"
                        : "border-border bg-surface-sunken text-muted-foreground"
                    )}
                  >
                    {badgeLabel}
                  </span>
                </div>
                <div className="truncate text-xs text-muted-foreground leading-tight mt-0.5">
                  {desc}
                </div>
              </div>
              {isActive ? (
                <Check className="h-4 w-4 shrink-0 text-primary" />
              ) : (
                <span className="h-4 w-4 shrink-0" aria-hidden="true" />
              )}
            </DropdownMenuItem>
          );
        })}
      </div>
    </DropdownMenuContent>
  );
}

export function ThemeToggle({
  collapsed = false,
  iconsOnly = false,
  className,
  align,
  side,
}: ThemeToggleProps) {
  const { t: translate } = useTranslation();
  const { theme, setTheme } = useTheme();
  const [mounted, setMounted] = useState(false);

  useEffect(() => {
    setMounted(true);
  }, []);

  const activeTheme: ThemeName = mounted ? normalizeTheme(theme) : DEFAULT_THEME;
  const activeMeta = THEME_META[activeTheme];
  const activeLabel = translate(activeMeta.labelKey, {
    defaultValue: activeMeta.fallbackLabel,
  });
  const appearanceLabel = translate("common:appearance", {
    defaultValue: "Appearance",
  });

  const handleSelect = (next: ThemeName) => {
    setTheme(next);
    playThemeSfx(next, "switch");
  };

  if (collapsed) {
    return (
      <DropdownMenu>
        <DropdownMenuTrigger asChild>
          <button
            type="button"
            className={cn(
              "inline-flex h-9 w-9 items-center justify-center rounded-md border border-border bg-card text-muted-foreground transition-colors",
              "hover:border-border-strong hover:bg-surface-hover hover:text-foreground",
              className
            )}
            aria-label={`${appearanceLabel}: ${activeLabel}`}
            title={`${appearanceLabel}: ${activeLabel}`}
          >
            <Palette className="h-4 w-4" />
          </button>
        </DropdownMenuTrigger>
        <ThemeDropdownMenuContent
          activeTheme={activeTheme}
          onSelect={handleSelect}
          align={align ?? "end"}
          side={side ?? "right"}
        />
      </DropdownMenu>
    );
  }

  return (
    <DropdownMenu>
      <DropdownMenuTrigger asChild>
        <button
          type="button"
          className={cn(
            "inline-flex h-9 items-center justify-between gap-1.5 rounded-md border border-border bg-card px-2 text-xs font-medium text-foreground transition-colors",
            "hover:border-border-strong hover:bg-surface-hover",
            className
          )}
          aria-label={`${appearanceLabel}: ${activeLabel}`}
          title={`${appearanceLabel}: ${activeLabel}`}
        >
          <span className="inline-flex min-w-0 items-center gap-1.5">
            <ThemeSwatches swatches={activeMeta.swatches} size="sm" />
            <span className={cn("truncate", iconsOnly && "sr-only")}>
              {activeLabel}
            </span>
          </span>
          <ChevronDown className="h-3.5 w-3.5 shrink-0 text-muted-foreground" />
        </button>
      </DropdownMenuTrigger>
      <ThemeDropdownMenuContent
        activeTheme={activeTheme}
        onSelect={handleSelect}
        align={align ?? "start"}
        side={side ?? "top"}
      />
    </DropdownMenu>
  );
}

export function ThemeToggleCompact({ className }: { className?: string }) {
  const { t: translate } = useTranslation();
  const { theme, setTheme } = useTheme();
  const [mounted, setMounted] = useState(false);

  useEffect(() => {
    setMounted(true);
  }, []);

  const activeTheme: ThemeName = mounted ? normalizeTheme(theme) : DEFAULT_THEME;
  const activeMeta = THEME_META[activeTheme];
  const activeLabel = translate(activeMeta.labelKey, {
    defaultValue: activeMeta.fallbackLabel,
  });
  const appearanceLabel = translate("common:appearance", {
    defaultValue: "Appearance",
  });

  const handleSelect = (next: ThemeName) => {
    setTheme(next);
    playThemeSfx(next, "switch");
  };

  return (
    <DropdownMenu>
      <DropdownMenuTrigger asChild>
        <button
          type="button"
          className={cn(
            "inline-flex h-9 items-center gap-2 rounded-md border border-border bg-card/85 backdrop-blur-sm px-2.5 text-xs font-medium text-foreground transition-colors",
            "hover:border-border-strong hover:bg-surface-hover",
            className
          )}
          aria-label={`${appearanceLabel}: ${activeLabel}`}
          title={`${appearanceLabel}: ${activeLabel}`}
        >
          <ThemeSwatches swatches={activeMeta.swatches} size="sm" />
          <span className="hidden sm:inline">{activeLabel}</span>
          <ChevronDown className="h-3.5 w-3.5 text-muted-foreground" />
        </button>
      </DropdownMenuTrigger>
      <ThemeDropdownMenuContent
        activeTheme={activeTheme}
        onSelect={handleSelect}
        align="end"
        side="bottom"
      />
    </DropdownMenu>
  );
}

export default ThemeToggle;
